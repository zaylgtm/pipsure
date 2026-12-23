use crate::guard::{command_for, flagged_count, me, service, PORT};
use crate::print;
use crate::sources::{names_source, pip_config_names};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

const START: &str = "# added by pipsure, remove with: pipsure off";
const END: &str = "# end of pipsure";
const TIMEOUT: &str = "timeout = 300";

pub fn address() -> String {
    format!("http://127.0.0.1:{PORT}/simple/")
}

fn folder(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from)
}

fn home() -> Result<PathBuf, String> {
    folder(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).ok_or_else(|| "couldn't find your home folder".into())
}

fn data() -> Result<PathBuf, String> {
    let base = if cfg!(windows) {
        folder("LOCALAPPDATA").ok_or("couldn't find your app data folder")?
    } else if cfg!(target_os = "macos") {
        home()?.join("Library/Application Support")
    } else {
        // the background program doesn't see XDG_DATA_HOME, so don't use it
        home()?.join(".local/share")
    };
    Ok(base.join("pipsure"))
}

fn settings() -> Result<PathBuf, String> {
    if cfg!(windows) {
        folder("APPDATA").ok_or_else(|| "couldn't find your app data folder".into())
    } else {
        Ok(folder("XDG_CONFIG_HOME").unwrap_or(home()?.join(".config")))
    }
}

fn pip_file() -> Result<PathBuf, String> {
    if cfg!(windows) {
        return Ok(settings()?.join("pip").join("pip.ini"));
    }
    let mac = home()?.join("Library/Application Support/pip");
    Ok(if cfg!(target_os = "macos") && mac.is_dir() { mac } else { settings()?.join("pip") }.join("pip.conf"))
}

fn uv_file() -> Result<PathBuf, String> {
    let base = if cfg!(windows) { settings()? } else { folder("XDG_CONFIG_HOME").unwrap_or(home()?.join(".config")) };
    Ok(base.join("uv").join("uv.toml"))
}

pub fn uv_files() -> Vec<PathBuf> {
    let shared = if cfg!(windows) { folder("ProgramData").map(|p| p.join("uv")) } else { Some("/etc/uv".into()) };
    uv_file().into_iter().chain(shared.map(|s| s.join("uv.toml"))).collect()
}

fn pip_files() -> Result<Vec<PathBuf>, String> {
    let name = if cfg!(windows) { "pip.ini" } else { "pip.conf" };
    let shared: Vec<PathBuf> = if cfg!(windows) {
        folder("ProgramData").map(|p| p.join("pip")).into_iter().collect()
    } else if cfg!(target_os = "macos") {
        vec!["/Library/Application Support/pip".into()]
    } else {
        vec!["/etc".into(), "/etc/xdg/pip".into()]
    };
    let mut files = vec![pip_file()?, home()?.join(if cfg!(windows) { "pip" } else { ".pip" }).join(name)];
    files.extend(shared.into_iter().chain(folder("VIRTUAL_ENV")).map(|f| f.join(name)));
    files.extend(pip_config_names());
    Ok(files)
}

// one character per byte, so any text encoding survives being saved again
fn read(path: &Path) -> Result<String, String> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(bytes.into_iter().map(char::from).collect()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("couldn't read {}: {e}", path.display())),
    }
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    let bytes: Vec<u8> = text.chars().map(|c| c as u8).collect();
    write_bytes(path, &bytes)
}

fn write_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    path.parent().map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|_| std::fs::write(path, bytes))
        .map_err(|e| format!("couldn't change {}: {e}", path.display()))
}

// "[pip] # note" is the pip section too
fn section_name(line: &str) -> Option<&str> {
    let line = line.trim_start_matches("\u{ef}\u{bb}\u{bf}").trim_start();
    Some(line.strip_prefix('[')?.split(']').next().unwrap_or_default().trim())
}

fn add(text: &str, section: &str, lines: &[String]) -> String {
    let block = format!("{START}\n{}\n{END}\n", lines.join("\n"));
    let mut out = String::new();
    let mut added = false;
    for line in text.split_inclusive('\n') {
        out += line;
        if !added && section_name(line) == Some(section) {
            if !line.ends_with('\n') {
                out.push('\n');
            }
            out += &block;
            added = true;
        }
    }
    if !added {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out += &format!("{START}\n[{section}]\n{}\n{END}\n", lines.join("\n"));
    }
    out
}

// removes only the lines pipsure writes, even if pip has rewritten the file since
fn remove(text: &str) -> String {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let ours = |l: &str| l.split_once('=').is_some_and(|(k, v)| k.trim() == "index-url" && v.trim().trim_matches('"') == address());
    let mut out = String::new();
    let mut previous = "";
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let our_header = previous == START && trimmed.starts_with('[') && {
            let next = lines[i + 1..].iter().map(|l| l.trim()).find(|l| !(l.is_empty() || l.starts_with('#') || ours(l) || *l == TIMEOUT));
            next.is_none_or(|l| l.starts_with('['))
        };
        if !(trimmed == START || trimmed == END || ours(trimmed) || our_header || (trimmed == TIMEOUT && ours(previous))) {
            out += line;
        }
        previous = trimmed;
    }
    out
}

fn conflict() -> Result<Option<String>, String> {
    let source = |what: String| Ok(Some(format!("{what} gets packages from somewhere else")));
    let names = ["PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "UV_DEFAULT_INDEX", "UV_INDEX_URL",
        "UV_EXTRA_INDEX_URL", "UV_INDEX", "UV_FIND_LINKS", "UV_CONFIG_FILE", "UV_NO_CONFIG"];
    if let Some(name) = names.iter().find(|n| folder(n).is_some()) {
        return source(format!("the {name} setting on this computer"));
    }
    if pip_config_names().is_some_and(|f| ["nul", "/dev/null"].contains(&f.to_string_lossy().to_ascii_lowercase().as_str())) {
        return Ok(Some("PIP_CONFIG_FILE makes pip ignore its settings".into()));
    }
    let set = |names: [&str; 2]| names.iter().find_map(|n| folder(n)).map(|v| v.to_string_lossy().into_owned());
    let proxy = set(["HTTP_PROXY", "http_proxy"]).or(set(["ALL_PROXY", "all_proxy"]));
    if proxy.is_some() && !set(["NO_PROXY", "no_proxy"]).is_some_and(|v| v == "*" || v.contains("127.0.0.1")) {
        return Ok(Some("a proxy is set on this computer. Add 127.0.0.1 to NO_PROXY first".into()));
    }
    let pip = pip_files()?;
    for file in pip.iter().chain(&uv_files()) {
        let text = read(file)?;
        if let Some(line) = names_source(&remove(&text)) {
            if line.contains("//pypi.org/simple") {
                return Ok(Some(format!("of '{line}' in {}. Remove that line first, pipsure already uses PyPI", file.display())));
            }
            return source(format!("'{line}' in {}", file.display()));
        }
        if pip.contains(file) && text.lines().any(|l| l.trim_start().starts_with("proxy")) {
            return Ok(Some(format!("of the proxy in {}. Set HTTPS_PROXY instead", file.display())));
        }
        if text.lines().any(|l| l.split('=').next().is_some_and(|k| k.trim() == "pip" || k.trim_start().starts_with("pip."))) {
            return Ok(Some(format!("{} sets pip options in a way it can't add to. Move them under a [pip] heading first", file.display())));
        }
    }
    Ok(None)
}

fn connect() -> Result<(), String> {
    let source = address();
    let (pip, uv) = (pip_file()?, uv_file()?);
    let text = remove(&read(&pip)?);
    let mut lines = vec![format!("index-url = {source}")];
    if !text.lines().any(|l| l.trim_start().starts_with("timeout")) {
        lines.push(TIMEOUT.into());
    }
    write(&pip, &add(&text, "global", &lines))?;
    write(&uv, &add(&remove(&read(&uv)?), "pip", &[format!("index-url = \"{source}\"")]))
}

fn disconnect() -> Result<(), String> {
    for file in [pip_file()?, uv_file()?] {
        let text = read(&file)?;
        let left = remove(&text);
        if left == text {
            continue;
        }
        if left.trim().is_empty() {
            std::fs::remove_file(&file).map_err(|e| format!("couldn't change {}: {e}", file.display()))?;
        } else {
            write(&file, &left)?;
        }
        if read(&file)?.contains(&address()) {
            return Err(format!("couldn't remove {} from {}. Delete that line yourself", address(), file.display()));
        }
    }
    Ok(())
}

fn connected() -> bool {
    [pip_file(), uv_file()].into_iter().flatten().all(|f| read(&f).is_ok_and(|t| t.contains(&address())))
}

fn half_connected() -> bool {
    [pip_file(), uv_file()].into_iter().flatten().any(|f| read(&f).is_ok_and(|t| t.contains(&address())))
}

fn write_text(path: &Path, text: &str) -> Result<(), String> {
    write_bytes(path, text.as_bytes())
}

enum Port {
    Free,
    Ours,
    Taken,
}

// None if nothing is there
fn ask(path: &str, seconds: u64) -> Option<String> {
    let address = SocketAddr::from(([127, 0, 0, 1], PORT));
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_millis(500)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(seconds)));
    let _ = write!(stream, "GET {path} HTTP/1.1\r\nHost: {address}\r\n\r\n");
    let mut answer = Vec::new();
    let _ = stream.take(4096).read_to_end(&mut answer);
    Some(String::from_utf8_lossy(&answer).into_owned())
}

fn port() -> Port {
    match ask("/pipsure", 2) {
        None => Port::Free,
        Some(answer) if answer.ends_with("\r\n\r\npipsure") => Port::Ours,
        Some(_) => Port::Taken,
    }
}

// it can't see a proxy that's only set in your terminal, and then every install would fail
fn reaches_pypi() -> Result<(), String> {
    let answer = ask("/simple/pip/", 60).unwrap_or_default();
    let first = answer.lines().next().unwrap_or_default();
    if first.starts_with("HTTP/1.1 200") {
        return Ok(());
    }
    let why = first.splitn(3, ' ').nth(2).unwrap_or("it didn't answer");
    Err(format!("the background program can't get packages ({why}). \
        If you use a proxy, it has to be set for your whole computer, not just in this terminal. Or use pipsure run instead"))
}

fn wait_for(done: impl Fn(Port) -> bool) -> bool {
    (0..40).any(|_| done(port()) || { std::thread::sleep(Duration::from_millis(200)); false })
}

// the background program stops by itself when this file is gone
fn marker(data: &Path) -> PathBuf {
    data.join("on")
}

pub fn block_file() -> Result<PathBuf, String> {
    Ok(data()?.join("block"))
}

pub fn block(words: &[String]) -> Result<ExitCode, String> {
    let file = block_file()?;
    match words.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => {}
        ["on"] => write(&file, "")?,
        ["off"] => match std::fs::remove_file(&file) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(format!("couldn't change {}: {e}", file.display())),
            _ => {}
        },
        _ => return Err("use it like: pipsure block on, or pipsure block off".into()),
    }
    let mut text = mode()?;
    if !half_connected() {
        text += &format!("\npipsure is off, so for now this only affects pipsure run. To check every install: {} on", me());
    } else if words == ["on"] && flagged_count() > 0 {
        text += "\npip and uv keep copies of packages they've installed, and can use them again without a check.\n\
            To clear them: pip cache purge, or: uv cache clean";
    }
    print(&text);
    Ok(ExitCode::SUCCESS)
}

fn mode() -> Result<String, String> {
    let name = me();
    Ok(if block_file()?.exists() {
        format!("Blocking is on: risky packages are stopped. To only get warnings: {name} block off")
    } else {
        format!("Blocking is off: you get a warning, but nothing is stopped. To stop risky packages: {name} block on")
    })
}

fn stop(data: &Path) -> Result<(), String> {
    let _ = std::fs::remove_file(marker(data));
    if matches!(port(), Port::Ours) && !wait_for(|p| matches!(p, Port::Free)) {
        return Err("the background program didn't stop. If pipsure is also on in WSL or another account on this computer, \
            turn it off there first".into());
    }
    Ok(())
}

pub fn quiet(command: &mut Command) -> &mut Command {
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(command, 0x0800_0000); // no window
    command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
}

pub fn system(program: &str) -> PathBuf {
    folder("SystemRoot").unwrap_or("C:\\Windows".into()).join("System32").join(program)
}

fn call(program: impl AsRef<std::ffi::OsStr>, args: &[&str]) -> Result<(), String> {
    let done = quiet(Command::new(program).args(args)).status();
    done.is_ok_and(|s| s.success()).then_some(()).ok_or_else(|| "couldn't set it to start when you sign in".into())
}

const RUN_KEY: &str = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const SWITCHED_OFF_KEY: &str = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";
const START_HIDDEN: &str = "$ErrorActionPreference = 'Stop'; Start-Process -WindowStyle Hidden -FilePath $env:PIPSURE_EXE -ArgumentList service";

fn powershell(script: &str) -> Command {
    let mut command = Command::new(system("WindowsPowerShell\\v1.0\\powershell.exe"));
    command.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    command
}

fn start(exe: &Path) -> Result<(), String> {
    let path = exe.display().to_string();
    if cfg!(windows) {
        let line = format!("\"{}\" --headless \"{path}\" service", system("conhost.exe").display());
        call(system("reg.exe"), &["add", RUN_KEY, "/v", "pipsure", "/t", "REG_SZ", "/d", &line, "/f"])?;
        // in case it was switched off in Task Manager
        let _ = call(system("reg.exe"), &["delete", SWITCHED_OFF_KEY, "/v", "pipsure", "/f"]);
        // started directly, it would keep the output of scripts and AI agents open, and they'd wait forever
        let data = data()?;
        if quiet(powershell(START_HIDDEN).env("PIPSURE_EXE", exe).current_dir(&data)).status().is_ok_and(|s| s.success()) {
            return Ok(());
        }
        quiet(Command::new(exe).arg("service").current_dir(data)).spawn().map(|_| ()).map_err(|e| format!("couldn't start it: {e}"))
    } else if cfg!(target_os = "macos") {
        let path = path.replace('&', "&amp;").replace('<', "&lt;");
        let file = home()?.join("Library/LaunchAgents/pipsure.plist");
        write_text(&file, &format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\n\
            <key>Label</key><string>pipsure</string>\n\
            <key>ProgramArguments</key><array><string>{path}</string><string>service</string></array>\n\
            <key>RunAtLoad</key><true/>\n\
            <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n</dict></plist>\n"))?;
        let file = file.display().to_string();
        let _ = call("launchctl", &["unload", &file]);
        call("launchctl", &["load", "-w", &file])
    } else {
        let path = path.replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%").replace('$', "$$");
        write_text(&settings()?.join("systemd/user/pipsure.service"), &format!("[Unit]\nDescription=pipsure checks Python packages\n\n\
            [Service]\nExecStart=\"{path}\" service\nRestart=on-failure\n\n[Install]\nWantedBy=default.target\n"))?;
        call("systemctl", &["--user", "daemon-reload"])?;
        call("systemctl", &["--user", "enable", "pipsure"])?;
        call("systemctl", &["--user", "restart", "pipsure"])
    }
}

fn forget_start() -> Result<(), String> {
    if cfg!(windows) {
        let _ = call(system("reg.exe"), &["delete", RUN_KEY, "/v", "pipsure", "/f"]);
        return Ok(());
    }
    let file = if cfg!(target_os = "macos") {
        home()?.join("Library/LaunchAgents/pipsure.plist")
    } else {
        settings()?.join("systemd/user/pipsure.service")
    };
    if file.exists() {
        if cfg!(target_os = "macos") {
            let _ = call("launchctl", &["unload", "-w", &file.display().to_string()]);
        } else {
            let _ = call("systemctl", &["--user", "disable", "pipsure"]);
        }
        std::fs::remove_file(&file).map_err(|e| format!("couldn't remove {}: {e}", file.display()))?;
    }
    Ok(())
}

pub fn on() -> Result<ExitCode, String> {
    if let Some(what) = conflict()? {
        return Err(format!("not turned on, because {what}"));
    }
    let data = data()?;
    let taken = || format!("another program is using port {PORT}. Close it and try again, or use pip without pipsure: {} off", me());
    if matches!(port(), Port::Taken) {
        return Err(taken());
    }
    let stopped = stop(&data).and_then(|()| if matches!(port(), Port::Free) { Ok(()) } else { Err(taken()) });
    if let Err(why) = stopped {
        // still in your settings, so it has to be able to start again
        if half_connected() {
            write(&marker(&data), "")?;
        }
        return Err(why);
    }
    let exe = data.join(if cfg!(windows) { "pipsure.exe" } else { "pipsure" });
    let this = std::env::current_exe().map_err(|e| e.to_string())?;
    let same = std::fs::canonicalize(&exe).ok().is_some_and(|e| std::fs::canonicalize(&this).is_ok_and(|m| m == e));
    let turned_on = (|| {
        std::fs::create_dir_all(&data).map_err(|e| e.to_string())?;
        if !same {
            // a new file each time, because macOS stops programs that change in place
            let copy = exe.with_extension("new");
            std::fs::copy(&this, &copy).map_err(|e| format!("couldn't copy the program: {e}"))?;
            // Windows can't replace it until the old one has fully closed
            let mut tries = 0;
            while let Err(e) = std::fs::rename(&copy, &exe) {
                tries += 1;
                if tries == 20 {
                    return Err(format!("couldn't replace the old program: {e}"));
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        write(&marker(&data), "")?;
        start(&exe)?;
        if !wait_for(|p| matches!(p, Port::Ours)) {
            return Err("the background program didn't start".into());
        }
        reaches_pypi()?;
        connect()
    })();
    if let Err(why) = turned_on {
        return Err(match undo(&data) {
            Ok(()) => why,
            Err(e) => format!("{why}. It also couldn't undo everything: {e}"),
        });
    }
    let name = command_for(&exe);
    print(&format!("pipsure is on, and starts by itself when you sign in. Use pip and uv pip as normal.\n\
        It checks every package first and sends you a notification if something looks wrong.\n\
        If you can't see notifications here, use: {name} flagged\n\
        {}\n\
        Not checked yet: uv add, uv sync, uv run, uv tool, uvx and Poetry.\n\
        Turn it off any time with: {name} off", mode()?));
    Ok(ExitCode::SUCCESS)
}

fn undo(data: &Path) -> Result<(), String> {
    // settings first, so pip never points at a program that has stopped
    disconnect()?;
    forget_start()?;
    stop(data)
}

pub fn off() -> Result<ExitCode, String> {
    undo(&data()?)?;
    print("pipsure is off. Your pip and uv settings are back to how they were.");
    Ok(ExitCode::SUCCESS)
}

pub fn status() -> Result<ExitCode, String> {
    let running = matches!(port(), Port::Ours);
    let name = command_for(&std::env::current_exe().map_err(|e| e.to_string())?);
    let (mut text, code) = match (connected(), running, conflict()?) {
        (true, true, None) => ("pipsure is on.".to_string(), 0),
        (true, true, Some(what)) => (format!("pipsure is on, but some installs may skip it because {what}."), 1),
        (_, false, _) if half_connected() => {
            (format!("pipsure isn't running, so installs will fail.\nFix it with: {name} on\nOr turn it off with: {name} off"), 1)
        }
        (_, false, _) => ("pipsure is off.".to_string(), 1),
        (false, true, _) => (format!("pipsure is running, but pip or uv isn't using it.\nFix it with: {name} on"), 1),
    };
    if running && connected() {
        text += &format!("\n{}", mode()?);
    }
    match flagged_count() {
        0 => {}
        1 => text += &format!("\n1 package has been flagged. See it with: {name} flagged"),
        n => text += &format!("\n{n} packages have been flagged. See them with: {name} flagged"),
    }
    print(&text);
    Ok(ExitCode::from(code))
}

pub fn run_service(words: &[String]) -> Result<ExitCode, String> {
    let marker = marker(&data()?);
    // Linux and Mac start it again if it crashes, but Windows doesn't
    if cfg!(windows) && words.is_empty() {
        let me = std::env::current_exe().map_err(|e| e.to_string())?;
        while marker.exists() && !quiet(Command::new(&me).args(["service", "worker"])).status().is_ok_and(|s| s.success()) {
            std::thread::sleep(Duration::from_secs(1));
        }
    } else if marker.exists() {
        service(move || marker.exists())?;
    }
    Ok(ExitCode::SUCCESS)
}

const TOAST: &str = "$m = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
$x = $m::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$t = $x.GetElementsByTagName('text')
$null = $t.Item(0).AppendChild($x.CreateTextNode($env:PIPSURE_TITLE))
$null = $t.Item(1).AppendChild($x.CreateTextNode($env:PIPSURE_BODY))
$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe'
$m::CreateToastNotifier($app).Show([Windows.UI.Notifications.ToastNotification]::new($x))";

pub fn notify(title: &str, body: &str) {
    let mut command;
    if cfg!(windows) {
        command = powershell(TOAST);
        command.env("PIPSURE_TITLE", title).env("PIPSURE_BODY", body);
    } else if cfg!(target_os = "macos") {
        command = Command::new("osascript");
        command.args(["-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)", "-e", "end run", title, body]);
    } else {
        command = Command::new("notify-send");
        command.args(["--app-name=pipsure", "--", title, &body.replace('&', "&amp;").replace('<', "&lt;")]);
    }
    let _ = quiet(&mut command).status();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block() -> [String; 2] {
        [format!("index-url = {}", address()), TIMEOUT.to_string()]
    }

    #[test]
    fn settings_go_back_to_how_they_were() {
        for before in [
            "", "[global]\nproxy = a\n", "[global]\r\nproxy = a\r\n\r\n[install]\r\nuser = true\r\n", "[install]\nuser = true\n",
            "[global] ; work laptop\nretries = 2\n", "\u{ef}\u{bb}\u{bf}[global]\nretries = 2\n", "[ global ]\nx = \u{e9}\n",
        ] {
            let after = add(before, "global", &block());
            assert_eq!(after.lines().filter(|l| section_name(l) == Some("global")).count(), 1, "{after}");
            assert_eq!(remove(&after), before);
        }
    }

    #[test]
    fn only_removes_its_own_lines() {
        let on = add("[global]\nretries = 2\n[install]\nuser = true\n", "global", &block());
        assert_eq!(remove(&on.replace(&format!("{END}\n"), "")), "[global]\nretries = 2\n[install]\nuser = true\n");
        // pip removes comments when it saves its settings
        let saved = format!("[global]\n{}\n{TIMEOUT}\nretries = 3\n", block()[0]);
        assert_eq!(remove(&saved), "[global]\nretries = 3\n");
        let added_to = add("", "global", &block()) + "retries = 3\n";
        assert_eq!(remove(&added_to), "[global]\nretries = 3\n");
        assert_eq!(remove("[global]\ntimeout = 300\nindex-url = https://a.invalid\n"), "[global]\ntimeout = 300\nindex-url = https://a.invalid\n");
    }
}
