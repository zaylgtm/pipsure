use crate::always::{block_file, notify};
use crate::check::{inspect, now};
use crate::compare::{alone, Finding, Level, Report};
use crate::pypi::{artifact, cache_dir, load, matching_old, normalize_name, save, supported, Artifact, Client, Project};
use crate::release::quarantined;
use crate::server::{serve, Reply, Request};
use crate::sources::Tool;
use crate::version::Version;
use crate::{clean, print};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{IsTerminal, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const PORT: u16 = 38383;
const FRESH: i64 = 7 * 86_400;
const KEEP: Duration = Duration::from_secs(300);
const CHECKS_AT_ONCE: usize = 4;
const JSON: &str = "application/vnd.pypi.simple.v1+json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Record {
    name: String,
    version: String,
    previous: Option<String>,
    filename: String,
    sha256: String,
    reasons: Vec<String>,
    #[serde(default)]
    places: Vec<String>,
}

struct Decision {
    // worth stopping, if blocking is on
    risky: bool,
    // a network problem, so check again next time
    retry: bool,
    record: Record,
    // handed to pip once, so it isn't downloaded twice
    bytes: Mutex<Option<Vec<u8>>>,
    when: Instant,
}

struct Index {
    page: String,
    project: Project,
}

struct Guard {
    client: Client,
    address: String,
    store: PathBuf,
    always: bool,
    block: bool,
    block_file: PathBuf,
    indexes: Mutex<HashMap<String, (Instant, Arc<Index>)>>,
    decisions: Mutex<HashMap<String, Arc<OnceLock<Decision>>>>,
    unfinished: Mutex<HashMap<String, Record>>,
    running: Mutex<usize>,
    finished: Condvar,
}

enum Outcome {
    Checked(Report),
    NotComparable(String),
    Failed(String),
}

fn judge(outcome: &Outcome, age: i64) -> (bool, Vec<String>) {
    let fresh = age < FRESH;
    match outcome {
        Outcome::Checked(report) => {
            let worst = report.worst();
            let mut findings: Vec<&Finding> = report.findings.iter().filter(|f| f.level > Level::Info).collect();
            findings.sort_by_key(|f| std::cmp::Reverse(f.level));
            let mut reasons: Vec<String> = findings.iter().map(|f| f.message.clone()).collect();
            reasons.dedup();
            if worst == Level::Warning && fresh {
                reasons.push("It's also less than a week old, and bad releases are usually caught in the first week.".into());
            }
            (worst == Level::Danger || (worst == Level::Warning && fresh), reasons)
        }
        Outcome::NotComparable(why) if fresh => (true, vec![format!("It's under a week old and {why}.")]),
        Outcome::NotComparable(why) => (false, vec![format!("Not checked: {why}.")]),
        Outcome::Failed(why) => (true, vec![format!("The check didn't finish: {why}.")]),
    }
}

fn is_temporary(why: &str) -> bool {
    ["couldn't reach PyPI", "PyPI answered with error", "download failed"].iter().any(|t| why.contains(t))
}

impl Guard {
    fn new(address: String, always: bool, block: bool) -> Result<Arc<Guard>, String> {
        Ok(Arc::new(Guard {
            client: Client::new(1000 << 20, true),
            address,
            store: store()?,
            always,
            block,
            block_file: block_file()?,
            indexes: Mutex::default(),
            decisions: Mutex::default(),
            unfinished: Mutex::default(),
            running: Mutex::default(),
            finished: Condvar::new(),
        }))
    }

    // the background program looks it up each time, so changing the setting works straight away
    fn blocks(&self) -> bool {
        self.block || (self.always && self.block_file.exists())
    }

    fn forget_old(&self) {
        self.indexes.lock().unwrap().retain(|_, (when, _)| when.elapsed() < KEEP);
        self.decisions.lock().unwrap().retain(|_, d| d.get().is_none_or(|d| d.when.elapsed() < KEEP));
    }

    fn tell(&self, decision: &Decision) {
        let r = &decision.record;
        if !self.always || r.reasons.is_empty() {
            return;
        }
        let noted = self.store.join("noted").join(format!("{}.json", r.sha256));
        if !decision.risky {
            if load::<Record>(&noted).is_some() {
                return;
            }
            save(&noted, r);
        }
        let mut body = r.reasons.join(" ");
        let what = match (decision.risky, self.blocks()) {
            (false, _) => "Note about",
            (true, true) => "Stopped",
            (true, false) => {
                // long notifications get cut off at the end
                body = format!("It wasn't stopped. See: pipsure flagged. {body}");
                "Warning about"
            }
        };
        let title = format!("{what} {} {}", r.name, r.version);
        std::thread::spawn(move || notify(&title, &body));
    }

    fn index(&self, name: &str) -> Result<Arc<Index>, String> {
        if let Some((_, found)) = self.indexes.lock().unwrap().get(name) {
            return Ok(found.clone());
        }
        let mut raw = self.client.index(name)?;
        let project = Project::from_index(&raw, name)?;
        if let Some(files) = raw["files"].as_array_mut() {
            files.retain_mut(|f| {
                let Some(a) = artifact(f).filter(|a| project.find(&a.sha256).is_some()) else { return false };
                f["url"] = format!("{}/file/{name}/{}/{}", self.address, a.sha256, a.filename).into();
                true
            });
        }
        let index = Arc::new(Index { page: raw.to_string(), project });
        self.indexes.lock().unwrap().insert(name.to_string(), (Instant::now(), index.clone()));
        Ok(index)
    }

    fn answer(&self, request: Request) -> Reply {
        let parts: Vec<&str> = request.path.split('?').next().unwrap_or_default().trim_matches('/').split('/').collect();
        match parts[..] {
            ["pipsure"] => Reply::ok("text/plain", b"pipsure".to_vec()),
            ["simple", name] if valid_name(name) => self.list(&normalize_name(name), request.accept.contains(JSON)),
            ["file", name, sha256, filename] if valid_name(name) => self.file(name, sha256, filename.ends_with(".metadata"), !request.head),
            _ => Reply::new(404, "Not found"),
        }
    }

    fn list(&self, name: &str, json: bool) -> Reply {
        match self.index(name) {
            Ok(index) if json => Reply::ok(JSON, index.page.clone().into_bytes()),
            Ok(index) => Reply::ok("text/html", html(&serde_json::from_str(&index.page).unwrap_or_default()).into_bytes()),
            Err(e) if e.contains("doesn't have that") => Reply::new(404, "Not found"),
            Err(e) => Reply::new(502, &e),
        }
    }

    fn file(&self, name: &str, sha256: &str, metadata: bool, wants_file: bool) -> Reply {
        let index = match self.index(name) {
            Ok(i) => i,
            Err(e) => return Reply::new(502, &e),
        };
        let Some((version, a)) = index.project.find(sha256) else { return Reply::new(404, "Not found") };
        if metadata {
            return Reply::redirect(&format!("{}.metadata", a.url));
        }
        let slot = self.decisions.lock().unwrap().entry(a.sha256.clone()).or_default().clone();
        let decision = slot.get_or_init(|| {
            let decision = self.decide(name, &index.project, version, a);
            self.tell(&decision);
            decision
        });
        if decision.retry {
            self.decisions.lock().unwrap().remove(&a.sha256);
            self.unfinished.lock().unwrap().insert(a.sha256.clone(), decision.record.clone());
            if !self.blocks() {
                return Reply::redirect(&a.url);
            }
            // pip and uv try again by themselves after a 503
            return Reply::new(503, &format!("pipsure: {}", decision.record.reasons.join(" ")));
        }
        self.unfinished.lock().unwrap().remove(&a.sha256);
        // it may have been allowed since
        if decision.risky && self.blocks() && !self.allowed(&a.sha256) {
            let r = &decision.record;
            let mut reason = format!("Stopped by pipsure: {}", r.reasons.join(" "));
            if self.always {
                if let Some(previous) = &r.previous {
                    reason += &format!(" Use an older version: {}=={previous}.", r.name);
                }
                reason += &format!(" Or allow it: {} allow {} {}", me(), r.name, r.version);
            }
            return Reply { body: reason.clone().into_bytes(), ..Reply::new(403, &reason) };
        }
        let bytes = if wants_file { decision.bytes.lock().unwrap().take() } else { None };
        match bytes {
            Some(bytes) => Reply::ok("application/octet-stream", bytes),
            None => Reply::redirect(&a.url),
        }
    }

    fn decide(&self, name: &str, project: &Project, version: &str, new: &Artifact) -> Decision {
        let mut record = Record {
            name: name.into(),
            version: version.into(),
            previous: None,
            filename: new.filename.clone(),
            sha256: new.sha256.clone(),
            reasons: Vec::new(),
            places: Vec::new(),
        };
        if self.allowed(&new.sha256) {
            return Decision { risky: false, retry: false, record, bytes: Mutex::new(None), when: Instant::now() };
        }
        let mut count = self.running.lock().unwrap();
        while *count >= CHECKS_AT_ONCE {
            count = self.finished.wait(count).unwrap();
        }
        *count += 1;
        drop(count);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.examine(name, project, version, new)));
        *self.running.lock().unwrap() -= 1;
        self.finished.notify_one();

        let (outcome, previous, bytes) = result.unwrap_or_else(|_| (Outcome::Failed("it crashed".into()), None, None));
        let (risky, reasons) = judge(&outcome, now() - new.uploaded);
        record.previous = previous;
        record.reasons = reasons.iter().map(|r| clean(r)).collect();
        if let (true, Outcome::Checked(report)) = (risky, &outcome) {
            let worst = report.worst();
            record.places = report.findings.iter().filter(|f| f.level == worst).flat_map(|f| &f.places).take(3).map(|p| clean(p)).collect();
        }
        let retry = matches!(&outcome, Outcome::Failed(why) if is_temporary(why));
        let file = self.store.join("flagged").join(format!("{}.json", new.sha256));
        // when it isn't stopped it gets installed without a check, so remember that
        if risky && (!retry || (!self.blocks() && !file.exists())) {
            save(&file, &record);
        } else if !risky {
            let _ = std::fs::remove_file(file);
        }
        let bytes = bytes.filter(|_| !(risky && self.blocks()));
        Decision { risky, retry, record, bytes: Mutex::new(bytes), when: Instant::now() }
    }

    fn examine(&self, name: &str, project: &Project, version: &str, new: &Artifact) -> (Outcome, Option<String>, Option<Vec<u8>>) {
        if project.status == "quarantined" {
            return (Outcome::Checked(Report { findings: vec![quarantined(name)], ..Report::default() }), None, None);
        }
        if !supported(&new.filename) {
            return (Outcome::NotComparable("this type of file can't be read".into()), None, None);
        }
        if new.size > self.client.max_download {
            return (Outcome::NotComparable("it's too big to check".into()), None, None);
        }
        let earlier = Version::parse(version).map(|v| project.earlier(Some(&v))).unwrap_or_default();
        // a new or flagged version could be part of the same attack, even if it was installed
        let trusted = |a: &Artifact| {
            now() - a.uploaded >= FRESH && a.size <= self.client.max_download
                && !self.store.join("flagged").join(format!("{}.json", a.sha256)).exists()
        };
        let Some((old_version, old)) = earlier.iter().find_map(|r| Some((&r.version, matching_old(r, new, trusted)?))) else {
            let why = if earlier.is_empty() { "there's no earlier version to compare it with" } else { "there's no matching version over a week old to compare it with" };
            return match self.client.summary(new) {
                Ok((summary, bytes)) => {
                    let report = alone(&summary);
                    let fine = report.worst() == Level::Info;
                    (if fine { Outcome::NotComparable(why.into()) } else { Outcome::Checked(report) }, None, bytes)
                }
                Err(why) => (Outcome::Failed(why), None, None),
            };
        };
        match inspect(&self.client, project, old, new) {
            Ok((report, bytes)) => (Outcome::Checked(report), Some(old_version.clone()), bytes),
            Err(why) => (Outcome::Failed(why), Some(old_version.clone()), None),
        }
    }

    fn allowed(&self, sha256: &str) -> bool {
        load::<Record>(&self.store.join("allowed").join(format!("{sha256}.json"))).is_some_and(|r| r.sha256 == sha256)
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

fn html(index: &Value) -> String {
    let escape = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
    let mut out = String::from("<!DOCTYPE html><html><body>\n");
    for f in index["files"].as_array().into_iter().flatten() {
        let text = |key: &str| escape(f[key].as_str().unwrap_or_default());
        let sha256 = escape(f["hashes"]["sha256"].as_str().unwrap_or_default());
        out += &format!("<a href=\"{}#sha256={sha256}\"", text("url"));
        if f["requires-python"].is_string() {
            out += &format!(" data-requires-python=\"{}\"", text("requires-python"));
        }
        if f["yanked"] == true || f["yanked"].is_string() {
            out += &format!(" data-yanked=\"{}\"", text("yanked"));
        }
        if let Some(hash) = f["core-metadata"]["sha256"].as_str() {
            let hash = escape(hash);
            out += &format!(" data-core-metadata=\"sha256={hash}\" data-dist-info-metadata=\"sha256={hash}\"");
        }
        out += &format!(">{}</a><br>\n", text("filename"));
    }
    out + "</body></html>"
}

fn store() -> Result<PathBuf, String> {
    cache_dir().map(|d| d.join("guard")).ok_or_else(|| "couldn't find your home folder".into())
}

fn records(folder: &Path) -> Vec<Record> {
    let mut found: Vec<Record> = std::fs::read_dir(folder).into_iter().flatten().flatten()
        .filter(|f| f.path().extension().is_some_and(|e| e == "json"))
        .filter_map(|f| load(&f.path())).collect();
    found.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    found
}

pub fn run(command: &[String]) -> Result<ExitCode, String> {
    let asked = command.first().is_some_and(|a| a == "--block");
    let command = &command[usize::from(asked)..];
    let block = asked || block_file()?.exists();
    let tool = Tool::new(command)?;
    tool.check()?;
    let (program, args) = (&command[0], &command[1..]);
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("couldn't start the guard: {e}"))?;
    let address = format!("http://{}", listener.local_addr().map_err(|e| e.to_string())?);
    let guard = Guard::new(address.clone(), false, block)?;
    let server = guard.clone();
    std::thread::spawn(move || serve(listener, move |request| server.answer(request)));

    let no_proxy = std::env::var("NO_PROXY").or(std::env::var("no_proxy")).map_or("127.0.0.1".into(), |v| format!("{v},127.0.0.1"));
    let status = Command::new(program).args(args)
        .env("PIP_INDEX_URL", format!("{address}/simple/"))
        .env("PIP_DEFAULT_TIMEOUT", "300")
        .env("UV_DEFAULT_INDEX", format!("{address}/simple/"))
        .env("UV_HTTP_TIMEOUT", "300")
        .env("UV_NO_CONFIG", "1")
        .env_remove("UV_INDEX_URL")
        .env("NO_PROXY", &no_proxy)
        .env("no_proxy", &no_proxy)
        .status()
        .map_err(|e| format!("couldn't start {program}: {e}"))?;
    summary(&guard, tool.installs());
    Ok(ExitCode::from(status.code().and_then(|c| u8::try_from(c).ok()).unwrap_or(1)))
}

pub fn service(keep_going: impl Fn() -> bool) -> Result<(), String> {
    let listener = loop {
        match TcpListener::bind(("127.0.0.1", PORT)) {
            Ok(listener) => break listener,
            Err(_) if keep_going() => std::thread::sleep(Duration::from_secs(2)),
            Err(e) => return Err(format!("couldn't use port {PORT}: {e}")),
        }
    };
    let guard = Guard::new(format!("http://127.0.0.1:{PORT}"), true, false)?;
    let server = guard.clone();
    std::thread::spawn(move || serve(listener, move |request| server.answer(request)));
    let mut seconds = 0;
    while keep_going() {
        std::thread::sleep(Duration::from_secs(1));
        seconds += 1;
        if seconds == 30 {
            seconds = 0;
            guard.forget_old();
        }
    }
    Ok(())
}

// how to type this program's name here
pub fn me() -> String {
    std::env::current_exe().map_or_else(|_| "pipsure".into(), |path| command_for(&path))
}

pub fn command_for(path: &Path) -> String {
    let file = if cfg!(windows) { "pipsure.exe" } else { "pipsure" };
    let on_path = std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(file).is_file()));
    let path = path.display().to_string();
    match (on_path, path.contains(' ')) {
        (true, _) => "pipsure".into(),
        (_, false) => path,
        (_, true) if cfg!(windows) => format!("& \"{path}\""),
        _ => format!("\"{path}\""),
    }
}

fn summary(guard: &Guard, installs: bool) {
    let blocks = guard.blocks();
    let decisions = guard.decisions.lock().unwrap();
    let mut done: Vec<&Decision> = decisions.values().filter_map(|d| d.get()).collect();
    done.sort_by(|a, b| a.record.name.cmp(&b.record.name));
    let mut out = String::new();
    for d in done.iter().filter(|d| !d.risky && !d.record.reasons.is_empty()) {
        out += &format!("\nNote about {} {}\n", d.record.name, d.record.version);
        out += &list(&d.record.reasons);
    }
    for d in done.iter().filter(|d| d.risky) {
        out += &describe(&d.record, if blocks { "STOPPED" } else { "WARNING" });
    }
    let unfinished = guard.unfinished.lock().unwrap();
    for r in unfinished.values() {
        let next = if blocks { "Try the same command again." } else { "It wasn't stopped." };
        out += &format!("\nNOT CHECKED: {} {}\n{}  {next}\n", r.name, r.version, list(&r.reasons));
    }
    let risky = done.iter().filter(|d| d.risky).count();
    let packages = if done.len() == 1 { "1 package" } else { &format!("{} packages", done.len()) };
    out += &match (done.len(), risky) {
        (0, _) if !unfinished.is_empty() => "\npipsure: the check didn't finish.".to_string(),
        (0, _) if installs => "\npipsure: didn't see any downloads, so nothing was checked.".to_string(),
        (0, _) => return,
        (_, 0) if !unfinished.is_empty() => format!("\npipsure: checked {packages}, but couldn't check {}.", unfinished.len()),
        (_, 0) => format!("\npipsure: checked {packages}, nothing looks risky."),
        _ if blocks => format!("\npipsure: checked {packages}, stopped {risky}."),
        _ => format!("\npipsure: checked {packages}, {risky} to look at. Nothing was stopped.\n\
            To stop risky packages from now on: {} block on", me()),
    };
    let _ = writeln!(std::io::stderr(), "{out}");
}

fn list(reasons: &[String]) -> String {
    reasons.iter().map(|r| format!("  - {r}\n")).collect()
}

fn describe(r: &Record, heading: &str) -> String {
    let mut out = format!("\n{heading}: {} {}\n{}", r.name, r.version, list(&r.reasons));
    out += &r.places.iter().map(|p| format!("      {p}\n")).collect::<String>();
    if let Some(previous) = &r.previous {
        out += &format!("  Older version:     {}=={previous}\n", r.name);
        out += &format!("  See what changed:  {} check {} {previous} {}\n", me(), r.name, r.version);
    }
    out + &format!("  If you trust it:   {} allow {} {}\n", me(), r.name, r.version)
}

pub fn flagged_count() -> usize {
    store().map_or(0, |s| records(&s.join("flagged")).len())
}

pub fn flagged() -> Result<ExitCode, String> {
    let found = records(&store()?.join("flagged"));
    if found.is_empty() {
        print("Nothing has been flagged.");
    } else {
        print(found.iter().map(|r| describe(r, "FLAGGED")).collect::<String>().trim());
    }
    Ok(ExitCode::SUCCESS)
}

pub fn allow(words: &[String]) -> Result<ExitCode, String> {
    let [name, version] = words else { return Err("use it like: pipsure allow <package> <version>".into()) };
    let (name, store) = (normalize_name(name), store()?);
    let found: Vec<Record> =
        records(&store.join("flagged")).into_iter().filter(|r| r.name == name && r.version == *version).collect();
    if found.is_empty() {
        return Err(format!("{name} {version} hasn't been flagged"));
    }
    if !std::io::stdin().is_terminal() {
        return Err("a person has to do this in a terminal".into());
    }
    for r in &found {
        print(&format!("{} {} ({})\n{}", r.name, r.version, r.filename, list(&r.reasons)));
    }
    let _ = write!(std::io::stdout(), "Type {version} to allow it: ");
    let _ = std::io::stdout().flush();
    let mut typed = String::new();
    std::io::stdin().read_line(&mut typed).map_err(|e| e.to_string())?;
    if typed.trim() != version {
        print("Not allowed.");
        return Ok(ExitCode::from(1));
    }
    for r in &found {
        let file = format!("{}.json", r.sha256);
        save(&store.join("allowed").join(&file), r);
        if load::<Record>(&store.join("allowed").join(&file)).is_none() {
            return Err("couldn't save your choice".into());
        }
        let _ = std::fs::remove_file(store.join("flagged").join(&file));
    }
    print("Allowed. If it was stopped, run your install again.\n\
        Other files of this version, such as for another Python, are still checked.");
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checked(level: Level) -> Outcome {
        let findings = vec![Finding { level, message: "x".into(), places: vec![] }];
        Outcome::Checked(Report { findings, ..Report::default() })
    }

    #[test]
    fn flags_the_right_things() {
        let (new, old) = (3600, 30 * 86_400);
        for (outcome, risky_new, risky_old) in [
            (checked(Level::Info), false, false),
            (checked(Level::Warning), true, false),
            (checked(Level::Danger), true, true),
            (Outcome::NotComparable("x".into()), true, false),
            (Outcome::Failed("x".into()), true, true),
        ] {
            assert_eq!((judge(&outcome, new).0, judge(&outcome, old).0), (risky_new, risky_old));
        }
    }

    fn guard(name: &str) -> (Guard, PathBuf) {
        let store = std::env::temp_dir().join(format!("pipsure-{name}-{}", std::process::id()));
        let guard = Guard {
            client: Client::new(1 << 20, false), address: String::new(), store: store.clone(), always: false, block: false,
            block_file: store.join("block"), indexes: Mutex::default(), decisions: Mutex::default(), unfinished: Mutex::default(),
            running: Mutex::default(), finished: Condvar::new(),
        };
        (guard, store)
    }

    #[test]
    fn only_stops_installs_when_blocking_is_on() {
        let (mut guard, store) = guard("block");
        let mut project = Project { status: "active".into(), releases: Vec::new() };
        for (version, sha256) in [("1.0", "old"), ("1.1", "new")] {
            let url = "https://127.0.0.1:1/x".to_string();
            project.add(version, Artifact { uploaded: 0, sha256: sha256.into(), url, ..Artifact::example("a-1-py3-none-any.whl") });
        }
        guard.indexes.lock().unwrap().insert("a".into(), (Instant::now(), Arc::new(Index { page: String::new(), project })));
        let record = Record {
            name: "a".into(), version: "1.0".into(), previous: None, filename: String::new(), sha256: "old".into(),
            reasons: vec!["x".into()], places: Vec::new(),
        };
        let slot = OnceLock::new();
        let _ = slot.set(Decision { risky: true, retry: false, record: record.clone(), bytes: Mutex::new(None), when: Instant::now() });
        guard.decisions.lock().unwrap().insert("old".into(), Arc::new(slot));

        // "old" looks dangerous, "new" can't be checked because the download fails
        let answers = |guard: &Guard| (guard.file("a", "old", false, true).status, guard.file("a", "new", false, true).status);
        assert_eq!(answers(&guard), (302, 302));
        assert!(store.join("flagged").join("new.json").exists());
        guard.block = true;
        assert_eq!(answers(&guard), (403, 503));
        save(&store.join("allowed").join("old.json"), &record);
        assert_eq!(answers(&guard), (302, 503));

        guard.block = false;
        assert!(!guard.blocks());
        guard.always = true;
        assert!(!guard.blocks());
        save(&store.join("block"), &"");
        assert!(guard.blocks());
        std::fs::remove_dir_all(&store).unwrap();
    }

    // an attacker could publish twice so the second one looks unchanged
    #[test]
    fn never_compares_with_a_version_that_is_too_new() {
        let (guard, store) = guard("compare");
        let mut project = Project { status: "active".into(), releases: Vec::new() };
        for (version, age) in [("1.0", 300 * 86_400), ("1.1", 30 * 86_400), ("1.2", 7200), ("1.3", 3600)] {
            let url = "https://127.0.0.1:1/x".to_string();
            project.add(version, Artifact { uploaded: now() - age, sha256: version.into(), url, ..Artifact::example("a-1-py3-none-any.whl") });
        }
        let previous = |version: &str| {
            let new = project.releases.iter().find(|r| r.version == version).unwrap().artifacts[0].clone();
            guard.examine("a", &project, version, &new).1
        };
        assert_eq!(previous("1.3").as_deref(), Some("1.1"));
        save(&store.join("flagged").join("1.1.json"), &"flagged");
        assert_eq!(previous("1.3").as_deref(), Some("1.0"));
        assert_eq!(previous("1.0"), None);
        std::fs::remove_dir_all(&store).unwrap();
    }

    #[test]
    fn network_problems_are_not_remembered() {
        assert!(is_temporary("download failed: timed out") && is_temporary("couldn't reach PyPI: x"));
        assert!(!is_temporary("damaged wheel: x") && !is_temporary("a.whl doesn't match the fingerprint PyPI published for it"));
    }

    #[test]
    fn writes_the_older_index_format() {
        let index = serde_json::json!({ "files": [{ "filename": "a-1.whl", "url": "http://h/a", "yanked": "bad \"one\"",
            "requires-python": ">=3.8", "hashes": { "sha256": "ab" }, "core-metadata": { "sha256": "cd" } }] });
        let page = html(&index);
        assert!(page.contains("<a href=\"http://h/a#sha256=ab\" data-requires-python=\"&gt;=3.8\" data-yanked=\"bad &quot;one&quot;\""));
        assert!(page.contains("data-core-metadata=\"sha256=cd\""));
    }
}
