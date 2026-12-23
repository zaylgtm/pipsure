// finds anything in a command that would make pip or uv skip the check

use crate::always::{address, uv_files};
use crate::package::web_links;
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct Tool {
    program: String,
    before: Vec<String>,
    rest: Vec<String>,
    uv: bool,
}

const FILE_OPTIONS: &[&str] = &[
    "--requirements", "--constraints", "--overrides", "--build-constraints",
];
const SKIPPING_OPTIONS: &[&str] = &[
    "--index-url", "--extra-index-url", "--default-index", "--index", "--find-links", "--torch-backend", "--isolated", "--config-file",
];

pub fn is_pypi(url: &str) -> bool {
    ["https://pypi.org/simple", "https://pypi.python.org/simple"].contains(&url.trim_end_matches('/'))
}

fn skips(what: &str, place: &str) -> String {
    let hint = if what.contains("//pypi.org/simple") { " Remove it, pipsure already uses PyPI." } else { "" };
    format!("not started, because {what}{place} would skip the check.{hint}")
}

impl Tool {
    pub fn new(command: &[String]) -> Result<Tool, String> {
        let unknown = || "it guards pip, python -m pip and uv pip. Try: pipsure run pip install flask".to_string();
        let (program, args) = command.split_first().ok_or_else(unknown)?;
        let file = Path::new(program).file_name().and_then(|f| f.to_str()).unwrap_or_default().to_ascii_lowercase();
        let at = match file.trim_end_matches(".exe").trim_end_matches(|c: char| c.is_ascii_digit() || c == '.') {
            "pip" => 0,
            "uv" if args.first().is_some_and(|a| a == "pip") => 1,
            "python" | "py" => {
                let at = args.iter().position(|a| !a.starts_with('-') || a == "-m").ok_or_else(unknown)?;
                if args[at] != "-m" || args.get(at + 1).is_none_or(|a| a != "pip") {
                    return Err(unknown());
                }
                at + 2
            }
            _ => return Err(unknown()),
        };
        Ok(Tool { program: program.clone(), before: args[..at].to_vec(), rest: args[at..].to_vec(), uv: file.starts_with("uv") })
    }

    pub fn installs(&self) -> bool {
        ["install", "download", "wheel", "sync"].contains(&self.subcommand())
    }

    fn subcommand(&self) -> &str {
        let known = ["install", "download", "wheel", "sync", "lock", "compile"];
        self.rest.iter().map(String::as_str).find(|a| known.contains(a)).unwrap_or_default()
    }

    pub fn check(&self) -> Result<(), String> {
        if self.subcommand() == "lock" || (self.subcommand() == "compile" && self.rest.iter().any(|a| a.contains("pylock"))) {
            return Err("lock files made here would only work on this computer. Make it without pipsure, then install from it".into());
        }
        self.variables()?;
        if self.uv {
            self.uv_settings()?;
        } else {
            self.pip_settings()?;
        }
        self.words(&self.rest, Path::new(""), "", 0)?;
        if self.uv && self.subcommand() == "sync" {
            for file in self.rest.iter().filter(|a| !a.starts_with('-')) {
                if std::fs::read(file).is_ok_and(|bytes| decode(&bytes).is_some()) {
                    self.requirements(file, Path::new(""), 0)?;
                }
            }
        }
        Ok(())
    }

    fn variables(&self) -> Result<(), String> {
        let value = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        for name in ["PIP_INDEX_URL", "UV_INDEX_URL", "UV_DEFAULT_INDEX"] {
            if value(name).is_some_and(|v| !is_pypi(&v)) {
                return Err(skips("the package source in ", name));
            }
        }
        for name in ["PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "UV_EXTRA_INDEX_URL", "UV_INDEX", "UV_FIND_LINKS", "UV_TORCH_BACKEND", "UV_CONFIG_FILE"] {
            if value(name).is_some() {
                return Err(skips("the setting ", name));
            }
        }
        for name in ["PIP_REQUIREMENT", "PIP_CONSTRAINT", "PIP_BUILD_CONSTRAINT", "UV_CONSTRAINT", "UV_OVERRIDE", "UV_BUILD_CONSTRAINT"] {
            for file in value(name).iter().flat_map(|v| v.split_whitespace()) {
                self.requirements(file, Path::new(""), 0)?;
            }
        }
        Ok(())
    }

    fn pip_settings(&self) -> Result<(), String> {
        let list = Command::new(&self.program).args(&self.before).args(["config", "list"]).output()
            .map_err(|e| format!("couldn't start {}: {e}", self.program))?;
        if !list.status.success() {
            return Err("not started, because pip couldn't read its own settings. See: pip config list".into());
        }
        for line in String::from_utf8_lossy(&list.stdout).lines() {
            let Some((key, value)) = line.split_once('=') else { continue };
            let value = value.trim().trim_matches(['\'', '"']);
            match key.rsplit('.').next().unwrap_or_default() {
                "index-url" if is_pypi(value) || value == address() => {}
                "index-url" | "extra-index-url" | "find-links" => {
                    return Err(skips(&format!("{value} "), "in your pip settings"));
                }
                "proxy" => return Err("not started, because pip's own proxy setting gets in the way. Use HTTPS_PROXY instead".into()),
                "requirement" | "constraint" | "build-constraint" => {
                    for file in value.split("\\n").flat_map(str::split_whitespace) {
                        self.requirements(file, Path::new(""), 0)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    // these settings are switched off while it runs, so say so instead of quietly using PyPI
    fn uv_settings(&self) -> Result<(), String> {
        let mut files = uv_files();
        let here = std::env::current_dir().map_err(|e| e.to_string())?;
        for folder in here.ancestors() {
            files.push(folder.join("uv.toml"));
            files.push(folder.join("pyproject.toml"));
        }
        for file in files {
            let Some(text) = std::fs::read(&file).ok().and_then(|b| decode(&b)) else { continue };
            let text = if file.ends_with("pyproject.toml") { uv_part(&text) } else { text };
            if let Some(line) = names_source(&text) {
                return Err(skips(&format!("'{line}' "), &format!("in {}", file.display())));
            }
        }
        Ok(())
    }

    fn words(&self, words: &[String], folder: &Path, place: &str, depth: u8) -> Result<(), String> {
        let mut skip = false;
        for (i, word) in words.iter().enumerate() {
            if std::mem::take(&mut skip) {
                continue;
            }
            let next = || words.get(i + 1).cloned().unwrap_or_default();
            if let Some(long) = word.strip_prefix("--") {
                let (flag, value) = word.split_once('=').map_or((word.as_str(), None), |(f, v)| (f, Some(v.to_string())));
                // pip accepts shortened options
                let means = |option: &&str| flag.len() >= 4 && option.starts_with(flag);
                if flag == "--proxy" {
                    skip = value.is_none();
                } else if SKIPPING_OPTIONS.iter().any(means) {
                    let value = value.unwrap_or_else(|| if means(&"--isolated") { String::new() } else { next() });
                    return Err(skips(format!("'{flag} {value}").trim(), &format!("'{place}")));
                } else if FILE_OPTIONS.iter().any(means) {
                    self.requirements(&value.unwrap_or_else(next), folder, depth)?;
                } else if flag == "--group" || flag == "--only-group" {
                    let value = value.unwrap_or_else(next);
                    let file = value.rsplit_once(':').map_or("pyproject.toml", |(file, _)| file);
                    self.project_file(Path::new(file))?;
                } else if long.contains("://") {
                    return Err(skips(&format!("'{word}'"), place));
                } else if let Some(value) = value {
                    self.local_project(&value)?;
                }
                continue;
            }
            if let Some(short) = word.strip_prefix('-') {
                for (at, letter) in short.char_indices() {
                    let rest = short[at + letter.len_utf8()..].trim_start_matches('=');
                    match letter {
                        'i' | 'f' => {
                            let value = if rest.is_empty() { next() } else { rest.to_string() };
                            return Err(skips(&format!("'-{letter} {value}'"), place));
                        }
                        'r' | 'c' | 'b' => {
                            self.requirements(&if rest.is_empty() { next() } else { rest.to_string() }, folder, depth)?;
                            break;
                        }
                        'e' if !rest.is_empty() => {
                            self.local_project(rest)?;
                            break;
                        }
                        'e' | 'd' | 't' | 'w' | 'C' | 'p' | 'P' | 'o' => break,
                        _ => {}
                    }
                }
            }
            if word.contains("://") || word.contains("${") {
                return Err(skips(&format!("'{word}'"), place));
            }
            self.local_project(word)?;
        }
        Ok(())
    }

    fn requirements(&self, file: &str, folder: &Path, depth: u8) -> Result<(), String> {
        let file = file.trim_matches(['\'', '"']);
        if file.contains("://") {
            return Err(skips(&format!("'{file}'"), ""));
        }
        let path = folder.join(file);
        let shown = path.display();
        let text = std::fs::read(&path).ok().and_then(|b| decode(&b));
        let text = text.filter(|_| depth < 10).ok_or_else(|| format!("not started, because it couldn't read {shown} to check it"))?;
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        if name.starts_with("pylock") {
            return Err(skips(&format!("the web links in {shown}"), ""));
        }
        if name.ends_with(".toml") {
            return self.project_file(&path);
        }
        if ["setup.py", "setup.cfg"].contains(&name) {
            return Ok(());
        }
        let place = format!(" in {shown}");
        for line in text.replace("\\\n", "").lines() {
            let line = if line.trim_start().starts_with('#') { "" } else { line.split(" #").next().unwrap_or_default() };
            let words: Vec<String> = line.split_whitespace().map(|w| w.trim_matches(['\'', '"']).to_string()).collect();
            self.words(&words, path.parent().unwrap_or(Path::new("")), &place, depth + 1)?;
        }
        Ok(())
    }

    fn local_project(&self, word: &str) -> Result<(), String> {
        let folder = word.trim_start_matches("file:").split('[').next().unwrap_or_default();
        let file = Path::new(folder).join("pyproject.toml");
        if folder.is_empty() || !file.is_file() { Ok(()) } else { self.project_file(&file) }
    }

    fn project_file(&self, file: &Path) -> Result<(), String> {
        let Some(text) = std::fs::read(file).ok().and_then(|b| decode(&b)) else { return Ok(()) };
        if let Some(link) = web_links(&text).first() {
            return Err(skips(link, &format!(" in {}", file.display())));
        }
        if self.uv && uv_part(&text).contains("sources") {
            return Err(skips("tool.uv.sources", &format!(" in {}", file.display())));
        }
        Ok(())
    }
}

// a setting that names a package source other than PyPI or pipsure
pub fn names_source(text: &str) -> Option<&str> {
    text.lines().map(|l| l.trim_start_matches('\u{feff}').trim()).filter(|l| !l.starts_with(['#', ';'])).find(|l| {
        let line = l.replace('_', "-");
        let value = line.split_once('=').map_or("", |(_, v)| v.trim().trim_matches(['"', '\'']));
        (line.contains("index") || line.contains("find-links")) && !line.contains("index-strategy") && value != address()
    })
}

fn uv_part(text: &str) -> String {
    let mut inside = false;
    text.lines().filter(|l| {
        let l = l.trim();
        if l.starts_with('[') {
            inside = l.trim_start_matches('[').trim_start().starts_with("tool.uv");
        }
        inside || l.starts_with("tool.uv")
    }).map(|l| format!("{l}\n")).collect()
}

// None when it isn't text
fn decode(bytes: &[u8]) -> Option<String> {
    let wide = |order: fn([u8; 2]) -> u16| {
        String::from_utf16_lossy(&bytes[2..].as_chunks::<2>().0.iter().map(|b| order(*b)).collect::<Vec<_>>())
    };
    let text = match bytes {
        [0xFF, 0xFE, ..] => wide(u16::from_le_bytes),
        [0xFE, 0xFF, ..] => wide(u16::from_be_bytes),
        _ => String::from_utf8_lossy(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes)).into_owned(),
    };
    (!text.contains('\0')).then(|| text.replace("\r\n", "\n").replace('\r', "\n"))
}

pub fn pip_config_names() -> Option<PathBuf> {
    std::env::var_os("PIP_CONFIG_FILE").filter(|v| !v.is_empty()).map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(line: &str) -> Result<Tool, String> {
        Tool::new(&line.split(' ').map(str::to_string).collect::<Vec<_>>())
    }

    fn fine(line: &str) -> bool {
        tool(line).is_ok_and(|t| t.words(&t.rest, Path::new(""), "", 0).is_ok())
    }

    #[test]
    fn knows_which_commands_it_can_guard() {
        for line in [
            "pip install x", "pip3.12 install x", "python -m pip install x", "py -3.12 -m pip install x", "uv pip install x==1",
            "pip install -U x", "pip --proxy http://a.invalid:80 install x", "pip install --require-hashes x", "pip install --report r x",
        ] {
            assert!(fine(line), "{line}");
        }
        for line in [
            "uv add x", "npm install x", "python x.py", "python x.py -m pip install y", "flask", "pip install -i https://a.invalid x",
            "pip install -Ui https://a.invalid x", "pip install --extra-index-url=x y", "pip install --ext x y", "pip install --isolated x",
            "pip install git+https://a.invalid/x", "pip install x@https://a.invalid/x.whl", "uv pip install --config-file a.toml x",
            "pip install -r missing.txt",
        ] {
            assert!(!fine(line), "{line}");
        }
    }

    #[test]
    fn reads_requirements_files_like_pip_does() {
        let folder = std::env::temp_dir().join(format!("pipsure-test-{}", std::process::id()));
        std::fs::create_dir_all(folder.join("reqs")).unwrap();
        let write = |name: &str, bytes: &[u8]| std::fs::write(folder.join(name), bytes).unwrap();
        let check = |name: &str| tool(&format!("pip install -Ur {}", folder.join(name).display())).unwrap();
        let ok = |name: &str| { let t = check(name); t.words(&t.rest, Path::new(""), "", 0).is_ok() };
        let wide: Vec<u8> = "\u{feff}--index-url https://a.invalid".encode_utf16().flat_map(u16::to_le_bytes).collect();
        write("reqs/base.txt", b"--extra-index-url https://a.invalid\nx");
        write("reqs/dev.txt", b"-r base.txt\n");
        write("reqs/good.txt", b"# see https://a.invalid\nx==1 # note\n-c more.txt\n");
        write("reqs/more.txt", b"\xef\xbb\xbfy>=2 --hash=sha256:00\n");
        write("reqs/wide.txt", &wide);
        write("reqs/split.txt", b"--index\\\n-url https://a.invalid\n");
        write("pyproject.toml", b"[build-system]\nrequires = [\"a @ https://a.invalid/a.whl\"]");
        assert!(ok("reqs/good.txt"));
        for bad in ["reqs/base.txt", "reqs/dev.txt", "reqs/wide.txt", "reqs/split.txt", "pyproject.toml"] {
            assert!(!ok(bad), "{bad}");
        }
        assert!(!fine(&format!("pip install {}", folder.display())));
        assert!(!fine(&format!("pip install -e{}[dev]", folder.display())));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn notices_other_package_sources() {
        for text in ["[global]\nextra-index-url = https://a", "[install]\nfind_links = /a", "[[index]]\nurl = \"https://a\""] {
            assert!(names_source(text).is_some(), "{text}");
        }
        assert!(names_source(&format!("[global]\n# index-url = x\nproxy = a\nindex-url = {}", address())).is_none());
        assert_eq!(uv_part("[project]\nindex = 1\n[tool.uv]\na = 1\n[tool.x]\nindex = 2\n"), "[tool.uv]\na = 1\n");
    }
}
