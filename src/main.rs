#![forbid(unsafe_code)]

mod always;
mod check;
mod compare;
mod facts;
mod guard;
mod hidden;
mod lexer;
mod package;
mod pypi;
mod release;
mod server;
mod sources;
mod version;

use check::both;
use compare::{Level, Report};
use package::Summary;
use std::io::Write;
use std::process::ExitCode;
use std::time::Instant;

const HELP: &str = "\
pipsure - checks what changed in a Python package before you install it

ALWAYS ON
  pipsure on                          check every pip and uv pip install from now on
  pipsure off                         stop, and put your settings back
  pipsure status                      is it on, and has it found anything?

ONE INSTALL
  pipsure run pip install <package>   check everything pip downloads
  pipsure run uv pip install <package>
  pipsure run --block pip install <package>   also stop anything risky, this time only

WARN OR STOP
  pipsure block on                    stop risky packages from being installed
  pipsure block off                   only warn about them (this is how it starts)
  pipsure flagged                     show the packages it warned about or stopped
  pipsure allow <package> <version>   you trust this one, so don't warn about it or stop it

COMPARE VERSIONS
  pipsure check <package>             latest version against the one before it
  pipsure check <package> <new>       a version against the one before it
  pipsure check <package> <old> <new> any two versions
  pipsure check --files <old> <new>   two .whl or .tar.gz files you already have (no internet)
  A package with no earlier version, or a single file, is checked by itself.

OPTIONS FOR CHECK
  --json         output for scripts and AI agents
  --max-mb <n>   largest single file to download (default 1000)
  --no-cache     don't read or save results

  --help, --version

EXIT CODES FOR CHECK
  0  nothing suspicious found
  1  look closer
  2  dangerous-looking change
  3  not checked, something went wrong

Checking never installs or runs the package.";

struct Args {
    words: Vec<String>,
    files: bool,
    no_cache: bool,
    max_mb: u64,
}

struct Outcome {
    title: String,
    compared: [String; 2],
    report: Report,
    downloaded: u64,
}

fn main() -> ExitCode {
    let mut raw: Vec<String> = std::env::args().skip(1).collect();
    let command = raw.first().cloned().unwrap_or_default();
    if ["on", "off", "status", "block", "flagged", "allow", "run"].contains(&command.as_str()) {
        // everything after "run" belongs to pip
        let asks = if command == "run" { &raw[1..raw.len().min(2)] } else { &raw[1..] };
        if asks.iter().any(|a| a == "--help" || a == "-h") {
            print(HELP);
            return ExitCode::SUCCESS;
        }
        if raw.len() > 1 && !["run", "allow", "block"].contains(&command.as_str()) {
            let _ = writeln!(std::io::stderr(), "pipsure: '{command}' doesn't take anything after it. To check a package called {command}, use: pipsure check {command}");
            return ExitCode::from(3);
        }
    }
    let result = match raw.first().map(String::as_str) {
        Some("run") => Some(guard::run(&raw[1..])),
        Some("on") => Some(always::on()),
        Some("off") => Some(always::off()),
        Some("status") => Some(always::status()),
        Some("service") => Some(always::run_service(&raw[1..])),
        Some("block") => Some(always::block(&raw[1..])),
        Some("flagged") => Some(guard::flagged()),
        Some("allow") => Some(guard::allow(&raw[1..])),
        _ => None,
    };
    if let Some(result) = result {
        return result.unwrap_or_else(|message| {
            let _ = writeln!(std::io::stderr(), "pipsure: {}", clean(&message));
            ExitCode::from(3)
        });
    }
    if raw.first().is_some_and(|a| a == "check") {
        raw.remove(0);
    }
    if raw.is_empty() || raw.iter().any(|a| a == "--help" || a == "-h") {
        print(HELP);
        return ExitCode::from(if raw.is_empty() { 3 } else { 0 });
    }
    if raw.iter().any(|a| a == "--version" || a == "-V") {
        print(concat!("pipsure ", env!("CARGO_PKG_VERSION")));
        return ExitCode::SUCCESS;
    }
    let started = Instant::now();
    let json = raw.iter().any(|a| a == "--json");
    match parse(raw).and_then(|args| run(&args)) {
        Ok(outcome) => {
            if json {
                show_json(&outcome);
            } else {
                show(&outcome, started.elapsed().as_secs_f64());
            }
            ExitCode::from(outcome.report.worst() as u8)
        }
        Err(message) => {
            let message = clean(&message);
            if json {
                print(&serde_json::json!({ "status": "not_checked", "error": message }).to_string());
            } else {
                let _ = writeln!(std::io::stderr(), "Couldn't check: {message}");
            }
            ExitCode::from(3)
        }
    }
}

fn parse(raw: Vec<String>) -> Result<Args, String> {
    let mut args = Args { words: Vec::new(), files: false, no_cache: false, max_mb: 1000 };
    let mut raw = raw.into_iter();
    while let Some(a) = raw.next() {
        match a.as_str() {
            "--files" => args.files = true,
            "--json" => {}
            "--no-cache" => args.no_cache = true,
            "--max-mb" => {
                let n = raw.next().and_then(|n| n.parse().ok()).filter(|n| (1..=4096).contains(n));
                args.max_mb = n.ok_or("--max-mb needs a number from 1 to 4096")?;
            }
            _ if a.starts_with('-') => return Err(format!("unknown option {a} (try --help)")),
            _ => match a.split_once("==").filter(|_| !args.files) {
                Some((name, version)) => args.words.extend([name.to_string(), version.to_string()]),
                None => args.words.push(a),
            },
        }
    }
    Ok(args)
}

fn run(args: &Args) -> Result<Outcome, String> {
    let words: Vec<&str> = args.words.iter().map(String::as_str).collect();
    if args.files {
        let read = |path: &str| -> Result<Summary, String> {
            let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
            package::summarize(path, &bytes)
        };
        if let [only] = words[..] {
            let report = compare::alone(&read(only)?);
            return Ok(Outcome { title: only.to_string(), compared: [String::new(), only.to_string()], report, downloaded: 0 });
        }
        let [old, new] = words[..] else { return Err("--files needs one or two files".into()) };
        let (a, b) = both(|| read(old), || read(new))?;
        if a.is_sdist != b.is_sdist {
            return Err("compare two .whl files or two .tar.gz files, not one of each".into());
        }
        return Ok(Outcome {
            title: format!("{old} -> {new}"),
            compared: [old.to_string(), new.to_string()],
            report: compare::compare(&a, &b),
            downloaded: 0,
        });
    }

    let (name, old, new) = match words[..] {
        [name] => (name, None, None),
        [name, new] => (name, None, Some(new)),
        [name, old, new] => (name, Some(old), Some(new)),
        _ => return Err("expected a package name and up to two versions (try --help)".into()),
    };
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
        return Err(format!("'{name}' isn't a valid package name"));
    }
    let name = pypi::normalize_name(name);
    let client = pypi::Client::new(args.max_mb << 20, !args.no_cache);
    let project = client.project(&name).map_err(|e| format!("{name}: {e}"))?;
    if project.status == "quarantined" {
        let report = Report { findings: vec![release::quarantined(&name)], ..Report::default() };
        return Ok(Outcome { title: name, compared: Default::default(), report, downloaded: client.downloaded() });
    }
    if let Some((version, file)) = project.pick_only(new).filter(|_| old.is_none()) {
        let (report, _) = check::inspect_alone(&client, &project, &file)?;
        return Ok(Outcome {
            title: format!("{name} {version}, checked by itself because there's no earlier version ({})", file.filename),
            compared: [String::new(), file.filename],
            report,
            downloaded: client.downloaded(),
        });
    }
    let (old, new) = project.pick(old, new).map_err(|e| format!("{name}: {e}"))?;
    let (old_file, new_file) = pypi::matching_pair(&old, &new)?;
    let (report, _) = check::inspect(&client, &project, &old_file, &new_file)?;
    Ok(Outcome {
        title: format!("{name} {} -> {}", old.version, new.version),
        compared: [old_file.filename, new_file.filename],
        report,
        downloaded: client.downloaded(),
    })
}

fn show_json(o: &Outcome) {
    let status = match o.report.worst() {
        Level::Info => "nothing_suspicious_found",
        Level::Warning => "look_closer",
        Level::Danger => "danger",
    };
    let json = serde_json::json!({
        "status": status,
        "title": o.title,
        "compared": o.compared,
        "report": o.report,
        "downloaded_bytes": o.downloaded,
    });
    print(&json.to_string());
}

fn show(o: &Outcome, seconds: f64) {
    let mut out = format!("{}\n", clean(&o.title));
    for (level, heading) in [
        (Level::Danger, "DANGER"),
        (Level::Warning, "LOOK CLOSER"),
        (Level::Info, "ALSO CHANGED"),
    ] {
        let findings: Vec<_> = o.report.findings.iter().filter(|f| f.level == level).collect();
        if findings.is_empty() {
            continue;
        }
        out += &format!("\n{heading}\n");
        for f in findings {
            out += &format!("  - {}\n", shorten(&clean(&f.message), 400));
            for place in f.places.iter().take(3) {
                out += &format!("      {}\n", clean(place));
            }
            if f.places.len() > 3 {
                out += &format!("      ...and {} more\n", f.places.len() - 3);
            }
        }
    }
    out += match (o.report.worst(), o.compared[0].is_empty()) {
        (Level::Info, _) => "\nNothing suspicious found. That isn't a guarantee it's safe.\n",
        (Level::Warning, _) => "\nWorth a look before you install it.\n",
        (Level::Danger, false) => "\nDon't install this until you know why it changed.\n",
        (Level::Danger, true) => "\nDon't install this unless you know what it is.\n",
    };
    let downloaded = match o.downloaded {
        0 => "nothing".to_string(),
        n if n < 100 << 10 => format!("{} KB", n.div_ceil(1024)),
        n => format!("{:.1} MB", n as f64 / 1_048_576.0),
    };
    out += &format!(
        "Files: {} changed, {} added, {} removed. Took {seconds:.2}s, downloaded {downloaded}.",
        o.report.files_changed, o.report.files_added, o.report.files_removed
    );
    print(&out);
}

fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.into();
    }
    text.chars().take(max).chain("...".chars()).collect()
}

// file names come from the package, so don't let them control the terminal
fn clean(text: &str) -> String {
    let hidden = |c| matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
    text.chars().map(|c| if c.is_control() || hidden(c) { '?' } else { c }).collect()
}

fn print(text: &str) {
    let _ = writeln!(std::io::stdout(), "{text}");
}
