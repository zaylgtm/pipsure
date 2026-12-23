use crate::facts::{analyze, Fact, Kind};
use crate::lexer::{lex, Tok};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::io::{Cursor, Read};
use std::sync::{Mutex, PoisonError};

const MAX_UNPACKED: u64 = 4 << 30;
const MAX_TEXT: usize = 10 << 20;
const MAX_ALL_TEXT: usize = 200 << 20;
const BIG_TEXT: usize = 512 << 10;
// archives and saved objects inside a package, each and all together
const MAX_DATA: usize = 32 << 20;
const MAX_ALL_DATA: usize = 64 << 20;

// big files use a lot of memory, so only one is read at a time
static ONE_BIG_FILE: Mutex<()> = Mutex::new(());

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Summary {
    pub is_sdist: bool,
    #[serde(default)]
    pub name: String,
    pub files: BTreeMap<String, FileSummary>,
    pub requires: Vec<String>,
    #[serde(default)]
    pub links: Vec<String>,
    // what it adds to your terminal
    #[serde(default)]
    pub commands: Vec<String>,
    pub ambiguous: bool,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct FileSummary {
    pub hash: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub facts: Vec<Fact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub startup_lines: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unread: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disguised: bool,
    // folders a .pth file adds to where Python looks for code
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    // a compiled program, whatever its name says
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub program: bool,
}

// the line breaks Python itself uses
const LINE_BREAKS: [char; 9] = ['\n', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}'];
const UNPACKS_DIFFERENTLY: &str = "damaged archive: pip would unpack it differently from what can be read here";

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn summarize(filename: &str, bytes: &[u8]) -> Result<Summary, String> {
    let mut reader = Reader { budget: MAX_UNPACKED, summary: Summary::default(), texts: Vec::new(), kept: 0, pickles: 0, inside: Vec::new(), unpacked: 0, links: Vec::new() };
    if filename.ends_with(".whl") {
        reader.wheel(bytes)?;
    } else if filename.ends_with(".tar.gz") || filename.ends_with(".tgz") {
        reader.sdist(bytes)?;
    } else {
        return Err(format!("{filename}: only .whl and .tar.gz files are supported"));
    }
    if reader.summary.files.is_empty() {
        return Err(format!("{filename}: the archive is empty"));
    }
    Ok(reader.finish())
}

struct Reader {
    budget: u64,
    summary: Summary,
    texts: Vec<(String, Vec<u8>)>,
    kept: usize,
    pickles: usize,
    // files found in archives: the archive, the name in it, and the contents
    inside: Vec<(String, String, Vec<u8>)>,
    unpacked: usize,
    links: Vec<(String, String)>,
}

impl Reader {
    fn wheel(&mut self, bytes: &[u8]) -> Result<(), String> {
        check_end(bytes)?;
        let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|e| format!("damaged wheel: {e}"))?;
        // the zip crate hides duplicate names, so check the declared count
        let declared = bytes.windows(4).rposition(|w| w == b"PK\x05\x06")
            .and_then(|at| bytes.get(at + 10..at + 12))
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
        self.summary.ambiguous = declared.is_some_and(|n| n != 0xFFFF && n != zip.len());
        for i in 0..zip.len() {
            let mut file = zip.by_index(i).map_err(|e| format!("damaged wheel: {e}"))?;
            // older Pythons ignore this second name and install the file under its first one
            if file.extra_data_fields().any(|f| matches!(f, zip::ExtraField::UnicodePath(_))) {
                self.summary.ambiguous = true;
            }
            if !file.is_dir() {
                let path = tidy_path(&file.name().map_err(|e| format!("damaged wheel: {e}"))?, false)?;
                self.add(path, &mut file)?;
            }
        }
        Ok(())
    }

    fn sdist(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.summary.is_sdist = true;
        let mut tar = tar::Archive::new(flate2::read::MultiGzDecoder::new(bytes));
        let mut linked: HashSet<String> = HashSet::new();
        for entry in tar.entries().map_err(|e| format!("damaged archive: {e}"))? {
            let mut entry = entry.map_err(|e| format!("damaged archive: {e}"))?;
            // only what every tool reads the same way. Python's own reader follows a few rare headers that others don't
            use tar::EntryType as Type;
            let kind = entry.header().entry_type();
            match kind {
                Type::Regular | Type::Continuous | Type::Link | Type::Symlink => {}
                Type::Directory | Type::Fifo | Type::Char | Type::Block => continue,
                Type::XGlobalHeader => {
                    let mut notes = Vec::new();
                    entry.by_ref().take(64 << 10).read_to_end(&mut notes).map_err(|e| format!("damaged archive: {e}"))?;
                    if !only_comments(&notes) {
                        return Err(UNPACKS_DIFFERENTLY.into());
                    }
                    continue;
                }
                _ => return Err(UNPACKS_DIFFERENTLY.into()),
            }
            let renamed = entry.pax_extensions().ok().flatten()
                .is_some_and(|mut all| all.any(|one| one.is_ok_and(|one| one.key().is_ok_and(|key| key.starts_with("GNU.sparse.")))));
            let raw = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
            let path = tidy_path(&raw, true)?;
            // a file inside a linked folder really lands somewhere else
            if renamed || path.match_indices('/').any(|(at, _)| linked.contains(&path[..at])) {
                return Err(UNPACKS_DIFFERENTLY.into());
            }
            if kind.is_symlink() || kind.is_hard_link() {
                linked.insert(path.clone());
                let target = String::from_utf8_lossy(&entry.link_name_bytes().unwrap_or_default()).into_owned();
                let target = match raw.rsplit_once('/') {
                    _ if target.starts_with('/') => String::new(),
                    Some((folder, _)) if kind.is_symlink() => format!("{folder}/{target}"),
                    _ => target,
                };
                self.links.push((path, tidy_path(&target, true).unwrap_or_default()));
            } else {
                self.add(path, &mut entry)?;
            }
        }
        Ok(())
    }

    fn add(&mut self, path: String, source: &mut impl Read) -> Result<(), String> {
        let mut start = Vec::new();
        source.take(512).read_to_end(&mut start).map_err(|e| format!("couldn't unpack {path}: {e}"))?;
        // Windows drops these endings when it writes the file, so there it becomes another file
        let windows: String = path.split('/').map(|part| part.split(':').next().unwrap_or_default().trim_end_matches(['.', ' '])).collect::<Vec<_>>().join("/");
        let lower = windows.to_ascii_lowercase();
        let renamed = windows != path && (wanted(&windows) || [".pyc", ".pyd", ".dll", ".exe", ".so"].iter().any(|end| lower.ends_with(end)));
        let keep = keep_as_text(&path, &start, renamed);
        let archive = !keep_as_text(&path, &start, renamed) && (is_archive(&start) || named_archive(&path));
        let mut data = !keep && (archive || is_pickle(&path, &start));
        let mut hasher = Sha256::new();
        let mut text = Vec::new();
        let mut file = FileSummary::default();
        let mut buffer = [0u8; 32 * 1024];
        let mut source = start.as_slice().chain(source);
        loop {
            let n = source.read(&mut buffer).map_err(|e| format!("couldn't unpack {path}: {e}"))?;
            if n == 0 {
                break;
            }
            self.budget = self.budget.checked_sub(n as u64).ok_or("the package unpacks to more than 4 GB")?;
            hasher.update(&buffer[..n]);
            if keep && !file.unread {
                text.extend_from_slice(&buffer[..n]);
                file.unread = text.len() > MAX_TEXT;
            } else if data {
                text.extend_from_slice(&buffer[..n]);
                data = text.len() <= MAX_DATA && (archive || self.pickles + text.len() <= MAX_ALL_DATA);
                if !data {
                    text = Vec::new();
                    file.unread = true;
                }
            }
        }
        file.hash = hex(&hasher.finalize());
        file.program = is_program(&start);
        file.disguised = renamed || (file.program && claims_to_be_harmless(&path));
        if keep && !file.unread {
            self.kept += text.len();
            if self.kept > MAX_ALL_TEXT {
                return Err("it has too much code to check".into());
            }
            self.texts.push((path.clone(), text));
        } else if archive && data {
            file.unread = self.look_inside(&path, "", &text, 1).is_none();
        } else if data {
            self.pickles += text.len();
            self.texts.push((path.clone(), text));
        }
        if self.summary.files.insert(path, file).is_some() {
            self.summary.ambiguous = true;
        }
        Ok(())
    }

    // None if there's something in it that can't be read
    fn look_inside(&mut self, path: &str, folder: &str, bytes: &[u8], deeper: u8) -> Option<()> {
        // Python can't open a damaged one either
        let Ok(mut zip) = zip::ZipArchive::new(Cursor::new(bytes)) else { return Some(()) };
        let names: Vec<String> = (0..zip.len()).filter_map(|i| zip.name_for_index(i)?.ok().map(|n| n.into_owned())).collect();
        let sources: HashSet<&str> = names.iter().filter_map(|n| n.strip_suffix(".py")).collect();
        for (i, name) in names.iter().enumerate() {
            let lower = name.to_ascii_lowercase();
            // compiled copies normally sit next to the code they came from
            let alone = lower.ends_with(".pyc") && {
                let plain = name.replace("__pycache__/", "");
                let (folder, file) = plain.rsplit_once('/').map_or(("", plain.as_str()), |(folder, file)| (folder, file));
                let stem = file.split('.').next().unwrap_or_default();
                !sources.contains(if folder.is_empty() { stem.to_string() } else { format!("{folder}/{stem}") }.as_str())
            };
            if !(lower.ends_with(".py") || alone || is_pickle(name, &[]) || named_archive(name)) {
                continue;
            }
            let room = MAX_TEXT.min(MAX_ALL_DATA.saturating_sub(self.unpacked));
            let mut inner = Vec::new();
            zip.by_index(i).ok()?.take(room as u64 + 1).read_to_end(&mut inner).ok()?;
            if inner.len() > room {
                return None;
            }
            self.unpacked += inner.len();
            let name = format!("{folder}{name}");
            if !named_archive(&name) {
                self.inside.push((path.to_string(), name, inner));
            } else if deeper > 0 {
                self.look_inside(path, &format!("{name}!/"), &inner, deeper - 1)?;
            } else {
                return None;
            }
        }
        Some(())
    }

    // every real file is already listed here, so nothing in an archive can take the place of one
    fn name_inner_files(&mut self) {
        for (archive, name, bytes) in std::mem::take(&mut self.inside) {
            let mut path = format!("{}!/{name}", without_version(&archive));
            if self.summary.files.contains_key(&path) {
                path = format!("{archive}!/{name}");
            }
            while self.summary.files.contains_key(&path) {
                path = path.replacen("!/", "!!/", 1);
            }
            self.summary.files.insert(path.clone(), FileSummary { hash: hex(&Sha256::digest(&bytes)), ..FileSummary::default() });
            if !path.ends_with(".pyc") {
                self.texts.push((path, bytes));
            }
        }
    }

    fn finish(mut self) -> Summary {
        self.name_inner_files();
        // biggest first, spread across cores
        self.texts.sort_by_key(|(_, text)| std::cmp::Reverse(text.len()));
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get()).min(4).min(self.texts.len().max(1));
        let texts = &self.texts;
        let results: Vec<(&str, Extracted)> = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..cores)
                .map(|core| {
                    scope.spawn(move || {
                        texts.iter().skip(core).step_by(cores)
                            .map(|(path, text)| {
                                let _turn = (text.len() > BIG_TEXT).then(|| ONE_BIG_FILE.lock().unwrap_or_else(PoisonError::into_inner));
                                (path.as_str(), extract(path, text))
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            workers.into_iter().flat_map(|w| w.join().expect("analysis thread crashed")).collect()
        });
        for (path, extracted) in results {
            if let Some(file) = self.summary.files.get_mut(path) {
                file.facts = extracted.facts;
                file.startup_lines = extracted.startup_lines;
                file.paths = extracted.paths;
            }
            self.summary.requires.extend(extracted.requires);
            self.summary.links.extend(extracted.links);
            self.summary.commands.extend(extracted.commands);
            if let Some(name) = extracted.name {
                self.summary.name = name;
            }
        }
        for (path, target) in std::mem::take(&mut self.links) {
            let real = self.summary.files.get(&target).filter(|_| wanted(&target) || !wanted(&path)).cloned();
            let file = real.unwrap_or_else(|| FileSummary {
                hash: format!("link to {target}"),
                disguised: wanted(&path),
                ..FileSummary::default()
            });
            self.summary.ambiguous |= self.summary.files.insert(path, file).is_some();
        }
        let scripts: Vec<String> = self.summary.files.keys().filter_map(|p| p.strip_prefix("data/scripts/")).map(str::to_string).collect();
        self.summary.commands.extend(scripts);
        self.summary.commands.sort();
        self.summary.commands.dedup();
        self.summary.links.sort();
        self.summary.links.dedup();
        self.summary.requires.sort();
        self.summary.requires.dedup();
        self.summary
    }
}

#[derive(Default)]
struct Extracted {
    facts: Vec<Fact>,
    startup_lines: Vec<String>,
    requires: Vec<String>,
    links: Vec<String>,
    commands: Vec<String>,
    paths: Vec<String>,
    name: Option<String>,
}

fn extract(path: &str, bytes: &[u8]) -> Extracted {
    let mut out = Extracted::default();
    if !path.ends_with(".py") {
        if runs_when_loaded(bytes) {
            out.facts.push(runs_commands(bytes));
        }
        if !wanted(path) && !is_python_script(bytes) && is_pickle(path, bytes) {
            return out;
        }
    }
    let (text, encoding) = decode(bytes);
    if path.ends_with(".pth") || path.ends_with(".start") {
        let lines = text.split(LINE_BREAKS).map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'));
        // in a .pth file a line is either code to run or a folder to look for code in
        let (code, folders): (Vec<&str>, Vec<&str>) = lines.partition(|l| path.ends_with(".start") || l.starts_with("import ") || l.starts_with("import\t"));
        out.startup_lines = code.into_iter().map(str::to_string).collect();
        out.paths = folders.into_iter().map(str::to_string).collect();
        out.facts.extend(analyze(&out.startup_lines.join("\n")));
    } else if is_metadata(path) {
        let headers = text.split("\n\n").next().unwrap_or_default().replace("\n ", " ").replace("\n\t", " ");
        let header = |wanted: &str| {
            let values = headers.lines().filter_map(|l| l.split_once(':')).filter(move |(name, _)| name.eq_ignore_ascii_case(wanted));
            values.map(|(_, value)| value.trim()).collect::<Vec<_>>()
        };
        out.name = header("name").first().map(|name| crate::pypi::normalize_name(name));
        let all = header("requires-dist");
        out.links = web_links(&all.join("\n"));
        let requires: Vec<&str> = all.into_iter().filter(|l| !is_optional(l)).collect();
        out.requires = requires.iter()
            .map(|l| {
                let end = l.find(|c: char| !(c.is_ascii_alphanumeric() || "-_.".contains(c))).unwrap_or(l.len());
                crate::pypi::normalize_name(&l[..end])
            })
            .collect();
    } else if is_build_settings(path) || is_command_list(path) {
        out.links = web_links(&text);
        out.commands = commands(path, &text);
    } else {
        out.facts.extend(analyze(&text));
        if path == "setup.py" {
            out.commands = setup_commands(&text);
        }
        if let Some(name) = encoding {
            out.facts.push(Fact { kind: Kind::HiddenText, detail: format!("an unusual text encoding ({name})"), line: 1 });
        }
    }
    out
}

// reads line breaks and encodings the way Python does
fn decode(bytes: &[u8]) -> (String, Option<String>) {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let text = String::from_utf8_lossy(bytes).replace("\r\n", "\n").replace('\r', "\n");
    let named = text.lines().take(2).filter(|l| l.trim_start().starts_with('#')).find_map(|l| {
        l.match_indices("coding").find_map(|(at, word)| {
            let name = l[at + word.len()..].strip_prefix([':', '='])?.trim_start();
            let end = name.find(|c: char| !(c.is_ascii_alphanumeric() || "-_.".contains(c))).unwrap_or(name.len());
            (end > 0).then(|| name[..end].to_ascii_lowercase().replace('_', "-"))
        })
    });
    let one_byte = ["latin", "iso-8859", "iso8859", "cp125", "windows-125"];
    let plain = ["utf-8", "utf8", "ascii", "us-ascii"];
    // in these every byte is one character, and Python turns a few of them into plain letters in names
    if named.as_ref().is_some_and(|n| one_byte.iter().any(|p| n.starts_with(p))) {
        let text: String = bytes.iter().map(|b| char::from(*b)).collect();
        return (text.replace("\r\n", "\n").replace('\r', "\n"), None);
    }
    let odd = named.filter(|n| !plain.iter().any(|p| n.starts_with(p)));
    (text, odd)
}

// "name @ https://..." makes pip download from anywhere
pub fn web_links(text: &str) -> Vec<String> {
    let strings: Vec<String> = lex(text).into_iter().filter_map(|t| if let Tok::Str(s) = t.tok { Some(s) } else { None }).collect();
    let mut found = Vec::new();
    for line in text.lines().chain(strings.iter().flat_map(|s| s.lines())).map(str::trim).filter(|l| !l.starts_with('#')) {
        let mut done = 0;
        for (at, _) in line.match_indices("://") {
            if at < done {
                continue;
            }
            let scheme = line[..at].trim_end_matches(|c: char| c.is_ascii_alphanumeric() || "+-.".contains(c)).len();
            let Some(name) = line[..scheme].trim_end().strip_suffix('@') else { continue };
            if name.trim_end().ends_with(|c: char| c.is_ascii_alphanumeric() || c == ']') {
                let url = &line[scheme..];
                let end = url.find(|c: char| c.is_whitespace() || "\"',;".contains(c)).unwrap_or(url.len());
                found.push(url[..end].to_string());
                done = scheme + end;
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

fn commands(path: &str, text: &str) -> Vec<String> {
    let lists: &[&str] = match path {
        "pyproject.toml" => &["project.scripts", "project.gui-scripts", "tool.poetry.scripts"],
        "setup.cfg" => &["options.entry_points"],
        _ => &["console_scripts", "gui_scripts"],
    };
    let (mut inside, mut scripts) = (false, path != "setup.cfg");
    let mut found = Vec::new();
    for raw in text.split(LINE_BREAKS) {
        let line = raw.trim();
        if line.starts_with('[') {
            let heading = line.split('#').next().unwrap_or_default().trim();
            inside = lists.contains(&heading.trim_matches(['[', ']']).trim());
            continue;
        }
        let Some((mut name, value)) = line.split_once('=').filter(|_| inside && !line.starts_with('#')) else { continue };
        // setup.cfg lists every kind of plugin here, each kind under its own unindented name
        if path == "setup.cfg" && !raw.starts_with([' ', '\t']) {
            scripts = ["console_scripts", "gui_scripts"].contains(&name.trim());
            let Some((first, _)) = value.split_once('=') else { continue };
            name = first;
        }
        if scripts {
            found.push(name.trim().trim_matches(['"', '\'']).to_string());
        }
    }
    found
}

// what git writes into an archive, and nothing else
fn only_comments(mut records: &[u8]) -> bool {
    while !records.is_empty() {
        let length = records.iter().position(|b| *b == b' ').and_then(|space| {
            let length: usize = std::str::from_utf8(&records[..space]).ok()?.parse().ok()?;
            (length > space && length <= records.len() && records[space + 1..length].starts_with(b"comment=")).then_some(length)
        });
        let Some(length) = length else { return false };
        records = &records[length..];
    }
    true
}

// 'git = package:main' somewhere in setup.py
fn setup_commands(text: &str) -> Vec<String> {
    let strings = lex(text).into_iter().filter_map(|t| if let Tok::Str(s) = t.tok { Some(s) } else { None });
    strings
        .filter_map(|s| s.split_once('=').map(|(name, target)| (name.trim().to_string(), target.trim().to_string())))
        .filter(|(name, target)| {
            let plain = |text: &str, also: &str| !text.is_empty() && text.chars().all(|c| c.is_ascii_alphanumeric() || also.contains(c));
            plain(name, "-_.") && plain(target, "_.:[], ")
        })
        .map(|(name, _)| name)
        .collect()
}

// only installed when someone asks for an extra. Anything unclear counts as always installed
fn is_optional(requirement: &str) -> bool {
    let Some((_, marker)) = requirement.split_once(';') else { return false };
    let is_word = |c: &char| c.is_ascii_alphanumeric() || *c == '_' || *c == '.';
    let is_sign = |c: char| "=!<>~".contains(c);
    let mut words: Vec<String> = Vec::new();
    let mut chars = marker.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\'' || c == '"' {
            let text: String = chars.by_ref().take_while(|next| *next != c).collect();
            words.push(format!("'{text}'"));
        } else if is_word(&c) {
            let mut word = c.to_ascii_lowercase().to_string();
            while let Some(next) = chars.next_if(is_word) {
                word.push(next.to_ascii_lowercase());
            }
            words.push(word);
        } else if is_sign(c) {
            let mut sign = c.to_string();
            while let Some(next) = chars.next_if(|n| is_sign(*n)) {
                sign.push(next);
            }
            words.push(sign);
        }
    }
    let named = |text: &String| text.starts_with('\'') && text.len() > 2;
    let needs_extra = |part: &[String]| match part {
        [a, sign, b] => sign == "==" && ((a == "extra" && named(b)) || (b == "extra" && named(a))),
        _ => false,
    };
    !words.is_empty() && words.split(|w| w == "or").all(|branch| branch.split(|w| w == "and").any(needs_extra))
}

// pip and other tools must see the same list of files, so refuse wheels with anything after or between the lists
fn check_end(bytes: &[u8]) -> Result<(), String> {
    let number = |at: usize, size: usize| -> Option<u64> {
        Some(bytes.get(at..at + size)?.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b)))
    };
    let consistent = || {
        let end = bytes.windows(4).rposition(|w| w == b"PK\x05\x06")?;
        if end + 22 + number(end + 20, 2)? as usize != bytes.len() {
            return None;
        }
        let long = end.checked_sub(76).filter(|at| bytes[*at..].starts_with(b"PK\x06\x06") && bytes[end - 20..].starts_with(b"PK\x06\x07"));
        let (list_end, size, offset) = match long {
            Some(at) => (at, number(at + 40, 8)?, number(at + 48, 8)?),
            None => (end, number(end + 12, 4)?, number(end + 16, 4)?),
        };
        (size.checked_add(offset)? == list_end as u64).then_some(())
    };
    consistent().ok_or_else(|| "damaged wheel: its list of files doesn't add up".into())
}

fn is_python_script(start: &[u8]) -> bool {
    let first = start.split(|b| *b == b'\n' || *b == b'\r').next().unwrap_or_default();
    first.starts_with(b"#!") && first.windows(6).any(|w| w == b"python")
}

// a zip, or a Python app, which is a zip after one line of text
fn is_archive(bytes: &[u8]) -> bool {
    let zip = b"PK\x03\x04";
    bytes.starts_with(zip) || (bytes.starts_with(b"#!") && bytes[..bytes.len().min(512)].windows(4).any(|w| w == zip))
}

fn named_archive(path: &str) -> bool {
    [".zip", ".whl", ".egg", ".pyz"].iter().any(|end| path.to_ascii_lowercase().ends_with(end))
}

fn keep_as_text(path: &str, start: &[u8], renamed: bool) -> bool {
    wanted(path) || renamed || (is_python_script(start) && !is_archive(start))
}

// Python's way of saving objects, also used for AI models
fn is_pickle(path: &str, start: &[u8]) -> bool {
    let named = [".pkl", ".pickle", ".joblib"].iter().any(|end| path.to_ascii_lowercase().ends_with(end));
    named || matches!(start, [0x80, 2..=5, ..])
}

const RUNNERS: [(&[&str], &[&str]); 5] = [
    (&["os", "posix", "nt"], &["system", "popen", "execv", "execve", "execl", "execvp", "spawnv", "spawnl", "startfile"]),
    (&["subprocess"], &["Popen", "run", "call", "check_call", "check_output", "getoutput", "getstatusoutput"]),
    (&["builtins", "__builtin__"], &["exec", "eval", "compile", "__import__"]),
    (&["runpy"], &["run_path", "run_module", "_run_code"]),
    (&["pty"], &["spawn"]),
];

// loading a pickle can call any function it names
fn runs_when_loaded(bytes: &[u8]) -> bool {
    if !matches!(bytes, [0x80, 2..=5, ..] | [b'c' | b'(' | b'i', ..]) {
        return false;
    }
    // the words that can end here, with where each one starts
    let word = |end: usize, words: &[&str]| {
        words.iter().find_map(|w| {
            let start = end.checked_sub(w.len()).filter(|s| bytes[*s..end] == *w.as_bytes())?;
            let short = start >= 2 && bytes[start - 2..start] == [0x8c, w.len() as u8];
            let long = start >= 5 && bytes[start - 5] == b'X' && bytes[start - 4..start] == (w.len() as u32).to_le_bytes();
            if short { Some(start - 2) } else { long.then(|| start - 5) }
        })
    };
    // each may be followed by a note to remember it
    let ends = |end: usize| {
        let note = |size: usize, codes: &[u8]| end.checked_sub(size).filter(|at| codes.contains(&bytes[*at]));
        [Some(end), note(1, &[0x94]), note(2, b"q"), note(5, b"r")].into_iter().flatten()
    };
    let remembered = |end: usize| (end >= 2 && bytes[end - 2] == b'h') || (end >= 5 && bytes[end - 5] == b'j');
    let mentions = |words: &[&str]| (0..=bytes.len()).any(|end| word(end, words).is_some());
    let mut known = [None; 5];
    for at in 0..bytes.len() {
        if bytes[at] == b'c' || bytes[at] == b'i' {
            let line = |from: usize, words: &[&str]| words.iter().find_map(|w| {
                let rest = bytes.get(from..)?.strip_prefix(w.as_bytes())?;
                rest.starts_with(b"\n").then_some(from + w.len() + 1)
            });
            if RUNNERS.iter().any(|(modules, functions)| line(at + 1, modules).is_some_and(|next| line(next, functions).is_some())) {
                return true;
            }
        }
        if bytes[at] != 0x93 {
            continue;
        }
        for (i, (modules, functions)) in RUNNERS.iter().enumerate() {
            let Some(function) = ends(at).find_map(|end| word(end, functions)) else { continue };
            let direct = ends(function).any(|end| word(end, modules).is_some());
            if direct || (ends(function).any(remembered) && *known[i].get_or_insert_with(|| mentions(modules))) {
                return true;
            }
        }
    }
    false
}

fn runs_commands(bytes: &[u8]) -> Fact {
    Fact { kind: Kind::Hidden, detail: format!("{}#{}", crate::hidden::PICKLE, &hex(&Sha256::digest(bytes))[..8]), line: 1 }
}

// lib/pip-25.1-py3-none-any.whl becomes lib/pip.whl, so it's compared with the older one
fn without_version(path: &str) -> String {
    let (folder, file) = path.rsplit_once('/').map_or(("", path), |(folder, file)| (folder, file));
    let end = file.rfind('.').unwrap_or(file.len());
    let digit = file[..end].match_indices('-').find(|(at, _)| file[at + 1..].starts_with(|c: char| c.is_ascii_digit()));
    let name = format!("{}{}", &file[..digit.map_or(end, |(at, _)| at)], &file[end..]);
    if folder.is_empty() { name } else { format!("{folder}/{name}") }
}

fn is_program(start: &[u8]) -> bool {
    (start.starts_with(b"MZ") && start.contains(&0))
        || [b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"].iter().any(|magic| start.starts_with(*magic))
}

fn claims_to_be_harmless(path: &str) -> bool {
    let extension = path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    [
        "py", "pyw", "pyi", "pth", "txt", "md", "rst", "json", "yaml", "yml", "toml", "cfg", "ini", "csv", "xml", "html",
        "css", "js", "png", "jpg", "jpeg", "gif", "svg", "ico", "wav", "mp3", "ttf", "woff", "pdf",
    ]
    .contains(&extension.as_str())
}

fn is_metadata(path: &str) -> bool {
    path == "dist-info/METADATA" || path == "PKG-INFO"
}

fn is_build_settings(path: &str) -> bool {
    path == "pyproject.toml" || path == "setup.cfg"
}

fn is_command_list(path: &str) -> bool {
    path == "dist-info/entry_points.txt" || path.ends_with(".egg-info/entry_points.txt")
}

fn wanted(path: &str) -> bool {
    let path_lower = path.to_ascii_lowercase();
    let read = [".py", ".pyw", ".pyx", ".pth", ".start"];
    is_metadata(path) || is_build_settings(path) || is_command_list(path) || read.iter().any(|ext| path_lower.ends_with(ext))
}

fn tidy_path(raw: &str, is_sdist: bool) -> Result<String, String> {
    if raw.contains(char::is_control) {
        return Err("a file name has hidden characters in it".into());
    }
    let raw = raw.replace('\\', "/");
    let mut parts = Vec::new();
    for part in raw.split('/').filter(|p| !p.is_empty() && *p != ".") {
        if part == ".." {
            parts.pop().ok_or("a file name points outside the package")?;
        } else {
            parts.push(part);
        }
    }
    Ok(match parts.split_first() {
        Some((_, rest)) if is_sdist && !rest.is_empty() => rest.join("/"),
        Some((top, rest)) if top.ends_with(".dist-info") => format!("dist-info/{}", rest.join("/")),
        Some((top, rest)) if top.ends_with(".data") => data_path(rest),
        _ => parts.join("/"),
    })
}

// pip puts .data/data files anywhere in the environment, so the well-known places count like the normal ones
fn data_path(rest: &[&str]) -> String {
    if let Some(inside) = rest.strip_prefix(&["data"]) {
        let is = |part: &&str, names: [&str; 2]| names.iter().any(|name| part.eq_ignore_ascii_case(name));
        if let Some(at) = inside.iter().position(|part| is(part, ["site-packages", "dist-packages"])) {
            return format!("data/purelib/{}", inside[at + 1..].join("/"));
        }
        if let [folder, name] = inside {
            if is(folder, ["bin", "scripts"]) {
                return format!("data/scripts/{name}");
            }
        }
    }
    format!("data/{}", rest.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn wheel(files: &[(&str, &str)]) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (path, text) in files {
            zip.start_file(*path, zip::write::SimpleFileOptions::default()).unwrap();
            zip.write_all(text.as_bytes()).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn reads_a_wheel() {
        let bytes = wheel(&[
            ("demo/__init__.py", "import socket"),
            ("demo.pth", "import demo\n# note\n../path"),
            ("demo-1.0.dist-info/METADATA", "Name: demo\nRequires-Dist: Some_Pkg[x]>=1\nRequires-Dist: opt; extra == 'a'\nRequires-Dist: sly; extra == 'a' or os_name != 'x'\n\nRequires-Dist: no"),
        ]);
        let s = summarize("demo-1.0-py3-none-any.whl", &bytes).unwrap();
        assert_eq!(s.files["demo/__init__.py"].facts.len(), 1);
        assert_eq!(s.files["demo.pth"].startup_lines, ["import demo"]);
        assert_eq!(s.requires, ["sly", "some-pkg"]);
        assert!(!s.ambiguous);
    }

    #[test]
    fn finds_the_commands_it_adds() {
        let bytes = wheel(&[
            ("d/__init__.py", ""),
            ("d-1.dist-info/entry_points.txt", "[console_scripts]\ngit = d:main\n\n[other]\nno = d:x\n"),
            ("d-1.data/scripts/pip.exe", "x"),
        ]);
        assert_eq!(summarize("d-1-py3-none-any.whl", &bytes).unwrap().commands, ["git", "pip.exe"]);
        assert_eq!(commands("pyproject.toml", "[project]\nname = 'd'\n[project.scripts] # all\n\"ssh\" = 'd:main'\n"), ["ssh"]);
        let cfg = "[options.entry_points]\nconsole_scripts =\n    curl = d:main\npytest11 =\n    docker = d.plugin\ngui_scripts = ssh = d:main\n";
        assert_eq!(commands("setup.cfg", cfg), ["curl", "ssh"]);
        assert_eq!(commands("entry_points.txt", "[zzz]\nfoo = bar\x0c[[console_scripts]]\x0cgit = d:main\n"), ["git"]);
        assert_eq!(setup_commands("setup(entry_points={'console_scripts': ['sudo=d:main', 'x = 1 + 2']})"), ["sudo"]);
    }

    #[test]
    fn follows_files_to_where_pip_puts_them() {
        let bytes = wheel(&[
            ("d-1.data/data/bin/git", "x"),
            ("d-1.data/data/Lib/Site-Packages/requests/__init__.py", ""),
            ("d-1.data/data/share/doc.txt", ""),
            ("d/core.py.", "import ssl"),
            ("d/notes.txt.", ""),
            ("d.pth", "import d\nd/_boot\n"),
            ("d/blob.dat", "\x7fELF\x02\x01\x01\x00"),
        ]);
        let s = summarize("d-1-py3-none-any.whl", &bytes).unwrap();
        assert_eq!(s.commands, ["git"]);
        assert!(s.files.contains_key("data/purelib/requests/__init__.py") && s.files.contains_key("data/data/share/doc.txt"));
        assert!(s.files["d/core.py."].disguised && !s.files["d/core.py."].facts.is_empty() && !s.files["d/notes.txt."].disguised);
        assert_eq!(s.files["d.pth"].paths, ["d/_boot"]);
        assert!(s.files["d/blob.dat"].program && !s.files["d/blob.dat"].disguised);
    }

    #[test]
    fn looks_inside_archives_and_saved_objects() {
        let archive = |code: &str| wheel(&[("x/__init__.py", code), ("x/notes.txt", "import ssl")]);
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (path, bytes) in [("d/__init__.py", b"".to_vec()), ("d/lib-1.2.zip", archive("import ssl")), ("d/lib-1.3.zip", archive("import os\nos.system('x')"))] {
            zip.start_file(path, zip::write::SimpleFileOptions::default()).unwrap();
            zip.write_all(&bytes).unwrap();
        }
        let s = summarize("d-1-py3-none-any.whl", &zip.finish().unwrap().into_inner()).unwrap();
        // the second one keeps its full name, so neither can hide the other
        let inner: Vec<_> = s.files.iter().filter(|(path, _)| path.contains("!/")).collect();
        assert!(inner.len() == 2 && inner.iter().all(|(_, file)| file.facts.len() == 1), "{inner:?}");
        assert!(!s.files.keys().any(|k| k.ends_with("notes.txt")));
        assert_eq!(without_version("a/pip-25.1-py3-none-any.whl"), "a/pip.whl");

        let facts = |path: &str, bytes: &[u8]| extract(path, bytes).facts.iter().filter(|f| f.kind == Kind::Hidden).count();
        assert_eq!(facts("m.pkl", b"cposix\nsystem\n(S'x'\ntR."), 1);
        assert_eq!(facts("m.bin", b"\x80\x04\x8c\x05posix\x94\x8c\x06system\x94\x93\x94."), 1);
        assert_eq!(facts("m.bin", b"\x80\x04\x8c\x05numpy\x94\x8c\x06system\x94\x93\x94."), 0);
        assert_eq!(facts("notes.txt", b"os\nsystem\n"), 0);
        // a module name used again through its number, and words that only happen to be in the same file
        assert_eq!(facts("m.bin", b"\x80\x04\x8c\x05posix\x94h\x00\x8c\x06system\x94\x93\x94."), 1);
        assert_eq!(facts("m.pkl", b"\x80\x04}(\x8c\x02os\x94\x8c\x06system\x94\x8c\x08datetime\x94\x8c\x04date\x94\x93\x94u."), 0);
        assert_eq!(facts("m.pkl", b"(lp0\nS'client\nsystem\n'\na."), 0);
    }

    fn package(files: &[(&str, Vec<u8>)]) -> Summary {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (path, bytes) in files {
            zip.start_file(*path, zip::write::SimpleFileOptions::default()).unwrap();
            zip.write_all(bytes).unwrap();
        }
        summarize("d-1-py3-none-any.whl", &zip.finish().unwrap().into_inner()).unwrap()
    }

    #[test]
    fn archives_cannot_hide_files_or_use_up_the_computer() {
        let bad = || wheel(&[("x.py", "import os\nos.system('x')")]);
        let good = |size: usize| wheel(&[("x.py", &format!("# {}\ny = 1", "a".repeat(size)))]);
        let caught = |s: &Summary| s.files.values().any(|f| f.facts.iter().any(|f| f.kind == Kind::Process));
        for size in [1, 3000] {
            assert!(caught(&package(&[("d/a-1.2.zip", bad()), ("d/a.zip", good(size))])));
            assert!(caught(&package(&[("d/a.zip", good(size)), ("d/a-1.2.zip", bad())])));
            assert!(caught(&package(&[("d/a.zip!/x.py", b"import os\nos.system('x')".to_vec()), ("d/a.zip", good(size))])));
        }
        // junk in front, one archive in another, and an app with a first line of text
        assert!(caught(&package(&[("d/a.zip", [b"x".to_vec(), bad()].concat())])));
        assert!(caught(&package(&[("d/app", [b"#!/usr/bin/python\n".to_vec(), bad()].concat())])));
        let mut outer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        outer.start_file("b.zip", zip::write::SimpleFileOptions::default()).unwrap();
        outer.write_all(&bad()).unwrap();
        assert!(caught(&package(&[("d/a.zip", outer.finish().unwrap().into_inner())])));
        assert!(package(&[("d/a.zip", wheel(&[("x.pyc", "1"), ("y.py", ""), ("__pycache__/y.cpython-313.pyc", "2")]))]).files.contains_key("d/a.zip!/x.pyc"));
        // too much to unpack is said, not skipped
        let huge = "x=1\n".repeat(9 << 18);
        let bombs: Vec<(String, Vec<u8>)> = (0..12).map(|n| (format!("d/{n}.zip"), wheel(&[("a.py", &huge)]))).collect();
        let bombs: Vec<(&str, Vec<u8>)> = bombs.iter().map(|(n, b)| (n.as_str(), b.clone())).collect();
        let s = package(&bombs);
        assert!(s.files.values().any(|f| f.unread) && s.files.keys().filter(|k| k.contains("!/")).count() <= 7);
        assert!(!package(&[("d/a.zip", b"PK\x03\x04".to_vec()), ("d/b.zip", bad()[..60].to_vec())]).files.values().any(|f| f.unread));
    }

    #[test]
    fn reads_other_encodings_like_python() {
        let facts = extract("a.py", b"# coding: latin-1\nimport \xbas\n\xbas.system('x')\n").facts;
        assert!(facts.iter().any(|f| f.kind == Kind::Process), "{facts:?}");
        assert!(extract("a.py", b"# coding: shift_jis\nx = 1\n").facts.iter().any(|f| f.kind == Kind::HiddenText));
    }

    #[test]
    fn knows_which_dependencies_are_optional() {
        for marker in ["extra == 'dev'", "python_version < '4' and extra == \"dev\"", "'dev' == extra", "extra == 'a' or extra == 'b'"] {
            assert!(is_optional(&format!("x; {marker}")), "{marker}");
        }
        for marker in ["extra == ''", "extra == 'a'or os_name != 'x'", "extra == 'a'\tor\tos_name != 'x'", "'' == extra", "extra != 'a'", ""] {
            assert!(!is_optional(&format!("x; {marker}")), "{marker}");
        }
        assert!(!is_optional("x"));
    }

    #[test]
    fn refuses_archives_that_pip_reads_differently() {
        let archive = |kind: u8, name: &str, text: &[u8]| {
            let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
            for (kind, name, text) in [(b'0', "d-1/setup.py", &b"x = 1"[..]), (kind, name, text)] {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::new(kind));
                header.set_size(text.len() as u64);
                header.set_mode(0o644);
                if kind == b'2' {
                    header.set_link_name("../d").unwrap();
                }
                tar.append_data(&mut header, name, text).unwrap();
            }
            let mut header = tar::Header::new_gnu();
            header.set_size(1);
            header.set_mode(0o644);
            tar.append_data(&mut header, "d-1/tests/pkg/x.py", &b"y"[..]).unwrap();
            summarize("d-1.tar.gz", &tar.into_inner().unwrap().finish().unwrap())
        };
        assert!(archive(b'0', "d-1/notes.txt", b"hello").is_ok());
        assert!(archive(b'g', "d-1/pax_global_header", b"52 comment=0123456789012345678901234567890123456789\n").is_ok());
        for (kind, name, text) in [(b'X', "d-1/a", &b"20 path=d-1/setup.py\n"[..]), (b'g', "d-1/h", b"20 path=d-1/setup.py\n"), (b'Z', "d-1/b", b"x"), (b'2', "d-1/tests/pkg", b"")] {
            assert_eq!(archive(kind, name, text).unwrap_err(), UNPACKS_DIFFERENTLY, "{}", kind as char);
        }
    }

    #[test]
    fn reads_an_sdist() {
        let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
        let mut header = tar::Header::new_gnu();
        header.set_size(9);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "demo-1.0/setup.py", &b"import ssl"[..9]).unwrap();
        let bytes = tar.into_inner().unwrap().finish().unwrap();
        let s = summarize("demo-1.0.tar.gz", &bytes).unwrap();
        assert!(s.is_sdist && s.files.contains_key("setup.py"));
    }

    #[test]
    fn notices_duplicate_entries() {
        let mut bytes = wheel(&[("a.py", "x"), ("b.py", "y")]);
        for at in 0..bytes.len() - 4 {
            if &bytes[at..at + 4] == b"b.py" {
                bytes[at] = b'a';
            }
        }
        assert!(summarize("demo-1.0-py3-none-any.whl", &bytes).unwrap().ambiguous);
    }

    #[test]
    fn notices_disguised_programs() {
        let bytes = wheel(&[("a/_build.py", "MZ\0\0program"), ("a/x.exe", "MZ\0\0program"), ("a/b.py", "MZ = 1")]);
        let s = summarize("demo-1.0-py3-none-any.whl", &bytes).unwrap();
        assert!(s.files["a/_build.py"].disguised);
        assert!(!s.files["a/x.exe"].disguised && !s.files["a/b.py"].disguised);
    }

    fn sdist(files: &[(&str, tar::EntryType, &str)]) -> Vec<u8> {
        let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
        for (path, kind, text) in files {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*kind);
            header.set_mode(0o644);
            if kind.is_symlink() || kind.is_hard_link() {
                header.set_size(0);
                tar.append_link(&mut header, path, text).unwrap();
            } else {
                header.set_size(text.len() as u64);
                tar.append_data(&mut header, path, text.as_bytes()).unwrap();
            }
        }
        tar.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn sees_every_file_pip_would_unpack() {
        use tar::EntryType as T;
        let read = |files: &[(&str, T, &str)]| summarize("d-1.tar.gz", &sdist(files)).unwrap();
        assert!(read(&[("d/setup.py", T::Regular, "x"), ("d/setup.py", T::Continuous, "import ssl")]).ambiguous);
        assert!(read(&[("d/n.txt", T::Regular, "import ssl"), ("d/setup.py", T::Symlink, "n.txt")]).files["setup.py"].disguised);
        assert!(read(&[("d/n.txt", T::Regular, "import ssl"), ("d/setup.py", T::Link, "d/n.txt")]).files["setup.py"].disguised);
        let same = read(&[("d/a/m.py", T::Regular, "import ssl"), ("d/b/n.py", T::Symlink, "../a/m.py"), ("d/README", T::Symlink, "../x")]);
        assert_eq!(same.files["b/n.py"].facts.len(), 1);
        assert!(!same.files["README"].disguised);
    }

    #[test]
    fn refuses_wheels_that_tools_read_differently() {
        let (good, other) = (wheel(&[("a.py", "x")]), wheel(&[("a.py", "import ssl")]));
        assert!(check_end(&good).is_ok());
        assert!(summarize("d-1-py3-none-any.whl", &[good.clone(), other].concat()).is_err());
        assert!(summarize("d-1-py3-none-any.whl", &[&good[..], b"tail"].concat()).is_err());
        assert!(summarize("d-1-py3-none-any.whl", &wheel(&[("a.py\0b", "x")])).is_err());
    }

    #[test]
    fn reads_text_like_python_does() {
        let facts = |path: &str, bytes: &[u8]| extract(path, bytes).facts;
        assert_eq!(facts("a.py", b"# note\rimport ssl").len(), 1);
        assert_eq!(facts("a.py", b"\xef\xbb\xbf# coding: utf-7\n+AGk-")[0].kind, Kind::HiddenText);
        assert_eq!(facts("a.py", b"#!/usr/bin/python\n# -*- encoding=UTF_7 -*-\n")[0].kind, Kind::HiddenText);
        for harmless in ["# -*- coding: utf-8 -*-", "# vim: set fileencoding=latin-1 :", "x = 'coding: utf-7'", "# coding is fun"] {
            assert!(facts("a.py", harmless.as_bytes()).is_empty(), "{harmless}");
        }
        assert!(facts("a.py", "import os\nos.\u{17f}ystem('x')".as_bytes()).iter().any(|f| f.kind == Kind::Process));
        for startup in [&b"# note\rimport a"[..], b"\xef\xbb\xbfimport a", b"# note\x0cimport a", "# x\u{2028}import a".as_bytes()] {
            assert_eq!(extract("a.pth", startup).startup_lines, ["import a"]);
        }
        assert_eq!(extract("a.start", b"# note\npkg.mod:go\n").startup_lines, ["pkg.mod:go"]);
    }

    #[test]
    fn finds_web_links_and_dependencies() {
        let links = |text: &str| web_links(text).len();
        for bad in ["requires = [\"evil @ https://a.invalid/x.whl\"]", "x[y]@git+ssh://a.invalid/x", "r = \"evil \\u0040 https://a.invalid/x\"", "a @ file:///x"] {
            assert_eq!(links(bad), 1, "{bad}");
        }
        for fine in ["url = \"https://a.invalid\"", "# x @ https://a.invalid", "mail = 'me@a.invalid'"] {
            assert_eq!(links(fine), 0, "{fine}");
        }
        let meta = b"Name: d\nrequires-dist: low\nRequires-Dist:\n folded>=1\nRequires-Dist: odd; extra != 'z'\nRequires-Dist: no; python_version < '4' and extra == 'color'\n\nRequires-Dist: body";
        assert_eq!(extract("PKG-INFO", meta).requires, ["low", "folded", "odd"]);
    }

    #[test]
    fn reads_scripts_without_an_extension() {
        let s = summarize("d-1-py3-none-any.whl", &wheel(&[("d-1.data/scripts/tool", "#!python\nimport ssl"), ("d/x.sh", "#!/bin/sh\nssl")])).unwrap();
        assert_eq!(s.files["data/scripts/tool"].facts.len(), 1);
        assert!(s.files["d/x.sh"].facts.is_empty());
    }

    #[test]
    fn rejects_rubbish() {
        assert!(summarize("x.whl", b"nope").is_err());
        assert!(summarize("x.tar.gz", b"nope").is_err());
        assert!(summarize("x.exe", b"MZ").is_err());
    }
}
