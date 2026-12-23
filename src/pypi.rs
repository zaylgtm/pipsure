use crate::package::{hex, summarize, Summary};
use crate::version::Version;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

const FILE_HOST: &str = "https://files.pythonhosted.org/";
const PROOF_HOST: &str = "https://pypi.org/integrity/";
const MAX_INDEX: u64 = 100 << 20;
const CACHE_FORMAT: u32 = 9;
const LATE: i64 = 7 * 86_400;

#[derive(Debug, Clone, Default)]
pub struct Artifact {
    pub filename: String,
    pub size: u64,
    pub uploaded: i64,
    pub yanked: bool,
    pub provenance: Option<String>,
    pub url: String,
    pub sha256: String,
}

#[derive(Clone)]
pub struct Release {
    pub version: String,
    pub artifacts: Vec<Artifact>,
}

pub struct Project {
    pub status: String,
    pub releases: Vec<Release>,
}

pub struct Client {
    agent: ureq::Agent,
    downloaded: AtomicU64,
    pub max_download: u64,
    pub use_cache: bool,
}

pub fn normalize_name(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if matches!(c, '-' | '_' | '.') {
            if !out.ends_with('-') {
                out.push('-');
            }
        } else {
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

impl Client {
    pub fn new(max_download: u64, use_cache: bool) -> Client {
        let agent = ureq::AgentBuilder::new()
            .tls_config(certificates())
            .https_only(true)
            .redirects(0)
            .timeout_connect(Duration::from_secs(15))
            .timeout_read(Duration::from_secs(30))
            .user_agent(concat!("pipsure/", env!("CARGO_PKG_VERSION")))
            .build();
        Client { agent, downloaded: AtomicU64::new(0), max_download, use_cache }
    }

    pub fn downloaded(&self) -> u64 {
        self.downloaded.load(Ordering::Relaxed)
    }

    fn get(&self, url: &str, accept: &str, limit: u64) -> Result<Vec<u8>, String> {
        let response = self.agent.get(url).set("Accept", accept).call().map_err(|e| match e {
            ureq::Error::Status(404, _) => "PyPI doesn't have that package or version".to_string(),
            ureq::Error::Status(code, _) => format!("PyPI answered with error {code}"),
            ureq::Error::Transport(e) => format!("couldn't reach PyPI: {e}"),
        })?;
        if response.status() != 200 {
            return Err(format!("unexpected answer {} from PyPI", response.status()));
        }
        let mut body = Vec::new();
        response.into_reader().take(limit + 1).read_to_end(&mut body).map_err(|e| format!("download failed: {e}"))?;
        if body.len() as u64 > limit {
            return Err("the download is larger than expected, so it was stopped".into());
        }
        self.downloaded.fetch_add(body.len() as u64, Ordering::Relaxed);
        Ok(body)
    }

    fn json(&self, url: &str, accept: &str) -> Result<Value, String> {
        let body = self.get(url, accept, MAX_INDEX)?;
        serde_json::from_slice(&body).map_err(|_| "PyPI's answer couldn't be read".to_string())
    }

    pub fn index(&self, name: &str) -> Result<Value, String> {
        self.json(&format!("https://pypi.org/simple/{name}/"), "application/vnd.pypi.simple.v1+json")
    }

    pub fn project(&self, name: &str) -> Result<Project, String> {
        Project::from_index(&self.index(name)?, name)
    }

    pub fn publisher(&self, artifact: &Artifact) -> Result<String, String> {
        let cached = cache_path(&artifact.sha256, "publisher");
        if let (true, Some(path)) = (self.use_cache, &cached) {
            if let Some(p) = load(path) {
                return Ok(p);
            }
        }
        let url = artifact.provenance.as_deref().filter(|u| u.starts_with(PROOF_HOST)).ok_or("no build proof")?;
        let proof = self.json(url, "application/json")?;
        let mut places: Vec<String> = proof["attestation_bundles"].as_array().into_iter().flatten()
            .map(|b| &b["publisher"])
            .filter_map(|p| {
                let place = p["repository"].as_str().or(p["email"].as_str())?;
                Some(format!("{} {}", p["kind"].as_str()?, place.to_ascii_lowercase()))
            })
            .collect();
        places.sort();
        places.dedup();
        if places.is_empty() {
            return Err("the build proof couldn't be read".into());
        }
        let publisher = places.join(", ");
        if let (true, Some(path)) = (self.use_cache, cached) {
            save(&path, &publisher);
        }
        Ok(publisher)
    }

    pub fn summary(&self, artifact: &Artifact) -> Result<(Summary, Option<Vec<u8>>), String> {
        let cached = cache_path(&artifact.sha256, "json");
        if let (true, Some(path)) = (self.use_cache, &cached) {
            if let Some(s) = load(path) {
                return Ok((s, None));
            }
        }
        if artifact.size > self.max_download {
            return Err(format!(
                "{} is {} MB, over the {} MB limit. Use --max-mb to allow it.",
                artifact.filename, artifact.size >> 20, self.max_download >> 20
            ));
        }
        let bytes = self.get(&artifact.url, "*/*", artifact.size)?;
        if hex(&Sha256::digest(&bytes)) != artifact.sha256 {
            return Err(format!("{} doesn't match the fingerprint PyPI published for it", artifact.filename));
        }
        let summary = summarize(&artifact.filename, &bytes)?;
        if let (true, Some(path)) = (self.use_cache, cached) {
            save(&path, &summary);
        }
        Ok((summary, Some(bytes)))
    }
}

impl Project {
    pub fn from_index(index: &Value, name: &str) -> Result<Project, String> {
        let files = index["files"].as_array().ok_or("PyPI's answer couldn't be read")?;
        let status = index["project-status"]["status"].as_str().unwrap_or("active").to_string();
        let mut project = Project { status, releases: Vec::new() };
        for artifact in files.iter().filter_map(artifact) {
            if let Some(version) = file_version(&artifact.filename, name) {
                project.add(&version, artifact);
            }
        }
        Ok(project)
    }

    pub fn find(&self, sha256: &str) -> Option<(&str, &Artifact)> {
        self.releases.iter()
            .flat_map(|r| r.artifacts.iter().map(|a| (r.version.as_str(), a)))
            .find(|(_, a)| a.sha256 == sha256)
    }

    pub fn add(&mut self, version: &str, artifact: Artifact) {
        match self.releases.iter_mut().find(|r| r.version == version) {
            Some(r) => r.artifacts.push(artifact),
            None => self.releases.push(Release { version: version.into(), artifacts: vec![artifact] }),
        }
    }

    pub fn uploads(&self) -> impl Iterator<Item = i64> + '_ {
        self.releases.iter().flat_map(|r| &r.artifacts).map(|a| a.uploaded)
    }

    pub fn pick(&self, old: Option<&str>, new: Option<&str>) -> Result<(Release, Release), String> {
        let find = |text: &str| {
            let wanted = Version::parse(text).ok_or_else(|| format!("'{text}' isn't a version number"))?;
            self.releases.iter().find(|r| Version::parse(&r.version).as_ref() == Some(&wanted))
                .ok_or_else(|| format!("there is no version {text} with files to compare"))
        };
        let new = match new {
            Some(v) => find(v)?,
            None => self.earlier(None).first().copied().ok_or("it has no files to compare")?,
        };
        let old = match old {
            Some(v) => find(v)?,
            None => self.earlier(Version::parse(&new.version).as_ref()).first().copied()
                .ok_or_else(|| format!("{} has no earlier version to compare with", new.version))?,
        };
        Ok((old.clone(), new.clone()))
    }

    // for a package with no earlier version
    pub fn pick_only(&self, new: Option<&str>) -> Option<(String, Artifact)> {
        let release = match new {
            Some(text) => {
                let wanted = Version::parse(text)?;
                self.releases.iter().find(|r| Version::parse(&r.version).as_ref() == Some(&wanted))?
            }
            None => self.earlier(None).first().copied()?,
        };
        if !self.earlier(Version::parse(&release.version).as_ref()).is_empty() {
            return None;
        }
        let files = release.artifacts.iter().filter(|a| supported(&a.filename));
        let file = files.min_by_key(|a| (-wheel_tag(&a.filename).map_or(0, |tag| score(&tag)), a.size))?;
        Some((release.version.clone(), file.clone()))
    }

    // newest first, finished versions before test versions
    pub fn earlier(&self, before: Option<&Version>) -> Vec<&Release> {
        let list = |withdrawn: bool| -> Vec<&Release> {
            let mut found: Vec<(bool, Version, &Release)> = self.releases.iter()
                .filter(|r| withdrawn || !r.artifacts.iter().all(|a| a.yanked))
                .filter_map(|r| Version::parse(&r.version).map(|v| (!v.is_prerelease(), v, r)))
                .filter(|(_, v, _)| before.is_none_or(|b| v < b))
                .collect();
            found.sort_by(|a, b| (b.0, &b.1).cmp(&(a.0, &a.1)));
            found.into_iter().map(|(_, _, r)| r).collect()
        };
        // withdrawn versions only if nothing else is left, so withdrawing them can't leave nothing to compare with
        let found = list(false);
        if found.is_empty() { list(true) } else { found }
    }
}

#[cfg(test)]
impl Artifact {
    pub fn example(filename: &str) -> Artifact {
        Artifact { filename: filename.into(), size: 1, ..Artifact::default() }
    }
}

// the computer's own list too, so it works behind a company network or antivirus that checks web traffic
#[allow(deprecated)] // ring is much smaller than the newer choice
fn certificates() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().expect("TLS setup");
    Arc::new(config.with_root_certificates(roots).with_no_client_auth())
}

fn file_version(filename: &str, name: &str) -> Option<String> {
    let stem = [".whl", ".tar.gz", ".tgz", ".tar.bz2", ".zip"].iter().find_map(|end| filename.strip_suffix(end))?;
    let (at, _) = stem.match_indices('-').find(|(at, _)| normalize_name(&stem[..*at]) == name)?;
    let rest = &stem[at + 1..];
    let version = if filename.ends_with(".whl") { rest.split('-').next()? } else { rest };
    Version::parse(version).map(|_| version.to_string())
}

fn parse_time(text: &str) -> Option<i64> {
    let number = |range: std::ops::Range<usize>| text.get(range)?.parse::<i64>().ok();
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (y, m) = if month > 2 { (year, month - 3) } else { (year - 1, month + 9) };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + day - 719_469;
    Some(days * 86_400 + number(11..13)? * 3600 + number(14..16)? * 60 + number(17..19)?)
}

fn cache_path(sha256: &str, kind: &str) -> Option<PathBuf> {
    cache_dir().map(|d| d.join(format!("v{CACHE_FORMAT}")).join(format!("{sha256}.{kind}")))
}

pub fn load<T: serde::de::DeserializeOwned>(path: &std::path::Path) -> Option<T> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

pub fn save<T: serde::Serialize>(path: &std::path::Path, value: &T) {
    let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
    let written = path.parent().map(std::fs::create_dir_all).is_some_and(|r| r.is_ok())
        && serde_json::to_vec(value).is_ok_and(|json| std::fs::write(&temporary, json).is_ok());
    if !written || std::fs::rename(&temporary, path).is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
}

pub fn cache_dir() -> Option<PathBuf> {
    let var = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(dir) = var("PIPSURE_CACHE") {
        return Some(dir);
    }
    let base = if cfg!(windows) {
        var("LOCALAPPDATA")
    } else if cfg!(target_os = "macos") {
        var("HOME").map(|h| h.join("Library/Caches"))
    } else {
        // the background program doesn't see XDG_CACHE_HOME, so don't use it
        var("HOME").map(|h| h.join(".cache"))
    };
    base.map(|b| b.join("pipsure"))
}

pub fn artifact(f: &Value) -> Option<Artifact> {
    let a = Artifact {
        filename: f["filename"].as_str()?.to_string(),
        size: f["size"].as_u64()?,
        url: f["url"].as_str()?.to_string(),
        sha256: f["hashes"]["sha256"].as_str()?.to_string(),
        uploaded: f["upload-time"].as_str().and_then(parse_time)?,
        yanked: f["yanked"].as_bool().unwrap_or(f["yanked"].is_string()),
        provenance: f["provenance"].as_str().map(str::to_string),
    };
    let sane = a.url.starts_with(FILE_HOST) && a.sha256.len() == 64 && a.sha256.bytes().all(|b| b.is_ascii_hexdigit());
    sane.then_some(a)
}

// py2.py3 and py3, or manylinux2014 and manylinux_2_28, still count as the same kind of file
fn wheel_tag(filename: &str) -> Option<String> {
    let parts: Vec<&str> = filename.strip_suffix(".whl")?.rsplitn(4, '-').collect();
    let [platform, abi, python, ..] = parts[..] else { return None };
    if platform == "any" {
        return Some(format!("{abi}-any"));
    }
    let family = ["musllinux", "manylinux", "macosx"].into_iter().find(|f| platform.contains(f));
    let arch = ["x86_64", "aarch64", "arm64", "universal2", "i686", "armv7l", "ppc64le", "s390x", "riscv64"]
        .into_iter().find(|a| platform.contains(a));
    match (family, arch) {
        (Some(f), Some(a)) => Some(format!("{python}-{abi}-{f}_{a}")),
        _ => Some(format!("{python}-{abi}-{platform}")),
    }
}

pub fn supported(filename: &str) -> bool {
    [".whl", ".tar.gz", ".tgz"].iter().any(|end| filename.ends_with(end))
}

// which system a wheel is for
fn system(filename: &str) -> Option<String> {
    wheel_tag(filename).map(|tag| tag.rsplit('-').next().unwrap_or_default().to_string())
}

pub fn matching_old<'a>(old: &'a Release, new: &Artifact, trusted: impl Fn(&Artifact) -> bool) -> Option<&'a Artifact> {
    // a file added long after the rest of its version isn't what people got, so it could be a plant
    let first = old.artifacts.iter().map(|a| a.uploaded).min()?;
    let usable: Vec<&Artifact> = old.artifacts.iter().filter(|a| supported(&a.filename) && a.uploaded - first < LATE && trusted(a)).collect();
    let pick = |same: &dyn Fn(&Artifact) -> bool| usable.iter().copied().filter(|a| same(a)).min_by_key(|a| (a.uploaded, a.size));
    let (tag, wanted) = (wheel_tag(&new.filename), system(&new.filename));
    pick(&|a| wheel_tag(&a.filename) == tag).or_else(|| {
        // a wheel for another Python or system holds nearly the same code, and that beats nothing to compare with
        tag.as_ref()?;
        pick(&|a| system(&a.filename) == wanted)
            .or_else(|| pick(&|a| system(&a.filename).as_deref() == Some("any")))
            .or_else(|| pick(&|a| a.filename.ends_with(".whl")))
    })
}

// how well a file fits this computer
fn score(tag: &str) -> i32 {
    let here = match (cfg!(windows), cfg!(target_os = "macos"), cfg!(target_arch = "aarch64")) {
        (true, _, true) => ("win", "arm64"),
        (true, _, false) => ("win", "amd64"),
        (_, true, true) => ("macosx", "arm64"),
        (_, true, false) => ("macosx", "x86_64"),
        (_, _, true) => ("linux", "aarch64"),
        (_, _, false) => ("linux", "x86_64"),
    };
    if tag.ends_with("none-any") {
        3
    } else if tag.contains(here.0) && tag.contains(here.1) {
        2
    } else {
        1
    }
}

pub fn matching_pair(old: &Release, new: &Release) -> Result<(Artifact, Artifact), String> {
    let mut pairs: Vec<(i32, &Artifact, &Artifact)> = Vec::new();
    for n in new.artifacts.iter().filter(|a| supported(&a.filename)) {
        for o in old.artifacts.iter().filter(|a| supported(&a.filename)) {
            match (wheel_tag(&o.filename), wheel_tag(&n.filename)) {
                (Some(a), Some(b)) if a == b => pairs.push((score(&b), o, n)),
                (None, None) => pairs.push((0, o, n)),
                _ => {}
            }
        }
    }
    pairs.sort_by_key(|(score, o, n)| (-score, o.size + n.size));
    let (_, o, n) = pairs.first().ok_or_else(|| {
        format!("{} and {} have no matching files that can be compared", old.version, new.version)
    })?;
    Ok(((*o).clone(), (*n).clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(files: &[&str]) -> Release {
        Release { version: "1".into(), artifacts: files.iter().map(|f| Artifact::example(f)).collect() }
    }

    #[test]
    fn names_are_normalized() {
        assert_eq!(normalize_name("My__Cool.-Pkg"), "my-cool-pkg");
    }

    #[test]
    fn pairs_like_with_like() {
        let old = release(&["a-1.tar.gz", "a-1-cp312-cp312-win_amd64.whl", "a-1-py3-none-any.whl"]);
        let new = release(&["a-2-py3-none-any.whl", "a-2.tar.gz", "a-2-cp312-cp312-win_amd64.whl"]);
        assert_eq!(matching_pair(&old, &new).unwrap().1.filename, "a-2-py3-none-any.whl");
        assert!(matching_pair(&release(&["a-1-py2.py3-none-any.whl"]), &release(&["a-2-py3-none-any.whl"])).is_ok());
        let linux = |v, os| release(&[&format!("a-{v}-cp312-cp312-{os}_x86_64.whl")]);
        assert!(matching_pair(&linux(1, "manylinux2014"), &linux(2, "manylinux_2_28")).is_ok());
        assert!(matching_pair(&release(&["a-1.tar.gz"]), &release(&["a-2-py3-none-any.whl"])).is_err());
    }

    #[test]
    fn picks_the_right_versions() {
        let mut p = Project { status: "active".into(), releases: Vec::new() };
        for (version, yanked) in [("1.11", false), ("1.9", false), ("1.10", true), ("1.11rc1", false), ("2.0a1", false)] {
            p.add(version, Artifact { yanked, ..Artifact::example("a.tar.gz") });
        }
        let picked = |old, new| p.pick(old, new).map(|(a, b)| (a.version, b.version)).ok();
        let pair = |a: &str, b: &str| Some((a.to_string(), b.to_string()));
        assert_eq!(picked(None, None), pair("1.9", "1.11"));
        assert_eq!(picked(Some("1.10"), Some("1.11.0")), pair("1.10", "1.11"));
        assert_eq!(picked(None, Some("1.9")), None);
        assert_eq!(picked(None, Some("3")), None);
    }

    #[test]
    fn reads_file_details() {
        assert_eq!(file_version("my_pkg-1.0-py3-none-any.whl", "my-pkg").as_deref(), Some("1.0"));
        assert_eq!(file_version("my-pkg-1.0rc1.tar.gz", "my-pkg").as_deref(), Some("1.0rc1"));
        assert_eq!(file_version("other-1.0.tar.gz", "my-pkg"), None);
        assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_time("2024-02-29T12:30:05.5Z"), Some(1_709_209_805));
        assert_eq!(parse_time("bad"), None);
    }

    #[test]
    fn refuses_files_hosted_elsewhere() {
        let file = |url: &str| serde_json::json!({ "filename": "a-1.tar.gz", "size": 1, "url": url, "yanked": "broken",
            "upload-time": "2024-01-01T00:00:00Z", "hashes": { "sha256": "0".repeat(64) } });
        assert!(artifact(&file("https://evil.invalid/a")).is_none());
        assert!(artifact(&file(&format!("{FILE_HOST}a"))).unwrap().yanked);
    }
}
