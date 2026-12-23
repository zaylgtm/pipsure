use crate::compare::{Finding, Level};
use crate::pypi::{Artifact, Client, Project};

const DAY: i64 = 86_400;
const MAX_DEPENDENCIES: usize = 30;

fn finding(level: Level, message: String) -> Finding {
    Finding { level, message, places: Vec::new() }
}

pub fn quarantined(name: &str) -> Finding {
    finding(Level::Danger, format!("PyPI has locked {name} because it may be malicious."))
}

pub fn check(client: &Client, project: &Project, old: &Artifact, new: &Artifact, now: i64) -> Vec<Finding> {
    let mut found = history(project, new, now);
    match (&old.provenance, &new.provenance) {
        (Some(_), None) => found.push(finding(
            Level::Warning,
            "The old version came with proof of where it was built. This one doesn't, which can mean a stolen login.".into(),
        )),
        (Some(_), Some(_)) => match (client.publisher(old), client.publisher(new)) {
            (Ok(a), Ok(b)) if a != b => {
                found.push(finding(Level::Warning, format!("It's now built from a different place: {b}. It used to be {a}.")));
            }
            (Ok(_), Ok(_)) => {}
            _ => found.push(finding(Level::Warning, "Couldn't check where it was built.".into())),
        },
        _ => {}
    }
    found
}

pub fn history(project: &Project, new: &Artifact, now: i64) -> Vec<Finding> {
    let mut found = Vec::new();
    if new.yanked {
        found.push(finding(Level::Warning, "The author has withdrawn this version.".into()));
    }
    let age = now - new.uploaded;
    if age < 3 * DAY {
        let age = match age / DAY {
            0 => "less than a day",
            1 => "1 day",
            _ => "2 days",
        };
        found.push(finding(Level::Info, format!("It's been out for {age}. Bad releases are often caught in the first few days.")));
    }
    let last = project.uploads().filter(|t| *t < new.uploaded - DAY).max();
    if let Some(years) = last.map(|t| (new.uploaded - t) / (365 * DAY)).filter(|y| *y >= 2) {
        found.push(finding(Level::Info, format!("First release in {years} years. Abandoned packages sometimes get taken over.")));
    }
    found
}

pub fn dependencies(client: &Client, names: &[String], now: i64) -> Vec<Finding> {
    let mut found: Vec<Finding> = std::thread::scope(|scope| {
        let checks: Vec<_> = names.iter().take(MAX_DEPENDENCIES).map(|n| scope.spawn(move || dependency(client, n, now))).collect();
        checks.into_iter().filter_map(|c| c.join().expect("dependency check crashed")).collect()
    });
    if names.len() > MAX_DEPENDENCIES {
        found.push(finding(Level::Info, format!("Only looked up the first {MAX_DEPENDENCIES} new packages.")));
    }
    found
}

fn dependency(client: &Client, name: &str, now: i64) -> Option<Finding> {
    let project = match client.project(name) {
        Ok(p) => p,
        Err(e) => return Some(finding(Level::Warning, format!("Couldn't look up the new package it installs, {name}: {e}"))),
    };
    if project.status == "quarantined" {
        return Some(quarantined(name));
    }
    let days = (now - project.uploads().min()?) / DAY;
    (days < 30).then(|| finding(Level::Warning, format!("It installs {name}, a package that is only {days} days old.")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(files: &[(&str, i64)]) -> Project {
        let mut p = Project { status: "active".into(), releases: Vec::new() };
        for (version, day) in files {
            let mut a = Artifact::example(&format!("a-{version}.tar.gz"));
            a.uploaded = day * DAY;
            p.add(version, a);
        }
        p
    }

    #[test]
    fn notices_age_and_long_gaps() {
        let p = project(&[("1.0", 100), ("1.1", 1000)]);
        let new = &p.releases[1].artifacts[0];
        assert_eq!(history(&p, new, 1000 * DAY + 60).len(), 2);
        assert_eq!(history(&p, new, 1010 * DAY).len(), 1);
        let p = project(&[("1.0", 990), ("1.1", 1000)]);
        assert!(history(&p, &p.releases[1].artifacts[0], 1010 * DAY).is_empty());
    }

    #[test]
    fn notices_missing_build_proof() {
        let p = project(&[("1.0", 990), ("1.1", 1000)]);
        let (mut old, new) = (p.releases[0].artifacts[0].clone(), p.releases[1].artifacts[0].clone());
        let client = Client::new(0, false);
        assert!(check(&client, &p, &old, &new, 1010 * DAY).is_empty());
        old.provenance = Some(String::new());
        assert_eq!(check(&client, &p, &old, &new, 1010 * DAY)[0].level, Level::Warning);
    }
}
