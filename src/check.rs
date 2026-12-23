use crate::compare::{alone, compare, new_dependencies, Report};
use crate::package::Summary;
use crate::pypi::{Artifact, Client, Project};
use crate::release;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

// also returns the new file if it had to be downloaded
pub fn inspect(
    client: &Client,
    project: &Project,
    old: &Artifact,
    new: &Artifact,
) -> Result<(Report, Option<Vec<u8>>), String> {
    let (((a, _), (b, bytes)), found) = both(
        || both(|| client.summary(old), || client.summary(new)),
        || Ok(release::check(client, project, old, new, now())),
    )?;
    let mut report = compare(&a, &b);
    report.findings.extend(found);
    report.findings.extend(release::dependencies(client, &new_dependencies(&a, &b), now()));
    Ok((report, bytes))
}

// when there's no older version to compare it with
pub fn inspect_alone(client: &Client, project: &Project, new: &Artifact) -> Result<(Report, Option<Vec<u8>>), String> {
    let (summary, bytes) = client.summary(new)?;
    let mut report = alone(&summary);
    report.findings.extend(release::history(project, new, now()));
    report.findings.extend(release::dependencies(client, &new_dependencies(&Summary::default(), &summary), now()));
    Ok((report, bytes))
}

pub fn both<A: Send, B>(
    first: impl FnOnce() -> Result<A, String> + Send,
    second: impl FnOnce() -> Result<B, String>,
) -> Result<(A, B), String> {
    std::thread::scope(|scope| {
        let first = scope.spawn(first);
        let second = second();
        Ok((first.join().map_err(|_| "the check crashed")??, second?))
    })
}
