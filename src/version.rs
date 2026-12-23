#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    epoch: u64,
    release: Vec<u64>,
    pre: (u8, u64),
    post: u64,
    dev: u64,
}

impl Version {
    pub fn parse(text: &str) -> Option<Version> {
        let lower = text.trim().to_ascii_lowercase();
        let public = lower.split('+').next()?.trim_start_matches('v');
        let (epoch, rest) = match public.split_once('!') {
            Some((e, rest)) => (e.parse().ok()?, rest),
            None => (0, public),
        };
        let end = rest.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(rest.len());
        let mut release =
            rest[..end].trim_end_matches('.').split('.').map(|n| n.parse().ok()).collect::<Option<Vec<u64>>>()?;
        while release.len() > 1 && release.last() == Some(&0) {
            release.pop();
        }
        let (mut pre, mut post, mut dev) = (None, 0, None);
        let mut rest = &rest[end..];
        while !rest.is_empty() {
            let dashed = rest.starts_with('-');
            rest = rest.trim_start_matches(['.', '-', '_']);
            let word_end = rest.find(|c: char| !c.is_ascii_alphabetic()).unwrap_or(rest.len());
            let (word, after) = rest.split_at(word_end);
            let after = if word.is_empty() { after } else { after.trim_start_matches(['.', '-', '_']) };
            let digits = after.find(|c: char| !c.is_ascii_digit()).unwrap_or(after.len());
            let number = if digits == 0 { 0 } else { after[..digits].parse().ok()? };
            match word {
                "a" | "alpha" => pre = Some((1, number)),
                "b" | "beta" => pre = Some((2, number)),
                "c" | "rc" | "pre" | "preview" => pre = Some((3, number)),
                "post" | "rev" | "r" => post = u64::checked_add(number, 1)?,
                "dev" => dev = Some(number),
                "" if dashed && digits > 0 => post = u64::checked_add(number, 1)?,
                _ => return None,
            }
            rest = &after[digits..];
        }
        let pre = pre.unwrap_or(if dev.is_some() && post == 0 { (0, 0) } else { (4, 0) });
        Some(Version { epoch, release, pre, post, dev: dev.unwrap_or(u64::MAX) })
    }

    pub fn is_prerelease(&self) -> bool {
        self.pre.0 != 4 || self.dev != u64::MAX
    }
}

#[cfg(test)]
mod tests {
    use super::Version;

    #[test]
    fn orders_like_pep_440() {
        let ordered = [
            "1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.1.dev3", "1.1", "1.2", "1.10", "2024.1", "1!0.1",
        ];
        for pair in ordered.windows(2) {
            assert!(Version::parse(pair[0]) < Version::parse(pair[1]), "{pair:?}");
        }
        assert_eq!(Version::parse("1.0"), Version::parse("v1.0.0"));
        assert_eq!(Version::parse("1.0-1"), Version::parse("1.0.post1"));
    }

    #[test]
    fn recognises_prereleases_and_rubbish() {
        assert!(Version::parse("1.0rc1").unwrap().is_prerelease());
        assert!(!Version::parse("1.0.post1").unwrap().is_prerelease());
        for bad in ["", "abc", "1.0-x", "../1", "99999999999999999999999"] {
            assert!(Version::parse(bad).is_none(), "{bad}");
        }
    }
}
