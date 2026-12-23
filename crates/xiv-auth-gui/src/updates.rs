use semver::Version;
use serde::Deserialize;
use std::time::Duration;

const RELEASES_API: &str =
    "https://api.github.com/repos/JoeSparkx-Software/LinuxXIV-Authenticator/releases?per_page=20";

pub const RELEASES_PAGE: &str =
    "https://github.com/JoeSparkx-Software/LinuxXIV-Authenticator/releases";

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
}

fn select_update(current: &Version, releases: Vec<Release>) -> Option<Version> {
    releases
        .into_iter()
        .filter(|release| !release.draft)
        .filter(|release| !release.prerelease || !current.pre.is_empty())
        .filter_map(|release| Version::parse(release.tag_name.trim_start_matches('v')).ok())
        .filter(|version| !current.pre.is_empty() || version.pre.is_empty())
        .filter(|version| version > current)
        .max()
}

pub fn check() -> Result<Option<String>, String> {
    let current = Version::parse(env!("CARGO_PKG_VERSION")).map_err(|e| e.to_string())?;

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .https_only(true)
        .build()
        .into();

    let releases: Vec<Release> = agent
        .get(RELEASES_API)
        .header("User-Agent", "Linux-XIV-Authenticator")
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| e.to_string())?
        .body_mut()
        .with_config()
        .limit(2_097_152)
        .read_json()
        .map_err(|e| e.to_string())?;

    Ok(select_update(&current, releases).map(|version| version.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(tag: &str, prerelease: bool) -> Release {
        Release {
            tag_name: tag.into(),
            draft: false,
            prerelease,
        }
    }

    #[test]
    fn detects_newer_release() {
        let current = Version::parse("0.1.0").unwrap();

        let result = select_update(&current, vec![release("v0.2.0", false)]);

        assert_eq!(result.unwrap().to_string(), "0.2.0");
    }

    #[test]
    fn ignores_older_release() {
        let current = Version::parse("0.2.0").unwrap();

        assert!(select_update(&current, vec![release("v0.1.0", false)]).is_none());
    }

    #[test]
    fn stable_ignores_preview() {
        let current = Version::parse("0.1.0").unwrap();

        assert!(select_update(&current, vec![release("v0.2.0-alpha.1", true)]).is_none());
    }

    #[test]
    fn preview_accepts_newer_preview() {
        let current = Version::parse("0.1.0-alpha.1").unwrap();

        let result = select_update(&current, vec![release("v0.1.0-alpha.2", true)]);

        assert_eq!(result.unwrap().to_string(), "0.1.0-alpha.2");
    }
}
