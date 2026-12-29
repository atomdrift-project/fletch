//! The release before a release: what a new one is to be compared with.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde_json::Value;

use super::cache::cached_metadata_status;
use super::record::Unresolved;
use super::requirement;
use super::resolve::{ResolveError, coordinates, parse, rules};
use super::{BlobCache, Fetch, FetchError, url_host_is};
use crate::ecosystem::{
    Coordinates, clojars, conda, container, cran, debian, firefox, github, golang, jetbrains, jsr,
    terraform, vscode, wordpress,
};
use crate::purl::PurlError;

/// The package URL of the release before the one `purl` names, or `None`
/// when its registry lists no earlier one.
///
/// Earlier is by version, never by date: a registry takes a fix to an old
/// branch after the new branch's releases. A release is followed from the
/// release before it and not from a prerelease; a prerelease, or a build for
/// one of several targets (`33.1.0-jre`), from the last of its own kind or
/// the last release. Withdrawn releases are passed over.
///
/// # Errors
/// [`Unresolved::Unsupported`] for a PURL that names no version, or whose
/// registry fletch reads no version list from. [`ResolveError::Failed`] when
/// the registry could not be read.
pub fn previous_version(
    purl: &str,
    net: &dyn Fetch,
    cache: &BlobCache,
) -> Result<Option<String>, ResolveError> {
    let purl = parse(purl)?;
    let c = coordinates(&purl)?;
    let oci_tag = matches!(purl.typ(), "oci" | "docker") && c.version().is_none();
    let version = if oci_tag {
        purl.qualifier("tag").ok_or(Unresolved::Unsupported)?
    } else {
        c.version().ok_or(Unresolved::Unsupported)?
    };
    let listed = versions(&c, net, &cache.with_meta_ttl(cache.meta_ttl_unpinned()))?;
    let order = match purl.typ() {
        "deb" => Order::Debian,
        "pypi" => Order::Pep440,
        _ => Order::Numbers,
    };
    let previous = order.before(version, listed.iter().map(String::as_str));
    tracing::debug!(locator = %purl, listed = listed.len(), previous, "previous version");
    let Some(previous) = previous else {
        return Ok(None);
    };
    let unusable = |error: PurlError| {
        tracing::debug!(locator = %purl, previous, %error, "listed version is unusable");
        ResolveError::from(Unresolved::NoRelease)
    };
    if oci_tag {
        let release = purl
            .with_qualifier("tag", Some(previous))
            .ok_or(Unresolved::NoRelease)?;
        return Ok(Some(release.to_string()));
    }
    let release = purl.release(previous).map_err(unusable)?;
    // Preserve artifact-selecting qualifiers that name the same build variant
    // across releases (`arch`, `platform`, `classifier`, `type`, `kind`, …),
    // while keeping per-release qualifiers (`checksum`, `file_name`) dropped.
    let selectors: BTreeMap<String, String> = purl
        .qualifiers()
        .iter()
        .filter(|(key, _)| {
            !matches!(key.as_str(), "checksum" | "file_name") && release.qualifier(key).is_none()
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let release = if selectors.is_empty() {
        release
    } else {
        release.artifact(&selectors).map_err(unusable)?
    };
    Ok(Some(release.to_string()))
}

/// Every version the registry lists for the package, in its own order.
fn versions(
    c: &Coordinates<'_>,
    net: &dyn Fetch,
    cache: &BlobCache,
) -> Result<Vec<String>, ResolveError> {
    let read = |url: &str| match cached_metadata_status(url, &[], net, cache) {
        Ok(bytes) => Ok(bytes),
        Err(FetchError::Status(404 | 410)) => Err(ResolveError::from(Unresolved::NoRelease)),
        Err(error) => Err(ResolveError::Failed(error)),
    };
    let json = |url: &str| -> Result<Value, ResolveError> {
        serde_json::from_slice(&read(url)?).map_err(|error| {
            tracing::debug!(url, %error, "version list does not parse");
            Unresolved::InvalidResponse.into()
        })
    };
    let (purl, path) = (c.purl(), c.path());
    if let Some(grammar) = rules(purl.typ()).requirement {
        let url = grammar
            .document(purl, path)
            .ok_or(Unresolved::Unsupported)?;
        return Ok(requirement::live_versions(grammar, &json(&url)?));
    }
    // Types that read `repository_url` themselves.
    match purl.typ() {
        "golang" => return Ok(golang::versions(c, net, cache)?),
        "oci" | "docker" => return Ok(container::versions(c, net, cache)?),
        "vscode-extension" => {
            return match purl.qualifier("repository_url") {
                Some(url) if url_host_is(url, "open-vsx.org") => Ok(json(&format!(
                    "https://open-vsx.org/api/{path}"
                ))?["allVersions"]
                    .as_object()
                    .map(|versions| versions.keys().cloned().collect())
                    .unwrap_or_default()),
                None => Ok(vscode::marketplace_versions(c, net, cache)?),
                Some(url) if url_host_is(url, "marketplace.visualstudio.com") => {
                    Ok(vscode::marketplace_versions(c, net, cache)?)
                }
                Some(_) => Err(Unresolved::Unsupported.into()),
            };
        }
        _ => {}
    }
    // All remaining types query their public registry only; allow an explicit
    // `repository_url` only when it names that same public registry.
    if let Some(url) = purl.qualifier("repository_url") {
        let public = match purl.typ() {
            "github" => url_host_is(url, "github.com"),
            typ => crate::registry::repository_is_public(typ, url),
        };
        if !public {
            return Err(Unresolved::Unsupported.into());
        }
    }
    Ok(match purl.typ() {
        "deb" => debian::versions(c, net, cache)?,
        "gem" => field(
            &json(&format!("https://rubygems.org/api/v1/versions/{path}.json"))?,
            "number",
        ),
        "hex" => field(
            &json(&format!("https://hex.pm/api/packages/{path}"))?["releases"],
            "version",
        ),
        "pub" => field(
            &json(&format!("https://pub.dev/api/packages/{path}"))?["versions"],
            "version",
        ),
        "composer" => field(
            &json(&format!("https://repo.packagist.org/p2/{path}.json"))?["packages"]
                [c.full_name()],
            "version",
        ),
        "nuget" => {
            let id = path.to_ascii_lowercase();
            let url = format!("https://api.nuget.org/v3-flatcontainer/{id}/index.json");
            json(&url)?["versions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|version| Some(version.as_str()?.to_owned()))
                .collect()
        }
        "maven" => {
            let group = c.namespace().join("/").replace('.', "/");
            let url = format!(
                "https://repo1.maven.org/maven2/{group}/{}/maven-metadata.xml",
                c.encoded_name()
            );
            String::from_utf8_lossy(&read(&url)?)
                .split("<version>")
                .skip(1)
                .filter_map(|rest| Some(rest.split_once("</version>")?.0.trim().to_owned()))
                .collect()
        }
        "github" => github::versions(c, net, cache)?,
        "terraform" => terraform::versions(c, net, cache)?,
        "firefox" => firefox::versions(c, net, cache)?,
        "wordpress" => wordpress::versions(c, net, cache)?,
        "cran" => cran::versions(c, net, cache)?,
        "conda" => conda::versions(c, net, cache)?,
        "jsr" => jsr::versions(c, net, cache)?,
        "clojars" => clojars::versions(c, net, cache)?,
        "jetbrains" => jetbrains::versions(c, net, cache)?,
        _ => return Err(Unresolved::Unsupported.into()),
    })
}

/// The text each of `rows` has under `key`.
fn field(rows: &Value, key: &str) -> Vec<String> {
    rows.as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| Some(row.get(key)?.as_str()?.to_owned()))
        .collect()
}

/// How an ecosystem's versions are ordered.
#[derive(Clone, Copy)]
enum Order {
    /// Numbers, then a tag that comes before the release it leads to. The
    /// rules are cleave's (`src/diff/release.rs`), which names the size of
    /// the change between the two: what is earlier here must not be a
    /// downgrade there.
    Numbers,
    /// `dpkg --compare-versions`.
    Debian,
    /// PEP 440 (PyPI): epochs, `.dev` < `a` < `b` < `rc` < release < `.post`.
    Pep440,
}

impl Order {
    /// The latest of `listed` that is before `new`: of its own kind or a
    /// release, or failing those of any kind.
    fn before<'a>(self, new: &str, listed: impl Iterator<Item = &'a str>) -> Option<&'a str> {
        let kind = self.kind(new);
        listed
            .filter(|old| self.compare(old, new) == Some(Ordering::Less))
            .map(|old| {
                let theirs = self.kind(old);
                (theirs.is_none() || theirs == kind, old)
            })
            .max_by(|(a_fits, a), (b_fits, b)| {
                (a_fits.cmp(b_fits)).then_with(|| self.compare(a, b).unwrap_or(Ordering::Equal))
            })
            .map(|(_, old)| old)
    }

    /// `None` when either is no version, such as a branch or commit hash, or
    /// when two prefixed tags belong to different lines (`pkg-a/v1` vs `pkg-b/v1`).
    fn compare(self, a: &str, b: &str) -> Option<Ordering> {
        match self {
            Self::Debian => Some(dpkg_order(a, b)),
            Self::Pep440 => {
                let a = a.parse::<pep440_rs::Version>().ok()?;
                let b = b.parse::<pep440_rs::Version>().ok()?;
                Some(a.cmp(&b))
            }
            Self::Numbers => {
                let ((a_prefix, a, a_tag), (b_prefix, b, b_tag)) = (numbered(a)?, numbered(b)?);
                if !a_prefix.eq_ignore_ascii_case(b_prefix) {
                    return None;
                }
                let at = |numbers: &[u64], i| numbers.get(i).copied().unwrap_or(0);
                let numbers = (0..a.len().max(b.len()))
                    .map(|i| at(&a, i).cmp(&at(&b, i)))
                    .find(|order| order.is_ne())
                    .unwrap_or(Ordering::Equal);
                Some(numbers.then_with(|| match (a_tag, b_tag) {
                    ("", "") => Ordering::Equal,
                    ("", _) => Ordering::Greater,
                    (_, "") => Ordering::Less,
                    // Digits by value and letters by text, as dpkg has it.
                    (a, b) => dpkg_part(&a.to_ascii_lowercase(), &b.to_ascii_lowercase()),
                }))
            }
        }
    }

    /// What sets a version apart from the main line of releases: the word a
    /// tag is made of, or the stable release a Debian version was made for.
    fn kind(self, version: &str) -> Option<String> {
        match self {
            Self::Numbers => {
                let (_, _, tag) = numbered(version)?;
                let letters = tag.chars().filter(char::is_ascii_alphabetic);
                (!tag.is_empty()).then(|| letters.collect::<String>().to_ascii_lowercase())
            }
            Self::Pep440 => {
                let parsed = version.parse::<pep440_rs::Version>().ok()?;
                if parsed.dev().is_some() {
                    Some("dev".to_owned())
                } else {
                    parsed.pre().map(|pre| pre.kind.to_string())
                }
            }
            Self::Debian => {
                let at = version.find("+deb").or_else(|| version.find("~bpo"))?;
                version[at + 1..]
                    .split(['u', '+'])
                    .next()
                    .map(str::to_owned)
            }
        }
    }
}

/// Whether `version` looks like a git commit SHA (7..=40 hex chars, either
/// full 40-char hex or containing at least one hex letter so numeric calvers
/// like `20260101` are not rejected).
fn looks_like_commit_sha(version: &str) -> bool {
    (7..=40).contains(&version.len())
        && version.bytes().all(|b| b.is_ascii_hexdigit())
        && (version.len() == 40 || version.bytes().any(|b| b.is_ascii_alphabetic()))
}

/// Split an optional tag prefix (`release-1.2.3`, `pkg/v1.2.3`, `rust-v1.2.3`)
/// from its version tail. Bare `v1.2.3` / `V1.2.3` / `=1.2.3` keep an empty
/// prefix so `v1.2.3` and `1.2.3` order together.
fn split_tag_prefix(version: &str) -> (&str, &str) {
    let bare = version.trim_start_matches(['v', 'V', '=']);
    if bare.starts_with(|c: char| c.is_ascii_digit()) {
        return ("", bare);
    }
    for (idx, ch) in version.char_indices() {
        if matches!(ch, '/' | '-' | '_') {
            let rest = &version[idx + 1..];
            let trimmed = rest.trim_start_matches(['v', 'V', '=']);
            if trimmed.starts_with(|c: char| c.is_ascii_digit()) {
                return (&version[..=idx], trimmed);
            }
        }
    }
    ("", bare)
}

/// The optional tag prefix, the numbers `version` leads with, and the tag
/// after them (empty for a release): `v1.2.3-rc.1` is `("", [1, 2, 3], "rc.1")`,
/// `pkg/v1.2.3` is `("pkg/", [1, 2, 3], "")`.
fn numbered(version: &str) -> Option<(&str, Vec<u64>, &str)> {
    let version = version.trim();
    // Build metadata orders nothing.
    let version = version.split('+').next().unwrap_or(version);
    if looks_like_commit_sha(version) {
        return None;
    }
    let (prefix, version) = split_tag_prefix(version);
    let end = version
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(version.len());
    let mut numbers = version[..end]
        .split('.')
        .filter(|part| !part.is_empty())
        .map(|part| part.parse().ok())
        .collect::<Option<Vec<u64>>>()?;
    let tag = version[end..].trim_start_matches(['.', '-', '_']);
    if numbers.is_empty() {
        return None;
    }
    // A post-release (`1.0.post1`) comes after its release, as a patch does.
    if let Some(post) = tag.strip_prefix("post") {
        numbers.resize(numbers.len().max(3), 0);
        numbers.push(post.trim_start_matches('.').parse().unwrap_or(1));
        return Some((prefix, numbers, ""));
    }
    Some((prefix, numbers, tag))
}

/// Debian's order: epoch, upstream version, then Debian's revision.
fn dpkg_order(a: &str, b: &str) -> Ordering {
    fn parts(version: &str) -> (u64, &str, &str) {
        let (epoch, rest) = version.split_once(':').unwrap_or(("0", version));
        let (upstream, revision) = rest.rsplit_once('-').unwrap_or((rest, ""));
        (epoch.parse().unwrap_or(0), upstream, revision)
    }
    let (a, b) = (parts(a), parts(b));
    (a.0.cmp(&b.0))
        .then_with(|| dpkg_part(a.1, b.1))
        .then_with(|| dpkg_part(a.2, b.2))
}

/// dpkg's `verrevcmp`: runs of other characters and runs of digits in turn.
/// `~` comes before the end of the text, and letters before anything else.
fn dpkg_part(a: &str, b: &str) -> Ordering {
    let weight = |byte: Option<&u8>| match byte {
        Some(b'~') => -1,
        None => 0,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => i32::from(*c),
        Some(c) => i32::from(*c) + 256,
    };
    let text = |s: &[u8]| s.iter().take_while(|c| !c.is_ascii_digit()).count();
    let digits = |s: &[u8]| s.iter().take_while(|c| c.is_ascii_digit()).count();
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    while !(a.is_empty() && b.is_empty()) {
        for i in 0..text(a).max(text(b)) {
            // Past the end of its run a side weighs what a digit does.
            let order = weight(a.get(i).filter(|_| i < text(a)))
                .cmp(&weight(b.get(i).filter(|_| i < text(b))));
            if order.is_ne() {
                return order;
            }
        }
        (a, b) = (&a[text(a)..], &b[text(b)..]);
        let ((x, a_rest), (y, b_rest)) = (a.split_at(digits(a)), b.split_at(digits(b)));
        let significant = |s: &[u8]| s.iter().skip_while(|c| **c == b'0').copied().collect();
        let (x, y): (Vec<u8>, Vec<u8>) = (significant(x), significant(y));
        // Longer is larger, and of equal lengths the text decides.
        let order = x.len().cmp(&y.len()).then_with(|| x.cmp(&y));
        if order.is_ne() {
            return order;
        }
        (a, b) = (a_rest, b_rest);
    }
    Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetch::{Fixtures, resolve_artifacts};
    use filefacts::RefLocator;

    #[test]
    fn debian_versions_are_in_dpkg_order() {
        // Each before the next, from deb-version(7) and real packages.
        let ascending = [
            "1.0~~",
            "1.0~~a",
            "1.0~",
            "1.0~rc1-1",
            "1.0-1~bpo13+1",
            "1.0-1",
            "1.0-1+b1",
            "1.0-1+deb13u1",
            "1.0-1.1",
            "1.0-2",
            "1.0-10",
            "1.0a-1",
            "1.0+dfsg-1",
            "1.09-1",
            "1.10-1",
            "1:0.1-1",
        ];
        for pair in ascending.windows(2) {
            assert_eq!(dpkg_order(pair[0], pair[1]), Ordering::Less, "{pair:?}");
            assert_eq!(dpkg_order(pair[1], pair[0]), Ordering::Greater, "{pair:?}");
        }
        assert_eq!(dpkg_order("1.0-1", "0:1.0-01"), Ordering::Equal);
    }

    #[test]
    fn a_release_follows_the_highest_lower_one_of_its_kind() {
        let before = |order: Order, new: &str, listed: &[&'static str]| {
            order.before(new, listed.iter().copied())
        };
        let numbers = |new: &str, listed: &[&'static str]| before(Order::Numbers, new, listed);
        // By number and not by text, whatever order they are listed in.
        assert_eq!(
            numbers("2.0.0", &["1.9.0", "2.1.0", "1.10.0"]),
            Some("1.10.0")
        );
        assert_eq!(numbers("v1.2.0", &["v1.1.0", "master"]), Some("v1.1.0"));
        // A release over its own prereleases, unless there is nothing else.
        assert_eq!(numbers("2.0.0", &["2.0.0-rc.2", "1.0.0"]), Some("1.0.0"));
        assert_eq!(
            numbers("2.0.0", &["2.0.0-rc.2", "2.0.0-rc.10"]),
            Some("2.0.0-rc.10")
        );
        assert_eq!(
            numbers("2.0.0-rc.2", &["1.0.0", "2.0.0-rc.1"]),
            Some("2.0.0-rc.1")
        );
        assert_eq!(numbers("2.0rc1", &["1.0", "2.0.dev3"]), Some("1.0"));
        assert_eq!(numbers("1.0.1", &["1.0", "1.0.post1"]), Some("1.0.post1"));
        assert_eq!(
            numbers(
                "33.1.0-jre",
                &["33.1.0-android", "33.0.0-jre", "33.0.0-android"]
            ),
            Some("33.0.0-jre")
        );
        // Not itself, spelled otherwise or not, and nothing for a first one.
        assert_eq!(numbers("1.0.0", &["1.0", "1.0.0", "1.1.0"]), None);
        assert_eq!(numbers("nightly", &["1.0.0"]), None);
        // Commit SHAs starting with digits must not order against releases.
        assert_eq!(
            numbers("2026abcd1234", &["v1.0.0", "v2.0.0"]),
            None,
            "hex commit sha"
        );
        assert_eq!(
            numbers("20260102", &["20260101", "20260103"]),
            Some("20260101"),
            "numeric calver is not a sha"
        );
        // Prefixed tags only compare within their own prefix line.
        assert_eq!(
            numbers("release-2.0.0", &["release-1.9.0", "other-1.9.9"]),
            Some("release-1.9.0")
        );
        assert_eq!(
            numbers("pkg-a/v1.2.0", &["pkg-a/v1.1.0", "pkg-b/v1.1.9"]),
            Some("pkg-a/v1.1.0")
        );

        let pep440 = |new: &str, listed: &[&'static str]| before(Order::Pep440, new, listed);
        assert_eq!(
            pep440("1.0a1", &["0.9", "1.0.dev1", "1.0b1"]),
            Some("0.9"),
            "alpha prefers prior release over dev"
        );
        assert_eq!(
            pep440("1.0a1", &["1.0.dev1", "1.0.dev2"]),
            Some("1.0.dev2"),
            "dev sorts before alpha"
        );
        assert_eq!(pep440("1!1.0", &["2.0", "1!0.9"]), Some("1!0.9"));

        let debian = |new: &str, listed: &[&'static str]| before(Order::Debian, new, listed);
        let listed = [
            "2.3-46",
            "2.3-46~bpo13+1",
            "2.3-45+deb13u2",
            "2.3-45+deb13u1",
            "2.3-45",
            "2.3-9",
        ];
        assert_eq!(debian("2.3-46", &listed), Some("2.3-45"));
        assert_eq!(debian("2.3-45+deb13u2", &listed), Some("2.3-45+deb13u1"));
        assert_eq!(debian("2.3-45+deb13u1", &listed), Some("2.3-45"));
        assert_eq!(debian("2.3-46~bpo13+1", &listed), Some("2.3-45"));
    }

    #[test]
    fn each_registry_lists_its_versions() {
        let net = Fixtures::default()
            .with(
                "https://registry.npmjs.org/@a/b",
                br#"{"versions":{"1.0.0":{},"1.1.0":{}}}"#,
            )
            .with(
                "https://crates.io/api/v1/crates/c",
                br#"{"versions":[{"num":"1.0.0","yanked":false},{"num":"1.0.5","yanked":true}]}"#,
            )
            .with(
                "https://pypi.org/pypi/p/json",
                br#"{"releases":{"1.0":[{"yanked":false}],"1.0.5":[{"yanked":true}]}}"#,
            )
            .with(
                "https://rubygems.org/api/v1/versions/g.json",
                br#"[{"number":"1.0.0"}]"#,
            )
            .with(
                "https://hex.pm/api/packages/h",
                br#"{"releases":[{"version":"1.0.0"}]}"#,
            )
            .with(
                "https://pub.dev/api/packages/d",
                br#"{"versions":[{"version":"1.0.0"}]}"#,
            )
            .with(
                "https://repo.packagist.org/p2/v/k.json",
                br#"{"packages":{"v/k":[{"version":"1.0.0"}]}}"#,
            )
            .with(
                "https://open-vsx.org/api/n/x",
                br#"{"allVersions":{"latest":"u","1.0.0":"u"}}"#,
            )
            .with(
                "https://api.nuget.org/v3-flatcontainer/up.per/index.json",
                br#"{"versions":["1.0.0"]}"#,
            )
            .with(
                "https://proxy.golang.org/github.com/!a/b/@v/list",
                b"v1.0.0\nv1.9.0\n",
            )
            .with(
                "https://proxy.golang.org/github.com/!a/b/@v/v1.1.0.info",
                br#"{"Version":"v1.1.0"}"#,
            )
            .with(
                "https://repo1.maven.org/maven2/com/g/a/maven-metadata.xml",
                b"<metadata><versions>\n<version>1.0.0</version>\n</versions></metadata>",
            )
            .with("https://pub.dev/api/packages/broken", b"<html>")
            .refusing("https://pub.dev/api/packages/down", 503);
        let previous = |purl: &str| previous_version(purl, &net, &BlobCache::disabled());
        for (new, old) in [
            ("pkg:npm/%40a/b@1.1.0", "pkg:npm/%40a/b@1.0.0"),
            ("pkg:cargo/c@1.1.0?checksum=sha256:ab", "pkg:cargo/c@1.0.0"),
            ("pkg:pypi/p@1.1?kind=sdist", "pkg:pypi/p@1.0?kind=sdist"),
            (
                "pkg:gem/g@1.1.0?platform=x86_64-linux",
                "pkg:gem/g@1.0.0?platform=x86_64-linux",
            ),
            ("pkg:hex/h@1.1.0", "pkg:hex/h@1.0.0"),
            ("pkg:pub/d@1.1.0", "pkg:pub/d@1.0.0"),
            ("pkg:composer/v/k@1.1.0", "pkg:composer/v/k@1.0.0"),
            ("pkg:openvsx/n/x@1.1.0", "pkg:openvsx/n/x@1.0.0"),
            ("pkg:nuget/Up.Per@1.1.0", "pkg:nuget/Up.Per@1.0.0"),
            (
                "pkg:golang/github.com/A/b@v1.1.0",
                "pkg:golang/github.com/A/b@v1.0.0",
            ),
            (
                "pkg:maven/com.g/a@1.1.0?classifier=sources&type=jar",
                "pkg:maven/com.g/a@1.0.0?classifier=sources&type=jar",
            ),
            (
                "pkg:maven/com.g/a@1.1.0?repository_url=https://repo1.maven.org/maven2",
                "pkg:maven/com.g/a@1.0.0?repository_url=https://repo1.maven.org/maven2",
            ),
        ] {
            let old = crate::purl::normalize(old);
            assert_eq!(previous(new), Ok(old), "{new}");
        }
        assert_eq!(
            previous("pkg:npm/%40a/b@1.0.0"),
            Ok(None),
            "the first release"
        );
        for unsupported in [
            "pkg:npm/%40a/b",
            "pkg:chrome-extension/abcdefghijklmnopabcdefghijklmnop@1.0",
            "pkg:gem/g@1.1.0?repository_url=https://x.example",
            "pkg:maven/com.g/a@1.1.0?repository_url=https://x.example",
        ] {
            assert_eq!(
                previous(unsupported),
                Err(Unresolved::Unsupported.into()),
                "{unsupported}"
            );
        }
        assert_eq!(
            previous("pkg:pub/broken@1.0.0"),
            Err(Unresolved::InvalidResponse.into())
        );
        assert!(matches!(
            previous("pkg:pub/down@1.0.0"),
            Err(ResolveError::Failed(_))
        ));
    }

    #[test]
    fn additional_registries_list_their_versions() {
        let net = Fixtures::default()
            .with(
                "https://registry.terraform.io/v1/providers/acme/cloud/versions",
                br#"{"versions":[{"version":"1.0.0"},{"version":"1.1.0"}]}"#,
            )
            .with(
                "https://addons.mozilla.org/api/v5/addons/addon/ext/versions/?page_size=50",
                br#"{"results":[{"version":"1.0.0"},{"version":"1.1.0"}]}"#,
            )
            .with(
                "https://api.wordpress.org/plugins/info/1.0/wp.json",
                br#"{"versions":{"1.0.0":"u","1.1.0":"u","trunk":"u"}}"#,
            )
            .with(
                "https://crandb.r-pkg.org/pkg/all",
                br#"{"versions":{"1.0":{},"1.1":{}}}"#,
            )
            .with(
                "https://api.anaconda.org/package/conda-forge/c",
                br#"{"files":[{"version":"1.0.0"},{"version":"1.1.0"}]}"#,
            )
            .with(
                "https://jsr.io/@std/path/meta.json",
                br#"{"versions":{"1.0.0":{},"1.0.5":{"yanked":true},"1.1.0":{}}}"#,
            )
            .with(
                "https://repo.clojars.org/ring/ring/maven-metadata.xml",
                b"<metadata><versions><version>1.0.0</version></versions></metadata>",
            )
            .with(
                "https://plugins.jetbrains.com/api/plugins/42/updates?size=50",
                br#"[{"version":"1.0.0"},{"version":"1.1.0"}]"#,
            )
            .with(
                "https://hub.docker.com/v2/repositories/library/nginx/tags?page_size=100",
                br#"{"results":[{"name":"1.26.0"},{"name":"1.27.0"},{"name":"latest"}]}"#,
            )
            .with(
                "https://quay.io/api/v1/repository/acme/app/tag/?limit=100&onlyActiveTags=true",
                br#"{"tags":[{"name":"1.0.0"},{"name":"1.1.0"}]}"#,
            )
            .with(
                "https://github.com/o/r/releases.atom",
                br#"<feed><entry><link href="https://github.com/o/r/releases/tag/v1.0.0"/></entry></feed>"#,
            );
        let previous = |purl: &str| previous_version(purl, &net, &BlobCache::disabled());
        for (new, old) in [
            (
                "pkg:terraform/acme/cloud@1.1.0",
                "pkg:terraform/acme/cloud@1.0.0",
            ),
            ("pkg:firefox/ext@1.1.0", "pkg:firefox/ext@1.0.0"),
            ("pkg:wordpress/wp@1.1.0", "pkg:wordpress/wp@1.0.0"),
            ("pkg:cran/pkg@1.1", "pkg:cran/pkg@1.0"),
            ("pkg:conda/c@1.1.0", "pkg:conda/c@1.0.0"),
            ("pkg:jsr/%40std/path@1.1.0", "pkg:jsr/%40std/path@1.0.0"),
            ("pkg:clojars/ring@1.1.0", "pkg:clojars/ring@1.0.0"),
            ("pkg:jetbrains/42@1.1.0", "pkg:jetbrains/42@1.0.0"),
            ("pkg:docker/nginx@1.27.0", "pkg:docker/nginx@1.26.0"),
            ("pkg:oci/nginx?tag=1.27.0", "pkg:oci/nginx?tag=1.26.0"),
            (
                "pkg:oci/app@1.1.0?repository_url=quay.io/acme/app",
                "pkg:oci/app@1.0.0?repository_url=quay.io/acme/app",
            ),
            ("pkg:github/o/r@v1.1.0", "pkg:github/o/r@v1.0.0"),
        ] {
            let old = crate::purl::normalize(old);
            assert_eq!(previous(new), Ok(old), "{new}");
        }
    }

    #[test]
    fn a_debian_release_is_its_source_and_its_builds() {
        let (orig, deb, ports, tar, dsc) = (
            "0a".repeat(20),
            "1b".repeat(20),
            "2c".repeat(20),
            "3d".repeat(20),
            "4e".repeat(20),
        );
        let info = |hash: &str, archive: &str, name: &str| {
            format!(r#""{hash}":[{{"archive_name":"{archive}","name":"{name}"}}]"#)
        };
        let source = format!(
            r#"{{"result":[{{"hash":"{orig}"}},{{"hash":"{tar}"}},{{"hash":"{dsc}"}}],"fileinfo":{{{},{},{}}}}}"#,
            info(&orig, "debian", "src_2.3.orig.tar.gz"),
            info(&tar, "debian", "src_2.3-46.debian.tar.xz"),
            info(&dsc, "debian", "src_2.3-46.dsc"),
        );
        let built = format!(
            r#"{{"result":[{{"hash":"{ports}","architecture":"amd64"}},{{"hash":"{deb}","architecture":"amd64"}}],"fileinfo":{{{},{}}}}}"#,
            info(&ports, "debian-ports", "bin_2.3-46+b1_amd64.deb"),
            info(&deb, "debian", "bin_2.3-46+b1_amd64.deb"),
        );
        let build = |version: &str, binary: &str| {
            format!(r#"{{"source":"src","version":"{version}","binary_version":"{binary}"}}"#)
        };
        let builds = format!(
            r#"{{"result":[{},{},{}]}}"#,
            build("2.3-46", "2.3-46+b1"),
            build("2.3-45", "2.3-45+b2"),
            build("2.3-45", "2.3-45"),
        );
        let net = Fixtures::default()
            .with(
                "https://snapshot.debian.org/mr/binary/bin/",
                builds.as_bytes(),
            )
            .with(
                "https://snapshot.debian.org/mr/package/src/2.3-46/srcfiles?fileinfo=1",
                source.as_bytes(),
            )
            .with(
                "https://snapshot.debian.org/mr/binary/bin/2.3-46%2Bb1/binfiles?fileinfo=1",
                built.as_bytes(),
            );
        let cache = BlobCache::disabled();
        let artifacts = |purl: &str| {
            resolve_artifacts(&RefLocator::Purl(purl.into()), &net, &cache).map(|matrix| {
                let preferred = matrix
                    .preferred()
                    .map(|c| (c.file_name.clone(), c.url.clone()));
                (matrix.candidates.len(), preferred)
            })
        };
        let file = |name: &str, hash: &str| {
            Some((
                name.to_owned(),
                format!("https://snapshot.debian.org/file/{hash}"),
            ))
        };
        let package = "pkg:deb/debian/bin@2.3-46";
        assert_eq!(
            artifacts(package),
            Ok((4, file("bin_2.3-46+b1_amd64.deb", &deb)))
        );
        assert_eq!(
            artifacts(&format!("{package}?arch=source")),
            Ok((3, file("src_2.3-46.debian.tar.xz", &tar)))
        );
        assert_eq!(artifacts(&format!("{package}?arch=arm64")), Ok((1, None)));
        assert_eq!(artifacts("pkg:deb/ubuntu/bin@2.3-46"), Ok((0, None)));
        assert_eq!(
            previous_version(&format!("{package}?arch=source"), &net, &cache),
            Ok(Some("pkg:deb/debian/bin@2.3-45?arch=source".into())),
            "a rebuild is no release"
        );
    }

    #[test]
    fn golang_previous_version_recovers_canonical_case() {
        let net = Fixtures::default()
            .refusing_with_body(
                "https://proxy.golang.org/github.com/burntsushi/toml/@v/v1.4.0.info",
                410,
                b"not found: module declares its path as: github.com/BurntSushi/toml but was required as: github.com/burntsushi/toml",
            )
            .with(
                "https://proxy.golang.org/github.com/!burnt!sushi/toml/@v/list",
                b"v1.3.2\nv1.4.0\n",
            );
        assert_eq!(
            previous_version(
                "pkg:golang/github.com/burntsushi/toml@v1.4.0",
                &net,
                &BlobCache::disabled()
            ),
            Ok(Some("pkg:golang/github.com/burntsushi/toml@v1.3.2".into()))
        );
    }

    #[test]
    fn github_previous_version_uses_api_and_falls_back_to_tags() {
        let with_releases = Fixtures::default().with_github_token().with(
            "https://api.github.com/repos/o/r/releases?per_page=100",
            br#"[{"tag_name":"v2.0.0","draft":false},{"tag_name":"v1.9.5","draft":true},{"tag_name":"v1.9.0","draft":false}]"#,
        );
        assert_eq!(
            previous_version(
                "pkg:github/o/r@v2.0.0",
                &with_releases,
                &BlobCache::disabled()
            ),
            Ok(Some("pkg:github/o/r@v1.9.0".into())),
            "draft releases are skipped"
        );

        let tags_only = Fixtures::default()
            .with_github_token()
            .with(
                "https://api.github.com/repos/o/t/releases?per_page=100",
                b"[]",
            )
            .with(
                "https://api.github.com/repos/o/t/tags?per_page=100",
                br#"[{"name":"release-2.0.0"},{"name":"release-1.8.0"}]"#,
            );
        assert_eq!(
            previous_version(
                "pkg:github/o/t@release-2.0.0",
                &tags_only,
                &BlobCache::disabled()
            ),
            Ok(Some("pkg:github/o/t@release-1.8.0".into())),
            "falls back to tags when releases is empty"
        );

        let atom_tags = Fixtures::default()
            .with("https://github.com/o/a/releases.atom", b"<feed></feed>")
            .with(
                "https://github.com/o/a/tags.atom",
                br#"<feed><entry><link href="https://github.com/o/a/releases/tag/v1.0.0"/></entry></feed>"#,
            );
        assert_eq!(
            previous_version("pkg:github/o/a@v1.1.0", &atom_tags, &BlobCache::disabled()),
            Ok(Some("pkg:github/o/a@v1.0.0".into())),
            "anonymous falls back from releases.atom to tags.atom"
        );
    }

    #[test]
    fn vscode_marketplace_lists_previous_version() {
        let net = Fixtures::default().with(
            "https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery",
            br#"{"results":[{"extensions":[{"versions":[{"version":"1.2.0"},{"version":"1.1.0"}]}]}]}"#,
        );
        assert_eq!(
            previous_version(
                "pkg:vscode-extension/pub/ext@1.2.0?platform=linux-x64",
                &net,
                &BlobCache::disabled()
            ),
            Ok(Some(
                "pkg:vscode-extension/pub/ext@1.1.0?platform=linux-x64".into()
            ))
        );
    }
}
