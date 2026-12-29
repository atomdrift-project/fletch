//! Go modules (proxy.golang.org): registry metadata and artifact resolution.

use filefacts::{Ecosystem, Registry};
use serde::Deserialize;

use crate::ecosystem::{Coordinates, decode, fetch_json, unix_secs};
use crate::fetch::{
    ArtifactCandidate, ArtifactKind, BlobCache, CachedMeta, Fetch, FetchError, Request,
    cached_metadata_status, deterministic_artifacts, now, percent_decode, repository_base,
    safe_coordinate, sha256_hex, store_metadata,
};
use crate::purl::Purl;
use crate::registry::RegistryError;

/// Go module zips: the proxy's URL for the module path as written, unless
/// the proxy's refusal names the spelling it wants ([`goproxy_canonical_path`]),
/// in which case the candidate is built for that spelling.
///
/// Never an error: a proxy that cannot be asked leaves the path as written,
/// and the fetch reports the proxy's failure.
#[expect(
    clippy::unnecessary_wraps,
    reason = "shaped to fit the resolution table"
)]
pub(crate) fn golang_artifacts(
    c: &Coordinates<'_>,
    net: &dyn Fetch,
    cache: &BlobCache,
) -> Result<Vec<ArtifactCandidate>, RegistryError> {
    let (purl, path, version) = (c.purl(), c.path(), c.encoded_version());
    let respelled = match goproxy_canonical_path(path, version, net, cache) {
        ProxySpelling::Respelled(respelled) if respelled != path => respelled,
        _ => return Ok(deterministic_artifacts(purl, ArtifactKind::Zip)),
    };
    // The canonical string opens with the path as written; anything after it
    // (version, qualifiers, subpath) carries over to the proxy's spelling.
    let canonical = purl.to_string();
    let Some(proxy_spelled) = canonical
        .strip_prefix(&format!("pkg:golang/{path}"))
        .and_then(|tail| Purl::parse(&format!("pkg:golang/{respelled}{tail}")).ok())
    else {
        tracing::debug!(
            path = %path.escape_debug(),
            canonical = %respelled.escape_debug(),
            "go proxy spelling does not form a PURL; using the path as written"
        );
        return Ok(deterministic_artifacts(purl, ArtifactKind::Zip));
    };
    Ok(deterministic_artifacts(&proxy_spelled, ArtifactKind::Zip))
}

/// What [`goproxy_canonical_path`] learned about a module path.
#[derive(Debug, PartialEq, Eq)]
enum ProxySpelling {
    /// The path as given: the proxy serves it, or could not be asked.
    AsGiven,
    /// The spelling the proxy serves, as its refusal named it or an earlier
    /// probe cached it (which may be the path as given).
    Respelled(String),
    /// The proxy refused the path as given and named no alternative: that
    /// status, so the caller need not ask the same question again (each proxy
    /// miss costs it a second or more upstream).
    Refused(u16),
}

/// The spelling of a Go module path that proxy.golang.org will serve.
///
/// Module paths are case-sensitive and the proxy encodes uppercase as `!x`,
/// but a PURL can arrive lowercased — a producer that normalizes names does
/// it to every ecosystem alike — and then every request for
/// `gitlab.com/nebulouslabs/sia` is a 404 that costs the proxy an upstream
/// round trip (1–5 s, measured) and costs the caller the artifact: a
/// metadata-only verdict on a package whose bytes were one letter-case away.
/// The proxy's refusal body says which spelling it wanted, in one of two
/// forms — a vanity/host import redirect (`meta tag gitlab.com/NebulousLabs/Sia
/// did not match import path gitlab.com/nebulouslabs/sia`) or the module's own
/// `go.mod` (`module declares its path as: X but was required as: Y`). Only
/// a spelling that differs from the given one by letter case is accepted
/// (a rename is a different module, not this one respelled), and the answer
/// is cached for the metadata TTL so the miss is paid once per module.
///
/// A successful probe is filed under the `.info` / `@latest` document's
/// own cache key, so the registry read that follows is a hit, not a second
/// request.
fn goproxy_canonical_path(
    path: &str,
    version: Option<&str>,
    net: &dyn Fetch,
    cache: &BlobCache,
) -> ProxySpelling {
    let key = sha256_hex(format!("meta:goproxy-canonical:{path}").as_bytes());
    if let Some((bytes, _)) = cache.fresh(&key, cache.meta_ttl())
        && let Ok(known) = String::from_utf8(bytes)
        && !known.is_empty()
    {
        return ProxySpelling::Respelled(known);
    }
    let escaped = goproxy_escape(path);
    let url = match version {
        Some(v) => format!(
            "https://proxy.golang.org/{escaped}/@v/{}.info",
            goproxy_escape(v)
        ),
        None => format!("https://proxy.golang.org/{escaped}/@latest"),
    };
    let fetched = match net.send(&Request::get(&url).any_status()) {
        Ok(fetched) => fetched,
        Err(error) => {
            tracing::debug!(
                url,
                %error,
                "go proxy spelling probe failed; using the path as written"
            );
            return ProxySpelling::AsGiven;
        }
    };
    if (200..300).contains(&fetched.status) {
        store_metadata(&url, &fetched, cache);
        remember_goproxy_path(&key, path, &url, cache);
        return ProxySpelling::AsGiven;
    }
    match goproxy_declared_path(path, &String::from_utf8_lossy(&fetched.bytes)) {
        Some(canonical) => {
            tracing::debug!(
                path = %path.escape_debug(),
                canonical = %canonical.escape_debug(),
                "go proxy refusal names the module's spelling"
            );
            remember_goproxy_path(&key, &canonical, &url, cache);
            ProxySpelling::Respelled(canonical)
        }
        None => ProxySpelling::Refused(fetched.status),
    }
}

/// File `canonical`, the spelling the proxy serves for the probe `url`, under
/// `key`, so the next lookup of the module skips the probe.
fn remember_goproxy_path(key: &str, canonical: &str, url: &str, cache: &BlobCache) {
    let meta = CachedMeta {
        fetched_at: now(),
        status: 200,
        final_url: url.to_string(),
        ..CachedMeta::default()
    };
    cache.put(key, canonical.as_bytes(), &meta);
}

/// The module path a proxy.golang.org refusal names, when it is `given`
/// respelled: the same path letter-case-insensitively, or a prefix of it
/// (an import redirect names the repository module; the remainder of the
/// given path is a package inside it and carries over).
fn goproxy_declared_path(given: &str, body: &str) -> Option<String> {
    const MARKERS: [&str; 2] = ["meta tag ", "module declares its path as: "];
    let named = MARKERS.iter().find_map(|marker| {
        let start = body.find(marker)? + marker.len();
        let rest = &body[start..];
        let end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
        let candidate = rest[..end].trim_end_matches(',');
        (!candidate.is_empty()).then(|| candidate.to_string())
    })?;
    if !safe_coordinate(&named) || named == given {
        return None;
    }
    if named.eq_ignore_ascii_case(given) {
        return Some(named);
    }
    let (head, tail) = given.split_at_checked(named.len())?;
    (head.eq_ignore_ascii_case(&named) && tail.starts_with('/')).then(|| format!("{named}{tail}"))
}

/// GOPROXY case-encoding: every unescaped uppercase ASCII letter becomes `!`
/// followed by its lowercase form, so module paths can't collide on
/// case-insensitive file systems (`github.com/BurntSushi/toml` →
/// `github.com/!burnt!sushi/toml`).
///
/// A PURL is already percent-encoded. Its `%HH` triplets are URL escapes, not
/// native module text, and must pass through atomically: turning the `B` in
/// `%2B` into `!b` changes `+` into the invalid URL text `%2!b`. This matters
/// for every Go `+incompatible` version, and applies equally to escapes in a
/// module path or any future version spelling.
pub(crate) fn goproxy_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            let mut rest = chars.clone();
            if let (Some(hi), Some(lo)) = (rest.next(), rest.next())
                && hi.is_ascii_hexdigit()
                && lo.is_ascii_hexdigit()
            {
                out.push(c);
                out.push(hi);
                out.push(lo);
                chars = rest;
                continue;
            }
        }
        if c.is_ascii_uppercase() {
            out.push('!');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// Every version the Go module proxy lists for `c`, resolving the proxy's
/// case-sensitive module spelling when talking to `proxy.golang.org` so
/// lowercased PURLs still find their `/@v/list`.
pub(crate) fn versions(
    c: &Coordinates<'_>,
    net: &dyn Fetch,
    cache: &BlobCache,
) -> Result<Vec<String>, RegistryError> {
    let repository =
        repository_base(c.purl(), "https://proxy.golang.org").ok_or(RegistryError::OffRegistry)?;
    let path = if repository == "https://proxy.golang.org" {
        match goproxy_canonical_path(c.path(), c.encoded_version(), net, cache) {
            ProxySpelling::Respelled(respelled) => respelled,
            ProxySpelling::AsGiven | ProxySpelling::Refused(_) => c.path().to_owned(),
        }
    } else {
        c.path().to_owned()
    };
    let module = goproxy_escape(&path);
    let url = format!("{repository}/{module}/@v/list");
    let list = cached_metadata_status(&url, &[], net, cache)?;
    Ok(String::from_utf8_lossy(&list)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect())
}

/// Go modules: the module proxy serves a per-version `.info` (and an `@latest`)
/// document with the version and its commit time — the only registry facts Go
/// exposes. The module path is GOPROXY case-encoded, in the spelling the proxy
/// serves ([`goproxy_canonical_path`]). `Origin.URL` recovers the backing VCS
/// repository.
///
/// A requested release the proxy refuses (404, 410, or its 403 malware
/// takedown) is still reported, from the module's `@latest` record: the
/// release asked about, undated, with `version_removed` set and
/// `security_hold` saying whether the refusal was the takedown. Only a refusal
/// is evidence of removal; a proxy that could not be asked is an error.
pub(crate) fn lookup(
    c: &Coordinates<'_>,
    net: &dyn Fetch,
    cache: &BlobCache,
) -> Result<Registry, RegistryError> {
    let spelling = goproxy_canonical_path(c.path(), c.encoded_version(), net, cache);
    let path = match &spelling {
        ProxySpelling::Respelled(path) => path,
        ProxySpelling::AsGiven | ProxySpelling::Refused(_) => c.path(),
    };
    let escaped = goproxy_escape(path);
    // The record is named by the decoded path, in the proxy's spelling, which
    // may differ from the PURL's by letter case.
    let name = percent_decode(path);
    let latest_url = format!("https://proxy.golang.org/{escaped}/@latest");

    // A versionless lookup asks the proxy what the current release is, so the
    // answer names itself in both fields.
    let (Some(version), Some(encoded_version)) = (c.version(), c.encoded_version()) else {
        let mut record = golang_record(&name, fetch_json(&latest_url, net, cache)?);
        record.latest_version = Some(record.version.clone()).filter(|v| !v.is_empty());
        record.version_removed = Some(false);
        record.security_hold = Some(false);
        return Ok(record);
    };

    let info_url = format!(
        "https://proxy.golang.org/{escaped}/@v/{}.info",
        goproxy_escape(encoded_version)
    );
    // A refusal is the answer here, so the read keeps its status. When the
    // probe above was refused outright, that refusal is this answer: asking
    // again would cost the proxy another upstream round trip for the same 404.
    let info = match spelling {
        ProxySpelling::Refused(status) => Err(FetchError::Status(status)),
        ProxySpelling::AsGiven | ProxySpelling::Respelled(_) => {
            cached_metadata_status(&info_url, &[], net, cache)
        }
    };
    let refusal = match info {
        Ok(bytes) => {
            let mut record = golang_record(&name, decode(&info_url, &bytes)?);
            record.version_removed = Some(false);
            record.security_hold = Some(false);
            return Ok(record);
        }
        Err(FetchError::Status(status @ (GOPROXY_WITHHELD | 404 | 410))) => status,
        // Unreachable, overloaded, rate-limited: the proxy has said nothing
        // about this release, so there is no removal to report.
        Err(failure) => return Err(failure.into()),
    };

    // The proxy serves a release's `.info` and `.zip` from the same index
    // entry, so a refused `.info` means the bytes are gone too. The module's
    // own `@latest` still says the module exists, which is what makes this a
    // removed release rather than an unknown module.
    tracing::debug!(
        url = %info_url,
        status = refusal,
        "go proxy refused the release; reporting it removed from the module's @latest record"
    );
    let mut record = golang_record(&name, fetch_json(&latest_url, net, cache)?);
    record.latest_version = Some(std::mem::take(&mut record.version)).filter(|v| !v.is_empty());
    // The release asked about, not the one the proxy offered instead. Its
    // publish time lives in the record being withheld.
    record.version = version.to_string();
    record.published_at = None;
    record.version_removed = Some(true);
    // Only the status tells a version the proxy does not have (404, 410) from
    // one it will not serve (403: "the module proxy considers this module to
    // be malicious") — the Go analogue of npm's security-holding tombstone.
    record.security_hold = Some(refusal == GOPROXY_WITHHELD);
    Ok(record)
}

/// The status proxy.golang.org answers for a module it has taken down for
/// malware, as against the 404 it gives for one it simply does not hold.
const GOPROXY_WITHHELD: u16 = 403;

/// The registry facts one proxy document carries about the module `name`.
/// `version_removed` and `latest_version` are left to the caller, the only
/// side that knows whether this document describes the release that was
/// asked about.
fn golang_record(name: &str, doc: VersionInfo) -> Registry {
    let mut record = Registry::new(Ecosystem::Golang, name);
    record.version = doc.version.unwrap_or_default();
    record.published_at = doc.time.as_deref().and_then(unix_secs);
    record.repository = doc.origin.and_then(|o| o.url);
    record
}

/// A module proxy `.info` (or `@latest`) document: one version of a module.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct VersionInfo {
    version: Option<String>,
    time: Option<String>,
    origin: Option<Origin>,
}

/// Where the proxy fetched the version from.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Origin {
    #[serde(rename = "URL")]
    url: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ecosystem::look;
    use crate::fetch::resolve;
    use crate::fetch::resolve_artifacts;
    use filefacts::RefLocator;

    use crate::fetch::{BlobCache, Fixtures};

    #[test]
    fn the_record_is_named_by_the_decoded_module_path() {
        let info = br#"{"Version":"v1.0.0","Time":"2021-04-23T10:00:00Z"}"#;
        let net =
            Fixtures::default().with("https://proxy.golang.org/example.com/a%2Bb/@latest", info);
        let r = look("pkg:golang/example.com/a%2Bb", &net).expect("registry");
        assert_eq!(r.name, "example.com/a+b");
    }

    #[test]
    fn resolve_golang_module_to_goproxy_zip_with_case_encoding() {
        assert_eq!(
            resolve(&RefLocator::Purl(
                "pkg:golang/github.com/BurntSushi/toml@v1.4.0".into()
            )),
            Some("https://proxy.golang.org/github.com/!burnt!sushi/toml/@v/v1.4.0.zip".to_string())
        );
        // A pseudo-version resolves verbatim (no uppercase to encode).
        assert_eq!(
            resolve(&RefLocator::Purl(
                "pkg:golang/codeberg.org/a/b@v0.0.0-20260507212222-cbe932efc123".into()
            )),
            Some(
                "https://proxy.golang.org/codeberg.org/a/b/@v/v0.0.0-20260507212222-cbe932efc123.zip"
                    .to_string()
            )
        );
        // Canonical PURLs percent-encode `+`. The escape is already valid URL
        // syntax and GOPROXY's case transform must not rewrite its hex digits.
        assert_eq!(
            resolve(&RefLocator::Purl(
                "pkg:golang/github.com/gofrs/uuid@v4.4.0%2Bincompatible".into()
            )),
            Some(
                "https://proxy.golang.org/github.com/gofrs/uuid/@v/v4.4.0%2Bincompatible.zip"
                    .to_string()
            )
        );
        // The rule is about percent triplets, not this one suffix: escapes in
        // either component survive while ordinary uppercase text is encoded.
        assert_eq!(
            goproxy_escape("Example.com/A%2FB@v1%2bmeta"),
            "!example.com/!a%2F!b@v1%2bmeta"
        );
        // Without a version there is no fetchable artifact.
        assert_eq!(
            resolve(&RefLocator::Purl("pkg:golang/golang.org/x/net".into())),
            None
        );
    }

    /// The proxy's refusal names the spelling it wanted; only a letter-case
    /// respelling of the path asked for is taken as this module's.
    #[test]
    fn goproxy_declared_path_accepts_case_variants_only() {
        let meta = "not found: gitlab.com/nebulouslabs/sia@v1.5.5: unrecognized import path \
            \"gitlab.com/nebulouslabs/sia\": parse https://gitlab.com/nebulouslabs/sia?go-get=1: \
            no go-import meta tags (meta tag gitlab.com/NebulousLabs/Sia did not match import \
            path gitlab.com/nebulouslabs/sia)";
        assert_eq!(
            goproxy_declared_path("gitlab.com/nebulouslabs/sia", meta).as_deref(),
            Some("gitlab.com/NebulousLabs/Sia")
        );
        // An import redirect names the repository module; a package inside
        // it keeps its tail.
        assert_eq!(
            goproxy_declared_path("gitlab.com/nebulouslabs/sia/modules/host", meta).as_deref(),
            Some("gitlab.com/NebulousLabs/Sia/modules/host")
        );
        let gomod = "go.mod has post-v0 module path: module declares its path as: \
            github.com/BurntSushi/toml\n\tbut was required as: github.com/burntsushi/toml";
        assert_eq!(
            goproxy_declared_path("github.com/burntsushi/toml", gomod).as_deref(),
            Some("github.com/BurntSushi/toml")
        );
        // A rename is another module, not this one respelled.
        let renamed = "module declares its path as: github.com/IBM/sarama\n\tbut was \
            required as: github.com/shopify/sarama";
        assert_eq!(
            goproxy_declared_path("github.com/shopify/sarama", renamed),
            None
        );
        // No hint at all.
        assert_eq!(
            goproxy_declared_path(
                "github.com/hatch1fy/errors",
                "not found: could not read Username"
            ),
            None
        );
        // The spelling asked for is already the one named.
        assert_eq!(
            goproxy_declared_path("gitlab.com/NebulousLabs/Sia", meta),
            None
        );
    }

    /// A lowercased module path resolves through the refusal to the
    /// spelling the proxy serves, and the zip candidate is built for it.
    #[test]
    fn golang_artifacts_recover_case_from_the_proxy_refusal() {
        let body = "not found: gitlab.com/nebulouslabs/sia@v1.5.5: no go-import meta tags \
            (meta tag gitlab.com/NebulousLabs/Sia did not match import path \
            gitlab.com/nebulouslabs/sia)";
        let net = Fixtures::default().refusing_with_body(
            "https://proxy.golang.org/gitlab.com/nebulouslabs/sia/@v/v1.5.5.info",
            404,
            body.as_bytes(),
        );
        let cache = BlobCache::disabled();
        assert_eq!(
            goproxy_canonical_path("gitlab.com/nebulouslabs/sia", Some("v1.5.5"), &net, &cache),
            ProxySpelling::Respelled("gitlab.com/NebulousLabs/Sia".to_string())
        );
        let matrix = resolve_artifacts(
            &RefLocator::Purl("pkg:golang/gitlab.com/nebulouslabs/sia@v1.5.5".into()),
            &net,
            &cache,
        )
        .expect("matrix");
        let urls: Vec<&str> = matrix.candidates.iter().map(|c| c.url.as_str()).collect();
        assert_eq!(
            urls,
            ["https://proxy.golang.org/gitlab.com/!nebulous!labs/!sia/@v/v1.5.5.zip"]
        );
    }

    /// A refusal that names nothing is reported once, so the registry read
    /// that follows does not ask the proxy the same question again.
    #[test]
    fn goproxy_canonical_path_reports_a_bare_refusal() {
        let net = Fixtures::default().refusing_with_body(
            "https://proxy.golang.org/github.com/hatch1fy/errors/@v/v0.2.0.info",
            404,
            b"not found: could not read Username",
        );
        assert_eq!(
            goproxy_canonical_path(
                "github.com/hatch1fy/errors",
                Some("v0.2.0"),
                &net,
                &BlobCache::disabled(),
            ),
            ProxySpelling::Refused(404)
        );
        let matrix = resolve_artifacts(
            &RefLocator::Purl("pkg:golang/github.com/hatch1fy/errors@v0.2.0".into()),
            &net,
            &BlobCache::disabled(),
        )
        .expect("matrix");
        assert_eq!(
            matrix.candidates[0].url,
            "https://proxy.golang.org/github.com/hatch1fy/errors/@v/v0.2.0.zip"
        );
    }

    #[test]
    fn golang_proxy_info_normalizes() {
        let info = serde_json::json!({
            "Version": "v1.12.0", "Time": "2021-04-23T10:00:00Z",
            "Origin": {"VCS": "git", "URL": "https://github.com/gin-gonic/gin"}
        })
        .to_string();
        let net = Fixtures::default().with(
            "https://proxy.golang.org/github.com/gin-gonic/gin/@latest",
            info.as_bytes(),
        );
        let r = look("pkg:golang/github.com/gin-gonic/gin", &net).expect("registry");
        assert_eq!(r.ecosystem, Ecosystem::Golang);
        assert_eq!(r.version, "v1.12.0");
        assert_eq!(r.published_at, Some(1_619_172_000));
        assert_eq!(
            r.repository.as_deref(),
            Some("https://github.com/gin-gonic/gin")
        );
    }

    #[test]
    fn golang_proxy_info_preserves_percent_encoded_version() {
        let info = serde_json::json!({
            "Version": "v4.4.0+incompatible", "Time": "2021-04-23T10:00:00Z"
        })
        .to_string();
        let net = Fixtures::default().with(
            "https://proxy.golang.org/github.com/gofrs/uuid/@v/v4.4.0%2Bincompatible.info",
            info.as_bytes(),
        );
        let r = look(
            "pkg:golang/github.com/gofrs/uuid@v4.4.0%2Bincompatible",
            &net,
        )
        .expect("registry");
        assert_eq!(r.version, "v4.4.0+incompatible");
        assert_eq!(r.version_removed, Some(false));
    }

    /// A lowercased PURL reaches the proxy as a spelling it refuses; the
    /// refusal names the real one and the record is that module's.
    #[test]
    fn golang_lowercased_path_resolves_to_the_proxy_spelling() {
        let info = serde_json::json!({
            "Version": "v1.5.5", "Time": "2021-04-23T10:00:00Z",
            "Origin": {"VCS": "git", "URL": "https://gitlab.com/NebulousLabs/Sia"}
        })
        .to_string();
        let net = Fixtures::default()
            .refusing_with_body(
                "https://proxy.golang.org/gitlab.com/nebulouslabs/sia/@v/v1.5.5.info",
                404,
                b"no go-import meta tags (meta tag gitlab.com/NebulousLabs/Sia did not match \
                  import path gitlab.com/nebulouslabs/sia)",
            )
            .with(
                "https://proxy.golang.org/gitlab.com/!nebulous!labs/!sia/@v/v1.5.5.info",
                info.as_bytes(),
            );
        let r = look("pkg:golang/gitlab.com/nebulouslabs/sia@v1.5.5", &net).expect("registry");
        assert_eq!(r.name, "gitlab.com/NebulousLabs/Sia");
        assert_eq!(r.version, "v1.5.5");
        assert_eq!(r.version_removed, Some(false));
        assert_eq!(
            r.repository.as_deref(),
            Some("https://gitlab.com/NebulousLabs/Sia")
        );
    }

    /// A release the proxy will not serve still yields the module's record,
    /// marked removed — the same shape npm answers with for an unpublished
    /// version.
    #[test]
    fn golang_unservable_version_falls_back_to_the_module_record() {
        let latest = serde_json::json!({
            "Version": "v1.5.9", "Time": "2021-04-23T10:00:00Z",
            "Origin": {"VCS": "git", "URL": "https://gitlab.com/NebulousLabs/Sia"}
        })
        .to_string();
        // Only `@latest` answers: the proxy refuses the release's `.info` as
        // gone (the protocol's other "not found", beside 404).
        let net = Fixtures::default()
            .refusing(
                "https://proxy.golang.org/gitlab.com/!nebulous!labs/!sia/@v/v1.5.5-rc2.info",
                410,
            )
            .with(
                "https://proxy.golang.org/gitlab.com/!nebulous!labs/!sia/@latest",
                latest.as_bytes(),
            );
        let r = look("pkg:golang/gitlab.com/NebulousLabs/Sia@v1.5.5-rc2", &net).expect("registry");
        assert_eq!(r.version, "v1.5.5-rc2", "the release asked about");
        assert_eq!(r.latest_version.as_deref(), Some("v1.5.9"));
        assert_eq!(r.version_removed, Some(true));
        assert_eq!(r.published_at, None, "not knowable without the .info");
        assert_eq!(
            r.repository.as_deref(),
            Some("https://gitlab.com/NebulousLabs/Sia")
        );
        assert_eq!(r.security_hold, Some(false), "absent, not withheld");
    }

    /// The proxy's malware refusal is a verdict, not an absence. Without this
    /// the fallback above would report a module Go has taken down as merely
    /// unpublished, and a consumer reading `security_hold` as hostile would
    /// see nothing at all.
    #[test]
    fn golang_proxy_security_refusal_is_a_hold() {
        let latest = serde_json::json!({
            "Version": "v0.74.0", "Time": "2026-08-14T10:24:58Z",
            "Origin": {"VCS": "git", "URL": "https://github.com/aquasecurity/trivy"}
        })
        .to_string();
        // proxy.golang.org answers 403 here. The body explains it to a human
        // ("SECURITY ERROR / The module proxy considers this module to be
        // malicious"), but an HTTP client discards the body of a refusal, so
        // the status is the whole of what reaches us — which is what this
        // fixture reproduces.
        let net = Fixtures::default()
            .refusing(
                "https://proxy.golang.org/github.com/aquasecurity/trivy/@v/v0.69.4.info",
                403,
            )
            .with(
                "https://proxy.golang.org/github.com/aquasecurity/trivy/@latest",
                latest.as_bytes(),
            );
        let r = look("pkg:golang/github.com/aquasecurity/trivy@v0.69.4", &net).expect("registry");
        assert_eq!(r.version, "v0.69.4");
        assert_eq!(r.security_hold, Some(true));
        assert_eq!(r.version_removed, Some(true), "no bytes either way");
    }

    /// And the ordinary refusal is not one. 404 is what the proxy says about
    /// the great majority of missing releases; reading that as a malware
    /// verdict would drown the real ones.
    #[test]
    fn golang_missing_version_is_not_a_hold() {
        let latest = serde_json::json!({"Version": "v1.5.9"}).to_string();
        let net = Fixtures::default()
            .refusing("https://proxy.golang.org/example.com/m/@v/v9.9.9.info", 404)
            .with(
                "https://proxy.golang.org/example.com/m/@latest",
                latest.as_bytes(),
            );
        let r = look("pkg:golang/example.com/m@v9.9.9", &net).expect("registry");
        assert_eq!(r.version_removed, Some(true));
        assert_eq!(r.security_hold, Some(false));
    }

    /// A proxy that could not be asked has not refused anything. Reporting
    /// the release removed would stop a caller fetching bytes that are very
    /// likely there, so the lookup fails instead, and the caller fails open.
    #[test]
    fn golang_unreachable_info_is_not_a_removal() {
        let info = "https://proxy.golang.org/example.com/m/@v/v1.0.0.info";
        let latest = serde_json::json!({"Version": "v1.5.9"}).to_string();
        let lookup = |net: Fixtures| {
            let net = net.with(
                "https://proxy.golang.org/example.com/m/@latest",
                latest.as_bytes(),
            );
            look("pkg:golang/example.com/m@v1.0.0", &net)
        };
        assert_eq!(
            lookup(Fixtures::default().refusing(info, 503)).err(),
            Some(RegistryError::Unavailable(FetchError::Status(503)))
        );
        assert!(matches!(
            lookup(Fixtures::default()),
            Err(RegistryError::Unavailable(FetchError::Transport(_)))
        ));
        assert!(matches!(
            lookup(Fixtures::default().with(info, b"<html>")),
            Err(RegistryError::Malformed { .. })
        ));
    }

    /// A module the proxy does not know at all still has no record: there is
    /// no package here to report facts about, and inventing one would turn "not
    /// a module" into "a module with nothing in it".
    #[test]
    fn golang_unknown_module_stays_unknown() {
        let net = Fixtures::default();
        assert!(look("pkg:golang/example.invalid/nope@v1.0.0", &net).is_err());
    }
}
