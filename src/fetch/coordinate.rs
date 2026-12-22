//! Coordinate helpers: a PURL's registry base, and the vetting that keeps a
//! coordinate from restructuring a registry URL.

use crate::purl::Purl;

/// Whether a URL names a web scheme this module's own client can carry.
/// Compared ASCII-case-insensitively, since schemes are.
pub(crate) fn is_web_scheme(url: &str) -> bool {
    let b = url.as_bytes();
    b.get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
        || b.get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
}

/// Whether `url` parses as an absolute URL whose host is exactly `host` (ASCII
/// case-insensitive). The single answer to "does this URL point at X": a
/// substring test would accept `https://evil.example/aur.archlinux.org`.
pub(crate) fn url_host_is(url: &str, host: &str) -> bool {
    url::Url::parse(url).is_ok_and(|u| u.host_str().is_some_and(|h| h.eq_ignore_ascii_case(host)))
}

/// Whether `url` is an absolute `http`/`https` URL with a host.
pub(crate) fn is_http_url(url: &str) -> bool {
    url::Url::parse(url)
        .is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
}

/// The registry base URL: the PURL's `repository_url` qualifier when it names
/// a web URL, `default` when it is absent, and `None` for any other scheme.
///
/// Callers append the package's path, so a base with a query or fragment is
/// refused too: it would swallow that path, and the document it names itself
/// (`https://registry.npmjs.org/evil/-/evil-1.0.0.tgz#`) would be fetched and
/// filed as the package the PURL names.
pub(crate) fn repository_base(purl: &Purl, default: &str) -> Option<String> {
    match purl.qualifier("repository_url") {
        Some(repository) if is_web_scheme(repository) && !repository.contains(['?', '#']) => {
            Some(repository.trim_end_matches('/').to_string())
        }
        Some(_) => None,
        None => Some(default.to_string()),
    }
}

/// Whether a Cargo `repository_url` names crates.io itself (any crates.io
/// host, git or sparse), so the public download and API endpoints apply. The
/// same policy decides whether the registry record is crates.io's, so the
/// bytes and the reputation always describe one registry.
pub(crate) fn is_crates_io(repository: &str) -> bool {
    crate::registry::repository_is_public("cargo", repository)
}

/// Whether a decoded PURL qualifier can safely be embedded as one artifact
/// filename component. Reject separators and URL delimiters instead of letting
/// a crafted classifier/type change the Maven repository path — `%` too, as the
/// value is already decoded and interpolated raw, so a doubly-encoded
/// `%252F..%252F` would otherwise arrive as an encoded traversal.
pub(crate) fn safe_filename_part(value: &str) -> bool {
    !value.is_empty()
        && !value
            .bytes()
            .any(|b| matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%'))
}

/// Whether a PURL's coordinate path or version may be interpolated into a
/// registry URL.
///
/// Every ecosystem builds its endpoint by `format!`-ing these straight into a
/// path or query, and they come from a scanned manifest — attacker-controlled.
/// The literal `https://host/` prefix means no value can move the *host*, but
/// it can still restructure the rest of the URL: `..` climbs out of the
/// intended path, `?`/`#` truncate it into a query or fragment, and `\` is a
/// path separator under the WHATWG rules the URL parser applies. The result is
/// a record whose bytes came from somewhere other than the coordinate it is
/// filed under — provenance the whole tool rests on.
///
/// Rejecting is safe: no registry issues a name or version containing these,
/// so a coordinate that does is not a package. It resolves to
/// [`Unresolved::UnsafeCoordinate`](crate::fetch::Unresolved::UnsafeCoordinate) and is recorded,
/// never silently dropped.
pub(crate) fn safe_coordinate(value: &str) -> bool {
    safe_coordinate_inner(value, false)
}

/// [`safe_coordinate`] over a PURL's coordinate path and version, as every
/// resolver that builds a URL from them applies it. Only a Maven version may
/// carry an encoded space.
pub(crate) fn safe_purl_coordinates(ty: &str, path: &str, version: Option<&str>) -> bool {
    safe_coordinate(path) && version.is_none_or(|v| safe_coordinate_inner(v, ty == "maven"))
}

fn safe_coordinate_inner(value: &str, allow_encoded_space: bool) -> bool {
    let decoded = percent_decode(value);
    value.bytes().filter(|byte| *byte == b'/').count()
        == decoded.bytes().filter(|byte| *byte == b'/').count()
        && !decoded
            .split('/')
            .any(|segment| segment == ".." || segment == ".")
        && !value
            .bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b' ' | b'\\' | b'?' | b'#' | b'"'))
        && !decoded.bytes().any(|b| {
            b.is_ascii_control()
                || matches!(b, b'\\' | b'?' | b'#' | b'"')
                || (b == b' ' && !allow_encoded_space)
        })
}

/// Decode percent-escapes (`%2F` → '/'). Malformed escapes pass through
/// literally rather than failing — a best-effort mirror of how lenient purl
/// parsers treat them.
pub(crate) fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let decoded = (b[i] == b'%')
            .then(|| b.get(i + 1..i + 3).and_then(crate::purl::hex_pair))
            .flatten();
        match decoded {
            Some(c) => {
                out.push(c);
                i += 3;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A base with a query or fragment swallows the package path appended to
    /// it, so the document it names would be filed as the PURL's package.
    #[test]
    fn a_repository_base_cannot_swallow_the_package_path() {
        let base = |repository: &str| {
            let purl = Purl::parse("pkg:npm/lodash@4.17.21").unwrap();
            let purl = purl
                .with_qualifier("repository_url", Some(repository))
                .unwrap();
            repository_base(&purl, "https://registry.npmjs.org")
        };
        for swallows in [
            "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz#",
            "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz?x=",
        ] {
            assert_eq!(base(swallows), None, "{swallows}");
        }
        assert_eq!(
            base("https://npm.example/private/").as_deref(),
            Some("https://npm.example/private")
        );
    }
}
