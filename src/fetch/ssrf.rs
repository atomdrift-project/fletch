//! The SSRF floor every request passes: the public-address rules, the literal-IP
//! host guard, and the DNS resolver that enforces them on every hop.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;

use crate::fetch::transport::FetchError;

/// Whether an address must not be fetched — private, loopback, link-local
/// (incl. the 169.254.169.254 metadata endpoint), CGNAT, ULA, or reserved.
///
/// This is an allowlist-shaped problem solved with a denylist, because
/// `is_global` is still unstable. So it is written to fail closed on the
/// *spellings* of an internal address rather than on one canonical form: every
/// way v6 can carry a v4 destination is unwrapped and re-checked.
fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => is_blocked_v6(v6),
    }
}

fn is_blocked_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local() // 169.254.0.0/16, incl. the cloud metadata IP
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast() // 224.0.0.0/4
        || o[0] == 0 // 0.0.0.0/8
        || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF protocol assignments
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // benchmarking 198.18.0.0/15
        || o[0] >= 240 // reserved 240.0.0.0/4
        || o == [168, 63, 129, 16] // Azure's host agent (WireServer), inside public space
}

/// Whether an IPv6 address must not be fetched.
///
/// Unlike v4, v6 can be an allowlist: only global unicast, `2000::/3`, is
/// fetchable. Everything outside it — loopback, unique-local, link-local,
/// deprecated site-local `fec0::/10`, SIIT's `::ffff:0:0/96`, discard
/// `100::/64`, multicast, and whatever is assigned out there later — fails
/// closed rather than waiting to be listed.
///
/// The transition mechanisms are the interesting part. Each one embeds an IPv4
/// destination that a translator or relay on the host's path will carry for
/// you, so each is a way to spell an internal v4 target in v6 — and a guard
/// that only understands `::ffff:a.b.c.d` waves the rest through. Rather than
/// ban the prefixes outright (which would break fletch on a NAT64-only
/// network, where reaching any public v4 host legitimately goes through
/// `64:ff9b::`), unwrap the embedded address and apply the v4 rules to it.
fn is_blocked_v6(v6: Ipv6Addr) -> bool {
    // Both v4-in-v6 forms: `::ffff:a.b.c.d` (mapped) and the deprecated
    // `::a.b.c.d` (compatible) that `to_ipv4_mapped` alone does not see. This
    // also subsumes `::1` and `::`, which unwrap into the blocked 0.0.0.0/8.
    if let Some(v4) = v6.to_ipv4() {
        return is_blocked_v4(v4);
    }
    let s = v6.segments();
    let embedded = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
    // NAT64 well-known prefix, 64:ff9b::<v4>/96: outside 2000::/3, and as
    // public as the v4 address it carries. A network-specific NAT64 prefix
    // (RFC 6052, an operator's own /32–/96 inside 2000::/3) cannot be told
    // from ordinary global unicast, so a name resolving into one reaches
    // whatever v4 address the local translator maps it to, internal ones
    // included. That residual case is left to the network: on a host behind
    // such a translator, filter its prefix at the translator.
    if s[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return is_blocked_v4(embedded(s[6], s[7]));
    }
    // 6to4, 2002:<v4>::/48, and an ISATAP interface id (`::0:5efe:<v4>` or
    // `::200:5efe:<v4>`), which a site's ISATAP router relays to the v4
    // address inside it under any prefix.
    if (s[0] == 0x2002 && is_blocked_v4(embedded(s[1], s[2])))
        || ((s[4] & 0xfdff) == 0 && s[5] == 0x5efe && is_blocked_v4(embedded(s[6], s[7])))
    {
        return true;
    }
    (s[0] & 0xe000) != 0x2000 // not global unicast 2000::/3
        || (s[0] == 0x2001 && s[1] < 0x0200) // IETF special 2001::/23: Teredo, benchmarking, ORCHID
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation 2001:db8::/32
        || (s[0] == 0x3fff && s[1] < 0x1000) // documentation 3fff::/20
}

/// Whether an address is one people give their own servers: private, CGNAT
/// (which overlay networks such as Tailscale number from), loopback or
/// unique-local. All that trusting a host admits of what [`is_blocked_ip`]
/// refuses: no server a user names lives at a link-local (cloud metadata),
/// reserved or multicast address.
fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private() || v4.is_loopback() || (o[0] == 100 && (64..=127).contains(&o[1]))
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    }
}

/// The one host, if any, that may be at an internal address, because the user
/// named it themselves. Trust is by name and covers no other host: whatever
/// that server redirects to is held to public addresses like the rest.
#[derive(Debug, Clone, Default)]
pub(crate) struct TrustedHost(Option<Arc<str>>);

impl TrustedHost {
    pub(crate) fn new(host: &str) -> Self {
        Self(Some(host.into()))
    }

    /// Whether `host` may be reached at `ip`.
    fn admits(&self, host: &str, ip: IpAddr) -> bool {
        !is_blocked_ip(ip)
            || (is_internal_ip(ip)
                && self
                    .0
                    .as_deref()
                    .is_some_and(|trusted| trusted.eq_ignore_ascii_case(host)))
    }
}

/// reqwest DNS resolver that resolves a host and returns only its globally
/// routable addresses (and a [`TrustedHost`]'s internal ones), refusing the lookup if none remain. Installed on the
/// client, it runs for the initial request *and every redirect hop*, so an
/// attacker can't redirect into the internal network or DNS-rebind.
#[derive(Debug)]
pub(crate) struct SafeResolver(pub(crate) TrustedHost);

/// [`SafeResolver`]'s refusal. A type of its own so `map_send_err` can pick
/// it out of reqwest's error chain, where it sits beside ordinary connect
/// failures (no such host, connection refused).
#[derive(Debug, thiserror::Error)]
#[error("refused non-public host: {0}")]
pub(crate) struct NonPublicHost(String);

impl reqwest::dns::Resolve for SafeResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        type BoxError = Box<dyn std::error::Error + Send + Sync>;
        let host = name.as_str().to_string();
        let trusted = self.0.clone();
        Box::pin(async move {
            // getaddrinfo blocks, and the blocking client drives every request
            // on one runtime thread, so resolve off it as reqwest's own
            // resolver does.
            let lookup = host.clone();
            let resolved =
                tokio::task::spawn_blocking(move || (lookup.as_str(), 0u16).to_socket_addrs())
                    .await
                    .map_err(BoxError::from)?
                    .map_err(BoxError::from)?;
            let safe = admitted_addresses(host, resolved, &trusted).map_err(BoxError::from)?;
            Ok(Box::new(safe.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// The subset of `host`'s resolved addresses it may be reached at, or a refusal
/// when none remain. The resolver's whole policy, apart from the lookup.
fn admitted_addresses(
    host: String,
    resolved: impl IntoIterator<Item = SocketAddr>,
    trusted: &TrustedHost,
) -> Result<Vec<SocketAddr>, NonPublicHost> {
    let (safe, blocked): (Vec<SocketAddr>, Vec<SocketAddr>) = resolved
        .into_iter()
        .partition(|a| trusted.admits(&host, a.ip()));
    if safe.is_empty() {
        tracing::warn!(
            target: "ssrf",
            host,
            reason = "resolves only to non-public addresses",
            addresses = blocked.len(),
            "refused"
        );
        return Err(NonPublicHost(host));
    }
    if !blocked.is_empty() {
        tracing::debug!(
            target: "ssrf",
            host,
            dropped = blocked.len(),
            kept = safe.len(),
            "dropped non-public addresses"
        );
    }
    Ok(safe)
}

/// The ports the WHATWG Fetch standard forbids browsers to connect to: mail,
/// shell, file-sharing, chat, and other non-web services a request could be
/// smuggled into. A scanned file names its URLs, so without this it could aim
/// the scanner at, say, an SMTP relay on someone else's host.
const BAD_PORTS: &[u16] = &[
    1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95, 101, 102,
    103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179, 389, 427, 465,
    512, 513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993,
    995, 1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668,
    6669, 6679, 6697, 10080,
];

/// The pre-connect floor every request passes — each GET hop and the one POST:
/// https only (plain http too when `plain_http`, see
/// [`Request::plain_http`](super::Request::plain_http)), on a port a browser
/// would use, and refuse a literal-IP host the DNS resolver never sees (the
/// SSRF resolver guards hostname targets; a bare IP must be checked directly).
/// Allowing plain http relaxes the scheme only: the port and address checks
/// and the resolver apply to an http target exactly as to an https one.
/// `trusted` may be a bare internal IP, as it may resolve to one.
pub(crate) fn guard_host(
    url: &reqwest::Url,
    plain_http: bool,
    trusted: &TrustedHost,
) -> Result<(), FetchError> {
    let refuse = |reason: String| {
        tracing::debug!(target: "ssrf", host = url.host_str(), reason, "refused");
        Err(FetchError::Refused(reason))
    };
    let scheme_ok = match url.scheme() {
        "https" => true,
        "http" => plain_http,
        _ => false,
    };
    if !scheme_ok {
        return refuse(format!("non-https scheme: {}", url.scheme()));
    }
    if let Some(port) = url.port()
        && BAD_PORTS.contains(&port)
    {
        return refuse(format!("non-web port: {port}"));
    }
    // The URL parser has already turned every IPv4 spelling a browser
    // accepts (`0x7f.1`, `2130706433`, a trailing dot) into `Host::Ipv4`.
    let ip = match url.host() {
        None => return refuse("missing host".into()),
        Some(url::Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
        Some(url::Host::Ipv6(ip)) => Some(IpAddr::V6(ip)),
        Some(url::Host::Domain(_)) => None,
    };
    if ip.is_some_and(|ip| !trusted.admits(url.host_str().unwrap_or_default(), ip)) {
        tracing::warn!(target: "ssrf", host = url.host_str(), "refused a non-public address");
        return Err(FetchError::Refused(format!(
            "non-public host: {}",
            url.host_str().unwrap_or_default()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_keeps_only_its_public_addresses() {
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        let refused = admitted_addresses(
            "rebind.test".into(),
            [addr("127.0.0.1:0"), addr("[fd00::1]:0")],
            &TrustedHost::default(),
        )
        .unwrap_err();
        assert_eq!(refused.to_string(), "refused non-public host: rebind.test");
        assert_eq!(
            admitted_addresses(
                "mixed.test".into(),
                [addr("10.0.0.1:0"), addr("93.184.215.14:0")],
                &TrustedHost::default(),
            )
            .unwrap(),
            vec![addr("93.184.215.14:0")]
        );
    }

    /// Trust admits the addresses a self-hosted server has, and still none
    /// that only an attacker would aim a name at.
    #[test]
    fn a_trusted_host_may_be_internal_but_not_link_local() {
        let trusted = TrustedHost::new("Registry.test");
        let admits = |host: &str, ip: &str| trusted.admits(host, ip.parse().expect("ip"));
        for ip in [
            "10.0.0.5",
            "192.168.1.1",
            "100.95.17.52", // Tailscale
            "127.0.0.1",
            "::1",
            "fd00::1",
        ] {
            assert!(admits("registry.test", ip), "{ip} should be admitted");
            for other in ["registry.test.evil.test", "sub.registry.test", "test", ""] {
                assert!(!admits(other, ip), "{other} at {ip} should be refused");
            }
        }
        assert!(admits("other.test", "93.184.215.14"));
        for ip in [
            "169.254.169.254",
            "168.63.129.16",
            "0.0.0.0",
            "224.0.0.1",
            "240.0.0.1",
            "fe80::1",
            "::ffff:169.254.169.254",
            "2002:a9fe:a9fe::",
        ] {
            assert!(!admits("registry.test", ip), "{ip} should be refused");
        }
    }

    #[test]
    fn a_trusted_literal_ip_passes_the_guard_and_no_other_does() {
        let guard = |url: &str, trusted: &str| {
            let url = reqwest::Url::parse(url).expect("url");
            guard_host(&url, false, &TrustedHost::new(trusted)).is_ok()
        };
        assert!(guard("https://192.168.1.5/x", "192.168.1.5"));
        assert!(guard("https://[fd00::1]/x", "[fd00::1]"));
        assert!(!guard("https://192.168.1.6/x", "192.168.1.5"));
        assert!(!guard("https://169.254.169.254/x", "169.254.169.254"));
        assert!(!guard("https://192.168.1.5:25/", "192.168.1.5"), "bad port");
        assert!(!guard("http://192.168.1.5/", "192.168.1.5"), "plain http");
    }

    #[test]
    fn ssrf_blocks_internal_addresses() {
        let blocked = [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254", // cloud metadata
            "168.63.129.16",   // Azure WireServer
            "100.64.0.1",      // CGNAT
            "0.0.0.0",
            "240.0.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1", // IPv4-mapped loopback
            "::ffff:10.0.0.1",  // IPv4-mapped private
            // Alternate spellings of an internal v4 target. Each of these
            // reaches the same place as an entry above, via a translator or
            // relay, and each passed a guard that only unwrapped `::ffff:`.
            "::127.0.0.1",        // deprecated IPv4-compatible loopback
            "::169.254.169.254",  // IPv4-compatible cloud metadata
            "2002:7f00:1::",      // 6to4 wrapping 127.0.0.1
            "2002:a9fe:a9fe::",   // 6to4 wrapping 169.254.169.254
            "64:ff9b::7f00:1",    // NAT64 wrapping 127.0.0.1
            "64:ff9b::a9fe:a9fe", // NAT64 wrapping 169.254.169.254
            "64:ff9b:1::1",       // NAT64 local-use prefix
            "2001:0:1234::1",     // Teredo
            "2001:db8::1",        // documentation
            "ff02::1",            // multicast
            "224.0.0.1",          // v4 multicast
            "198.18.0.1",         // benchmarking range
            "192.0.0.1",          // IETF protocol assignments
            // Outside global unicast 2000::/3, so refused without being named.
            "fec0::1",                      // deprecated site-local
            "::ffff:0:7f00:1",              // SIIT IPv4-translated 127.0.0.1
            "100::1",                       // discard-only
            "64:ff9b:0:0:1::1",             // the NAT64 /32 beyond its /96
            "2001:2::1",                    // benchmarking, inside 2001::/23
            "3fff::1",                      // documentation 3fff::/20
            "2001:470::5efe:a00:1",         // ISATAP wrapping 10.0.0.1
            "2001:470::200:5efe:a9fe:a9fe", // ISATAP wrapping 169.254.169.254
        ];
        for ip in blocked {
            assert!(
                is_blocked_ip(ip.parse().expect("ip")),
                "{ip} should be blocked"
            );
        }
        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
            // A NAT64/6to4 wrapper around a *public* v4 stays reachable: on an
            // IPv6-only network that is the only route to it.
            "64:ff9b::8080:808",      // NAT64 wrapping 8.8.8.8
            "2002:101:101::",         // 6to4 wrapping 1.1.1.1
            "2001:470::5efe:808:808", // ISATAP wrapping 8.8.8.8
        ];
        for ip in allowed {
            assert!(
                !is_blocked_ip(ip.parse().expect("ip")),
                "{ip} should be allowed"
            );
        }
    }

    /// The URL parser canonicalizes every IPv4 spelling a browser accepts to
    /// dotted decimal before `guard_host` sees it, so none slips by as a
    /// "hostname" the resolver would never be asked about.
    #[test]
    fn literal_ip_spellings_are_refused_before_connect() {
        for url in [
            "https://127.1/",
            "https://0x7f.1/",
            "https://0177.0.0.1/",
            "https://2130706433/",
            "https://0xa9fea9fe/", // 169.254.169.254
            "https://169.254.169.254./",
            "https://[::ffff:7f00:1]/",
            "https://[0:0:0:0:0:ffff:169.254.169.254]/",
            "https://[fec0::1]:8443/",
            "https://0/",
        ] {
            let parsed = reqwest::Url::parse(url).expect("url");
            assert!(
                matches!(
                    guard_host(&parsed, false, &TrustedHost::default()),
                    Err(FetchError::Refused(_))
                ),
                "{url} ({parsed}) should be refused"
            );
        }
        let ok = |url: &str| {
            guard_host(
                &reqwest::Url::parse(url).expect("url"),
                false,
                &TrustedHost::default(),
            )
            .is_ok()
        };
        assert!(!ok("http://example.com/"));
        assert!(ok("https://example.com/"));
        assert!(ok("https://example.com:8443/"));
        for url in [
            "https://example.com:25/",
            "https://example.com:22/",
            "https://example.com:6667/",
        ] {
            assert!(!ok(url), "{url} should be refused");
        }
    }

    #[test]
    fn plain_http_relaxes_the_scheme_and_nothing_else() {
        let allowed = |url: &str| {
            guard_host(
                &reqwest::Url::parse(url).expect("url"),
                true,
                &TrustedHost::default(),
            )
            .is_ok()
        };
        assert!(allowed("http://example.com/stage.js"));
        assert!(allowed("http://93.184.215.14/18/stage.js"));
        assert!(!allowed("http://198.51.100.7/"), "documentation range");
        assert!(allowed("http://example.com:8080/"));
        assert!(allowed("https://example.com/"));
        for url in [
            "http://127.0.0.1/",
            "http://10.0.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://2130706433/",
            "http://example.com:25/",
            "ftp://example.com/",
            "file:///etc/passwd",
        ] {
            assert!(!allowed(url), "{url} should still be refused");
        }
    }
}
