//! WordPress plugins: registry metadata.

use std::collections::BTreeMap;

use filefacts::{Ecosystem, Registry};
use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::ecosystem::{
    Coordinates, civil_secs, count, decode_entities, fetch_json, five_star, lenient, non_empty,
    optional, release_time, set_timeline, strip_html,
};
use crate::fetch::{BlobCache, Fetch, cached_range_headers};
use crate::registry::RegistryError;

/// The most release archives one lookup dates. A burst is three releases in
/// 48 hours, so eight covers any burst worth flagging while bounding the cost
/// for a plugin with hundreds of tags.
const MAX_DATED_RELEASES: usize = 8;

/// The widest window a cadence count looks back over: the 48-hour burst
/// [`Registry::with_age`] derives.
const BURST_WINDOW_SECS: u64 = 172_800;

/// Every release tag the WordPress plugin directory lists for `c`.
pub(crate) fn versions(
    c: &Coordinates<'_>,
    net: &dyn Fetch,
    cache: &BlobCache,
) -> Result<Vec<String>, RegistryError> {
    let slug = c.bare_name(&[])?;
    let doc: PluginInfo = fetch_json(
        &format!("https://api.wordpress.org/plugins/info/1.0/{slug}.json"),
        net,
        cache,
    )?;
    Ok(doc
        .versions
        .into_iter()
        .flat_map(BTreeMap::into_keys)
        .filter(|v| is_release_tag(v))
        .collect())
}

/// Look up the plugin `c` names in the plugin directory: installs, rating, the
/// author, when the plugin was added, and its recent release timeline.
///
/// The directory dates only its current release, and only to the minute, so
/// each recent release is dated by its archive's `Last-Modified` instead: the
/// build time downloads.wordpress.org stamps when a tag is published, which a
/// later readme-only edit does not change. The WP Connect takeover
/// (CVE-2026-135202) pushed four releases in 28 minutes; without these times a
/// burst like that reads as one release.
pub(crate) fn lookup(
    c: &Coordinates<'_>,
    net: &dyn Fetch,
    cache: &BlobCache,
) -> Result<Registry, RegistryError> {
    let slug = c.bare_name(&[])?;
    let doc: PluginInfo = fetch_json(
        &format!("https://api.wordpress.org/plugins/info/1.0/{slug}.json"),
        net,
        cache,
    )?;
    let mut record = c.record(
        Ecosystem::Wordpress,
        doc.slug.unwrap_or_else(|| c.name().to_string()),
        doc.version,
    );
    let mut versions: Vec<&str> = doc
        .versions
        .iter()
        .flat_map(BTreeMap::keys)
        .map(String::as_str)
        .filter(|v| is_release_tag(v))
        .collect();
    versions.sort_by(|a, b| version_order(b).cmp(version_order(a)));
    let dated = release_times(slug, &versions, &record.version, net, cache);
    // An archive's build time dates any release exactly; `last_updated` dates
    // the current one, to the day, when its archive could not be read.
    record.published_at = dated
        .iter()
        .find(|(version, _)| *version == record.version)
        .map(|&(_, time)| time)
        .or_else(|| {
            release_time(
                &record,
                record.latest_version.as_deref(),
                doc.last_updated.as_deref().and_then(utc_date),
            )
        });
    record.first_published_at = doc.added.as_deref().and_then(utc_date);
    if !versions.is_empty() {
        record.release_count = Some(count(versions.len()));
    }
    set_timeline(&mut record, dated.into_iter().map(|(_, time)| time));
    // The directory wraps the author in an `<a>`, and escapes text as HTML.
    record.author = doc
        .author
        .as_deref()
        .map(strip_html)
        .filter(|a| !a.is_empty());
    record.title = doc.name.as_deref().map(decode_entities);
    record.homepage = doc.homepage;
    record.downloads_total = doc.downloaded;
    // The directory reports rating as a 0–100 percentage.
    record.rating = doc.rating.and_then(|r| five_star(r, 100.0));
    record.rating_count = doc.num_ratings;
    Ok(record)
}

/// Build times of the newest releases, newest first, until one was built more
/// than [`BURST_WINDOW_SECS`] before the newest — that one included, as it
/// dates the release before any burst — plus `requested` when the walk did not
/// reach it. The walk stops at the first archive it cannot date, so the run it
/// returns is always consecutive releases: a gap would let [`set_timeline`]
/// name the wrong release as the previous one.
fn release_times<'v>(
    slug: &str,
    versions: &[&'v str],
    requested: &str,
    net: &dyn Fetch,
    cache: &BlobCache,
) -> Vec<(&'v str, u64)> {
    let mut dated = Vec::new();
    let mut newest = None;
    for &version in versions.iter().take(MAX_DATED_RELEASES) {
        let Some(time) = archive_time(slug, version, net, cache) else {
            break;
        };
        dated.push((version, time));
        if newest.get_or_insert(time).saturating_sub(time) > BURST_WINDOW_SECS {
            break;
        }
    }
    if !dated.iter().any(|&(version, _)| version == requested)
        && let Some(&version) = versions.iter().find(|&&v| v == requested)
        && let Some(time) = archive_time(slug, version, net, cache)
    {
        dated.push((version, time));
    }
    tracing::debug!(
        plugin = %slug.escape_debug(),
        releases = versions.len(),
        dated = dated.len(),
        "wordpress release timeline"
    );
    dated
}

/// When the archive of `version` was built, from its `Last-Modified`; `None`,
/// logged, when the archive cannot be read or carries no usable date.
fn archive_time(slug: &str, version: &str, net: &dyn Fetch, cache: &BlobCache) -> Option<u64> {
    let url = format!("https://downloads.wordpress.org/plugin/{slug}.{version}.zip");
    let headers = optional(
        cached_range_headers(&url, net, cache).map_err(RegistryError::from),
        &url,
    )?;
    let time = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("last-modified"))
        .and_then(|(_, value)| http_date(value));
    if time.is_none() {
        tracing::debug!(url, "release archive is undated");
    }
    time
}

/// Whether a `versions` key names a tagged release whose archive URL can be
/// built from it: `trunk` is the development head, not a release, and any
/// character beyond a version's could steer the URL elsewhere.
fn is_release_tag(version: &str) -> bool {
    version != "trunk"
        && (1..=64).contains(&version.len())
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// One dot-separated part of a version, ordered numerically when it is a
/// number (`10` after `9`), else as text, and after any text.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Segment<'a> {
    Text(&'a str),
    Number(u64),
}

/// `version` as the sequence of parts it sorts by.
fn version_order(version: &str) -> impl Iterator<Item = Segment<'_>> {
    version
        .split('.')
        .map(|part| part.parse().map_or(Segment::Text(part), Segment::Number))
}

/// Unix seconds of an HTTP date in its one current form (RFC 9110
/// IMF-fixdate: `Fri, 30 Oct 2026 23:05:06 GMT`). `None` for anything else,
/// so an odd header leaves a release undated, never misdated.
fn http_date(value: &str) -> Option<u64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let number = |field: &str, width: usize| {
        (field.len() == width && field.bytes().all(|b| b.is_ascii_digit()))
            .then(|| field.parse::<u64>().ok())?
    };
    let fields: Vec<&str> = value.split_ascii_whitespace().collect();
    let [_weekday, day, month, year, time, "GMT"] = fields[..] else {
        return None;
    };
    let month = MONTHS.iter().position(|&m| m == month)? + 1;
    let mut clock = time.split(':').map(|field| number(field, 2));
    let (hour, minute, second) = (clock.next()??, clock.next()??, clock.next()??);
    if clock.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let date = civil_secs(
        i64::try_from(number(year, 4)?).ok()?,
        i64::try_from(month).ok()?,
        i64::try_from(number(day, 2)?).ok()?,
    )?;
    Some(date + hour * 3600 + minute * 60 + second)
}

/// Unix seconds at UTC midnight of the date a directory timestamp starts with
/// (`2026-04-23` of `2026-04-23 10:34pm GMT`, or a bare `2005-10-20`): the
/// day is what it dates, in UTC. `None` unless that is a real `YYYY-MM-DD`.
fn utc_date(timestamp: &str) -> Option<u64> {
    let date = timestamp
        .split_once(' ')
        .map_or(timestamp, |(date, _)| date);
    let mut fields = date.split('-').map(|field| {
        field
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| field.parse().ok())?
    });
    let (year, month, day) = (fields.next()??, fields.next()??, fields.next()??);
    if fields.next().is_some() {
        return None;
    }
    civil_secs(year, month, day)
}

/// A WordPress plugin-directory info document.
#[derive(Default, Deserialize)]
#[serde(default)]
struct PluginInfo {
    #[serde(deserialize_with = "non_empty")]
    slug: Option<String>,
    #[serde(deserialize_with = "non_empty")]
    version: Option<String>,
    last_updated: Option<String>,
    added: Option<String>,
    author: Option<String>,
    #[serde(deserialize_with = "non_empty")]
    name: Option<String>,
    #[serde(deserialize_with = "non_empty")]
    homepage: Option<String>,
    downloaded: Option<u64>,
    rating: Option<f64>,
    num_ratings: Option<u64>,
    /// Every tagged release, mapped to its archive URL (which is rebuilt from
    /// the slug rather than trusted), plus `trunk`. A plugin with no tags
    /// sends PHP's empty array, `[]`, which reads as no versions.
    #[serde(deserialize_with = "lenient")]
    versions: Option<BTreeMap<String, IgnoredAny>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ecosystem::look;
    use crate::fetch::Fixtures;

    const AKISMET: &str = "https://api.wordpress.org/plugins/info/1.0/akismet.json";

    /// The record for `purl` when the directory answers `doc` for akismet.
    fn answering(purl: &str, doc: &serde_json::Value) -> Result<Registry, RegistryError> {
        let net = Fixtures::default().with(AKISMET, doc.to_string().as_bytes());
        look(purl, &net)
    }

    fn akismet(last_updated: &str) -> serde_json::Value {
        serde_json::json!({
            "name": "Akismet Anti-spam", "slug": "akismet", "version": "5.7",
            "author": "<a href=\"https://profiles.wordpress.org/automattic/\">Automattic</a>",
            "homepage": "https://akismet.com/", "last_updated": last_updated,
            "added": "2005-10-20",
            "downloaded": 395_330_422u64, "rating": 94, "num_ratings": 1184
        })
    }

    #[test]
    fn wordpress_plugin_normalizes() {
        let r = answering("pkg:wordpress/akismet", &akismet("2021-04-23 10:34pm GMT"))
            .expect("registry");
        assert_eq!(r.ecosystem, Ecosystem::Wordpress);
        assert_eq!(r.version, "5.7");
        assert_eq!(r.author.as_deref(), Some("Automattic"));
        assert_eq!(r.published_at, Some(1_619_136_000)); // date floored to UTC midnight
        assert_eq!(r.first_published_at, Some(1_129_766_400)); // 2005-10-20
        assert_eq!(r.downloads_total, Some(395_330_422));
        assert_eq!(r.rating, Some(4.7));
        assert_eq!(r.rating_count, Some(1184));
    }

    #[test]
    fn an_impossible_or_malformed_date_is_unknown() {
        for bad in [
            "2021-02-31 10:34pm GMT",
            "2021-13-01 10:34pm GMT",
            "+021-04-23 10:34pm GMT",
            "2021-04-234 10:34pm GMT",
            "2021-04 10:34pm GMT",
            "garbage",
        ] {
            let r = answering("pkg:wordpress/akismet", &akismet(bad)).expect("registry");
            assert_eq!(r.published_at, None, "{bad}");
        }
    }

    #[test]
    fn an_off_scale_rating_is_unknown() {
        let mut doc = akismet("2021-04-23 10:34pm GMT");
        doc["rating"] = serde_json::json!(140);
        assert_eq!(
            answering("pkg:wordpress/akismet", &doc)
                .expect("registry")
                .rating,
            None
        );
    }

    #[test]
    fn only_the_current_version_is_dated() {
        let doc = akismet("2021-04-23 10:34pm GMT");
        let r = answering("pkg:wordpress/akismet@5.7", &doc).expect("registry");
        assert_eq!(r.published_at, Some(1_619_136_000));
        let r = answering("pkg:wordpress/akismet@4.0", &doc).expect("registry");
        assert_eq!(r.version, "4.0");
        assert_eq!(r.latest_version.as_deref(), Some("5.7"));
        assert_eq!(r.published_at, None);
    }

    const AIR_WP_SYNC: &str = "https://api.wordpress.org/plugins/info/1.0/air-wp-sync.json";

    /// The directory's air-wp-sync document listing `versions`, with each
    /// release's archive answering with the `Last-Modified` paired with it
    /// (`None`: the archive cannot be read).
    fn air_wp_sync(current: &str, archives: &[(&str, Option<&str>)]) -> Fixtures {
        let versions: serde_json::Map<String, serde_json::Value> = archives
            .iter()
            .map(|(v, _)| (v.to_string(), serde_json::json!("ignored")))
            .chain([("trunk".to_string(), serde_json::json!("ignored"))])
            .collect();
        let doc = serde_json::json!({
            "slug": "air-wp-sync", "version": current, "added": "2022-07-22",
            "last_updated": "2026-11-22 10:02pm GMT", "versions": versions,
        });
        let mut net = Fixtures::default().with(AIR_WP_SYNC, doc.to_string().as_bytes());
        for (version, stamp) in archives {
            if let Some(stamp) = stamp {
                let url =
                    format!("https://downloads.wordpress.org/plugin/air-wp-sync.{version}.zip");
                net = net.with_headers(&url, b"P", &[("Last-Modified", stamp)]);
            }
        }
        net
    }

    /// 2026-11-22 at `hh:mm` UTC, in Unix seconds.
    fn nov22(hh: u64, mm: u64) -> u64 {
        1_795_305_600 + hh * 3600 + mm * 60
    }

    #[test]
    fn a_release_burst_is_dated_from_the_archives() {
        // The CVE-2026-135202 timeline: four releases in 28 minutes after a
        // month of quiet. Versions out of order, and 2.10.0 absent, so the
        // walk must sort numerically rather than as text.
        let net = air_wp_sync(
            "2.9.4",
            &[
                ("2.9.1", Some("Sun, 22 Nov 2026 21:34:00 GMT")),
                ("2.9.4", Some("Sun, 22 Nov 2026 22:02:00 GMT")),
                ("2.8.0", None), // older than the window: never asked
                ("2.9.0", Some("Thu, 22 Oct 2026 09:00:00 GMT")),
                ("2.9.3", Some("Sun, 22 Nov 2026 21:54:00 GMT")),
                ("2.9.2", Some("Sun, 22 Nov 2026 21:50:00 GMT")),
            ],
        );
        let r = look("pkg:wordpress/air-wp-sync@2.9.4", &net).expect("registry");
        assert_eq!(r.published_at, Some(nov22(22, 2)), "dated to the minute");
        assert_eq!(r.previous_published_at, Some(nov22(21, 54)));
        assert_eq!(r.release_count, Some(6), "every tag, not just those dated");
        assert_eq!(r.first_published_at, Some(1_658_448_000), "`added` wins");
        let r = r.with_age(nov22(22, 30));
        assert_eq!(r.releases_24h, Some(4));
        assert_eq!(r.releases_48h, Some(4));
    }

    #[test]
    fn an_undated_archive_ends_the_walk() {
        // 2.9.3's archive is unreadable, so nothing older is dated: a gap
        // would make 2.9.2 look like the release before 2.9.4.
        let net = air_wp_sync(
            "2.9.4",
            &[
                ("2.9.4", Some("Sun, 22 Nov 2026 22:02:00 GMT")),
                ("2.9.3", None),
                ("2.9.2", Some("Sun, 22 Nov 2026 21:50:00 GMT")),
            ],
        );
        let r = look("pkg:wordpress/air-wp-sync@2.9.4", &net).expect("registry");
        assert_eq!(r.published_at, Some(nov22(22, 2)));
        assert_eq!(r.previous_published_at, None);
        assert_eq!(r.with_age(nov22(22, 30)).releases_24h, Some(1));
    }

    #[test]
    fn an_older_requested_release_is_dated_by_its_own_archive() {
        let net = air_wp_sync(
            "2.9.4",
            &[
                ("2.9.4", Some("Sun, 22 Nov 2026 22:02:00 GMT")),
                ("2.9.0", Some("Thu, 22 Oct 2026 09:00:00 GMT")),
                ("1.0.0", Some("Fri, 22 Jul 2022 12:00:00 GMT")),
            ],
        );
        let r = look("pkg:wordpress/air-wp-sync@1.0.0", &net).expect("registry");
        assert_eq!(r.published_at, Some(1_658_491_200));
        assert_eq!(r.previous_published_at, None, "nothing older was dated");
    }

    #[test]
    fn a_plugin_without_tags_has_an_unknown_timeline() {
        let mut doc = akismet("2021-04-23 10:34pm GMT");
        doc["versions"] = serde_json::json!([]);
        let r = answering("pkg:wordpress/akismet", &doc).expect("registry");
        assert_eq!(r.release_count, None);
        assert!(r.release_times.is_empty());
    }

    #[test]
    fn http_dates_parse_strictly() {
        assert_eq!(http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            http_date("Sun, 22 Nov 2026 22:02:00 GMT"),
            Some(nov22(22, 2))
        );
        for bad in [
            "Sun, 31 Nov 2026 22:02:00 GMT",
            "Sun, 22 Nov 2026 24:00:00 GMT",
            "Sun, 22 Nov 2026 22:02:00 PST",
            "Sun, 22 Nov +026 22:02:00 GMT",
            "Sun, 2 Nov 2026 22:02:00 GMT",
            "Sunday, 22-Nov-26 22:02:00 GMT",
            "Sun, 22 Nov 2026 22:02:00 GMT trailing",
            "",
        ] {
            assert_eq!(http_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn versions_order_numerically_and_tags_are_vetted() {
        let mut v = vec!["2.9.4", "2.10.0", "2.9.10", "10.0", "2.9"];
        v.sort_by(|a, b| version_order(a).cmp(version_order(b)));
        assert_eq!(v, ["2.9", "2.9.4", "2.9.10", "2.10.0", "10.0"]);
        assert!(is_release_tag("2.9.4-beta_1"));
        for bad in ["trunk", "", "1.0/../x", "1.0?x", "1.0 x", &"9".repeat(65)] {
            assert!(!is_release_tag(bad), "{bad}");
        }
    }

    #[test]
    fn escaped_directory_text_is_decoded() {
        let mut doc = akismet("2021-04-23 10:34pm GMT");
        doc["name"] = serde_json::json!("Spam &amp; Abuse &#8211; Filter");
        doc["author"] = serde_json::json!("<a href=\"x\">Smith &amp; Sons &lt;dev&gt;</a>");
        let r = answering("pkg:wordpress/akismet", &doc).expect("registry");
        assert_eq!(r.title.as_deref(), Some("Spam & Abuse \u{2013} Filter"));
        assert_eq!(r.author.as_deref(), Some("Smith & Sons <dev>"));
    }
}
