//! The Chrome Web Store: registry metadata, read from the public listing
//! page (the store has no JSON API), and artifact resolution through the
//! update service Chrome itself installs from.

use filefacts::{Ecosystem, Registry};

use crate::ecosystem::{
    Coordinates, civil_secs, decode_entities, five_star, immutable_or_fresh, release_time,
};
use crate::fetch::{
    ArtifactCandidate, ArtifactKind, BlobCache, Fetch, artifact_candidate, cached_metadata_status,
};
use crate::registry::RegistryError;

/// The heading of the details section the store renders after the
/// developer's overview.
const DETAILS: &str = ">Details</h2>";

/// The largest update-check answer read; a real one is under a kilobyte.
const MAX_UPDATE_CHECK_BYTES: usize = 16 << 10;

/// The update service's URL for extension `id`, answering with `response`: a
/// `redirect` to the current CRX, or an `updatecheck` document describing it.
/// It names no CRX to a browser older than the extension asks for, so the
/// version claimed is one no release has reached.
pub(crate) fn update_service(id: &str, response: &str) -> String {
    format!(
        "https://clients2.google.com/service/update2/crx?response={response}&prodversion=9999&acceptformat=crx2,crx3&x=id%3D{id}%26installsource%3Dondemand%26uc"
    )
}

/// The CRX the store serves for the extension `c` names, with the version and
/// sha256 its update service states. The store serves the current release
/// alone, so any other version asked for is refused, never answered with the
/// current one.
pub(crate) fn chrome_artifact(
    c: &Coordinates<'_>,
    net: &dyn Fetch,
    cache: &BlobCache,
) -> Result<ArtifactCandidate, RegistryError> {
    let id = c.bare_name(&[])?;
    if let Some(name) = c.purl().qualifier("file_name")
        && !name.to_ascii_lowercase().ends_with(".crx")
    {
        tracing::debug!(file_name = %name.escape_debug(), "the Chrome store serves only CRX files");
        return Err(RegistryError::NoRecord);
    }
    let url = update_service(id, "updatecheck");
    let resolve = |cache: &BlobCache| {
        let bytes = cached_metadata_status(&url, &[], net, cache)?;
        let candidate = update_check(id, &url, &bytes)?;
        // Unusable, it would leave the CRX filed under no version at all.
        let version = candidate.version.as_deref();
        if version.and_then(|v| c.purl().with_version(v)).is_none() {
            return Err(RegistryError::Malformed {
                url: url.clone(),
                reason: "update check names an unusable version".into(),
            });
        }
        if c.version().is_some() && c.version() != version {
            tracing::debug!(
                url,
                current = ?version,
                "Chrome extension refused: the store no longer serves the version asked for"
            );
            return Err(RegistryError::NoRecord);
        }
        Ok(candidate)
    };
    match c.version() {
        Some(_) => immutable_or_fresh(cache, resolve),
        None => resolve(&cache.with_meta_ttl(cache.meta_ttl_unpinned())),
    }
}

/// The CRX that `bytes`, the update service's answer from `url`, describes
/// for extension `id`. An extension the store does not serve has none.
fn update_check(id: &str, url: &str, bytes: &[u8]) -> Result<ArtifactCandidate, RegistryError> {
    let malformed = |reason: String| RegistryError::Malformed {
        url: url.to_string(),
        reason,
    };
    // The XML parser's worst case grows faster than its input.
    if bytes.len() > MAX_UPDATE_CHECK_BYTES {
        return Err(malformed("update check too large".into()));
    }
    let text = std::str::from_utf8(bytes).map_err(|e| malformed(e.to_string()))?;
    let dom = roxmltree::Document::parse(text).map_err(|e| malformed(e.to_string()))?;
    let check = dom
        .descendants()
        .find(|node| node.tag_name().name() == "app" && node.attribute("appid") == Some(id))
        .and_then(|app| {
            app.children()
                .find(|node| node.tag_name().name() == "updatecheck")
        })
        .filter(|check| check.attribute("status") == Some("ok"))
        .ok_or_else(|| {
            tracing::debug!(url, "Chrome extension unresolved: the store serves no CRX");
            RegistryError::NoRecord
        })?;
    let (Some(version), Some(crx), Some(sha256)) = (
        check.attribute("version").filter(|v| !v.is_empty()),
        check
            .attribute("codebase")
            .filter(|crx| crx.starts_with("https://")),
        check
            .attribute("hash_sha256")
            .filter(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())),
    ) else {
        return Err(malformed(
            "update check lacks a version, an https URL or a sha256".into(),
        ));
    };
    let mut candidate = artifact_candidate(crx.to_string(), ArtifactKind::Other);
    candidate.version = Some(version.to_string());
    candidate
        .checksums
        .insert("sha256".into(), sha256.to_ascii_lowercase());
    Ok(candidate)
}

/// Look up the extension `c` names from its listing page: what it claims to be
/// (title and summary), how far it reaches (users), how it is rated, which
/// version is current, when that version was published, and who offers it.
///
/// Most of the page is the developer's own text, so a figure counts only when
/// it sits where the store writes it. The store HTML-escapes everything the
/// developer writes, so no developer text contains a tag, and a marker that
/// includes one is the store's own. The page renders the title as `<h1>`,
/// then the store's header (rating, rating count, users), then the
/// developer's overview under the first `<h2>`, then the store's details
/// under [`DETAILS`] (version, update date, publisher). The header figures are
/// read between `</h1>` and the first `</h2>`, with the developer's title and
/// summary (repeated there in captions) removed; the details are read after
/// [`DETAILS`], where the first label of each kind is the store's (the only
/// value before them is the version, digits and dots). A page without that
/// markup yields unknown figures, never figures read from the overview.
pub(crate) fn lookup(
    c: &Coordinates<'_>,
    net: &dyn Fetch,
    cache: &BlobCache,
) -> Result<Registry, RegistryError> {
    let url = format!(
        "https://chromewebstore.google.com/detail/{}",
        c.encoded_name()
    );
    let bytes = cached_metadata_status(&url, &[], net, cache)?;
    let html = std::str::from_utf8(&bytes).map_err(|e| RegistryError::Malformed {
        url: url.clone(),
        reason: e.to_string(),
    })?;

    // og:title carries the listing name with a `- Chrome Web Store` suffix.
    // Both stay HTML-escaped until the header is cut out of the markup, which
    // repeats them escaped.
    let title =
        meta_content(html, "og:title").map(|t| t.trim_end_matches(" - Chrome Web Store").trim());
    let description = meta_content(html, "og:description");
    let header = header(html, [title, description]);
    let details = html.find(DETAILS).map(|at| &html[at + DETAILS.len()..]);
    if header.is_none() || details.is_none() {
        tracing::debug!(
            url,
            header = header.is_some(),
            details = details.is_some(),
            "Chrome listing lacks the store's markup; its figures are unknown"
        );
    }
    let header = header.as_deref();

    let listed = details.and_then(|d| text_after(d, "Version"));
    let mut record = c.record(Ecosystem::Chrome, c.name(), listed.map(str::to_string));
    // "Updated" dates the listed version only.
    record.published_at = release_time(
        &record,
        listed,
        details
            .and_then(|d| text_after(d, "Updated"))
            .and_then(parse_month_day_year),
    );
    record.author = details
        .and_then(|d| text_after(d, "Offered by"))
        .map(decode_entities);
    record.title = title.map(decode_entities);
    record.description = description.map(decode_entities);
    record.homepage = Some(url);
    // "N,NNN users": the store's reach figure, a downloads analogue.
    record.downloads_total = header
        .and_then(|h| before(h, " users"))
        .and_then(parse_grouped_u64);
    record.rating = header
        .and_then(|h| before(h, " out of 5 stars"))
        .and_then(|s| s.parse().ok())
        .and_then(|v| five_star(v, 5.0));
    record.rating_count = header
        .and_then(|h| before(h, " ratings"))
        .and_then(parse_grouped_u64);
    Ok(record)
}

/// The store's listing header: the markup between the title's `</h1>` and the
/// first section heading's `</h2>`, with each of the developer's `written`
/// texts removed. `None` when the page lacks either tag.
fn header(html: &str, written: [Option<&str>; 2]) -> Option<String> {
    let start = html.find("</h1>")?;
    let end = start + html[start..].find("</h2>")?;
    let mut header = html[start..end].to_string();
    for text in written.into_iter().flatten().filter(|t| !t.is_empty()) {
        header = header.replace(text, "");
    }
    Some(header)
}

/// Extract a `<meta property="og:NAME" content="VALUE">` value, as written
/// (HTML-escaped).
fn meta_content<'a>(html: &'a str, property: &str) -> Option<&'a str> {
    let anchor = format!("property=\"{property}\" content=\"");
    let rest = &html[html.find(&anchor)? + anchor.len()..];
    rest.split_once('"').map(|(content, _)| content)
}

/// The first non-empty text run after `marker`, skipping intervening tags:
/// for a label and value the markup splits across elements, like
/// `Updated</div><div>June 9, 2026</div>` → `June 9, 2026`.
fn text_after<'a>(html: &'a str, marker: &str) -> Option<&'a str> {
    let rest = &html[html.find(marker)? + marker.len()..];
    let mut pieces = rest.split('<');
    // The first piece is text; each later one is a tag, then the text after it.
    pieces
        .next()
        .into_iter()
        .chain(pieces.map(|piece| piece.split_once('>').map_or("", |(_, text)| text)))
        .map(str::trim)
        .find(|text| !text.is_empty())
}

/// The token immediately *before* `marker` — for `N users`, `4.9 out of 5
/// stars`, `122 ratings`: walk back over the value characters.
fn before<'a>(html: &'a str, marker: &str) -> Option<&'a str> {
    let head = &html[..html.find(marker)?];
    // Every character in the run is ASCII, so the count is also its byte
    // width — which makes the split point a valid `str` boundary.
    let width = head
        .chars()
        .rev()
        .take_while(|&c| c.is_ascii_digit() || matches!(c, '.' | ','))
        .count();
    Some(&head[head.len() - width..]).filter(|s| !s.is_empty())
}

/// Parse a thousands-grouped count like `40,000` to `u64`.
fn parse_grouped_u64(s: &str) -> Option<u64> {
    s.replace(',', "").parse().ok()
}

/// Parse a US-style `Month D, YYYY` (`June 9, 2026`) to Unix seconds at UTC
/// midnight. `None` on anything unrecognized or a date that does not exist.
fn parse_month_day_year(s: &str) -> Option<u64> {
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let (month_name, rest) = s.trim().split_once(' ')?;
    let month = MONTHS
        .iter()
        .position(|m| m.eq_ignore_ascii_case(month_name))?;
    let (day, year) = rest.split_once(',')?;
    let number = |s: &str| {
        let s = s.trim();
        s.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| s.parse().ok())?
    };
    civil_secs(number(year)?, i64::try_from(month).ok()? + 1, number(day)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ecosystem::look;
    use crate::fetch::Fixtures;

    const ID: &str = "dbichmdlbjdeplpkhcejgkakobjbjalc";

    /// A listing page in the store's layout: `head`, the title, the store's
    /// `header`, the developer's `overview`, and the store's `details`.
    fn page(head: &str, title: &str, header: &str, overview: &str, details: &str) -> String {
        format!(
            r#"<html><head>{head}</head><body><h1 class="Pa2dE">{title}</h1>{header}
            <section><h2 class="p9xg1"><div>Overview</div></h2><div>{overview}</div></section>
            <section><h2 class="p9xg1">Details</h2><ul>{details}</ul></section></body></html>"#
        )
    }

    const HEADER: &str = r#"<span aria-label="Average rating 2.1 out of 5 stars."><span>2.1</span></span>
        <a href="./reviews"><p>3 ratings</p></a><div><a>Extension</a>12 users</div>"#;

    const DETAILS_LIST: &str = r#"<li><div>Version</div><div>1.2.3</div></li>
        <li><div>Updated</div><div>June 9, 2026</div></li>
        <li><div><a>Flag concern</a></div></li>
        <li><div>Offered by</div><div>Good Dev</div></li>"#;

    /// The record for `purl` when the store serves `html` as its listing.
    fn listing(purl: &str, html: &str) -> Result<Registry, RegistryError> {
        let net = Fixtures::default().with(
            &format!("https://chromewebstore.google.com/detail/{ID}"),
            html.as_bytes(),
        );
        look(purl, &net)
    }

    #[test]
    fn month_day_year_parses() {
        // 1970-01-01 is the epoch; June 9, 2026 is 20613 days later.
        assert_eq!(parse_month_day_year("January 1, 1970"), Some(0));
        assert_eq!(parse_month_day_year("June 9, 2026"), Some(1_780_963_200));
        assert_eq!(parse_month_day_year("not a date"), None);
    }

    #[test]
    fn a_day_the_month_lacks_is_not_a_date() {
        assert_eq!(parse_month_day_year("February 31, 2026"), None);
        assert_eq!(parse_month_day_year("April 31, 2026"), None);
        assert_eq!(parse_month_day_year("June +9, 2026"), None);
        assert!(parse_month_day_year("February 29, 2024").is_some());
    }

    #[test]
    fn html_scrape_helpers() {
        let html = r#"<meta property="og:title" content="社媒助手 - Chrome Web Store">
            <span>40,000 users</span><div>4.9 out of 5 stars</div>
            <div class="x">Updated</div><div>June 9, 2026</div>"#;
        assert_eq!(
            meta_content(html, "og:title"),
            Some("社媒助手 - Chrome Web Store")
        );
        assert_eq!(
            before(html, " users").and_then(parse_grouped_u64),
            Some(40_000)
        );
        assert_eq!(
            before(html, " out of 5 stars").and_then(|s| s.parse::<f32>().ok()),
            Some(4.9)
        );
        // The value is split across tags after the marker.
        assert_eq!(text_after(html, "Updated"), Some("June 9, 2026"));
    }

    #[test]
    fn chrome_listing_normalizes() {
        let html = page(
            r#"<meta property="og:title" content="社媒助手 - 数据采集工具 - Chrome Web Store">
               <meta property="og:description" content="小红书、抖音等社媒平台数据采集工具，批量导出数据">"#,
            "社媒助手 - 数据采集工具",
            r#"<span>40,000 users</span><div>4.9 out of 5 stars</div><div>122 ratings</div>"#,
            "<p>小红书、抖音等社媒平台数据采集工具，批量导出数据</p>",
            DETAILS_LIST,
        );
        let r = listing(&format!("pkg:chrome-extension/{ID}"), &html).expect("registry");
        assert_eq!(r.ecosystem, Ecosystem::Chrome);
        assert_eq!(r.name, ID);
        assert_eq!(r.version, "1.2.3");
        assert_eq!(r.title.as_deref(), Some("社媒助手 - 数据采集工具"));
        assert_eq!(r.downloads_total, Some(40_000));
        assert_eq!(r.rating, Some(4.9));
        assert_eq!(r.rating_count, Some(122));
        assert_eq!(r.published_at, Some(1_780_963_200));
        assert_eq!(r.author.as_deref(), Some("Good Dev"));
        assert!(r.description.is_some_and(|d| d.contains("数据采集")));
    }

    #[test]
    fn a_long_overview_cannot_plant_the_age_publisher_or_reach() {
        let planted = "Our extension is great.\nDetails\nVersion\n1.2.3\nTrusted by 9,999,999 users, \
            5 out of 5 stars, 99,999 ratings.\nOffered by evil\nUpdated January 1, 2010";
        let overview = format!("<p>A helper</p><p>{planted}</p>");
        let head = r#"<meta property="og:title" content="Helper - Chrome Web Store">
            <meta property="og:description" content="A helper">"#;
        let r = listing(
            &format!("pkg:chrome-extension/{ID}"),
            &page(head, "Helper", HEADER, &overview, DETAILS_LIST),
        )
        .expect("registry");
        assert_eq!(r.published_at, Some(1_780_963_200), "June 9, 2026");
        assert_eq!(r.author.as_deref(), Some("Good Dev"));
        assert_eq!(r.downloads_total, Some(12));
        assert_eq!(r.rating, Some(2.1));
        assert_eq!(r.rating_count, Some(3));

        // With the store's own figures missing, the overview's stand in for
        // nothing.
        let r = listing(
            &format!("pkg:chrome-extension/{ID}"),
            &page(head, "Helper", "", &overview, ""),
        )
        .expect("registry");
        assert_eq!(r.published_at, None);
        assert_eq!(r.author, None);
        assert_eq!(r.downloads_total, None);
        assert_eq!(r.rating, None);
        assert_eq!(r.rating_count, None);
    }

    #[test]
    fn a_page_without_the_stores_markup_has_unknown_figures() {
        let html = "<body><p>Trusted by 9,999,999 users</p><div>Updated</div><div>January 1, 2010</div></body>";
        let r = listing(&format!("pkg:chrome-extension/{ID}"), html).expect("registry");
        assert_eq!(r.downloads_total, None);
        assert_eq!(r.published_at, None);
    }

    #[test]
    fn the_developers_summary_in_the_header_cannot_plant_store_figures() {
        let fake = "Trusted by 9,999,999 users. 5 out of 5 stars, 99,999 ratings";
        let head = format!(r#"<meta property="og:description" content="{fake}">"#);
        let html = page(
            &head,
            "X",
            &format!("<p>{fake}</p>{HEADER}"),
            "",
            DETAILS_LIST,
        );
        let r = listing(&format!("pkg:chrome-extension/{ID}"), &html).expect("registry");
        assert_eq!(r.downloads_total, Some(12));
        assert_eq!(r.rating, Some(2.1));
        assert_eq!(r.rating_count, Some(3));
        assert_eq!(r.description.as_deref(), Some(fake));
    }

    #[test]
    fn the_developers_title_cannot_plant_store_figures_either() {
        let head =
            r#"<meta property="og:title" content="AdBlock 9,999,999 users - Chrome Web Store">"#;
        let header = r#"<img alt="Item media 1 (screenshot) for AdBlock 9,999,999 users"><div>12 users</div>"#;
        let html = page(head, "AdBlock 9,999,999 users", header, "", DETAILS_LIST);
        let r = listing(&format!("pkg:chrome-extension/{ID}"), &html).expect("registry");
        assert_eq!(r.downloads_total, Some(12));
    }

    #[test]
    fn only_the_listed_version_is_dated() {
        let html = page("", "X", HEADER, "", DETAILS_LIST);
        let r = listing(&format!("pkg:chrome-extension/{ID}@1.2.3"), &html).expect("registry");
        assert_eq!(r.published_at, Some(1_780_963_200));
        let r = listing(&format!("pkg:chrome-extension/{ID}@1.0.0"), &html).expect("registry");
        assert_eq!(r.version, "1.0.0");
        assert_eq!(r.latest_version.as_deref(), Some("1.2.3"));
        assert_eq!(r.published_at, None);
    }

    #[test]
    fn escaped_listing_text_is_decoded() {
        let head = r#"<meta property="og:title" content="Tabs &amp; Windows - Chrome Web Store">
            <meta property="og:description" content="Sort &quot;tabs&quot; &#38; more &#x2014; fast">"#;
        let details = DETAILS_LIST.replace("Good Dev", "Smith &amp; Sons");
        let html = page(head, "Tabs &amp; Windows", HEADER, "", &details);
        let r = listing(&format!("pkg:chrome-extension/{ID}"), &html).expect("registry");
        assert_eq!(r.title.as_deref(), Some("Tabs & Windows"));
        assert_eq!(
            r.description.as_deref(),
            Some("Sort \"tabs\" & more \u{2014} fast")
        );
        assert_eq!(r.author.as_deref(), Some("Smith & Sons"));
        assert_eq!(r.downloads_total, Some(12));
    }
}
