//! Debian packages, source and built, from snapshot.debian.org: the archive
//! that keeps every version Debian ever published. The mirrors keep only the
//! current ones, whose records `crate::distro` reads.

use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};

use crate::ecosystem::{Coordinates, fetch_json};
use crate::fetch::{ArtifactCandidate, ArtifactKind, BlobCache, Fetch, FetchError, is_file_name};
use crate::purl::encode_component;
use crate::registry::RegistryError;

const SNAPSHOT: &str = "https://snapshot.debian.org";

/// The architecture a package is fetched for when none is asked for.
const ARCH: &str = "amd64";
/// The `arch` of a source package.
const SOURCE: &str = "source";

/// The files of one release of the package `c` names: those of its source,
/// under `arch=source`, and one built package per architecture.
///
/// The `file_name` qualifier picks one exactly. Else the `arch` qualifier
/// does, or [`ARCH`]; of a source, the archive Debian's own changes are in.
pub(crate) fn debian_artifacts(
    c: &Coordinates<'_>,
    net: &dyn Fetch,
    cache: &BlobCache,
) -> Result<Vec<ArtifactCandidate>, RegistryError> {
    let Some(version) = c.version() else {
        return Err(RegistryError::Unsupported("deb".into()));
    };
    let builds = builds(c, net, cache)?;
    // A rebuild has a version of its own, and the source it was built from.
    let build = builds
        .iter()
        .find(|b| b.binary_version == version)
        .or_else(|| builds.iter().find(|b| b.version == version));
    let wanted = c.purl().qualifier("arch");

    let mut candidates = Vec::new();
    if wanted.is_none_or(|arch| arch == SOURCE) {
        let (source, version) = build.map_or((c.name(), version), |b| (&b.source, &b.version));
        let listing: Listing = fetch_json(
            &format!(
                "{SNAPSHOT}/mr/package/{}/{}/srcfiles?fileinfo=1",
                encode_component(source),
                encode_component(version)
            ),
            net,
            cache,
        )?;
        candidates.extend(listing.candidates(SOURCE));
    }
    if let Some(build) = build
        && wanted != Some(SOURCE)
    {
        let listing: Listing = fetch_json(
            &format!(
                "{SNAPSHOT}/mr/binary/{}/{}/binfiles?fileinfo=1",
                c.encoded_name(),
                encode_component(&build.binary_version)
            ),
            net,
            cache,
        )?;
        candidates.extend(listing.candidates(""));
    }
    candidates.sort_by(|a, b| a.file_name.cmp(&b.file_name));

    let built_for = |arch: &str| {
        candidates
            .iter()
            .position(|c| c.qualifiers.get("arch").is_some_and(|a| a == arch))
    };
    let preferred = match (c.purl().qualifier("file_name"), wanted) {
        (Some(name), _) => candidates.iter().position(|c| c.file_name == name),
        (None, Some(SOURCE)) => ["debian.tar.", "diff.gz", "tar."]
            .iter()
            .find_map(|part| candidates.iter().position(|c| c.file_name.contains(part))),
        (None, Some(arch)) => built_for(arch),
        (None, None) => built_for(ARCH).or_else(|| built_for("all")),
    };
    for (index, candidate) in candidates.iter_mut().enumerate() {
        candidate.preferred = Some(index) == preferred;
    }
    candidates.sort_by_key(|candidate| !candidate.preferred);
    Ok(candidates)
}

/// Every version of the package `c` names, less the rebuilds of one: what
/// changed between those is the toolchain.
pub(crate) fn versions(
    c: &Coordinates<'_>,
    net: &dyn Fetch,
    cache: &BlobCache,
) -> Result<Vec<String>, RegistryError> {
    let builds = builds(c, net, cache)?;
    if builds.is_empty() {
        let url = format!("{SNAPSHOT}/mr/package/{}/", c.encoded_name());
        let sources: Versions<Source> = fetch_json(&url, net, cache)?;
        return Ok(sources.result.into_iter().map(|s| s.version).collect());
    }
    let rebuilt = |version: &str| {
        version
            .rsplit_once("+b")
            .is_some_and(|(_, n)| n.parse::<u32>().is_ok())
    };
    Ok(builds
        .into_iter()
        .map(|build| build.binary_version)
        .filter(|version| !rebuilt(version))
        .collect())
}

/// Every build of the binary package `c` names; none when only a source
/// package is called that.
fn builds(
    c: &Coordinates<'_>,
    net: &dyn Fetch,
    cache: &BlobCache,
) -> Result<Vec<Build>, RegistryError> {
    if c.namespace() != ["debian"] {
        return Err(RegistryError::OffRegistry);
    }
    let url = format!("{SNAPSHOT}/mr/binary/{}/", c.encoded_name());
    match fetch_json::<Versions<Build>>(&url, net, cache) {
        Ok(builds) => Ok(builds.result),
        Err(RegistryError::NotFound | RegistryError::Unavailable(FetchError::Status(404))) => {
            Ok(Vec::new())
        }
        Err(error) => Err(error),
    }
}

#[derive(Deserialize)]
struct Versions<T> {
    result: Vec<T>,
}

#[derive(Deserialize)]
struct Source {
    version: String,
}

/// One build of a binary package, and the source it came from.
#[derive(Deserialize)]
struct Build {
    source: String,
    version: String,
    binary_version: String,
}

/// The files of one release, by the SHA-1 each is stored under.
#[derive(Deserialize)]
struct Listing {
    result: Vec<Stored>,
    #[serde(default)]
    fileinfo: HashMap<String, Vec<FileInfo>>,
}

#[derive(Deserialize)]
struct Stored {
    hash: String,
    #[serde(default)]
    architecture: String,
}

#[derive(Deserialize)]
struct FileInfo {
    name: String,
    archive_name: String,
}

impl Listing {
    /// A candidate for each file, for `arch` when the listing names none. A
    /// ports machine may build what a release architecture did too: the main
    /// archive's file is the one kept.
    fn candidates(self, arch: &str) -> Vec<ArtifactCandidate> {
        let mut files: BTreeMap<String, (bool, ArtifactCandidate)> = BTreeMap::new();
        for stored in &self.result {
            let infos = self
                .fileinfo
                .get(&stored.hash)
                .map_or(&[][..], Vec::as_slice);
            let main = infos.iter().find(|info| info.archive_name == "debian");
            let Some(info) = main.or_else(|| infos.first()) else {
                continue;
            };
            let sha1 =
                stored.hash.len() == 40 && stored.hash.bytes().all(|b| b.is_ascii_hexdigit());
            if !sha1 || !is_file_name(&info.name) {
                tracing::debug!(name = %info.name.escape_debug(), "snapshot file skipped: unusable name or digest");
                continue;
            }
            if files.get(&info.name).is_some_and(|(kept, _)| *kept) {
                continue;
            }
            let arch = if arch.is_empty() {
                &stored.architecture
            } else {
                arch
            };
            let candidate = ArtifactCandidate {
                file_name: info.name.clone(),
                qualifiers: BTreeMap::from([
                    ("arch".to_owned(), arch.to_owned()),
                    ("file_name".to_owned(), info.name.clone()),
                ]),
                checksums: BTreeMap::from([("sha1".to_owned(), stored.hash.clone())]),
                preferred: false,
                ..crate::fetch::artifact_candidate(
                    format!("{SNAPSHOT}/file/{}", stored.hash),
                    ArtifactKind::Other,
                )
            };
            files.insert(info.name.clone(), (main.is_some(), candidate));
        }
        files
            .into_values()
            .map(|(_, candidate)| candidate)
            .collect()
    }
}
