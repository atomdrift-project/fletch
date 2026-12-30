//! Postel's law has a second half: liberal in what it accepts, *consistent* in
//! what it emits. Every spelling of one coordinate must collapse to a single
//! canonical string, or downstream caches key the same artifact twice.
#![allow(clippy::panic)]

use fletch::purl::normalize;

/// Each group is one package written several legal ways. Normalizing any of
/// them must produce the same string, and that string must be a fixed point.
fn assert_agrees(group: &[&str]) {
    let mut canonical: Option<(String, String)> = None;
    for raw in group {
        let got = normalize(raw).unwrap_or_else(|| panic!("rejected {raw}"));
        assert_eq!(
            normalize(&got).as_deref(),
            Some(got.as_str()),
            "{raw} -> {got} is not a fixed point"
        );
        match &canonical {
            None => canonical = Some(((*raw).to_string(), got)),
            Some((first, want)) => assert_eq!(
                &got, want,
                "\n  {first} -> {want}\n  {raw} -> {got}\nsame coordinate, two canonical forms"
            ),
        }
    }
}

#[test]
fn go_plus_incompatible_has_one_canonical_form() {
    assert_agrees(&[
        "pkg:golang/github.com/gofrs/uuid@v4.4.0+incompatible",
        "pkg:golang/github.com/gofrs/uuid@v4.4.0%2Bincompatible",
        "pkg:golang/github.com/gofrs/uuid@v4.4.0%2bincompatible",
    ]);
}

#[test]
fn go_pseudo_version_with_plus_has_one_canonical_form() {
    assert_agrees(&[
        "pkg:golang/github.com/bagisto/bagisto@v2.4.11-0.20260901140043-20e535723f8d+incompatible",
        "pkg:golang/github.com/bagisto/bagisto@v2.4.11-0.20260901140043-20e535723f8d%2Bincompatible",
    ]);
}

#[test]
fn go_uppercase_module_path_has_one_canonical_form() {
    assert_agrees(&[
        "pkg:golang/github.com/BurntSushi/toml@v1.4.0",
        "pkg:GOLANG/github.com/BurntSushi/toml@v1.4.0",
    ]);
}

#[test]
fn go_scheme_and_slashes_have_one_canonical_form() {
    assert_agrees(&[
        "pkg:golang/google.golang.org/genproto#googleapis/api/annotations",
        "pkg:GOLANG/google.golang.org/genproto#/googleapis/api/annotations/",
    ]);
}

#[test]
fn terraform_provider_address_has_one_canonical_form() {
    assert_agrees(&[
        "pkg:terraform/kreuzwerker/docker@3.0.2",
        "pkg:terraform/Kreuzwerker/Docker@3.0.2",
        "pkg:TERRAFORM/KREUZWERKER/DOCKER@3.0.2",
        "pkg:terraform//kreuzwerker//docker@3.0.2",
    ]);
}

#[test]
fn jsr_scope_spellings_have_one_canonical_form() {
    assert_agrees(&[
        "pkg:jsr/@std/path",
        "pkg:jsr/%40std/path",
        "pkg:JSR//@std/path/",
    ]);
}

#[test]
fn homebrew_and_brew_have_one_canonical_form() {
    assert_agrees(&[
        "pkg:brew/wget@1.24.5",
        "pkg:homebrew/wget@1.24.5",
        "pkg:Homebrew/WGET@1.24.5",
    ]);
}

/// Every name a store goes by reaches the one type it is keyed under.
#[test]
fn store_names_fold_onto_one_type() {
    for (canonical, spellings) in [
        (
            "pkg:brew/homebrew/cask/firefox@162.0",
            &["pkg:homebrew-cask/Firefox@162.0", "pkg:cask/firefox@162.0"][..],
        ),
        (
            "pkg:nix/nixpkgs/jq@1.8.2",
            &["pkg:nixpkgs/jq@1.8.2", "pkg:nix/Nixpkgs/jq@1.8.2"],
        ),
        (
            "pkg:ansible/community/general@9.5.0",
            &[
                "pkg:ansible-galaxy/Community/General@9.5.0",
                "pkg:galaxy/community/general@9.5.0",
            ],
        ),
        (
            "pkg:terraform-module/terraform-aws-modules/vpc/aws@5.16.0",
            &["pkg:terraform-modules/Terraform-AWS-Modules/VPC/AWS@5.16.0"],
        ),
        (
            "pkg:opentofu/hashicorp/aws@6.75.0",
            &[
                "pkg:tofu/HashiCorp/AWS@6.75.0",
                "pkg:open-tofu/hashicorp/aws@6.75.0",
            ],
        ),
        ("pkg:pulumi/aws@7.58.0", &["pkg:pulumi/AWS@7.58.0"]),
        (
            "pkg:virtual/compiler/c-plus-plus@2014",
            &["pkg:virtual/compiler/C-Plus-Plus@2014"],
        ),
        (
            "pkg:ebuild/app-misc/ani-cli@1.3.0",
            &[
                "pkg:gentoo/app-misc/ani-cli@1.3.0",
                "pkg:portage/app-misc/ani-cli@1.3.0",
            ],
        ),
        (
            "pkg:powershell/Pester@5.7.1",
            &[
                "pkg:psgallery/Pester@5.7.1",
                "pkg:PowerShellGallery/Pester@5.7.1",
            ],
        ),
        ("pkg:chocolatey/git@2.52.0", &["pkg:choco/git@2.52.0"]),
        (
            "pkg:edge-extension/odfafepnkmbhccpbejgmiehpchacaeak",
            &["pkg:edge/ODFAFEPNKMBHCCPBEJGMIEHPCHACAEAK"],
        ),
        (
            "pkg:firefox/ublock-origin",
            &[
                "pkg:mozilla/ublock-origin",
                "pkg:firefox-addon/ublock-origin",
            ],
        ),
        ("pkg:wordpress/akismet", &["pkg:wordpress-plugin/akismet"]),
        (
            "pkg:vscode-extension/anthropic/claude-code?repository_url=https:%2F%2Fmarketplace.cursorapi.com",
            &["pkg:cursor/Anthropic/claude-code"],
        ),
        (
            "pkg:golang/github.com/BurntSushi/toml@v1.4.0",
            &["pkg:go/github.com/BurntSushi/toml@v1.4.0"],
        ),
        ("pkg:pypi/ruamel-yaml@0.18", &["pkg:pip/Ruamel.Yaml@0.18"]),
        ("pkg:gem/rails@7.0.4", &["pkg:rubygems/rails@7.0.4"]),
        ("pkg:cargo/serde@1.0.0", &["pkg:crates/serde@1.0.0"]),
        (
            "pkg:composer/monolog/monolog",
            &["pkg:packagist/Monolog/Monolog"],
        ),
    ] {
        assert_eq!(normalize(canonical).as_deref(), Some(canonical));
        for raw in spellings {
            assert_eq!(normalize(raw).as_deref(), Some(canonical), "{raw}");
        }
    }
    // A cask and a formula of one name are two packages.
    assert_ne!(
        normalize("pkg:homebrew-cask/docker"),
        normalize("pkg:homebrew/docker")
    );
    // A category is half of an ebuild's name, and an owner of an aqua tool's.
    assert_eq!(normalize("pkg:ebuild/ani-cli"), None);
    assert_eq!(normalize("pkg:aqua/cli"), None);
}

/// The version is no part of an OpenBSD package's name, though it is of its
/// file's; a flavor tells two builds of one version apart, so it stays with it.
#[test]
fn openbsd_package_file_names_split_into_name_and_version() {
    for (raw, want) in [
        ("pkg:openbsd/curl-8.10.1", "pkg:openbsd/curl@8.10.1"),
        ("pkg:openbsd/curl-8.10.1@8.10.1", "pkg:openbsd/curl@8.10.1"),
        ("pkg:openbsd/ttyp0-2.1p1-nbs", "pkg:openbsd/ttyp0@2.1p1-nbs"),
        ("pkg:openbsd/rtl_433-25.12", "pkg:openbsd/rtl_433@25.12"),
        (
            "pkg:openbsd/firefox-esr-i18n-en-GB-153.9.0",
            "pkg:openbsd/firefox-esr-i18n-en-GB@153.9.0",
        ),
        // No digit follows a hyphen: a name like any other.
        ("pkg:openbsd/bash-completion", "pkg:openbsd/bash-completion"),
        ("pkg:openbsd/vim@9.1.0-gtk3", "pkg:openbsd/vim@9.1.0-gtk3"),
        // A port's directory is not a package file.
        (
            "pkg:openbsd/devel/libsigc%2B%2B-2",
            "pkg:openbsd/devel/libsigc%2B%2B-2",
        ),
        // Another system's hyphens are its own.
        ("pkg:netbsd/foo-2", "pkg:netbsd/foo-2"),
    ] {
        assert_eq!(normalize(raw).as_deref(), Some(want), "{raw}");
        assert_eq!(normalize(want).as_deref(), Some(want), "{want}");
    }
}

/// A library in the group of its own name is written once; any other group is
/// half of its identity.
#[test]
fn clojars_groups_are_kept_unless_they_repeat_the_name() {
    assert_agrees(&["pkg:clojars/ring", "pkg:clojars/ring/ring"]);
    assert_eq!(
        normalize("pkg:clojars/ring/ring-core@1.9.0").as_deref(),
        Some("pkg:clojars/ring/ring-core@1.9.0")
    );
}

#[test]
fn distro_vendor_spellings_have_one_canonical_form() {
    assert_agrees(&[
        "pkg:rpm/fedora/curl@8.0?distro=fedora-40",
        "pkg:rpm/Fedora/curl@8.0?distro=fedora-40",
        "pkg:rpm/curl@8.0?distro=fedora-40",
        "pkg:fedora/curl@8.0?distro=fedora-40",
    ]);
}
