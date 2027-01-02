use super::*;

fn version(text: &str) -> Version {
    Version::parse(text).unwrap()
}

fn installable(name: &str, installed: &str, host: Option<PlatformKind>) -> Result<UpdateAsset, UpdateRefusal> {
    UpdateAsset::installable(name, &BuildVersion::parse(installed).unwrap(), host)
}

// Names ===============================================================================================================

#[skuld::test]
fn an_archives_name_gives_its_version_and_platform() {
    for (name, expected_version, expected_platform) in [
        ("hole-0.7.2-windows-amd64.zip", "0.7.2", PlatformKind::WindowsAmd64),
        ("hole-0.7.2-darwin-arm64.tar.gz", "0.7.2", PlatformKind::DarwinArm64),
        ("hole-0.7.2-darwin-amd64.tar.gz", "0.7.2", PlatformKind::DarwinAmd64),
        (
            "hole-0.8.0-rc.1-windows-amd64.zip",
            "0.8.0-rc.1",
            PlatformKind::WindowsAmd64,
        ),
        (
            "hole-10.20.30-windows-amd64.zip",
            "10.20.30",
            PlatformKind::WindowsAmd64,
        ),
    ] {
        let asset: UpdateAsset = name.parse().unwrap_or_else(|e| panic!("{name}: {e}"));

        assert_eq!(asset.version(), &version(expected_version), "{name}");
        assert_eq!(asset.platform(), expected_platform, "{name}");
        let made = UpdateAsset::new(version(expected_version), expected_platform);
        assert_eq!(made.to_string(), name);
        assert_eq!(made, asset, "{name}");
    }
}

#[skuld::test]
fn any_other_name_is_refused() {
    for name in [
        "",
        "hole",
        "hole-",
        "hole--windows-amd64.zip",
        "hole-windows-amd64.zip",
        "hole-0.8-windows-amd64.zip",
        "hole-v0.8.0-windows-amd64.zip",
        "hole-00.8.0-windows-amd64.zip",
        "hole-latest-windows-amd64.zip",
        "Hole-0.8.0-windows-amd64.zip",
        " hole-0.8.0-windows-amd64.zip",
        "hole-0.8.0-windows-amd64.zip ",
        "hole-0.8.0-windows-amd64.zip\n",
        "hole-0.8.0-windows-amd64.msi",
        "hole-0.8.0-windows-amd64.tar.gz",
        "hole-0.8.0-darwin-arm64.zip",
        "hole-0.8.0-darwin-arm64.dmg",
        "hole-0.8.0-linux-amd64.tar.gz",
        "galoshes-0.8.0-windows-amd64.zip",
        "SHA256SUMS",
        "/hole-0.8.0-windows-amd64.zip",
        "folder/hole-0.8.0-windows-amd64.zip",
        "hole-0.8.0/x-windows-amd64.zip",
        r"hole-0.8.0\x-windows-amd64.zip",
        r"hole-0.8.0-x\..\y-windows-amd64.zip",
        "hole-0.8.0-../x-windows-amd64.zip",
        "hole-..-windows-amd64.zip",
        "hole-0.8.0-..-windows-amd64.zip",
        "hole-0.8.0:x-windows-amd64.zip",
        "hole-0.8.0\0-windows-amd64.zip",
        "hole-0.8.0-\u{e9}-windows-amd64.zip",
        "hole-\u{660}.8.0-windows-amd64.zip",
        "h\u{f6}le-0.8.0-windows-amd64.zip",
    ] {
        assert_eq!(name.parse::<UpdateAsset>(), Err(NotAnUpdateArchive), "{name:?}");
        assert_eq!(
            installable(name, "0.7.2", Some(PlatformKind::WindowsAmd64)),
            Err(UpdateRefusal::NotAnArchive),
            "{name:?}"
        );
    }
}

// What a build takes ==================================================================================================

#[skuld::test]
fn only_a_newer_version_is_installable() {
    for (installed, offered, newer) in [
        ("0.7.2", "0.7.3", true),
        ("0.7.2", "0.8.0", true),
        ("0.7.2", "1.0.0", true),
        ("0.7.9", "0.7.10", true),
        ("0.7.2", "0.7.2", false),
        ("0.7.2", "0.7.1", false),
        ("0.7.10", "0.7.9", false),
        ("1.0.0", "0.9.9", false),
        // A prerelease comes before its release.
        ("0.7.2", "0.8.0-rc.1", true),
        ("0.8.0-rc.1", "0.8.0-rc.2", true),
        ("0.8.0-rc.1", "0.8.0", true),
        ("0.8.0", "0.8.0-rc.1", false),
        ("0.8.0-rc.1", "0.8.0-rc.1", false),
        // Build metadata orders nothing.
        ("0.7.2", "0.7.2+build", false),
        // A development build carries the version before it, and takes that version's release.
        ("0.7.2-snapshot+git.0123abc", "0.7.2", true),
        ("0.7.2-snapshot+git.0123abc.dirty", "0.7.3", true),
        ("0.7.2-snapshot+git.0123abc", "0.7.1", false),
        ("0.7.2.dirty", "0.7.2", false),
        ("0.7.2.dirty", "0.7.3", true),
    ] {
        let name = format!("hole-{offered}-darwin-arm64.tar.gz");

        let result = installable(&name, installed, Some(PlatformKind::DarwinArm64));

        match (newer, result) {
            (true, Ok(asset)) => assert_eq!(asset.version(), &version(offered)),
            (false, Err(refusal)) => assert_eq!(
                refusal,
                UpdateRefusal::NotNewer {
                    offered: version(offered),
                    installed: version(installed.strip_suffix(".dirty").unwrap_or(installed)),
                },
                "{offered} over {installed}"
            ),
            (_, other) => panic!("{offered} over {installed}: {other:?}"),
        }
    }
}

#[skuld::test]
fn only_the_hosts_platform_is_installable() {
    use PlatformKind::*;
    for (name, asset) in [
        ("hole-0.8.0-windows-amd64.zip", WindowsAmd64),
        ("hole-0.8.0-darwin-arm64.tar.gz", DarwinArm64),
        ("hole-0.8.0-darwin-amd64.tar.gz", DarwinAmd64),
    ] {
        for host in [Some(WindowsAmd64), Some(DarwinArm64), Some(DarwinAmd64), None] {
            let result = installable(name, "0.7.2", host);

            if host == Some(asset) {
                assert_eq!(result.unwrap().to_string(), name);
            } else {
                assert_eq!(result, Err(UpdateRefusal::OtherPlatform { asset, host }), "{host:?}");
            }
        }
    }
}
