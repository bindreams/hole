//! `xtask` library — workspace task runner core.
//!
//! See `main.rs` for the binary entry point and `bindir.rs` for the canonical
//! BINDIR file list (the single source of truth for what ships).

use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

pub use interrupt::install_transparent_interrupt;

use crate::manifest::{Manifest, Platform};
use crate::orchestrate::{execute, execute_run, relocate_self_if_windows, render_list, Plan};

pub mod bindir;
pub mod check_vendoring_integrity;
pub mod child_env;
pub mod ci_coverage;
pub mod ci_nextest_parity;
pub mod ci_platform_coverage;
pub mod ci_timeouts;
pub mod ci_toolchain_pins;
pub mod command;
// macOS-only: renders with the system font via the Typst library (a macOS-only
// dependency — the DMG background is a darwin feature).
#[cfg(target_os = "macos")]
pub mod dmg_background;
pub mod download;
pub mod ex_ray;
pub mod finish_vendor_bump;
pub mod galoshes;
pub mod gen_ui_constants;
pub mod git_util;
pub mod global_net_state_conformance;
pub mod golangci_lint;
pub mod interrupt;
pub mod journeys;
mod junit;
pub mod manifest;
pub mod notices;
pub mod orchestrate;
pub mod prek_split;
pub mod pull_subrepo;
pub mod retry;
pub mod run_injected_env;
pub mod schemars_pin;
pub mod sign_static;
pub mod skuld_label_coverage;
pub mod stage;
pub mod stage_release;
pub mod target;
pub mod tauri_pairs;
pub mod test_binaries;
pub mod update_archive;
pub mod upstream_v2ray;
pub mod wintun;

#[cfg(test)]
#[path = "bindir_tests.rs"]
mod bindir_tests;
#[cfg(test)]
#[path = "check_vendoring_integrity_tests.rs"]
mod check_vendoring_integrity_tests;
#[cfg(test)]
#[path = "ci_coverage_tests.rs"]
mod ci_coverage_tests;
#[cfg(test)]
#[path = "ci_nextest_parity_tests.rs"]
mod ci_nextest_parity_tests;
#[cfg(test)]
#[path = "ci_platform_coverage_tests.rs"]
mod ci_platform_coverage_tests;
#[cfg(test)]
#[path = "ci_timeouts_tests.rs"]
mod ci_timeouts_tests;
#[cfg(test)]
#[path = "ci_toolchain_pins_tests.rs"]
mod ci_toolchain_pins_tests;
#[cfg(test)]
#[path = "schemars_pin_tests.rs"]
mod schemars_pin_tests;
#[cfg(test)]
#[path = "tauri_context_conformance_tests.rs"]
mod tauri_context_conformance_tests;
#[cfg(test)]
#[path = "tauri_context_gating_tests.rs"]
mod tauri_context_gating_tests;
// These tests render with the macOS system font (/System/Library/Fonts/SFNS.ttf);
// the DMG background is a darwin-only feature, so gate them to macOS. They fail
// loudly on macOS if the font is missing — other platforms simply lack the feature.
#[cfg(all(test, target_os = "macos"))]
#[path = "dmg_background_tests.rs"]
mod dmg_background_tests;
#[cfg(test)]
#[path = "doc_targets_tests.rs"]
mod doc_targets_tests;
#[cfg(test)]
#[path = "finish_vendor_bump_tests.rs"]
mod finish_vendor_bump_tests;
#[cfg(test)]
#[path = "galoshes_tests.rs"]
mod galoshes_tests;
#[cfg(test)]
#[path = "gen_ui_constants_tests.rs"]
mod gen_ui_constants_tests;
#[cfg(test)]
#[path = "git_util_tests.rs"]
mod git_util_tests;
#[cfg(test)]
#[path = "global_net_state_conformance_tests.rs"]
mod global_net_state_conformance_tests;
#[cfg(test)]
#[path = "manifest_tests.rs"]
mod manifest_tests;
#[cfg(test)]
#[path = "orchestrate_tests.rs"]
mod orchestrate_tests;
#[cfg(test)]
#[path = "prek_split_tests.rs"]
mod prek_split_tests;
#[cfg(test)]
#[path = "pull_subrepo_tests.rs"]
mod pull_subrepo_tests;
#[cfg(test)]
#[path = "renovate_prek_tests.rs"]
mod renovate_prek_tests;
#[cfg(test)]
#[path = "sign_static_tests.rs"]
mod sign_static_tests;
#[cfg(test)]
#[path = "skuld_label_coverage_tests.rs"]
mod skuld_label_coverage_tests;
#[cfg(test)]
#[path = "stage_tests.rs"]
mod stage_tests;
#[cfg(test)]
#[path = "tauri_bundle_tests.rs"]
mod tauri_bundle_tests;
#[cfg(test)]
#[path = "test_binaries_tests.rs"]
mod test_binaries_tests;
// `wintun::extract` exists on Windows only: the DLL is a Windows file.
#[cfg(all(test, target_os = "windows"))]
#[path = "wintun_tests.rs"]
mod wintun_tests;

#[derive(Parser)]
#[command(
    name = "xtask",
    about = "Workspace task runner for the hole project",
    long_about = "Single source of truth for build and run orchestration that would otherwise \
                  be duplicated across build.rs, CI yaml, dev-console, and msi-installer."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Stage the runnable BINDIR (hole + sidecars + native libs) into a directory.
    ///
    /// Both dev-console and `msi-installer/__init__.py:stage_files()` call
    /// this. The canonical list of files lives in `xtask/src/bindir.rs`; adding
    /// a new BINDIR file is a one-line change there and both consumers pick it
    /// up automatically.
    Stage {
        /// Cargo profile that produced the binary (`debug` or `release`).
        #[arg(long, default_value = "debug")]
        profile: Profile,

        /// Directory to populate with the staged files. Created if missing.
        #[arg(long)]
        out_dir: PathBuf,

        /// Also compile workspace test binaries and stage them at stable paths
        /// under `--tests-out-dir`.
        #[arg(long)]
        with_tests: bool,

        /// Directory for staged test binaries (`{crate}.test{.exe}`). Required
        /// when `--with-tests` is set. Convention: sibling of `--out-dir`
        /// (e.g. `target/debug/dist/tests` when `--out-dir` is
        /// `target/debug/dist/bin`).
        #[arg(long, requires = "with_tests")]
        tests_out_dir: Option<PathBuf>,
    },
    /// Build the ex-ray sidecar from `crates/ex-ray/`.
    ///
    /// Output goes into `<repo>/.cache/ex-ray/`.
    ExRay,
    /// Build the galoshes sidecar (workspace member `crates/galoshes/`).
    ///
    /// Expects ex-ray to have been built first into `.cache/ex-ray/`
    /// (the `deps` command runs ex-ray → galoshes in that order).
    Galoshes,
    /// Download and verify wintun.dll on Windows.
    ///
    /// Output goes into `<repo>/.cache/wintun/`. No-op on non-Windows.
    Wintun,
    /// Download and verify the golangci-lint binary for the host platform, and
    /// optionally run it against the `crates/ex-ray/` Go module.
    ///
    /// Output goes into `<repo>/.cache/golangci-lint/<version>/`. With no
    /// arguments this only provisions, which is all `deps` needs. The `go-fmt`
    /// and `go-lint` prek hooks pass `fmt --diff` and `run` through it, so the
    /// binary's path is spelled once, here, and never in `prek.toml`.
    GolangciLint {
        /// Arguments forwarded to golangci-lint, which runs in `crates/ex-ray`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Clone + build the pinned upstream shadowsocks/v2ray-plugin for the
    /// ex-ray cross-implementation interop test.
    ///
    /// Output goes into `<repo>/.cache/upstream-v2ray-plugin/<commit>/`. This
    /// is a test dependency, not part of `cargo xtask deps`. The `plugin-e2e-tests` build.yaml target
    /// runs it before the interop round-trip tests.
    ProvisionUpstreamV2ray,
    /// Pull a vendored git-subrepo to a new upstream tag, fixing the
    /// routine squash-merge parent-staleness gotcha automatically. A real
    /// merge conflict stops here, uncommitted, exactly like `git pull` —
    /// resolve it by hand in the printed temp worktree.
    PullSubrepo {
        /// Path to the subrepo directory, relative to the repo root (e.g.
        /// `crates/ex-ray/third_party/v2ray-core`).
        path: String,
        /// Upstream tag to pull (e.g. `v5.53.0`). Not validated against any
        /// datasource — the caller decides.
        tag: String,
    },
    /// The CI-only "commit despite conflicts" policy: force-finishes a
    /// conflicted `pull-subrepo` attempt by committing the temp worktree
    /// exactly as it sits, conflict markers and all. Never use this outside
    /// automation — a human should resolve the conflict properly instead (see
    /// `pull-subrepo`'s own error message for how).
    ForceCommitConflictedSubrepo {
        /// Path to the subrepo directory, relative to the repo root — same
        /// value passed to the `pull-subrepo` invocation that conflicted.
        path: String,
        /// Upstream tag that was being pulled — same value passed to the
        /// `pull-subrepo` invocation that conflicted.
        tag: String,
    },
    /// Finish a vendor bump after `pull-subrepo` succeeds: update the
    /// VENDORING.md version note, bump + `go mod tidy` the outer module,
    /// run the identity build/test check, and commit each step's own
    /// changes — regardless of whether the identity check passed, so the
    /// failure isn't silently swallowed. Exit code distinguishes the two
    /// failure shapes a caller must handle differently: 2 means every
    /// commit landed but the identity check itself failed (mirrors
    /// `pull-subrepo`'s exit-2 convention for "conflicted, worktree left
    /// for resolution"); any earlier failure (e.g. a malformed go.mod,
    /// `go mod tidy` itself failing) propagates as the normal exit 1.
    FinishVendorBump {
        /// Path to the vendored dep's directory, relative to the repo root
        /// (e.g. `crates/ex-ray/third_party/v2ray-core`).
        path: String,
        /// The dependency's VENDORING.md heading name (e.g. `v2ray-core`).
        dep_name: String,
        /// Upstream tag just pulled (e.g. `v5.53.0`).
        tag: String,
    },
    /// Check every git-subrepo-vendored dep under `crates/ex-ray/third_party/`
    /// for unresolved merge-conflict markers, `VENDORING.md`/`.gitrepo`/
    /// `go.mod` version drift, and a leftover `.vendor-conflict`
    /// hand-resolution sentinel. Prints every violation found and exits
    /// non-zero if any exist; silent and exit 0 otherwise. Wired into
    /// `prek.toml` as an `always_run` local hook (`pass_filenames = false`
    /// — it always operates on the whole repo).
    CheckVendoringIntegrity,
    /// Check that `typify` is still the reason `schemars` is pinned to 0.8, and
    /// that the artefacts holding that pin still do so.
    ///
    /// The superset of the `schemars_pin_still_tracks_typify` conformance test:
    /// it adds `typify-impl`'s *declared* requirement, read via `cargo
    /// metadata`, which the test cannot source because it runs from a nextest
    /// archive with no registry. Wired into `prek.toml` as the
    /// `check-schemars-pin` hook. See `xtask/src/schemars_pin.rs`.
    CheckSchemarsPin,
    /// Sign `static/hole.yaml` in place: check the payload reads as a withdrawal list, sign its exact text with
    /// the `minisign` program, check the signatures verify under the keys given, and write the file
    /// back as the envelope with the new signatures.
    ///
    /// The maintainer's secret key signs it, as for a release (`scripts/sign-release.py`). A key rotation
    /// passes the old and the new key, and the public half of every key the tree does not ship.
    SignStatic {
        /// Path to a minisign secret key file; repeat it to sign with several keys, one signature per key in
        /// the order given. `minisign`'s default key when absent.
        #[arg(long, short = 's')]
        secret_key: Vec<PathBuf>,
        /// The base64 public key of a key a client may hold besides the one this tree ships (as
        /// `MINISIGN_PUBLIC_KEY` holds it); repeat it per key. Every signature is proved against these keys
        /// and the tree's, and each key must verify one. Required when more than one `--secret-key` is given.
        #[arg(long)]
        public_key: Vec<String>,
    },
    /// Run the prek hooks CI runs once (`portable`: every hook not listed in
    /// `.github/lint.toml`) or on every platform (`platform-dependent`: the
    /// hooks it lists). Both are derived from that one list.
    Prek {
        /// Which of the two runs to perform.
        #[arg(value_enum)]
        which: prek_split::PrekRun,
    },
    /// Run all `cargo xtask <step>` commands required for a runnable build.
    ///
    /// Currently: `ex-ray` + `galoshes` + `wintun` + `golangci-lint`.
    Deps,
    /// Print or validate the workspace version for a release group.
    ///
    /// Each release group (`hole`, `garter`, `galoshes`, `ex-ray`)
    /// has its own version, declared in member Cargo.tomls via
    /// `[package.metadata.hole-release].group` (or, for `ex-ray`, in
    /// `crates/ex-ray/version.toml`) and validated against the nearest
    /// `releases/<group>/v<X.Y.Z>` git tag.
    Version {
        /// Release group to operate on. Required for `--check`. Without
        /// `--group`, prints a table of every group's resolved version.
        #[arg(long, value_parser = parse_group_arg)]
        group: Option<xtask_lib::version::Group>,
        /// Validate Cargo.toml version against the nearest git tag for
        /// the named group instead of printing it.
        #[arg(long, requires = "group")]
        check: bool,
        /// With `--check`, require an exact tag/Cargo.toml match (instead of
        /// allowing one bump ahead). Used by the release CI workflow.
        #[arg(long, requires = "check")]
        exact: bool,
    },
    /// Build a target declared in `build.yaml` (and its transitive deps).
    ///
    /// `cargo xtask build <name>` resolves the dependency DAG, filters to
    /// targets applicable to the host platform, and runs each target's
    /// `build:` steps in topological order. `--all` builds every target
    /// applicable to the host platform.
    Build {
        /// Target name (e.g. `hole`, `galoshes`, `hole-msi`, `hole-tests`).
        target: Option<String>,
        /// Build every target applicable to the host platform.
        #[arg(long, conflicts_with = "target")]
        all: bool,
    },
    /// Run a target's `run:` steps after invoking the full build cascade for
    /// that target. Targets without `run:` are an error.
    ///
    /// "Run" performs the work the target is named after: `hole-tests` runs
    /// the test binaries, `hole` launches dev mode, `clippy-hole` runs
    /// clippy. Runs do not depend on other runs — `cargo xtask run X` builds
    /// `X` and its deps, then runs only `X`'s `run:` steps. There is no
    /// `--all`: "run everything" is not a meaningful operation.
    Run {
        /// Target name (e.g. `hole`, `hole-tests`, `clippy-hole`, `prek`).
        target: String,
    },
    /// List every target declared in `build.yaml` with its platforms,
    /// host-platform applicability, and a `*` marker for runnables.
    List,
    /// Print the canonical BINDIR filenames for an OS as a JSON array.
    ///
    /// The installer conformance tests consume this so the WiX / Tauri
    /// manifests are checked against the single source of truth
    /// (`bindir::bindir_dest_names`) rather than a hand-restated copy.
    BindirNames {
        /// Target OS (defaults to the host).
        #[arg(long)]
        os: Option<manifest::Os>,
        /// Print what the app bundle holds: the set without the plugins `hole` embeds (macOS).
        #[arg(long)]
        bundle: bool,
    },
    /// Generate the third-party notices file (`NOTICES.md`) of one platform's `hole` artifact.
    ///
    /// Needs the Go module cache (`cargo xtask ex-ray`), `node_modules` (`npm-install`) and, on Windows,
    /// `cargo xtask wintun`. The host's own file goes to `.cache/notices/NOTICES.md`, however the host was named (bare, or
    /// with `--os` and `--arch` that resolve to it); any other platform's to `.cache/notices/<os>-<arch>/NOTICES.md`.
    ///
    /// The npm packages are the ones installed on this host. For another platform, generation fails when the lock has
    /// a production package that npm installs only on some platforms: that set can only be read on the platform it
    /// is for. Without one the host's set is the target's.
    Notices {
        /// Target OS (defaults to the host).
        #[arg(long)]
        os: Option<manifest::Os>,
        /// Target architecture (defaults to the host).
        #[arg(long)]
        arch: Option<manifest::Arch>,
        /// Output file, relative to the repo root unless absolute.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Generate `ui/generated.ts` from Rust constants (single source of truth).
    GenUiConstants {
        /// Verify the committed file is up to date instead of writing it.
        #[arg(long)]
        check: bool,
    },
    /// Render the macOS DMG installer background (`crates/hole/dmg/background.typ`)
    /// to `<out-dir>/background.png` + `background@2x.png` (default `.cache/dmg`).
    DmgBackground {
        /// Output directory (a dedicated dir holding only the PNG pair).
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Build the host-platform update-payload archive at `--out`.
    ///
    /// Windows produces a flat `.zip` naming each entry by its BINDIR
    /// `dest_name` (so ex-ray's `ex-ray-<triple>.exe` lands as `ex-ray.exe`);
    /// macOS produces a `.tar.gz` of the built `Hole.app`. The bridge unpacks it
    /// during update cutover via the shared `payload-archive` crate.
    UpdateArchive {
        /// Destination archive path (`.zip` on Windows, `.tar.gz` on macOS).
        #[arg(long)]
        out: PathBuf,
    },
    /// Assert an update archive carries every file the bridge needs to unpack a
    /// working BINDIR. The expected set comes from `bindir_dest_names`, so the
    /// release workflow cannot drift from what ships.
    VerifyUpdateArchive {
        /// Archive to check (`.zip` on Windows, `.tar.gz` on macOS).
        #[arg(long)]
        archive: PathBuf,
    },
    /// Copy the files a release ships out of this CI leg's build into `--out`,
    /// named as the release names them, for the draft workflow to upload.
    ///
    /// `--lane` is the point in `ci.yaml` the files have just passed their
    /// tests; a group the lane ships nothing for stages nothing. The installer is
    /// `MSI_UNDER_TEST` / `DMG_UNDER_TEST` when set (a relative path is from the
    /// repo root), else the release build.
    ///
    /// The Windows update zip is packed from `target/release/installer-stage`.
    /// `hole.exe version` and `garter --version` must print the tag's version (a
    /// `.dirty` build fails) and `garter --help` must exit 0; the galoshes and
    /// ex-ray versions are not checked.
    StageRelease {
        /// Release tag, `releases/<group>/vX.Y.Z`.
        #[arg(long)]
        tag: String,
        /// Which tested files to stage.
        #[arg(long, value_enum)]
        lane: stage_release::Lane,
        /// Directory to stage into.
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the files a release `--tag` ships, per platform, as a JSON array.
    ///
    /// The draft-release workflows check the downloaded assets against it and
    /// build the notes' Downloads table from it.
    ReleaseAssets {
        /// Release tag, `releases/<group>/vX.Y.Z`.
        #[arg(long)]
        tag: String,
    },
    /// Print this host's update-archive asset suffix (e.g. `windows-amd64.zip`).
    ///
    /// The release workflow captures it to name the published archive; the
    /// single source (`xtask_lib::asset`) is shared with the updater so the
    /// publish name and the download name cannot drift.
    AssetSuffix,
    /// Verify that a ci.yaml job's complementary `SKULD_LABELS` step pair
    /// (`"!tun"` / `"tun"`) parses as exact complements and that each side
    /// still selects something — see `xtask::skuld_label_coverage`.
    VerifySkuldLabelCoverage {
        /// ci.yaml job id to check (its in-scope steps must include exactly
        /// one complementary `SKULD_LABELS` pair).
        #[arg(long, default_value = "ci")]
        job: String,
        /// Only steps whose `id` starts with this are in scope; a prefix that
        /// matches no step is an error.
        #[arg(long, default_value = "hole-")]
        step_prefix: String,
    },
    /// Verify that `.config/nextest.toml`'s `global_net_state` test-group
    /// name-substring filter and the `global_net_state` skuld label select
    /// the exact same live tests, and that the group's `max-threads` is
    /// still `1` — see `xtask::global_net_state_conformance`.
    VerifyGlobalNetStateLabels {
        /// ci.yaml job id to check (its in-scope steps must include exactly
        /// one test-running nextest command shape).
        #[arg(long, default_value = "ci")]
        job: String,
        /// Only steps whose `id` starts with this are in scope; a prefix that
        /// matches no step is an error.
        #[arg(long, default_value = "hole-")]
        step_prefix: String,
        /// Also record the verified group membership here (relative to the
        /// repo root unless absolute), for a later
        /// `verify-global-net-state-executed` step in the same job to read
        /// back. Written only when the check above passes.
        #[arg(long)]
        record: Option<PathBuf>,
    },
    /// Verify that every `global_net_state` test recorded by
    /// `verify-global-net-state-labels --record` actually ran — present,
    /// non-skipped — in this job's per-lane nextest JUnit reports, not merely
    /// that it was selectable (guard 2 above already covers that) — see
    /// `xtask::global_net_state_conformance::verify_executed`.
    VerifyGlobalNetStateExecuted {
        /// The membership file `verify-global-net-state-labels --record`
        /// wrote earlier in this job, relative to the repo root unless
        /// absolute.
        #[arg(long)]
        expected: PathBuf,
        /// One nextest JUnit report per `SKULD_LABELS` lane, relative to the
        /// repo root unless absolute. The group spans BOTH lanes, and each
        /// lane runs under its own nextest profile so its report lands at
        /// its own path instead of being overwritten by the other lane's —
        /// see `xtask::global_net_state_conformance`. Repeat the flag per
        /// lane.
        #[arg(long = "junit", required = true)]
        junits: Vec<PathBuf>,
    },
    /// Print, for this host's platform, the tests that passed each journey of the journey table
    /// (`tests/installed/journeys.yaml`), as the installed lanes' JUnit files show — see `xtask::journeys`.
    ///
    /// A test naming a journey the table does not hold fails the step. A journey with no test on this platform fails
    /// the step in a release of `hole`.
    VerifyJourneys {
        /// The folder of JUnit files (`*.xml`) the installed lanes wrote, relative to the repo root unless absolute.
        #[arg(long)]
        results: PathBuf,
        /// The release being cut, `releases/<group>/vX.Y.Z`. Empty or absent for a run that releases nothing.
        #[arg(long)]
        tag: Option<String>,
    },
    /// Print the ids of the journey table's journeys as a JSON array. The installed lanes' `journey` marker
    /// (`tests/installed/journey_marker.py`) refuses an id not among them.
    JourneyIds,
    /// Print the plugins a build of `hole` ships as a JSON array of `{"name", "binary"}`: the name a server entry
    /// gives the plugin, and the binary that serves it. The installed lanes connect through each.
    BundledPlugins,
    /// Verify that the startup strip covers every variable a real `cargo run`
    /// added to xtask's environment — see `xtask::run_injected_env`. Run it as
    /// `cargo run --package xtask -- verify-run-injected-env ...`, not through
    /// the `cargo xtask` alias, after recording the parent's names.
    VerifyRunInjectedEnv {
        /// The environment `cargo run` was started from, as `env -0 > FILE`
        /// writes it (NUL-terminated `NAME=value`, recorded before the `cargo
        /// run`), relative to the repo root unless absolute.
        #[arg(long)]
        parent_env_names: PathBuf,
    },
}

#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
pub enum Profile {
    Debug,
    Release,
}

impl Profile {
    /// The cargo target subdirectory name for this profile.
    pub fn dir_name(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Release => "release",
        }
    }
}

pub fn dispatch(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Stage {
            profile,
            out_dir,
            with_tests,
            tests_out_dir,
        } => {
            // Validate the flag combination before doing any filesystem work —
            // otherwise `--with-tests` without `--tests-out-dir` would stage
            // the production bindir and then error, wasting the hardlink pass.
            let tests_dir = if with_tests {
                Some(tests_out_dir.ok_or_else(|| anyhow::anyhow!("--with-tests requires --tests-out-dir"))?)
            } else {
                None
            };
            run_stage(profile, &out_dir)?;
            if let Some(tests_dir) = tests_dir {
                test_binaries::stage_test_binaries(profile, &tests_dir)?;
            }
            Ok(())
        }
        Command::ExRay => run_ex_ray(),
        Command::Galoshes => run_galoshes(),
        Command::Wintun => run_wintun(),
        Command::GolangciLint { args } => run_golangci_lint(&args),
        Command::SignStatic { secret_key, public_key } => sign_static::run(&repo_root()?, &secret_key, &public_key),
        Command::Prek { which } => prek_split::run(which, &repo_root()?),
        Command::ProvisionUpstreamV2ray => run_provision_upstream_v2ray(),
        Command::PullSubrepo { path, tag } => run_pull_subrepo(path, tag),
        Command::ForceCommitConflictedSubrepo { path, tag } => {
            pull_subrepo::force_commit_conflicted(&repo_root()?, &path, &tag)
        }
        Command::FinishVendorBump { path, dep_name, tag } => run_finish_vendor_bump(path, dep_name, tag),
        Command::CheckVendoringIntegrity => run_check_vendoring_integrity(),
        Command::CheckSchemarsPin => schemars_pin::verify(&repo_root()?),
        Command::Deps => run_deps(),
        Command::Version { group, check, exact } => run_version(group, check, exact),
        Command::Build { target, all } => run_build(target, all),
        Command::Run { target } => run_run(target),
        Command::List => run_list(),
        Command::BindirNames { os, bundle } => {
            let os = os
                .or_else(manifest::Os::host)
                .ok_or_else(|| anyhow!("unknown host OS"))?;
            println!("{}", render_bindir_names(os, bundle));
            Ok(())
        }
        Command::Notices { os, arch, out } => {
            let platform = Platform::or_host(os, arch)
                .ok_or_else(|| anyhow!("unknown host platform: pass the --os and --arch to generate for"))?;
            let out = out.unwrap_or_else(|| notices::default_output(&platform, Platform::host()));
            notices::generate(&platform, &repo_root()?, &out)?;
            Ok(())
        }
        Command::GenUiConstants { check } => gen_ui_constants::write_or_check(&repo_root()?, check),
        Command::DmgBackground { out_dir } => run_dmg_background(out_dir),
        Command::UpdateArchive { out } => {
            let repo_root = repo_root()?;
            update_archive::build_update_archive(Profile::Release, &repo_root, &out)?;
            println!("xtask: update archive written to {}", out.display());
            Ok(())
        }
        Command::VerifyUpdateArchive { archive } => {
            update_archive::verify_update_archive(&archive)?;
            println!("xtask: update archive verified {}", archive.display());
            Ok(())
        }
        Command::ReleaseAssets { tag } => stage_release::list(&tag),
        Command::StageRelease { tag, lane, out } => stage_release::stage(&repo_root()?, &tag, lane, &out),
        Command::AssetSuffix => {
            println!("{}", xtask_lib::asset::host_update_asset_suffix());
            Ok(())
        }
        Command::VerifySkuldLabelCoverage { job, step_prefix } => {
            skuld_label_coverage::verify(&repo_root()?, &job, Some(&step_prefix))
        }
        Command::VerifyGlobalNetStateLabels {
            job,
            step_prefix,
            record,
        } => global_net_state_conformance::verify(&repo_root()?, &job, Some(&step_prefix), record.as_deref()),
        Command::VerifyGlobalNetStateExecuted { expected, junits } => {
            global_net_state_conformance::verify_executed(&repo_root()?, &expected, &junits)
        }
        Command::VerifyJourneys { results, tag } => {
            journeys::verify(&repo_root()?, &results, tag.as_deref().filter(|tag| !tag.is_empty()))
        }
        Command::JourneyIds => journeys::print_ids(&repo_root()?),
        Command::BundledPlugins => {
            println!("{}", render_bundled_plugins()?);
            Ok(())
        }
        Command::VerifyRunInjectedEnv { parent_env_names } => {
            run_injected_env::verify(&repo_root()?.join(parent_env_names))
        }
    }
}

/// Serialize the canonical BINDIR filenames for `os` as a JSON array. Consumed
/// by `cargo xtask bindir-names` and the installer conformance tests. With `bundle`, the names the app bundle holds
/// (the plugins `hole` embeds are not among them).
pub fn render_bindir_names(os: manifest::Os, bundle: bool) -> String {
    let names = match bundle {
        true => bindir::bundle_payload_names(os),
        false => bindir::bindir_dest_names(os),
    };
    serde_json::to_string(&names).expect("Vec<String> serializes")
}

/// Serialize, for `cargo xtask bundled-plugins`, each plugin binary a build ships ([`bindir::plugin_sidecar_names`])
/// with the one name a person picks it by ([`hole_common::plugin::user_visible_plugin_names`]).
pub fn render_bundled_plugins() -> Result<String> {
    let mut out = Vec::new();
    for &binary in bindir::plugin_sidecar_names() {
        let names: Vec<&str> = hole_common::plugin::user_visible_plugin_names()
            .filter(|name| hole_common::plugin::lookup(name).is_some_and(|p| p.binary_name == binary))
            .collect();
        let [name] = names[..] else {
            anyhow::bail!(
                "plugin binary {binary} has {} user-visible names, not one: {names:?}",
                names.len()
            );
        };
        out.push(serde_json::json!({ "name": name, "binary": binary }));
    }
    Ok(serde_json::to_string(&out).expect("JSON values serialize"))
}

pub fn run_stage(profile: Profile, out_dir: &Path) -> Result<()> {
    let repo_root = repo_root()?;
    let files = bindir::bindir_files(profile, &repo_root)?;
    stage::stage(out_dir, &files)?;
    println!("xtask: staged {} files into {}", files.len(), out_dir.display());
    Ok(())
}

pub fn run_ex_ray() -> Result<()> {
    let repo_root = repo_root()?;
    let path = ex_ray::build(&repo_root)?;
    println!("xtask: ex-ray built at {}", path.display());
    Ok(())
}

pub fn run_wintun() -> Result<()> {
    let repo_root = repo_root()?;
    match wintun::ensure(&repo_root)? {
        Some(path) => println!("xtask: wintun.dll at {}", path.display()),
        None => println!("xtask: wintun.dll skipped (not Windows)"),
    }
    Ok(())
}

pub fn run_galoshes() -> Result<()> {
    let repo_root = repo_root()?;
    let path = galoshes::build(&repo_root)?;
    println!("xtask: galoshes built at {}", path.display());
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn run_dmg_background(out_dir: Option<PathBuf>) -> Result<()> {
    let repo_root = repo_root()?;
    let out_dir = out_dir.unwrap_or_else(|| repo_root.join(".cache/dmg"));
    dmg_background::build(&repo_root, &out_dir)?;
    println!("xtask: DMG background rendered into {}", out_dir.display());
    Ok(())
}

// The DMG background renders with the macOS system font (via Typst, a macOS-only
// dep); the `hole-dmg` build target is darwin-only, so this only ever runs there.
#[cfg(not(target_os = "macos"))]
pub fn run_dmg_background(_out_dir: Option<PathBuf>) -> Result<()> {
    anyhow::bail!("dmg-background is only supported on macOS")
}

pub fn run_golangci_lint(args: &[String]) -> Result<()> {
    let repo_root = repo_root()?;
    let path = golangci_lint::ensure(&repo_root)?;
    if args.is_empty() {
        println!("xtask: golangci-lint at {}", path.display());
        return Ok(());
    }

    // golangci-lint resolves `.golangci.yml` and the module from the working
    // directory, so it has to run inside the Go module rather than the root.
    let module = repo_root.join("crates").join("ex-ray");
    #[allow(clippy::disallowed_methods)]
    // dev tooling: the golangci-lint this xtask just installed, run as the developer
    let status = std::process::Command::new(&path)
        .args(args)
        .current_dir(&module)
        .status()
        .with_context(|| format!("failed to run {} in {}", path.display(), module.display()))?;
    if !status.success() {
        anyhow::bail!("golangci-lint {} failed: {status}", args.join(" "));
    }
    Ok(())
}

pub fn run_provision_upstream_v2ray() -> Result<()> {
    let repo_root = repo_root()?;
    let path = upstream_v2ray::ensure(&repo_root)?;
    println!("xtask: upstream v2ray-plugin at {}", path.display());
    Ok(())
}

pub fn run_pull_subrepo(path: String, tag: String) -> Result<()> {
    let repo_root = repo_root()?;
    match pull_subrepo::run(&repo_root, &path, &tag)? {
        pull_subrepo::Outcome::Clean { .. } => {
            println!("xtask: pulled {path} to {tag} cleanly");
            Ok(())
        }
        pull_subrepo::Outcome::Conflicted {
            worktree,
            unresolved,
            auto_resolved,
            fixup_commit,
        } => {
            eprintln!(
                "xtask: {path} pull to {tag} has unresolved conflicts in:\n  {}\n\
                 Resolve them in {}, `git add` the resolved files, then \
                 `PREK_ALLOW_NO_CONFIG=1 git commit` (this worktree has no `prek.toml` of its \
                 own — a plain `git commit` fails under this repo's pre-commit hook); then from \
                 the repo root: run `SKIP=check-vendoring-integrity git subrepo commit {path}` \
                 (the `SKIP` is required — at this exact point `{path}/.gitrepo`'s `branch` \
                 already names {tag} while `VENDORING.md`/`go.mod` still name the old tag, \
                 which `check-vendoring-integrity` would otherwise correctly, but unhelpfully, \
                 reject); check `{path}/.gitrepo`'s `branch` field is `{tag}` (fix and commit it \
                 if not — `git subrepo commit` does not update it); then run `git subrepo clean \
                 {path}` to remove the temp worktree.",
                unresolved.join("\n  "),
                worktree.display()
            );
            if !auto_resolved.is_empty() {
                eprintln!(
                    "xtask: note: these allowlisted files were already auto-resolved to \
                     upstream's content and staged in the worktree — no action needed on \
                     them:\n  {}",
                    auto_resolved.join("\n  ")
                );
            }
            if let Some(fixup_commit) = fixup_commit {
                eprintln!(
                    "xtask: note: a `.gitrepo` parent-realignment commit ({fixup_commit}) was \
                     already created on this branch before the conflict."
                );
            }
            // Exit code 2 distinguishes "real conflict, worktree left
            // for resolution" from any other failure (which propagates
            // as exit 1 via the `?` above) — vendor-bump.yaml branches
            // on this instead of misapplying conflict-recovery to e.g.
            // a dirty-tree rejection or a missing git-subrepo install.
            std::process::exit(2);
        }
    }
}

pub fn run_finish_vendor_bump(path: String, dep_name: String, tag: String) -> Result<()> {
    let repo_root = repo_root()?;
    match finish_vendor_bump::run(&repo_root, &path, &dep_name, &tag)? {
        finish_vendor_bump::IdentityCheckOutcome::Passed => {
            println!("xtask: finished vendoring {dep_name} {tag}, identity checks passed");
            Ok(())
        }
        finish_vendor_bump::IdentityCheckOutcome::Failed { detail } => {
            eprintln!("xtask: identity checks failed after committing the vendor bump for {dep_name} {tag}:\n{detail}");
            // Exit code 2 means every commit landed but the identity check
            // itself failed — distinguishable from any earlier failure
            // (propagates as exit 1 via the `?` above), mirroring
            // `run_pull_subrepo`'s exit-2 convention.
            std::process::exit(2);
        }
    }
}

pub fn run_check_vendoring_integrity() -> Result<()> {
    let repo_root = repo_root()?;
    let violations = check_vendoring_integrity::run(&repo_root)?;
    if violations.is_empty() {
        return Ok(());
    }
    for violation in &violations {
        eprintln!("xtask: {violation}");
    }
    std::process::exit(1);
}

pub fn run_deps() -> Result<()> {
    run_ex_ray()?;
    run_galoshes()?;
    run_wintun()?;
    run_golangci_lint(&[])?;
    Ok(())
}

pub fn run_build(target: Option<String>, all: bool) -> Result<()> {
    // Move ourselves out of `target/<profile>/xtask.exe` *before* spawning any
    // subprocess that might shell out to `cargo xtask <X>`. Without this,
    // cargo's relink path tries to overwrite our running binary on Windows
    // and fails with ERROR_ACCESS_DENIED. No-op on POSIX.
    relocate_self_if_windows()?;

    let (manifest, repo_root) = load_manifest()?;
    let host = Platform::host().ok_or_else(|| {
        anyhow!(
            "host platform not in the known set (windows/darwin/linux × amd64/arm64); \
             cannot orchestrate"
        )
    })?;

    match (target, all) {
        (Some(name), false) => build_target_from(&manifest, &repo_root, host, &name),
        (None, true) => {
            let plan = Plan::new(&manifest)?;
            let roots: Vec<&str> = plan
                .target_names()
                .into_iter()
                .filter(|name| {
                    manifest
                        .get(name)
                        .expect("plan target names come from the manifest")
                        .applies_to(host)
                })
                .collect();
            if roots.is_empty() {
                println!("xtask: no targets apply to host platform {host}");
                return Ok(());
            }
            let order = plan.order_for(&roots, host)?;
            execute(&plan, &order, &repo_root)
        }
        (Some(_), true) => unreachable!("clap rejects --all with a positional target"),
        (None, false) => Err(anyhow!("specify a target name or pass --all")),
    }
}

pub fn run_run(target: String) -> Result<()> {
    // Same Windows self-relocate dance as `run_build`: build steps may shell
    // out to recursive `cargo xtask <X>` invocations, and on Windows cargo's
    // relink path can't overwrite the running xtask.exe.
    relocate_self_if_windows()?;

    let (manifest, repo_root) = load_manifest()?;
    let host = Platform::host().ok_or_else(|| {
        anyhow!(
            "host platform not in the known set (windows/darwin/linux × amd64/arm64); \
             cannot orchestrate"
        )
    })?;
    let plan = Plan::new(&manifest)?;
    execute_run(&plan, &target, host, &repo_root)
}

pub fn run_list() -> Result<()> {
    let (manifest, _repo_root) = load_manifest()?;
    let host = Platform::host();
    print!("{}", render_list(&manifest, host));
    Ok(())
}

/// Build `target` and its dependencies for `host` in the checkout at `repo_root`, as `cargo xtask build <target>` does;
/// for callers that already run inside xtask and must not spawn a second one.
///
/// Does not relocate the running `xtask.exe` (see [`relocate_self_if_windows`]); relocate first if the target's closure
/// depends on xtask.
pub fn build_target_in(repo_root: &Path, host: Platform, target: &str) -> Result<()> {
    build_target_from(&load_manifest_at(repo_root)?, repo_root, host, target)
}

/// The one single-target build path: `order_for` rejects a name the manifest does not declare.
fn build_target_from(manifest: &Manifest, repo_root: &Path, host: Platform, target: &str) -> Result<()> {
    let plan = Plan::new(manifest)?;
    let order = plan.order_for(&[target], host)?;
    execute(&plan, &order, repo_root)
}

fn load_manifest() -> Result<(Manifest, PathBuf)> {
    let repo_root = repo_root()?;
    let manifest = load_manifest_at(&repo_root)?;
    Ok((manifest, repo_root))
}

fn load_manifest_at(repo_root: &Path) -> Result<Manifest> {
    let path = repo_root.join("build.yaml");
    let text = std::fs::read_to_string(&path).with_context(|| format!("reading manifest at {}", path.display()))?;
    let manifest = Manifest::parse(&text).with_context(|| format!("parsing manifest at {}", path.display()))?;
    Ok(manifest)
}

fn parse_group_arg(s: &str) -> Result<xtask_lib::version::Group, String> {
    xtask_lib::version::Group::parse(s).map_err(|e| e.to_string())
}

pub fn run_version(group: Option<xtask_lib::version::Group>, check: bool, exact: bool) -> Result<()> {
    let repo_root = repo_root()?;
    match (group, check) {
        (Some(group), true) => {
            let v = xtask_lib::version::validate_against_tag(&repo_root, group, exact)?;
            println!("{v}");
        }
        (Some(group), false) => {
            println!("{}", xtask_lib::version::display_version(&repo_root, group));
        }
        (None, _) => {
            // No group: print a table of every group's display version.
            for &group in xtask_lib::version::Group::all() {
                println!("{group}\t{}", xtask_lib::version::display_version(&repo_root, group));
            }
        }
    }
    Ok(())
}

pub use child_env::repo_root;

#[cfg(test)]
pub mod test_child;

#[cfg(test)]
fn main() {
    test_child::maybe_run();
    skuld::run_all();
}
