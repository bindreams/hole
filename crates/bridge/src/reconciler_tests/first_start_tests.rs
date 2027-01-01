//! "On system startup" applies to the first start of a boot, and to no later one.

use super::*;
use crate::boot_session::{SharedBootSession, ThisBoot};
use crate::test_support::stated_boot::{stated_boot, BootCall};

const FROM_SETTINGS: Target = Target::Connected {
    source: SessionSource::Settings,
};

/// A state folder with a server that can be connected to, `target` and the startup choice.
fn folder(target: &Target, on_startup: StartupBehavior) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    set_up(dir.path(), target, on_startup);
    dir
}

/// [`folder`], in one that is there.
pub(crate) fn set_up(dir: &std::path::Path, target: &Target, on_startup: StartupBehavior) {
    target_records::save(dir, target, None).unwrap();
    save_servers(dir, [connectable_config().server]);
    save_settings(dir, [SettingsChange::SetOnStartup(on_startup)]);
}

/// A start of the bridge in `dir`: whether it connected, and what it asked of the boot, which answers `this_boot`.
pub(crate) async fn start(dir: &std::path::Path, this_boot: ThisBoot) -> (bool, Vec<BootCall>) {
    let pm = ProxyManager::new(
        MockProxy::new(),
        MockRouting::new(dir.to_path_buf()),
        OwnGroup::unneeded(),
    );
    let proxy = Mutex::new(pm);
    let (boot, mut side) = stated_boot([this_boot]);
    let boot: SharedBootSession = Arc::new(boot);

    reconcile_once(
        &mut *proxy.lock().await,
        &boot,
        &uncommanded(),
        TimeAsleep::default(),
        never_cancelled(),
    )
    .await;

    let running = proxy.lock().await.state() == ProxyState::Running;
    (running, side.calls())
}

#[skuld::test]
async fn the_first_start_of_a_boot_applies_on_startup() {
    use StartupBehavior::{AlwaysConnect, DoNotConnect, RestoreLastState};
    for (on_startup, before, after) in [
        (AlwaysConnect, Target::Off, FROM_SETTINGS),
        (DoNotConnect, FROM_SETTINGS, Target::Off),
        (RestoreLastState, Target::Off, Target::Off),
        (RestoreLastState, FROM_SETTINGS, FROM_SETTINGS),
    ] {
        let case = format!("{on_startup:?} over {before:?}");
        let dir = folder(&before, on_startup);

        let (connected, calls) = start(dir.path(), ThisBoot::FirstStart).await;

        assert_eq!(connected, after == FROM_SETTINGS, "{case}");
        assert_eq!(target::load(dir.path()), after, "{case}");
        assert_eq!(calls, [BootCall::Read, BootCall::Record], "{case}");
    }
}

/// An update, a crash or a restart of the service: the person stays connected, or not, whatever the choice.
#[skuld::test]
async fn a_start_later_in_the_boot_keeps_the_target() {
    use StartupBehavior::{AlwaysConnect, DoNotConnect, RestoreLastState};
    for on_startup in [AlwaysConnect, DoNotConnect, RestoreLastState] {
        for target in [Target::Off, FROM_SETTINGS] {
            let case = format!("{on_startup:?} over {target:?}");
            let dir = folder(&target, on_startup);

            let (connected, calls) = start(dir.path(), ThisBoot::Restart).await;

            assert_eq!(connected, target == FROM_SETTINGS, "{case}");
            assert_eq!(target::load(dir.path()), target, "{case}");
            assert_eq!(calls, [BootCall::Read], "{case}: the record names this boot already");
        }
    }
}

/// The record is made good, so that the next start of the boot is known for what it is.
#[skuld::test]
async fn a_start_of_an_unknown_boot_records_it() {
    let dir = folder(&Target::Off, StartupBehavior::RestoreLastState);

    let (_, calls) = start(dir.path(), ThisBoot::Unknown).await;

    assert_eq!(calls, [BootCall::Read, BootCall::Record]);
}

/// A folder has the target file's name.
#[skuld::test]
async fn the_boot_is_recorded_only_after_the_target_is_saved() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(target::STATE_FILE_NAME)).unwrap();
    save_servers(dir.path(), [connectable_config().server]);
    save_settings(
        dir.path(),
        [SettingsChange::SetOnStartup(StartupBehavior::AlwaysConnect)],
    );

    let (_, calls) = start(dir.path(), ThisBoot::FirstStart).await;

    assert_eq!(calls, [BootCall::Read], "the next start is no first one any more");
}

/// The choice is left for the start that can read it.
#[skuld::test]
async fn a_start_that_cannot_read_the_choice_leaves_the_boot_unrecorded() {
    let dir = folder(&FROM_SETTINGS, StartupBehavior::DoNotConnect);
    std::fs::write(dir.path().join(crate::settings::STATE_FILE_NAME), "not json").unwrap();

    let (connected, calls) = start(dir.path(), ThisBoot::FirstStart).await;

    assert!(!connected);
    assert!(!calls.contains(&BootCall::Record), "{calls:?}");
}
