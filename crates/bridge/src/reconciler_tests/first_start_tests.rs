//! "On system startup" applies to the first start of the bridge after a power-on, and to no later one.

use super::*;
use crate::boot_session::{SharedBootSession, StartupChoice};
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

/// A start of the bridge in `dir`, at which the boot session decides `choice`: whether it connected, and what it asked of
/// the session.
pub(crate) async fn start(dir: &std::path::Path, choice: StartupChoice) -> (bool, Vec<BootCall>) {
    let pm = ProxyManager::new(
        MockProxy::new(),
        MockRouting::new(dir.to_path_buf()),
        OwnGroup::unneeded(),
    );
    let proxy = Mutex::new(pm);
    let (boot, mut side) = stated_boot([choice]);
    let boot: SharedBootSession = Arc::new(boot);

    reconcile_once(&mut *proxy.lock().await, &boot, &uncommanded(), Ok(never_cancelled())).await;

    let running = proxy.lock().await.state() == ProxyState::Running;
    (running, side.calls())
}

/// Whether the bridge told the session that it applied the choice.
fn settled(applied: bool) -> BootCall {
    BootCall::Settle {
        commanded: false,
        applied,
    }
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

        let (connected, calls) = start(dir.path(), StartupChoice::Due).await;

        assert_eq!(connected, after == FROM_SETTINGS, "{case}");
        assert_eq!(target::load(dir.path()), after, "{case}");
        assert_eq!(calls, [settled(true)], "{case}");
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

            let (connected, _) = start(dir.path(), StartupChoice::NotDue).await;

            assert_eq!(connected, target == FROM_SETTINGS, "{case}");
            assert_eq!(target::load(dir.path()), target, "{case}");
        }
    }
}

/// The answer that leaves the person connected.
#[skuld::test]
async fn a_start_that_cannot_tell_connects_or_keeps_the_target() {
    use StartupBehavior::{AlwaysConnect, DoNotConnect, RestoreLastState};
    for (on_startup, before, after) in [
        (AlwaysConnect, Target::Off, FROM_SETTINGS),
        (DoNotConnect, FROM_SETTINGS, FROM_SETTINGS),
        (RestoreLastState, FROM_SETTINGS, FROM_SETTINGS),
        (RestoreLastState, Target::Off, Target::Off),
    ] {
        let case = format!("{on_startup:?} over {before:?}");
        let dir = folder(&before, on_startup);

        let (connected, _) = start(dir.path(), StartupChoice::Unknown).await;

        assert_eq!(connected, after == FROM_SETTINGS, "{case}");
        assert_eq!(target::load(dir.path()), after, "{case}");
    }
}

/// A folder has the target file's name.
#[skuld::test]
async fn a_choice_that_cannot_be_saved_stays_due() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(target::STATE_FILE_NAME)).unwrap();
    save_servers(dir.path(), [connectable_config().server]);
    save_settings(
        dir.path(),
        [SettingsChange::SetOnStartup(StartupBehavior::AlwaysConnect)],
    );

    let (_, calls) = start(dir.path(), StartupChoice::Due).await;

    assert_eq!(calls, [settled(false)]);
}

/// The choice is left for the start that can read it.
#[skuld::test]
async fn a_choice_that_cannot_be_read_stays_due() {
    let dir = folder(&FROM_SETTINGS, StartupBehavior::DoNotConnect);
    std::fs::write(dir.path().join(crate::settings::STATE_FILE_NAME), "not json").unwrap();

    let (connected, calls) = start(dir.path(), StartupChoice::Due).await;

    assert!(!connected);
    assert_eq!(calls, [settled(false)]);
}
