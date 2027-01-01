use super::*;

#[skuld::test]
fn each_state_names_itself() {
    use BridgeInstallStatus::*;
    let table: Vec<(BridgeState, bool, Option<&str>)> = vec![
        (BridgeState::Answered(ConnectionState::Connected), true, None),
        (BridgeState::Answered(ConnectionState::Stopped), false, None),
        (BridgeState::Answered(ConnectionState::Connecting), false, None),
        (BridgeState::Answered(ConnectionState::Disconnecting), false, None),
        (
            BridgeState::Unanswered(NoAnswer::NoAccess),
            false,
            Some("No access to the bridge"),
        ),
        (
            BridgeState::Unanswered(NoAnswer::Unreachable(ServiceState::Managed(NotInstalled))),
            false,
            Some("Bridge not installed"),
        ),
        (
            BridgeState::Unanswered(NoAnswer::Unreachable(ServiceState::Managed(Installed))),
            false,
            Some("Bridge stopped"),
        ),
        (
            BridgeState::Unanswered(NoAnswer::Unreachable(ServiceState::Managed(Disabled(
                DisabledBy::InterruptedChange,
            )))),
            false,
            Some("Bridge needs repair"),
        ),
        (
            BridgeState::Unanswered(NoAnswer::Unreachable(ServiceState::Managed(Disabled(
                DisabledBy::Elsewhere,
            )))),
            false,
            Some("Bridge disabled"),
        ),
        (
            BridgeState::Unanswered(NoAnswer::Unreachable(ServiceState::Managed(ChangeInProgress))),
            false,
            Some("Bridge being changed"),
        ),
        (
            BridgeState::Unanswered(NoAnswer::Unreachable(ServiceState::Managed(Running))),
            false,
            Some("Bridge not responding"),
        ),
        (
            BridgeState::Unanswered(NoAnswer::Unreachable(ServiceState::Unmanaged)),
            false,
            Some("Bridge not responding"),
        ),
        (
            BridgeState::Unanswered(NoAnswer::Unreachable(ServiceState::Unreadable)),
            false,
            Some("Bridge not responding"),
        ),
        (
            BridgeState::Unanswered(NoAnswer::Silent(ConnectionState::Connected)),
            false,
            Some("Bridge not responding"),
        ),
    ];
    for (state, running, notice) in table {
        assert_eq!(state.running(), running, "{state:?}");
        assert_eq!(state.notice(), notice, "{state:?}");
        // The tray names a bridge that did not answer with the dashboard's notice.
        if let Some(notice) = notice {
            assert_eq!(state.status_text(), notice, "{state:?}");
        }
    }
    for (connection, text) in [
        (ConnectionState::Stopped, "Disconnected"),
        (ConnectionState::Connecting, "Connecting..."),
        (ConnectionState::Connected, "Connected"),
        (ConnectionState::Disconnecting, "Disconnecting..."),
    ] {
        assert_eq!(BridgeState::Answered(connection).status_text(), text);
    }
}

/// A service manager that could not be read names nothing about the service: the bridge is only not responding.
#[skuld::test]
fn a_service_manager_that_could_not_be_read_is_not_responding() {
    let service = ServiceState::of(Err(std::io::Error::other("injected")));
    assert_eq!(service, ServiceState::Unreadable);
    assert_eq!(
        BridgeState::Unanswered(NoAnswer::Unreachable(service)).status_text(),
        "Bridge not responding"
    );
    assert_eq!(
        ServiceState::of(Ok(BridgeInstallStatus::Installed)),
        ServiceState::Managed(BridgeInstallStatus::Installed)
    );
}

/// A bridge that hangs still runs while an uninstall waits for it to stop.
#[skuld::test]
fn a_service_that_runs_is_asked_whether_it_is_being_changed() {
    use BridgeInstallStatus::*;
    use ServiceState::{Managed, Unreadable};
    fn failed<T>() -> std::io::Result<T> {
        Err(std::io::Error::other("injected"))
    }
    let start_types = [
        (Ok(DisabledState::InChange), Managed(ChangeInProgress)),
        (Ok(DisabledState::NotDisabled), Managed(Running)),
        (Ok(DisabledState::By(DisabledBy::InterruptedChange)), Managed(Running)),
        (Ok(DisabledState::By(DisabledBy::Elsewhere)), Managed(Running)),
        (failed(), Unreadable),
    ];
    for (start_type, expected) in start_types {
        let case = format!("{start_type:?}");
        assert_eq!(ServiceState::asked(|| Ok(Running), || start_type), expected, "{case}");
    }

    for status in [
        Installed,
        Disabled(DisabledBy::InterruptedChange),
        Disabled(DisabledBy::Elsewhere),
        ChangeInProgress,
        NotInstalled,
    ] {
        let asked = ServiceState::asked(|| Ok(status), || panic!("{status:?} says it already"));
        assert_eq!(asked, Managed(status));
    }
    assert_eq!(
        ServiceState::asked(failed, || panic!("nothing is known to run")),
        Unreadable
    );
}
