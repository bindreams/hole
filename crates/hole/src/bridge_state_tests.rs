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
            BridgeState::Unanswered(NoAnswer::NotYet(ConnectionState::Stopped)),
            false,
            Some("Checking status..."),
        ),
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
        (ConnectionState::Reconnecting, "Reconnecting..."),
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
