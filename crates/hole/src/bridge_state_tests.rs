use super::*;

#[skuld::test]
fn each_state_names_itself() {
    use BridgeInstallStatus::*;
    let table: Vec<(BridgeState, bool, Option<&str>)> = vec![
        (BridgeState::Answered { running: true }, true, None),
        (BridgeState::Answered { running: false }, false, None),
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
    ];
    for (state, running, notice) in table {
        assert_eq!(state.running(), running, "{state:?}");
        assert_eq!(state.notice(), notice, "{state:?}");
        // The tray names a bridge that did not answer with the dashboard's notice.
        if let Some(notice) = notice {
            assert_eq!(state.status_text(), notice, "{state:?}");
        }
    }
    assert_eq!(BridgeState::Answered { running: true }.status_text(), "Connected");
    assert_eq!(BridgeState::Answered { running: false }.status_text(), "Disconnected");
}
