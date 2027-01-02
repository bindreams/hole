use tun_engine::routing::CoverPresence;

use super::*;

fn reading(state: ConnectionState, presence: CoverPresence) -> HostReading {
    let measured = Measured {
        lockdown_enabled: false,
        standing_cover_expected: false,
        presence,
    };
    HostReading {
        report: Report {
            state,
            startup_choice_pending: false,
            uptime_secs: 0,
            death_reason: None,
            invalid_filters: Vec::new(),
            udp_proxy_available: true,
            ipv6_bypass_available: true,
        },
        blocked_until_connected: false,
        answer: Answer::of(measured),
        measured,
        release_unconfirmed: false,
    }
}

#[skuld::test]
fn public_connection_table() {
    use PublicConnection as Connection;
    for (state, expected) in [
        (ConnectionState::Connected, Connection::Connected),
        (ConnectionState::Connecting, Connection::Connecting),
        (ConnectionState::Reconnecting, Connection::Connecting),
        (ConnectionState::Disconnecting, Connection::Disconnecting),
        (ConnectionState::Stopped, Connection::Disconnected),
    ] {
        let public = reading(state, CoverPresence::Absent).public();
        assert_eq!(public.connection, expected, "{state:?}");
    }
}

/// Each row also says whether the block awaits the system, so that a later reading may tell it although nothing changes.
#[skuld::test]
fn public_block_table() {
    use CoverPresence::{Absent, Indeterminate, Live, NotPermitted, Recorded, Unreachable};
    use PublicBlock::{Off, On, Unknown};
    const ANSWERED: CoverPresence = Recorded { os_answered: true };
    const UNANSWERED: CoverPresence = Recorded { os_answered: false };
    // (presence, a release was not confirmed, a failed covered start blocks) -> (block, awaits the system)
    for (presence, release_unconfirmed, blocked_until_connected, block, awaits) in [
        (Live, false, false, On, false),
        (Live, true, false, On, false),
        (Live, false, true, On, false),
        (ANSWERED, false, false, Unknown, false),
        (ANSWERED, true, false, Unknown, false),
        (ANSWERED, false, true, On, false),
        (UNANSWERED, false, false, Unknown, true),
        (UNANSWERED, true, false, Unknown, true),
        (UNANSWERED, false, true, On, false),
        (Absent, false, false, Off, false),
        (Absent, true, false, Unknown, false),
        (Absent, false, true, On, false),
        (Absent, true, true, On, false),
        (Indeterminate, false, false, Unknown, true),
        (Indeterminate, true, false, Unknown, true),
        (Indeterminate, false, true, On, false),
        (Unreachable, false, false, Unknown, true),
        (Unreachable, true, false, Unknown, true),
        (Unreachable, false, true, On, false),
        (NotPermitted, false, false, Unknown, false),
        (NotPermitted, true, false, Unknown, false),
        (NotPermitted, false, true, On, false),
    ] {
        let reading = HostReading {
            release_unconfirmed,
            blocked_until_connected,
            ..reading(ConnectionState::Stopped, presence)
        };
        let case = format!(
            "{presence:?}, release unconfirmed: {release_unconfirmed}, failed covered start: {blocked_until_connected}"
        );
        assert_eq!(reading.public().block, block, "{case}");
        assert_eq!(reading.block_awaits_the_system(), awaits, "{case}");
    }
}
