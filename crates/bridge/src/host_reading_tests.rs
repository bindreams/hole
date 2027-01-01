use super::*;

fn reading(state: ConnectionState, presence: CoverPresence) -> HostReading {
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
        lockdown_enabled: false,
        standing_cover_expected: false,
        presence,
        release_unconfirmed: false,
    }
}

#[skuld::test]
fn public_status_table() {
    use {PublicBlock as Block, PublicConnection as Connection};
    for (state, expected) in [
        (ConnectionState::Connected, Connection::Connected),
        (ConnectionState::Connecting, Connection::Connecting),
        (ConnectionState::Disconnecting, Connection::Disconnecting),
        (ConnectionState::Stopped, Connection::Disconnected),
    ] {
        let public = reading(state, CoverPresence::Absent).public();
        assert_eq!(public.connection, expected, "{state:?}");
    }
    // (presence, a release was not confirmed, a failed covered start blocks) -> block
    for (presence, release_unconfirmed, blocked_until_connected, expected) in [
        (CoverPresence::Live, false, false, Block::On),
        (CoverPresence::Live, true, false, Block::On),
        (CoverPresence::Absent, false, false, Block::Off),
        (CoverPresence::Absent, true, false, Block::Unknown),
        (CoverPresence::Recorded, false, false, Block::Unknown),
        (CoverPresence::Indeterminate, false, false, Block::Unknown),
        (CoverPresence::Unreachable, false, false, Block::Unknown),
        (CoverPresence::NotPermitted, false, false, Block::Unknown),
        (CoverPresence::Absent, false, true, Block::On),
        (CoverPresence::Absent, true, true, Block::On),
        (CoverPresence::Unreachable, false, true, Block::On),
    ] {
        let public = HostReading {
            release_unconfirmed,
            blocked_until_connected,
            ..reading(ConnectionState::Stopped, presence)
        }
        .public();
        assert_eq!(
            public.block, expected,
            "{presence:?}, release unconfirmed: {release_unconfirmed}, failed covered start: {blocked_until_connected}"
        );
    }
}
