use super::*;
use hole_common::config::ServerEntry;
use hole_common::protocol::ProxyConfig;
use std::net::{IpAddr, Ipv4Addr};

/// The resolved server IP a bare-SS happy-path test threads in. The sample
/// server's literal `1.2.3.4` resolves to itself, so reusing it keeps the
/// existing host/port assertions intact.
const SAMPLE_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));

fn sample_server() -> ServerEntry {
    ServerEntry {
        id: "test".into(),
        name: "Test".into(),
        server: "1.2.3.4".into(),
        server_port: 8388,
        method: "aes-256-gcm".into(),
        password: "secret".into(),
        plugin: None,
        plugin_opts: None,
        validation: None,
    }
}

fn sample_config() -> ProxyConfig {
    ProxyConfig {
        server: sample_server(),
        local_port: 4073,
        tunnel_mode: hole_common::protocol::TunnelMode::Full,
        filters: vec![],
        dns: hole_common::config::DnsConfig {
            enabled: false,
            ..hole_common::config::DnsConfig::default()
        },
        proxy_socks5: true,
        proxy_http: false,
        local_port_http: 4074,
        diagnostic_plugin_tap: false,
    }
}

// UDP-drop capability is derived at runtime from the plugin's reported
// sitrep `transports` (`udp_available_from_chain` in `proxy_manager.rs`),
// tested in `proxy_manager_tests.rs`.

#[skuld::test]
fn config_with_plugin_local_overrides_server_address() {
    let cfg = sample_config();
    let plugin_local: std::net::SocketAddr = "127.0.0.1:54321".parse().unwrap();
    let ss_config = build_ss_config(&cfg, Some(plugin_local), SAMPLE_IP, None).unwrap();

    // Server address should be the plugin's local address, not the original server.
    let svr = &ss_config.server[0].config;
    match svr.addr() {
        shadowsocks::config::ServerAddr::SocketAddr(addr) => {
            assert_eq!(*addr, plugin_local);
        }
        other => panic!("expected SocketAddr, got {other:?}"),
    }
}

#[skuld::test]
fn config_without_plugin_local_uses_resolved_server() {
    // No plugin: the SS endpoint is the resolved IP socket (the literal server
    // resolves to itself), never a DomainName the OS resolver would re-resolve.
    let cfg = sample_config();
    let ss_config = build_ss_config(&cfg, None, SAMPLE_IP, None).unwrap();

    let svr = &ss_config.server[0].config;
    match svr.addr() {
        ServerAddr::SocketAddr(addr) => {
            assert_eq!(addr.ip(), SAMPLE_IP);
            assert_eq!(addr.port(), 8388);
        }
        other => panic!("expected SocketAddr (resolved IP), got {other:?}"),
    }
}

#[skuld::test]
fn bare_ss_uses_resolved_ip_not_hostname() {
    // No-plugin (bare SS) with a HOSTNAME server: the SS endpoint must be the
    // DoH-resolved IP, NOT the hostname — otherwise shadowsocks-rust OS-resolves
    // the proxy domain at connect time, re-leaking it via plaintext DNS.
    let mut cfg = sample_config();
    cfg.server.server = "proxy.example".into();
    let resolved: IpAddr = "203.0.113.7".parse().unwrap();
    let ss_config = build_ss_config(&cfg, None, resolved, None).unwrap();

    let svr = &ss_config.server[0].config;
    match svr.addr() {
        ServerAddr::SocketAddr(addr) => {
            assert_eq!(addr.ip(), resolved, "bare-SS endpoint must be the resolved IP");
            assert_eq!(addr.port(), cfg.server.server_port);
        }
        other => panic!("expected SocketAddr (resolved IP), got {other:?}"),
    }
}

#[skuld::test]
fn plugin_local_endpoint_ignores_resolved_ip() {
    // The plugin path's SS endpoint is the local plugin loopback; the resolved
    // server IP must not override it (the plugin owns the real-server connect).
    let mut cfg = sample_config();
    cfg.server.server = "proxy.example".into();
    let plugin_local: std::net::SocketAddr = "127.0.0.1:54321".parse().unwrap();
    let resolved: IpAddr = "203.0.113.7".parse().unwrap();
    let ss_config = build_ss_config(&cfg, Some(plugin_local), resolved, None).unwrap();

    let svr = &ss_config.server[0].config;
    match svr.addr() {
        ServerAddr::SocketAddr(addr) => assert_eq!(*addr, plugin_local),
        other => panic!("expected the plugin loopback, got {other:?}"),
    }
}

#[skuld::test]
fn config_with_plugin_local_has_no_plugin_config() {
    let mut cfg = sample_config();
    cfg.server.plugin = Some("v2ray-plugin".into());
    let plugin_local: std::net::SocketAddr = "127.0.0.1:54321".parse().unwrap();
    let ss_config = build_ss_config(&cfg, Some(plugin_local), SAMPLE_IP, None).unwrap();

    // No PluginConfig should be set — Garter manages the plugin lifecycle.
    let svr = &ss_config.server[0].config;
    assert!(svr.plugin().is_none());
}

// Listener selection --------------------------------------------------------------------------------------------------

#[skuld::test]
fn socks5_only_produces_one_socks_local() {
    let cfg = sample_config();
    let ss_config = build_ss_config(&cfg, None, SAMPLE_IP, None).unwrap();

    assert_eq!(ss_config.local.len(), 1);
    let local = &ss_config.local[0].config;
    assert!(matches!(local.protocol, ProtocolType::Socks));
    let addr = local.addr.as_ref().expect("local must have addr");
    match addr {
        ServerAddr::SocketAddr(s) => assert_eq!(s.port(), cfg.local_port),
        other => panic!("expected SocketAddr, got {other:?}"),
    }
}

#[skuld::test]
fn http_only_produces_one_http_local() {
    let mut cfg = sample_config();
    cfg.proxy_socks5 = false;
    cfg.proxy_http = true;
    cfg.tunnel_mode = hole_common::protocol::TunnelMode::SocksOnly;
    let ss_config = build_ss_config(&cfg, None, SAMPLE_IP, None).unwrap();

    assert_eq!(ss_config.local.len(), 1);
    let local = &ss_config.local[0].config;
    assert!(matches!(local.protocol, ProtocolType::Http));
    assert!(matches!(local.mode, Mode::TcpOnly));
    let addr = local.addr.as_ref().expect("local must have addr");
    match addr {
        ServerAddr::SocketAddr(s) => assert_eq!(s.port(), cfg.local_port_http),
        other => panic!("expected SocketAddr, got {other:?}"),
    }
}

#[skuld::test]
fn both_enabled_produces_two_locals() {
    let mut cfg = sample_config();
    cfg.proxy_http = true;
    cfg.local_port_http = 4074;
    let ss_config = build_ss_config(&cfg, None, SAMPLE_IP, None).unwrap();

    assert_eq!(ss_config.local.len(), 2);
    let socks = &ss_config.local[0].config;
    let http = &ss_config.local[1].config;
    assert!(matches!(socks.protocol, ProtocolType::Socks));
    assert!(
        matches!(socks.mode, Mode::TcpAndUdp),
        "Full mode SOCKS5 listener must be TcpAndUdp, got {:?}",
        socks.mode
    );
    assert!(matches!(http.protocol, ProtocolType::Http));
    assert!(matches!(http.mode, Mode::TcpOnly));
}

#[skuld::test]
fn http_listener_is_tcp_only_in_full_mode() {
    // The HTTP listener's mode must never be promoted to TcpAndUdp, even
    // when the overall tunnel_mode is Full. HTTP CONNECT is TCP-only per
    // RFC 7231 §4.3.6; mis-set mode would make shadowsocks-service try to
    // open a UDP server under the HTTP protocol, which is nonsense.
    let mut cfg = sample_config();
    cfg.tunnel_mode = hole_common::protocol::TunnelMode::Full;
    cfg.proxy_http = true;
    let ss_config = build_ss_config(&cfg, None, SAMPLE_IP, None).unwrap();
    let http = ss_config
        .local
        .iter()
        .find(|l| matches!(l.config.protocol, ProtocolType::Http))
        .expect("HTTP local must be present");
    assert!(matches!(http.config.mode, Mode::TcpOnly));
}

#[skuld::test]
fn socks5_full_mode_is_tcp_and_udp() {
    // Full mode + SOCKS5 enabled => TcpAndUdp, which lets the dispatcher
    // use UDP ASSOCIATE.
    let cfg = sample_config();
    assert_eq!(cfg.tunnel_mode, hole_common::protocol::TunnelMode::Full);
    let ss_config = build_ss_config(&cfg, None, SAMPLE_IP, None).unwrap();
    let socks = &ss_config.local[0].config;
    assert!(matches!(socks.mode, Mode::TcpAndUdp));
}

#[skuld::test]
fn socks5_socks_only_mode_is_tcp_and_udp() {
    // SocksOnly exposes UDP-ASSOCIATE to local SOCKS5 clients
    // (hev-socks5-tunnel, ss-tunnel, proxychains-ng UDP, the in-bridge
    // DNS forwarder's UDP path), so the SOCKS5 listener is TcpAndUdp.
    let mut cfg = sample_config();
    cfg.tunnel_mode = hole_common::protocol::TunnelMode::SocksOnly;
    let ss_config = build_ss_config(&cfg, None, SAMPLE_IP, None).unwrap();
    let socks = &ss_config.local[0].config;
    assert!(matches!(socks.mode, Mode::TcpAndUdp));
}

// Validation errors ---------------------------------------------------------------------------------------------------

#[skuld::test]
fn full_mode_without_socks5_errors() {
    let mut cfg = sample_config();
    cfg.proxy_socks5 = false;
    cfg.proxy_http = true;
    cfg.tunnel_mode = hole_common::protocol::TunnelMode::Full;
    let err = build_ss_config(&cfg, None, SAMPLE_IP, None).unwrap_err();
    assert!(
        matches!(err, ProxyError::TunnelRequiresSocks5),
        "expected TunnelRequiresSocks5, got {err:?}"
    );
}

#[skuld::test]
fn no_listeners_enabled_errors() {
    let mut cfg = sample_config();
    cfg.proxy_socks5 = false;
    cfg.proxy_http = false;
    cfg.tunnel_mode = hole_common::protocol::TunnelMode::SocksOnly;
    let err = build_ss_config(&cfg, None, SAMPLE_IP, None).unwrap_err();
    assert!(
        matches!(err, ProxyError::NoListenersEnabled),
        "expected NoListenersEnabled, got {err:?}"
    );
}

#[skuld::test]
fn same_port_errors() {
    let mut cfg = sample_config();
    cfg.proxy_http = true;
    cfg.local_port_http = cfg.local_port;
    let err = build_ss_config(&cfg, None, SAMPLE_IP, None).unwrap_err();
    match err {
        ProxyError::DuplicateListenerPort { port } => assert_eq!(port, cfg.local_port),
        other => panic!("expected DuplicateListenerPort, got {other:?}"),
    }
}

#[skuld::test]
fn port_zero_errors_socks5() {
    let mut cfg = sample_config();
    cfg.local_port = 0;
    let err = build_ss_config(&cfg, None, SAMPLE_IP, None).unwrap_err();
    match err {
        ProxyError::InvalidListenerPort { field } => assert_eq!(field, "local_port"),
        other => panic!("expected InvalidListenerPort(local_port), got {other:?}"),
    }
}

#[skuld::test]
fn port_zero_errors_http() {
    let mut cfg = sample_config();
    cfg.proxy_http = true;
    cfg.local_port_http = 0;
    let err = build_ss_config(&cfg, None, SAMPLE_IP, None).unwrap_err();
    match err {
        ProxyError::InvalidListenerPort { field } => assert_eq!(field, "local_port_http"),
        other => panic!("expected InvalidListenerPort(local_port_http), got {other:?}"),
    }
}

// Pure-VPN ------------------------------------------------------------------------------------------------------------

#[skuld::test]
fn full_mode_pure_vpn_binds_internal_socks5_only() {
    let mut cfg = sample_config();
    cfg.proxy_socks5 = false;
    cfg.proxy_http = false;
    let ss_config = build_ss_config(&cfg, None, SAMPLE_IP, Some(54321)).unwrap();

    assert_eq!(ss_config.local.len(), 1, "exactly one internal SOCKS5 instance");
    let socks = &ss_config.local[0].config;
    assert!(matches!(socks.mode, Mode::TcpAndUdp));
    let addr = socks.addr.as_ref().expect("local must have addr");
    match addr {
        ServerAddr::SocketAddr(s) => {
            assert_eq!(s.ip(), std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
            assert_eq!(s.port(), 54321);
        }
        other => panic!("expected SocketAddr, got {other:?}"),
    }
}

#[skuld::test]
fn full_mode_pure_vpn_ignores_configured_ports() {
    // With both user-facing listeners off, the configured ports are inert:
    // port checks are flag-conditioned and the internal instance uses the
    // caller-allocated port.
    let mut cfg = sample_config();
    cfg.proxy_socks5 = false;
    cfg.proxy_http = false;
    cfg.local_port = 0;
    cfg.local_port_http = 0;
    let ss_config = build_ss_config(&cfg, None, SAMPLE_IP, Some(54321)).unwrap();
    assert_eq!(ss_config.local.len(), 1);
}

#[skuld::test]
fn doh_bootstrap_display_is_pii_free_and_clear() {
    use crate::dns::bootstrap::BootstrapError;
    let e = ProxyError::DohBootstrap(BootstrapError::NoAnswer);
    let s = e.to_string();
    assert!(s.contains("secure DNS"), "user-facing wording: {s}");
    // PII-free by construction: no host, no filesystem path.
    assert!(
        !s.contains('/') && !s.contains('\\'),
        "no filesystem path in toast text: {s}"
    );
}

#[skuld::test]
fn proxy_error_converts_to_start_error() {
    use hole_common::protocol::StartError;
    assert_eq!(StartError::from(&ProxyError::Cancelled), StartError::Cancelled);
    assert_eq!(
        StartError::from(&ProxyError::AlreadyRunning),
        StartError::AlreadyRunning
    );
    assert_eq!(
        StartError::from(&ProxyError::NetworkBlocked),
        StartError::NetworkBlocked
    );
    match StartError::from(&ProxyError::RouteSetup("nope".into())) {
        StartError::Failed { message } => assert!(message.contains("nope")),
        other => panic!("expected Failed, got {other:?}"),
    }
}

#[skuld::test]
fn a_start_over_a_leftover_route_tells_the_person_what_to_do() {
    use hole_common::protocol::StartError;
    let err = ProxyError::from(tun_engine::RoutingError::from(tun_engine::LeftoverRoutes {
        routes: vec![tun_engine::routing::RouteId::ServerBypass],
    }));
    match StartError::from(&err) {
        StartError::Failed { message } => assert_eq!(
            message,
            "Hole could not remove a route that an earlier connection left behind. Try again, or restart the computer."
        ),
        other => panic!("expected Failed, got {other:?}"),
    }
}

/// A person who is offline, or whose route to the server is blocked, reads what to check, not the log's wording.
#[skuld::test]
fn a_start_with_no_route_to_the_server_tells_the_person_what_to_check() {
    use hole_common::protocol::StartError;
    match StartError::from(&ProxyError::Gateway(GatewayError::NoServerRoute)) {
        StartError::Failed { message } => {
            for part in [
                "no usable network route to the server",
                "connected to the Internet",
                "firewall",
            ] {
                assert!(message.contains(part), "{part}: {message}");
            }
        }
        other => panic!("expected Failed, got {other:?}"),
    }
}

/// The toast of a start that `off` ended.
fn ipv6_toast(off: tun_engine::Ipv6Off) -> String {
    use hole_common::protocol::StartError;
    match StartError::from(&ProxyError::from(tun_engine::RoutingError::from(off))) {
        StartError::Failed { message } => message,
        other => panic!("expected Failed, got {other:?}"),
    }
}

fn assert_ipv6_toast_holds(off: tun_engine::Ipv6Off, parts: &[&str]) {
    let message = ipv6_toast(off);
    for part in parts {
        assert!(message.contains(part), "{part:?} is not in {message:?}");
    }
}

const IPV6_SETTING_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters";

/// The reason of each refused install, by whether the server needs the computer's IPv6.
fn ipv6_refusals(server_needs_ipv6: bool) -> [tun_engine::Ipv6Off; 5] {
    use tun_engine::Ipv6Off::{OnAdapters, PendingRestart, Unexplained};
    let unexplained = |disabled_components| Unexplained {
        disabled_components,
        server_needs_ipv6,
    };
    [
        OnAdapters {
            disabled_components: 0x10,
            server_needs_ipv6,
        },
        PendingRestart {
            disabled_components: 0xFF,
            server_needs_ipv6,
        },
        unexplained(None),
        unexplained(Some(0x20)),
        unexplained(Some(0xFF)),
    ]
}

#[skuld::test]
fn a_person_whose_ipv6_keeps_the_tunnel_from_going_up_is_told_the_setting_and_the_remedy() {
    let expected: [&[&str]; 5] = [
        &[
            "DisabledComponents is 0x10",
            "Set DisabledComponents to 0xFF",
            "or delete it",
            "restart Windows",
        ],
        &[
            "was changed since Windows started",
            "DisabledComponents is 0xFF",
            "Restart Windows, then connect again",
        ],
        // Hole's adapter is gone when the message is read, so nobody is sent to change it.
        &[
            "DisabledComponents is not set",
            "If you changed this setting, restart Windows",
            "a program or policy turns IPv6 off for new network adapters, Hole's among them: stop it, or",
            "set DisabledComponents to 0xFF to turn IPv6 off everywhere and restart Windows",
        ],
        &[
            "DisabledComponents is 0x20",
            "If you changed this setting, restart Windows",
            "set DisabledComponents to 0xFF to turn IPv6 off everywhere and restart Windows",
        ],
        &[
            "DisabledComponents is 0xFF",
            "a tunnel adapter on this computer still has IPv6",
            "Restart Windows",
            "stop the program that the tunnel adapter belongs to",
            "delete DisabledComponents to turn IPv6 on",
        ],
    ];
    for (off, parts) in ipv6_refusals(false).into_iter().zip(expected) {
        assert_ipv6_toast_holds(off, &[IPV6_SETTING_KEY]);
        assert_ipv6_toast_holds(off, parts);
    }
}

#[skuld::test]
fn a_person_with_ipv6_off_everywhere_is_not_told_to_turn_it_off_everywhere() {
    for server_needs_ipv6 in [false, true] {
        let message = ipv6_toast(tun_engine::Ipv6Off::Unexplained {
            disabled_components: Some(0xFF),
            server_needs_ipv6,
        });
        for wrong in ["to 0xFF", "does not explain"] {
            assert!(!message.contains(wrong), "{wrong:?} is in {message:?}");
        }
    }
}

/// The server has a route, so the message does not say that it cannot be reached. IPv6 off everywhere would take the
/// route away.
#[skuld::test]
fn a_person_whose_server_needs_ipv6_is_told_to_have_it_on_and_never_off() {
    const TURN_ON: &str =
        "The server has an IPv6 address, so IPv6 has to be on: delete DisabledComponents, then restart Windows";
    let expected: [&[&str]; 5] = [
        &["DisabledComponents is 0x10", TURN_ON],
        &[
            "was changed since Windows started",
            "DisabledComponents is 0xFF",
            TURN_ON,
        ],
        &[
            "DisabledComponents is not set",
            "If you changed this setting, restart Windows",
            "Hole's among them: stop it.",
        ],
        &[
            "DisabledComponents is 0x20",
            "If you changed this setting, restart Windows",
            "Hole's among them: stop it.",
        ],
        &[
            "DisabledComponents is 0xFF",
            "a tunnel adapter on this computer still has IPv6",
            TURN_ON,
        ],
    ];
    for (off, parts) in ipv6_refusals(true).into_iter().zip(expected) {
        assert_ipv6_toast_holds(off, &[IPV6_SETTING_KEY]);
        assert_ipv6_toast_holds(off, parts);
        let message = ipv6_toast(off);
        for wrong in ["to 0xFF", "cannot reach"] {
            assert!(!message.contains(wrong), "{wrong:?} is in {message:?}");
        }
    }
}

/// Turning IPv6 off everywhere, the remedy of a full tunnel, would keep the server out of reach.
#[skuld::test]
fn a_person_with_an_ipv6_server_and_no_ipv6_is_told_the_setting_and_never_to_turn_ipv6_off() {
    use tun_engine::Ipv6Setting::{DisabledComponents, NoSetting};
    for (setting, value) in [
        (DisabledComponents(Some(0xFF)), "DisabledComponents is 0xFF"),
        (DisabledComponents(Some(0x10)), "DisabledComponents is 0x10"),
        (DisabledComponents(None), "DisabledComponents is not set"),
    ] {
        let off = tun_engine::Ipv6Off::ServerNeedsIt { setting };
        assert_ipv6_toast_holds(
            off,
            &[
                "the server has an IPv6 address",
                value,
                IPV6_SETTING_KEY,
                "Turn IPv6 on",
                "a server with an IPv4 address",
            ],
        );
        let message = ipv6_toast(off);
        assert!(!message.contains("IPv6 off"), "{message}");
    }
    assert_ipv6_toast_holds(
        tun_engine::Ipv6Off::ServerNeedsIt { setting: NoSetting },
        &[
            "the server has an IPv6 address",
            "IPv6 is turned off on this computer",
            "Turn IPv6 on",
            "a server with an IPv4 address",
        ],
    );
}

// DispatcherStartError conversion =====================================================================================

/// A `tun_engine::DeviceError` must reach this conversion unflattened, or
/// `ProxyError::ForeignAdapter` is unreachable from `start_inner` whatever
/// `Device::build` returned. Asserts the conversion's SHAPE, not any
/// string embedded in it — a string match would pass even if the variant
/// were wrong.
#[skuld::test]
fn foreign_adapter_device_error_converts_to_the_matching_proxy_error() {
    let alias = "hole-tun".to_string();
    let err = crate::dispatcher::DispatcherStartError::Device(tun_engine::DeviceError::ForeignAdapter {
        alias: alias.clone(),
    });
    match ProxyError::from(err) {
        ProxyError::ForeignAdapter { alias: got } => assert_eq!(got, alias),
        other => panic!("expected ProxyError::ForeignAdapter, got {other:?}"),
    }
}

/// The paired negative: an `Io` arm must convert to `ProxyError::Runtime`,
/// never accidentally to `ForeignAdapter` — without this, a match arm typo
/// swallowing every variant into `ForeignAdapter` would still pass the test
/// above.
#[skuld::test]
fn io_dispatcher_start_error_converts_to_runtime() {
    let err = crate::dispatcher::DispatcherStartError::Io(std::io::Error::other("boom"));
    match ProxyError::from(err) {
        ProxyError::Runtime(_) => {}
        other => panic!("expected ProxyError::Runtime, got {other:?}"),
    }
}

// RoutingError conversion ---------------------------------------------------------------------------------------------

/// The path of a route record names the user's profile directory, and this
/// error's `StartError` is a toast: it names the file only. The path stays in
/// the log.
#[skuld::test]
fn an_unreadable_route_record_reaches_the_toast_as_its_file_name_only() {
    let path = std::path::PathBuf::from("somebody-private").join("bridge-routes.json");
    let err = ProxyError::from(tun_engine::RoutingError::StateUnreadable { path });

    assert!(matches!(err, ProxyError::RouteSetup(_)), "{err:?}");
    match hole_common::protocol::StartError::from(&err) {
        hole_common::protocol::StartError::Failed { message } => assert_eq!(
            message,
            "route setup failed: the route record bridge-routes.json cannot be read; \
             it is left as it is, and no route is installed over it"
        ),
        other => panic!("expected StartError::Failed, got {other:?}"),
    }
}

// Key-material classification -----------------------------------------------------------------------------------------
//
// The 2022-blake3 ciphers take the password as base64 key material, so
// `ServerConfig::new` can reject it. Upstream's `ServerConfigError::Display`
// renders the offending symbol and its offset — one character of the user's
// key — and `ProxyError::Display` reaches a GUI toast and `bridge.log`.

/// 32 zero bytes: the right key length for `2022-blake3-aes-256-gcm`.
const PSK32: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
/// 16 zero bytes: the wrong length for that cipher.
const PSK16: &str = "AAAAAAAAAAAAAAAAAAAAAA==";
/// Not base64. `@` is the symbol upstream would name in its message.
const NOT_BASE64: &str = "abc@def";

fn aead2022_config(password: &str) -> ProxyConfig {
    let mut cfg = sample_config();
    cfg.server.method = "2022-blake3-aes-256-gcm".into();
    cfg.server.password = password.into();
    cfg
}

#[skuld::test]
fn aead2022_accepts_a_well_formed_psk() {
    build_ss_config(&aead2022_config(PSK32), None, SAMPLE_IP, None).expect("a correct PSK must build");
}

#[skuld::test]
fn a_password_that_is_not_base64_is_a_key_fault_not_a_method_fault() {
    let cfg = aead2022_config(NOT_BASE64);
    let err = build_ss_config(&cfg, None, SAMPLE_IP, None).unwrap_err();
    match &err {
        ProxyError::InvalidKeyMaterial { method, fault } => {
            assert_eq!(method, "2022-blake3-aes-256-gcm");
            assert_eq!(*fault, KeyMaterialFault::PskNotBase64);
        }
        other => panic!("expected InvalidKeyMaterial, got {other:?}"),
    }
}

/// The load-bearing assertion: no byte of the key, and no detail that could
/// locate one, survives into anything user-visible.
///
/// Equality, not a substring hunt. Upstream renders the offending byte as a
/// *number* ("Invalid symbol 64, offset 3."), so `!contains('@')` passes
/// vacuously; pinning the whole message is what actually proves no upstream
/// detail survived.
#[skuld::test]
fn a_key_decode_failure_leaks_no_decode_detail() {
    const EXPECTED: &str = "invalid key for cipher 2022-blake3-aes-256-gcm: the password is not valid base64";

    let cfg = aead2022_config(NOT_BASE64);
    let err = build_ss_config(&cfg, None, SAMPLE_IP, None).unwrap_err();
    assert_eq!(err.to_string(), EXPECTED);

    // `Debug` is the other sink — `?err` in a tracing field, or `{err:?}` in
    // a panic message.
    let debugged = format!("{err:?}");
    assert!(!debugged.contains("offset"), "{debugged}");
    assert!(!debugged.contains("symbol"), "{debugged}");

    // And the toast, which is the `StartError` this maps to.
    match hole_common::protocol::StartError::from(&err) {
        hole_common::protocol::StartError::Failed { message } => assert_eq!(message, EXPECTED),
        other => panic!("expected StartError::Failed, got {other:?}"),
    }
}

/// A wrong-length key is a different cause from a malformed one and keeps its
/// own variant — the lengths are the whole diagnostic and carry no key bytes.
#[skuld::test]
fn a_psk_of_the_wrong_length_reports_both_lengths() {
    let cfg = aead2022_config(PSK16);
    let err = build_ss_config(&cfg, None, SAMPLE_IP, None).unwrap_err();
    match &err {
        ProxyError::InvalidKeyMaterial {
            fault: KeyMaterialFault::PskLength { expected, found },
            ..
        } => {
            assert_eq!((*expected, *found), (32, 16));
        }
        other => panic!("expected InvalidKeyMaterial{{PskLength}}, got {other:?}"),
    }
    let rendered = err.to_string();
    assert!(rendered.contains("32") && rendered.contains("16"), "{rendered}");
}

/// The EIH form is `iPSK:…:uPSK`, and its identity keys decode through a
/// different upstream arm with the same `DecodeError` inside it.
#[skuld::test]
fn a_malformed_identity_key_is_classified_separately() {
    let cfg = aead2022_config(&format!("{NOT_BASE64}:{PSK32}"));
    let err = build_ss_config(&cfg, None, SAMPLE_IP, None).unwrap_err();
    match &err {
        ProxyError::InvalidKeyMaterial { fault, .. } => {
            assert_eq!(*fault, KeyMaterialFault::IdentityKeyNotBase64);
        }
        other => panic!("expected InvalidKeyMaterial, got {other:?}"),
    }
    assert_eq!(
        err.to_string(),
        "invalid key for cipher 2022-blake3-aes-256-gcm: an identity key in the password is not valid base64"
    );
}

#[skuld::test]
fn an_identity_key_of_the_wrong_length_reports_both_lengths() {
    let cfg = aead2022_config(&format!("{PSK16}:{PSK32}"));
    let err = build_ss_config(&cfg, None, SAMPLE_IP, None).unwrap_err();
    match &err {
        ProxyError::InvalidKeyMaterial {
            fault: KeyMaterialFault::IdentityKeyLength { expected, found },
            ..
        } => assert_eq!((*expected, *found), (32, 16)),
        other => panic!("expected InvalidKeyMaterial{{IdentityKeyLength}}, got {other:?}"),
    }
}

/// The paired negative for the rename: a cipher name Hole does not know is
/// still `InvalidMethod`, which is the field the user has to fix.
#[skuld::test]
fn an_unknown_cipher_name_is_still_a_method_fault() {
    let mut cfg = sample_config();
    cfg.server.method = "not-a-cipher".into();
    let err = build_ss_config(&cfg, None, SAMPLE_IP, None).unwrap_err();
    match &err {
        ProxyError::InvalidMethod(m) => assert_eq!(m, "not-a-cipher"),
        other => panic!("expected InvalidMethod, got {other:?}"),
    }
}
