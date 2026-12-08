//! Privileged-lane proof that [`BypassPinger`] works on the host.
//!
//! - A real interface carries the pinger's query out and a peer's reply and a router's error back in, over ICMP and
//!   ICMPv6: a test TUN stands in for the upstream interface, and the test plays the network behind it. This measures
//!   raw-socket send by interface binding, the TTL or hop limit it sets, and the delivery of an inbound echo reply and
//!   ICMP error to the raw socket (on Windows through Windows Firewall, and again under the kill-switch cover), with no
//!   internet involved.
//! - A query leaves by the upstream interface while a TUN holds the split routes (on Windows, also under the cover,
//!   which permits it by the sending program's App-ID).
//!
//! The pinger's design rests on what these measure. A failure here is a finding about the platform, not a flake: report
//! it, do not weaken the assertion.
//!
//! COUPLED NAMES: `.config/nextest.toml`'s `global_net_state` filter matches `bypass_query_`. Renaming a test without
//! updating that filter silently drops it from the group.
//!
//! A real run creates test TUNs and routes, installs split routes that black-hole the host's other traffic for the few
//! seconds a test holds them, and (Windows) engages the real kill-switch cover.

#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use smoltcp::wire::{Icmpv4Packet, Icmpv6Packet};
use tokio_util::sync::CancellationToken;

use super::BypassPinger;
use crate::device::{Assigned, Device, TunName};
use crate::engine::icmp::{build_icmp_error, build_reply, classify_icmp, IcmpInbound};
use crate::engine::{IcmpAnswer, IcmpQuery, QueryKind, RemoteError};
use crate::test_utils::OwnedRoute;
use crate::{GLOBAL_NET_STATE, TUN};

/// TEST-NET-1 (RFC 5737): routed by the default route, answered by no one.
const OFF_BOX: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// The split routes the bridge installs into the TUN for IPv4.
const SPLIT_ROUTES_V4: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];
/// The TTL and hop limit the queries leave with: neither OS's default, so the frame shows the pinger set it.
const QUERY_TTL: u8 = 33;
/// The external-event exception: the kernel may never write a sent query into the TUN.
const FRAME_BOUND: Duration = Duration::from_secs(10);

/// The network the test plays behind the TUN standing in for the upstream interface, in one family.
struct Behind {
    /// Routed into the TUN.
    prefix: &'static str,
    /// The remote the queries go to.
    peer: IpAddr,
    /// A router on the path to `peer`.
    router: IpAddr,
    /// The TUN's own address in this family: the source the kernel must pick for a query to `peer`.
    source: IpAddr,
    /// The family's Echo Reply type.
    echo_reply: u8,
    /// The family's Time Exceeded type.
    time_exceeded: u8,
}

/// TEST-NET-3 (RFC 5737).
const BEHIND_V4: Behind = Behind {
    prefix: "203.0.113.0/24",
    peer: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)),
    router: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3)),
    source: IpAddr::V4(Ipv4Addr::new(10, 255, 237, 1)),
    echo_reply: 0,
    time_exceeded: 11,
};

/// The documentation prefix (RFC 3849).
const BEHIND_V6: Behind = Behind {
    prefix: "2001:db8::/32",
    peer: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
    router: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
    source: IpAddr::V6(Ipv6Addr::new(0xfd45, 0x1457, 0, 0, 0, 0, 0, 1)),
    echo_reply: 129,
    time_exceeded: 3,
};

/// An echo request from the host to `dst`, identifier `0x1234`, carrying `payload`.
fn echo(dst: IpAddr, seq: u16, payload: &[u8]) -> IcmpQuery {
    let mut message = vec![if dst.is_ipv6() { 128 } else { 8 }, 0, 0, 0, 0x12, 0x34];
    message.extend_from_slice(&seq.to_be_bytes());
    message.extend_from_slice(payload);
    IcmpQuery {
        // The pinger sends from the upstream interface's address, whatever the host's was.
        src: dst,
        dst,
        ttl: QUERY_TTL,
        kind: QueryKind::Echo,
        message,
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Runtime::new().expect("HARNESS: tokio runtime")
}

/// Removes a test adapter on every exit path (nothing to remove on macOS, whose utun dies with its descriptor).
struct RemoveAdapter(&'static str);

impl Drop for RemoveAdapter {
    fn drop(&mut self) {
        crate::test_utils::adapter_cleanup::remove_adapter(self.0);
    }
}

/// A test TUN holding `ipv4`, and `ipv6` if given, through the production `Device::build`, and its interface alias.
/// `name` is the Windows adapter's (not `hole-tun*`, so it never collides with a bridge's); macOS assigns `utunN`.
fn open_tun(
    rt: &tokio::runtime::Runtime,
    name: &'static str,
    ipv4: &str,
    ipv6: Option<&str>,
) -> (tun::AsyncDevice, String) {
    #[cfg(target_os = "windows")]
    crate::device::wintun::ensure_loaded().expect("HARNESS: ensure_loaded (wintun.dll)");
    let device = rt
        .block_on(async {
            Device::build(|c| {
                c.tun_name = if cfg!(target_os = "macos") {
                    TunName::KernelAssigned
                } else {
                    TunName::Requested(name.into())
                };
                c.mtu = 1500;
                c.ipv4 = Some(ipv4.parse().expect("literal"));
                c.ipv6 = ipv6.map(|cidr| cidr.parse().expect("literal"));
            })
        })
        .unwrap_or_else(|e| panic!("HARNESS: Device::build({name}): {e}"));
    if ipv6.is_some() {
        assert_eq!(
            device.ipv6_assigned(),
            Some(Assigned::Address),
            "HARNESS: {name} must hold its IPv6 address"
        );
    }
    let alias = device.identity().alias().to_string();
    (device.into_inner().0, alias)
}

// A real interface, both ways =========================================================================================

/// A peer's echo reply and a router's Time Exceeded, arriving on a real interface, reach the pinger bound to it.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_reply_and_router_error_reach_the_pinger_through_a_real_interface() {
    through_a_tun_standing_in_for_the_upstream(&BEHIND_V4, |_rt| (), diag::Scope::IcmpApiAndObservers);
}

/// The same over ICMPv6.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_v6_reply_and_router_error_reach_the_pinger_through_a_real_interface() {
    through_a_tun_standing_in_for_the_upstream(&BEHIND_V6, |_rt| (), diag::Scope::IcmpApi);
}

/// The same with the kill-switch cover engaged, naming another TUN: only the App-ID permit (here, this test binary's)
/// lets the query out of the pinger's interface, as it does the bridge's out of the real one.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_reply_and_router_error_reach_the_pinger_with_the_cover_engaged() {
    through_a_tun_standing_in_for_the_upstream(
        &BEHIND_V4,
        |rt| {
            engage_cover_naming_another_tun(
                rt,
                "bypass_query_reply_and_router_error_reach_the_pinger_with_the_cover_engaged",
            )
        },
        diag::Scope::AsShippedOnly,
    );
}

/// The same over ICMPv6.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_v6_reply_and_router_error_reach_the_pinger_with_the_cover_engaged() {
    through_a_tun_standing_in_for_the_upstream(
        &BEHIND_V6,
        |rt| {
            engage_cover_naming_another_tun(
                rt,
                "bypass_query_v6_reply_and_router_error_reach_the_pinger_with_the_cover_engaged",
            )
        },
        diag::Scope::AsShippedOnly,
    );
}

/// Engages the real kill-switch cover naming a second TUN, permitting this test binary by App-ID. Dropping the result
/// releases the cover, its escape record, then the TUN and its adapter.
#[cfg(target_os = "windows")]
fn engage_cover_naming_another_tun(rt: &tokio::runtime::Runtime, what: &'static str) -> impl Sized {
    use crate::routing::failclosed::{engage_lockdown, CoverLock, SystemLuidResolver};
    use crate::test_utils::{EscapeGuard, RecordSpec};

    use crate::test_utils::adapter_cleanup::open_adapter;

    // A plain adapter: `Device::build` would request the GUID the reply TUN already holds.
    let permitted_alias = "pinger-permit-tun";
    let remove = RemoveAdapter(permitted_alias);
    let permitted_tun = rt.block_on(async { open_adapter(permitted_alias, "10.255.236.1", "255.255.255.0") });
    let escape = EscapeGuard::with_temp_dir(&RecordSpec {
        file_name: "hole-pinger-privileged-reply-cover.txt",
        what,
    });
    let this_binary = std::env::current_exe().expect("HARNESS: current_exe");
    let cover = engage_lockdown(
        &CoverLock::acquire(escape.state_dir()),
        "1.1.1.1".parse().expect("literal"),
        permitted_alias,
        &SystemLuidResolver,
        &[this_binary],
        None,
    )
    .expect("HARNESS: engage the real lockdown cover");
    // A tuple drops its fields in order.
    (cover, escape, permitted_tun, remove)
}

/// Opens a TUN routing `behind.prefix`, holds what `engage` returns, and binds a pinger to the TUN as its upstream.
/// The test reads each query the pinger sends off the TUN and writes the network's answer back in: an echo reply from
/// the peer, then for a second query a Time Exceeded from the router embedding it.
///
/// The reply completing the query shows the pinger read the upstream TUN as the reply's arrival interface. A decoy on
/// another interface would add nothing: the pinger dropping what arrives elsewhere, and the kernel reporting where a
/// datagram arrived, are shown by the unprivileged
/// `only_what_arrives_on_the_upstream_interface_reaches_the_queries` and `the_arrival_interface_is_read_from_the_kernel`.
fn through_a_tun_standing_in_for_the_upstream<G>(
    behind: &Behind,
    engage: impl FnOnce(&tokio::runtime::Runtime) -> G,
    scope: diag::Scope,
) {
    let rt = runtime();
    let _remove = RemoveAdapter("pinger-reply-tun");
    // Both families, as the bridge's TUN, holding `BEHIND_V4.source` and `BEHIND_V6.source`. `Device::build` creates
    // both addresses non-tentative, so the kernel can source a query from them as soon as it returns.
    let (tun, alias) = open_tun(&rt, "pinger-reply-tun", "10.255.237.1/24", Some("fd45:1457::1/64"));
    let route = OwnedRoute::add(behind.prefix, &alias, None);
    route.assert_wins_for(behind.peer);
    let iface_index = crate::gateway::interface_index_by_name(&alias)
        .unwrap_or_else(|e| panic!("HARNESS: the index of {alias}: {e}"));
    let held = engage(&rt);

    let cancel = CancellationToken::new();
    let mut first = None;
    for &phase in scope.phases() {
        #[cfg(target_os = "windows")]
        let _allow = phase.allow_inbound_icmp(behind.peer.is_ipv6());
        let phase_cancel = cancel.child_token();
        let pinger = BypassPinger::new(iface_index, phase_cancel.clone());
        let legs = rt.block_on(async {
            #[cfg(target_os = "windows")]
            let observers = scope
                .observers()
                .then(|| diag::Observers::open(behind.peer.is_ipv6(), behind.source));
            let legs = legs(&pinger, &tun, behind).await;
            #[cfg(target_os = "windows")]
            if let Some(observers) = observers {
                observers.report(phase, &legs).await;
            }
            legs
        });
        phase_cancel.cancel();
        eprintln!("[DIAG] SUMMARY {phase:?} / pinger / echo leg: {:?}", legs.reply);
        eprintln!(
            "[DIAG] SUMMARY {phase:?} / pinger / Time Exceeded leg: {:?}",
            legs.error
        );
        #[cfg(target_os = "windows")]
        if scope.icmp_api() {
            rt.block_on(diag::icmp_api_legs(phase, &tun, behind));
            diag::netevents(phase, &[behind.router]);
        }
        first.get_or_insert(legs);
    }
    let legs = first.expect("DIAG: at least one phase");

    let answer = legs.reply.expect("the pinger must send the echo and hear back");
    let IcmpAnswer::Reply { message } = answer else {
        panic!("the peer's reply, read as arriving on the upstream TUN, must answer the query, got {answer:?}");
    };
    assert_eq!(message[0], behind.echo_reply, "an echo reply");
    assert_eq!(
        message[4..],
        legs.reply_query.message[4..],
        "the host's identifier and sequence number, and the payload"
    );
    assert_eq!(
        legs.error.expect("the pinger must send the echo and hear back"),
        IcmpAnswer::Relayed {
            from: behind.router,
            error: RemoteError::TimeExceededInTransit
        },
        "the router's Time Exceeded must reach the pinger"
    );
    cancel.cancel();
    drop(held);
}

/// DIAG: one pass of both legs.
struct Legs {
    reply_query: IcmpQuery,
    reply: std::io::Result<IcmpAnswer>,
    error: std::io::Result<IcmpAnswer>,
    /// The ICMP messages written into the TUN: the echo reply's, then the Time Exceeded's.
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    written: [Vec<u8>; 2],
}

/// DIAG: the echo leg (the peer's reply), then the error leg (the router's Time Exceeded), through `pinger`.
async fn legs(pinger: &BypassPinger, tun: &tun::AsyncDevice, behind: &Behind) -> Legs {
    let reply_query = echo(behind.peer, 1, &rand::random::<[u8; 16]>());
    let (reply, reply_written) = tokio::join!(pinger.forward(&reply_query), async {
        let sent = read_sent_query(tun, &reply_query, behind.source).await;
        let mut reply = sent.query.message.clone();
        reply[0] = behind.echo_reply;
        let packet = build_reply(&sent.frame, &reply).expect("HARNESS: frame the reply");
        tun.send(&packet).await.expect("HARNESS: write the reply into the TUN");
        diag::icmp_of(&packet)
    });

    let query = echo(behind.peer, 2, &rand::random::<[u8; 16]>());
    let (error, error_written) = tokio::join!(pinger.forward(&query), async {
        let sent = read_sent_query(tun, &query, behind.source).await;
        let packet = build_icmp_error(behind.router, &sent.frame, behind.time_exceeded, 0, 0)
            .expect("HARNESS: frame the Time Exceeded");
        eprintln!("[DIAG] the query as sent: {}", diag::frame(&sent.frame));
        eprintln!("[DIAG] the Time Exceeded written: {}", diag::frame(&packet));
        tun.send(&packet)
            .await
            .expect("HARNESS: write the Time Exceeded into the TUN");
        diag::icmp_of(&packet)
    });
    Legs {
        reply_query,
        reply,
        error,
        written: [reply_written, error_written],
    }
}

/// DIAG (temporary): what reaches the host when the router's Time Exceeded does not reach the pinger.
mod diag {
    use smoltcp::wire::{Icmpv4Packet, Icmpv6Packet, Ipv4Packet, Ipv6Packet};

    /// The conditions each pass of the legs runs under; the first is the shipped one, and the test asserts on it.
    #[derive(Debug, Clone, Copy)]
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub(super) enum Phase {
        AsShipped,
        InboundIcmpAllowedForThisProgram,
    }

    /// How much DIAG a variant runs beside the shipped pass.
    #[derive(Debug, Clone, Copy)]
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub(super) enum Scope {
        /// Only the shipped pass: the cover variants, whose cover blocks the CI runner's own traffic while they run.
        AsShippedOnly,
        /// Both passes, each with the ICMP API legs.
        IcmpApi,
        /// Both passes, each with the ICMP API legs and the observers.
        IcmpApiAndObservers,
    }

    impl Scope {
        #[cfg(target_os = "windows")]
        pub(super) fn phases(self) -> &'static [Phase] {
            match self {
                Scope::AsShippedOnly => &[Phase::AsShipped],
                Scope::IcmpApi => &[Phase::AsShipped, Phase::InboundIcmpAllowedForThisProgram],
                Scope::IcmpApiAndObservers => &[Phase::AsShipped, Phase::InboundIcmpAllowedForThisProgram],
            }
        }

        #[cfg(not(target_os = "windows"))]
        pub(super) fn phases(self) -> &'static [Phase] {
            &[Phase::AsShipped]
        }

        #[cfg(target_os = "windows")]
        pub(super) fn icmp_api(self) -> bool {
            match self {
                Scope::AsShippedOnly => false,
                Scope::IcmpApi => true,
                Scope::IcmpApiAndObservers => true,
            }
        }

        #[cfg(target_os = "windows")]
        pub(super) fn observers(self) -> bool {
            match self {
                Scope::AsShippedOnly => false,
                Scope::IcmpApi => false,
                Scope::IcmpApiAndObservers => true,
            }
        }
    }

    /// The ICMP message of a packet `build_icmp` framed (no IPv4 options, no IPv6 extension headers).
    pub(super) fn icmp_of(packet: &[u8]) -> Vec<u8> {
        match packet[0] >> 4 {
            4 => packet[usize::from(packet[0] & 0x0f) * 4..].to_vec(),
            6 => packet[40..].to_vec(),
            version => unreachable!("DIAG: IP version {version}"),
        }
    }

    /// `packet` in hex, with whether its IPv4 header and ICMP checksums verify.
    pub(super) fn frame(packet: &[u8]) -> String {
        let checks = match packet.first().map(|b| b >> 4) {
            Some(4) => Ipv4Packet::new_checked(packet).map_or("bad IPv4 header".to_string(), |ip| {
                let icmp = Icmpv4Packet::new_checked(ip.payload()).map(|icmp| icmp.verify_checksum());
                format!(
                    "ip_checksum_ok={} icmp_checksum_ok={icmp:?} ttl={} {} -> {}",
                    ip.verify_checksum(),
                    ip.hop_limit(),
                    ip.src_addr(),
                    ip.dst_addr()
                )
            }),
            Some(6) => Ipv6Packet::new_checked(packet).map_or("bad IPv6 header".to_string(), |ip| {
                let (src, dst) = (ip.src_addr(), ip.dst_addr());
                let icmp = Icmpv6Packet::new_checked(ip.payload()).map(|icmp| icmp.verify_checksum(&src, &dst));
                format!(
                    "icmpv6_checksum_ok={icmp:?} hop_limit={} {src} -> {dst}",
                    ip.hop_limit()
                )
            }),
            other => format!("not IP: version {other:?}"),
        };
        format!("{checks} len={} {}", packet.len(), hex(packet))
    }

    pub(super) fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[cfg(target_os = "windows")]
    pub(super) use icmp_api::icmp_api_legs;
    #[cfg(target_os = "windows")]
    pub(super) use on_windows::{netevents, Observers};

    /// The Windows ICMP API (`IcmpSendEcho2Ex`, `Icmp6SendEcho2`), which is how `tracert` receives router errors: a
    /// control for whether the router's Time Exceeded reaches the IP stack at all.
    #[cfg(target_os = "windows")]
    mod icmp_api {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
        use std::time::Duration;

        use ::windows::Win32::NetworkManagement::IpHelper::{
            Icmp6CreateFile, Icmp6SendEcho2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2Ex, ICMPV6_ECHO_REPLY_LH,
            ICMP_ECHO_REPLY, IP_OPTION_INFORMATION,
        };
        use ::windows::Win32::Networking::WinSock::SOCKADDR_IN6;
        use socket2::SockAddr;

        use super::super::{Behind, FRAME_BOUND, QUERY_TTL};
        use super::{frame, Phase};
        use crate::engine::icmp::{build_icmp_error, build_reply, classify_icmp, IcmpInbound};

        /// The external-event exception: the stack may never hand the ICMP API an answer.
        const ANSWER_BOUND: Duration = Duration::from_secs(10);

        /// What the harness writes back for the ICMP API's echo.
        #[derive(Debug, Clone, Copy)]
        enum Answer {
            EchoReply,
            TimeExceeded,
        }

        /// Sends one echo through the ICMP API per answer, from the TUN's address to the peer with the pinger's TTL,
        /// while the harness answers it off the TUN; prints one summary line per leg.
        pub(in super::super) async fn icmp_api_legs(phase: Phase, tun: &tun::AsyncDevice, behind: &Behind) {
            for answer in [Answer::EchoReply, Answer::TimeExceeded] {
                let payload: [u8; 16] = rand::random();
                let (source, peer) = (behind.source, behind.peer);
                let (api, harness) = tokio::join!(
                    tokio::task::spawn_blocking(move || send_echo(source, peer, &payload)),
                    answer_off_the_tun(tun, behind, &payload, answer),
                );
                let api = api.expect("DIAG: the ICMP API call's thread");
                eprintln!("[DIAG] SUMMARY {phase:?} / ICMP API / {answer:?} leg: {api}; harness: {harness}");
            }
        }

        /// Reads the ICMP API's echo carrying `payload` off `tun` and writes `answer` for it.
        async fn answer_off_the_tun(tun: &tun::AsyncDevice, behind: &Behind, payload: &[u8], answer: Answer) -> String {
            let mut buf = vec![0u8; 1 << 16];
            let read = async {
                loop {
                    let n = tun.recv(&mut buf).await.expect("HARNESS: read the TUN");
                    let Some(IcmpInbound::Query(sent)) = classify_icmp(&buf[..n], None) else {
                        continue;
                    };
                    if sent.dst == behind.peer && sent.message.get(8..) == Some(payload) {
                        return (buf[..n].to_vec(), sent);
                    }
                }
            };
            let Ok((sent_frame, sent)) = tokio::time::timeout(FRAME_BOUND, read).await else {
                return format!("the echo did not reach the TUN within {FRAME_BOUND:?}");
            };
            let packet = match answer {
                Answer::EchoReply => {
                    let mut reply = sent.message.clone();
                    reply[0] = behind.echo_reply;
                    build_reply(&sent_frame, &reply).expect("HARNESS: frame the reply")
                }
                Answer::TimeExceeded => build_icmp_error(behind.router, &sent_frame, behind.time_exceeded, 0, 0)
                    .expect("HARNESS: frame the Time Exceeded"),
            };
            tun.send(&packet).await.expect("HARNESS: write the answer into the TUN");
            format!("sent [{}]; wrote [{}]", frame(&sent_frame), frame(&packet))
        }

        /// One synchronous ICMP API echo from `source` to `peer` with [`QUERY_TTL`], described.
        fn send_echo(source: IpAddr, peer: IpAddr, payload: &[u8; 16]) -> String {
            // `u64`s, so the reply structures are aligned; room for the reply, the echoed data and an IO_STATUS_BLOCK.
            let mut buffer = [0u64; 128];
            let options = IP_OPTION_INFORMATION {
                Ttl: QUERY_TTL,
                ..Default::default()
            };
            let timeout_ms = ANSWER_BOUND.as_millis() as u32;
            match (source, peer) {
                (IpAddr::V4(source), IpAddr::V4(peer)) => {
                    // SAFETY: no arguments.
                    let handle = match unsafe { IcmpCreateFile() } {
                        Ok(handle) => handle,
                        Err(error) => return format!("IcmpCreateFile failed: {error}"),
                    };
                    // SAFETY: every buffer is live and sized as passed; no event and no APC, so the call is synchronous.
                    let count = unsafe {
                        IcmpSendEcho2Ex(
                            handle,
                            None,
                            None,
                            None,
                            u32::from_ne_bytes(source.octets()),
                            u32::from_ne_bytes(peer.octets()),
                            payload.as_ptr().cast(),
                            payload.len() as u16,
                            Some(&options),
                            buffer.as_mut_ptr().cast(),
                            size_of_val(&buffer) as u32,
                            timeout_ms,
                        )
                    };
                    let last_error = std::io::Error::last_os_error().raw_os_error();
                    // SAFETY: `handle` is IcmpCreateFile's and closed once.
                    let _ = unsafe { IcmpCloseHandle(handle) };
                    // SAFETY: the buffer is aligned for and larger than the reply; zeroed if nothing was written.
                    let reply: ICMP_ECHO_REPLY = unsafe { std::ptr::read(buffer.as_ptr().cast()) };
                    format!(
                        "returned {count} (GetLastError {last_error:?}); Status={} ({}) Address={}",
                        reply.Status,
                        status_name(reply.Status),
                        Ipv4Addr::from(reply.Address.to_ne_bytes())
                    )
                }
                (IpAddr::V6(_), IpAddr::V6(_)) => {
                    let (source, peer) = (
                        SockAddr::from(SocketAddr::new(source, 0)),
                        SockAddr::from(SocketAddr::new(peer, 0)),
                    );
                    // SAFETY: no arguments.
                    let handle = match unsafe { Icmp6CreateFile() } {
                        Ok(handle) => handle,
                        Err(error) => return format!("Icmp6CreateFile failed: {error}"),
                    };
                    // SAFETY: both addresses are live `sockaddr_in6`s (socket2 builds them so); every buffer is live and
                    // sized as passed; no event and no APC, so the call is synchronous.
                    let count = unsafe {
                        Icmp6SendEcho2(
                            handle,
                            None,
                            None,
                            None,
                            source.as_ptr().cast::<SOCKADDR_IN6>(),
                            peer.as_ptr().cast::<SOCKADDR_IN6>(),
                            payload.as_ptr().cast(),
                            payload.len() as u16,
                            Some(&options),
                            buffer.as_mut_ptr().cast(),
                            size_of_val(&buffer) as u32,
                            timeout_ms,
                        )
                    };
                    let last_error = std::io::Error::last_os_error().raw_os_error();
                    // SAFETY: `handle` is Icmp6CreateFile's and closed once.
                    let _ = unsafe { IcmpCloseHandle(handle) };
                    // SAFETY: the buffer is aligned for and larger than the reply; zeroed if nothing was written.
                    let reply: ICMPV6_ECHO_REPLY_LH = unsafe { std::ptr::read(buffer.as_ptr().cast()) };
                    // The words are in network order.
                    let address = Ipv6Addr::from({ reply.Address.sin6_addr }.map(u16::from_be));
                    format!(
                        "returned {count} (GetLastError {last_error:?}); Status={} ({}) Address={}",
                        reply.Status,
                        status_name(reply.Status),
                        address
                    )
                }
                (source, peer) => unreachable!("DIAG: one family: {source} -> {peer}"),
            }
        }

        /// ipexport.h's name for an ICMP API status; `IP_HOP_LIMIT_EXCEEDED` is `IP_TTL_EXPIRED_TRANSIT`.
        fn status_name(status: u32) -> &'static str {
            match status {
                0 => "IP_SUCCESS",
                11002 => "IP_DEST_NET_UNREACHABLE",
                11003 => "IP_DEST_HOST_UNREACHABLE",
                11010 => "IP_REQ_TIMED_OUT",
                11013 => "IP_TTL_EXPIRED_TRANSIT",
                11050 => "IP_GENERAL_FAILURE",
                _ => "other",
            }
        }
    }

    #[cfg(target_os = "windows")]
    mod on_windows {
        use std::net::IpAddr;
        use std::process::Command;
        use std::sync::{Arc, Mutex};

        use ::windows::Win32::Networking::WinSock::{WSAIoctl, RCVALL_IPLEVEL, RCVALL_ON, SIO_RCVALL, SOCKET};
        use socket2::{Domain, Protocol, SockAddr, Socket, Type};
        use tokio::io::Interest;
        use tokio_util::sync::CancellationToken;

        use super::{hex, Phase};
        use crate::helpers::pinger::{lock, platform};

        const RULE: &str = "hole-1457-diag-icmp-in";

        impl Phase {
            /// Adds an inbound firewall rule allowing this test binary every ICMP (`v6`: ICMPv6) message while the
            /// result lives, in the phase that does.
            pub(in super::super) fn allow_inbound_icmp(self, v6: bool) -> Option<AllowRule> {
                match self {
                    Phase::InboundIcmpAllowedForThisProgram => {}
                    Phase::AsShipped => return None,
                }
                let program = std::env::current_exe().expect("DIAG: current_exe");
                let program = program.display().to_string().replace('\'', "''");
                let protocol = if v6 { "ICMPv6" } else { "ICMPv4" };
                let script = format!(
                    "New-NetFirewallRule -DisplayName '{RULE}' -Direction Inbound -Action Allow -Protocol {protocol} \
                     -Program '{program}' | Format-List DisplayName,Enabled,Action,Profile | Out-String -Width 300"
                );
                eprintln!(
                    "[DIAG] add the inbound allow rule: {:?}",
                    crate::test_utils::ps_capture(&script)
                );
                Some(AllowRule)
            }
        }

        pub(in super::super) struct AllowRule;

        impl Drop for AllowRule {
            fn drop(&mut self) {
                let script = format!("Remove-NetFirewallRule -DisplayName '{RULE}'");
                eprintln!(
                    "[DIAG] remove the inbound allow rule: {:?}",
                    crate::test_utils::ps_capture(&script)
                );
            }
        }

        /// A datagram an observer received.
        struct Seen {
            from: Option<IpAddr>,
            pktinfo: Option<u32>,
            datagram: Vec<u8>,
        }

        enum Reader {
            /// Through `WSARecvMsg`, with the arrival interface.
            Pktinfo(platform::ArrivalReader),
            /// Through `recvfrom`.
            Plain,
        }

        struct Observer {
            name: &'static str,
            seen: Arc<Mutex<Vec<Seen>>>,
            stop: CancellationToken,
            reader: tokio::task::JoinHandle<()>,
        }

        /// Sockets beside the pinger's that record what the host hands them during both legs.
        pub(in super::super) struct Observers(Vec<Result<Observer, (&'static str, String)>>);

        impl Observers {
            pub(in super::super) fn open(v6: bool, tun_address: IpAddr) -> Self {
                Self(vec![
                    Observer::icmp("raw ICMP socket on the unspecified address", v6, None),
                    Observer::icmp("raw ICMP socket on the TUN's address", v6, Some(tun_address)),
                    Observer::rcvall("SIO_RCVALL socket on the TUN's address", v6, tun_address),
                ])
            }

            /// Stops every observer and prints whether it saw the echo reply and the Time Exceeded `legs` wrote.
            pub(in super::super) async fn report(self, phase: Phase, legs: &super::super::Legs) {
                for observer in self.0 {
                    let observer = match observer {
                        Ok(observer) => observer,
                        Err((name, error)) => {
                            eprintln!("[DIAG] {phase:?} / {name}: failed to open: {error}");
                            continue;
                        }
                    };
                    observer.stop.cancel();
                    observer.reader.await.expect("DIAG: an observer's reader");
                    let seen = lock(&observer.seen);
                    let saw = |needle: &[u8]| {
                        seen.iter()
                            .any(|s| s.datagram.windows(needle.len()).any(|window| window == needle))
                    };
                    eprintln!(
                        "[DIAG] {phase:?} / {}: saw the Echo Reply: {}; saw the Time Exceeded: {}; {} datagrams",
                        observer.name,
                        saw(&legs.written[0]),
                        saw(&legs.written[1]),
                        seen.len()
                    );
                    for s in seen.iter() {
                        let head = &s.datagram[..s.datagram.len().min(64)];
                        eprintln!(
                            "[DIAG]     from={:?} pktinfo={:?} len={} head={}",
                            s.from,
                            s.pktinfo,
                            s.datagram.len(),
                            hex(head)
                        );
                    }
                }
            }
        }

        impl Observer {
            /// A raw ICMP (`v6`: ICMPv6) socket bound to `address`, or to the unspecified address, reading IP_PKTINFO.
            fn icmp(name: &'static str, v6: bool, address: Option<IpAddr>) -> Result<Observer, (&'static str, String)> {
                let opened = (|| {
                    let socket = if v6 {
                        Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6))
                    } else {
                        Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))
                    }?;
                    match address {
                        Some(address) => socket.bind(&SockAddr::from(std::net::SocketAddr::new(address, 0)))?,
                        None => platform::bind_local(&socket, v6)?,
                    }
                    let arrival = platform::ArrivalReader::enable(&socket, v6)?;
                    std::io::Result::Ok((socket, Reader::Pktinfo(arrival)))
                })();
                let (socket, reader) = opened.map_err(|error| (name, error.to_string()))?;
                Observer::start(name, socket, reader)
            }

            /// A raw IP socket bound to `address` with `SIO_RCVALL` at the IP level (else promiscuous): every packet
            /// passing through the interface, IP header included.
            fn rcvall(name: &'static str, v6: bool, address: IpAddr) -> Result<Observer, (&'static str, String)> {
                let opened = (|| {
                    let socket = if v6 {
                        Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::from(41)))
                    } else {
                        Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(0)))
                    }?;
                    socket.bind(&SockAddr::from(std::net::SocketAddr::new(address, 0)))?;
                    let s = SOCKET(std::os::windows::io::AsRawSocket::as_raw_socket(&socket) as usize);
                    let mut outcomes = Vec::new();
                    for (label, value) in [("RCVALL_IPLEVEL", RCVALL_IPLEVEL), ("RCVALL_ON", RCVALL_ON)] {
                        let value = value.0 as u32;
                        let mut returned = 0u32;
                        // SAFETY: the in-buffer is a live DWORD sized as passed; no out-buffer; synchronous.
                        let status = unsafe {
                            WSAIoctl(
                                s,
                                SIO_RCVALL,
                                Some((&value as *const u32).cast()),
                                4,
                                None,
                                0,
                                &mut returned,
                                None,
                                None,
                            )
                        };
                        if status == 0 {
                            eprintln!("[DIAG] {name}: {label} on");
                            return Ok((socket, Reader::Plain));
                        }
                        outcomes.push(format!("{label}: {}", std::io::Error::last_os_error()));
                    }
                    Err(std::io::Error::other(outcomes.join("; ")))
                })();
                let (socket, reader) = opened.map_err(|error| (name, error.to_string()))?;
                Observer::start(name, socket, reader)
            }

            fn start(name: &'static str, socket: Socket, reader: Reader) -> Result<Observer, (&'static str, String)> {
                socket
                    .set_nonblocking(true)
                    .map_err(|error| (name, error.to_string()))?;
                let socket =
                    tokio::net::UdpSocket::from_std(socket.into()).map_err(|error| (name, error.to_string()))?;
                let seen = Arc::new(Mutex::new(Vec::new()));
                let stop = CancellationToken::new();
                let task = tokio::spawn({
                    let (seen, stop) = (seen.clone(), stop.clone());
                    async move {
                        let mut buf = vec![0u8; 1 << 16];
                        loop {
                            let received = tokio::select! {
                                _ = stop.cancelled() => return,
                                received = async {
                                    match &reader {
                                        Reader::Pktinfo(arrival) => socket
                                            .async_io(Interest::READABLE, || arrival.recv(&socket, &mut buf))
                                            .await
                                            .map(|r| (r.len, r.from, r.arrival)),
                                        Reader::Plain => socket
                                            .recv_from(&mut buf)
                                            .await
                                            .map(|(len, from)| (len, Some(from.ip()), None)),
                                    }
                                } => received,
                            };
                            match received {
                                Ok((len, from, pktinfo)) => lock(&seen).push(Seen {
                                    from,
                                    pktinfo,
                                    datagram: buf[..len].to_vec(),
                                }),
                                Err(error) => {
                                    eprintln!("[DIAG] {name}: receive failed: {error}");
                                    return;
                                }
                            }
                        }
                    }
                });
                Ok(Observer {
                    name,
                    seen,
                    stop,
                    reader: task,
                })
            }
        }

        /// Prints WFP's net events (drops among them) with each of `remotes`.
        pub(in super::super) fn netevents(phase: Phase, remotes: &[IpAddr]) {
            let dir = tempfile::tempdir().expect("DIAG: tempdir");
            for remote in remotes {
                let args = [
                    "wfp".to_string(),
                    "show".into(),
                    "netevents".into(),
                    "file=netevents.xml".into(),
                    format!("remoteaddr={remote}"),
                ];
                match Command::new("netsh").args(&args).current_dir(dir.path()).output() {
                    Ok(out) => eprintln!(
                        "[DIAG] {phase:?}: netsh {}: {}",
                        args.join(" "),
                        crate::test_utils::describe_output(&out)
                    ),
                    Err(error) => eprintln!("[DIAG] {phase:?}: netsh failed to start: {error}"),
                }
                match std::fs::read_to_string(dir.path().join("netevents.xml")) {
                    Ok(xml) => eprintln!("[DIAG] {phase:?}: WFP net events with {remote}:\n{xml}"),
                    Err(error) => eprintln!("[DIAG] {phase:?}: no netevents.xml for {remote}: {error}"),
                }
                let _ = std::fs::remove_file(dir.path().join("netevents.xml"));
            }
        }
    }
}

/// A query as the pinger's kernel wrote it into the TUN.
struct SentQuery {
    frame: Vec<u8>,
    query: IcmpQuery,
}

/// Reads `tun` until the echo the pinger sent for `query` arrives (other frames are the OS's own), and asserts it is
/// `query` under the pinger's own identifier: the host's sequence number and payload, the TTL or hop limit, and a valid
/// checksum (on ICMPv6, the kernel's), sent from `source`.
async fn read_sent_query(tun: &tun::AsyncDevice, query: &IcmpQuery, source: IpAddr) -> SentQuery {
    let mut buf = vec![0u8; 1 << 16];
    let read = async {
        loop {
            let n = tun.recv(&mut buf).await.expect("HARNESS: read the TUN");
            let frame = &buf[..n];
            let Some(IcmpInbound::Query(sent)) = classify_icmp(frame, None) else {
                continue;
            };
            let is_ours = sent.dst == query.dst
                && sent.message[0] == query.message[0]
                && sent.message.get(8..) == query.message.get(8..);
            if is_ours {
                return SentQuery {
                    frame: frame.to_vec(),
                    query: sent,
                };
            }
        }
    };
    let sent = tokio::time::timeout(FRAME_BOUND, read)
        .await
        .unwrap_or_else(|_| panic!("the pinger's echo did not reach the TUN within {FRAME_BOUND:?}"));
    assert_eq!(
        sent.query.src, source,
        "the kernel sources the query from the upstream interface's own address"
    );
    assert_eq!(sent.query.ttl, QUERY_TTL, "the query leaves with the host's TTL");
    assert_eq!(
        sent.query.message[6..8],
        query.message[6..8],
        "the host's sequence number"
    );
    let checksum_valid = match (sent.query.src, sent.query.dst) {
        (IpAddr::V4(_), IpAddr::V4(_)) => Icmpv4Packet::new_checked(&sent.query.message[..])
            .expect("an ICMP header")
            .verify_checksum(),
        (IpAddr::V6(src), IpAddr::V6(dst)) => Icmpv6Packet::new_checked(&sent.query.message[..])
            .expect("an ICMPv6 header")
            .verify_checksum(&src, &dst),
        (src, dst) => unreachable!("classify_icmp reads one family: {src} -> {dst}"),
    };
    assert!(checksum_valid, "the sent query's checksum");
    sent
}

// Windows =============================================================================================================

/// The query leaves by the upstream NIC although the split routes send its destination into the TUN.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_leaves_by_the_upstream_nic() {
    windows_leaves_by_the_upstream_nic(false);
}

/// The same, with the kill-switch cover engaged: its App-ID permit (here, this test binary's) lets the raw socket's
/// query out.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_leaves_with_the_cover_engaged() {
    windows_leaves_by_the_upstream_nic(true);
}

/// Sends an echo to [`OFF_BOX`] through the pinger, then a UDP tail into the TUN, and asserts the echo was captured on
/// the NICs and did not reach the TUN ahead of the tail. Both sends are routed when they are made, so a tail read off
/// the TUN means the echo's route was taken already.
#[cfg(target_os = "windows")]
fn windows_leaves_by_the_upstream_nic(engage_cover: bool) {
    use crate::routing::failclosed::{engage_lockdown, CoverLock, SystemLuidResolver};
    use crate::test_utils::{capture_contains_nonce, capture_window, nonce, EscapeGuard, RecordSpec};

    let rt = runtime();
    // Read before the split routes shadow the default route.
    let gateway = crate::gateway::get_default_gateway_info().expect("HARNESS: the default gateway");
    let _remove_adapter = RemoveAdapter("pinger-test-tun");
    let (tun, alias) = open_tun(&rt, "pinger-test-tun", "10.255.239.1/24", None);
    let routes = SPLIT_ROUTES_V4.map(|prefix| OwnedRoute::add(prefix, &alias, None));
    routes[1].assert_wins_for(OFF_BOX.into());

    let escape = engage_cover.then(|| {
        EscapeGuard::with_temp_dir(&RecordSpec {
            file_name: "hole-pinger-privileged-cover.txt",
            what: "bypass_query_leaves_with_the_cover_engaged",
        })
    });
    let cover = escape.as_ref().map(|escape| {
        let this_binary = std::env::current_exe().expect("HARNESS: current_exe");
        engage_lockdown(
            &CoverLock::acquire(escape.state_dir()),
            "1.1.1.1".parse().expect("literal"),
            &alias,
            &SystemLuidResolver,
            &[this_binary],
            None,
        )
        .expect("HARNESS: engage the real lockdown cover")
    });

    let cancel = CancellationToken::new();
    let pinger = BypassPinger::new(gateway.interface_index, cancel.clone());
    let (probe, tail) = (nonce(), nonce());
    let dir = tempfile::tempdir().expect("HARNESS: tempdir for the capture");
    let mut sent = None;
    let mut on_tun = None;
    let pcap = capture_window(dir.path(), "ICMP", "bypass-query", || {
        rt.block_on(async {
            sent = Some(
                pinger
                    .send(&echo(OFF_BOX.into(), 1, &probe))
                    .map(|pending| pending.is_some()),
            );
            on_tun = Some(read_tun_until_tail(&tun, probe, tail).await);
        });
    });
    drop(cover);
    cancel.cancel();

    assert!(
        sent.expect("the capture ran its body").expect("the echo must be sent"),
        "the socket's send buffer must take the echo"
    );
    assert!(
        !on_tun.expect("the capture ran its body"),
        "the echo must not reach the TUN that holds the split routes"
    );
    assert!(
        capture_contains_nonce(&pcap, probe),
        "the echo must leave by a NIC: its payload is not in the capture"
    );
}

/// Sends `tail` in a UDP datagram routed into `tun`, then reads `tun` until it arrives; whether a frame carrying
/// `probe` came first.
#[cfg(target_os = "windows")]
async fn read_tun_until_tail(tun: &tun::AsyncDevice, probe: [u8; 16], tail: [u8; 16]) -> bool {
    // The external-event exception: the kernel may never route the tail into the TUN.
    const TAIL_BOUND: Duration = Duration::from_secs(10);
    let contains = |frame: &[u8], nonce: [u8; 16]| frame.windows(16).any(|w| w == nonce);
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0")
        .await
        .expect("HARNESS: bind the tail socket");
    socket
        .send_to(&tail, (Ipv4Addr::new(192, 0, 2, 2), 9))
        .await
        .expect("HARNESS: send the tail into the TUN");
    let mut probe_seen = false;
    let mut buf = vec![0u8; 1 << 16];
    let read = async {
        loop {
            let n = tun.recv(&mut buf).await.expect("HARNESS: read the TUN");
            probe_seen |= contains(&buf[..n], probe);
            if contains(&buf[..n], tail) {
                return;
            }
        }
    };
    tokio::time::timeout(TAIL_BOUND, read)
        .await
        .unwrap_or_else(|_| panic!("HARNESS: the tail did not reach the TUN within {TAIL_BOUND:?}"));
    probe_seen
}

// macOS ===============================================================================================================

/// The query leaves by the upstream interface although the split routes send its destination into the TUN: `tcpdump`
/// on the upstream interface sees it.
#[cfg(target_os = "macos")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_leaves_by_the_upstream_interface() {
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Command, Stdio};

    // The external-event exception: the kernel may never send the echo out of the interface.
    const CAPTURE_BOUND: Duration = Duration::from_secs(10);

    let rt = runtime();
    // Read before the split routes shadow the default route.
    let gateway = crate::gateway::get_default_gateway_info().expect("HARNESS: the default gateway");
    let (_tun, alias) = open_tun(&rt, "pinger-test-tun", "10.255.239.1/24", None);
    let routes = SPLIT_ROUTES_V4.map(|prefix| OwnedRoute::add(prefix, &alias, None));
    routes[1].assert_wins_for(OFF_BOX.into());

    let mut tcpdump = Tcpdump(
        Command::new("tcpdump")
            .args(["-i", &gateway.interface_name, "-n", "-U", "-w", "-", "icmp"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("HARNESS: tcpdump is the measurement apparatus and must be present"),
    );
    // It is capturing once it says it listens; it says nothing more before exiting on failure.
    let mut stderr = BufReader::new(tcpdump.0.stderr.take().expect("piped"));
    let mut line = String::new();
    while !line.contains("listening on") {
        line.clear();
        let read = stderr.read_line(&mut line).expect("HARNESS: read tcpdump's stderr");
        assert_ne!(read, 0, "HARNESS: tcpdump exited before listening");
    }
    let mut stdout = tcpdump.0.stdout.take().expect("piped");
    let (chunks_tx, chunks) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n @ 1..) = stdout.read(&mut buf) {
            if chunks_tx.send(buf[..n].to_vec()).is_err() {
                return;
            }
        }
    });

    let cancel = CancellationToken::new();
    let pinger = BypassPinger::new(gateway.interface_index, cancel.clone());
    let probe = rand::random::<[u8; 16]>();
    let sent = rt.block_on(async {
        pinger
            .send(&echo(OFF_BOX.into(), 1, &probe))
            .map(|pending| pending.is_some())
    });

    let mut captured = Vec::new();
    let seen = loop {
        if captured.windows(16).any(|w| w == probe) {
            break true;
        }
        match chunks.recv_timeout(CAPTURE_BOUND) {
            Ok(chunk) => captured.extend_from_slice(&chunk),
            Err(_) => break false,
        }
    };
    drop(tcpdump);
    drop(routes);
    cancel.cancel();

    assert!(
        sent.expect("the echo must be sent"),
        "the socket's send buffer must take the echo"
    );
    assert!(
        seen,
        "the echo must leave by {}: tcpdump did not see it within {CAPTURE_BOUND:?}",
        gateway.interface_name
    );
}

/// Stops `tcpdump` on every exit path.
#[cfg(target_os = "macos")]
struct Tcpdump(std::process::Child);

#[cfg(target_os = "macos")]
impl Drop for Tcpdump {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
