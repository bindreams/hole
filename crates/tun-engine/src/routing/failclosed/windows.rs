//! Windows fail-closed cover via the Windows Filtering Platform (WFP/FWPM).
//!
//! Two filter sets, each installed in one FWPM transaction under a persistent provider and sublayer. The standing cover
//! (`build_lockdown_spec`) has permits for loopback (by address range on all four ALE layers, plus the `IS_LOOPBACK`
//! flag at CONNECT, and by the interface, which alone matches multicast), the TUN interface, the caller's App-IDs, the
//! server address and the messages that keep the computer on its link (`crate::link`), and a block-all on
//! `ALE_AUTH_CONNECT_V4`/`_V6` (the egress kill switch); it has no resolver permit. What goes to multicast and broadcast
//! addresses it blocks a second time, packet by packet.
//! The transient cover (`build_cover_spec`) has permits for loopback and the server address, optionally one more scoped
//! to `RESOLVER_PERMIT_PORT` that lets a plugin's ECH-config fetch through (see `Routing::install_failclosed_cover`),
//! and the block-all; it has no TUN or App-ID permit. In both, permits sit at `PERMIT_WEIGHT` and the block-all at
//! `BLOCK_WEIGHT` in one sublayer, so the higher-weight permit wins.
//!
//! The filters are PERSISTENT, not a dynamic session, so a crashed bridge leaves traffic blocked, not leaked;
//! recovery sweeps them by their fixed GUIDs. The standing cover's block-all pair also has BOOTTIME twins, two more
//! filters, which are the only soft (`CLEAR_ACTION_RIGHT`) block in the set.
//!
//! Why the layout is this way (weights, boot-time twins, soft block, sweeps, what is and is not measured) is in
//! docs/contributing/architecture/kill-switch-windows.md; read it before changing any of it.

use std::borrow::Cow;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SUCCESS, HANDLE};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

#[path = "windows/app_id.rs"]
pub(crate) mod app_id;
#[path = "windows/keys.rs"]
pub(crate) mod keys;
#[path = "windows/provider_sweep.rs"]
mod provider_sweep;
use app_id::{AppId, ProgramIds};
pub(crate) use keys::STANDING_COVER_ARMS_BOOT_TIME;
use keys::{
    lockdown_keys, replaced_at_engage, replaced_at_refresh, transient_keys, AtEngage, Key, KeyKind, TransientKind,
};
pub use keys::{PROVIDER_GUID, SUBLAYER_GUID};
use provider_sweep::{sweep_provider, ProviderSweep};

use super::RESOLVER_PERMIT_PORT;
use super::{
    ArmingWitness, Clearance, CoverKind, CoverLock, InstallStamp, KeyLifetime, KeyObservation, KeyOutcome, KeyRole,
    SweepOutcome,
};
use crate::error::RoutingError;
use crate::link::platform::{self as link, layer_guid};
use crate::link::{entries, Family, LinkMessage};
pub use crate::link::{Action, Layer};

/// Hole's own programs as WFP can match them: the image files they run from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnPrograms {
    files: Vec<PathBuf>,
}

impl OwnPrograms {
    pub fn of_files(files: Vec<PathBuf>) -> Self {
        Self { files }
    }
}

/// IANA protocol number for TCP.
const IPPROTO_TCP: u8 = 6;

/// One key a sweep deletes, carrying the lifetime that decides what a `FWP_E_FILTER_NOT_FOUND` on it proves.
///
/// The lifetime rides on the key and not in a parallel array, which could drift: a boot-time key mis-tagged
/// `Persistent` makes `release_all` report proof it does not have. A new key cannot be added without naming its
/// lifetime. It is a [`FilterLifetime`], the vocabulary [`FilterSpec`] installs with, so a sweep classification no
/// `add_filter` could have produced is not expressible.
#[derive(Debug, Clone)]
struct SweptKey {
    /// Operator-facing label, surfaced by `bridge release-covers` when the key's absence goes unproven. Once the binary
    /// is gone the label is all an operator has to look the key up by (`netsh wfp show boottimepolicy` can show a
    /// surviving record but cannot remove one). Owned only for a key found by enumeration, whose label names its GUID.
    label: Cow<'static, str>,
    lifetime: FilterLifetime,
    /// What this key's outcome says about the other keys in the sweep ([`KeyRole`]).
    role: KeyRole,
}

impl From<Key> for SweptKey {
    fn from(key: Key) -> Self {
        Self {
            label: key.label().into(),
            lifetime: key.lifetime(),
            role: key.role(),
        }
    }
}

/// A filter's lifetime: the WFP flag [`add_filter`] stamps on the object and the [`KeyLifetime`] a sweep of that
/// object's key must record. One value, not two (kill-switch-windows.md, "The boot window").
///
/// Two values chosen at two sites by hand (a lifetime enum here, a [`KeyLifetime`] in the facade) would drift silently
/// in the direction that hurts: a filter installed `FWPM_FILTER_FLAG_BOOTTIME` whose key is swept as
/// [`KeyLifetime::Persistent`] makes [`release_all`] report a proof of removal it never observed.
/// [`Self::key_lifetime`] reads the classification back from the value the flag came from, and [`Self::filter_flags`]
/// is the only route in this crate from a lifetime to the flag bits.
///
/// Install and sweep both take it from the filter's [`Key`].
///
/// A newtype over [`KeyLifetime`], with a private field, so no caller can mint a lifetime that did not come from one.
/// WFP does not allow `PERSISTENT` and `BOOTTIME` on one filter (`FWPM_FILTER0` reference), so a rule needing both
/// coverage windows needs two [`FilterSpec`]s, which is what the twins are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilterLifetime(KeyLifetime);

impl FilterLifetime {
    /// `FWPM_FILTER_FLAG_PERSISTENT`: re-added by the Base Filtering Engine (BFE) once it starts, and not enforced
    /// before that. A by-key delete addresses BFE's store, the key's only record, so a not-found proves the key carries
    /// nothing.
    pub const PERSISTENT: Self = Self(KeyLifetime::Persistent);
    /// `FWPM_FILTER_FLAG_BOOTTIME`: enforced by the kernel (tcpip.sys) from boot until BFE starts, and not re-added by
    /// BFE. The runtime object exists only in that window, so on any other boot the key answers not-found whether or
    /// not a boot-time policy record survives behind it ([`KeyLifetime::BootTime`]).
    pub const BOOT_TIME: Self = Self(KeyLifetime::BootTime);

    /// What a sweep of this filter's key must record ([`SweptKey`], [`KeyObservation::proves_empty`]).
    pub(crate) const fn key_lifetime(self) -> KeyLifetime {
        self.0
    }

    /// The `FWPM_FILTER0::flags` value for this lifetime, and the only place in this crate those bits are produced.
    /// Pure and total, so `add_filter`'s FFI mapping is unit-testable without FWPM.
    ///
    /// `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` rides on the `BOOT_TIME` arm and only there, which makes a twin's block
    /// soft: overridable by a higher-weight permit in another sublayer. It follows from what else is in force in that
    /// window: the boot-to-BFE window carries the block and no permit of ours, so a hard block there is unoverridable
    /// by anything, including whatever a host needs to finish booting and reach the BFE start that lifts it. The
    /// persistent half ships with our own permits beside it and is the kill switch proper, so it stays hard. The two
    /// halves are never in force at the same time (kill-switch-windows.md#the-soft-block-and-what-it-costs).
    fn filter_flags(self) -> FWPM_FILTER_FLAGS {
        FWPM_FILTER_FLAGS(match self.0 {
            KeyLifetime::Persistent => FWPM_FILTER_FLAG_PERSISTENT.0,
            KeyLifetime::BootTime => FWPM_FILTER_FLAG_BOOTTIME.0 | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.0,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    /// Match the WFP loopback flag (`FWP_CONDITION_FLAG_IS_LOOPBACK`).
    Loopback,
    /// Match multicast by the loopback interface.
    LoopbackMulticast(Family),
    /// Match multicast and broadcast by the loopback interface. At the PACKET layers only.
    LoopbackGroup,
    /// Match the loopback network by `FWPM_CONDITION_IP_REMOTE_ADDRESS` range: V4 is 127.0.0.0/8, V6 is ::1/128 (the
    /// carried `IpAddr` selects only the family). `IS_LOOPBACK` is not reliably set at either ALE layer in some
    /// elevated environments, so the flag permit alone leaves a loopback flow denied by block-all. At CONNECT the
    /// remote is the destination and at RECV_ACCEPT the peer, both loopback for a loopback flow, so one range matches
    /// on all four layers. At CONNECT it co-exists with the [`Condition::Loopback`] flag permit; at RECV_ACCEPT it is
    /// the only matcher. Multicast over loopback has the group as its remote: [`Condition::LoopbackMulticast`] matches it.
    LoopbackNet(IpAddr),
    /// Match a single remote host address (`FWPM_CONDITION_IP_REMOTE_ADDRESS`).
    RemoteIp(IpAddr),
    /// Match a single remote host address, TCP and a specific remote port, ANDed (every condition on one filter must
    /// match). Used only for the resolver permit: least privilege over the unrestricted `RemoteIp` the server permit
    /// uses.
    RemoteIpPortTcp(IpAddr, u16),
    /// Match the local interface by `NET_LUID` (`FWPM_CONDITION_IP_LOCAL_INTERFACE`, `FWP_UINT64`). Carries app
    /// traffic: route selection picks hole-tun before `ALE_AUTH_CONNECT`, so a connect to any destination classifies on
    /// the tunnel's LUID.
    LocalInterface(u64),
    /// Match a process that runs any of these files (`FWPM_CONDITION_ALE_APP_ID`), whatever it connects to.
    /// Path-keyed, so it survives the cutover rename.
    Programs(ProgramIds),
    /// Match one kind of message of the link.
    Link(LinkMessage),
    /// Match every multicast and broadcast address. At the PACKET layers only.
    Group,
    /// No condition — matches every connect at the layer (block-all).
    Any,
}

impl From<crate::link::Condition> for Condition {
    fn from(condition: crate::link::Condition) -> Self {
        match condition {
            crate::link::Condition::LoopbackMulticast(family) => Condition::LoopbackMulticast(family),
            crate::link::Condition::LoopbackGroup => Condition::LoopbackGroup,
            crate::link::Condition::Group => Condition::Group,
            crate::link::Condition::Message(message) => Condition::Link(message),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FilterSpec {
    pub guid: GUID,
    pub layer: Layer,
    pub action: Action,
    pub condition: Condition,
    /// FWPM filter weight: permits get [`PERMIT_WEIGHT`], block [`BLOCK_WEIGHT`]. Arbitration within our single
    /// sublayer is by weight, so the higher-weight permit wins over block-all.
    pub weight: u8,
    /// Which WFP lifetime flag this filter carries — see [`FilterLifetime`].
    pub lifetime: FilterLifetime,
    /// Whether the add must find the key empty.
    pub(crate) at_engage: AtEngage,
}

/// What an engage does when a key that it replaces ([`AtEngage::Replace`]) could not be cleared, so the add that follows
/// lands on an occupied key.
///
/// Keyed on what the caller does with a failed engage, which is why the two covers answer differently; both answers are
/// wrong for the other caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleKeyPolicy {
    /// Fail the engage. The standing lockdown cover: `install_lockdown` is fail-fatal in `ProxyManager`, so the start
    /// aborts, the transaction rolls back, and whatever cover was already in force stays. Nothing is opened and the
    /// failure is "cannot connect". The alternative is a kill switch reporting `Ok` while its twin was never re-armed
    /// or its App-ID permit still names the pre-update binary.
    Fail,
    /// Warn and keep the stale object. The transient cover: `ProxyManager`'s covered start logs "host NOT blocked,
    /// proceeding open" and runs uncovered when this engage returns `Err`, and its repair path has already released the
    /// cover it held, so there is nothing for a rollback to preserve. Failing would trade "covered, with one stale
    /// address permitted" for "no cover at all", and a stale permit is one extra address where an absent cover is every
    /// address.
    ///
    /// The pre-delete still runs and normally succeeds, so the ordinary repair lands the corrected value; this arm is
    /// only the floor for a failed delete.
    Degrade,
}

impl StaleKeyPolicy {
    /// Whether an engage under this policy refuses to proceed over a key it could not clear, rather than keeping
    /// whatever the key already held.
    ///
    /// The whole rule, in one exhaustive match on the type: a site that asked it by comparison (`policy ==
    /// StaleKeyPolicy::Fail`) would group a future third variant with [`Self::Degrade`], the arm that keeps a stale
    /// filter. Per-variant policy lives on the type (docs/contributing/architecture/kill-switch.md#the-decisions),
    /// enforced by `stale_key_policy_tests`.
    ///
    /// It is asked at both ends of one decision, the pre-delete's verdict on a failed delete ([`pre_delete_verdict`])
    /// and [`add_filter`]'s choice between a strict add and [`ok_or_exists`], which must agree: a strict add under a
    /// degrading pre-delete would abort the engage anyway.
    fn refuses_a_stale_key(self) -> bool {
        match self {
            StaleKeyPolicy::Fail => true,
            StaleKeyPolicy::Degrade => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CoverSpec {
    pub provider: GUID,
    pub sublayer: GUID,
    /// Filter keys the engage deletes inside its transaction before adding anything ([`replaced_at_engage`]).
    pre_delete: Vec<Key>,
    pub filters: Vec<FilterSpec>,
    /// What this cover's engage does when a [`pre_delete`](Self::pre_delete) key cannot be cleared
    /// ([`StaleKeyPolicy`]). A property of the spec because it is a property of the caller that submits it.
    pub stale_key: StaleKeyPolicy,
}

/// Filter weight (0..=15) for the permits, higher than [`BLOCK_WEIGHT`] so loopback and server-IP permits win over
/// block-all. Within our single sublayer the higher weight is what makes the permit beat the block, as in
/// wireguard-windows (weight-ordered permits over a lowest-weight block-all).
pub const PERMIT_WEIGHT: u8 = 15;
/// Filter weight for the block-all filters.
pub const BLOCK_WEIGHT: u8 = 0;

/// Build the data description of the fail-closed cover for `server_ip`, and (when `Some`) `resolver_ip`; see
/// `Routing::install_failclosed_cover` for the trust condition a caller must meet to pass `Some`.
///
/// Permits loopback by address range on CONNECT and RECV_ACCEPT (a loopback connect authorizes on both ALE directions),
/// the `IS_LOOPBACK` flag on CONNECT as a second match, and the server IP on CONNECT; blocks all else on CONNECT only
/// (egress kill switch). Pure; `engage` submits it in one transaction.
pub fn build_cover_spec(server_ip: IpAddr, resolver_ip: Option<IpAddr>) -> CoverSpec {
    let key = |kind, family| Key::new(KeyKind::Transient(kind), family);
    let mut filters = loopback_permits(
        KeyKind::Transient(TransientKind::LoopbackFlag),
        KeyKind::Transient(TransientKind::LoopbackNet),
        KeyKind::Transient(TransientKind::LoopbackAccept),
    );
    let server = Family::of(server_ip);
    filters.push(permit(
        key(TransientKind::Server, server),
        Layer::connect(server),
        Condition::RemoteIp(server_ip),
    ));
    if let Some(ip) = resolver_ip {
        let family = Family::of(ip);
        filters.push(permit(
            key(TransientKind::Resolver, family),
            Layer::connect(family),
            Condition::RemoteIpPortTcp(ip, RESOLVER_PERMIT_PORT),
        ));
    }
    for family in Family::ALL {
        filters.push(block(
            key(TransientKind::BlockAll, family),
            Layer::connect(family),
            Condition::Any,
        ));
    }
    CoverSpec {
        provider: PROVIDER_GUID,
        sublayer: SUBLAYER_GUID,
        pre_delete: replaced_at_engage(transient_keys()),
        filters,
        // Fail-open caller; see `StaleKeyPolicy::Degrade`.
        stale_key: StaleKeyPolicy::Degrade,
    }
}

/// Build the data description of the standing lockdown cover for `server_ip`, the hole-tun interface `tun_luid`, and
/// Hole's own `programs`.
///
/// Per family at `ALE_AUTH_CONNECT`: a loopback permit (address range and flag), a `LocalInterface(luid)` permit, one
/// permit for all `programs`, a server-IP permit, and block-all; plus a loopback address-range permit at
/// `ALE_AUTH_RECV_ACCEPT`, where the flag is unreliable. Nothing is blocked at RECV_ACCEPT. To these come the
/// filters of the link ([`entries`]). Permits are at `PERMIT_WEIGHT` and block at `BLOCK_WEIGHT`. The block-all pair also
/// gets a `BOOT_TIME` twin, the only soft block here (kill-switch-windows.md, "The boot window"); every permit is
/// persistent only. Pure.
pub fn build_lockdown_spec(server_ip: IpAddr, tun_luid: u64, programs: Option<&ProgramIds>) -> CoverSpec {
    let mut filters = loopback_permits(KeyKind::LoopbackFlag, KeyKind::LoopbackNet, KeyKind::LoopbackAccept);
    for family in Family::ALL {
        let connect = Layer::connect(family);
        filters.push(permit(
            Key::new(KeyKind::Tun, family),
            connect,
            Condition::LocalInterface(tun_luid),
        ));
        filters.extend(refreshed_filters(family, programs));
        filters.push(block(Key::new(KeyKind::BlockAll, family), connect, Condition::Any));
        // Enforced by the kernel from boot until BFE starts, when the block above takes over (kill-switch-windows.md,
        // "The boot window").
        filters.push(block(
            Key::new(KeyKind::BootTimeBlockAll, family),
            connect,
            Condition::Any,
        ));
    }
    let server = Family::of(server_ip);
    filters.push(permit(
        Key::new(KeyKind::Server, server),
        Layer::connect(server),
        Condition::RemoteIp(server_ip),
    ));
    CoverSpec {
        provider: PROVIDER_GUID,
        sublayer: SUBLAYER_GUID,
        pre_delete: replaced_at_engage(lockdown_keys()),
        filters,
        // Fail-fatal caller; see `StaleKeyPolicy::Fail`.
        stale_key: StaleKeyPolicy::Fail,
    }
}

/// The filters of the standing cover that say the same whatever the connect is for: the permit for `programs` and what
/// keeps the computer on its link ([`entries`]).
fn refreshed_filters(family: Family, programs: Option<&ProgramIds>) -> Vec<FilterSpec> {
    let programs = programs.map(|programs| {
        permit(
            Key::new(KeyKind::Programs, family),
            Layer::connect(family),
            Condition::Programs(programs.clone()),
        )
    });
    let of_the_link = entries(family).into_iter().map(|entry| {
        let filter = match entry.action {
            Action::Permit => permit,
            Action::Block => block,
        };
        filter(Key::of_entry(&entry), entry.layer(), entry.condition.into())
    });
    programs.into_iter().chain(of_the_link).collect()
}

/// What [`admit_own_traffic`] puts in the place of what a cover that stands in `families` has under the same keys.
fn build_refresh_spec(families: &[Family], programs: &ProgramIds) -> CoverSpec {
    CoverSpec {
        provider: PROVIDER_GUID,
        sublayer: SUBLAYER_GUID,
        pre_delete: replaced_at_refresh(families),
        filters: families
            .iter()
            .flat_map(|&family| refreshed_filters(family, Some(programs)))
            .collect(),
        // Its caller aborts the start, and the cover that stands stays as it was.
        stale_key: StaleKeyPolicy::Fail,
    }
}

/// The loopback permits of a cover, under the kinds it has for them. `flag` and `net` are two matches for one connect:
/// `IS_LOOPBACK` is not reliably set at ALE_AUTH_CONNECT in CI's elevated lane, and the connect's destination range
/// classifies deterministically. A loopback connect is authorized at RECV_ACCEPT too, where the remote address is the
/// peer; permitting only at CONNECT denies the accept side and breaks the loopback SOCKS5 data plane. Multicast over
/// loopback matches none of these, and the standing cover permits it by [`entries`].
fn loopback_permits(flag: KeyKind, net: KeyKind, accept: KeyKind) -> Vec<FilterSpec> {
    let of_family = |family| {
        let range = Condition::LoopbackNet(match family {
            Family::V4 => std::net::Ipv4Addr::LOCALHOST.into(),
            Family::V6 => std::net::Ipv6Addr::LOCALHOST.into(),
        });
        [
            permit(Key::new(flag, family), Layer::connect(family), Condition::Loopback),
            permit(Key::new(net, family), Layer::connect(family), range.clone()),
            permit(Key::new(accept, family), Layer::recv_accept(family), range),
        ]
    };
    Family::ALL.into_iter().flat_map(of_family).collect()
}

fn permit(key: Key, layer: Layer, condition: Condition) -> FilterSpec {
    filter(key, layer, Action::Permit, condition, PERMIT_WEIGHT)
}

fn block(key: Key, layer: Layer, condition: Condition) -> FilterSpec {
    filter(key, layer, Action::Block, condition, BLOCK_WEIGHT)
}

fn filter(key: Key, layer: Layer, action: Action, condition: Condition, weight: u8) -> FilterSpec {
    FilterSpec {
        guid: key.guid(),
        layer,
        action,
        condition,
        weight,
        lifetime: key.lifetime(),
        at_engage: key.kind.at_engage(),
    }
}

// --- engage layer ---

/// `FWP_E_ALREADY_EXISTS` as the Win32 DWORD the FWPM `*Add0` functions return (the `windows` crate exposes the
/// constant only as an `HRESULT`).
const FWP_E_ALREADY_EXISTS_DWORD: u32 = 0x8032_0009;

/// `FWP_E_FILTER_NOT_FOUND` as the Win32 DWORD `FwpmFilterDeleteByKey0` returns. A delete that finds nothing is benign
/// for the failure verdict: the filter was never installed or a prior release removed it.
pub(crate) const FWP_E_FILTER_NOT_FOUND_DWORD: u32 = 0x8032_0003;

/// Classify one `FwpmFilterDeleteByKey0` return code by what the delete observed. The single place a code becomes a
/// verdict: both folds below derive from it, so "does anything still fail?" and "what did the empty answers prove?"
/// cannot disagree about which code meant what.
///
/// Exhaustive by cause: only `ERROR_SUCCESS` is a removal, only `FWP_E_FILTER_NOT_FOUND` is an empty answer, and
/// everything else (access denied, an RPC failure, an unknown code) is [`KeyOutcome::Failed`], which proves nothing.
fn classify_delete_code(code: u32) -> KeyOutcome {
    if code == ERROR_SUCCESS.0 {
        KeyOutcome::Removed
    } else if code == FWP_E_FILTER_NOT_FOUND_DWORD {
        KeyOutcome::NotFound
    } else {
        KeyOutcome::Failed
    }
}

/// The first genuine failure among `(what, code)` pairs: one [`classify_delete_code`] calls [`KeyOutcome::Failed`].
/// Pure and total over the slice, so a caller that issues every delete before calling this has no short-circuit.
fn first_delete_failure<T: AsRef<str>>(codes: &[(T, u32)]) -> Option<RoutingError> {
    codes.iter().find_map(|(what, code)| match classify_delete_code(*code) {
        KeyOutcome::Removed | KeyOutcome::NotFound => None,
        KeyOutcome::Failed => Some(RoutingError::RouteSetup(format!(
            "{} delete failed: 0x{code:08x}",
            what.as_ref()
        ))),
    })
}

/// WFP-backed cover guard. Drop deletes the filters it installed by GUID, while its install is the latest
/// ([`InstallStamp`]); the stamp's [`CoverKind`] selects the GUID set.
pub struct Cover {
    /// `None` once `detach` has taken and closed the engine, which makes `Drop` a no-op.
    engine: Option<HANDLE>,
    stamp: InstallStamp,
}

// SAFETY: the FWPM engine handle is owned exclusively by this guard and only
// touched in `engage`, `detach` and `Drop`. Sending it between threads is sound; FWPM
// engine handles are not thread-affine.
unsafe impl Send for Cover {}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Map a FWPM `u32` return to a `Result`. **FWPM functions return a bare `u32`
/// Win32 error code — never an `HRESULT` or `windows::core::Result`.**
fn wfp_check(code: u32, what: &str) -> Result<(), RoutingError> {
    if code == ERROR_SUCCESS.0 {
        Ok(())
    } else {
        Err(RoutingError::RouteSetup(format!("{what} failed: 0x{code:08x}")))
    }
}

/// As [`wfp_check`], but a duplicate add (`FWP_E_ALREADY_EXISTS`) is also OK: re-engaging over an unswept cover is
/// idempotent.
///
/// Only for objects whose content is fixed by their key: the provider, the sublayer, and the filters that an engage keeps
/// ([`AtEngage::Keep`]).
fn ok_or_exists(code: u32, what: &str) -> Result<(), RoutingError> {
    if code == FWP_E_ALREADY_EXISTS_DWORD {
        return Ok(());
    }
    wfp_check(code, what)
}

/// Issue every key in `pre_delete`, then fold the codes under `policy`. Called from inside both engages' transactions,
/// so the deletes and the adds that follow are one atomic unit.
///
/// Shared so "which codes are benign" has one answer: a pre-delete that finds nothing is benign (the ordinary first
/// engage, and the "removed" reading of a spent twin), and [`first_delete_failure`] whitelists exactly that. What a
/// genuine failure costs differs by cover, so `policy` is a parameter ([`StaleKeyPolicy`]).
///
/// # Safety
///
/// `engine` must be a live FWPM engine handle inside an open transaction.
#[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
unsafe fn issue_pre_deletes(engine: HANDLE, pre_delete: &[Key], policy: StaleKeyPolicy) -> Result<(), RoutingError> {
    let codes: Vec<(String, u32)> = pre_delete
        .iter()
        .map(|key| (key.label(), FwpmFilterDeleteByKey0(engine, &key.guid())))
        .collect();
    pre_delete_verdict(policy, &codes)
}

/// Whether a pre-delete's codes fail the engage. Pure and separate from the FFI so the rule that decides whether a kill
/// switch arms is table-tested, not buried in an `unsafe` block. Reads [`first_delete_failure`], the fold every sweep
/// uses.
fn pre_delete_verdict<T: AsRef<str>>(policy: StaleKeyPolicy, codes: &[(T, u32)]) -> Result<(), RoutingError> {
    let Some(e) = first_delete_failure(codes) else {
        return Ok(());
    };
    if policy.refuses_a_stale_key() {
        return Err(e);
    }
    tracing::warn!(
        error = &e as &dyn std::error::Error,
        "fail-closed cover refresh could not clear a key; keeping the stale filter rather \
         than failing the engage, which would leave the host with no cover at all"
    );
    Ok(())
}

#[allow(clippy::disallowed_methods)] // THIS is the sanctioned FWPM call site
pub fn engage(
    lock: &CoverLock,
    server_ip: IpAddr,
    resolver_ip: Option<IpAddr>,
    _owner: Option<(u32, u32)>,
) -> Result<Cover, RoutingError> {
    let spec = build_cover_spec(server_ip, resolver_ip);
    unsafe {
        // A non-dynamic engine session (`session = None`): a dynamic one would delete our filters when this process
        // exits, reopening the leak mid-cutover. Persistent filters survive a crash and are swept by `recover_cover`.
        let mut engine = HANDLE::default();
        wfp_check(
            FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut engine),
            "FwpmEngineOpen0",
        )?;

        // Any failure aborts the transaction and closes the engine before returning.
        let result = (|| -> Result<InstallStamp, RoutingError> {
            wfp_check(FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0")?;
            // Refresh the runtime-valued permits in this transaction.
            issue_pre_deletes(engine, &spec.pre_delete, spec.stale_key)?;
            add_provider(engine, spec.provider)?;
            add_sublayer(engine, spec.sublayer, spec.provider)?;
            for f in &spec.filters {
                add_filter(engine, spec.provider, spec.sublayer, f, spec.stale_key)?;
            }
            wfp_check(FwpmTransactionCommit0(engine), "FwpmTransactionCommit0")?;
            Ok(lock.stamp_install(CoverKind::Transient))
        })();

        match result {
            Ok(stamp) => Ok(Cover {
                engine: Some(engine),
                stamp,
            }),
            Err(e) => {
                let _ = FwpmTransactionAbort0(engine);
                let _ = FwpmEngineClose0(engine);
                Err(e)
            }
        }
    }
}

#[allow(clippy::disallowed_methods)] // THIS is the sanctioned FWPM call site
pub fn engage_lockdown(
    lock: &CoverLock,
    server_ip: IpAddr,
    tun_luid: u64,
    own: Option<&OwnPrograms>,
    owner: Option<(u32, u32)>,
) -> Result<Cover, RoutingError> {
    let programs = own.and_then(ProgramIds::of);
    let spec = build_lockdown_spec(server_ip, tun_luid, programs.as_ref());
    unsafe {
        let mut engine = HANDLE::default();
        wfp_check(
            FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut engine),
            "FwpmEngineOpen0",
        )?;
        let result = (|| -> Result<InstallStamp, RoutingError> {
            wfp_check(FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0")?;
            // Delete every key whose filter may be another one than this build's (`AtEngage::Replace`) before the adds,
            // in this transaction, so that what stands afterwards over an adopted cover is what this engage means.
            //
            // The fatality `issue_pre_deletes` applies covers all of them. Each key has its own label, so the abort
            // says which one failed. The cost: if a boot-time key's delete ever returns a third code, every
            // engage on an armed host fails and the user cannot connect until it is diagnosed. That is the accepted
            // direction, because the transaction aborts, nothing is opened, and the failure is "cannot connect", never
            // "leaks". Arming a twin that was never re-armed would be a silent `Ok` over a switch that stopped working.
            //
            // An abort restores the FWPM object store; whether it restores a twin's boot-time policy record is
            // undocumented, so an abort can leave the next boot's pre-BFE window uncovered, a failure to protect, never
            // a leak of live traffic.
            issue_pre_deletes(engine, &spec.pre_delete, spec.stale_key)?;
            // Idempotent over an unswept cover: the provider, the sublayer and the kept floor (the persistent block-all
            // pair and the loopback permits at the ALE layers, whose conditions are fixed by their keys) re-add
            // benignly through `ok_or_exists`. Every other filter was pre-deleted above, so `add_filter`'s strict arm
            // never fires here.
            add_provider(engine, spec.provider)?;
            add_sublayer(engine, spec.sublayer, spec.provider)?;
            for f in &spec.filters {
                add_filter(engine, spec.provider, spec.sublayer, f, spec.stale_key)?;
            }
            let stamp = commit_and_record(engine, lock, owner)?;
            // A commit code is not evidence about a boot-time key, so read the twins back out of the boot-time view
            // before claiming the switch is armed (`verify_boottime_twins`). The record is already written by then
            // (`commit_and_record`).
            verify_boottime_twins(engine)?;
            Ok(stamp)
        })();
        match result {
            Ok(stamp) => Ok(Cover {
                engine: Some(engine),
                stamp,
            }),
            Err(e) => {
                let _ = FwpmTransactionAbort0(engine);
                let _ = FwpmEngineClose0(engine);
                Err(e)
            }
        }
    }
}

/// Commit the lockdown transaction and persist the [`super::boottime_witness`] as one step.
///
/// The fact the record describes becomes true when `FwpmTransactionCommit0` returns `ERROR_SUCCESS`: the twins are in
/// the store and the cover is in force, and every later statement can fail over a cover that still stands
/// ([`verify_boottime_twins`]). Recording after the whole engage returned `Ok` would lose the record on a read-back
/// failure, for the host the record exists to cover: one whose sibling is later removed by something that is not a
/// sweep, so no sweep ever held the evidence.
///
/// Gated on [`STANDING_COVER_ARMS_BOOT_TIME`], so retiring the twins retires the record.
///
/// The install is stamped at the commit too: the read-back after it can fail over a cover that stands, and a guard held
/// from an earlier install must not then delete it.
#[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
unsafe fn commit_and_record(
    engine: HANDLE,
    lock: &CoverLock,
    owner: Option<(u32, u32)>,
) -> Result<InstallStamp, RoutingError> {
    wfp_check(FwpmTransactionCommit0(engine), "FwpmTransactionCommit0")?;
    let stamp = lock.stamp_install(CoverKind::Lockdown);
    if STANDING_COVER_ARMS_BOOT_TIME {
        super::boottime_witness::record_armed(lock, owner);
    }
    Ok(stamp)
}

#[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
unsafe fn add_provider(engine: HANDLE, key: GUID) -> Result<(), RoutingError> {
    let mut name = wide("Hole fail-closed cover");
    let provider = FWPM_PROVIDER0 {
        providerKey: key,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            description: PWSTR::null(),
        },
        flags: FWPM_PROVIDER_FLAG_PERSISTENT,
        ..Default::default()
    };
    ok_or_exists(FwpmProviderAdd0(engine, &provider, None), "FwpmProviderAdd0")
}

#[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
unsafe fn add_sublayer(engine: HANDLE, key: GUID, provider: GUID) -> Result<(), RoutingError> {
    let mut name = wide("Hole fail-closed cover");
    let mut provider_key = provider;
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: key,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            description: PWSTR::null(),
        },
        flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
        providerKey: &mut provider_key,
        weight: 0xffff,
        ..Default::default()
    };
    ok_or_exists(FwpmSubLayerAdd0(engine, &sublayer, None), "FwpmSubLayerAdd0")
}

#[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
unsafe fn add_filter(
    engine: HANDLE,
    provider: GUID,
    sublayer: GUID,
    f: &FilterSpec,
    policy: StaleKeyPolicy,
) -> Result<(), RoutingError> {
    let layer = layer_guid(f.layer);
    let action_type = match f.action {
        Action::Permit => FWP_ACTION_PERMIT,
        Action::Block => FWP_ACTION_BLOCK,
    };
    // Lifetime flag (`FilterLifetime`), plus CLEAR_ACTION_RIGHT on the boot-time arm only, which makes a twin's block
    // soft. Hardness governs only cross-sublayer arbitration. No persistent filter sets the flag, so every persistent
    // action is hard and arbitration within the sublayer is by weight: the permits beat the block-all by weight (the
    // wireguard-windows recipe, kill-switch-windows.md#the-filter-set). Setting the flag on the permits and not on the
    // block-all makes the block-all veto every permit. `FilterLifetime::filter_flags` is the only producer of these bits; writing them here
    // would install a filter whose key no sweep classifies.
    let flags = f.lifetime.filter_flags();

    // Keep-alive bindings: `FWPM_FILTER0` holds raw pointers into these, which must outlive the `FwpmFilterAdd0` call.
    let mut name = wide("Hole fail-closed filter");
    let mut provider_key = provider;
    let mut v6buf = FWP_BYTE_ARRAY16 { byteArray16: [0u8; 16] };
    // Keep-alive for the addr+mask structs the LoopbackNet arms point at; FWPM copies the pointee during
    // FwpmFilterAdd0.
    let mut v4mask = FWP_V4_ADDR_AND_MASK::default();
    let mut v6mask = FWP_V6_ADDR_AND_MASK::default();
    // Placeholders, overwritten in the matching arm before the pointer is taken; declared here to outlive the FFI call.
    #[allow(unused_assignments)]
    let mut luid_buf: u64 = 0; // keep-alive for FWP_UINT64's *mut u64
    let mut app_ids: Vec<FWP_BYTE_BLOB> = Vec::new();
    let mut link_masks = link::Masks::default();
    let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
    match &f.condition {
        Condition::Loopback => conditions.push(link::loopback()),
        Condition::LoopbackMulticast(family) => conditions = link::loopback_multicast(*family, &mut link_masks),
        Condition::LoopbackGroup => conditions = link::loopback_to_a_group(),
        // IP_REMOTE_ADDRESS against the loopback range (layer-independent). addr and mask are host byte order, like
        // the RemoteIp(V4) arm's `u32::from`.
        Condition::LoopbackNet(IpAddr::V4(_)) => {
            v4mask.addr = 0x7F00_0000; // 127.0.0.0
            v4mask.mask = 0xFF00_0000; // /8
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_V4_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v4AddrMask: &mut v4mask,
                    },
                },
            });
        }
        Condition::LoopbackNet(IpAddr::V6(_)) => {
            v6mask.addr = std::net::Ipv6Addr::LOCALHOST.octets(); // ::1
            v6mask.prefixLength = 128;
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_V6_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v6AddrMask: &mut v6mask,
                    },
                },
            });
        }
        Condition::RemoteIp(IpAddr::V4(v4)) => conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                // WFP expects the address in host byte order; `u32::from`
                // yields exactly that (first octet most-significant).
                Anonymous: FWP_CONDITION_VALUE0_0 { uint32: u32::from(*v4) },
            },
        }),
        Condition::RemoteIp(IpAddr::V6(v6)) => {
            v6buf.byteArray16 = v6.octets();
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_ARRAY16_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        byteArray16: &mut v6buf,
                    },
                },
            });
        }
        // Resolver permit: address, protocol and port, ANDed on one filter (see the `Condition` doc).
        Condition::RemoteIpPortTcp(IpAddr::V4(v4), port) => {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint32: u32::from(*v4) },
                },
            });
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: IPPROTO_TCP },
                },
            });
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: *port },
                },
            });
        }
        Condition::RemoteIpPortTcp(IpAddr::V6(v6), port) => {
            v6buf.byteArray16 = v6.octets();
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_ARRAY16_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        byteArray16: &mut v6buf,
                    },
                },
            });
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: IPPROTO_TCP },
                },
            });
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: *port },
                },
            });
        }
        // FWP_UINT64 carries a `*mut u64`; `luid_buf` is its keep-alive.
        Condition::LocalInterface(luid) => {
            luid_buf = *luid;
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT64,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint64: &mut luid_buf },
                },
            });
        }
        // Conditions on one field hold when any of them does. Every blob is in place before a condition points at one.
        Condition::Programs(programs) => {
            app_ids.extend(programs.iter().map(AppId::blob));
            conditions.extend(app_ids.iter_mut().map(|blob| FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: blob },
                },
            }));
        }
        Condition::Link(message) => conditions = link::message(message, &mut link_masks),
        Condition::Group => conditions.extend(link::to_a_group()),
        Condition::Any => {}
    }

    let filter = FWPM_FILTER0 {
        filterKey: f.guid,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            description: PWSTR::null(),
        },
        flags,
        providerKey: &mut provider_key,
        layerKey: layer,
        subLayerKey: sublayer,
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: f.weight },
        },
        numFilterConditions: conditions.len() as u32,
        filterCondition: if conditions.is_empty() {
            std::ptr::null_mut()
        } else {
            conditions.as_mut_ptr()
        },
        action: FWPM_ACTION0 {
            r#type: action_type,
            ..Default::default()
        },
        ..Default::default()
    };
    let code = FwpmFilterAdd0(engine, &filter, None, None);
    // `FWP_E_ALREADY_EXISTS` is benign for a filter whose content is fixed by its key, and never for one
    // that an engage replaces. Both engages pre-delete every such key, so the strict arm is unreachable
    // while that holds; it makes a key dropping out of a pre-delete list fail loudly instead of silently reinstating
    // what the previous engage stored.
    //
    // Gated on the same `policy` as the pre-delete: under `Degrade` the pre-delete failure that could put us here has
    // already been warned, and failing now would cost the cover.
    //
    // A boot-time filter has no safe `Degrade` arm, and this is the one pairing `FilterLifetime` does not couple:
    // lifetime-to-flag-bits is one value, lifetime-to-stale-key-policy is two, chosen at different sites. Under
    // `Degrade` a boot-time twin would go through `ok_or_exists` and a twin spent by a previous boot would be silently
    // kept. `every_boot_time_filter_belongs_to_a_spec_that_fails_on_a_stale_key` guards the specs that exist; this
    // assertion guards the ones that do not yet.
    debug_assert!(
        f.lifetime != FilterLifetime::BOOT_TIME || policy.refuses_a_stale_key(),
        "boot-time filter {:?} submitted under {:?}: a duplicate add would be downgraded to Ok and \
         a twin spent by the boot it covered kept in place",
        f.guid,
        policy
    );
    if f.at_engage.replaces() && policy.refuses_a_stale_key() {
        wfp_check(code, "FwpmFilterAdd0")
    } else {
        ok_or_exists(code, "FwpmFilterAdd0")
    }
}

impl Cover {
    /// Release this process's claim on the cover without disengaging it: close the FWPM engine handle and empty the
    /// guard, so `Drop` deletes no filter.
    ///
    /// Safe because the engine session owns none of the cover's objects: `engage` and `engage_lockdown` pass no
    /// `FWPM_SESSION0`, so the session is non-dynamic, and only a dynamic session's objects are deleted when it ends.
    /// The lifetime flags answer a different question, which objects survive a BFE restart or a reboot. The provider,
    /// the sublayer and every persistent filter are re-added by BFE at every start, which is what keeps covering the
    /// running host after this returns. The boot-time twins are not in force while BFE runs, so they add nothing to the
    /// coverage handed off here.
    pub(crate) fn detach(mut self) {
        let engine = self.engine.take().expect("a live cover holds its engine");
        // SAFETY: `engine` is a live FWPM engine handle owned solely by this
        // guard, and taking it from `self` leaves `Drop` nothing to close, so
        // it cannot be closed twice.
        unsafe {
            #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
            let rc = FwpmEngineClose0(engine);
            if rc != ERROR_SUCCESS.0 {
                tracing::warn!("FwpmEngineClose0 failed while detaching a cover: 0x{rc:08x}");
            }
        }
    }
}

impl Cover {
    /// Delete the filters of this guard's kind.
    fn delete_filters(lock: &CoverLock, engine: HANDLE, kind: CoverKind) {
        match kind {
            // Transient: today's full sweep (filters + sublayer + provider).
            CoverKind::Transient => {
                let _ = unsafe { delete_all(engine) };
            }
            // Lockdown: the witnessed sweep `disengage_lockdown`, so the boot-time record is written. The
            // shared sublayer/provider are owned by the transient sweep. A user stop RELIES on this Drop to open
            // the host, and Drop cannot return an error, so a failure is warned: silence there is
            // indistinguishable from a clean release.
            CoverKind::Lockdown => {
                if let Err(e) = super::disengage_lockdown(lock) {
                    tracing::warn!(
                        error = &e as &dyn std::error::Error,
                        "lockdown cover release failed; egress may still be blocked"
                    );
                }
            }
        }
    }

    fn close_engine(engine: HANDLE) {
        unsafe {
            #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
            let rc = FwpmEngineClose0(engine);
            if rc != ERROR_SUCCESS.0 {
                // Leaks the handle for the life of the process; the deletes
                // above already committed, so the host's posture is unaffected.
                tracing::warn!("FwpmEngineClose0 failed: 0x{rc:08x}");
            }
        }
    }

    pub(crate) fn stamp(&self) -> &InstallStamp {
        &self.stamp
    }
}

impl Drop for Cover {
    fn drop(&mut self) {
        let Some(engine) = self.engine.take() else {
            return;
        };
        let kind = self.stamp.kind();
        self.stamp
            .release_on_drop(|lock| Self::delete_filters(lock, engine, kind));
        Self::close_engine(engine);
    }
}

/// Delete the volatile TUN-interface permit pair ([`KeyKind::Tun`]); `failclosed::delete_tun_permit` says
/// why. Idempotent. A code that is neither success nor not-found means a filter is still installed, so it is folded
/// through [`first_delete_failure`] and warned, as in [`disengage_lockdown`] and [`delete_all`].
#[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
pub fn delete_tun_permit(_lock: &CoverLock) {
    unsafe {
        let mut engine = HANDLE::default();
        let rc = FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut engine);
        if rc != ERROR_SUCCESS.0 {
            tracing::warn!(
                code = format!("0x{rc:08x}"),
                "FwpmEngineOpen0 failed: could not delete a stale TUN permit"
            );
            return;
        }
        let codes: Vec<(String, u32)> = Family::ALL
            .map(|family| Key::new(KeyKind::Tun, family))
            .iter()
            .map(|key| (key.label(), FwpmFilterDeleteByKey0(engine, &key.guid())))
            .collect();
        if let Some(e) = first_delete_failure(&codes) {
            tracing::warn!(error = &e as &dyn std::error::Error, "stale TUN permit delete left a filter installed; a later adapter reusing this LUID would inherit unconditional egress");
        }
        let _ = FwpmEngineClose0(engine);
    }
}

/// Delete the permits that prove no cover ([`Key::proves_the_cover`]), where nothing that does is installed;
/// `failclosed::delete_leftover_permits` says why. The read and the deletes are one read-write transaction: the cover
/// lock is one state directory's, and a bridge of another one may engage in between.
///
/// Best effort: a failure is warned, rolls the deletes back and leaves the permits to the next start.
#[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
pub fn delete_leftover_permits(_lock: &CoverLock) {
    unsafe {
        let mut engine = HANDLE::default();
        let rc = FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut engine);
        if rc != ERROR_SUCCESS.0 {
            tracing::warn!(
                code = format!("0x{rc:08x}"),
                "FwpmEngineOpen0 failed: could not look for permits that a cover left behind"
            );
            return;
        }
        let result = (|| -> Result<Vec<Key>, RoutingError> {
            wfp_check(FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0")?;
            let removed = remove_leftover_permits(
                |guid| filter_code(engine, guid),
                |guid| FwpmFilterDeleteByKey0(engine, guid),
            )?;
            wfp_check(FwpmTransactionCommit0(engine), "FwpmTransactionCommit0")?;
            Ok(removed)
        })();
        match result {
            Ok(removed) if removed.is_empty() => {}
            Ok(removed) => tracing::info!(
                count = removed.len(),
                "removed the permits that a lifted lockdown cover left behind"
            ),
            Err(e) => {
                let _ = FwpmTransactionAbort0(engine);
                tracing::warn!(
                    error = &e as &dyn std::error::Error,
                    "could not remove the permits that a lifted lockdown cover left behind"
                );
            }
        }
        let _ = FwpmEngineClose0(engine);
    }
}

/// The body of [`delete_leftover_permits`], over the two by-key calls it makes. Gives the keys that had a filter.
fn remove_leftover_permits(
    read: impl FnMut(&GUID) -> u32,
    mut delete: impl FnMut(&GUID) -> u32,
) -> Result<Vec<Key>, RoutingError> {
    use crate::routing::CoverPresence;
    match presence_of_the_lockdown_cover(read).0 {
        CoverPresence::Absent => {}
        CoverPresence::Live
        | CoverPresence::Recorded { .. }
        | CoverPresence::Indeterminate
        | CoverPresence::Unreachable
        | CoverPresence::NotPermitted => return Ok(Vec::new()),
    }
    let codes: Vec<(Key, u32)> = lockdown_keys()
        .into_iter()
        .filter(|key| !key.proves_the_cover())
        .map(|key| (key, delete(&key.guid())))
        .collect();
    let labelled: Vec<(String, u32)> = codes.iter().map(|(key, code)| (key.label(), *code)).collect();
    if let Some(e) = first_delete_failure(&labelled) {
        return Err(e);
    }
    let removed = codes
        .into_iter()
        .filter(|(_, code)| classify_delete_code(*code) == KeyOutcome::Removed);
    Ok(removed.map(|(key, _)| key).collect())
}

/// Classify a presence probe's outcome. Pure and total, so the rule is table-tested without an engine.
///
/// `engine_opened` false is [`CoverPresence::Unreachable`](crate::routing::CoverPresence::Unreachable): the firewall
/// could not be asked. Otherwise any `ERROR_SUCCESS` means at least one filter that proves the cover is installed
/// ([`CoverPresence::Live`](crate::routing::CoverPresence::Live) is "any residue"), every code being the literal
/// [`FWP_E_FILTER_NOT_FOUND_DWORD`] means a clean host, and anything else is
/// [`CoverPresence::Indeterminate`](crate::routing::CoverPresence::Indeterminate).
///
/// Only that literal code produces `Absent`, so a DACL-denied read can never be mistaken for a clean host, whatever an
/// unelevated `FwpmFilterGetByKey0` does.
pub(crate) fn classify_presence(engine_opened: bool, codes: &[u32]) -> crate::routing::CoverPresence {
    use crate::routing::CoverPresence;
    if !engine_opened {
        return CoverPresence::Unreachable;
    }
    if codes.contains(&ERROR_SUCCESS.0) {
        return CoverPresence::Live;
    }
    if codes.iter().all(|&c| c == FWP_E_FILTER_NOT_FOUND_DWORD) {
        return CoverPresence::Absent;
    }
    CoverPresence::Indeterminate
}

/// Ask WFP whether a standing lockdown cover, or any residue of one, is installed, by querying every key that proves one
/// ([`Key::proves_the_cover`]) with `FwpmFilterGetByKey0`. `state_dir` is unused: the lockdown GUIDs are compile-time
/// constants, so this answers "is a Hole lockdown cover present", never "is it mine"
/// (docs/contributing/architecture/kill-switch-recovery.md).
///
/// A failed engine open means the Base Filtering Engine could not be reached (BFE not yet running, or an RPC failure),
/// not "not elevated": FWPM opens without elevation.
///
/// The two boot-time block-all GUIDs are queried too. A by-key GET sees a live boot-time filter
/// (`boottime_privileged_tests`, `get_by_key AFTER add`), so a host holding a twin reads
/// [`CoverPresence::Live`](crate::routing::CoverPresence::Live). The load-bearing half is the negative:
/// [`classify_presence`] returns `Absent` only when every code is the literal not-found, so a boot-time key answering
/// anything unexpected would flip an otherwise clean host to `Indeterminate`. The clean-host and engaged-host ends are
/// covered by `windows_lockdown_permits_server_ip_and_blocks_other_egress` (`Absent` before engage, `Live` while held),
/// both taken with these GUIDs in the probe list.
#[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
pub fn lockdown_cover_presence(_state_dir: &Path) -> crate::routing::CoverPresence {
    unsafe {
        let mut engine = HANDLE::default();
        let rc = FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut engine);
        if rc != ERROR_SUCCESS.0 {
            tracing::warn!(
                code = format!("0x{rc:08x}"),
                "FwpmEngineOpen0 failed: the firewall could not be asked whether a lockdown cover is present"
            );
            return classify_presence(false, &[]);
        }
        let (presence, codes) = presence_of_the_lockdown_cover(|guid| filter_code(engine, guid));
        let _ = FwpmEngineClose0(engine);

        if presence == crate::routing::CoverPresence::Indeterminate {
            tracing::warn!(
                codes = ?codes.iter().map(|c| format!("0x{c:08x}")).collect::<Vec<_>>(),
                "lockdown presence probe returned an unusable answer"
            );
        }
        presence
    }
}

/// The names of the filters of either cover that the firewall holds, those that prove no cover included, or why it could
/// not be asked. For the privileged tests' Hole-state oracle (`test_utils::held_covers`).
#[cfg(any(test, feature = "test-utils"))]
#[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
pub(crate) fn held_filters() -> Vec<String> {
    unsafe {
        let mut engine = HANDLE::default();
        let rc = FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut engine);
        if rc != ERROR_SUCCESS.0 {
            return vec![format!("unknown filters: FwpmEngineOpen0 failed (0x{rc:08x})")];
        }
        let held = lockdown_keys()
            .into_iter()
            .chain(transient_keys())
            .filter_map(|key| match filter_code(engine, &key.guid()) {
                FWP_E_FILTER_NOT_FOUND_DWORD => None,
                code => Some(format!("{} (0x{code:08x})", key.label())),
            })
            .collect();
        let _ = FwpmEngineClose0(engine);
        held
    }
}

/// Whether the standing cover is there, and the codes that say so: one by-key `read` for every key that proves it.
fn presence_of_the_lockdown_cover(mut read: impl FnMut(&GUID) -> u32) -> (crate::routing::CoverPresence, Vec<u32>) {
    let codes: Vec<u32> = lockdown_keys()
        .into_iter()
        .filter(|key| key.proves_the_cover())
        .map(|key| read(&key.guid()))
        .collect();
    (classify_presence(true, &codes), codes)
}

/// The code `FwpmFilterGetByKey0` answers for `key`.
///
/// # Safety
///
/// `engine` must be a live FWPM engine handle.
#[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
unsafe fn filter_code(engine: HANDLE, key: &GUID) -> u32 {
    let mut out: *mut FWPM_FILTER0 = std::ptr::null_mut();
    let code = FwpmFilterGetByKey0(engine, key, &mut out);
    if !out.is_null() {
        let mut p = out as *mut core::ffi::c_void;
        FwpmFreeMemory0(&mut p);
    }
    code
}

/// See [`super::admit_own_traffic`]. One transaction, so the cover has every filter at every moment.
#[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
pub fn admit_own_traffic(_lock: &CoverLock, own: Option<&OwnPrograms>) -> Result<(), RoutingError> {
    let Some(programs) = own.and_then(ProgramIds::of) else {
        return Ok(());
    };
    unsafe {
        let mut engine = HANDLE::default();
        wfp_check(
            FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut engine),
            "FwpmEngineOpen0",
        )?;
        let result = (|| -> Result<(), RoutingError> {
            if !may_change(FwpmTransactionBegin0(engine, 0))? {
                tracing::warn!("this process may not change the firewall, so a kill switch that is on stays as it is");
                return Ok(());
            }
            let spec = build_refresh_spec(&blocked_families(|guid| filter_code(engine, guid))?, &programs);
            issue_pre_deletes(engine, &spec.pre_delete, spec.stale_key)?;
            for f in &spec.filters {
                add_filter(engine, spec.provider, spec.sublayer, f, spec.stale_key)?;
            }
            wfp_check(FwpmTransactionCommit0(engine), "FwpmTransactionCommit0")
        })();
        if result.is_err() {
            let _ = FwpmTransactionAbort0(engine);
        }
        let _ = FwpmEngineClose0(engine);
        result
    }
}

/// Whether this process may change filters, by the code of the `begin` of a transaction. One without elevation may not,
/// and can still connect where nothing blocks.
fn may_change(begin: u32) -> Result<bool, RoutingError> {
    if begin == ERROR_ACCESS_DENIED.0 {
        return Ok(false);
    }
    wfp_check(begin, "FwpmTransactionBegin0").map(|()| true)
}

/// The families whose block-all stands, by one by-key `read` each.
fn blocked_families(mut read: impl FnMut(&GUID) -> u32) -> Result<Vec<Family>, RoutingError> {
    let mut blocked = Vec::new();
    for family in Family::ALL {
        let block_all = Key::new(KeyKind::BlockAll, family);
        match read(&block_all.guid()) {
            code if code == ERROR_SUCCESS.0 => blocked.push(family),
            FWP_E_FILTER_NOT_FOUND_DWORD => {}
            code => {
                return Err(RoutingError::RouteSetup(format!(
                    "{} could not be read: 0x{code:08x}",
                    block_all.label()
                )))
            }
        }
    }
    Ok(blocked)
}

/// Fail-loud disengage for the startup sweep and the standing guard's `Drop`. Deletes all lockdown and
/// App-ID filters by their fixed GUIDs (idempotent: a "not found" delete is a no-op).
///
/// The outcome carries a failure in two cases: the engine open failed, so nothing was issued (BFE is not running or RPC
/// failed; not "not elevated", since FWPM opens without elevation), or a delete of a listed key was refused (a code
/// neither success nor not-found, per [`first_delete_failure`]; an unelevated run opens the engine but cannot write).
/// An `Ok` over a refused cover key would say that the host is open while the kill switch is engaged. A refused delete of an unlisted filter (one
/// enumeration found) fails nothing: it is reported through [`Clearance::refused_strangers`]
/// ([`KeyRole::refusal_fails_the_sweep`]).
///
/// Returns a [`SweepOutcome`], not the facade's `Result`; the facade (`failclosed::disengage_lockdown`) turns it into
/// `Ok(Clearance)` or `Err`. The [`Clearance`] is not a bare unit, for the reason [`release_all`]'s is: a boot-time key
/// answers not-found on any boot where its object is not live, so a sweep in a boot where the bridge never engaged
/// learns nothing about what may sit behind those two keys. An unproven twin does not fail the disengage
/// ([`Clearance`]).
pub(super) fn disengage_lockdown(_lock: &CoverLock, witness: ArmingWitness) -> SweepOutcome {
    let (swept, provider) = unsafe {
        let mut engine = HANDLE::default();
        #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
        let rc = FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut engine);
        if rc != ERROR_SUCCESS.0 {
            return sweep_unreachable(rc, witness, DISENGAGE_UNREACHABLE);
        }
        // Every delete is issued before any code is inspected, as in `release_all`, and the key rides along with its
        // code, so the clearance is folded from the same observation as the failure verdict.
        #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
        let swept: Vec<(SweptKey, u32)> = lockdown_keys()
            .into_iter()
            .map(|key| (key.into(), FwpmFilterDeleteByKey0(engine, &key.guid())))
            .collect();
        // The version-independent half: boot-time filters under our provider that no list names (another build's), found by
        // enumeration after the by-key pass has taken everything a list names.
        let provider = sweep_provider(engine);
        #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
        let _ = FwpmEngineClose0(engine);
        (swept, provider)
    };
    disengage_verdict(&swept, &provider, witness)
}

/// Whether a lockdown disengage may report success. Pure and separate from the FFI, so the fail-loud rule is a
/// table-tested decision and not a discarded return value.
///
/// Reads [`first_delete_failure`], the fold `release_all` uses, over the by-key list and the provider sweep's deletes
/// together, filtered by the key's role ([`KeyRole::refusal_fails_the_sweep`]): a refused unrecognised boot-time filter
/// is in the clearance, not the failure.
fn disengage_verdict(swept: &[(SweptKey, u32)], provider: &ProviderSweep, witness: ArmingWitness) -> SweepOutcome {
    // Both folds off one pass, as in `release_all`. The clearance is built either way: every delete was issued before
    // any code was read, so a failure verdict does not make the observations beside it less real.
    let mut observed = observations(swept);
    observed.extend(provider.observations());
    let clearance = Clearance::from_observations(&observed, witness);
    let failure = first_sweep_failure(swept.iter().chain(&provider.swept));
    SweepOutcome::per_kind(clearance, [(CoverKind::Lockdown, failure)])
}

/// [`first_delete_failure`] over the deletes of `swept` whose refusal fails a sweep
/// ([`KeyRole::refusal_fails_the_sweep`]). A refused delete of any other key stays in the clearance, where it is
/// reported.
fn first_sweep_failure<'a>(swept: impl IntoIterator<Item = &'a (SweptKey, u32)>) -> Option<RoutingError> {
    let failing: Vec<(&str, u32)> = swept
        .into_iter()
        .filter(|(k, _)| k.role.refusal_fails_the_sweep())
        .map(|(k, code)| (&*k.label, *code))
        .collect();
    first_delete_failure(&failing)
}

/// Sweep the transient cover's fixed filter set; the body of [`super::recover_cover`], called once at bridge start.
/// `Ok` when every transient filter is gone. The engine not opening is an error too: nothing was swept, so a guard
/// that still holds the cover must keep its stamp. Both failures are warned here, the caller has no log of its own.
pub fn recover_cover(_lock: &CoverLock, adopting: bool) -> Result<(), RoutingError> {
    // Nothing to skip when adopting: the transient and standing covers use disjoint filter GUIDs, and the shared
    // sublayer and provider delete fails while the lockdown filters still pin it.
    let _ = adopting;
    unsafe {
        let mut engine = HANDLE::default();
        // `FwpmEngineOpen0` returns `u32`: compare to `ERROR_SUCCESS.0`, not `.is_ok()`. A failed open means BFE could
        // not be reached (not "not elevated"), so nothing could have been swept.
        #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
        let rc = FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut engine);
        if rc != ERROR_SUCCESS.0 {
            let e = RoutingError::RouteSetup(format!(
                "FwpmEngineOpen0 failed (0x{rc:08x}): the transient cover could not be swept"
            ));
            tracing::warn!(
                error = &e as &dyn std::error::Error,
                "transient cover sweep could not open the firewall engine, so it did not run; a crashed run's transient \
                 cover may still block egress"
            );
            return Err(e);
        }
        let swept = delete_all(engine);
        #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
        let _ = FwpmEngineClose0(engine);
        swept
    }
}

/// Delete filters (by their fixed GUIDs), then the sublayer, then the provider; a sublayer or provider delete fails
/// while filters still reference it. Each delete is idempotent, but a code that is neither success nor not-found is a
/// filter still blocking egress: it is warned and returned as the first failure. `Cover::drop` discards the result;
/// `recover_cover` returns it. The sublayer and provider deletes stay best-effort: an orphaned empty sublayer holds no
/// traffic.
#[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
unsafe fn delete_all(engine: HANDLE) -> Result<(), RoutingError> {
    let swept: Vec<(SweptKey, u32)> = transient_keys()
        .into_iter()
        .map(|key| (key.into(), FwpmFilterDeleteByKey0(engine, &key.guid())))
        .collect();
    let swept = match first_sweep_failure(&swept) {
        Some(e) => {
            tracing::warn!(
                error = &e as &dyn std::error::Error,
                "transient cover sweep left a filter installed; egress may still be blocked"
            );
            Err(e)
        }
        None => Ok(()),
    };
    let _ = FwpmSubLayerDeleteByKey0(engine, &SUBLAYER_GUID);
    let _ = FwpmProviderDeleteByKey0(engine, &PROVIDER_GUID);
    swept
}

/// Clear every fail-closed cover Windows can install, the lockdown and the transient filter sets, without asking
/// whether either is present. See `failclosed::release_all` for the contract; this is its Windows body, and only GUID
/// sweeps run (Windows keeps no cover state file).
///
/// Opens the FWPM engine once. A failed open means the firewall could not be reached, so nothing could have been
/// deleted, and it is the only early return. Every delete is issued before any code is inspected, then the codes are
/// folded twice: by `first_delete_failure` (does anything still fail?) and by [`Clearance::from_observations`] (what
/// did the empty answers prove?). The sublayer and provider deletes are best-effort, as in `delete_all`.
///
/// The second fold is what the uninstall gate reads. `FWP_E_FILTER_NOT_FOUND` is benign for the failure verdict on
/// every key, but proof of absence only for a [`KeyLifetime::Persistent`] one ([`Clearance`]).
pub(super) fn release_all(_lock: &CoverLock, witness: ArmingWitness) -> SweepOutcome {
    let (lockdown, transient, provider) = unsafe {
        let mut engine = HANDLE::default();
        #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
        let rc = FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut engine);
        if rc != ERROR_SUCCESS.0 {
            return sweep_unreachable(rc, witness, RELEASE_ALL_UNREACHABLE);
        }

        // One pass, both folds: each key carries its lifetime out of the sweep list. Every delete is issued before any
        // code is read.
        #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
        let lockdown: Vec<(SweptKey, u32)> = lockdown_keys()
            .into_iter()
            .map(|key| (key.into(), FwpmFilterDeleteByKey0(engine, &key.guid())))
            .collect();
        #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
        let transient: Vec<(SweptKey, u32)> = transient_keys()
            .into_iter()
            .map(|key| (key.into(), FwpmFilterDeleteByKey0(engine, &key.guid())))
            .collect();
        // Every boot-time filter under our provider that no list names goes before the container deletes below, which fail
        // while any filter references them.
        let provider = sweep_provider(engine);
        #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
        let _ = FwpmSubLayerDeleteByKey0(engine, &SUBLAYER_GUID);
        #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
        let _ = FwpmProviderDeleteByKey0(engine, &PROVIDER_GUID);
        #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
        let _ = FwpmEngineClose0(engine);
        (lockdown, transient, provider)
    };
    release_all_verdict(&lockdown, &transient, &provider, witness)
}

/// [`release_all`] of a state folder whose records are not used.
pub(super) fn release_all_without_records(lock: &CoverLock) -> SweepOutcome {
    release_all(lock, ArmingWitness::Unreadable)
}

/// What an unreachable firewall left undone, per sweep: [`disengage_lockdown`] was asked to take one cover down,
/// [`release_all`] to delete whatever there was.
const DISENGAGE_UNREACHABLE: &str = "the lockdown cover could not be disengaged";
const RELEASE_ALL_UNREACHABLE: &str = "nothing could have been deleted";

/// The outcome of a sweep whose engine could not be opened ([`disengage_lockdown`], [`release_all`]): no delete was
/// issued, so the clearance is the empty fold. Kept apart from a refused delete because the operator is told something
/// different. `consequence` is the caller's wording for what that left undone.
fn sweep_unreachable(open_failure: u32, witness: ArmingWitness, consequence: &str) -> SweepOutcome {
    SweepOutcome::failed(
        Clearance::from_observations(&[], witness),
        RoutingError::RouteSetup(format!(
            "FwpmEngineOpen0 failed (0x{open_failure:08x}): the firewall could not be reached, so {consequence}"
        )),
    )
}

/// `release_all`'s verdict, pure and separated from the FFI as [`disengage_verdict`] is. The failure is the first
/// refused delete whose refusal fails a sweep ([`KeyRole::refusal_fails_the_sweep`]; lockdown keys first); the
/// clearance is folded from every key either way. The provider sweep's deletes are of the lockdown kind: a
/// boot-time filter under Hole's provider is the standing cover's class.
fn release_all_verdict(
    lockdown: &[(SweptKey, u32)],
    transient: &[(SweptKey, u32)],
    provider: &ProviderSweep,
    witness: ArmingWitness,
) -> SweepOutcome {
    let mut observed = observations(lockdown);
    observed.extend(observations(transient));
    observed.extend(provider.observations());
    SweepOutcome::per_kind(
        Clearance::from_observations(&observed, witness),
        [
            (
                CoverKind::Lockdown,
                first_sweep_failure(lockdown.iter().chain(&provider.swept)),
            ),
            (CoverKind::Transient, first_sweep_failure(transient)),
        ],
    )
}

// Boot-time read-back =================================================================================================

/// The fields of a live `FWPM_FILTER0` a boot-time read reports, copied out of the WFP-allocated struct before it is
/// freed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FilterRecord {
    pub key: GUID,
    pub flags: u32,
    /// `None` when the live filter carries a NULL `providerKey`, as a boot-time record that dropped its provider would.
    pub provider: Option<GUID>,
    pub sublayer: GUID,
    pub layer: GUID,
    /// WFP's runtime identity for this filter object. The key is ours and fixed; `filterId` changes whenever the object
    /// is genuinely re-created, which lets a test tell a real delete-then-re-add from an `ok_or_exists` short-circuit.
    pub filter_id: u64,
}

impl FilterRecord {
    /// SAFETY: `p` must point at a live, WFP-allocated `FWPM_FILTER0`.
    unsafe fn read(p: *const FWPM_FILTER0) -> Self {
        let f = &*p;
        Self {
            key: f.filterKey,
            flags: f.flags.0,
            provider: if f.providerKey.is_null() {
                None
            } else {
                Some(*f.providerKey)
            },
            sublayer: f.subLayerKey,
            layer: f.layerKey,
            filter_id: f.filterId,
        }
    }

    pub(crate) fn is_boottime(&self) -> bool {
        self.flags & FWPM_FILTER_FLAG_BOOTTIME.0 != 0
    }

    /// `FWPM_FILTER_FLAG_DISABLED`. Microsoft documents this bit as meaning one thing, and it is not boot-time
    /// supersession: "A provider's filters are disabled when the BFE starts if the provider has no associated Windows
    /// service name, or if the associated service is not set to auto-start", and it "can only be returned by BFE when
    /// getting or enumerating filters" (`FWPM_FILTER0` reference). Reading it therefore answers a question about Hole's
    /// provider, not the boot-time lifecycle. It is read because the same bit governs visibility: an enumeration must
    /// OR in `FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED` to return a disabled filter, or "disabled, so filtered out of my
    /// view" would read as "absent".
    pub(crate) fn is_disabled(&self) -> bool {
        self.flags & FWPM_FILTER_FLAG_DISABLED.0 != 0
    }
}

/// Every boot-time filter at `layer`, on an already-open `engine`, via an enumeration template that opts into the
/// boot-time view (`FWP_FILTER_ENUM_FLAG_BOOTTIME_ONLY`). The default view excludes them, so this is the only read that
/// can tell an absent boot-time filter from an invisible one.
///
/// The template names a layer and no provider. It needs a layer, so [`provider_sweep`] reads every layer through
/// [`enum_layers`]. Filtering by [`PROVIDER_GUID`] would make "the boot-time record dropped its provider" look like
/// "there is no boot-time record", and telling those apart is the point of the twin read-back; the provider sweep
/// selects its provider in code for the same reason.
///
/// `FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED` is ORed in too: disabled filters are excluded from the default view as
/// boot-time ones are, so without it a disabled boot-time filter would read as absent.
///
/// # Safety
///
/// `engine` must be a live FWPM engine handle with no open transaction.
#[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
unsafe fn enum_boottime_on(
    engine: HANDLE,
    layer: GUID,
    enum_type: FWP_FILTER_ENUM_TYPE,
) -> Result<Vec<FilterRecord>, u32> {
    enum_filters_on(
        engine,
        layer,
        enum_type,
        FWP_FILTER_ENUM_FLAG_BOOTTIME_ONLY | FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED,
    )
}

/// [`enum_boottime_on`] with the view flags left to the caller, so a test can read the same enumeration with and
/// without `FWP_FILTER_ENUM_FLAG_BOOTTIME_ONLY`.
///
/// # Safety
///
/// `engine` must be a live FWPM engine handle with no open transaction.
#[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
unsafe fn enum_filters_on(
    engine: HANDLE,
    layer: GUID,
    enum_type: FWP_FILTER_ENUM_TYPE,
    flags: u32,
) -> Result<Vec<FilterRecord>, u32> {
    let template = FWPM_FILTER_ENUM_TEMPLATE0 {
        layerKey: layer,
        enumType: enum_type,
        flags,
        actionMask: 0xffff_ffff,
        ..Default::default()
    };
    let mut enum_handle = HANDLE::default();
    let rc = FwpmFilterCreateEnumHandle0(engine, Some(&template), &mut enum_handle);
    if rc != ERROR_SUCCESS.0 {
        return Err(rc);
    }
    let mut found: Vec<FilterRecord> = Vec::new();
    let result = loop {
        let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
        let mut num: u32 = 0;
        // The page size is a batch hint: the loop runs until WFP returns an empty page.
        let rc = FwpmFilterEnum0(engine, enum_handle, 64, &mut entries, &mut num);
        if rc != ERROR_SUCCESS.0 {
            break Err(rc);
        }
        if num == 0 {
            if !entries.is_null() {
                let mut p = entries as *mut core::ffi::c_void;
                FwpmFreeMemory0(&mut p);
            }
            break Ok(());
        }
        for i in 0..num as usize {
            found.push(FilterRecord::read(*entries.add(i)));
        }
        let mut p = entries as *mut core::ffi::c_void;
        FwpmFreeMemory0(&mut p);
    };
    let _ = FwpmFilterDestroyEnumHandle0(engine, enum_handle);
    result.map(|()| found)
}

/// The key of every layer the engine knows, on an already-open `engine`: what the provider sweep reads a boot-time
/// view of, so the layers a later build installs at need not be a list this build carries. A failed page discards the
/// partial list, like [`enum_filters_on`]: a layer list that did not finish is not a list.
///
/// # Safety
///
/// `engine` must be a live FWPM engine handle with no open transaction.
#[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
unsafe fn enum_layers(engine: HANDLE) -> Result<Vec<GUID>, u32> {
    let mut enum_handle = HANDLE::default();
    let rc = FwpmLayerCreateEnumHandle0(engine, None, &mut enum_handle);
    if rc != ERROR_SUCCESS.0 {
        return Err(rc);
    }
    let mut found: Vec<GUID> = Vec::new();
    let result = loop {
        let mut entries: *mut *mut FWPM_LAYER0 = std::ptr::null_mut();
        let mut num: u32 = 0;
        let rc = FwpmLayerEnum0(engine, enum_handle, 64, &mut entries, &mut num);
        if rc != ERROR_SUCCESS.0 {
            break Err(rc);
        }
        if num == 0 {
            if !entries.is_null() {
                let mut p = entries as *mut core::ffi::c_void;
                FwpmFreeMemory0(&mut p);
            }
            break Ok(());
        }
        for i in 0..num as usize {
            found.push((**entries.add(i)).layerKey);
        }
        let mut p = entries as *mut core::ffi::c_void;
        FwpmFreeMemory0(&mut p);
    };
    let _ = FwpmLayerDestroyEnumHandle0(engine, enum_handle);
    result.map(|()| found)
}

/// What a set of boot-time view reads says about one twin's key. The rule is platform-free and lives in
/// [`super::readback`]; this names what a "view" and a "match" are for a twin.
pub(crate) type TwinReadback = super::readback::Readback<FilterRecord>;

/// Classify a twin's read-back ([`super::readback::verdict`]).
fn classify_twin_readback(views: &[Result<Vec<FilterRecord>, u32>], key: GUID) -> TwinReadback {
    super::readback::verdict(views, |r| r.key == key)
}

/// Read the boot-time twins back after a committed [`engage_lockdown`], and refuse the engage when the boot-time view
/// does not hold a healthy one under each twin's key.
///
/// A commit code says the transaction applied to the FWPM object store, not that the boot-time policy record behind it
/// is sound, which nothing here can read. This turns "the add returned zero" into "the
/// twin is in the boot-time view, carrying the boot-time flag, not disabled", the strongest claim an FWPM-layer read
/// can make while its object is live.
///
/// It reads the view, not the key: `FwpmFilterGetByKey0` answers for any object under the key, whatever its lifetime.
/// Both enumeration types are read and unioned, because WFP's reference does not say what `enumType` means for a
/// template without conditions.
///
/// An unreadable view does not fail the engage: only a complete set of readable views that does not hold the twin is
/// evidence of absence ([`classify_twin_readback`]), and a spurious refusal would block a lockdown-armed user from
/// connecting ([`StaleKeyPolicy::Fail`]). [`enum_boottime_on`] discards a partially collected page set on an error for
/// the same reason. A container mismatch (someone else's sublayer, or a NULL provider that puts the twin out of the
/// provider sweep's reach) is warned, not failed.
///
/// A failed verification leaves the committed cover in force: `engage_lockdown` returns `Err` with the filters
/// installed and no [`Cover`] guard. They are not orphaned, since the next start reads `Live` through
/// [`lockdown_cover_presence`] and `decide_cover_recovery` yields `Adopt`. On a clean host's first engage, though,
/// every other application loses egress until the cover is released, and a retry that fails the same way repeats it;
/// the escapes are in-band (the tray's Unblock Network, `hole bridge unlock`). The alternative is claiming the switch
/// is armed over a pre-BFE window nothing covers
/// (docs/contributing/architecture/kill-switch-windows.md#evidence-about-a-boot-time-key).
///
/// # Safety
///
/// `engine` must be a live FWPM engine handle with no open transaction.
unsafe fn verify_boottime_twins(engine: HANDLE) -> Result<(), RoutingError> {
    for family in Family::ALL {
        let twin = Key::new(KeyKind::BootTimeBlockAll, family);
        let label = twin.label();
        let layer = layer_guid(Layer::connect(family));
        let views = [
            enum_boottime_on(engine, layer, FWP_FILTER_ENUM_FULLY_CONTAINED),
            enum_boottime_on(engine, layer, FWP_FILTER_ENUM_OVERLAPPING),
        ];
        let record = match classify_twin_readback(&views, twin.guid()) {
            TwinReadback::Found(record) => record,
            TwinReadback::Unreadable => {
                tracing::warn!(
                    key = label,
                    codes = ?views.iter().map(|v| v.as_ref().err().map(|c| format!("0x{c:08x}"))).collect::<Vec<_>>(),
                    "boot-time twin read-back could not be taken; not failing the engage on it — a view \
                     that could not be enumerated is not evidence the twin is missing"
                );
                continue;
            }
            TwinReadback::Absent => {
                return Err(RoutingError::RouteSetup(format!(
                    "{} committed but is absent from the boot-time view, so the kill switch would report \
                     armed over a pre-BFE window nothing covers",
                    label
                )))
            }
        };
        if !record.is_boottime() || record.is_disabled() {
            return Err(RoutingError::RouteSetup(format!(
                "{} committed but reads back unusable (flags 0x{:08x}, boottime={}, disabled={})",
                label,
                record.flags,
                record.is_boottime(),
                record.is_disabled()
            )));
        }
        if record.provider != Some(PROVIDER_GUID) || record.sublayer != SUBLAYER_GUID {
            tracing::warn!(
                key = label,
                record = ?record,
                "boot-time twin is installed but does not carry this cover's containers; its \
                 arbitration and the provider sweep do not govern it"
            );
        }
    }
    Ok(())
}

/// Test-only FWPM reads and writes that answer the boot-time lifecycle questions WFP's documentation does not.
/// It reuses the production [`add_filter`], [`enum_boottime_on`] and the same `FwpmFilterDeleteByKey0` and
/// `FwpmFilterGetByKey0` calls as the sweeps, the presence probe and [`verify_boottime_twins`], so it measures the
/// shipped path. It adds an engine of its own and the write side.
#[cfg(all(test, target_os = "windows"))]
pub(crate) mod boottime_probe {
    use super::*;

    pub(crate) use super::FilterRecord;

    /// What [`enum_boottime`] can report, three-valued on purpose:
    /// `Err(code)` — the engine could not be opened, so nothing was asked;
    /// `Ok(Err(code))` — the enumeration itself failed;
    /// `Ok(Ok(records))` — the (possibly empty) boot-time set.
    pub(crate) type EnumResult = Result<Result<Vec<FilterRecord>, u32>, u32>;

    /// Open an engine, run `body`, close it. Returns `Err(code)` if the open
    /// itself failed, so a test can tell "the firewall could not be asked"
    /// from every answer it might have given.
    #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
    fn with_engine<T>(body: impl FnOnce(HANDLE) -> T) -> Result<T, u32> {
        unsafe {
            let mut engine = HANDLE::default();
            let rc = FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut engine);
            if rc != ERROR_SUCCESS.0 {
                return Err(rc);
            }
            let out = body(engine);
            let _ = FwpmEngineClose0(engine);
            Ok(out)
        }
    }

    /// Add `f` through the production [`add_filter`], inside a transaction,
    /// under the production provider/sublayer — byte-for-byte the call
    /// `engage_lockdown` makes for its own boot-time twins. Returns the raw
    /// `Result` so a test can assert on the add's own verdict.
    #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
    pub(crate) fn add(f: &FilterSpec) -> Result<Result<(), RoutingError>, u32> {
        with_engine(|engine| unsafe {
            let r = (|| -> Result<(), RoutingError> {
                wfp_check(FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0")?;
                add_provider(engine, PROVIDER_GUID)?;
                add_sublayer(engine, SUBLAYER_GUID, PROVIDER_GUID)?;
                add_filter(engine, PROVIDER_GUID, SUBLAYER_GUID, f, StaleKeyPolicy::Fail)?;
                wfp_check(FwpmTransactionCommit0(engine), "FwpmTransactionCommit0")
            })();
            if r.is_err() {
                let _ = FwpmTransactionAbort0(engine);
            }
            r
        })
    }

    /// The keys of the standing cover that the firewall holds.
    pub(crate) fn held_lockdown_filters() -> Vec<Key> {
        let held = |key: &Key| {
            let (code, filter) = get_by_key(key.guid()).expect("HARNESS: open WFP");
            println!("[held_lockdown_filters] {}: 0x{code:08x}", key.label());
            filter.is_some()
        };
        lockdown_keys().into_iter().filter(held).collect()
    }

    /// `FwpmFilterGetByKey0` — the exact call [`lockdown_cover_presence`]
    /// makes. Returns the raw code plus, on success, the filter as WFP
    /// reports it back.
    #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
    pub(crate) fn get_by_key(key: GUID) -> Result<(u32, Option<FilterRecord>), u32> {
        with_engine(|engine| unsafe {
            let mut out: *mut FWPM_FILTER0 = std::ptr::null_mut();
            let rc = FwpmFilterGetByKey0(engine, &key, &mut out);
            let record = if out.is_null() {
                None
            } else {
                let r = FilterRecord::read(out);
                let mut p = out as *mut core::ffi::c_void;
                FwpmFreeMemory0(&mut p);
                Some(r)
            };
            (rc, record)
        })
    }

    /// `FwpmFilterDeleteByKey0` — the exact call every sweep in this file
    /// makes. Returns the raw code, UNfiltered: [`first_delete_failure`]
    /// whitelists `FWP_E_FILTER_NOT_FOUND`, and telling that apart from
    /// `ERROR_SUCCESS` is the whole point of the probe.
    #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
    pub(crate) fn delete_by_key(key: GUID) -> Result<u32, u32> {
        with_engine(|engine| unsafe { FwpmFilterDeleteByKey0(engine, &key) })
    }

    /// Drop the persistent provider and sublayer the probe's filter hangs off, so it leaves no residue on a developer's
    /// machine. It does not follow that the probe created them: [`add`] goes through [`ok_or_exists`], so on a host
    /// that already had a cover they were already there. Hence best-effort, with the codes discarded: both deletes fail
    /// with `FWP_E_IN_USE` while any filter still references the containers, which is when they must not be removed.
    #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
    pub(crate) fn delete_containers() {
        let _ = with_engine(|engine| unsafe {
            let _ = FwpmSubLayerDeleteByKey0(engine, &SUBLAYER_GUID);
            let _ = FwpmProviderDeleteByKey0(engine, &PROVIDER_GUID);
        });
    }

    /// [`enum_boottime_on`] on an engine of this probe's own, so a test can
    /// read the boot-time view outside an engage. The enumeration itself is
    /// the production one — what the shipped read-back sees and what a test
    /// sees cannot differ.
    pub(crate) fn enum_boottime(layer: Layer, enum_type: FWP_FILTER_ENUM_TYPE) -> EnumResult {
        with_engine(|engine| unsafe { enum_boottime_on(engine, layer_guid(layer), enum_type) })
    }

    /// The provider sweep's own read ([`provider_sweep::read_provider_views`]): the boot-time view of every layer the
    /// engine lists, both enumeration types each, with no provider in any template. [`enum_boottime`] names one layer,
    /// so what it returns does not show the sweep reads every layer the engine has.
    ///
    /// Each view is its records, or the failed view described by layer and code.
    pub(crate) fn provider_views() -> Result<Vec<Result<Vec<FilterRecord>, String>>, u32> {
        with_engine(|engine| unsafe {
            provider_sweep::read_provider_views(engine)
                .into_iter()
                .map(|view| view.map_err(|failure| failure.to_string()))
                .collect()
        })
    }

    /// How many filters the provider sweep would delete right now: the unrecognised keys in its own read
    /// ([`provider_views`]), each once. Unreadable views contribute none.
    pub(crate) fn provider_unrecognised_count() -> Result<usize, u32> {
        let views = provider_views()?;
        let records: Vec<FilterRecord> = views.into_iter().flatten().flatten().collect();
        Ok(provider_sweep::unrecognised_keys(&records).len())
    }

    /// [`enum_boottime`] minus `FWP_FILTER_ENUM_FLAG_BOOTTIME_ONLY`: the default filter view, which every other reader
    /// of the firewall sees. That flag is the only difference between the two reads.
    pub(crate) fn enum_default(layer: Layer, enum_type: FWP_FILTER_ENUM_TYPE) -> EnumResult {
        with_engine(|engine| unsafe {
            enum_filters_on(
                engine,
                layer_guid(layer),
                enum_type,
                FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED,
            )
        })
    }
}

/// Turn swept `(key, return code)` pairs into the observations the clearance fold reads. Pure and separate from the FFI
/// loop so the mapping is testable without a firewall. It classifies by cause ([`classify_delete_code`]), so a code it
/// cannot account for stays unaccounted for and is not read as a removal nobody watched.
fn observations(swept: &[(SweptKey, u32)]) -> Vec<KeyObservation> {
    swept
        .iter()
        .map(|(k, code)| KeyObservation {
            key: k.label.clone(),
            lifetime: k.lifetime.key_lifetime(),
            outcome: classify_delete_code(*code),
            role: k.role,
            code: Some(*code),
        })
        .collect()
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
