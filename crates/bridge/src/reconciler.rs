//! Pure reconciliation decisions, and the order the two surfaces move in.
//!
//! Kept apart from any call site so cover fate and tunnel fate are decided in one place and
//! not re-derived by imitation. Nothing here performs I/O: every function is a table lookup
//! from measured/decided inputs to a step.

use hole_common::config::StartupBehavior;
use hole_common::protocol::SessionSource;
use tokio_util::sync::CancellationToken;
use tun_engine::routing::failclosed::lockdown_state::Intent;
use tun_engine::routing::{CoverPresence, Routing};
use util::versioned_file::StoreError;

use crate::boot_session::{self, SharedBootSession, SystemStartup, ThisBoot, TimeAsleep};
use crate::coverage::Coverage;
use crate::dns::system::Dns;
use crate::lifecycle::{AdmissionError, Lifecycle};
use crate::proxy::Proxy;
use crate::proxy_manager::{ProxyManager, ProxyState};
use crate::session_config::session_config;
use crate::settings::Settings;
use crate::state_placement::SecretStatePlacement;
use crate::target::{self, SessionEvent, Target};

// The start ===========================================================================================================

/// What the settings let a start of the bridge do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Boot {
    /// Resolve the target by the startup choice, and follow it.
    Decide(StartupBehavior),
    /// The choice is there and cannot be used. It may be "Do not connect", so nothing connects, and the target stays for
    /// the start that can read it.
    Hold,
}

impl Boot {
    fn of(settings: &Settings) -> Self {
        match settings {
            Settings::Read { settings, .. } => Boot::Decide(settings.on_startup),
            Settings::Unreadable => Boot::Hold,
            Settings::ReadFailed { .. } => Boot::Hold,
            Settings::UpdateUnfinished(_) => Boot::Hold,
        }
    }
}

/// What the persisted target is reconciled for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Occasion {
    /// This process started.
    BridgeStart,
    /// The computer started, and this process had been kept for it.
    SystemStartup {
        /// Whether the bridge starts anything now.
        admitted: bool,
    },
}

/// What an [`Occasion`] calls for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Due {
    /// Resolve the target by this startup choice, record the boot, and follow the target.
    Choice(StartupBehavior),
    /// The person's command stands: the boot is recorded, and the target left to the command.
    Record,
    /// The target and the record stay as they are.
    Nothing,
}

impl Due {
    /// Whether the tunnel is brought in line with the target.
    fn follows_target(self) -> bool {
        match self {
            Due::Choice(_) => true,
            Due::Record => false,
            Due::Nothing => false,
        }
    }

    fn records_boot(self) -> bool {
        match self {
            Due::Choice(_) => true,
            Due::Record => true,
            Due::Nothing => false,
        }
    }
}

impl Occasion {
    /// `commanded`: whether the person has given a command since this occasion. Read under the cover lock: an Unblock that
    /// is not seen there replaces the target after that section.
    fn due(self, boot: Boot, this_boot: ThisBoot, commanded: bool) -> Due {
        let carried_out = match (self, this_boot) {
            // Resolving a later start's target leaves it as it is.
            (Occasion::BridgeStart, _) => false,
            (Occasion::SystemStartup { .. }, ThisBoot::FirstStart) => false,
            // The start of this process did it.
            (Occasion::SystemStartup { .. }, ThisBoot::Restart) => true,
            (Occasion::SystemStartup { .. }, ThisBoot::Unknown) => false,
        };
        if carried_out {
            return Due::Nothing;
        }
        if commanded {
            return Due::Record;
        }
        match (self, boot) {
            (_, Boot::Hold) => Due::Nothing,
            // The next start of the bridge does it.
            (Occasion::SystemStartup { admitted: false }, Boot::Decide(_)) => Due::Nothing,
            (Occasion::SystemStartup { admitted: true }, Boot::Decide(on_startup)) => Due::Choice(on_startup),
            (Occasion::BridgeStart, Boot::Decide(on_startup)) => Due::Choice(on_startup),
        }
    }

    /// Whether the covers are brought in line with the target also when no choice is due. Only a start of the process can
    /// find some that nobody has looked after.
    fn settles_covers(self) -> bool {
        match self {
            Occasion::BridgeStart => true,
            Occasion::SystemStartup { .. } => false,
        }
    }
}

// Steps ===============================================================================================================

/// What the standing lockdown cover should do this reconcile pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverStep {
    /// Install the cover; it is not confirmed live and both the target and
    /// the intent authorise it.
    Engage,
    /// No action: the cover's current state already matches what target and
    /// intent authorise (or nothing can be measured/acted on right now).
    Hold,
    /// Remove the cover. Either the target no longer authorises it (it
    /// moved to `Off`, regardless of intent — the engaged block follows the
    /// target, not the preference) or the intent was turned off mid-session
    /// (unticking releases immediately, it does not wait for stop).
    Release,
}

/// What the tunnel session should do this reconcile pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelStep {
    /// Start a session: the target authorises one and none is live.
    Start,
    /// No action: a session is already live and should stay, or none is
    /// live and none is authorised.
    Hold,
    /// Tear the session down: the target no longer authorises it.
    Stop,
}

/// One decided action against one surface, tagged so [`step_order`] can
/// return a caller-agnostic sequence rather than a pair of typed slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Cover(CoverStep),
    Tunnel(TunnelStep),
}

// cover_step ==========================================================================================================

/// Decide what the standing lockdown cover should do.
///
/// `intent` and `target` are independent inputs, not a redundant pair:
/// `intent` is the ticked preference, which survives disconnects
/// (`bridge-lockdown.json`); `target` is what the user asked to connect to
/// right now. A `Target::Connected` with `Intent::Off` yields `Hold`, not
/// `Engage` — the preference gates whether a connect is allowed to arm the
/// cover at all.
///
/// Once the target is anything other than `Connected`, `intent` stops
/// mattering: the engaged block follows the target, so a
/// target that moved to `Off` releases a live cover even with the
/// preference still `On` — that is intentional, not an oversight. Reading
/// the preference back out of a disarmed cover is exactly the boot-time job
/// [`tun_engine::routing::decide_cover_recovery`] does instead; this
/// function is the steady-state reconcile decision, not the recovery one,
/// and does not re-derive intent from presence.
///
/// `Target::Unreadable` authorises neither surface — there is nothing to
/// preserve and nothing to disarm — so it holds regardless of intent or
/// presence.
///
/// Exhaustive on every axis with no wildcard arm, so a new `Intent`,
/// `CoverPresence`, or `Target` variant is a compile error here, the same
/// idiom `decide_cover_recovery` uses.
pub fn cover_step(intent: Intent, presence: CoverPresence, target: &Target) -> CoverStep {
    use CoverPresence as P;
    use Intent as I;

    match target {
        Target::Unreadable => CoverStep::Hold,

        // The target no longer authorises the cover, regardless of what the
        // preference says.
        Target::Off => match presence {
            P::Live => CoverStep::Release,
            P::Recorded => CoverStep::Release,
            P::Indeterminate => CoverStep::Release,
            P::Absent => CoverStep::Hold,
            P::Unreachable => CoverStep::Hold,
            P::NotPermitted => CoverStep::Hold,
        },

        Target::Connected { .. } => match (intent, presence) {
            // `On` authorises the cover outright.
            (I::On, P::Live) => CoverStep::Hold,
            (I::On, P::Recorded) => CoverStep::Engage,
            (I::On, P::Indeterminate) => CoverStep::Engage,
            (I::On, P::Absent) => CoverStep::Engage,
            (I::On, P::Unreachable) => CoverStep::Hold,
            (I::On, P::NotPermitted) => CoverStep::Hold,

            // `Unreadable` reads as armed (`Intent::reads_armed`), the same
            // conservative lean `decide_cover_recovery` takes: an unreadable
            // preference is not consent to disarm.
            (I::Unreadable, P::Live) => CoverStep::Hold,
            (I::Unreadable, P::Recorded) => CoverStep::Engage,
            (I::Unreadable, P::Indeterminate) => CoverStep::Engage,
            (I::Unreadable, P::Absent) => CoverStep::Engage,
            (I::Unreadable, P::Unreachable) => CoverStep::Hold,
            (I::Unreadable, P::NotPermitted) => CoverStep::Hold,

            // `Off` never authorises engaging, and releases whatever is
            // actionable: unticking releases mid-session.
            (I::Off, P::Live) => CoverStep::Release,
            (I::Off, P::Recorded) => CoverStep::Release,
            (I::Off, P::Indeterminate) => CoverStep::Release,
            (I::Off, P::Absent) => CoverStep::Hold,
            (I::Off, P::Unreachable) => CoverStep::Hold,
            (I::Off, P::NotPermitted) => CoverStep::Hold,

            // `Unset` (no recorded preference at all) is not evidence to
            // arm; it is treated like `Off` here. Inferring `On` from a
            // live probe against an unset preference is `decide_cover_recovery`'s
            // boot-time job (`record_intent_on`), not this function's.
            (I::Unset, P::Live) => CoverStep::Release,
            (I::Unset, P::Recorded) => CoverStep::Release,
            (I::Unset, P::Indeterminate) => CoverStep::Release,
            (I::Unset, P::Absent) => CoverStep::Hold,
            (I::Unset, P::Unreachable) => CoverStep::Hold,
            (I::Unset, P::NotPermitted) => CoverStep::Hold,
        },
    }
}

// tunnel_step =========================================================================================================

/// Decide what the tunnel session should do.
///
/// `Target::Unreadable` authorises neither starting nor stopping: an
/// unreadable target is not consent to connect, but it is equally not the
/// user asking to disconnect, so an already-live session is left alone
/// rather than torn down on a corrupt read.
pub fn tunnel_step(session_live: bool, target: &Target) -> TunnelStep {
    match target {
        Target::Unreadable => TunnelStep::Hold,
        Target::Connected { .. } => {
            if session_live {
                TunnelStep::Hold
            } else {
                TunnelStep::Start
            }
        }
        Target::Off => {
            if session_live {
                TunnelStep::Stop
            } else {
                TunnelStep::Hold
            }
        }
    }
}

// teardown_cover_disposition ==========================================================================================

/// What a torn-down session's standing cover should do. Two arms, not three:
/// `disarm` releases the process's own claim (closing the Windows FWPM engine
/// handle) while leaving the persistent filters in force, so "a successor
/// adopts it" and "leave it in place across a blip" are the same operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverDisposition {
    /// Release the filters now, via the confirmable `release_all_covers`.
    ReleaseNow,
    /// Leave the filters in force and give up this process's claim.
    KeepEngaged,
}

/// Decide a torn-down session's cover fate, by [`cover_step`]. The event that ended the session has no say beyond the
/// target it left: what makes a cutover keep its cover is the intent being on, and `cover_step`'s `Off`/`Unset` arms
/// sweep a stranded cover rather than leave the host blocked with nothing owning the filters.
///
/// A user's Disconnect does not come here: it releases whatever the probe says (`ProxyManager::disconnect_and_open`).
pub fn teardown_cover_disposition(intent: Intent, presence: CoverPresence, target: &Target) -> CoverDisposition {
    match cover_step(intent, presence, target) {
        CoverStep::Release => CoverDisposition::ReleaseNow,
        CoverStep::Hold | CoverStep::Engage => CoverDisposition::KeepEngaged,
    }
}

/// Decide the TRANSIENT block-until-connected cover's fate from the cause of
/// the teardown.
///
/// Separate from [`teardown_cover_disposition`] because the two covers answer
/// different questions. The standing cover asks what the target authorises;
/// this one asks only **"will a successor process adopt these filters"** —
/// true for `CutoverRestart` (with the `Blipped` exception below), where a
/// replacement bridge is already starting. Nothing adopts them on a clean shutdown, so keeping them there
/// blocks the host from boot until the bridge next runs.
///
/// Exhaustive with no wildcard, and never grouped by a shared consequence to
/// the target: that is what would let `ProcessExiting` inherit an answer chosen
/// for a cutover.
///
/// `Blipped` is the one exception to "a successor adopts": it keeps the cover
/// engaged with no successor process. `stop_with` has already replaced the
/// posture with `Idle` by this point, so nothing owns the cover until the next
/// start sweeps it, and the host stays blocked meanwhile. Whether a blip's cover
/// should be released is an open policy call (bindreams/hole#1270, which also
/// records that production never engages a transient cover today).
pub fn transient_cover_disposition(event: SessionEvent) -> CoverDisposition {
    match event {
        SessionEvent::CutoverRestart => CoverDisposition::KeepEngaged,
        SessionEvent::Blipped => CoverDisposition::KeepEngaged,
        SessionEvent::GaveUp | SessionEvent::ProcessExiting => CoverDisposition::ReleaseNow,
    }
}

// step_order ==========================================================================================================

/// The order the two surfaces move in this reconcile pass.
///
/// Engaging goes lockdown-then-tunnel; releasing goes tunnel-then-lockdown, so
/// egress is never open while the tunnel is still half-standing.
pub fn step_order(cover: CoverStep, tunnel: TunnelStep) -> [Phase; 2] {
    match cover {
        CoverStep::Release => [Phase::Tunnel(tunnel), Phase::Cover(cover)],
        CoverStep::Engage | CoverStep::Hold => [Phase::Cover(cover), Phase::Tunnel(tunnel)],
    }
}

// reconcile_once ======================================================================================================

/// Reconcile the persisted target once, at startup. The bridge serves meanwhile, so
/// whatever takes no proxy lock (an Unblock) can run between any two steps.
///
/// This narrows the boot-to-first-connect gap without closing it. macOS pf rules
/// do not survive a reboot (docs/contributing/architecture/kill-switch-macos.md),
/// so an armed user egresses in the clear until a connect re-engages the cover;
/// reconciling at boot makes that connect happen sooner, but a boot connect that
/// FAILS engages nothing at all (it is deliberately uncovered, see the `Coverage`
/// argument below). Closing the gap needs a cover that survives reboot on its own.
///
/// Called only from `boot::recover_then_reconcile`, which owns the order of the
/// boot steps.
///
/// Must run strictly after `route_recovery::recover_and_record` completes —
/// that call is what measures `CoverPresence` and folds a live-cover finding
/// into the manager's `KnownLockdown`, which
/// `ProxyManager::effective_lockdown_intent` (not a raw `load_intent`) needs
/// to avoid releasing a cover crash recovery just adopted but that
/// `bridge-lockdown.json` itself doesn't yet record.
///
/// While an update is unfinished it is always `Hold`: this start
/// connects to nothing, whatever the target asks for, and a standing cover
/// stays for as long as the target and the lockdown intent say.
/// `Phase::Cover(Engage)` is a no-op in this driver — the standing cover's
/// actual engage happens inside `start_begun`'s own
/// `standing_cover_expected()` gate, once the TUN device and routes it needs
/// exist. `start_begun` is called with `Coverage::Uncovered`, so no
/// transient cover holds the connect window when the lockdown intent is off —
/// a boot auto-connect that fails leaves the host reachable rather than
/// blocked.
///
/// Settings that cannot be used ([`Boot::Hold`]) connect nothing and leave the
/// target as it is, whatever it asks for. So does a command that the person gave
/// since `began`, the bridge's reading of the boot's clock from before it served:
/// the command stands, and only the boot is recorded.
///
/// Before deciding anything, the persisted target is folded through
/// `target::resolve_startup_target` against the startup setting,
/// so reconciliation afterward has exactly one input. `boot` says whether this is
/// the boot's first start, and is told once the choice is saved: a start whose
/// choice could not be read or saved leaves it to the next one. The resolved value is
/// persisted via `target::apply` before use, not merely held in memory:
/// `DoNotConnect` must durably write `Off` so a later status read (or a
/// session-event write) sees the same target this pass reconciles toward, not
/// the stale one it overrode.
///
/// `cancel` is the start's own token: a Disconnect, an Exit and the process's stop end the start through it.
pub async fn reconcile_once<P, R, D>(
    pm: &mut ProxyManager<P, R, D>,
    boot: &SharedBootSession,
    lifecycle: &Lifecycle,
    began: TimeAsleep,
    cancel: CancellationToken,
) where
    P: Proxy,
    R: Routing + 'static,
    D: Dns,
{
    reconcile(pm, boot, Occasion::BridgeStart, lifecycle, began, cancel).await;
}

/// [`reconcile_once`] for a start of the computer that this process was kept for: the startup choice is applied now,
/// also to a session that is up. A command the person gave since that start stands.
///
/// `cancel`: the start's own token, or why the bridge starts nothing any more.
pub async fn reconcile_system_startup<P, R, D>(
    pm: &mut ProxyManager<P, R, D>,
    boot: &SharedBootSession,
    startup: SystemStartup,
    lifecycle: &Lifecycle,
    cancel: Result<CancellationToken, AdmissionError>,
) where
    P: Proxy,
    R: Routing + 'static,
    D: Dns,
{
    // Nobody may have asked for the session's health since it died, and a dead one counts as running.
    if let Some(event) = pm.check_health() {
        if let Err(error) = pm.stop_with(event).await {
            tracing::error!(
                error = &error as &dyn std::error::Error,
                "could not tear down the dead session that a start of the computer found"
            );
        }
    }
    let occasion = Occasion::SystemStartup {
        admitted: cancel.is_ok(),
    };
    let cancel = cancel.unwrap_or_else(|_refused| lifecycle.shutdown_token());
    reconcile(pm, boot, occasion, lifecycle, startup.asleep, cancel).await;
}

async fn reconcile<P, R, D>(
    pm: &mut ProxyManager<P, R, D>,
    session: &SharedBootSession,
    occasion: Occasion,
    lifecycle: &Lifecycle,
    since: TimeAsleep,
    cancel: CancellationToken,
) where
    P: Proxy,
    R: Routing + 'static,
    D: Dns,
{
    // The caller holds the proxy lock (lock order `state.proxy` -> cover lock). The cover lock orders this write of the
    // target with an Unblock's.
    let settings = pm.settings_handle().settings_async().await;
    let config = session_config(&SessionSource::Settings, &settings).map(drop);
    let from_settings = config.clone();
    let boot = Boot::of(&settings);
    let routing = pm.routing_handle();
    let state_dir = routing.state_dir().to_path_buf();
    let owner = routing.owner();
    let (session, lifecycle) = (SharedBootSession::clone(session), lifecycle.clone());
    let (follows, target) = match tokio::task::spawn_blocking(move || -> Result<(bool, Target), StoreError> {
        let this_boot = session.read();
        let (due, target) = {
            let lock = routing.lock_covers();
            let due = occasion.due(boot, this_boot, lifecycle.commanded_since(since));
            let target = match due {
                Due::Choice(on_startup) => target::apply(
                    lock.state_dir(),
                    &SecretStatePlacement::of_this_process(owner),
                    move |current| target::resolve_startup_target(current, on_startup, this_boot, &from_settings),
                )?,
                Due::Record => target::load(lock.state_dir()),
                Due::Nothing => target::load(lock.state_dir()),
            };
            (due, target)
        };
        if due.records_boot() {
            boot_session::record_if_needed(&*session, this_boot);
        }
        Ok((due.follows_target(), target))
    })
    .await
    {
        Ok(Ok(resolved)) => resolved,
        Ok(Err(error)) => {
            tracing::error!(
                error = &error as &dyn std::error::Error,
                "reconcile_once: failed to persist the startup-resolved target; reading current disk state instead of guessing"
            );
            (true, target::load(&state_dir))
        }
        Err(error) => {
            tracing::error!(
                error = &error as &dyn std::error::Error,
                "reconcile_once: startup-target resolution task panicked; treating target as unreadable"
            );
            (true, Target::Unreadable)
        }
    };
    if !follows && !occasion.settles_covers() {
        return;
    }

    let nothing_starts = match boot {
        Boot::Decide(StartupBehavior::AlwaysConnect) => matches!(target, Target::Off | Target::Unreadable),
        Boot::Decide(StartupBehavior::DoNotConnect) => false,
        Boot::Decide(StartupBehavior::RestoreLastState) => false,
        Boot::Hold => true,
    };
    if let (Err(reason), true) = (&config, nothing_starts) {
        tracing::warn!(
            error = reason as &dyn std::error::Error,
            "this start connects to nothing"
        );
    }

    let session_live = pm.state() == ProxyState::Running;
    let tunnel = match follows {
        true => tunnel_step(session_live, &target),
        false => TunnelStep::Hold,
    };
    // Told as soon as it is known: the steps before the start can take long, and the bridge serves meanwhile.
    let mut connecting = (tunnel == TunnelStep::Start).then(|| pm.begin_connecting());

    let intent = pm.effective_lockdown_intent();
    let presence = pm.cover_presence();
    let cover = cover_step(intent, presence, &target);

    for phase in step_order(cover, tunnel) {
        match phase {
            // The `Clearance` is dropped at the trait boundary, not here — see
            // `Routing::release_all_covers` for why that costs the operator
            // message and not the evidence (the sweep persists the boot-time
            // witness before returning).
            Phase::Cover(CoverStep::Release) => {
                // A sync section: the cover lock is never held across an `.await`. The tunnel phase may have run
                // since the decision above (`step_order` puts a release after it), and an Unblock may have landed,
                // so the intent, presence and target are read again under the lock and the release happens only if
                // it is still due.
                let released = {
                    let routing = pm.routing_handle();
                    let lock = routing.lock_covers();
                    let intent = pm.effective_lockdown_intent();
                    let presence = routing.lockdown_cover_presence();
                    let target = target::load(lock.state_dir());
                    match cover_step(intent, presence, &target) {
                        CoverStep::Release => Some(pm.unreleased_covers_handle().release_all(&*routing, &lock)),
                        CoverStep::Hold | CoverStep::Engage => None,
                    }
                };
                match released {
                    None => tracing::debug!("reconcile_once: the stray standing cover is no longer due for release"),
                    Some(Ok(())) => {}
                    Some(Err(error)) => {
                        tracing::warn!(
                            error = &error as &dyn std::error::Error,
                            "reconcile_once: failed to release a stray standing cover"
                        );
                    }
                }
            }
            // Engaging happens inside `start_begun` below, not here —
            // see the fn doc.
            Phase::Cover(CoverStep::Engage) | Phase::Cover(CoverStep::Hold) => {}
            Phase::Tunnel(TunnelStep::Start) => {
                let (Target::Connected { source }, Some(connecting)) = (&target, connecting.take()) else {
                    debug_assert!(false, "tunnel_step only yields Start for Target::Connected, and once");
                    continue;
                };
                // `Coverage::Uncovered`: a boot auto-connect that fails leaves the
                // host REACHABLE. The transient block-until-connected cover
                // would block all egress on a path the user never opted into,
                // so any bug in the connect sequence strands them with no
                // network and no visible cause — a worse failure than the leak
                // it prevents. Users who want the strict trade turn the kill
                // switch on, which engages the STANDING cover instead: a start
                // that fails before that install leaves a cover already in
                // force, and one that fails after it releases what it
                // installed (`release_failed_start_cover`).
                let started = pm
                    .start_begun(connecting, source, Coverage::Uncovered, cancel.clone())
                    .await;
                if let Err(error) = started {
                    tracing::warn!(
                        error = &error as &dyn std::error::Error,
                        "reconcile_once: failed to start the persisted target"
                    );
                }
            }
            Phase::Tunnel(TunnelStep::Hold) => {}
            // Only a system startup finds a session. "Do not connect" ends it as a Disconnect does, which logs what it
            // leaves.
            Phase::Tunnel(TunnelStep::Stop) => drop(pm.disconnect_and_open(|_phase| {}).await),
        }
    }
}

#[cfg(test)]
#[path = "reconciler_tests.rs"]
pub(crate) mod reconciler_tests;
