//! Pure reconciliation decisions, and the order the two surfaces move in.
//!
//! Kept apart from any call site so cover fate and tunnel fate are decided in one place and
//! not re-derived by imitation. Nothing here performs I/O: every function is a table lookup
//! from measured/decided inputs to a step.

pub(crate) mod driver;
pub(crate) mod net_step;

use hole_common::config::StartupBehavior;
use hole_common::protocol::SessionSource;
use tokio_util::sync::CancellationToken;
use tun_engine::routing::failclosed::lockdown_state::Intent;
use tun_engine::routing::{CoverPresence, Routing};
use util::versioned_file::StoreError;

use crate::boot_session::{SharedBootSession, StartupChoice};
use crate::connection::ChangeUnderWay;
use crate::coverage::Coverage;
use crate::dns::system::Dns;
use crate::lifecycle::AdmissionError;
use crate::proxy::Proxy;
use crate::proxy_manager::{ProxyManager, ProxyState};
use crate::session_config::session_config;
use crate::settings::Settings;
use crate::started_by::StartedBy;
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
pub enum Occasion {
    /// This process started.
    BridgeStart,
    /// The computer started, as this process found out while it ran.
    SystemStartup,
}

/// What an [`Occasion`] calls for.
enum Due {
    /// Resolve the target by this startup choice, and bring the tunnel in line with it. A start that this takes obeys the
    /// token.
    Resolve(StartupBehavior, CancellationToken),
    /// The target stays as it is, and so does the tunnel.
    Nothing,
}

impl Occasion {
    /// `start`: the token of a start, or why the bridge starts nothing now. The choice is then left to its next start.
    fn due(self, boot: Boot, start: Result<CancellationToken, AdmissionError>, choice: StartupChoice) -> Due {
        let resolve = match (boot, start) {
            (Boot::Decide(on_startup), Ok(start)) => Due::Resolve(on_startup, start),
            (Boot::Decide(_), Err(AdmissionError)) => return Due::Nothing,
            (Boot::Hold, _) => return Due::Nothing,
        };
        match (self, choice) {
            (Occasion::BridgeStart, StartupChoice::Due) => resolve,
            // The bridge goes on as the one before it was.
            (Occasion::BridgeStart, StartupChoice::NotDue) => resolve,
            // The tunnel is left to the command.
            (Occasion::BridgeStart, StartupChoice::Commanded) => Due::Nothing,
            (Occasion::BridgeStart, StartupChoice::Unknown) => resolve,
            (Occasion::SystemStartup, StartupChoice::Due) => resolve,
            (Occasion::SystemStartup, StartupChoice::NotDue) => Due::Nothing,
            (Occasion::SystemStartup, StartupChoice::Commanded) => Due::Nothing,
            (Occasion::SystemStartup, StartupChoice::Unknown) => resolve,
        }
    }

    /// Whether the covers are brought in line with the target also when no choice is due. Only a start of the process can
    /// find some that nobody has looked after.
    fn settles_covers(self) -> bool {
        match self {
            Occasion::BridgeStart => true,
            Occasion::SystemStartup => false,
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
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TunnelStep<'a> {
    /// Start this session: the target authorises it and none is live.
    Start(&'a SessionSource),
    /// No action: a session is already live and should stay, or none is
    /// live and none is authorised.
    Hold,
    /// Tear the session down: the target no longer authorises it.
    Stop,
}

/// One decided action against one surface, tagged so [`step_order`] can
/// return a caller-agnostic sequence rather than a pair of typed slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase<T> {
    Cover(CoverStep),
    Tunnel(T),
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
            P::Recorded { .. } => CoverStep::Release,
            P::Indeterminate => CoverStep::Release,
            P::Absent => CoverStep::Hold,
            P::Unreachable => CoverStep::Hold,
            P::NotPermitted => CoverStep::Hold,
        },

        Target::Connected { .. } => match (intent, presence) {
            // `On` authorises the cover outright.
            (I::On, P::Live) => CoverStep::Hold,
            (I::On, P::Recorded { .. }) => CoverStep::Engage,
            (I::On, P::Indeterminate) => CoverStep::Engage,
            (I::On, P::Absent) => CoverStep::Engage,
            (I::On, P::Unreachable) => CoverStep::Hold,
            (I::On, P::NotPermitted) => CoverStep::Hold,

            // `Unreadable` reads as armed (`Intent::reads_armed`), the same
            // conservative lean `decide_cover_recovery` takes: an unreadable
            // preference is not consent to disarm.
            (I::Unreadable, P::Live) => CoverStep::Hold,
            (I::Unreadable, P::Recorded { .. }) => CoverStep::Engage,
            (I::Unreadable, P::Indeterminate) => CoverStep::Engage,
            (I::Unreadable, P::Absent) => CoverStep::Engage,
            (I::Unreadable, P::Unreachable) => CoverStep::Hold,
            (I::Unreadable, P::NotPermitted) => CoverStep::Hold,

            // `Off` never authorises engaging, and releases whatever is
            // actionable: unticking releases mid-session.
            (I::Off, P::Live) => CoverStep::Release,
            (I::Off, P::Recorded { .. }) => CoverStep::Release,
            (I::Off, P::Indeterminate) => CoverStep::Release,
            (I::Off, P::Absent) => CoverStep::Hold,
            (I::Off, P::Unreachable) => CoverStep::Hold,
            (I::Off, P::NotPermitted) => CoverStep::Hold,

            // `Unset` (no recorded preference at all) is not evidence to
            // arm; it is treated like `Off` here. Inferring `On` from a
            // live probe against an unset preference is `decide_cover_recovery`'s
            // boot-time job (`record_intent_on`), not this function's.
            (I::Unset, P::Live) => CoverStep::Release,
            (I::Unset, P::Recorded { .. }) => CoverStep::Release,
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
pub fn tunnel_step(session_live: bool, target: &Target) -> TunnelStep<'_> {
    match target {
        Target::Unreadable => TunnelStep::Hold,
        Target::Connected { source } => {
            if session_live {
                TunnelStep::Hold
            } else {
                TunnelStep::Start(source)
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

/// Decide the fate of the standing cover that a start put up before it failed.
///
/// A start for a connection on record keeps it, so that the computer is not open until the next try. Any other lifts what
/// it put up, whatever the probe says: no connection is on record before one is made, and a record that cannot be read
/// gives no leave to block.
pub fn failed_start_cover_disposition(intent: Intent, presence: CoverPresence, target: &Target) -> CoverDisposition {
    match target {
        Target::Connected { .. } => teardown_cover_disposition(intent, presence, target),
        Target::Off => CoverDisposition::ReleaseNow,
        Target::Unreadable => CoverDisposition::ReleaseNow,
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
pub fn step_order<T>(cover: CoverStep, tunnel: T) -> [Phase<T>; 2] {
    match cover {
        CoverStep::Release => [Phase::Tunnel(tunnel), Phase::Cover(cover)],
        CoverStep::Engage | CoverStep::Hold => [Phase::Cover(cover), Phase::Tunnel(tunnel)],
    }
}

// reconcile_once ======================================================================================================

/// What a reconcile does. While this lives, Status tells of the connect in it.
pub struct Plan {
    target: Target,
    tunnel: PlannedTunnel,
}

/// A [`TunnelStep`] with what it takes.
enum PlannedTunnel {
    Start {
        source: SessionSource,
        connecting: ChangeUnderWay,
        cancel: CancellationToken,
    },
    Stop,
    Hold {
        /// The session that stays.
        kept: Option<SessionSource>,
    },
}

/// Decides what [`reconcile_once`] does for `occasion`, and saves the target that it follows. `None` if nothing is to be
/// done. The two are apart so that the bridge can begin to serve in between.
///
/// The persisted target is folded through
/// `target::resolve_startup_target` against the startup setting,
/// so reconciliation afterward has exactly one input. `session` says whether the
/// setting is due, and is told once the choice is saved: a start whose
/// choice could not be read or saved leaves it to the next one. The resolved value is
/// persisted via `target::apply` before use: a later status read or session-event write must see it.
///
/// At [`Occasion::SystemStartup`] the choice is applied also to a session that is up.
///
/// `start` is the start's own token, through which a Disconnect, an Exit and the process's stop end it, or why the
/// bridge starts nothing any more. It is asked for with the proxy taken: a Disconnect that came before is found as a
/// command, and the process's last stop waits for the proxy.
pub async fn plan_reconcile<P, R, D>(
    pm: &mut ProxyManager<P, R, D>,
    session: &SharedBootSession,
    occasion: Occasion,
    start: Result<CancellationToken, AdmissionError>,
) -> Option<Plan>
where
    P: Proxy,
    R: Routing + 'static,
    D: Dns,
{
    let admitted = start.clone().ok();
    // The caller holds the proxy lock (lock order `state.proxy` -> cover lock). The cover lock orders this write of the
    // target with an Unblock's.
    let settings = pm.settings_handle().settings_async().await;
    let config = session_config(&SessionSource::Settings, &settings).map(drop);
    let from_settings = config.clone();
    let boot = Boot::of(&settings);
    let routing = pm.routing_handle();
    let state_dir = routing.state_dir().to_path_buf();
    let owner = routing.owner();
    let session = SharedBootSession::clone(session);
    // With the token of the start if the tunnel follows the target.
    type Resolved = (Option<CancellationToken>, Target);
    let (follows, target) = match tokio::task::spawn_blocking(move || -> Result<Resolved, StoreError> {
        let lock = routing.lock_covers();
        // An Unblock that the session has not noted yet replaces the target after this section.
        let decision = session.decide();
        let choice = decision.choice();
        match occasion.due(boot, start, choice) {
            Due::Resolve(on_startup, start) => {
                let target = target::apply(
                    lock.state_dir(),
                    &SecretStatePlacement::of_this_process(owner),
                    |current| target::resolve_startup_target(current, on_startup, choice, &from_settings),
                );
                decision.carried_out(target.is_ok());
                Ok((Some(start), target?))
            }
            Due::Nothing => {
                let target = target::load(lock.state_dir());
                decision.carried_out(false);
                Ok((None, target))
            }
        }
    })
    .await
    {
        Ok(Ok(resolved)) => resolved,
        Ok(Err(error)) => {
            tracing::error!(
                error = &error as &dyn std::error::Error,
                "failed to persist the startup-resolved target; reading current disk state instead of guessing"
            );
            (admitted, target::load(&state_dir))
        }
        Err(error) => {
            tracing::error!(
                error = &error as &dyn std::error::Error,
                "startup-target resolution task panicked; treating target as unreadable"
            );
            (admitted, Target::Unreadable)
        }
    };
    if follows.is_none() && !occasion.settles_covers() {
        return None;
    }
    if (occasion, follows.is_some()) == (Occasion::SystemStartup, true) {
        tracing::info!("the computer started: its startup choice is applied now");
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

    // A dead session counts as running until somebody asks for its health. One that is to end up off needs no asking: it
    // is ended like a live one.
    if let (Some(_), Target::Connected { .. }) = (&follows, &target) {
        if pm.check_health().is_some() {
            // The target stays, and with it the block, for the session that replaces this one.
            if let Err(error) = pm.stop_with(SessionEvent::Blipped).await {
                tracing::error!(
                    error = &error as &dyn std::error::Error,
                    "could not tear down the dead session that this start found"
                );
            }
        }
    }
    let session_live = pm.state() == ProxyState::Running;
    let hold = || PlannedTunnel::Hold {
        kept: pm.session_source().cloned(),
    };
    let applies = follows.is_some();
    let tunnel = match follows {
        None => hold(),
        Some(cancel) => match tunnel_step(session_live, &target) {
            TunnelStep::Start(source) => PlannedTunnel::Start {
                source: source.clone(),
                // Told as soon as it is known: the steps before the start can take long, and the bridge serves meanwhile.
                connecting: pm.begin_connecting(),
                cancel,
            },
            TunnelStep::Stop => PlannedTunnel::Stop,
            TunnelStep::Hold => hold(),
        },
    };
    if applies {
        // After the connect has begun: its first try is one of a new connection, and no moment reads as stopped.
        pm.end_retries();
    }
    Some(Plan { target, tunnel })
}

/// Reconcile the persisted target once, as `plan` says. The bridge serves meanwhile, so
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
/// since the process began, unless the computer was turned on after it.
pub async fn reconcile_once<P, R, D>(pm: &mut ProxyManager<P, R, D>, plan: Plan)
where
    P: Proxy,
    R: Routing + 'static,
    D: Dns,
{
    let Plan { target, tunnel } = plan;
    // A session that stays is what the covers are for, whatever the record says: its target may not have been saved.
    let kept = match &tunnel {
        PlannedTunnel::Hold { kept } => kept.clone(),
        PlannedTunnel::Start { .. } | PlannedTunnel::Stop => None,
    };
    let covered = |recorded: Target| match &kept {
        Some(source) => Target::Connected { source: source.clone() },
        None => recorded,
    };
    let intent = pm.effective_lockdown_intent();
    let presence = pm.cover_presence();
    let cover = cover_step(intent, presence, &covered(target));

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
                    let target = covered(target::load(lock.state_dir()));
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
            Phase::Tunnel(PlannedTunnel::Start {
                source,
                connecting,
                cancel,
            }) => {
                // `Coverage::Uncovered`: a boot auto-connect that fails leaves the
                // host REACHABLE. The transient block-until-connected cover
                // would block all egress on a path the user never opted into,
                // so any bug in the connect sequence strands them with no
                // network and no visible cause — a worse failure than the leak
                // it prevents. Users who want the strict trade turn the kill
                // switch on, which engages the STANDING cover instead: a start
                // that fails leaves a cover already in force, and keeps the
                // one it installed (`failed_start_cover_disposition`).
                let started = pm
                    .start_begun(connecting, &source, Coverage::Uncovered, StartedBy::Boot, cancel)
                    .await;
                if let Err(error) = started {
                    tracing::warn!(
                        error = &error as &dyn std::error::Error,
                        "reconcile_once: failed to start the persisted target"
                    );
                }
            }
            Phase::Tunnel(PlannedTunnel::Hold { .. }) => {}
            // "Do not connect" ends a session as a Disconnect does, which logs what it leaves.
            Phase::Tunnel(PlannedTunnel::Stop) => drop(pm.disconnect_and_open(|_phase| {}).await),
        }
    }
}

#[cfg(test)]
#[path = "reconciler_tests.rs"]
pub(crate) mod reconciler_tests;
