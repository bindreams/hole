//! Event-driven SCM stop/start waits via `NotifyServiceStatusChangeW` — a real
//! kernel rendezvous (an APC delivered on the actual state transition, awaited
//! in `SleepEx(INFINITE, TRUE)`), not a poll. The one paced wait is
//! [`settle::ExitWait::OnTheirOwn`]: a re-query at an interval while the
//! service is not STOPPED. A service marked for deletion gets no notification,
//! so it relies on this wait. The orchestration is a
//! pure state machine over a `ScmActor`; the real impl drives the raw
//! `windows`-crate SCM FFI behind it.

pub mod call_error;
pub mod hold;
pub mod registration;
pub mod repair;
pub mod retire;
pub mod scan;
pub mod settle;

#[cfg(test)]
mod world_tests;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WantState {
    Stopped,
    Running,
}

/// The states an arm for `want` asks to be told about, before `except` is left
/// out; `started` is whether `start()` has been issued.
///
/// An arm reports the service's CURRENT state at once if it is one of these
/// (the `NotifyServiceStatusChangeW` behaviour the first arm of every wait
/// relies on). A re-arm that still asked for the state it was just told would
/// be told it again at once, for as long as the state lasted: a busy loop of SCM
/// calls. So a re-arm names the state it just acted on as `except`, and waits
/// for the service to leave it.
///
/// A start wait includes STOPPED only after `start()`: the service is STOPPED
/// before it, and the arm would report that as a failed start.
pub fn states_to_arm(want: WantState, started: bool, except: Option<Observed>) -> Vec<Observed> {
    let base: &[Observed] = match want {
        WantState::Stopped => &[
            Observed::Stopped,
            Observed::StartPending,
            Observed::StopPending,
            Observed::Running,
        ],
        WantState::Running if started => &[Observed::Stopped, Observed::StartPending, Observed::Running],
        WantState::Running => &[Observed::StartPending, Observed::Running],
    };
    let states: Vec<Observed> = base.iter().copied().filter(|state| Some(*state) != except).collect();
    debug_assert!(!states.is_empty(), "an arm for no state never fires");
    states
}

/// The service state a `wait_callback` observed. Distinct from `WantState`: a
/// callback can report a state that is neither what the caller wants nor its
/// opposite. What each state means for a waiter is decided once, on this type
/// ([`Observed::for_start_wait`], [`Observed::reported_pid`]), never at a call
/// site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observed {
    Running,
    Stopped,
    StartPending,
    StopPending,
}

/// How far the process id the SCM reports for a state can be trusted
/// ([`Observed::reported_pid`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportedPid {
    /// The id names the service's process.
    Valid,
    /// The id "may not be valid": it can name no process, or another one.
    MayBeInvalid,
    /// The state has no process to name.
    Never,
}

impl ReportedPid {
    /// Whether an id the SCM names in this state is evidence that the process
    /// under it is the service's own. Where the id may be invalid it can name any
    /// process, so it is not.
    pub fn is_a_claim_about_the_service(self) -> bool {
        match self {
            ReportedPid::Valid => true,
            ReportedPid::MayBeInvalid => false,
            ReportedPid::Never => false,
        }
    }

    /// Whether a process found not to be the service's, on a claim of this kind,
    /// is still not the service's once the SCM names the same id on the claim
    /// `later`. A refusal under an id that may not be valid is a stranger's or a
    /// service process that has not run its grant yet; a valid claim on the same
    /// process says which, so the process is opened again under it.
    pub fn rejection_stands_under(self, later: ReportedPid) -> bool {
        match self {
            // Already as strong as a verdict gets: a refusal here is fatal.
            ReportedPid::Valid => true,
            ReportedPid::MayBeInvalid => !later.is_a_claim_about_the_service(),
            ReportedPid::Never => unreachable!("a state that names no process opens none"),
        }
    }

    /// Whether an id that no process has means the service's process has
    /// exited. Only where the id is valid is that a fact about the service;
    /// where it may be invalid it is a fact about the id.
    pub fn gone_id_is_an_exit(self) -> bool {
        match self {
            ReportedPid::Valid => true,
            ReportedPid::MayBeInvalid => false,
            ReportedPid::Never => false,
        }
    }
}

/// What a start wait does on seeing a state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartStep {
    Finished,
    /// A terminal `Stopped` after `start()` is a FAILED start (the swapped-in
    /// bridge stopped instead of reaching Running).
    Failed,
    KeepWaiting,
}

impl Observed {
    /// Whether a service in this state may have a process behind it, whose id
    /// the SCM reports. A process outlives the STOPPED the SCM reports for it,
    /// so the process, not the state, is what an uninstall waits out.
    ///
    /// The id is a claim: Microsoft documents that in START_PENDING and
    /// STOP_PENDING it "may not be valid", and in STOPPED it "is never valid"
    /// ([`QueryServiceStatusEx`, Remarks](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryservicestatusex#remarks)).
    /// So a `true` here only says an id is worth opening; the hold keeps the
    /// process only if its token carries the service SID
    /// ([`ProcessHolds::hold_current`](hold::ProcessHolds::hold_current)).
    pub fn names_a_process(self) -> bool {
        match self.reported_pid() {
            ReportedPid::Valid => true,
            ReportedPid::MayBeInvalid => true,
            ReportedPid::Never => false,
        }
    }

    /// How far the id the SCM reports in this state can be trusted, from the
    /// same Microsoft remarks as [`names_a_process`](Self::names_a_process).
    pub fn reported_pid(self) -> ReportedPid {
        match self {
            Observed::Running => ReportedPid::Valid,
            Observed::StartPending => ReportedPid::MayBeInvalid,
            Observed::StopPending => ReportedPid::MayBeInvalid,
            Observed::Stopped => ReportedPid::Never,
        }
    }

    /// The start wait's policy for this state.
    pub fn for_start_wait(self) -> StartStep {
        match self {
            Observed::Running => StartStep::Finished,
            Observed::Stopped => StartStep::Failed,
            Observed::StartPending => StartStep::KeepWaiting,
            // A stop in flight is not a failed start yet; its STOPPED is.
            Observed::StopPending => StartStep::KeepWaiting,
        }
    }
}

/// The granular SCM operations the start sequence needs, isolated so the
/// ordering can be unit-tested with a fake.
pub trait ScmActor {
    /// Register a status-change notification for `want`, leaving out `except`
    /// (see [`states_to_arm`]). `NotifyServiceStatusChangeW` is single-shot, so
    /// the sequence re-arms after every callback.
    fn arm(&mut self, want: WantState, except: Option<Observed>) -> std::io::Result<()>;
    fn start(&mut self) -> std::io::Result<()>;
    /// Block in an alertable wait until the armed notification fires; return the
    /// service's observed state from the callback buffer.
    fn wait_callback(&mut self) -> std::io::Result<Observed>;
}

/// Start the service, gated strictly on a real RUNNING callback; re-arms after a
/// non-terminal callback. Critical ordering: arm RUNNING BEFORE issuing start,
/// else the service can reach RUNNING before the arm and the notification only
/// fires on the NEXT entry into RUNNING — a hang. The cutover's
/// `start_service_wait_running` uses this.
pub fn start_via_notify<A: ScmActor>(a: &mut A) -> std::io::Result<()> {
    a.arm(WantState::Running, None)?;
    a.start()?;
    loop {
        let observed = a.wait_callback()?;
        match observed.for_start_wait() {
            StartStep::Finished => return Ok(()),
            // Give up (the cutover child then clears the marker + exits; the
            // SCM's restart-on-failure re-drives a transient failure).
            StartStep::Failed => {
                return Err(std::io::Error::other(
                    "service stopped before reaching Running (failed start)",
                ))
            }
            StartStep::KeepWaiting => a.arm(WantState::Running, Some(observed))?,
        }
    }
}

/// How [`run_via_notify`] gets to a service that runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnStopped {
    /// Ask for a start now. If somebody else has started the service, this asks for nothing and waits for nothing.
    Start,
    /// Ask for nothing: wait until the start or the stop that is under way is over.
    Return,
}

/// Returns once the service is RUNNING, or has changed without this caller: it is to be looked at again then. A start that
/// fails is an error.
///
/// A start is asked for only at the call and never after a wait, so a caller that gives up before the call has asked for
/// none.
pub fn run_via_notify<A: ScmActor>(a: &mut A, on_stopped: OnStopped) -> std::io::Result<()> {
    match on_stopped {
        OnStopped::Start => match start_via_notify(a) {
            Err(e) if call_error::is_already_running(&e) => Ok(()),
            ended => ended,
        },
        OnStopped::Return => wait_out_pending(a),
    }
}

/// Returns once the service is RUNNING or STOPPED.
fn wait_out_pending<A: ScmActor>(a: &mut A) -> std::io::Result<()> {
    // The first arm reports the state that the service is in.
    a.arm(WantState::Stopped, None)?;
    loop {
        match a.wait_callback()? {
            Observed::Running => return Ok(()),
            Observed::Stopped => return Ok(()),
            pending @ Observed::StartPending => a.arm(WantState::Stopped, Some(pending))?,
            pending @ Observed::StopPending => a.arm(WantState::Stopped, Some(pending))?,
        }
    }
}

#[cfg(target_os = "windows")]
mod system {
    //! Real `windows`-crate SCM impl. Raw FFI is sanctioned here (the isolation
    //! contract): the alertable `SleepEx(INFINITE, TRUE)` wait is a
    //! kernel rendezvous for an SCM-delivered APC, not a timeout-poll.

    use std::cell::UnsafeCell;
    use std::ffi::c_void;
    use std::io;
    use std::num::NonZeroU32;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use windows::core::HSTRING;
    use windows::Win32::Foundation::{
        ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE,
        ERROR_SERVICE_NOTIFY_CLIENT_LAGGING,
    };
    use windows::Win32::System::Services::{
        NotifyServiceStatusChangeW, StartServiceW, SERVICE_NOTIFY, SERVICE_NOTIFY_2W, SERVICE_NOTIFY_RUNNING,
        SERVICE_NOTIFY_START_PENDING, SERVICE_NOTIFY_STATUS_CHANGE, SERVICE_NOTIFY_STOPPED,
        SERVICE_NOTIFY_STOP_PENDING, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING,
        SERVICE_STOPPED, SERVICE_STOP_PENDING,
    };
    use windows::Win32::System::Threading::SleepEx;

    use super::call_error::{self, win32_code_of_hresult, ScmCall, ScmCallError};
    use super::registration::{Arming, Registration, Settle};
    use super::{states_to_arm, Observed, WantState};

    // `call_error` classifies the control answers by number so its tests run on
    // any host; the numbers must be the Win32 ones.
    const _: () = assert!(ERROR_SERVICE_ALREADY_RUNNING.0 == call_error::ERROR_SERVICE_ALREADY_RUNNING);
    const _: () = assert!(ERROR_SERVICE_DOES_NOT_EXIST.0 == call_error::ERROR_SERVICE_DOES_NOT_EXIST);
    const _: () = assert!(ERROR_SERVICE_MARKED_FOR_DELETE.0 == call_error::ERROR_SERVICE_MARKED_FOR_DELETE);

    mod handles;
    use handles::Handles;

    #[cfg(test)]
    #[path = "system_tests.rs"]
    mod system_tests;

    /// Receives the callback-reported current state across the `SleepEx` wait
    /// (its address is handed to the SCM as `pContext`). Atomics: the APC writes
    /// these from the kernel's callback context, so the awaiting loop must not
    /// treat them as loop-invariant. `fired` is the callback's last access.
    struct LastStatus {
        current_state: AtomicU32,
        fired: AtomicBool,
    }

    /// Everything one `NotifyServiceStatusChangeW` call hands the SCM: the notify
    /// buffer and the status slot its `pContext` names. The buffer is in an
    /// `UnsafeCell` because the SCM writes it from another thread while this
    /// process holds `&` references to the record.
    struct NotifyRecord {
        notify: UnsafeCell<SERVICE_NOTIFY_2W>,
        status: LastStatus,
    }

    // A layout change fails the build: the leak figure in
    // `docs/contributing/architecture/update-cutover.md` ("The notify record is
    // leaked on purpose") rests on this size; update that page with it.
    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(std::mem::size_of::<NotifyRecord>() == 88);

    impl NotifyRecord {
        /// A fresh record owned by a [`Registration`], its buffer's `pContext`
        /// already pointing at its own status slot. The only way to make one:
        /// the binding happens before the registration exists, so no record the
        /// SCM may already see is ever rebound.
        fn registered() -> Registration<Self> {
            Registration::new_with(
                Self {
                    notify: UnsafeCell::new(SERVICE_NOTIFY_2W {
                        dwVersion: SERVICE_NOTIFY_STATUS_CHANGE,
                        pfnNotifyCallback: Some(notify_callback),
                        ..Default::default()
                    }),
                    status: LastStatus {
                        current_state: AtomicU32::new(0),
                        fired: AtomicBool::new(false),
                    },
                },
                |record| {
                    // SAFETY: `Registration::new_with` runs this on the record's
                    // final address before the registration exists, so nothing
                    // else has the record and nothing else reads or writes the
                    // buffer.
                    unsafe {
                        (*record.notify.get()).pContext = (&record.status as *const LastStatus).cast_mut().cast()
                    };
                },
            )
        }

        /// The buffer to pass to `NotifyServiceStatusChangeW`.
        fn buffer(&self) -> *const SERVICE_NOTIFY_2W {
            self.notify.get()
        }
    }

    // SAFETY: single-shot notification: once `fired` is set the callback has
    // run and nothing can name the record again. (Why an unfired record is
    // never freed: see the `registration` module doc.)
    unsafe impl Settle for NotifyRecord {
        fn is_settled(&self) -> bool {
            self.status.fired.load(Ordering::Acquire)
        }
    }

    /// `NotifyServiceStatusChangeW` delivers the new status via an APC into this
    /// callback. The SCM hands back the `SERVICE_NOTIFY_2W` buffer as
    /// `pparameter`; we read its `pContext` (our `*mut LastStatus`) and copy out
    /// the current state. Runs on the thread that issued the alertable wait.
    ///
    /// The SCM always passes back the buffer registered in `arm`, with its
    /// `pContext` intact. If it ever does not, no callback can report and the
    /// waiter would park forever, so the process aborts: that is the intended
    /// outcome of a broken SCM contract. `abort` rather than a panic so that it
    /// holds in every build profile and allocates nothing in an APC.
    unsafe extern "system" fn notify_callback(pparameter: *const c_void) {
        // SAFETY: `pparameter` is the buffer the SCM was given in `arm`.
        if unsafe { deliver(pparameter.cast()) }.is_err() {
            std::process::abort();
        }
    }

    /// A notification the SCM could not have sent, were its contract kept.
    #[derive(Debug, PartialEq, Eq)]
    enum ContractBreach {
        NullBuffer,
        NullContext,
    }

    /// Copies the state in `buffer` into the status slot its `pContext` names and
    /// marks the slot fired.
    ///
    /// # Safety
    ///
    /// A non-null `buffer` is readable, and a non-null `pContext` in it is the
    /// `LastStatus` of a `NotifyRecord` that stays allocated until this call has
    /// returned (see `Settle for NotifyRecord`).
    unsafe fn deliver(buffer: *const SERVICE_NOTIFY_2W) -> Result<(), ContractBreach> {
        if buffer.is_null() {
            return Err(ContractBreach::NullBuffer);
        }
        // SAFETY: per the contract above.
        let slot = unsafe { (*buffer).pContext as *const LastStatus };
        if slot.is_null() {
            return Err(ContractBreach::NullContext);
        }
        // SAFETY: as above.
        unsafe {
            (*slot)
                .current_state
                .store((*buffer).ServiceStatus.dwCurrentState.0, Ordering::Release);
            (*slot).fired.store(true, Ordering::Release);
        }
        Ok(())
    }

    /// The `NotifyServiceStatusChangeW` mask that asks for `states`.
    ///
    /// Which states a wait asks for is decided in [`super::states_to_arm`], where
    /// it is tested on every host; this is only the SCM's bit for each.
    fn states_to_mask(states: &[Observed]) -> SERVICE_NOTIFY {
        states
            .iter()
            .fold(SERVICE_NOTIFY(0), |mask, state| mask | notify_bit(*state))
    }

    /// The SCM's notify bit for entering `state`.
    fn notify_bit(state: Observed) -> SERVICE_NOTIFY {
        match state {
            Observed::Stopped => SERVICE_NOTIFY_STOPPED,
            Observed::StartPending => SERVICE_NOTIFY_START_PENDING,
            Observed::StopPending => SERVICE_NOTIFY_STOP_PENDING,
            Observed::Running => SERVICE_NOTIFY_RUNNING,
        }
    }

    /// The observation for a raw `SERVICE_STATUS.dwCurrentState`, or `None` for
    /// a state the masks never arm (the pause states).
    pub(crate) fn observed_from_state(state: u32) -> Option<Observed> {
        match state {
            s if s == SERVICE_RUNNING.0 => Some(Observed::Running),
            s if s == SERVICE_STOPPED.0 => Some(Observed::Stopped),
            s if s == SERVICE_START_PENDING.0 => Some(Observed::StartPending),
            s if s == SERVICE_STOP_PENDING.0 => Some(Observed::StopPending),
            _ => None,
        }
    }

    /// Test seam for the two SCM outcomes a live SCM will not produce on demand.
    /// Production runs [`NoHooks`].
    #[doc(hidden)]
    pub trait Hooks {
        /// Called with the address of each fresh record just before
        /// `NotifyServiceStatusChangeW`. `Some(rc)` skips the call and acts as its
        /// failure code. Success is not injectable: it would leave an armed
        /// wait with nothing registered at the SCM, which never wakes.
        fn intercept_notify(&mut self, _record: usize) -> Option<NonZeroU32> {
            None
        }

        /// Called before each arm opens its handles. `Some(error)` makes that
        /// open fail with it.
        fn fail_open(&mut self) -> Option<io::Error> {
            None
        }
    }

    /// The production [`Hooks`]: both calls reach the real SCM.
    #[doc(hidden)]
    pub struct NoHooks;

    impl Hooks for NoHooks {}

    /// Owns the SCM + service handles the queries and controls use, the handles
    /// of the latest arm, and the registration of that arm.
    ///
    /// Each arm opens handles of its own, so no arm repeats the same service and
    /// state on one handle, which the SCM does not queue at once
    /// ([`NotifyServiceStatusChangeW`, Remarks](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-notifyservicestatuschangew#remarks)).
    /// It also builds a fresh [`NotifyRecord`] instead of rewriting one, so a
    /// callback from an earlier arm can never see a buffer a later arm is filling.
    /// A record is freed only after its callback has run, so an APC the SCM
    /// already queued still finds live memory at the thread's next alertable
    /// wait. An unsettled record is leaked: one [`NotifyRecord`] per
    /// `NotifyServiceStatusChangeW` call that did not settle, i.e. that dropped
    /// pending, failed, or returned `ERROR_SERVICE_NOTIFY_CLIENT_LAGGING`.
    /// Nothing caps how many such calls are made (the LAGGING retry has no
    /// cap), so nothing caps the leak.
    pub struct SystemScmActor<H: Hooks = NoHooks> {
        /// The handles of the latest arm. The next arm closes them, which cancels
        /// what is outstanding on them. Declared before `arming` so they close
        /// first on drop.
        armed: Option<Handles>,
        /// The handles for queries and controls.
        handles: Handles,
        service_name: HSTRING,
        /// What the latest `arm` left behind; only a confirmed one is waited on.
        arming: Arming<NotifyRecord>,
        /// The state most recently awaited (for the debug trace).
        awaiting: WantState,
        /// Whether `start()` has succeeded. Gates the two-phase arm: the STOPPED
        /// notify bit is added only after start (see [`super::states_to_arm`]).
        started: bool,
        hooks: H,
    }

    impl SystemScmActor {
        /// Open the SCM + service handles with start access.
        pub fn open(service_name: &str) -> io::Result<Self> {
            Self::open_with(service_name, NoHooks)
        }

        /// As [`open`](Self::open), with the right to wait for the service and not to start it. Every account has it.
        pub fn open_to_wait(service_name: &str) -> io::Result<Self> {
            Self::open_with_access(service_name, SERVICE_QUERY_STATUS, NoHooks)
        }
    }

    impl<H: Hooks> SystemScmActor<H> {
        /// [`open`](SystemScmActor::open) with `hooks` in place of the real SCM
        /// outcomes they intercept.
        #[doc(hidden)]
        pub fn open_with(service_name: &str, hooks: H) -> io::Result<Self> {
            Self::open_with_access(service_name, SERVICE_START, hooks)
        }

        /// [`open_with`](Self::open_with) with the start handle opened for
        /// `access` only.
        fn open_with_access(service_name: &str, access: u32, hooks: H) -> io::Result<Self> {
            let name = HSTRING::from(service_name);
            let handles = Handles::open(&name, access)?;
            Ok(Self {
                armed: None,
                handles,
                service_name: name,
                arming: Arming::Idle,
                awaiting: WantState::Stopped,
                started: false,
                hooks,
            })
        }

        /// Arms a notification for `states` on handles opened for it, closing
        /// the previous arm's first.
        ///
        /// `ERROR_SERVICE_NOTIFY_CLIENT_LAGGING` means the client missed a
        /// notification and "should close the handle to the SCM, open a new
        /// handle, and call this function again": the next pass of the loop,
        /// which opens fresh handles for every arm.
        fn arm_states(&mut self, states: &[Observed]) -> io::Result<()> {
            let mask = states_to_mask(states);
            // Whatever this arm does, the previous one is no longer what a wait
            // may rely on.
            self.arming.unconfirm();
            loop {
                // Closing the previous handles cancels what is outstanding on them.
                self.armed = None;
                let opened = match self.hooks.fail_open() {
                    Some(error) => Err(error),
                    None => Handles::open(&self.service_name, SERVICE_QUERY_STATUS),
                };
                let service = self.armed.insert(opened?).service();
                // Before the record exists: a failure here registers nothing.
                let registration = NotifyRecord::registered();
                let buffer = registration.get().buffer();
                let address = registration.get() as *const NotifyRecord as usize;
                // Stored before the call: a failed call may still have registered the record.
                self.arming.begin(registration);
                let rc = match self.hooks.intercept_notify(address) {
                    Some(rc) => rc.get(),
                    // SAFETY: `service` is a live handle (`armed` closes it only
                    // on the next arm or on drop) and `buffer` points at the
                    // record `arming` now owns, which is freed only once settled.
                    None => unsafe { NotifyServiceStatusChangeW(service, mask, buffer) },
                };
                if rc == 0 {
                    self.arming.confirm();
                    return Ok(());
                }
                if rc == ERROR_SERVICE_NOTIFY_CLIENT_LAGGING.0 {
                    tracing::warn!("SCM notify client lagging: arming again on fresh handles");
                    continue;
                }
                return Err(ScmCallError {
                    call: ScmCall::NotifyServiceStatusChange,
                    code: rc,
                }
                .into_io());
            }
        }

        /// Sleeps until the latest arm's notification fires and returns the
        /// state it reports, as the SCM's number.
        fn wait_for_the_armed_notification(&mut self) -> io::Result<u32> {
            // Alertable wait: blocks until the SCM delivers the notify APC, which
            // runs `notify_callback` and sets `status.fired`. A spurious early
            // wake (an unrelated APC) re-enters the wait. Only the last arm's
            // record, and only if its call succeeded, is one the SCM will fire.
            let Some(record) = self.arming.confirmed() else {
                return Err(io::Error::other("wait_callback without a successful arm"));
            };
            let status = &record.status;
            while !status.fired.load(Ordering::Acquire) {
                unsafe { SleepEx(u32::MAX, true) };
            }
            let state = status.current_state.load(Ordering::Acquire);
            // Trace here, NOT in `notify_callback`: that runs in an APC where any
            // allocation/lock (which `tracing` may take) is a hazard.
            tracing::debug!(scm_current_state = state, awaiting = ?self.awaiting, "SCM status callback fired");
            Ok(state)
        }
    }

    // No `Drop` impl: field order is the drop order.

    impl<H: Hooks> super::ScmActor for SystemScmActor<H> {
        fn arm(&mut self, want: WantState, except: Option<Observed>) -> io::Result<()> {
            self.awaiting = want;
            self.arm_states(&states_to_arm(want, self.started, except))
        }

        fn start(&mut self) -> io::Result<()> {
            let r = unsafe { StartServiceW(self.handles.service(), None) }.map_err(|e| {
                ScmCallError {
                    call: ScmCall::StartService,
                    code: win32_code_of_hresult(e.code().0),
                }
                .into_io()
            });
            // Not after a start that failed: the service may be STOPPED still, and the arm before the next one would
            // report that.
            self.started |= r.is_ok();
            r
        }

        fn wait_callback(&mut self) -> io::Result<Observed> {
            let state = self.wait_for_the_armed_notification()?;
            observed_from_state(state).ok_or_else(|| {
                io::Error::other(format!(
                    "the SCM reported service state {state}, which no wait here arms for"
                ))
            })
        }
    }

    /// The arms of the stop wait. The actor holds no process and reads no
    /// state, so it is no [`StopActor`](super::settle::StopActor): the stop
    /// wait runs over a session that also finds the service's processes
    /// ([`StopSession`](crate::platform::os::StopSession)).
    impl<H: Hooks> SystemScmActor<H> {
        /// Arms a notification for every state but `from`, on handles opened
        /// for this arm. Fails with the SCM's refusal if the service is marked
        /// for deletion.
        pub fn arm_leaving(&mut self, from: Observed) -> io::Result<()> {
            self.awaiting = WantState::Stopped;
            self.arm_states(&states_to_arm(WantState::Stopped, false, Some(from)))
        }

        /// Sleeps until the armed notification fires.
        pub fn await_callback(&mut self) -> io::Result<()> {
            self.wait_for_the_armed_notification().map(drop)
        }
    }
}

/// The observation for a raw `SERVICE_STATUS.dwCurrentState`.
#[cfg(target_os = "windows")]
pub(crate) use system::observed_from_state;
#[cfg(target_os = "windows")]
pub use system::{Hooks, NoHooks, SystemScmActor};

#[cfg(test)]
#[path = "service_scm_tests.rs"]
mod service_scm_tests;
