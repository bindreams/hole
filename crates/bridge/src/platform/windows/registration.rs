//! The bridge service's SCM registration: how `install` configures a new
//! service, and what the running bridge repairs of its own.
//!
//! Each is one function that production and the privileged tests both call, so
//! a test that registers or starts a service runs the same steps and a step
//! dropped from either fails one. The order of the steps of `install` and of
//! the bridge's startup is one function over a trait of its steps
//! ([`install_service`], [`run_startup_steps`]), so a test runs the order with a
//! recording implementation.

use std::io;

use tracing::{info, warn};
use windows_service::service::{Service, ServiceAccess};

use super::scm_failure;
use super::service_access::{let_the_group_start, let_the_group_start_the_service, ACCESS_LIST_RIGHTS};
use super::service_sid::{apply_service_sid, ensure_own_service_sid, SidRepairOutcome};
use super::SERVICE_DESCRIPTION;
use crate::service_scm::call_error::ScmCall;
use crate::service_start::InstallNotice;

/// The configuration of a just-created service that `install` cannot do
/// without, so its failure fails the install: the description, and the service
/// SID type that lets an uninstall tell the service's process from a stranger
/// reusing its id (`ProcessHolds::hold_current`). Needs [`CONFIGURE_ACCESS`].
///
/// It also lets the `hole` group [start the service](let_the_group_start). A failure of that is a warning, since each
/// start of the service does it again.
pub fn configure_new_service(service: &Service) -> io::Result<()> {
    service
        .set_description(SERVICE_DESCRIPTION)
        .map_err(|e| scm_failure(ScmCall::ChangeServiceConfig2, e))?;
    apply_service_sid(service)?;
    log_start_access(&let_the_group_start(service));
    Ok(())
}

/// The rights that [`configure_new_service`] needs.
pub const CONFIGURE_ACCESS: ServiceAccess = ServiceAccess::CHANGE_CONFIG.union(ACCESS_LIST_RIGHTS);

fn log_start_access(set: &io::Result<()>) {
    if let Err(e) = set {
        warn!(
            error = e as &dyn std::error::Error,
            "could not let the hole group start the service; a member may need an administrator to start it"
        );
    }
}

/// The steps of `install`, in the order [`install_service`] takes them.
pub trait NewServiceSteps {
    /// What the service is, once created.
    type Service;
    /// Deregister the service that is there.
    fn deregister(&mut self) -> Result<(), Box<dyn std::error::Error>>;
    /// Create the service.
    fn create(&mut self) -> io::Result<Self::Service>;
    /// Called once the service exists, before anything else is done to it.
    fn registered(&mut self);
    /// What the install cannot do without ([`configure_new_service`]).
    fn configure(&mut self, service: &Self::Service) -> io::Result<()>;
    /// Record the install as a command of the person's, for the start that follows: an install is no start of the
    /// computer.
    fn note_command(&mut self) -> io::Result<()>;
    /// Restart-on-failure.
    fn failure_actions(&mut self, service: &Self::Service) -> io::Result<()>;
}

/// Create a service, in place of the one that is there if this is a `reinstall`, say so
/// ([`NewServiceSteps::registered`]), configure it and note the install as a command. A deregistration that fails is
/// told, and the create then says whether the old service is in the way. The configuration and the note are required:
/// their failure fails the install. Auto-restart is hardening, applied on the just-created handle (no re-open, which can
/// race SCM propagation right after the create); its failure is a warning, since failing the whole install (an MSI custom
/// action) over it would be worse than shipping without it.
pub fn install_service<S: NewServiceSteps>(
    steps: &mut S,
    reinstall: bool,
    tell: &dyn Fn(InstallNotice),
) -> io::Result<()> {
    if reinstall {
        if let Err(e) = steps.deregister() {
            tell(InstallNotice::NotDeregistered(e));
        }
    }
    let service = steps.create()?;
    steps.registered();
    steps.configure(&service)?;
    steps.note_command()?;
    if let Err(e) = steps.failure_actions(&service) {
        warn!(
            error = &e as &dyn std::error::Error,
            "could not configure SCM restart-on-failure; service installed without auto-restart"
        );
    }
    Ok(())
}

/// What [`run_startup_repairs`] did, one field per repair.
#[derive(Debug)]
pub struct StartupRepairs {
    /// The service SID type, which only `bridge install` sets: a host updated
    /// in-app never got it.
    pub service_sid: io::Result<SidRepairOutcome>,
    /// Who may start the service: the members of the `hole` group as they are now.
    pub start_access: io::Result<()>,
}

/// The repairs the `--service` bridge makes to its own registration at startup,
/// each logged here. A failure is a warning and never stops the start: these
/// gate only the uninstaller's wait and a start by a member of the group, and a
/// bridge that will not start for them locks the user out. The SCM applies a
/// repaired SID type at the service's next start.
///
/// Called first in `run_service`, before anything that can wedge or be stopped.
pub fn run_startup_repairs() -> StartupRepairs {
    let service_sid = ensure_own_service_sid();
    match &service_sid {
        Ok(SidRepairOutcome::Applied) => info!("set the service SID type; the next start of the service carries it"),
        Ok(SidRepairOutcome::AlreadySet) => {}
        Err(e) => warn!(
            error = e as &dyn std::error::Error,
            "could not set the service SID type"
        ),
    }
    let start_access = let_the_group_start_the_service();
    log_start_access(&start_access);
    StartupRepairs {
        service_sid,
        start_access,
    }
}

/// The steps the `--service` bridge takes once it reports Running, up to its stop,
/// in the order [`run_startup_steps`] runs them. A step's failure is its own to
/// log; none stops the start.
// Run on the service's own runtime by `block_on`, never spawned, so the
// futures need no `Send` bound.
#[allow(async_fn_in_trait)]
pub trait StartupSteps {
    /// [`run_startup_repairs`].
    async fn repairs(&mut self);
    /// DNS recovery.
    async fn recover_dns(&mut self);
    /// Forward the SCM's Stop to the root cancellation token.
    fn forward_shutdown(&mut self);
    /// Sweep native-crash markers.
    async fn sweep_crash_markers(&mut self);
    /// Sweep `hole.exe.old-*` leftovers.
    async fn sweep_old_binaries(&mut self);
    /// Start the ETW consumer.
    fn start_etw(&mut self);
    /// The boot sequence all three entry points share: the plugin reap, route
    /// recovery, then the reconcile of the persisted target while the bridge
    /// serves. Ends with the service's stop.
    async fn boot_and_serve(&mut self);
}

/// Run the startup steps in order.
///
/// - The repairs come first: a bridge wedged or stopped in any later step never
///   reaches a repair placed after it.
/// - DNS recovery runs first of the state recoveries.
/// - The Stop is forwarded before the reconcile, so a Stop that arrives mid-boot
///   abandons the auto-connect.
/// - The serving comes last: every other step is done before a client is answered.
pub async fn run_startup_steps<S: StartupSteps>(steps: &mut S) {
    steps.repairs().await;
    steps.recover_dns().await;
    steps.forward_shutdown();
    steps.sweep_crash_markers().await;
    steps.sweep_old_binaries().await;
    steps.start_etw();
    steps.boot_and_serve().await;
}

#[cfg(test)]
#[path = "registration_tests.rs"]
mod registration_tests;
