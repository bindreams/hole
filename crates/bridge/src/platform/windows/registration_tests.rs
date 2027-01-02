use std::cell::RefCell;

use super::*;

type Log = RefCell<Vec<&'static str>>;

// install =============================================================================================================

/// A new service that records each step and fails the ones it is told to.
struct RecordingInstall<'a> {
    log: &'a Log,
    fail: &'static [&'static str],
}

impl RecordingInstall<'_> {
    fn step(&self, name: &'static str) -> io::Result<()> {
        self.log.borrow_mut().push(name);
        if self.fail.contains(&name) {
            return Err(io::Error::other(name));
        }
        Ok(())
    }
}

impl NewServiceSteps for RecordingInstall<'_> {
    type Service = ();

    fn deregister(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        Ok(self.step("deregister")?)
    }
    fn create(&mut self) -> io::Result<()> {
        self.step("create")
    }
    fn registered(&mut self) {
        self.log.borrow_mut().push("registered");
    }
    fn configure(&mut self, _service: &()) -> io::Result<()> {
        self.step("configure")
    }
    fn note_command(&mut self) -> io::Result<()> {
        self.step("note_command")
    }
    fn failure_actions(&mut self, _service: &()) -> io::Result<()> {
        self.step("failure_actions")
    }
}

/// [`install_service`] where no service is there.
fn first_install(steps: &mut RecordingInstall) -> io::Result<()> {
    install_service(steps, false, &|notice| panic!("{notice:?}"))
}

/// Whether the old one is in the way is for the create to say.
#[skuld::test]
fn a_reinstall_deregisters_first_and_goes_on_if_that_fails() {
    for fail in [&[] as &[_], &["deregister"]] {
        let log = Log::default();
        let told = RefCell::new(Vec::new());

        install_service(&mut RecordingInstall { log: &log, fail }, true, &|notice| {
            told.borrow_mut().push(format!("{notice:?}"));
        })
        .unwrap();

        assert_eq!(log.borrow()[..2], ["deregister", "create"], "{fail:?}");
        assert_eq!(told.borrow().len(), fail.len(), "{told:?}");
    }
}

#[skuld::test]
fn a_new_service_is_created_marked_configured_and_has_its_boot_recorded_before_its_failure_actions() {
    let log = Log::default();
    first_install(&mut RecordingInstall { log: &log, fail: &[] }).unwrap();
    assert_eq!(
        *log.borrow(),
        ["create", "registered", "configure", "note_command", "failure_actions"]
    );
}

/// The description and the service SID type are what the uninstall tells the
/// service's process from a stranger by: without them the install has failed.
#[skuld::test]
fn a_service_that_cannot_be_configured_fails_the_install_before_its_failure_actions() {
    let log = Log::default();
    let error = first_install(&mut RecordingInstall {
        log: &log,
        fail: &["configure"],
    })
    .expect_err("the configuration failed");
    assert_eq!(error.to_string(), "configure");
    assert_eq!(*log.borrow(), ["create", "registered", "configure"]);
}

/// Without the record the first start would apply "On system startup".
#[skuld::test]
fn a_boot_that_cannot_be_recorded_fails_the_install() {
    let log = Log::default();
    let error = first_install(&mut RecordingInstall {
        log: &log,
        fail: &["note_command"],
    })
    .expect_err("the boot was not recorded");
    assert_eq!(error.to_string(), "note_command");
    assert_eq!(*log.borrow(), ["create", "registered", "configure", "note_command"]);
}

/// A restart-on-failure that could not be written is not worth failing an MSI
/// custom action over: the service is installed without it.
#[skuld::test]
fn failure_actions_that_cannot_be_written_do_not_fail_the_install() {
    let log = Log::default();
    first_install(&mut RecordingInstall {
        log: &log,
        fail: &["failure_actions"],
    })
    .unwrap();
    assert_eq!(
        *log.borrow(),
        ["create", "registered", "configure", "note_command", "failure_actions"]
    );
}

#[skuld::test]
fn a_service_that_cannot_be_created_is_configured_in_no_way() {
    let log = Log::default();
    first_install(&mut RecordingInstall {
        log: &log,
        fail: &["create"],
    })
    .expect_err("the create failed");
    assert_eq!(*log.borrow(), ["create"]);
}

// startup =============================================================================================================

/// A startup that records each step as it runs.
struct RecordingStartup<'a> {
    log: &'a Log,
}

impl StartupSteps for RecordingStartup<'_> {
    async fn repairs(&mut self) {
        self.log.borrow_mut().push("repairs");
    }
    async fn recover_dns(&mut self) {
        self.log.borrow_mut().push("recover_dns");
    }
    fn forward_shutdown(&mut self) {
        self.log.borrow_mut().push("forward_shutdown");
    }
    async fn sweep_crash_markers(&mut self) {
        self.log.borrow_mut().push("sweep_crash_markers");
    }
    async fn sweep_old_binaries(&mut self) {
        self.log.borrow_mut().push("sweep_old_binaries");
    }
    fn start_etw(&mut self) {
        self.log.borrow_mut().push("start_etw");
    }
    async fn boot_and_serve(&mut self) {
        self.log.borrow_mut().push("boot_and_serve");
    }
}

fn startup_order() -> Vec<&'static str> {
    let log = Log::default();
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    runtime.block_on(run_startup_steps(&mut RecordingStartup { log: &log }));
    log.into_inner()
}

fn at(order: &[&str], step: &str) -> usize {
    order
        .iter()
        .position(|s| *s == step)
        .unwrap_or_else(|| panic!("{step} must run: {order:?}"))
}

#[skuld::test]
fn every_startup_step_runs_exactly_once() {
    let mut order = startup_order();
    let mut steps = vec![
        "repairs",
        "recover_dns",
        "forward_shutdown",
        "sweep_crash_markers",
        "sweep_old_binaries",
        "start_etw",
        "boot_and_serve",
    ];
    order.sort_unstable();
    steps.sort_unstable();
    assert_eq!(order, steps);
}

/// A bridge wedged or stopped in any later step never reaches a repair placed
/// after it, and a repair gates only the uninstaller's wait: it comes first.
#[skuld::test]
fn the_startup_repairs_come_before_every_step_that_can_stop_the_bridge() {
    let order = startup_order();
    assert_eq!(order[0], "repairs", "{order:?}");
}

/// DNS recovery is the first of the state recoveries.
#[skuld::test]
fn dns_is_recovered_before_the_routes() {
    let order = startup_order();
    assert!(at(&order, "recover_dns") < at(&order, "boot_and_serve"), "{order:?}");
}

/// A Stop that arrives during the reconcile must be able to abandon the
/// auto-connect.
#[skuld::test]
fn the_reconcile_follows_the_shutdown_forwarding() {
    let order = startup_order();
    assert!(
        at(&order, "forward_shutdown") < at(&order, "boot_and_serve"),
        "{order:?}"
    );
}

/// The boot sequence ends with the service's stop, so a step after it would run at the stop.
#[skuld::test]
fn every_other_step_comes_before_the_serving() {
    let order = startup_order();
    assert_eq!(order.last(), Some(&"boot_and_serve"), "{order:?}");
}
