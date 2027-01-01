//! What the person is told to do when an Unblock does not lift the block: it follows from the service as it is when they
//! are told.

use super::*;
use crate::bridge_state::{NoAnswer, ServiceState};
use crate::setup::BridgeInstallStatus::{ChangeInProgress, Disabled, Installed, NotInstalled, Running};
use crate::state::state_tests::{marker_in, noop_hook, serve_router, test_socket_path};
use crate::state::ServiceStatusProbe;
use axum::http::StatusCode;
use axum::routing::post;
use cosca::identity::Liveness;
use hole_bridge::disable_record::DisabledBy;
use hole_common::protocol::ROUTE_UNBLOCK;
use std::future::Future;
use std::sync::Arc;
use tokio::sync::{mpsc, Notify};
use ServiceState::{Managed, Unmanaged, Unreadable};

const EVERY_SERVICE: [ServiceState; 8] = [
    Managed(Running),
    Managed(Installed),
    Managed(Disabled(DisabledBy::InterruptedChange)),
    Managed(Disabled(DisabledBy::Elsewhere)),
    Managed(ChangeInProgress),
    Managed(NotInstalled),
    Unmanaged,
    Unreadable,
];

/// Nothing starts a service that is disabled, needs repair or is not installed when the computer starts. A restart while
/// the service is being changed can leave it disabled.
fn advised(what: &str, service: ServiceState) -> String {
    match service {
        Managed(Running) => unblock_text(what),
        Managed(Installed) => unblock_text(what),
        Managed(Disabled(_)) => by_hand(what),
        Managed(NotInstalled) => by_hand(what),
        Managed(ChangeInProgress) => wait(what),
        Unmanaged => unblock_text(what),
        Unreadable => restart_unless_changing(what),
    }
}

fn by_hand(what: &str) -> String {
    format!("{what}\n\nRun these as an administrator. {UNLOCK_BY_HAND}")
}

fn wait(what: &str) -> String {
    format!(
        "{what}\n\nThe Hole service is being changed by an uninstall, a repair or an update that is in progress. \
         Try again when it finishes."
    )
}

fn restart_unless_changing(what: &str) -> String {
    format!(
        "{what}\n\n\
         If an uninstall, a repair or an update of Hole is in progress, wait until it finishes, then choose Unblock \
         Network again.\n\n\
         If not, restart the computer. If the network is still blocked after that, choose Unblock Network again.\n\n\
         Without a restart, run these as an administrator. {UNLOCK_BY_HAND}"
    )
}

/// What the app shows of the bridge as the person is told.
#[derive(Debug, Clone, Copy)]
enum Shown {
    Answered(ConnectionState),
    Unanswered(NoAnswer),
}

impl Shown {
    fn every() -> Vec<Self> {
        let answered = EVERY_CONNECTION.into_iter().map(Self::Answered);
        answered
            .chain(every_no_answer().into_iter().map(Self::Unanswered))
            .collect()
    }

    fn commit(self, link: &BridgeLink) {
        match self {
            Self::Answered(connection) => link.cell().commit(connection),
            Self::Unanswered(NoAnswer::NoAccess) => link.cell().commit_refused(),
            Self::Unanswered(NoAnswer::Unreachable(service)) => link.cell().commit_unanswered(service),
            Self::Unanswered(NoAnswer::Silent(_)) => link.cell().commit_silent(),
        }
    }
}

/// An update's marker, and whether the process that installs the update runs.
#[derive(Debug, Clone, Copy)]
enum Update {
    None,
    UnderWay,
    BrokenOff,
}

/// A link whose service manager answers with `probe`, and the folder of the update's marker.
fn link_during(
    update: Update,
    path: std::path::PathBuf,
    probe: impl Fn() -> ServiceState + Send + Sync + 'static,
) -> (BridgeLink, tempfile::TempDir) {
    let marker_dir = tempfile::tempdir().unwrap();
    let installer = match update {
        Update::None => None,
        Update::UnderWay => Some(Liveness::Alive),
        Update::BrokenOff => Some(Liveness::Dead),
    };
    if installer.is_some() {
        marker_in(marker_dir.path());
    }
    let probe: ServiceStatusProbe = Arc::new(probe);
    let link = BridgeLink::with_service_log_dir_and_liveness(
        path,
        marker_dir.path().to_path_buf(),
        noop_hook(),
        Arc::new(move |_| installer.expect("only a marker names an installer")),
        probe,
    );
    (link, marker_dir)
}

/// A bridge that leaves an Unblock unanswered until the person has been told so.
struct Bridge {
    link: BridgeLink,
    answer: Arc<Notify>,
    _marker_dir: tempfile::TempDir,
    _serving: tokio::task::JoinHandle<()>,
}

async fn bridge(update: Update, probe: impl Fn() -> ServiceState + Send + Sync + 'static) -> Bridge {
    let answer = Arc::new(Notify::new());
    let held = Arc::clone(&answer);
    // No answer to an Unblock looks like this.
    let garbled = post(move || async move {
        held.notified().await;
        StatusCode::IM_A_TEAPOT
    });
    let path = test_socket_path("unblock-advice");
    let _serving = serve_router(&path, axum::Router::new().route(ROUTE_UNBLOCK, garbled)).await;
    let (link, _marker_dir) = link_during(update, path, probe);
    Bridge {
        link,
        answer,
        _marker_dir,
        _serving,
    }
}

impl Bridge {
    /// Every message of an Unblock. `meanwhile` runs once the person has the first one, and then the answer comes.
    async fn told<F: Future<Output = ()>>(&self, bound: impl Fn() -> F, meanwhile: impl FnOnce()) -> Vec<String> {
        let (tell, mut told) = mpsc::unbounded_channel();
        let asked = self.link.asks().ask_unblock();
        let click = unblock_telling(&self.link, asked, bound, move |text, _| tell.send(text).unwrap());
        let person = async {
            let mut all = vec![told.recv().await.expect("the person is told that there is no answer")];
            meanwhile();
            self.answer.notify_one();
            while let Some(text) = told.recv().await {
                all.push(text);
            }
            all
        };
        tokio::join!(click, person).1
    }
}

/// A failed Unblock changes nothing in what is shown, and an update holds it, so that can be out of date.
#[skuld::test]
async fn an_unblock_that_reaches_nobody_advises_what_the_service_needs_now_whatever_is_shown() {
    let mut wrong = Vec::new();
    for shown in Shown::every() {
        for service in EVERY_SERVICE {
            let nobody = test_socket_path("unblock-advice-nobody");
            let (link, _marker_dir) = link_during(Update::None, nobody, move || service);
            shown.commit(&link);
            let told = Mutex::new(Vec::new());
            let tell = |text, _| told.lock().unwrap().push(text);
            unblock_telling(&link, link.asks().ask_unblock(), std::future::pending::<()>, tell).await;
            let told = told.into_inner().unwrap();
            if told != [advised(UNREACHABLE, service)] {
                wrong.push(format!("{shown:?} is shown, {service:?}: {told:#?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The first message stays open, so the same advice is not repeated.
#[skuld::test]
async fn the_person_is_told_again_at_the_end_if_something_else_is_to_be_done_then() {
    let mut wrong = Vec::new();
    for first in EVERY_SERVICE {
        for last in EVERY_SERVICE {
            let service = Arc::new(Mutex::new(first));
            let now = Arc::clone(&service);
            let bridge = bridge(Update::None, move || *now.lock().unwrap()).await;
            bridge.link.cell().commit(ConnectionState::Connected);
            bridge.link.cell().commit_silent();
            let told = bridge
                .told(only_the_first_bound_passes(), || *service.lock().unwrap() = last)
                .await;
            let mut expected = vec![advised(NO_ANSWER_YET, first)];
            if advised("", last) != advised("", first) {
                expected.push(advised(UNREACHABLE, last));
            }
            if told != expected {
                wrong.push(format!("{first:?}, then {last:?}: {told:#?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[skuld::test]
async fn nobody_is_told_to_restart_while_an_update_is_under_way() {
    let mut wrong = Vec::new();
    for service in EVERY_SERVICE {
        for (update, expected) in [
            (Update::UnderWay, wait(NO_ANSWER_YET)),
            (Update::BrokenOff, advised(NO_ANSWER_YET, service)),
        ] {
            let bridge = bridge(update, move || service).await;
            bridge.link.cell().commit(ConnectionState::Connected);
            let told = bridge.told(only_the_first_bound_passes(), || ()).await;
            if told != [expected] {
                wrong.push(format!("{service:?}, {update:?}: {told:#?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Nothing says then whether the service is being changed.
#[skuld::test]
async fn a_service_manager_that_does_not_answer_keeps_no_message_back() {
    let (release, held) = std::sync::mpsc::channel::<()>();
    let held = Mutex::new(held);
    let bridge = bridge(Update::None, move || {
        // Ends when the test drops `release`.
        let _ = held.lock().unwrap().recv();
        Managed(Running)
    })
    .await;
    let told = bridge.told(|| std::future::ready(()), || ()).await;
    drop(release);
    assert_eq!(told, [restart_unless_changing(NO_ANSWER_YET)]);
}
