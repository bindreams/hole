//! An account that the bridge does not admit: what comes of a click that is made while the one before it waits for an
//! administrator, or is with the elevated helper.

use super::*;
use crate::asked::asked_tests::ask_as;
use crate::elevation::{elevate, ElevatedRun, ElevationRequest};
use crate::handover::{take, TakeOutcome};
use crate::questions::Questions;
use crate::state::state_tests::{admit, noop_hook, poll_once, serve_router, standing, test_link, test_socket_path};
use crate::state::CoverReport;
use hole_common::protocol::BridgeRequest;
use std::cell::Cell;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task::{spawn_local, JoinHandle, LocalSet};

/// An administrator prompt on the screen. Dropped, it is declined.
struct Prompt {
    /// The request it is for, with the Connects that this takes back.
    what: String,
    allow: std::sync::mpsc::Sender<Allowed>,
}

struct Allowed {
    claimed: oneshot::Sender<()>,
    end: oneshot::Receiver<()>,
}

/// An elevated helper that has the request, and waits for the bridge. Dropped, it gets the bridge's answer.
struct RunningHelper(#[allow(dead_code)] oneshot::Sender<()>);

impl Prompt {
    async fn allow(self) -> RunningHelper {
        let (claimed, is_claimed) = oneshot::channel();
        let (ends, end) = oneshot::channel();
        self.allow.send(Allowed { claimed, end }).ok().unwrap();
        is_claimed.await.unwrap();
        RunningHelper(ends)
    }
}

struct App {
    link: BridgeLink,
    questions: Questions,
    prompts: mpsc::UnboundedSender<Prompt>,
    /// The Exit has looked at what it waits for.
    exit_looked: Notify,
    /// How many Connects were clicked.
    connects: Cell<u8>,
    /// Keeps the next answer to an elevated Connect from the app.
    answer_held: Cell<Option<HeldAnswer>>,
}

struct HeldAnswer {
    there: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

impl App {
    /// Elevates `request` as the app does. The bridge answers the helper with `reply`.
    async fn elevate<Q: ElevationRequest>(&self, request: Q, reply: Q::Reply) -> ElevationResult<Q::Reply>
    where
        Q::Reply: Send + 'static,
    {
        let prompts = self.prompts.clone();
        let start = move |run: ElevatedRun| {
            let ElevatedRun::Send(left) = run else {
                panic!("nobody grants access: {run:?}");
            };
            let what = match serde_json::from_slice(&std::fs::read(left.path()).unwrap()).unwrap() {
                BridgeRequest::Start { .. } => "connect".to_owned(),
                BridgeRequest::Stop { supersedes } => {
                    let ids: String = supersedes.iter().map(|id| format!(" {id}")).collect();
                    format!("disconnect{ids}")
                }
                other => panic!("{other:?}"),
            };
            let (allow, allowed) = std::sync::mpsc::channel();
            prompts.send(Prompt { what, allow }).ok().unwrap();
            let allowed = allowed.recv().ok();
            async move {
                let Some(Allowed { claimed, end }) = allowed else {
                    return ElevationResult::Cancelled;
                };
                let taken = take(left.path()).unwrap();
                claimed.send(()).unwrap();
                let _ = end.await;
                match taken {
                    TakeOutcome::Request(_) => ElevationResult::Answered(reply),
                    TakeOutcome::Claimed | TakeOutcome::NotThere => ElevationResult::Withdrawn,
                }
            }
        };
        elevate(&self.questions, request, || false, start).await
    }

    async fn carry_out(&self, errand: Errand) -> String {
        let result = carry_out(
            &self.link,
            errand,
            false,
            Prompts::Allowed,
            async |start: ElevatedStart<'_>| {
                let result = self.elevate(start, StartReply::Started).await;
                if let Some(held) = self.answer_held.take() {
                    held.there.send(()).unwrap();
                    held.release.await.unwrap();
                }
                result
            },
            async |stop: ElevatedStop<'_>| self.elevate(stop, StopReply::Stopped).await,
            || {},
        )
        .await;
        result.map_or_else(|_| "failed".to_owned(), |outcome| format!("{outcome:?}"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Click {
    Connect,
    Disconnect,
    Lockdown,
    Exit,
}

/// Clicks now. Answers the task of the click, which ends with what came of it.
fn click(app: &Rc<App>, click: Click) -> JoinHandle<String> {
    let app = Rc::clone(app);
    let asks = app.link.asks().clone();
    match click {
        Click::Connect => {
            let id = char::from(b'x' + app.connects.replace(app.connects.get() + 1));
            let asked = ask_as(&asks, Ask::Connect, &id.to_string());
            spawn_local(async move { app.carry_out(Errand::Connect(asked)).await })
        }
        Click::Disconnect => match asks.ask_disconnect() {
            AskedDisconnect::Sent(open) => spawn_local(async move { app.carry_out(Errand::Disconnect(open)).await }),
            AskedDisconnect::Joined(joined) => {
                spawn_local(async move { format!("joined: {:?}", joined.ended().await.unwrap().unwrap()) })
            }
            AskedDisconnect::NotTaken => panic!("the app takes requests"),
        },
        Click::Lockdown => {
            let asked = asks.ask(Ask::LockdownOn);
            spawn_local(async move {
                let came = Cell::new("taken back");
                change_lockdown(&app.link, asked, || {}, |_text, _told| came.set("refused")).await;
                came.get().to_owned()
            })
        }
        Click::Exit => {
            let let_out = asks.begin_exit(|| {}).unwrap();
            spawn_local(async move {
                assert!(app.link.stop(&let_out).await.is_err(), "the bridge admits nobody");
                let mut ended = Box::pin(asks.exit_ended(|| "given up", || "goes"));
                let at_once = poll_once(ended.as_mut());
                app.exit_looked.notify_one();
                match at_once {
                    std::task::Poll::Ready((ended, _)) => format!("{ended} at once"),
                    std::task::Poll::Pending => ended.await.0.to_owned(),
                }
            })
        }
    }
}

/// How far the first click has come when the next ones are made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    /// Its request has not been sent.
    Click,
    /// Its administrator prompt is on the screen. After the other clicks the person declines that of a Connect, and
    /// allows that of a Disconnect.
    Prompt,
    /// The helper has the request. It has the bridge's answer after the other clicks.
    Helper,
    /// The helper of a Connect has the bridge's answer. The app takes note of it after the other clicks.
    Answered,
}

/// What the app was told before the first click. The bridge refuses it from then on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Before {
    Nothing,
    Status(ConnectionState, HostBlock),
    /// A bridge that may still connect by itself.
    StartupChoicePending,
    /// The bridge's answer to an elevated Connect: it connected.
    ElevatedConnect,
}

/// What came of each click, and the administrator prompts that were shown. The person allows each but the first.
async fn outcomes(before: Before, first: Click, at: At, then: &[Click]) -> (Vec<String>, Vec<String>) {
    static RUNS: AtomicUsize = AtomicUsize::new(0);
    let path = test_socket_path(&format!("not-admitted-{}", RUNS.fetch_add(1, Ordering::Relaxed)));
    let _bridge = serve_router(&path, axum::Router::new()).await;
    admit(&path, false);
    let (prompts, mut shown) = mpsc::unbounded_channel::<Prompt>();
    let app = Rc::new(App {
        link: test_link(path, noop_hook()),
        questions: Questions::default(),
        prompts,
        exit_looked: Notify::new(),
        connects: Cell::new(0),
        answer_held: Cell::new(None),
    });
    if let Before::Status(connection, block) = before {
        let cover = match block {
            HostBlock::KillSwitch => standing(CoverPresence::Live),
            HostBlock::ConnectFailed | HostBlock::Open | HostBlock::Untold => CoverReport::NONE,
        };
        let connect_failed = block == HostBlock::ConnectFailed;
        app.link
            .cell()
            .commit_status(connection, None, false, cover, connect_failed);
    }
    if before == Before::StartupChoicePending {
        app.link.cell().commit_startup_choice(true);
    }
    let status = app.link.send(PlainRequest::Status).await;
    assert!(matches!(status, Err(ClientError::PermissionDenied)), "{status:?}");
    if before == Before::ElevatedConnect {
        let connect = click(&app, Click::Connect);
        drop(shown.recv().await.unwrap().allow().await);
        connect.await.unwrap();
    }
    let (there, answer_there) = oneshot::channel();
    let (release, released) = oneshot::channel();
    if at == At::Answered {
        app.answer_held.set(Some(HeldAnswer {
            there,
            release: released,
        }));
    }

    let mut tasks = vec![click(&app, first)];
    let mut prompted = Vec::new();
    let (mut on_screen, mut helper) = (None, None);
    if at != At::Click {
        let prompt = shown.recv().await.unwrap();
        prompted.push(prompt.what.clone());
        match at {
            At::Helper => helper = Some(prompt.allow().await),
            At::Answered => {
                drop(prompt.allow().await);
                answer_there.await.unwrap();
            }
            At::Prompt | At::Click => on_screen = Some(prompt),
        }
    }
    tasks.extend(then.iter().map(|then| click(&app, *then)));
    if then.contains(&Click::Exit) {
        app.exit_looked.notified().await;
    }
    match on_screen {
        Some(prompt) if first == Click::Disconnect => drop(prompt.allow().await),
        declined => drop(declined),
    }
    drop(helper);
    if at == At::Answered {
        release.send(()).unwrap();
    }
    let mut came = Vec::new();
    for task in &mut tasks {
        loop {
            tokio::select! {
                biased;
                result = &mut *task => break came.push(result.unwrap()),
                prompt = shown.recv() => {
                    let prompt = prompt.unwrap();
                    prompted.push(prompt.what.clone());
                    drop(prompt.allow().await);
                }
            }
        }
    }
    (came, prompted)
}

/// A change of Lockdown has no prompt and no helper: the bridge refuses it, and the person is told.
#[skuld::test]
async fn every_click_after_another_comes_to_its_end() {
    use At::{Answered, Helper, Prompt};
    use Before::{ElevatedConnect, Nothing, StartupChoicePending};
    use Click::*;
    type Row<'a> = (Before, Click, At, &'a [Click], &'a [&'a str], &'a [&'a str]);
    // (what was told before, the first click, how far it is, the next clicks, what comes of each, the prompts)
    #[rustfmt::skip]
    let table: [Row; 18] = [
        // The Connect never left the app, and the prompt for it was enough.
        (Nothing, Connect, Prompt, &[Disconnect], &["Cancelled", "Cancelled"], &["connect"]),
        (Nothing, Connect, Prompt, &[Exit], &["Cancelled", "goes at once"], &["connect"]),
        (Nothing, Connect, Helper, &[Disconnect], &["Cancelled", "Stopped"], &["connect", "disconnect x"]),
        (Nothing, Connect, Helper, &[Exit], &["Running", "goes at once"], &["connect"]),
        // The bridge has carried the Connect out, so the Stop need not name it.
        (Nothing, Connect, Answered, &[Disconnect], &["Cancelled", "Stopped"], &["connect", "disconnect"]),
        // The first connection is still there.
        (ElevatedConnect, Connect, Prompt, &[Disconnect], &["Cancelled", "Stopped"], &["connect", "disconnect"]),
        // The bridge would connect by itself.
        (StartupChoicePending, Connect, Prompt, &[Disconnect], &["Cancelled", "Stopped"], &["connect", "disconnect"]),
        (Nothing, Disconnect, Prompt, &[Disconnect], &["Stopped", "joined: Stopped"], &["disconnect"]),
        (Nothing, Disconnect, Prompt, &[Exit], &["Stopped", "goes at once"], &["disconnect"]),
        (Nothing, Disconnect, Prompt, &[Lockdown, Exit], &["Stopped", "taken back", "goes at once"], &["disconnect"]),
        (Nothing, Disconnect, Prompt, &[Connect, Exit], &["Stopped", "Cancelled", "goes at once"], &["disconnect"]),
        (Nothing, Disconnect, Helper, &[Disconnect], &["Stopped", "joined: Stopped"], &["disconnect"]),
        (Nothing, Disconnect, Helper, &[Exit], &["Stopped", "goes at once"], &["disconnect"]),
        // The helper ends without the person, so the Exit waits for what the bridge says of Lockdown.
        (Nothing, Disconnect, Helper, &[Lockdown, Exit], &["Stopped", "refused", "given up"], &["disconnect"]),
        (Nothing, Disconnect, Helper, &[Connect, Exit], &["Stopped", "Cancelled", "goes at once"], &["disconnect"]),
        (Nothing, Lockdown, At::Click, &[Disconnect], &["refused", "Stopped"], &["disconnect"]),
        (Nothing, Lockdown, At::Click, &[Exit], &["refused", "given up"], &[]),
        (Nothing, Lockdown, At::Click, &[Lockdown], &["refused", "refused"], &[]),
    ];
    let mut wrong = Vec::new();
    for (before, first, at, then, came, prompts) in table {
        let run = outcomes(before, first, at, then);
        let (actual, prompted) = LocalSet::new().run_until(run).await;
        // Which of the refusals of the two is there first is open.
        let actual: Vec<_> = actual
            .iter()
            .map(|came| came.replace("given up at once", "given up"))
            .collect();
        if actual != came || prompted != prompts {
            wrong.push(format!(
                "{before:?}, {first:?} at {at:?}, then {then:?}: {actual:?}, prompts {prompted:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A Disconnect that took a Connect back before it left the app needs an administrator for the rest: a connection or a
/// block that the bridge told of before it refused this account.
#[skuld::test]
async fn a_disconnect_ends_what_the_bridge_told_of_before_it_refused_the_account() {
    let mut wrong = Vec::new();
    for connection in EVERY_CONNECTION {
        for block in [HostBlock::Open, HostBlock::ConnectFailed, HostBlock::KillSwitch] {
            let is_nothing_left = (connection, block) == (ConnectionState::Stopped, HostBlock::Open);
            let (came, prompts): (_, &[&str]) = match is_nothing_left {
                true => (["Cancelled", "Cancelled"], &["connect"]),
                false => (["Cancelled", "Stopped"], &["connect", "disconnect"]),
            };
            let name = format!("{connection:?}-{block:?}");
            let before = Before::Status(connection, block);
            let run = outcomes(before, Click::Connect, At::Prompt, &[Click::Disconnect]);
            let (actual, prompted) = LocalSet::new().run_until(run).await;
            if actual != came || prompted != prompts {
                wrong.push(format!("{name}: {actual:?}, prompts {prompted:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
