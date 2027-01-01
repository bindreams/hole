//! An account that the bridge does not admit: what comes of a click that is made while the one before it waits for an
//! administrator, or is with the elevated helper.

use super::*;
use crate::asked::asked_tests::ask_as;
use crate::elevation::{elevate, ElevatedRun, ElevationRequest};
use crate::handover::{take, TakeOutcome};
use crate::questions::Questions;
use crate::state::state_tests::{admit, noop_hook, poll_once, serve_router, test_link, test_socket_path};
use hole_common::protocol::BridgeRequest;
use std::cell::Cell;
use std::rc::Rc;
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
            async |start: ElevatedStart<'_>| self.elevate(start, StartReply::Started).await,
            async |stop: ElevatedStop<'_>| self.elevate(stop, StopReply::Stopped).await,
        )
        .await;
        result.map_or_else(|_| "failed".to_owned(), |outcome| format!("{outcome:?}"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Click {
    Connect,
    /// The power button while it connects.
    Cancel,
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
            let asked = ask_as(&asks, Ask::Connect, "x");
            spawn_local(async move { app.carry_out(Errand::Connect(asked)).await })
        }
        Click::Cancel => spawn_local(async move {
            let answer = app.link.cancel("x".parse().unwrap()).await;
            answer.map_or("refused", |_| "taken back").to_owned()
        }),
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
}

/// What came of each click, and the administrator prompts that were shown. The person allows each but the first.
async fn outcomes(row: usize, first: Click, at: At, then: &[Click]) -> (Vec<String>, Vec<String>) {
    let path = test_socket_path(&format!("not-admitted-{row}"));
    let _bridge = serve_router(&path, axum::Router::new()).await;
    admit(&path, false);
    let (prompts, mut shown) = mpsc::unbounded_channel::<Prompt>();
    let app = Rc::new(App {
        link: test_link(path, noop_hook()),
        questions: Questions::default(),
        prompts,
        exit_looked: Notify::new(),
    });
    let status = app.link.send(PlainRequest::Status).await;
    assert!(matches!(status, Err(ClientError::PermissionDenied)), "{status:?}");

    let mut tasks = vec![click(&app, first)];
    let mut prompted = Vec::new();
    let (mut on_screen, mut helper) = (None, None);
    if at != At::Click {
        let prompt = shown.recv().await.unwrap();
        prompted.push(prompt.what.clone());
        match at {
            At::Helper => helper = Some(prompt.allow().await),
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
    use At::{Helper, Prompt};
    use Click::*;
    type Row<'a> = (Click, At, &'a [Click], &'a [&'a str], &'a [&'a str]);
    // (the first click, how far it is, the next clicks, what comes of each, the prompts)
    let table: [Row; 17] = [
        // The Connect never left the app, and the prompt for it was enough.
        (Connect, Prompt, &[Disconnect], &["Cancelled", "Stopped"], &["connect"]),
        (Connect, Prompt, &[Exit], &["Cancelled", "goes at once"], &["connect"]),
        (Connect, Prompt, &[Cancel], &["Cancelled", "taken back"], &["connect"]),
        // What the helper's Start comes to is not shown to an account that is not admitted.
        (
            Connect,
            Helper,
            &[Disconnect],
            &["Stopped", "Stopped"],
            &["connect", "disconnect x"],
        ),
        (Connect, Helper, &[Exit], &["Stopped", "goes at once"], &["connect"]),
        (Connect, Helper, &[Cancel], &["Stopped", "refused"], &["connect"]),
        (
            Disconnect,
            Prompt,
            &[Disconnect],
            &["Stopped", "joined: Stopped"],
            &["disconnect"],
        ),
        (
            Disconnect,
            Prompt,
            &[Exit],
            &["Stopped", "goes at once"],
            &["disconnect"],
        ),
        (
            Disconnect,
            Prompt,
            &[Lockdown, Exit],
            &["Stopped", "taken back", "goes at once"],
            &["disconnect"],
        ),
        (
            Disconnect,
            Prompt,
            &[Connect, Exit],
            &["Stopped", "Cancelled", "goes at once"],
            &["disconnect"],
        ),
        (
            Disconnect,
            Helper,
            &[Disconnect],
            &["Stopped", "joined: Stopped"],
            &["disconnect"],
        ),
        (
            Disconnect,
            Helper,
            &[Exit],
            &["Stopped", "goes at once"],
            &["disconnect"],
        ),
        // The helper ends without the person, so the Exit waits for what the bridge says of Lockdown.
        (
            Disconnect,
            Helper,
            &[Lockdown, Exit],
            &["Stopped", "refused", "given up"],
            &["disconnect"],
        ),
        (
            Disconnect,
            Helper,
            &[Connect, Exit],
            &["Stopped", "Cancelled", "goes at once"],
            &["disconnect"],
        ),
        (
            Lockdown,
            At::Click,
            &[Disconnect],
            &["refused", "Stopped"],
            &["disconnect"],
        ),
        (Lockdown, At::Click, &[Exit], &["refused", "given up"], &[]),
        (Lockdown, At::Click, &[Lockdown], &["refused", "refused"], &[]),
    ];
    let mut wrong = Vec::new();
    for (row, (first, at, then, came, prompts)) in table.into_iter().enumerate() {
        let (actual, prompted) = LocalSet::new().run_until(outcomes(row, first, at, then)).await;
        // Which of the refusals of the two is there first is open.
        let actual: Vec<_> = actual
            .iter()
            .map(|came| came.replace("given up at once", "given up"))
            .collect();
        if actual != came || prompted != prompts {
            wrong.push(format!(
                "{first:?} at {at:?}, then {then:?}: {actual:?}, prompts {prompted:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
