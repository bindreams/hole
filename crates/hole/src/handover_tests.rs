use super::*;
use hole_common::protocol::SessionSource;

fn a_request() -> BridgeRequest {
    BridgeRequest::Start {
        source: SessionSource::Settings,
        attempt_id: "x".parse().unwrap(),
    }
}

fn handed_over() -> Handover {
    Handover::write(&a_request()).unwrap()
}

/// The app on its way through [`Handover::take_back`].
enum App<'a> {
    Idle(&'a Handover),
    Claimed(AppClaim<'a>),
    Deleted(DeletedRequest<'a>),
    /// It has taken the request back.
    Has,
    /// The helper has the request.
    HasNot,
}

impl App<'_> {
    fn step(&mut self) {
        *self = match std::mem::replace(self, App::HasNot) {
            App::Idle(handover) => handover.claim().unwrap().map_or(App::HasNot, App::Claimed),
            App::Claimed(claim) => App::Deleted(claim.delete_request().unwrap()),
            App::Deleted(deleted) => {
                deleted.free_claim();
                App::Has
            }
            ended @ (App::Has | App::HasNot) => ended,
        };
    }
}

/// Every order of the steps of both sides, each step whole: exactly one side has the request.
#[skuld::test]
fn one_side_has_the_request_whatever_the_order() {
    const APP_STEPS: usize = 3;
    for before_claim in 0..=APP_STEPS {
        for before_read in before_claim..=APP_STEPS {
            let order =
                format!("the helper claims after {before_claim} steps of the app and reads after {before_read}");
            let handover = handed_over();
            let helper = Helper::at(handover.path()).unwrap();
            let mut app = App::Idle(&handover);

            (0..before_claim).for_each(|_| app.step());
            let claimed = helper.claim().unwrap();
            (before_claim..before_read).for_each(|_| app.step());
            let sent = if claimed { helper.read().unwrap() } else { None };
            (before_read..APP_STEPS).for_each(|_| app.step());

            assert_eq!(matches!(app, App::Has), sent.is_none(), "{order}: sent {sent:?}");
        }
    }
}

/// What must hold does not depend on who is first.
#[skuld::test]
fn one_side_has_the_request_when_both_claim_at_once() {
    let handover = handed_over();
    let start = std::sync::Barrier::new(2);

    let (taken_back, sent) = std::thread::scope(|threads| {
        let app = threads.spawn(|| {
            start.wait();
            handover.take_back()
        });
        let helper = threads.spawn(|| {
            start.wait();
            take(handover.path()).unwrap()
        });
        (app.join().unwrap(), helper.join().unwrap())
    });

    let is_sent = matches!(sent, TakeOutcome::Request(_));
    assert_eq!(taken_back, !is_sent, "sent {sent:?}");
}

#[skuld::test]
fn a_helper_that_comes_first_has_the_request() {
    let handover = handed_over();

    assert_eq!(take(handover.path()).unwrap(), TakeOutcome::Request(a_request()));

    assert!(!handover.path().exists(), "it may hold a password");
    assert!(!handover.take_back());
    let second = take(handover.path()).unwrap();
    assert_eq!(second, TakeOutcome::Claimed, "a second helper sends nothing");
}

#[skuld::test]
fn a_helper_that_comes_after_the_app_sends_nothing() {
    let handover = handed_over();

    assert!(handover.take_back());

    assert!(!handover.path().exists());
    assert_eq!(take(handover.path()).unwrap(), TakeOutcome::NotThere);
}

/// The claim decides: the file is there and can be read, and is not sent.
#[skuld::test]
fn a_request_that_the_app_could_not_delete_is_not_sent() {
    let handover = handed_over();
    assert!(handover.claim().unwrap().is_some());

    assert!(handover.path().exists());
    assert_eq!(take(handover.path()).unwrap(), TakeOutcome::Claimed);
}

#[skuld::test]
fn nothing_is_left_after_the_helper_has_ended() {
    type End = fn(&Handover);
    let ends: [End; 3] = [
        |_| {},
        |handover| drop(take(handover.path()).unwrap()),
        |handover| assert!(handover.take_back()),
    ];
    for end in ends {
        let handover = handed_over();
        end(&handover);
        let (request, claim) = (
            handover.path().to_owned(),
            handover.path().with_file_name(&handover.claim),
        );
        drop(handover);
        assert!(!request.exists() && !claim.exists());
    }
}

/// The folder is the person's to fill. A name planted there must not make the elevated helper create or change a file
/// anywhere else.
#[skuld::test]
fn a_planted_link_leads_the_helper_nowhere() {
    let (folder, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let request = folder.path().join("request");
    let result = folder.path().join("result");
    let (claim_target, result_target) = (elsewhere.path().join("claim"), elsewhere.path().join("result"));
    std::fs::write(&request, serde_json::to_vec(&a_request()).unwrap()).unwrap();
    std::fs::write(&result_target, "theirs").unwrap();
    util::dir::testing::plant_link(&claim_target, &folder.path().join("request.claim"));
    util::dir::testing::plant_link(&result_target, &result);

    let taken = take(&request);
    assert!(!matches!(taken, Ok(TakeOutcome::Request(_))), "{taken:?}");
    assert!(write_back(&result, b"ours").is_err());

    assert!(!claim_target.exists());
    assert_eq!(std::fs::read(&result_target).unwrap(), b"theirs");
}

#[skuld::test]
fn a_result_is_written_only_over_the_apps_own_file() {
    let folder = tempfile::tempdir().unwrap();
    let result = folder.path().join("result");

    assert!(write_back(&result, b"ours").is_err());
    assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 0);

    std::fs::write(&result, "").unwrap();
    write_back(&result, b"ours").unwrap();
    assert_eq!(std::fs::read(&result).unwrap(), b"ours");
}

#[skuld::test]
fn a_request_file_that_is_not_there_is_not_sent() {
    let folder = tempfile::tempdir().unwrap();
    assert_eq!(take(&folder.path().join("request")).unwrap(), TakeOutcome::NotThere);
    let missing = take(&folder.path().join("no-folder").join("request"));
    assert!(matches!(missing, Err(TakeError::Folder { .. })), "{missing:?}");
}

/// Whoever writes a good file under the same name next is heard.
#[skuld::test]
fn only_a_request_that_is_to_be_sent_leaves_a_claim() {
    let folder = tempfile::tempdir().unwrap();
    let request = folder.path().join("request");
    let is_claimed = || folder.path().join("request.claim").exists();

    take(&request).unwrap();
    assert!(!is_claimed(), "there is no file");
    std::fs::create_dir(&request).unwrap();
    take(&request).expect_err("a folder is not read");
    assert!(!is_claimed(), "it cannot be read");
    std::fs::remove_dir(&request).unwrap();
    std::fs::write(&request, "not a request").unwrap();
    take(&request).expect_err("it is no request");
    assert!(!is_claimed(), "it is no request");

    std::fs::write(&request, serde_json::to_vec(&a_request()).unwrap()).unwrap();
    assert_eq!(take(&request).unwrap(), TakeOutcome::Request(a_request()));
    assert!(is_claimed());
}

/// Whose claim is there. The app's own one says nothing of the helper.
#[skuld::test]
fn only_the_claim_of_the_helper_says_that_it_runs() {
    let (waiting, claimed, taken_back) = (handed_over(), handed_over(), handed_over());
    take(claimed.path()).unwrap();
    assert!(taken_back.take_back());
    // As one that the app could not delete leaves it.
    std::fs::write(taken_back.path().with_file_name(&taken_back.claim), "").unwrap();

    let run = [&waiting, &claimed, &taken_back].map(Handover::is_with_helper);

    assert_eq!(run, [false, true, false]);
}

/// The helper runs on, and the wait for its claim is over.
#[skuld::test]
fn a_claim_ends_the_wait_for_the_helper() {
    let handover = handed_over();
    let (signs, sign) = mpsc::channel();
    let helper_runs_on = signs.clone();
    std::thread::scope(|threads| {
        let (over_tx, over) = mpsc::channel();
        let handover = &handover;
        threads.spawn(move || {
            handover.wait_for_helper(signs, &sign);
            over_tx.send(()).unwrap();
        });
        take(handover.path()).unwrap();
        // External event with a failure bound: the system announces the new file.
        let told = over.recv_timeout(std::time::Duration::from_secs(60));
        let _ = helper_runs_on.send(HelperSign::Ended);
        assert_eq!(told, Ok(()), "the system did not announce the claim");
    });
}

#[skuld::test]
fn the_end_of_the_helper_ends_the_wait_for_it() {
    for taken_back in [true, false] {
        let handover = handed_over();
        if taken_back {
            assert!(handover.take_back());
        }
        let (signs, sign) = mpsc::channel();
        signs.send(HelperSign::Ended).unwrap();
        handover.wait_for_helper(signs, &sign);
        assert!(!handover.is_with_helper(), "it was never there");
    }
}
