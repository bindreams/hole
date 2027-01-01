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

    assert_eq!(taken_back, sent.is_none(), "sent {sent:?}");
}

#[skuld::test]
fn a_helper_that_comes_first_has_the_request() {
    let handover = handed_over();

    assert_eq!(take(handover.path()).unwrap(), Some(a_request()));

    assert!(!handover.path().exists(), "it may hold a password");
    assert!(!handover.take_back());
    assert_eq!(take(handover.path()).unwrap(), None, "a second helper sends nothing");
}

#[skuld::test]
fn a_helper_that_comes_after_the_app_sends_nothing() {
    let handover = handed_over();

    assert!(handover.take_back());

    assert!(!handover.path().exists());
    assert_eq!(take(handover.path()).unwrap(), None);
}

/// The claim decides: the file is there and can be read, and is not sent.
#[skuld::test]
fn a_request_that_the_app_could_not_delete_is_not_sent() {
    let handover = handed_over();
    assert!(handover.claim().unwrap().is_some());

    assert!(handover.path().exists());
    assert_eq!(take(handover.path()).unwrap(), None);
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
    assert!(!matches!(taken, Ok(Some(_))), "{taken:?}");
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
    assert_eq!(take(&folder.path().join("request")).unwrap(), None);
    let missing = take(&folder.path().join("no-folder").join("request"));
    assert!(matches!(missing, Err(TakeError::Folder { .. })), "{missing:?}");
}
