use super::*;

#[skuld::test]
fn an_edition_that_cannot_stand_in_a_list_is_refused() {
    for (edition, accepted) in [
        ("5f0c2a9e-0000-4000-8000-000000000001", true),
        ("a", true),
        ("", false),
        (" ", false),
        ("a b", false),
        ("a,b", false),
        ("a\r\nx-other: 1", false),
        ("é", false),
    ] {
        assert_eq!(edition.parse::<Edition>().is_ok(), accepted, "{edition:?}");
        let json = serde_json::to_string(edition).unwrap();
        let read = serde_json::from_str::<Edition>(&json);
        assert_eq!(read.is_ok(), accepted, "{edition:?} from JSON");
        if let Ok(read) = read {
            assert_eq!(serde_json::to_string(&read).unwrap(), json);
        }
    }
}

#[skuld::test]
fn a_new_edition_is_no_earlier_one_and_reads_back() {
    let (one, other) = (Edition::mint(), Edition::mint());

    assert_ne!(one, other);
    assert_eq!(one.as_str().parse(), Ok(one.clone()));
}
