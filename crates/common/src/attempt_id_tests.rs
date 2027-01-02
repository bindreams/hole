use super::*;

#[skuld::test]
fn an_id_that_cannot_name_a_request_is_refused() {
    for (id, accepted) in [
        ("6f1c2a9e-0000-4000-8000-000000000001", true),
        ("a", true),
        ("", false),
        (" ", false),
        ("a b", false),
        ("a\r\nx-other: 1", false),
        ("é", false),
    ] {
        assert_eq!(id.parse::<AttemptId>().is_ok(), accepted, "{id:?}");
        let json = serde_json::to_string(id).unwrap();
        let read = serde_json::from_str::<AttemptId>(&json);
        assert_eq!(read.is_ok(), accepted, "{id:?} from JSON");
        if let Ok(read) = read {
            assert_eq!(serde_json::to_string(&read).unwrap(), json);
        }
    }
}
