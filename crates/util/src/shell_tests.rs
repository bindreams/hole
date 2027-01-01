use super::*;

#[skuld::test]
fn a_word_is_one_single_quoted_word() {
    for (word, quoted) in [
        ("/Library/LaunchDaemons", "'/Library/LaunchDaemons'"),
        ("/Library/Application Support", "'/Library/Application Support'"),
        ("a'b", r"'a'\''b'"),
        ("$HOME `id`", "'$HOME `id`'"),
        ("", "''"),
    ] {
        assert_eq!(quote(word), quoted, "{word}");
    }
}
