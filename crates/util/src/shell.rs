//! Quoting for a command a POSIX shell reads: one Hole hands to `/bin/sh`, or one a person copies into a terminal.

/// `word` as one single-quoted word, whatever is in it.
pub fn quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

#[cfg(test)]
#[path = "shell_tests.rs"]
mod shell_tests;
