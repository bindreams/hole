use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Names one request, so that a later Disconnect or Unblock can take it back. Its sender mints one per request and never
/// uses it again. It is sent as an HTTP header's value, so it is visible ASCII; it is never empty, so a request
/// without an id is told apart from one with an id by its type.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct AttemptId(String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("an attempt id is one or more visible ASCII characters")]
pub struct InvalidAttemptId;

impl AttemptId {
    pub fn mint() -> Self {
        Self(uuid::Uuid::new_v4().to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AttemptId {
    type Error = InvalidAttemptId;

    fn try_from(id: String) -> Result<Self, InvalidAttemptId> {
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(InvalidAttemptId);
        }
        Ok(Self(id))
    }
}

impl FromStr for AttemptId {
    type Err = InvalidAttemptId;

    fn from_str(id: &str) -> Result<Self, InvalidAttemptId> {
        Self::try_from(id.to_owned())
    }
}

impl fmt::Display for AttemptId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
#[path = "attempt_id_tests.rs"]
mod attempt_id_tests;
