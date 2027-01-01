use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Tells one line of the public status from every other. It is random, so it has no order. It is sent in a list that is an
/// HTTP header's value, so it is visible ASCII without a comma; it is never empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Edition(String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("an edition is one or more visible ASCII characters other than a comma")]
pub struct InvalidEdition;

impl Edition {
    pub fn mint() -> Self {
        Self(uuid::Uuid::new_v4().to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Edition {
    type Error = InvalidEdition;

    fn try_from(edition: String) -> Result<Self, InvalidEdition> {
        let fits = |byte: u8| byte.is_ascii_graphic() && byte != b',';
        match !edition.is_empty() && edition.bytes().all(fits) {
            true => Ok(Self(edition)),
            false => Err(InvalidEdition),
        }
    }
}

impl FromStr for Edition {
    type Err = InvalidEdition;

    fn from_str(edition: &str) -> Result<Self, InvalidEdition> {
        Self::try_from(edition.to_owned())
    }
}

impl fmt::Display for Edition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
#[path = "edition_tests.rs"]
mod edition_tests;
