//! What an elevated helper tells the app of the request it was to send. The helper writes it over the empty file that the
//! app made (`--result-file`), since UAC leaves it no stdio.
//!
//! Each kind of request has a [`Reply`] of its own, and the app reads the report of the kind it asked for. App and helper
//! are the same program, so the format serves no other version.

use std::io;
use std::path::Path;

use hole_common::edition::Edition;
use hole_common::protocol::{BridgeRequest, BridgeResponse, FailedStart, StopError};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tracing::error;

use crate::bridge_client::{ClientError, SendFailureKind};

pub type Answer = Result<BridgeResponse, ClientError>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Report<R> {
    Answered {
        /// The bridge's answer to the request.
        reply: R,
        /// See [`BridgeClient::superseded`](crate::bridge_client::BridgeClient::superseded).
        superseded: Vec<Edition>,
    },
    /// There is no answer that can be used.
    Failed(SendFailure),
    /// Nothing was sent: the app had taken the request back.
    Withdrawn,
}

/// A request without a usable answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendFailure {
    pub kind: SendFailureKind,
    /// Shown to the person, so it names no file.
    pub detail: String,
}

/// What the bridge can answer to one kind of request. A bridge message is carried as it is: the bridge writes it, as a
/// system account with paths of its own.
pub trait Reply: Serialize + DeserializeOwned + Send + 'static {
    /// `None` if `answer` is no reply, or one to another kind of request.
    fn of(answer: &Answer) -> Option<Self>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartReply {
    Started,
    Error(FailedStart),
    /// Another start is under way.
    Concurrent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReply {
    Stopped,
    Error(StopError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeReply {
    Kept,
    /// The bridge refused it. Holds the bridge's reason.
    Rejected(String),
    /// The bridge could not store it. Holds what the bridge tells the person.
    NotStored(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnblockReply {
    Unblocked,
    /// Holds what the bridge tells the person.
    Failed(String),
}

/// The reply of a request that was never sent.
#[derive(Debug, Serialize)]
pub enum NoReply {}

impl Reply for StartReply {
    fn of(answer: &Answer) -> Option<Self> {
        match answer {
            Ok(BridgeResponse::Ack) => Some(Self::Started),
            Ok(BridgeResponse::StartFailed(e)) => Some(Self::Error(e.clone())),
            Err(ClientError::ConcurrentStart) => Some(Self::Concurrent),
            _ => None,
        }
    }
}

impl StartReply {
    /// The answer that this is the reply [of](Reply::of).
    pub fn into_answer(self) -> Answer {
        match self {
            Self::Started => Ok(BridgeResponse::Ack),
            Self::Error(e) => Ok(BridgeResponse::StartFailed(e)),
            Self::Concurrent => Err(ClientError::ConcurrentStart),
        }
    }
}

impl Reply for StopReply {
    fn of(answer: &Answer) -> Option<Self> {
        match answer {
            Ok(BridgeResponse::Ack) => Some(Self::Stopped),
            Ok(BridgeResponse::StopFailed(e)) => Some(Self::Error(e.clone())),
            _ => None,
        }
    }
}

impl Reply for ChangeReply {
    fn of(answer: &Answer) -> Option<Self> {
        match answer {
            Ok(BridgeResponse::Settings(_)) => Some(Self::Kept),
            Ok(BridgeResponse::Error { message }) => Some(Self::NotStored(message.clone())),
            Err(ClientError::ChangeRejected { message }) => Some(Self::Rejected(message.clone())),
            _ => None,
        }
    }
}

impl Reply for UnblockReply {
    fn of(answer: &Answer) -> Option<Self> {
        match answer {
            Ok(BridgeResponse::Ack) => Some(Self::Unblocked),
            Ok(BridgeResponse::Error { message }) => Some(Self::Failed(message.clone())),
            _ => None,
        }
    }
}

impl UnblockReply {
    /// The response that this is the reply [of](Reply::of).
    pub fn into_response(self) -> BridgeResponse {
        match self {
            Self::Unblocked => BridgeResponse::Ack,
            Self::Failed(message) => BridgeResponse::Error { message },
        }
    }
}

impl<R: Reply> Report<R> {
    /// `superseded`: see [`Self::Answered`].
    pub fn of(answer: &Answer, superseded: Vec<Edition>) -> Self {
        if let Some(reply) = R::of(answer) {
            return Self::Answered { reply, superseded };
        }
        let failure = answer.as_ref().err().and_then(|e| {
            Some(SendFailure {
                kind: e.send_failure()?,
                detail: e.to_string(),
            })
        });
        Self::Failed(failure.unwrap_or_else(|| {
            error!(?answer, "an elevated request is never answered with this");
            debug_assert!(false, "an elevated request is never answered with {answer:?}");
            SendFailure {
                kind: SendFailureKind::UnusableAnswer,
                detail: "unexpected response from the bridge".into(),
            }
        }))
    }
}

/// The helper's side: writes the report of an answer to the file at the path.
pub type WriteAnswer = fn(&Path, &Answer, Vec<Edition>) -> io::Result<()>;

/// How the answer to `request` is reported. `None` for a request that the app never has sent elevated.
pub fn writer_for(request: &BridgeRequest) -> Option<WriteAnswer> {
    match request {
        BridgeRequest::Start { .. } => Some(write_answer::<StartReply>),
        BridgeRequest::Stop { .. } => Some(write_answer::<StopReply>),
        BridgeRequest::ChangeSettings(_) => Some(write_answer::<ChangeReply>),
        BridgeRequest::Unblock { .. } => Some(write_answer::<UnblockReply>),
        BridgeRequest::Status
        | BridgeRequest::Metrics
        | BridgeRequest::Diagnostics
        | BridgeRequest::TestServer { .. }
        | BridgeRequest::LockdownOn { .. }
        | BridgeRequest::LockdownOff
        | BridgeRequest::GetSettings
        | BridgeRequest::RefreshAccess
        | BridgeRequest::ApplyUpdate { .. } => None,
    }
}

fn write_answer<R: Reply>(path: &Path, answer: &Answer, superseded: Vec<Edition>) -> io::Result<()> {
    write_report(path, &Report::<R>::of(answer, superseded))
}

/// The helper's side: writes `report` over the empty file the app made.
pub fn write_report<R: Serialize>(path: &Path, report: &Report<R>) -> io::Result<()> {
    let json = serde_json::to_vec(report).map_err(io::Error::other)?;
    crate::handover::write_back(path, &json)
}

/// The app's side. Its `TempPath` deletes the file.
pub fn read_report<R: Reply>(path: &Path) -> io::Result<Report<R>> {
    let content = std::fs::read(path)?;
    // The parser's own error echoes the file.
    serde_json::from_slice(&content)
        .map_err(|e| io::Error::other(hole_common::config::describe_parse_error(&e).to_string()))
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod report_tests;
