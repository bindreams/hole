//! DoH queriers, so a test drives a real bootstrap leg with no OS resolver or
//! network.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};

use crate::dns::bootstrap::DohQuerier;
use crate::dns::forwarder::UpstreamCause;

/// Fails every query at once with this cause, so a resolve fails with no network.
pub(crate) struct FailingQuerier(pub(crate) UpstreamCause);

#[async_trait::async_trait]
impl DohQuerier for FailingQuerier {
    async fn query(&self, _server: IpAddr, _wire: &[u8]) -> Result<Vec<u8>, UpstreamCause> {
        Err(self.0)
    }
}

/// Resolves exactly `host` to `ip`, as the record of its family alone: proves a start resolves via DoH (not the
/// OS) and hands the result downstream.
pub(crate) struct WiringStubQuerier {
    pub(crate) host: String,
    pub(crate) ip: IpAddr,
}

#[async_trait::async_trait]
impl DohQuerier for WiringStubQuerier {
    async fn query(&self, _server: IpAddr, wire: &[u8]) -> Result<Vec<u8>, UpstreamCause> {
        crate::dns::forwarder::answered_or_servfail(wire, || {
            use hickory_proto::op::{Message, MessageType, OpCode, Query};
            use hickory_proto::rr::rdata::{A, AAAA};
            use hickory_proto::rr::{Name, RData, Record, RecordType};
            let (record_type, data) = match self.ip {
                IpAddr::V4(v4) => (RecordType::A, RData::A(A(v4))),
                IpAddr::V6(v6) => (RecordType::AAAA, RData::AAAA(AAAA(v6))),
            };
            let q = Message::from_vec(wire).ok()?;
            if q.queries.first()?.query_type() != record_type {
                return None;
            }
            let n = Name::from_ascii(format!("{}.", self.host)).ok()?;
            let mut reply = Message::new(0, MessageType::Response, OpCode::Query);
            reply.add_query(Query::query(n.clone(), record_type));
            reply.add_answer(Record::from_rdata(n, 60, data));
            reply.to_vec().ok()
        })
    }
}

/// A [`WiringStubQuerier`] that records how the redaction registry renders its
/// hostname at each query: the registry's state at the run's first use of the
/// configured address, which a log line cannot show deterministically.
pub(crate) struct ArmedProbeQuerier {
    pub(crate) inner: WiringStubQuerier,
    /// `util::redact::redact_str(host)` at every query, in order.
    pub(crate) host_as_rendered: std::sync::Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl DohQuerier for ArmedProbeQuerier {
    async fn query(&self, server: IpAddr, wire: &[u8]) -> Result<Vec<u8>, UpstreamCause> {
        self.host_as_rendered
            .lock()
            .unwrap()
            .push(util::redact::redact_str(&self.inner.host).into_owned());
        self.inner.query(server, wire).await
    }
}

/// Each resolver answers every query with its stated code and no record, or fails with its stated cause. A resolver with
/// nothing stated must not be asked.
pub(crate) struct ResolverTable {
    answers: HashMap<IpAddr, Result<ResponseCode, UpstreamCause>>,
    /// Who was asked, and for which name, in order.
    pub(crate) asked: Mutex<Vec<(IpAddr, String)>>,
}

impl ResolverTable {
    pub(crate) fn new(answers: &[(&str, Result<ResponseCode, UpstreamCause>)]) -> Self {
        Self {
            answers: answers.iter().map(|(ip, a)| (ip.parse().unwrap(), *a)).collect(),
            asked: Mutex::default(),
        }
    }
}

#[async_trait::async_trait]
impl DohQuerier for ResolverTable {
    async fn query(&self, server: IpAddr, wire: &[u8]) -> Result<Vec<u8>, UpstreamCause> {
        let question = Message::from_vec(wire).unwrap().queries.remove(0);
        self.asked.lock().unwrap().push((server, question.name().to_utf8()));
        let code = self.answers[&server]?;
        let mut reply = Message::new(0, MessageType::Response, OpCode::Query);
        reply.metadata.response_code = code;
        reply.add_query(question);
        Ok(reply.to_vec().unwrap())
    }
}
