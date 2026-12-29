use std::net::SocketAddr;

use thiserror::Error;

use crate::dns::protocol::{ProtocolError, ResultCode};

#[allow(clippy::module_name_repetitions)]
#[derive(Error, Debug)]
pub enum DnsError {
    #[error("no records found")]
    NoRecordsFound,
    #[error("non-existent domain")]
    NonExistentDomain,
    #[error("nameserver error ({0:?})")]
    Nameserver(ResultCode),
    #[error("{context}: {source}")]
    Network {
        context: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid data: {0}")]
    InvalidData(String),
    #[error("protocol error: {0}")]
    ProtocolData(#[from] ProtocolError),
    #[error("internal error: {0}")]
    Internal(String),
    #[error("resolver timeout ({0})")]
    Timeout(SocketAddr),
}
