use std::fmt;

use clap::ValueEnum;

#[allow(clippy::upper_case_acronyms)]
#[derive(Debug, PartialEq, Eq, Clone, Copy, ValueEnum, Hash)]
pub enum TransportProtocol {
    UDP,
    TCP,
}

impl fmt::Display for TransportProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UDP => f.write_str("UDP"),
            Self::TCP => f.write_str("TCP"),
        }
    }
}
