#![allow(clippy::upper_case_acronyms)]
#![allow(clippy::struct_excessive_bools)]
#![allow(clippy::too_many_lines)]

use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};

use clap::ValueEnum;
use num_enum::{IntoPrimitive, TryFromPrimitive};
use serde::Serialize;
use thiserror::Error;

use crate::io::packet_buffer::{PacketBuffer, PacketBufferError};

use super::error::DnsError;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error(transparent)]
    Buffer(#[from] PacketBufferError),
    #[error("invalid result code: {0}")]
    InvalidResultCode(u8),
    #[error("invalid query type: {0}")]
    InvalidQueryType(u16),
    #[error("RDATA length overflow")]
    RdataLengthOverflow,
    #[error("RDATA exceeds packet bounds")]
    RdataOutOfBounds,
    #[error("invalid {qtype} RDATA length: {len}")]
    InvalidRdataLength { qtype: &'static str, len: usize },
    #[error("TXT string exceeds RDATA bounds")]
    TxtOutOfBounds,
    #[error("RDATA length mismatch")]
    RdataLengthMismatch,
    #[error("format error (FORMERR)")]
    FormatError,
    #[error("DNS reply did not have QR=1")]
    NotAResponse,
    #[error("unexpected DNS question count: {0}")]
    UnexpectedQuestionCount(usize),
    #[error("DNS response question mismatch (expected {expected}, got {actual})")]
    QuestionMismatch { expected: String, actual: String },
}

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    Copy,
    ValueEnum,
    Hash,
    PartialOrd,
    Ord,
    IntoPrimitive,
    TryFromPrimitive,
    Serialize,
)]
#[repr(u16)]
pub enum QueryType {
    A = 1,
    NS = 2,
    CNAME = 5,
    SOA = 6,
    MX = 15,
    TXT = 16,
    AAAA = 28,
    SRV = 33,
    DNSKEY = 48,
    PTR = 12,
    ANY = 255,
}

impl fmt::Display for QueryType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::A => "A",
            Self::NS => "NS",
            Self::CNAME => "CNAME",
            Self::SOA => "SOA",
            Self::MX => "MX",
            Self::TXT => "TXT",
            Self::AAAA => "AAAA",
            Self::SRV => "SRV",
            Self::DNSKEY => "DNSKEY",
            Self::PTR => "PTR",
            Self::ANY => "ANY",
        };
        f.write_str(name)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, IntoPrimitive, TryFromPrimitive, Serialize, Hash)]
#[repr(u8)]
pub enum ResultCode {
    NOERROR = 0,
    FORMERR = 1,
    SERVFAIL = 2,
    NXDOMAIN = 3,
    NOTIMP = 4,
    REFUSED = 5,
    YXDOMAIN = 6,
    YXRRSET = 7,
    NXRRSET = 8,
    NOTAUTH = 9,
    NOTZONE = 10,
    BADVERS = 11,
    RCODE12 = 12,
    RCODE13 = 13,
    RCODE14 = 14,
    RCODE15 = 15,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Hash)]
pub struct DnsHeader {
    pub id: u16,

    pub recursion_desired: bool,
    pub truncated_message: bool,
    pub authoritative_answer: bool,
    pub opcode: u8,
    pub response: bool,

    pub rescode: ResultCode,
    pub checking_disabled: bool,
    pub authed_data: bool,
    pub z: bool,
    pub recursion_available: bool,

    pub questions: u16,
    pub answers: u16,
    pub authoritative_entries: u16,
    pub resource_entries: u16,
}

impl Default for DnsHeader {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsHeader {
    pub const fn new() -> Self {
        Self {
            id: 0,

            recursion_desired: false,
            truncated_message: false,
            authoritative_answer: false,
            opcode: 0,
            response: false,

            rescode: ResultCode::NOERROR,
            checking_disabled: false,
            authed_data: false,
            z: false,
            recursion_available: false,

            questions: 0,
            answers: 0,
            authoritative_entries: 0,
            resource_entries: 0,
        }
    }

    pub fn read(&mut self, buffer: &mut PacketBuffer) -> Result<(), ProtocolError> {
        self.id = buffer.read_u16()?;

        let flags = buffer.read_u16()?;
        let a = (flags >> 8) as u8;
        let b = (flags & 0xFF) as u8;
        self.recursion_desired = (a & (1 << 0)) > 0;
        self.truncated_message = (a & (1 << 1)) > 0;
        self.authoritative_answer = (a & (1 << 2)) > 0;
        self.opcode = (a >> 3) & 0x0F;
        self.response = (a & (1 << 7)) > 0;

        let raw_rescode = b & 0x0F;
        self.rescode = ResultCode::try_from(raw_rescode)
            .map_err(|_| ProtocolError::InvalidResultCode(raw_rescode))?;
        self.checking_disabled = (b & (1 << 4)) > 0;
        self.authed_data = (b & (1 << 5)) > 0;
        self.z = (b & (1 << 6)) > 0;
        self.recursion_available = (b & (1 << 7)) > 0;

        self.questions = buffer.read_u16()?;
        self.answers = buffer.read_u16()?;
        self.authoritative_entries = buffer.read_u16()?;
        self.resource_entries = buffer.read_u16()?;

        Ok(())
    }

    #[cfg(test)]
    pub fn write(&self, buffer: &mut PacketBuffer) -> Result<(), ProtocolError> {
        buffer.write_u16(self.id)?;

        buffer.write_u8(
            u8::from(self.recursion_desired)
                | (u8::from(self.truncated_message) << 1)
                | (u8::from(self.authoritative_answer) << 2)
                | (self.opcode << 3)
                | (u8::from(self.response) << 7),
        )?;

        buffer.write_u8(
            (self.rescode as u8)
                | (u8::from(self.checking_disabled) << 4)
                | (u8::from(self.authed_data) << 5)
                | (u8::from(self.z) << 6)
                | (u8::from(self.recursion_available) << 7),
        )?;

        buffer.write_u16(self.questions)?;
        buffer.write_u16(self.answers)?;
        buffer.write_u16(self.authoritative_entries)?;
        buffer.write_u16(self.resource_entries)?;

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Hash)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: QueryType,
    pub qclass: u16,
}

impl DnsQuestion {
    pub const fn new(name: String, qtype: QueryType) -> Self {
        Self {
            name,
            qtype,
            qclass: 1,
        }
    }

    pub fn read(&mut self, buffer: &mut PacketBuffer) -> Result<(), ProtocolError> {
        self.name.clear();
        buffer.read_qname(&mut self.name)?;
        let raw_qtype = buffer.read_u16()?;
        self.qtype = QueryType::try_from(raw_qtype)
            .map_err(|_| ProtocolError::InvalidQueryType(raw_qtype))?;
        self.qclass = buffer.read_u16()?;
        Ok(())
    }

    #[cfg(test)]
    pub fn write(&self, buffer: &mut PacketBuffer) -> Result<(), ProtocolError> {
        buffer.write_qname(&self.name)?;
        buffer.write_u16(self.qtype as u16)?;
        buffer.write_u16(self.qclass)?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Hash)]
pub struct ResourceRecord {
    pub name: String,
    pub class: u16,
    pub ttl: u32,
    pub data: RData,
}

impl ResourceRecord {
    pub fn read(buffer: &mut PacketBuffer) -> Result<Self, ProtocolError> {
        let mut name = String::new();
        buffer.read_qname(&mut name)?;

        let qtype_num = buffer.read_u16()?;
        let class = buffer.read_u16()?;
        let ttl = buffer.read_u32()?;
        let data_len = buffer.read_u16()? as usize;

        let rdata_start = buffer.pos();
        let rdata_end = rdata_start
            .checked_add(data_len)
            .ok_or(ProtocolError::RdataLengthOverflow)?;
        if rdata_end > buffer.len() {
            return Err(ProtocolError::RdataOutOfBounds);
        }

        let Ok(qtype) = QueryType::try_from(qtype_num) else {
            buffer.step(data_len)?;
            return Ok(Self {
                name,
                class,
                ttl,
                data: RData::Unknown {
                    qtype: qtype_num,
                    data_len,
                },
            });
        };

        let data = match qtype {
            QueryType::A => {
                if data_len != 4 {
                    return Err(ProtocolError::InvalidRdataLength {
                        qtype: "A",
                        len: data_len,
                    });
                }
                let ip_raw = buffer.read_u32()?;
                let ip = Ipv4Addr::from(ip_raw);
                RData::A(ip)
            }
            QueryType::AAAA => {
                if data_len != 16 {
                    return Err(ProtocolError::InvalidRdataLength {
                        qtype: "AAAA",
                        len: data_len,
                    });
                }
                let mut segments = [0u16; 8];
                for segment in &mut segments {
                    *segment = buffer.read_u16()?;
                }
                let ip = Ipv6Addr::from(segments);
                RData::AAAA(ip)
            }
            QueryType::NS => {
                let mut ns = String::new();
                buffer.read_qname(&mut ns)?;
                RData::NS(ns)
            }
            QueryType::CNAME => {
                let mut cname = String::new();
                buffer.read_qname(&mut cname)?;
                RData::CNAME(cname)
            }
            QueryType::MX => {
                let preference = buffer.read_u16()?;
                let mut exchange = String::new();
                buffer.read_qname(&mut exchange)?;
                RData::MX {
                    preference,
                    exchange,
                }
            }
            QueryType::TXT => {
                let mut raw = Vec::with_capacity(data_len);
                while buffer.pos() < rdata_end {
                    let txt_len = usize::from(buffer.read_u8()?);
                    if buffer.pos().saturating_add(txt_len) > rdata_end {
                        return Err(ProtocolError::TxtOutOfBounds);
                    }
                    raw.extend_from_slice(buffer.read_slice(txt_len)?);
                }
                let text = String::from_utf8(raw)
                    .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
                RData::TXT(text)
            }
            QueryType::SOA => {
                let mut mname = String::new();
                buffer.read_qname(&mut mname)?;
                let mut rname = String::new();
                buffer.read_qname(&mut rname)?;
                let serial = buffer.read_u32()?;
                let refresh = buffer.read_u32()?;
                let retry = buffer.read_u32()?;
                let expire = buffer.read_u32()?;
                let minimum = buffer.read_u32()?;
                RData::SOA(Box::new(SoaData {
                    mname,
                    rname,
                    serial,
                    refresh,
                    retry,
                    expire,
                    minimum,
                }))
            }
            QueryType::SRV => {
                let priority = buffer.read_u16()?;
                let weight = buffer.read_u16()?;
                let port = buffer.read_u16()?;
                let mut target = String::new();
                buffer.read_qname(&mut target)?;
                RData::SRV {
                    priority,
                    weight,
                    port,
                    target,
                }
            }
            QueryType::DNSKEY => {
                let key_len = data_len
                    .checked_sub(4)
                    .ok_or(ProtocolError::InvalidRdataLength {
                        qtype: "DNSKEY",
                        len: data_len,
                    })?;
                let flags = buffer.read_u16()?;
                let protocol = buffer.read_u8()?;
                let algorithm = buffer.read_u8()?;
                let public_key = buffer.read_bytes(key_len)?;
                RData::DNSKEY {
                    flags,
                    protocol,
                    algorithm,
                    public_key,
                }
            }
            QueryType::PTR => {
                let mut ptr = String::new();
                buffer.read_qname(&mut ptr)?;
                RData::PTR(ptr)
            }
            QueryType::ANY => {
                buffer.step(data_len)?;
                RData::Unknown {
                    qtype: qtype_num,
                    data_len,
                }
            }
        };

        if buffer.pos() != rdata_end {
            return Err(ProtocolError::RdataLengthMismatch);
        }

        Ok(Self {
            name,
            class,
            ttl,
            data,
        })
    }

    #[cfg(test)]
    pub fn write(&self, buffer: &mut PacketBuffer) -> Result<(), ProtocolError> {
        buffer.write_qname(&self.name)?;
        buffer.write_u16(self.data.qtype_num())?;
        buffer.write_u16(self.class)?;
        buffer.write_u32(self.ttl)?;

        // Placeholder for the length
        let length_pos = buffer.pos();
        buffer.write_u16(0)?;

        let start_pos = buffer.pos();
        match &self.data {
            RData::A(ip) => {
                buffer.write_u32(u32::from(*ip))?;
            }
            RData::AAAA(ip) => {
                for segment in &ip.segments() {
                    buffer.write_u16(*segment)?;
                }
            }
            RData::NS(ns) | RData::CNAME(ns) => {
                buffer.write_qname(ns)?;
            }
            RData::MX {
                preference,
                exchange,
            } => {
                buffer.write_u16(*preference)?;
                buffer.write_qname(exchange)?;
            }
            RData::TXT(txt) => {
                if txt.is_empty() {
                    buffer.write_u8(0)?;
                } else {
                    for chunk in txt.as_bytes().chunks(255) {
                        let chunk_len = u8::try_from(chunk.len()).map_err(|_| {
                            ProtocolError::InvalidRdataLength {
                                qtype: "TXT",
                                len: chunk.len(),
                            }
                        })?;
                        buffer.write_u8(chunk_len)?;
                        for &byte in chunk {
                            buffer.write_u8(byte)?;
                        }
                    }
                }
            }
            RData::SOA(soa) => {
                buffer.write_qname(&soa.mname)?;
                buffer.write_qname(&soa.rname)?;
                buffer.write_u32(soa.serial)?;
                buffer.write_u32(soa.refresh)?;
                buffer.write_u32(soa.retry)?;
                buffer.write_u32(soa.expire)?;
                buffer.write_u32(soa.minimum)?;
            }
            RData::SRV {
                priority,
                weight,
                port,
                target,
            } => {
                buffer.write_u16(*priority)?;
                buffer.write_u16(*weight)?;
                buffer.write_u16(*port)?;
                buffer.write_qname(target)?;
            }
            RData::DNSKEY {
                flags,
                protocol,
                algorithm,
                public_key,
            } => {
                buffer.write_u16(*flags)?;
                buffer.write_u8(*protocol)?;
                buffer.write_u8(*algorithm)?;
                for byte in public_key {
                    buffer.write_u8(*byte)?;
                }
            }
            RData::PTR(ptr) => {
                buffer.write_qname(ptr)?;
            }
            RData::Unknown { data_len, .. } => {
                for _ in 0..*data_len {
                    buffer.write_u8(0)?;
                }
            }
        }

        let end_pos = buffer.pos();
        let raw_size = end_pos - start_pos;
        let size = u16::try_from(raw_size).map_err(|_| ProtocolError::InvalidRdataLength {
            qtype: "RR",
            len: raw_size,
        })?;

        buffer.set_u16(length_pos, size)?;

        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Hash)]
pub struct SoaData {
    pub mname: String,
    pub rname: String,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Hash)]
pub enum RData {
    A(Ipv4Addr),
    AAAA(Ipv6Addr),
    NS(String),
    CNAME(String),
    MX {
        preference: u16,
        exchange: String,
    },
    TXT(String),
    PTR(String),
    SOA(Box<SoaData>),
    SRV {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    DNSKEY {
        flags: u16,
        protocol: u8,
        algorithm: u8,
        public_key: Vec<u8>,
    },
    Unknown {
        qtype: u16,
        data_len: usize,
    },
}

impl RData {
    #[cfg(test)]
    #[must_use]
    pub const fn qtype_num(&self) -> u16 {
        match self {
            Self::A(_) => QueryType::A as u16,
            Self::AAAA(_) => QueryType::AAAA as u16,
            Self::NS(_) => QueryType::NS as u16,
            Self::CNAME(_) => QueryType::CNAME as u16,
            Self::MX { .. } => QueryType::MX as u16,
            Self::TXT(_) => QueryType::TXT as u16,
            Self::SOA { .. } => QueryType::SOA as u16,
            Self::SRV { .. } => QueryType::SRV as u16,
            Self::DNSKEY { .. } => QueryType::DNSKEY as u16,
            Self::PTR(_) => QueryType::PTR as u16,
            Self::Unknown { qtype, .. } => *qtype,
        }
    }

    #[must_use]
    pub fn to_qtype(&self) -> QueryType {
        match self {
            Self::A(_) => QueryType::A,
            Self::AAAA(_) => QueryType::AAAA,
            Self::NS(_) => QueryType::NS,
            Self::CNAME(_) => QueryType::CNAME,
            Self::MX { .. } => QueryType::MX,
            Self::TXT(_) => QueryType::TXT,
            Self::SOA { .. } => QueryType::SOA,
            Self::SRV { .. } => QueryType::SRV,
            Self::DNSKEY { .. } => QueryType::DNSKEY,
            Self::PTR(_) => QueryType::PTR,
            Self::Unknown { qtype, .. } => QueryType::try_from(*qtype).unwrap_or(QueryType::ANY),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Hash)]
pub struct DnsPacket {
    pub header: DnsHeader,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<ResourceRecord>,
    pub authorities: Vec<ResourceRecord>,
    pub resources: Vec<ResourceRecord>,
}

impl Default for DnsPacket {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsPacket {
    pub const fn new() -> Self {
        Self {
            header: DnsHeader::new(),
            questions: Vec::new(),
            answers: Vec::new(),
            authorities: Vec::new(),
            resources: Vec::new(),
        }
    }

    pub fn from_buffer_answers_only(buffer: &mut PacketBuffer) -> Result<Self, DnsError> {
        let mut result = Self::new();
        result.header.read(buffer)?;

        let q_cap = usize::from(result.header.questions).min(16);
        result.questions.reserve(q_cap);
        for _ in 0..result.header.questions {
            let mut question = DnsQuestion::new(String::new(), QueryType::ANY);
            question.read(buffer)?;
            result.questions.push(question);
        }

        if result.header.rescode != ResultCode::NOERROR {
            return Ok(result);
        }

        let a_cap = usize::from(result.header.answers).min(64);
        result.answers.reserve(a_cap);
        for _ in 0..result.header.answers {
            let rec = ResourceRecord::read(buffer)?;
            result.answers.push(rec);
        }

        Ok(result)
    }

    #[cfg(test)]
    pub fn from_buffer(buffer: &mut PacketBuffer) -> Result<Self, DnsError> {
        let mut result = Self::from_buffer_answers_only(buffer)?;
        if result.header.rescode != ResultCode::NOERROR {
            return Ok(result);
        }

        for _ in 0..result.header.authoritative_entries {
            let rec = ResourceRecord::read(buffer)?;
            result.authorities.push(rec);
        }
        for _ in 0..result.header.resource_entries {
            let rec = ResourceRecord::read(buffer)?;
            result.resources.push(rec);
        }

        Ok(result)
    }

    #[cfg(test)]
    #[allow(clippy::cast_possible_truncation)]
    pub fn write(&mut self, buffer: &mut PacketBuffer) -> Result<(), DnsError> {
        self.header.questions = self.questions.len() as u16;
        self.header.answers = self.answers.len() as u16;
        self.header.authoritative_entries = self.authorities.len() as u16;
        self.header.resource_entries = self.resources.len() as u16;

        self.header.write(buffer)?;

        for question in &self.questions {
            question.write(buffer)?;
        }
        for rec in &self.answers {
            rec.write(buffer)?;
        }
        for rec in &self.authorities {
            rec.write(buffer)?;
        }
        for rec in &self.resources {
            rec.write(buffer)?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::packet_buffer::PacketBuffer;

    #[test]
    fn test_query_type_from_number() {
        assert_eq!(QueryType::try_from(1_u16).unwrap(), QueryType::A);
        assert_eq!(QueryType::try_from(28_u16).unwrap(), QueryType::AAAA);
        assert_eq!(QueryType::try_from(15_u16).unwrap(), QueryType::MX);
        assert_eq!(QueryType::try_from(16_u16).unwrap(), QueryType::TXT);
        assert_eq!(QueryType::try_from(5_u16).unwrap(), QueryType::CNAME);
        assert_eq!(QueryType::try_from(6_u16).unwrap(), QueryType::SOA);
        assert_eq!(QueryType::try_from(2_u16).unwrap(), QueryType::NS);
        assert_eq!(QueryType::try_from(33_u16).unwrap(), QueryType::SRV);
        assert_eq!(QueryType::try_from(48_u16).unwrap(), QueryType::DNSKEY);
        assert_eq!(QueryType::try_from(12_u16).unwrap(), QueryType::PTR);
        assert_eq!(QueryType::try_from(255_u16).unwrap(), QueryType::ANY);
    }

    #[test]
    fn test_query_type_to_number() {
        assert_eq!(QueryType::A as u16, 1);
        assert_eq!(QueryType::NS as u16, 2);
        assert_eq!(QueryType::CNAME as u16, 5);
        assert_eq!(QueryType::SOA as u16, 6);
        assert_eq!(QueryType::MX as u16, 15);
        assert_eq!(QueryType::TXT as u16, 16);
        assert_eq!(QueryType::AAAA as u16, 28);
        assert_eq!(QueryType::SRV as u16, 33);
        assert_eq!(QueryType::DNSKEY as u16, 48);
        assert_eq!(QueryType::PTR as u16, 12);
        assert_eq!(QueryType::ANY as u16, 255);
    }

    #[test]
    fn test_result_code_from_number() {
        assert_eq!(ResultCode::try_from(0).unwrap(), ResultCode::NOERROR);
        assert_eq!(ResultCode::try_from(1).unwrap(), ResultCode::FORMERR);
        assert_eq!(ResultCode::try_from(2).unwrap(), ResultCode::SERVFAIL);
        assert_eq!(ResultCode::try_from(3).unwrap(), ResultCode::NXDOMAIN);
        assert_eq!(ResultCode::try_from(4).unwrap(), ResultCode::NOTIMP);
        assert_eq!(ResultCode::try_from(5).unwrap(), ResultCode::REFUSED);
    }

    #[test]
    fn test_result_code_to_number() {
        assert_eq!(ResultCode::NOERROR as u8, 0);
        assert_eq!(ResultCode::FORMERR as u8, 1);
        assert_eq!(ResultCode::SERVFAIL as u8, 2);
        assert_eq!(ResultCode::NXDOMAIN as u8, 3);
        assert_eq!(ResultCode::NOTIMP as u8, 4);
        assert_eq!(ResultCode::REFUSED as u8, 5);
    }

    #[test]
    fn test_dns_header_read_write() {
        let mut buffer = PacketBuffer::new();
        let mut header = DnsHeader::new();
        header.id = 1234;
        header.recursion_desired = true;
        header.questions = 1;
        header.answers = 2;
        header.authoritative_entries = 3;
        header.resource_entries = 4;

        header.write(&mut buffer).unwrap();
        buffer.set_pos(0).unwrap();
        let mut read_header = DnsHeader::new();
        read_header.read(&mut buffer).unwrap();

        assert_eq!(header, read_header);
    }

    #[test]
    fn test_dns_question_read_write() {
        let mut buffer = PacketBuffer::new();
        let question = DnsQuestion::new("example.com".to_string(), QueryType::A);

        question.write(&mut buffer).unwrap();
        buffer.set_pos(0).unwrap();
        let mut read_question = DnsQuestion::new(String::new(), QueryType::A);
        read_question.read(&mut buffer).unwrap();

        assert_eq!(question, read_question);
    }

    #[test]
    fn test_resource_record_read_write() {
        let mut buffer = PacketBuffer::new();
        let record = ResourceRecord {
            name: "example.com".to_string(),
            class: 1,
            ttl: 3600,
            data: RData::A(Ipv4Addr::LOCALHOST),
        };

        record.write(&mut buffer).unwrap();
        buffer.set_pos(0).unwrap();
        let read_record = ResourceRecord::read(&mut buffer).unwrap();

        assert_eq!(record, read_record);
    }

    #[test]
    fn test_dns_packet_read_write() {
        let mut buffer = PacketBuffer::new();
        let mut packet = DnsPacket::new();
        packet.header.id = 1234;
        packet
            .questions
            .push(DnsQuestion::new("example.com".to_string(), QueryType::A));
        packet.answers.push(ResourceRecord {
            name: "example.com".to_string(),
            class: 1,
            ttl: 3600,
            data: RData::A(Ipv4Addr::LOCALHOST),
        });

        packet.write(&mut buffer).unwrap();
        buffer.set_pos(0).unwrap();
        let read_packet = DnsPacket::from_buffer(&mut buffer).unwrap();

        assert_eq!(packet, read_packet);
    }

    #[test]
    #[allow(clippy::assert_is_empty)]
    fn test_dns_packet_fast_path_nxdomain() {
        let mut buffer = PacketBuffer::new();
        let mut packet = DnsPacket::new();
        packet.header.id = 5678;
        packet.header.rescode = ResultCode::NXDOMAIN;
        packet.questions.push(DnsQuestion::new(
            "nxdomain.example.com".to_string(),
            QueryType::A,
        ));
        packet.authorities.push(ResourceRecord {
            name: "example.com".to_string(),
            class: 1,
            ttl: 3600,
            data: RData::SOA(Box::new(SoaData {
                mname: "ns1.example.com".to_string(),
                rname: "hostmaster.example.com".to_string(),
                serial: 2_026_100_301,
                refresh: 7200,
                retry: 3600,
                expire: 1_209_600,
                minimum: 3600,
            })),
        });

        packet.write(&mut buffer).unwrap();
        buffer.set_pos(0).unwrap();
        let read_packet = DnsPacket::from_buffer(&mut buffer).unwrap();

        assert_eq!(read_packet.header.id, 5678);
        assert_eq!(read_packet.header.rescode, ResultCode::NXDOMAIN);
        // Fast path should keep questions for RFC 5452 validation while skipping authorities
        assert_eq!(read_packet.questions.len(), 1);
        assert_eq!(read_packet.questions[0].name, "nxdomain.example.com");
        assert!(read_packet.answers.is_empty());
        assert!(read_packet.authorities.is_empty());
    }

    #[test]
    fn test_dns_packet_nxdomain_truncated_question_rejected() {
        let mut buffer = PacketBuffer::new();
        let mut header = DnsHeader::new();
        header.id = 9001;
        header.response = true;
        header.rescode = ResultCode::NXDOMAIN;
        header.questions = 1;
        header.write(&mut buffer).unwrap();

        buffer.set_pos(0).unwrap();
        let parsed = DnsPacket::from_buffer(&mut buffer);
        assert!(matches!(parsed, Err(DnsError::ProtocolData(_))));
    }

    #[test]
    fn test_resource_record_read_write_aaaa() {
        let mut buffer = PacketBuffer::new();
        let record = ResourceRecord {
            name: "example.com".to_string(),
            class: 1,
            ttl: 3600,
            data: RData::AAAA(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        };

        record.write(&mut buffer).unwrap();
        buffer.set_pos(0).unwrap();
        let read_record = ResourceRecord::read(&mut buffer).unwrap();

        assert_eq!(record, read_record);
    }

    #[test]
    fn test_resource_record_read_write_ns() {
        let mut buffer = PacketBuffer::new();
        let record = ResourceRecord {
            name: "example.com".to_string(),
            class: 1,
            ttl: 3600,
            data: RData::NS("ns1.example.com".to_string()),
        };

        record.write(&mut buffer).unwrap();
        buffer.set_pos(0).unwrap();
        let read_record = ResourceRecord::read(&mut buffer).unwrap();

        assert_eq!(record, read_record);
    }

    #[test]
    fn test_resource_record_read_write_cname() {
        let mut buffer = PacketBuffer::new();
        let record = ResourceRecord {
            name: "www.example.com".to_string(),
            class: 1,
            ttl: 3600,
            data: RData::CNAME("example.com".to_string()),
        };

        record.write(&mut buffer).unwrap();
        buffer.set_pos(0).unwrap();
        let read_record = ResourceRecord::read(&mut buffer).unwrap();

        assert_eq!(record, read_record);
    }

    #[test]
    fn test_resource_record_read_write_mx() {
        let mut buffer = PacketBuffer::new();
        let record = ResourceRecord {
            name: "example.com".to_string(),
            class: 1,
            ttl: 3600,
            data: RData::MX {
                preference: 10,
                exchange: "mail.example.com".to_string(),
            },
        };

        record.write(&mut buffer).unwrap();
        buffer.set_pos(0).unwrap();
        let read_record = ResourceRecord::read(&mut buffer).unwrap();

        assert_eq!(record, read_record);
    }

    #[test]
    fn test_resource_record_read_write_txt() {
        let mut buffer = PacketBuffer::new();
        let record = ResourceRecord {
            name: "example.com".to_string(),
            class: 1,
            ttl: 3600,
            data: RData::TXT("v=spf1 include:_spf.example.com ~all".to_string()),
        };

        record.write(&mut buffer).unwrap();
        buffer.set_pos(0).unwrap();
        let read_record = ResourceRecord::read(&mut buffer).unwrap();

        assert_eq!(record, read_record);
    }

    #[test]
    fn test_resource_record_read_write_ptr() {
        let mut buffer = PacketBuffer::new();
        let record = ResourceRecord {
            name: "1.0.0.127.in-addr.arpa".to_string(),
            class: 1,
            ttl: 3600,
            data: RData::PTR("localhost".to_string()),
        };

        record.write(&mut buffer).unwrap();
        buffer.set_pos(0).unwrap();
        let read_record = ResourceRecord::read(&mut buffer).unwrap();

        assert_eq!(record, read_record);
    }

    #[test]
    fn test_resource_record_read_write_soa() {
        let mut buffer = PacketBuffer::new();
        let record = ResourceRecord {
            name: "example.com".to_string(),
            class: 1,
            ttl: 3600,
            data: RData::SOA(Box::new(SoaData {
                mname: "ns1.example.com".to_string(),
                rname: "admin.example.com".to_string(),
                serial: 2_021_041_501,
                refresh: 7200,
                retry: 1800,
                expire: 1_209_600,
                minimum: 3600,
            })),
        };

        record.write(&mut buffer).unwrap();
        buffer.set_pos(0).unwrap();
        let read_record = ResourceRecord::read(&mut buffer).unwrap();

        assert_eq!(record, read_record);
    }

    #[test]
    fn test_resource_record_read_write_srv() {
        let mut buffer = PacketBuffer::new();
        let record = ResourceRecord {
            name: "_sip._tcp.example.com".to_string(),
            class: 1,
            ttl: 3600,
            data: RData::SRV {
                priority: 10,
                weight: 60,
                port: 5060,
                target: "sipserver.example.com".to_string(),
            },
        };

        record.write(&mut buffer).unwrap();
        buffer.set_pos(0).unwrap();
        let read_record = ResourceRecord::read(&mut buffer).unwrap();

        assert_eq!(record, read_record);
    }

    #[test]
    fn test_resource_record_read_write_dnskey() {
        let mut buffer = PacketBuffer::new();
        let public_key = vec![4, 144, 130, 1, 1];
        let record = ResourceRecord {
            name: "example.com".to_string(),
            class: 1,
            ttl: 3600,
            data: RData::DNSKEY {
                flags: 256,
                protocol: 3,
                algorithm: 8,
                public_key,
            },
        };

        record.write(&mut buffer).unwrap();
        buffer.set_pos(0).unwrap();
        let read_record = ResourceRecord::read(&mut buffer).unwrap();

        assert_eq!(record, read_record);
    }

    #[test]
    fn test_resource_record_read_write_unknown() {
        let mut buffer = PacketBuffer::new();
        let record = ResourceRecord {
            name: "unknown.example.com".to_string(),
            class: 1,
            ttl: 3600,
            data: RData::Unknown {
                qtype: 255,
                data_len: 5,
            },
        };

        record.write(&mut buffer).unwrap();
        buffer.set_pos(0).unwrap();
        let read_record = ResourceRecord::read(&mut buffer).unwrap();

        assert_eq!(record, read_record);
    }

    #[test]
    fn test_dnskey_short_data_len_rejected() {
        let mut buffer = PacketBuffer::new();
        buffer.write_qname("example.com").unwrap();
        buffer.write_u16(QueryType::DNSKEY as u16).unwrap();
        buffer.write_u16(1).unwrap();
        buffer.write_u32(300).unwrap();
        buffer.write_u16(2).unwrap();
        buffer.write_u16(0).unwrap();
        buffer.set_pos(0).unwrap();

        assert!(ResourceRecord::read(&mut buffer).is_err());
    }

    #[test]
    fn test_txt_multi_chunk_followed_by_a_record() {
        let long_txt = "a".repeat(300);
        let mut buffer = PacketBuffer::with_capacity(1024).unwrap();
        let mut packet = DnsPacket::new();
        packet.header.id = 42;
        packet.answers.push(ResourceRecord {
            name: "txt.example.com".to_string(),
            class: 1,
            ttl: 300,
            data: RData::TXT(long_txt.clone()),
        });
        packet.answers.push(ResourceRecord {
            name: "a.example.com".to_string(),
            class: 1,
            ttl: 300,
            data: RData::A(Ipv4Addr::new(1, 2, 3, 4)),
        });

        packet.write(&mut buffer).unwrap();
        let raw = buffer.get_buffer_to_pos().to_vec();
        let mut read_buf = PacketBuffer::from_slice(&raw).unwrap();
        let parsed = DnsPacket::from_buffer(&mut read_buf).unwrap();

        assert_eq!(parsed.answers.len(), 2);
        assert_eq!(parsed.answers[0].data, RData::TXT(long_txt));
        assert_eq!(parsed.answers[1].data, RData::A(Ipv4Addr::new(1, 2, 3, 4)));
    }

    #[test]
    fn test_packet_with_opt_additional_record_and_large_tcp() {
        let mut buffer = PacketBuffer::with_capacity(2048).unwrap();
        let mut packet = DnsPacket::new();
        packet.header.id = 99;
        packet.answers.push(ResourceRecord {
            name: "example.com".to_string(),
            class: 1,
            ttl: 300,
            data: RData::TXT("x".repeat(600)),
        });
        packet.resources.push(ResourceRecord {
            name: String::new(),
            class: 4096,
            ttl: 0,
            data: RData::Unknown {
                qtype: 41,
                data_len: 0,
            },
        });

        packet.write(&mut buffer).unwrap();
        let raw = buffer.get_buffer_to_pos().to_vec();
        assert!(raw.len() > 512);
        let mut read_buf = PacketBuffer::from_slice(&raw).unwrap();
        let parsed = DnsPacket::from_buffer(&mut read_buf).unwrap();

        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(
            parsed.resources[0].data,
            RData::Unknown {
                qtype: 41,
                data_len: 0
            }
        );
    }

    #[test]
    fn test_malformed_a_record_length_rejected() {
        let mut buffer = PacketBuffer::new();
        buffer.write_qname("example.com").unwrap();
        buffer.write_u16(QueryType::A as u16).unwrap();
        buffer.write_u16(1).unwrap();
        buffer.write_u32(300).unwrap();
        buffer.write_u16(5).unwrap();
        for _ in 0..5 {
            buffer.write_u8(1).unwrap();
        }
        buffer.set_pos(0).unwrap();

        assert!(ResourceRecord::read(&mut buffer).is_err());
    }

    #[test]
    fn test_rdata_size_boxed_soa_and_answers_only_parser() {
        assert!(
            std::mem::size_of::<RData>() <= 40,
            "Expected boxed RData::SOA to keep RData <= 40B, got {}",
            std::mem::size_of::<RData>()
        );

        let mut buffer = PacketBuffer::with_capacity(1024).unwrap();
        let mut packet = DnsPacket::new();
        packet.header.id = 77;
        packet
            .questions
            .push(DnsQuestion::new("example.com".to_string(), QueryType::A));
        packet.answers.push(ResourceRecord {
            name: "example.com".to_string(),
            class: 1,
            ttl: 300,
            data: RData::A(Ipv4Addr::new(1, 1, 1, 1)),
        });
        packet.authorities.push(ResourceRecord {
            name: "example.com".to_string(),
            class: 1,
            ttl: 300,
            data: RData::NS("ns1.example.com".to_string()),
        });
        packet.resources.push(ResourceRecord {
            name: String::new(),
            class: 4096,
            ttl: 0,
            data: RData::Unknown {
                qtype: 41,
                data_len: 0,
            },
        });

        packet.write(&mut buffer).unwrap();
        let mut read_buf = PacketBuffer::from_slice(buffer.get_buffer_to_pos()).unwrap();
        let parsed = DnsPacket::from_buffer_answers_only(&mut read_buf).unwrap();

        assert_eq!(parsed.questions.len(), 1);
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(parsed.authorities, []);
        assert_eq!(parsed.resources, []);
    }

    #[test]
    fn test_dns_question_read_clears_existing_name() {
        let mut buf = PacketBuffer::new();
        let expected = DnsQuestion::new("fresh.example.com".to_string(), QueryType::A);
        expected.write(&mut buf).unwrap();
        buf.set_pos(0).unwrap();

        let mut reused = DnsQuestion::new("stale.invalid".to_string(), QueryType::ANY);
        reused.read(&mut buf).unwrap();
        assert_eq!(reused, expected);
    }
}
