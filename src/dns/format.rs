use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

use crate::{dns::protocol::RData, io::logger::sanitize_terminal};

use super::protocol::ResourceRecord;

fn sanitize_owned(s: String) -> Cow<'static, str> {
    match sanitize_terminal(&s) {
        Cow::Borrowed(_) => Cow::Owned(s),
        Cow::Owned(cleaned) => Cow::Owned(cleaned),
    }
}

#[must_use]
pub fn create_query_response_string(query_result: &[ResourceRecord]) -> String {
    let mut domain_map: BTreeMap<Cow<'_, str>, BTreeMap<&'static str, BTreeSet<Cow<'_, str>>>> =
        BTreeMap::new();

    for response in query_result {
        let (record_type, record_data): (&'static str, Cow<'_, str>) = match &response.data {
            RData::A(record) => ("A", Cow::Owned(record.to_string())),
            RData::AAAA(record) => ("AAAA", Cow::Owned(record.to_string())),
            RData::TXT(txt_data) => ("TXT", sanitize_terminal(txt_data)),
            RData::CNAME(domain) => ("CNAME", sanitize_terminal(domain)),
            RData::NS(domain) => ("NS", sanitize_terminal(domain)),
            RData::PTR(domain) => ("PTR", sanitize_terminal(domain)),
            RData::MX {
                preference,
                exchange,
            } => (
                "MX",
                Cow::Owned(format!("{preference} {}", sanitize_terminal(exchange))),
            ),
            RData::SOA(soa) => (
                "SOA",
                Cow::Owned(format!(
                    "{} {} Serial:{} Refresh:{} Retry:{} Expire:{} Minimum:{}",
                    sanitize_terminal(&soa.mname),
                    sanitize_terminal(&soa.rname),
                    soa.serial,
                    soa.refresh,
                    soa.retry,
                    soa.expire,
                    soa.minimum
                )),
            ),
            RData::SRV {
                priority,
                weight,
                port,
                target,
            } => (
                "SRV",
                Cow::Owned(format!(
                    "Priority:{priority} Weight:{weight} Port:{port} Target:{}",
                    sanitize_terminal(target)
                )),
            ),
            RData::DNSKEY {
                flags,
                protocol,
                algorithm,
                public_key: _,
            } => (
                "DNSKEY",
                Cow::Owned(format!(
                    "Flags:{flags} Protocol:{protocol} Algorithm:{algorithm}"
                )),
            ),
            RData::Unknown { qtype, data_len } => {
                ("Unknown", Cow::Owned(format!("{qtype}: {data_len} bytes")))
            }
        };

        let clean_domain = sanitize_terminal(&response.name);
        let clean_data = match record_data {
            Cow::Borrowed(b) => Cow::Borrowed(b),
            Cow::Owned(s) => sanitize_owned(s),
        };
        domain_map
            .entry(clean_domain)
            .or_default()
            .entry(record_type)
            .or_default()
            .insert(clean_data);
    }

    let mut out = String::with_capacity(domain_map.len().saturating_mul(64).max(1));
    out.push('\n');

    for (domain_idx, (clean_domain, records)) in domain_map.iter().enumerate() {
        if domain_idx > 0 {
            out.push_str("\n\n");
        }
        let _ = writeln!(out, "  {clean_domain}:");
        for (rec_idx, (record_type, data_set)) in records.iter().enumerate() {
            if rec_idx > 0 {
                out.push('\n');
            }
            let _ = write!(out, "    {record_type}: [");
            for (val_idx, val) in data_set.iter().enumerate() {
                if val_idx > 0 {
                    out.push_str(", ");
                }
                out.push_str(val);
            }
            out.push(']');
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_query_response_string_sanitizes_control_chars() {
        let records = vec![
            ResourceRecord {
                name: "test\x1b[31m.example.com".to_string(),
                class: 1,
                ttl: 60,
                data: RData::TXT("v=spf1 \x1b[2J~all\x07\n[+] forged".to_string()),
            },
            ResourceRecord {
                name: "test\r[31m.example.com".to_string(),
                class: 1,
                ttl: 60,
                data: RData::A(std::net::Ipv4Addr::LOCALHOST),
            },
        ];

        let formatted = create_query_response_string(&records);
        assert!(!formatted.contains('\x1b'));
        assert!(!formatted.contains('\x07'));
        assert!(!formatted.contains('\r'));
        assert!(!formatted.contains("[+] forged\n"));
        assert!(formatted.contains("test[31m.example.com"));
        assert_eq!(formatted.matches("test[31m.example.com:").count(), 1);
        assert!(formatted.contains("v=spf1 [2J~all[+] forged"));
    }

    #[test]
    fn test_create_query_response_string_formats_sorted_multi_domain_output() {
        let records = vec![
            ResourceRecord {
                name: "b.example.com".to_string(),
                class: 1,
                ttl: 60,
                data: RData::A(std::net::Ipv4Addr::new(2, 2, 2, 2)),
            },
            ResourceRecord {
                name: "a.example.com".to_string(),
                class: 1,
                ttl: 60,
                data: RData::TXT("hello".to_string()),
            },
            ResourceRecord {
                name: "a.example.com".to_string(),
                class: 1,
                ttl: 60,
                data: RData::A(std::net::Ipv4Addr::new(1, 1, 1, 1)),
            },
        ];

        assert_eq!(
            create_query_response_string(&records),
            "\n  a.example.com:\n    A: [1.1.1.1]\n    TXT: [hello]\n\n  b.example.com:\n    A: [2.2.2.2]"
        );
    }
}
