use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
};

use crate::dns::protocol::RData;

use super::protocol::ResourceRecord;

pub fn create_query_response_string(query_result: &[ResourceRecord]) -> String {
    // Group ResourceRecords by their sanitized domain name and record type
    let mut domain_map: HashMap<Cow<'_, str>, HashMap<&str, HashSet<String>>> = HashMap::new();

    for response in query_result {
        let (record_type, record_data) = match &response.data {
            RData::A(record) => ("A", record.to_string()),
            RData::AAAA(record) => ("AAAA", record.to_string()),
            RData::TXT(txt_data) => ("TXT", txt_data.clone()),
            RData::CNAME(domain) => ("CNAME", domain.clone()),
            RData::NS(domain) => ("NS", domain.clone()),
            RData::PTR(domain) => ("PTR", domain.clone()),
            RData::MX {
                preference,
                exchange,
            } => ("MX", format!("{preference} {exchange}")),
            RData::SOA(soa) => (
                "SOA",
                format!(
                    "{} {} Serial:{} Refresh:{} Retry:{} Expire:{} Minimum:{}",
                    soa.mname,
                    soa.rname,
                    soa.serial,
                    soa.refresh,
                    soa.retry,
                    soa.expire,
                    soa.minimum
                ),
            ),
            RData::SRV {
                priority,
                weight,
                port,
                target,
            } => (
                "SRV",
                format!("Priority:{priority} Weight:{weight} Port:{port} Target:{target}"),
            ),
            RData::DNSKEY {
                flags,
                protocol,
                algorithm,
                public_key: _,
            } => (
                "DNSKEY",
                format!("Flags:{flags} Protocol:{protocol} Algorithm:{algorithm}"),
            ),
            RData::Unknown { qtype, data_len } => ("Unknown", format!("{qtype}: {data_len} bytes")),
        };

        let clean_domain = crate::io::logger::sanitize_terminal(&response.name);
        domain_map
            .entry(clean_domain)
            .or_default()
            .entry(record_type)
            .or_default()
            .insert(crate::io::logger::sanitize_terminal(&record_data).into_owned());
    }

    // Prepare the final formatted output
    let mut formatted_domains: Vec<String> = domain_map
        .iter()
        .map(|(clean_domain, records)| {
            let mut formatted_records: Vec<String> = records
                .iter()
                .map(|(record_type, data_set)| {
                    let mut sorted_data: Vec<&str> = data_set.iter().map(AsRef::as_ref).collect();
                    sorted_data.sort_unstable();
                    format!("    {}: [{}]", record_type, sorted_data.join(", "))
                })
                .collect();
            formatted_records.sort();
            format!("  {clean_domain}:\n{}", formatted_records.join("\n"))
        })
        .collect();

    // Sort domains for consistent output
    formatted_domains.sort();

    format!("\n{}", formatted_domains.join("\n\n"))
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
}
