use std::{collections::HashSet, net::SocketAddr};

use anyhow::{Result, anyhow};
use colored::Colorize;

use crate::{
    dns::{
        async_resolver::AsyncResolver,
        error::DnsError,
        protocol::{QueryType, RData, ResourceRecord},
    },
    io::{cli::CommandArgs, json::RecceOutput, logger},
    log_error, log_info,
    modes::shared_state::resolve_effective_query_types,
    timing::stats::QueryTimer,
};

const DEFAULT_QUERY_TYPES: &[QueryType] = &[
    QueryType::A,
    QueryType::AAAA,
    QueryType::CNAME,
    QueryType::MX,
    QueryType::TXT,
    QueryType::NS,
    QueryType::SOA,
];

pub async fn enumerate_records(cmd_args: &CommandArgs, dns_resolvers: &[SocketAddr]) -> Result<()> {
    let resolver = dns_resolvers
        .first()
        .copied()
        .ok_or_else(|| anyhow!("No DNS resolvers available"))?;

    if !cmd_args.quiet {
        let clean_target = logger::sanitize_terminal(&cmd_args.target);
        println!(
            "Enumerating records for target domain: {}\n",
            clean_target.as_ref().bold().bright_blue()
        );
    }

    let mut data_output = cmd_args
        .json
        .as_ref()
        .map(|_| RecceOutput::new(cmd_args.target.clone()));

    let query_types = resolve_effective_query_types(&cmd_args.query_types, DEFAULT_QUERY_TYPES);

    let domain = &cmd_args.target;
    let mut seen_cnames = HashSet::new();
    let mut query_timer = QueryTimer::new(!cmd_args.no_query_stats);
    let resolver_pool = AsyncResolver::new(Some(1)).await?;

    check_dnssec(&resolver_pool, resolver, domain, cmd_args).await;

    for query_type in &query_types {
        query_timer.start();
        let query_result = resolver_pool
            .resolve(
                resolver,
                domain,
                query_type,
                &cmd_args.transport_protocol,
                !&cmd_args.no_recursion,
            )
            .await;
        query_timer.stop();

        match query_result {
            Ok(mut response) => {
                response.answers.sort_by_key(|a| a.data.to_qtype());
                process_response(
                    &resolver_pool,
                    &mut seen_cnames,
                    &response.answers,
                    resolver,
                    &mut data_output,
                    cmd_args,
                )
                .await;
            }
            Err(err)
                if !matches!(err, DnsError::NoRecordsFound | DnsError::NonExistentDomain)
                    && !cmd_args.quiet
                    && !cmd_args.no_print_errors =>
            {
                let err_text = err.to_string();
                log_error!(format!(
                    "{query_type} {}",
                    logger::sanitize_terminal(&err_text)
                ));
            }
            Err(_) => {}
        }
    }

    resolver_pool.shutdown();

    if !cmd_args.quiet
        && let Some(average_query_time) = query_timer.average()
    {
        log_info!(
            format!(
                "Average query time: {}",
                format!("{average_query_time:.2?}").bold().bright_yellow()
            ),
            true
        );
    }

    if let (Some(output_file), Some(data_output)) = (&cmd_args.json, data_output) {
        data_output
            .write_to_file_async(output_file, cmd_args.quiet)
            .await?;
    }

    Ok(())
}

async fn check_dnssec(
    resolver_pool: &AsyncResolver,
    resolver: SocketAddr,
    domain: &str,
    cmd_args: &CommandArgs,
) {
    let response = resolver_pool
        .resolve(
            resolver,
            domain,
            &QueryType::DNSKEY,
            &cmd_args.transport_protocol,
            !&cmd_args.no_recursion,
        )
        .await;

    let dnssec_status = match response {
        Ok(response) if response.answers.is_empty() => "is not enabled",
        Ok(_) => "is enabled",
        Err(DnsError::NoRecordsFound | DnsError::NonExistentDomain) => "is not enabled",
        Err(err) => {
            if !cmd_args.quiet && !cmd_args.no_print_errors {
                let err_text = err.to_string();
                log_error!(format!(
                    "DNSKEY lookup failed: {}",
                    logger::sanitize_terminal(&err_text)
                ));
            }
            "status unknown"
        }
    };

    if !cmd_args.quiet {
        println!("{}", format_response("DNSSEC", dnssec_status));
    }
}

async fn process_response(
    resolver_pool: &AsyncResolver,
    seen_cnames: &mut HashSet<String>,
    response: &[ResourceRecord],
    resolver: SocketAddr,
    data_output: &mut Option<RecceOutput>,
    cmd_args: &CommandArgs,
) {
    for record in response {
        process_and_format_record(
            resolver_pool,
            seen_cnames,
            record,
            resolver,
            data_output,
            cmd_args,
        )
        .await;
    }
}

async fn process_and_format_record(
    resolver_pool: &AsyncResolver,
    seen_cnames: &mut HashSet<String>,
    record: &ResourceRecord,
    resolver: SocketAddr,
    data_output: &mut Option<RecceOutput>,
    cmd_args: &CommandArgs,
) {
    if let RData::CNAME(cname) = &record.data
        && !seen_cnames.insert(cname.clone())
    {
        return; // Skip if CNAME is already seen
    }

    if let Some(output) = data_output {
        output.add_result(record.name.clone(), vec![record.clone()]);
    }

    if cmd_args.quiet {
        return;
    }

    let query_type_name = record.data.to_qtype().to_string();
    let Some(response_data_string) = format_record_data(
        resolver_pool,
        &record.data,
        &query_type_name,
        resolver,
        cmd_args,
    )
    .await
    else {
        return;
    };

    println!("{response_data_string}");
}

async fn format_record_data(
    resolver_pool: &AsyncResolver,
    data: &RData,
    query_type: &str,
    resolver: SocketAddr,
    cmd_args: &CommandArgs,
) -> Option<String> {
    match data {
        RData::A(a_record) => Some(format_response(query_type, &a_record.to_string())),
        RData::AAAA(aaaa_record) => Some(format_response(query_type, &aaaa_record.to_string())),
        RData::TXT(txt_data) => Some(format_response(
            query_type,
            &logger::sanitize_terminal(txt_data),
        )),
        RData::CNAME(cname) => Some(format_response(
            query_type,
            &logger::sanitize_terminal(cname),
        )),
        RData::PTR(ptr) => Some(format_response(query_type, &logger::sanitize_terminal(ptr))),
        RData::NS(ns_domain) => {
            let clean_ns = logger::sanitize_terminal(ns_domain);
            let mut result = format_response(query_type, &clean_ns);
            append_ns_ips(resolver_pool, ns_domain, resolver, cmd_args, &mut result).await;
            Some(result)
        }
        RData::MX {
            preference,
            exchange,
        } => Some(format_response(
            query_type,
            &format!("{preference} {}", logger::sanitize_terminal(exchange)),
        )),
        RData::SOA(soa) => Some(format_response(
            query_type,
            &format!(
                "{} {} {} {} {} {} {}",
                logger::sanitize_terminal(&soa.mname),
                logger::sanitize_terminal(&soa.rname),
                soa.serial,
                soa.refresh,
                soa.retry,
                soa.expire,
                soa.minimum
            ),
        )),
        RData::SRV {
            priority,
            weight,
            port,
            target,
        } => Some(format_response(
            query_type,
            &format!(
                "{priority} {weight} {port} {}",
                logger::sanitize_terminal(target)
            ),
        )),
        RData::DNSKEY { .. } => Some(format!("[{} Enabled]", "DNSSEC".bold().bright_cyan())),
        RData::Unknown { .. } => None,
    }
}

async fn append_ns_ips(
    resolver_pool: &AsyncResolver,
    ns_domain: &str,
    resolver: SocketAddr,
    cmd_args: &CommandArgs,
    result: &mut String,
) {
    for query_type in [QueryType::A, QueryType::AAAA] {
        match resolver_pool
            .resolve(
                resolver,
                ns_domain,
                &query_type,
                &cmd_args.transport_protocol,
                !&cmd_args.no_recursion,
            )
            .await
        {
            Ok(ip_records) => {
                for ip_record in ip_records.answers {
                    match ip_record.data {
                        RData::A(a_rec) => {
                            result.push(' ');
                            result.push_str(&format_response("A", &a_rec.to_string()));
                        }
                        RData::AAAA(aaaa_rec) => {
                            result.push(' ');
                            result.push_str(&format_response("AAAA", &aaaa_rec.to_string()));
                        }
                        _ => {}
                    }
                }
            }
            Err(DnsError::NoRecordsFound | DnsError::NonExistentDomain) => {}
            Err(err) => {
                if cmd_args.verbose && !cmd_args.no_print_errors {
                    let err_text = err.to_string();
                    log_error!(format!(
                        "NS {} {query_type} lookup failed: {}",
                        logger::sanitize_terminal(ns_domain),
                        logger::sanitize_terminal(&err_text)
                    ));
                }
            }
        }
    }
}

fn format_response(query_type: &str, content: &str) -> String {
    format!("[{} {}]", query_type.bold().bright_cyan(), content)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::protocol::{DnsPacket, DnsQuestion, ResultCode};
    use crate::io::packet_buffer::PacketBuffer;
    use clap::Parser;
    use std::net::Ipv4Addr;
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn test_enumerate_records_rejects_empty_resolvers() {
        let cmd_args = CommandArgs::parse_from([
            "reccedns",
            "-m",
            "b",
            "-t",
            "example.com",
            "-d",
            "1.1.1.1",
            "--quiet",
            "--json",
            "unused.json",
        ]);
        let res = enumerate_records(&cmd_args, &[]).await;
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn test_enumerate_records_survives_dnskey_and_lame_ns_failures() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, src)) = socket.recv_from(&mut buf).await {
                let Ok(mut req_pb) = PacketBuffer::from_slice(&buf[..len]) else {
                    continue;
                };
                let Ok(req) = DnsPacket::from_buffer(&mut req_pb) else {
                    continue;
                };
                let Some(q) = req.questions.first() else {
                    continue;
                };

                let mut resp = DnsPacket::new();
                resp.header.id = req.header.id;
                resp.header.response = true;
                resp.questions
                    .push(DnsQuestion::new(q.name.clone(), q.qtype));
                match (q.name.as_str(), q.qtype) {
                    ("example.com", QueryType::DNSKEY) | ("lame.ns.test", _) => {
                        resp.header.rescode = ResultCode::SERVFAIL;
                    }
                    ("example.com", QueryType::NS) => {
                        resp.header.rescode = ResultCode::NOERROR;
                        resp.answers.push(ResourceRecord {
                            name: "example.com".to_string(),
                            class: 1,
                            ttl: 300,
                            data: RData::NS("lame.ns.test".to_string()),
                        });
                    }
                    ("example.com", QueryType::A) => {
                        resp.header.rescode = ResultCode::NOERROR;
                        resp.answers.push(ResourceRecord {
                            name: "example.com".to_string(),
                            class: 1,
                            ttl: 300,
                            data: RData::A(Ipv4Addr::new(93, 184, 216, 34)),
                        });
                    }
                    _ => {
                        resp.header.rescode = ResultCode::NOERROR;
                    }
                }
                let mut pb = PacketBuffer::new();
                if resp.write(&mut pb).is_ok() {
                    let _ = socket.send_to(pb.get_buffer_to_pos(), src).await;
                }
            }
        });

        let json_path =
            std::env::temp_dir().join(format!("reccedns_basic_{}.json", rand::random::<u32>()));
        let json_str = json_path.to_str().unwrap().to_string();
        let cmd_args = CommandArgs::parse_from([
            "reccedns",
            "-m",
            "b",
            "-t",
            "example.com",
            "-d",
            &addr.to_string(),
            "-q",
            "NS,A",
            "--quiet",
            "--json",
            &json_str,
        ]);

        let res = enumerate_records(&cmd_args, &[addr]).await;
        server_task.abort();
        assert!(res.is_ok(), "enumerate_records failed: {res:?}");

        let contents = std::fs::read_to_string(&json_path).unwrap();
        let _ = std::fs::remove_file(&json_path);
        assert!(contents.contains("lame.ns.test"));
        assert!(contents.contains("93.184.216.34"));
    }

    #[tokio::test]
    async fn test_format_record_data_applies_consistent_type_styling_to_mx_soa_srv() {
        let pool = AsyncResolver::new(Some(1)).await.unwrap();
        let addr: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let args = CommandArgs::parse_from(["reccedns", "-m", "b", "-t", "example.com"]);

        let mx = RData::MX {
            preference: 10,
            exchange: "mail.example.com".to_string(),
        };
        let mx_out = format_record_data(&pool, &mx, "MX", addr, &args)
            .await
            .unwrap();
        assert_eq!(mx_out, format_response("MX", "10 mail.example.com"));

        let soa = RData::SOA(Box::new(crate::dns::protocol::SoaData {
            mname: "ns1.example.com".to_string(),
            rname: "hostmaster.example.com".to_string(),
            serial: 1,
            refresh: 2,
            retry: 3,
            expire: 4,
            minimum: 5,
        }));
        let soa_out = format_record_data(&pool, &soa, "SOA", addr, &args)
            .await
            .unwrap();
        assert_eq!(
            soa_out,
            format_response("SOA", "ns1.example.com hostmaster.example.com 1 2 3 4 5")
        );

        let srv = RData::SRV {
            priority: 0,
            weight: 5,
            port: 443,
            target: "svc.example.com".to_string(),
        };
        let srv_out = format_record_data(&pool, &srv, "SRV", addr, &args)
            .await
            .unwrap();
        assert_eq!(srv_out, format_response("SRV", "0 5 443 svc.example.com"));

        pool.shutdown();
    }
}
