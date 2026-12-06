use std::{
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::Result;
use colored::Colorize;
use indicatif::ProgressBar;
use thiserror::Error;
use tokio::sync::{Semaphore, mpsc};

use crate::{
    dns::{
        async_resolver::AsyncResolver,
        error::DnsError,
        protocol::{DnsPacket, QueryType, RData},
        resolver_selector::ResolverPool,
    },
    io::{
        cli::{self, CommandArgs},
        interrupt,
        json::RecceOutput,
        logger,
    },
    log_error, log_info, log_success, log_warn,
    modes::shared_state::{LookupContext, QueryFailure, QueryPlan},
};

const MAX_IPV4_RANGE_LEN: u64 = 1 << 24;
const MAX_IPV6_RANGE_LEN: u128 = 1 << 16;

type PtrQueryOutcome = (
    IpAddr,
    Result<(SocketAddr, DnsPacket), QueryFailure>,
    Duration,
);

struct PtrCollectionState {
    found_count: usize,
    error_count: usize,
    processed_count: u64,
    total_query_ms: u64,
    results_output: Option<RecceOutput>,
}

pub async fn reverse_ip(cmd_args: &CommandArgs, dns_resolver_list: &[SocketAddr]) -> Result<()> {
    let interrupted = interrupt::initialize_interrupt_handler()?;
    let target_ips = parse_ip(&cmd_args.target)?;
    let total_ips = u64::try_from(target_ips.len()).unwrap_or(u64::MAX);

    if !cmd_args.quiet {
        log_info!(format!(
            "Performing reverse PTR lookup for {} IP addresses\n",
            target_ips.len()
        ));
    }
    let progress_bar = (!cmd_args.quiet).then(|| {
        let pb = cli::setup_progress_bar(total_ips);
        pb.set_message("Performing reverse PTR lookup...");
        pb
    });

    let num_threads = cmd_args
        .threads
        .unwrap_or_else(|| crate::cpu::count().saturating_sub(1).max(1))
        .clamp(1, cli::MAX_THREADS);
    let slot_limit = num_threads.saturating_mul(16).clamp(1, 1024);

    let async_resolver = AsyncResolver::new(None).await?;
    let resolver_pool = Arc::new(ResolverPool::for_transport(
        dns_resolver_list.to_vec(),
        cmd_args.use_random,
        &cmd_args.transport_protocol,
    ));
    let query_plan = QueryPlan::new(&[QueryType::PTR]);
    let lookup_ctx = LookupContext::new(
        async_resolver.clone(),
        resolver_pool,
        cmd_args.transport_protocol.clone(),
        cmd_args.delay.clone(),
        query_plan,
        !cmd_args.no_recursion,
    )
    .with_retries(usize::from(!cmd_args.no_retry));

    let rx = spawn_ptr_workers(target_ips, lookup_ctx, slot_limit, &interrupted);
    let state =
        collect_ptr_results(rx, cmd_args, total_ips, progress_bar.as_ref(), &interrupted).await;

    if let Some(pb) = progress_bar {
        pb.finish_and_clear();
    }
    async_resolver.shutdown();

    if !cmd_args.quiet {
        log_info!(
            format!("Found {} PTR records", state.found_count.to_string().bold()),
            true
        );
        if !cmd_args.no_query_stats && state.processed_count > 0 {
            let avg = state.total_query_ms / state.processed_count;
            log_info!(format!(
                "Average query time: {} ms",
                avg.to_string().bold().bright_yellow()
            ));
        }
    }

    if let (Some(output), Some(json_path)) = (state.results_output, &cmd_args.json) {
        output
            .write_to_file_async(json_path, cmd_args.quiet)
            .await?;
    }
    Ok(())
}

fn spawn_ptr_workers(
    target_ips: Vec<IpAddr>,
    lookup_ctx: LookupContext,
    slot_limit: usize,
    interrupted: &Arc<AtomicBool>,
) -> mpsc::Receiver<PtrQueryOutcome> {
    let channel_cap = slot_limit.saturating_mul(2).clamp(32, 2048);
    let (tx, rx) = mpsc::channel(channel_cap);
    let semaphore = Arc::new(Semaphore::new(slot_limit));
    let feeder_interrupted = Arc::clone(interrupted);

    tokio::spawn(async move {
        for ip in target_ips {
            if feeder_interrupted.load(Ordering::SeqCst) {
                break;
            }
            let Ok(permit) = semaphore.clone().acquire_owned().await else {
                break;
            };
            let ctx = lookup_ctx.clone();
            let task_tx = tx.clone();
            tokio::spawn(async move {
                let ip_str = ip.to_string();
                let start = Instant::now();
                let result = ctx.execute_query(&ip_str, QueryType::PTR).await;
                let elapsed = start.elapsed();
                let _ = task_tx.send((ip, result, elapsed)).await;
                drop(permit);
            });
        }
    });

    rx
}

async fn collect_ptr_results(
    mut rx: mpsc::Receiver<PtrQueryOutcome>,
    cmd_args: &CommandArgs,
    total_ips: u64,
    progress_bar: Option<&ProgressBar>,
    interrupted: &Arc<AtomicBool>,
) -> PtrCollectionState {
    let mut state = PtrCollectionState {
        found_count: 0,
        error_count: 0,
        processed_count: 0,
        total_query_ms: 0,
        results_output: cmd_args
            .json
            .as_ref()
            .map(|_| RecceOutput::new(cmd_args.target.clone())),
    };
    let mut last_pb_update = Instant::now();
    let mut unrendered_count: u64 = 0;

    while let Some((ip, result, elapsed)) = rx.recv().await {
        if interrupted.load(Ordering::SeqCst) {
            if !cmd_args.quiet {
                logger::clear_line();
                log_warn!("Interrupted by user");
            }
            break;
        }

        handle_ptr_outcome(ip, result, elapsed, cmd_args, &mut state);
        unrendered_count += 1;

        if let Some(pb) = progress_bar
            && (last_pb_update.elapsed() >= Duration::from_millis(50) || unrendered_count >= 50)
        {
            cli::update_progress_bar_batch(
                pb,
                state.processed_count,
                total_ips.max(state.processed_count),
                unrendered_count,
                Some(state.error_count),
                cmd_args.delay.as_ref(),
            );
            unrendered_count = 0;
            last_pb_update = Instant::now();
        }
    }

    if let Some(pb) = progress_bar
        && unrendered_count > 0
    {
        cli::update_progress_bar_batch(
            pb,
            state.processed_count,
            total_ips.max(state.processed_count),
            unrendered_count,
            Some(state.error_count),
            cmd_args.delay.as_ref(),
        );
    }

    state
}

fn handle_ptr_outcome(
    ip: IpAddr,
    result: Result<(SocketAddr, DnsPacket), QueryFailure>,
    elapsed: Duration,
    cmd_args: &CommandArgs,
    state: &mut PtrCollectionState,
) {
    state.processed_count += 1;
    state.total_query_ms = state
        .total_query_ms
        .saturating_add(u64::try_from(elapsed.as_millis()).unwrap_or(0));

    match result {
        Ok((resolver, response)) => {
            let ptr_answers: Vec<crate::dns::protocol::ResourceRecord> = response
                .answers
                .into_iter()
                .filter(|answer| matches!(&answer.data, RData::PTR(_)))
                .collect();
            if ptr_answers.is_empty() {
                if !cmd_args.quiet && cmd_args.verbose && !cmd_args.no_print_errors {
                    let msg = if cmd_args.show_resolver {
                        format!(
                            "{ip} [resolver: {}] [No PTR record found]",
                            resolver.to_string().magenta()
                        )
                    } else {
                        format!("{ip} [No PTR record found]")
                    };
                    log_error!(msg);
                }
                return;
            }

            if !cmd_args.quiet {
                let mut msg = format!("{}", ip.to_string().bold());
                if cmd_args.verbose || cmd_args.show_resolver {
                    let _ = write!(msg, " [resolver: {}]", resolver.to_string().magenta());
                }
                if !cmd_args.no_print_records {
                    let ptr_records: Vec<String> = ptr_answers
                        .iter()
                        .filter_map(|answer| match &answer.data {
                            RData::PTR(ptr) => Some(logger::sanitize_terminal(ptr).into_owned()),
                            _ => None,
                        })
                        .collect();
                    let _ = write!(msg, " [{}]", ptr_records.join(", ").cyan());
                }
                log_success!(msg);
            }

            if let Some(output) = &mut state.results_output {
                output.add_result(ip.to_string(), ptr_answers);
            }
            state.found_count += 1;
        }
        Err(failure) => {
            if !matches!(
                failure.error,
                DnsError::NoRecordsFound | DnsError::NonExistentDomain
            ) {
                state.error_count += 1;
            }
            if !cmd_args.quiet
                && !cmd_args.no_print_errors
                && (cmd_args.verbose
                    || !matches!(
                        failure.error,
                        DnsError::NoRecordsFound | DnsError::NonExistentDomain
                    ))
            {
                let err_text = failure.error.to_string();
                let clean_err = logger::sanitize_terminal(&err_text);
                if cmd_args.show_resolver {
                    log_error!(format!(
                        "{ip} [resolver: {}] [{clean_err}]",
                        failure.resolver.to_string().magenta()
                    ));
                } else {
                    log_error!(format!("{ip} [{clean_err}]"));
                }
            }
        }
    }
}

// Check if a string is a valid IPv4 or IPv6 address, either single or in CIDR notation.
// If the IP is in CIDR notation, expand it to a list of IPs.
#[derive(Error, Debug)]
pub enum ParseIpError {
    #[error("Invalid CIDR notation")]
    InvalidCidr,
    #[error("Invalid IP address")]
    InvalidIp,
    #[error("CIDR prefix out of range for IPv4")]
    CidrOutOfRangeV4,
    #[error("CIDR prefix out of range for IPv6")]
    CidrOutOfRangeV6,
    #[error("CIDR prefix too small, resulting in too many IPs")]
    CidrPrefixTooSmall,
    #[error("Invalid IP range")]
    InvalidRange,
    #[error("Start IP is greater than end IP in range")]
    StartIpGreaterThanEndIp,
    #[error("IP range too large, resulting in too many IPs")]
    RangeTooLarge,
}

fn parse_ip(ip: &str) -> Result<Vec<IpAddr>, ParseIpError> {
    if let Some((start, end)) = ip.split_once('-') {
        expand_ip_range(start.trim(), end.trim())
    } else if let Some((ip_str, cidr_str)) = ip.split_once('/') {
        expand_cidr(ip_str.trim(), cidr_str.trim())
    } else if ip.contains(',') {
        ip.split(',')
            .map(|ip| ip.trim().parse())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ParseIpError::InvalidIp)
    } else {
        let ip = ip.trim().parse().map_err(|_| ParseIpError::InvalidIp)?;
        Ok(vec![ip])
    }
}

fn expand_cidr(ip_str: &str, cidr_str: &str) -> Result<Vec<IpAddr>, ParseIpError> {
    let cidr: u8 = cidr_str.parse().map_err(|_| ParseIpError::InvalidCidr)?;
    let ip: IpAddr = ip_str.parse().map_err(|_| ParseIpError::InvalidIp)?;

    match ip {
        IpAddr::V4(ipv4) => {
            if cidr > 32 {
                return Err(ParseIpError::CidrOutOfRangeV4);
            }
            let mask = if cidr == 0 {
                0
            } else {
                u32::MAX << (32 - cidr)
            };
            let ip_num = u32::from(ipv4) & mask;
            let range = 32 - cidr;
            if range > 24 {
                return Err(ParseIpError::CidrPrefixTooSmall);
            }
            let count = 2u32.pow(range.into());
            let mut ips = Vec::with_capacity(usize::try_from(count).unwrap_or(usize::MAX));
            ips.extend((0..count).map(|i| IpAddr::V4(Ipv4Addr::from(ip_num + i))));
            Ok(ips)
        }
        IpAddr::V6(ipv6) => {
            if cidr > 128 {
                return Err(ParseIpError::CidrOutOfRangeV6);
            }
            let mask = if cidr == 0 {
                0
            } else {
                u128::MAX << (128 - cidr)
            };
            let ip_num = u128::from_be_bytes(ipv6.octets()) & mask;
            let range = 128 - cidr;
            if range > 16 {
                return Err(ParseIpError::CidrPrefixTooSmall);
            }
            let count = 2u128.pow(range.into());
            let mut ips = Vec::with_capacity(usize::try_from(count).unwrap_or(usize::MAX));
            ips.extend((0..count).map(|i| {
                let addr = ip_num + i;
                IpAddr::V6(Ipv6Addr::from(addr.to_be_bytes()))
            }));
            Ok(ips)
        }
    }
}

fn expand_ip_range(start: &str, end: &str) -> Result<Vec<IpAddr>, ParseIpError> {
    let start_ip: IpAddr = start.parse().map_err(|_| ParseIpError::InvalidIp)?;
    let end_ip: IpAddr = end.parse().map_err(|_| ParseIpError::InvalidIp)?;

    match (start_ip, end_ip) {
        (IpAddr::V4(start_v4), IpAddr::V4(end_v4)) => {
            let start_num = u32::from(start_v4);
            let end_num = u32::from(end_v4);
            if start_num > end_num {
                return Err(ParseIpError::StartIpGreaterThanEndIp);
            }
            let diff = u64::from(end_num - start_num);
            if diff >= MAX_IPV4_RANGE_LEN {
                return Err(ParseIpError::RangeTooLarge);
            }
            let count = usize::try_from(diff + 1).unwrap_or(usize::MAX);
            let mut ips = Vec::with_capacity(count);
            ips.extend((start_num..=end_num).map(|num| IpAddr::V4(Ipv4Addr::from(num))));
            Ok(ips)
        }
        (IpAddr::V6(start_v6), IpAddr::V6(end_v6)) => {
            let start_num = u128::from_be_bytes(start_v6.octets());
            let end_num = u128::from_be_bytes(end_v6.octets());
            if start_num > end_num {
                return Err(ParseIpError::StartIpGreaterThanEndIp);
            }
            let diff = end_num - start_num;
            if diff >= MAX_IPV6_RANGE_LEN {
                return Err(ParseIpError::RangeTooLarge);
            }
            let count = usize::try_from(diff + 1).unwrap_or(usize::MAX);
            let mut ips = Vec::with_capacity(count);
            ips.extend(
                (start_num..=end_num).map(|num| IpAddr::V6(Ipv6Addr::from(num.to_be_bytes()))),
            );
            Ok(ips)
        }
        _ => Err(ParseIpError::InvalidRange),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ip_single_ipv4() {
        let ip = "192.168.1.1";
        let result = parse_ip(ip).unwrap();
        assert_eq!(result, vec![IpAddr::V4("192.168.1.1".parse().unwrap())]);
    }

    #[test]
    fn test_parse_ip_single_ipv6() {
        let ip = "2001:0db8:85a3:0000:0000:8a2e:0370:7334";
        let result = parse_ip(ip).unwrap();
        assert_eq!(
            result,
            vec![IpAddr::V6(
                "2001:0db8:85a3::8a2e:0370:7334".parse().unwrap()
            )]
        );
    }

    #[test]
    fn test_parse_ip_cidr_ipv4() {
        let ip = "192.168.1.0/30";
        let result = parse_ip(ip).unwrap();
        let expected = vec![
            IpAddr::V4("192.168.1.0".parse().unwrap()),
            IpAddr::V4("192.168.1.1".parse().unwrap()),
            IpAddr::V4("192.168.1.2".parse().unwrap()),
            IpAddr::V4("192.168.1.3".parse().unwrap()),
        ];
        assert_eq!(result, expected);
    }

    #[test]
    fn test_parse_ip_cidr_ipv6() {
        let ip = "2001:db8::/126";
        let result = parse_ip(ip).unwrap();
        let expected = vec![
            IpAddr::V6("2001:db8::".parse().unwrap()),
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            IpAddr::V6("2001:db8::2".parse().unwrap()),
            IpAddr::V6("2001:db8::3".parse().unwrap()),
        ];
        assert_eq!(result, expected);
    }

    #[test]
    fn test_parse_ip_range_ipv4() {
        let ip = "192.168.1.1 - 192.168.1.3";
        let result = parse_ip(ip).unwrap();
        let expected = vec![
            IpAddr::V4("192.168.1.1".parse().unwrap()),
            IpAddr::V4("192.168.1.2".parse().unwrap()),
            IpAddr::V4("192.168.1.3".parse().unwrap()),
        ];
        assert_eq!(result, expected);
    }

    #[test]
    fn test_parse_ip_invalid_ip() {
        let ip = "999.999.999.999";
        let result = parse_ip(ip);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().to_string(), "Invalid IP address");
    }

    #[test]
    fn test_parse_ip_invalid_cidr() {
        let ip = "192.168.1.0/33";
        let result = parse_ip(ip);
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().to_string(),
            "CIDR prefix out of range for IPv4"
        );
    }

    #[test]
    fn test_parse_range_invalid_range() {
        let start = "192.168.1.10";
        let end = "192.168.1.5";
        let result = expand_ip_range(start, end);
        assert!(matches!(result, Err(ParseIpError::StartIpGreaterThanEndIp)));
    }

    #[test]
    fn test_parse_cidr_too_small_ipv4() {
        let ip_str = "192.168.1.0";
        let cidr_str = "7";
        let result = expand_cidr(ip_str, cidr_str);
        assert!(matches!(result, Err(ParseIpError::CidrPrefixTooSmall)));
    }

    #[test]
    fn test_parse_cidr_too_small_ipv6() {
        let ip_str = "2001:db8::";
        let cidr_str = "110";
        let result = expand_cidr(ip_str, cidr_str);
        assert!(matches!(result, Err(ParseIpError::CidrPrefixTooSmall)));
    }

    #[test]
    fn test_expand_ip_range_caps_oversized_ranges() {
        let oversized_v4 = expand_ip_range("10.0.0.0", "11.0.0.0");
        assert!(matches!(oversized_v4, Err(ParseIpError::RangeTooLarge)));

        let oversized_v6 = expand_ip_range("2001:db8::", "2001:db8::1:0");
        assert!(matches!(oversized_v6, Err(ParseIpError::RangeTooLarge)));

        let full_v6_range = expand_ip_range("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
        assert!(matches!(full_v6_range, Err(ParseIpError::RangeTooLarge)));
    }

    #[tokio::test]
    async fn test_reverse_ip_concurrent_ptr_with_json_and_quiet() {
        use crate::dns::protocol::{DnsQuestion, ResourceRecord, ResultCode};
        use crate::io::packet_buffer::PacketBuffer;
        use clap::Parser;
        use tokio::net::UdpSocket;

        let mock_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, src)) = mock_socket.recv_from(&mut buf).await {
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
                if q.name.starts_with("1.") {
                    resp.header.rescode = ResultCode::NOERROR;
                    resp.answers.push(ResourceRecord {
                        name: q.name.clone(),
                        class: 1,
                        ttl: 60,
                        data: RData::PTR("host1.example.com".to_string()),
                    });
                } else {
                    resp.header.rescode = ResultCode::NXDOMAIN;
                }
                let mut pb = PacketBuffer::new();
                if resp.write(&mut pb).is_ok() {
                    let _ = mock_socket.send_to(pb.get_buffer_to_pos(), src).await;
                }
            }
        });

        let json_path = std::env::temp_dir().join(format!(
            "reccedns_reverse_ip_{}.json",
            rand::random::<u32>()
        ));
        let json_str = json_path.to_str().unwrap().to_string();
        let cmd_args = CommandArgs::parse_from([
            "reccedns",
            "-m",
            "r",
            "-t",
            "192.0.2.1-192.0.2.3",
            "-d",
            &mock_addr.to_string(),
            "--no-retry",
            "--quiet",
            "--json",
            &json_str,
        ]);

        let res = reverse_ip(&cmd_args, &[mock_addr]).await;
        server_task.abort();
        assert!(res.is_ok(), "reverse_ip failed: {res:?}");

        let contents = std::fs::read_to_string(&json_path).unwrap();
        let _ = std::fs::remove_file(&json_path);
        assert!(contents.contains("\"domain\": \"192.0.2.1\""));
        assert!(contents.contains("host1.example.com"));
        assert!(!contents.contains("\"domain\": \"192.0.2.2\""));
    }

    #[test]
    fn test_handle_ptr_outcome_ignores_non_ptr_cname_answers() {
        use clap::Parser;

        let cmd_args = CommandArgs::parse_from([
            "reccedns",
            "-m",
            "r",
            "-t",
            "192.0.2.1",
            "-d",
            "1.1.1.1",
            "--quiet",
            "--json",
            "out.json",
        ]);
        let resolver: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let mut packet = DnsPacket::new();
        packet.answers.push(crate::dns::protocol::ResourceRecord {
            name: "1.2.0.192.in-addr.arpa".to_string(),
            class: 1,
            ttl: 60,
            data: RData::CNAME("1.0-25.2.0.192.in-addr.arpa".to_string()),
        });

        let mut state = PtrCollectionState {
            found_count: 0,
            error_count: 0,
            processed_count: 0,
            total_query_ms: 0,
            results_output: Some(RecceOutput::new("192.0.2.1".to_string())),
        };

        handle_ptr_outcome(
            "192.0.2.1".parse().unwrap(),
            Ok((resolver, packet)),
            Duration::from_millis(5),
            &cmd_args,
            &mut state,
        );

        assert_eq!(state.found_count, 0);
        assert_eq!(state.processed_count, 1);
        assert!(state.results_output.unwrap().results.is_empty());
    }
}
