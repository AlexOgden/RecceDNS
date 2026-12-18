use std::{
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::Result;
use colored::Colorize;
use indicatif::ProgressBar;
use thiserror::Error;
use tokio::{
    sync::{Mutex, mpsc},
    task::JoinSet,
};

use crate::{
    dns::{
        async_resolver::AsyncResolver,
        error::DnsError,
        protocol::{QueryType, RData, ResourceRecord},
        resolver_selector::ResolverPool,
    },
    io::{
        cli::{self, CommandArgs},
        interrupt::{self, InterruptHandle},
        json::RecceOutput,
        logger,
    },
    log_error, log_info, log_success, log_warn,
    modes::shared_state::{LookupContext, QueryFailure, QueryPlan, recv_batch},
    network::util::{write_ipv4_ptr, write_ipv6_ptr},
};

const MAX_IPV4_RANGE_LEN: u64 = 1 << 24;
const MAX_IPV6_RANGE_LEN: u128 = 1 << 16;

type PtrQueryOutcome = (
    IpAddr,
    Result<(SocketAddr, Vec<ResourceRecord>), QueryFailure>,
    Duration,
);

struct PtrCollectionState {
    found_count: usize,
    error_count: usize,
    processed_count: u64,
    total_query_duration: Duration,
    results_output: Option<RecceOutput>,
}

pub async fn reverse_ip(cmd_args: &CommandArgs, dns_resolver_list: &[SocketAddr]) -> Result<()> {
    anyhow::ensure!(!dns_resolver_list.is_empty(), "No DNS resolvers available");

    let interrupted = interrupt::initialize_interrupt_handler();
    let target_ips = parse_ip_targets(&cmd_args.target)?;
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
    let lookup_ctx = Arc::new(
        LookupContext::new(
            async_resolver.clone(),
            resolver_pool,
            cmd_args.transport_protocol.clone(),
            cmd_args.delay.clone(),
            query_plan,
            !cmd_args.no_recursion,
        )
        .with_retries(usize::from(!cmd_args.no_retry)),
    );

    let (rx, mut workers) = spawn_ptr_workers(target_ips, &lookup_ctx, slot_limit, &interrupted);
    let state =
        collect_ptr_results(rx, cmd_args, total_ips, progress_bar.as_ref(), &interrupted).await;

    workers.abort_all();
    while workers.join_next().await.is_some() {}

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
            let count_u32 = u32::try_from(state.processed_count).unwrap_or(u32::MAX);
            let avg = state
                .total_query_duration
                .checked_div(count_u32)
                .unwrap_or(Duration::ZERO);
            log_info!(format!(
                "Average query time: {}",
                format!("{avg:.2?}").bold().bright_yellow()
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
    target_ips: IpTargets,
    lookup_ctx: &Arc<LookupContext>,
    slot_limit: usize,
    interrupted: &InterruptHandle,
) -> (mpsc::Receiver<PtrQueryOutcome>, JoinSet<()>) {
    const WORKER_BATCH_SIZE: usize = 8;

    let mut tasks = JoinSet::new();
    if target_ips.is_empty() {
        let (_tx, rx) = mpsc::channel(1);
        return (rx, tasks);
    }

    let target_count = target_ips.len();
    let pool_cap = lookup_ctx.resolver_pool_capacity();
    let worker_count = slot_limit.min(pool_cap.max(1)).min(target_count).max(1);
    let channel_cap = slot_limit.saturating_mul(2).clamp(32, 2048);
    let (tx, rx) = mpsc::channel(channel_cap);
    let work_cap = worker_count.saturating_mul(2).clamp(32, 2048);
    let (work_tx, work_rx) = mpsc::channel(work_cap);

    let feeder_interrupted = interrupted.clone();
    tasks.spawn(async move {
        for ip in target_ips {
            if feeder_interrupted.is_interrupted() || work_tx.send(ip).await.is_err() {
                break;
            }
        }
    });

    let shared_rx = Arc::new(Mutex::new(work_rx));
    for _ in 0..worker_count {
        let work = Arc::clone(&shared_rx);
        let ctx = Arc::clone(lookup_ctx);
        let task_tx = tx.clone();
        let worker_interrupted = interrupted.clone();

        tasks.spawn(async move {
            let mut batch = Vec::with_capacity(WORKER_BATCH_SIZE);
            let mut ptr_buf = String::with_capacity(72);
            while recv_batch(&work, &mut batch, WORKER_BATCH_SIZE).await {
                batch.reverse();
                while let Some(ip) = batch.pop() {
                    if worker_interrupted.is_interrupted() {
                        return;
                    }
                    match ip {
                        IpAddr::V4(v4) => write_ipv4_ptr(v4, &mut ptr_buf),
                        IpAddr::V6(v6) => write_ipv6_ptr(v6, &mut ptr_buf),
                    }
                    let start = Instant::now();
                    let result = ctx
                        .execute_query(&ptr_buf, QueryType::PTR)
                        .await
                        .map(|(resolver, packet)| (resolver, filter_ptr_answers(packet.answers)));
                    let elapsed = start.elapsed();
                    if task_tx.send((ip, result, elapsed)).await.is_err() {
                        return;
                    }
                }
            }
        });
    }
    drop(tx);

    (rx, tasks)
}

fn filter_ptr_answers(answers: Vec<ResourceRecord>) -> Vec<ResourceRecord> {
    answers
        .into_iter()
        .filter(|answer| matches!(&answer.data, RData::PTR(_)))
        .collect()
}

async fn collect_ptr_results(
    mut rx: mpsc::Receiver<PtrQueryOutcome>,
    cmd_args: &CommandArgs,
    total_ips: u64,
    progress_bar: Option<&ProgressBar>,
    interrupted: &InterruptHandle,
) -> PtrCollectionState {
    let mut state = PtrCollectionState {
        found_count: 0,
        error_count: 0,
        processed_count: 0,
        total_query_duration: Duration::ZERO,
        results_output: cmd_args
            .json
            .as_ref()
            .map(|_| RecceOutput::new(cmd_args.target.clone())),
    };
    let mut last_pb_update = Instant::now();
    let mut unrendered_count: u64 = 0;
    let mut cancel = interrupted.clone();

    loop {
        let (ip, result, elapsed) = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                if !cmd_args.quiet {
                    logger::clear_line();
                    log_warn!("Interrupted by user");
                }
                break;
            }
            item = rx.recv() => match item {
                Some(v) => v,
                None => break,
            }
        };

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
    result: Result<(SocketAddr, Vec<ResourceRecord>), QueryFailure>,
    elapsed: Duration,
    cmd_args: &CommandArgs,
    state: &mut PtrCollectionState,
) {
    state.processed_count += 1;
    state.total_query_duration = state.total_query_duration.saturating_add(elapsed);

    match result {
        Ok((resolver, ptr_answers)) => {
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
                    let mut ptr_list = String::new();
                    for answer in &ptr_answers {
                        if let RData::PTR(ptr) = &answer.data {
                            if !ptr_list.is_empty() {
                                ptr_list.push_str(", ");
                            }
                            ptr_list.push_str(&logger::sanitize_terminal(ptr));
                        }
                    }
                    let _ = write!(msg, " [{}]", ptr_list.cyan());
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

enum IpTargets {
    Single(Option<IpAddr>),
    RangeV4 {
        current: u32,
        end: u32,
        exhausted: bool,
    },
    RangeV6 {
        current: u128,
        end: u128,
        exhausted: bool,
    },
    List(std::vec::IntoIter<IpAddr>),
}

impl IpTargets {
    fn remaining(&self) -> usize {
        match self {
            Self::Single(item) => usize::from(item.is_some()),
            Self::RangeV4 {
                current,
                end,
                exhausted,
            } => {
                if *exhausted {
                    0
                } else {
                    usize::try_from(u64::from(*end - *current) + 1).unwrap_or(usize::MAX)
                }
            }
            Self::RangeV6 {
                current,
                end,
                exhausted,
            } => {
                if *exhausted {
                    0
                } else {
                    usize::try_from((*end - *current).saturating_add(1)).unwrap_or(usize::MAX)
                }
            }
            Self::List(iter) => iter.len(),
        }
    }

    fn is_empty(&self) -> bool {
        self.remaining() == 0
    }
}

impl Iterator for IpTargets {
    type Item = IpAddr;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Single(item) => item.take(),
            Self::RangeV4 {
                current,
                end,
                exhausted,
            } => {
                if *exhausted {
                    return None;
                }
                let addr = IpAddr::V4(Ipv4Addr::from(*current));
                if *current == *end {
                    *exhausted = true;
                } else {
                    *current += 1;
                }
                Some(addr)
            }
            Self::RangeV6 {
                current,
                end,
                exhausted,
            } => {
                if *exhausted {
                    return None;
                }
                let addr = IpAddr::V6(Ipv6Addr::from(current.to_be_bytes()));
                if *current == *end {
                    *exhausted = true;
                } else {
                    *current += 1;
                }
                Some(addr)
            }
            Self::List(iter) => iter.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.remaining();
        (len, Some(len))
    }
}

impl ExactSizeIterator for IpTargets {
    fn len(&self) -> usize {
        self.remaining()
    }
}

fn parse_ip_targets(ip: &str) -> Result<IpTargets, ParseIpError> {
    if let Some((start, end)) = ip.split_once('-') {
        expand_ip_range_targets(start.trim(), end.trim())
    } else if let Some((ip_str, cidr_str)) = ip.split_once('/') {
        expand_cidr_targets(ip_str.trim(), cidr_str.trim())
    } else if ip.contains(',') {
        let ips = ip
            .split(',')
            .map(|part| part.trim().parse())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ParseIpError::InvalidIp)?;
        Ok(IpTargets::List(ips.into_iter()))
    } else {
        let parsed = ip.trim().parse().map_err(|_| ParseIpError::InvalidIp)?;
        Ok(IpTargets::Single(Some(parsed)))
    }
}

fn expand_cidr_targets(ip_str: &str, cidr_str: &str) -> Result<IpTargets, ParseIpError> {
    let cidr: u8 = cidr_str.parse().map_err(|_| ParseIpError::InvalidCidr)?;
    let ip: IpAddr = ip_str.parse().map_err(|_| ParseIpError::InvalidIp)?;

    match ip {
        IpAddr::V4(ipv4) => {
            if cidr > 32 {
                return Err(ParseIpError::CidrOutOfRangeV4);
            }
            let range = 32 - cidr;
            if range > 24 {
                return Err(ParseIpError::CidrPrefixTooSmall);
            }
            let mask = if cidr == 0 { 0 } else { u32::MAX << range };
            let start = u32::from(ipv4) & mask;
            let host_max = (1u32 << range) - 1;
            Ok(IpTargets::RangeV4 {
                current: start,
                end: start | host_max,
                exhausted: false,
            })
        }
        IpAddr::V6(ipv6) => {
            if cidr > 128 {
                return Err(ParseIpError::CidrOutOfRangeV6);
            }
            let range = 128 - cidr;
            if range > 16 {
                return Err(ParseIpError::CidrPrefixTooSmall);
            }
            let mask = if cidr == 0 { 0 } else { u128::MAX << range };
            let start = u128::from_be_bytes(ipv6.octets()) & mask;
            let host_max = (1u128 << range) - 1;
            Ok(IpTargets::RangeV6 {
                current: start,
                end: start | host_max,
                exhausted: false,
            })
        }
    }
}

fn expand_ip_range_targets(start: &str, end: &str) -> Result<IpTargets, ParseIpError> {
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
            Ok(IpTargets::RangeV4 {
                current: start_num,
                end: end_num,
                exhausted: false,
            })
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
            Ok(IpTargets::RangeV6 {
                current: start_num,
                end: end_num,
                exhausted: false,
            })
        }
        _ => Err(ParseIpError::InvalidRange),
    }
}

#[cfg(test)]
fn parse_ip(ip: &str) -> Result<Vec<IpAddr>, ParseIpError> {
    parse_ip_targets(ip).map(Iterator::collect)
}

#[cfg(test)]
fn expand_cidr(ip_str: &str, cidr_str: &str) -> Result<Vec<IpAddr>, ParseIpError> {
    expand_cidr_targets(ip_str, cidr_str).map(Iterator::collect)
}

#[cfg(test)]
fn expand_ip_range(start: &str, end: &str) -> Result<Vec<IpAddr>, ParseIpError> {
    expand_ip_range_targets(start, end).map(Iterator::collect)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::protocol::DnsPacket;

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
        let mut packet = crate::dns::protocol::DnsPacket::new();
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
            total_query_duration: Duration::ZERO,
            results_output: Some(RecceOutput::new("192.0.2.1".to_string())),
        };

        handle_ptr_outcome(
            "192.0.2.1".parse().unwrap(),
            Ok((resolver, filter_ptr_answers(packet.answers))),
            Duration::from_millis(5),
            &cmd_args,
            &mut state,
        );

        assert_eq!(state.found_count, 0);
        assert_eq!(state.processed_count, 1);
        assert!(state.results_output.unwrap().results.is_empty());
    }

    #[test]
    fn test_ip_targets_lazy_len_and_boundary_iteration() {
        let mut slash8 = parse_ip_targets("10.0.0.0/8").unwrap();
        assert_eq!(slash8.len(), 16_777_216);
        assert_eq!(slash8.size_hint(), (16_777_216, Some(16_777_216)));
        assert_eq!(slash8.next(), Some("10.0.0.0".parse().unwrap()));
        assert_eq!(slash8.len(), 16_777_215);

        let v4_max: Vec<IpAddr> = parse_ip_targets("255.255.255.254-255.255.255.255")
            .unwrap()
            .collect();
        assert_eq!(
            v4_max,
            vec![
                "255.255.255.254".parse::<IpAddr>().unwrap(),
                "255.255.255.255".parse::<IpAddr>().unwrap(),
            ]
        );

        let v6_max: Vec<IpAddr> = parse_ip_targets(
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        )
        .unwrap()
        .collect();
        assert_eq!(
            v6_max,
            vec![
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe"
                    .parse::<IpAddr>()
                    .unwrap(),
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
                    .parse::<IpAddr>()
                    .unwrap(),
            ]
        );

        let list = parse_ip_targets("192.0.2.1, 2001:db8::1").unwrap();
        assert_eq!(list.len(), 2);
        let collected: Vec<IpAddr> = list.collect();
        assert_eq!(
            collected,
            vec![
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "2001:db8::1".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[tokio::test]
    async fn test_reverse_ip_rejects_empty_resolvers() {
        let args =
            clap::Parser::try_parse_from(["reccedns", "-m", "r", "-t", "192.0.2.1"]).unwrap();
        let err = reverse_ip(&args, &[]).await.unwrap_err();
        assert!(err.to_string().contains("No DNS resolvers available"));
    }
}
