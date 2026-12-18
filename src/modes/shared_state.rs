use std::{
    collections::HashSet,
    fmt::Write as _,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use colored::Colorize;

use crate::{
    dns::{
        async_resolver::AsyncResolver,
        error::DnsError,
        format::create_query_response_string,
        protocol::{DnsPacket, QueryType, RData, ResourceRecord},
        resolver_selector::{self, ResolverEntry, ResolverPool},
    },
    io::{cli::CommandArgs, logger::sanitize_terminal},
    log_error, log_success,
    network::types::TransportProtocol,
    timing::delay,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttemptClassification {
    HealthyNegative,
    ResolverFailure,
    NonResolverError,
}

const fn classify_dns_error(error: &DnsError) -> AttemptClassification {
    match error {
        DnsError::NoRecordsFound | DnsError::NonExistentDomain => {
            AttemptClassification::HealthyNegative
        }
        DnsError::Network { .. }
        | DnsError::Timeout(_)
        | DnsError::Nameserver(_)
        | DnsError::ProtocolData(_) => AttemptClassification::ResolverFailure,
        DnsError::InvalidData(_) | DnsError::Internal(_) => AttemptClassification::NonResolverError,
    }
}

#[must_use]
pub const fn is_retryable_dns_error(error: &DnsError) -> bool {
    matches!(
        classify_dns_error(error),
        AttemptClassification::ResolverFailure
    )
}

#[derive(Clone)]
pub struct QueryPlan {
    pub primary: QueryType,
    pub follow_ups: Vec<QueryType>,
    pub gate_followups_on_primary_hit: bool,
}

#[derive(Clone)]
pub struct LookupContext {
    pool: AsyncResolver,
    resolver_pool: Arc<ResolverPool>,
    transport: TransportProtocol,
    delay: Option<delay::Delay>,
    pub query_plan: QueryPlan,
    recursion: bool,
    query_counter: Arc<AtomicU64>,
    pub max_retries: usize,
}

#[derive(Debug)]
pub struct QueryFailure {
    pub resolver: SocketAddr,
    pub error: DnsError,
}

#[must_use]
pub fn resolve_effective_query_types(
    configured: &[QueryType],
    defaults: &[QueryType],
) -> Vec<QueryType> {
    if configured.is_empty() {
        return defaults.to_vec();
    }

    let mut effective = Vec::with_capacity(configured.len().max(defaults.len()));
    for &qt in configured {
        if qt == QueryType::ANY {
            for &default_qt in defaults {
                if !effective.contains(&default_qt) {
                    effective.push(default_qt);
                }
            }
        } else if !effective.contains(&qt) {
            effective.push(qt);
        }
    }
    effective
}

impl QueryPlan {
    #[must_use]
    pub fn new(query_types: &[QueryType]) -> Self {
        let mut unique = Vec::with_capacity(query_types.len());
        for qt in query_types {
            if !unique.contains(qt) {
                unique.push(*qt);
            }
        }

        if unique.is_empty() {
            return Self {
                primary: QueryType::A,
                follow_ups: Vec::new(),
                gate_followups_on_primary_hit: false,
            };
        }

        unique.iter().position(|t| *t == QueryType::A).map_or_else(
            || {
                let mut iter = unique.iter().copied();
                let primary = iter.next().unwrap_or(QueryType::A);
                let follow_ups: Vec<QueryType> = iter.collect();
                let has_follow_ups = !follow_ups.is_empty();
                Self {
                    primary,
                    follow_ups,
                    gate_followups_on_primary_hit: has_follow_ups,
                }
            },
            |pos| {
                let mut follow_ups = Vec::with_capacity(unique.len().saturating_sub(1));
                for (idx, query_type) in unique.iter().copied().enumerate() {
                    if idx != pos {
                        follow_ups.push(query_type);
                    }
                }
                let has_follow_ups = !follow_ups.is_empty();
                Self {
                    primary: QueryType::A,
                    follow_ups,
                    gate_followups_on_primary_hit: has_follow_ups,
                }
            },
        )
    }
}

fn update_failure(existing: &mut Option<QueryFailure>, candidate: QueryFailure) {
    let should_replace = match existing.as_ref() {
        None => true,
        Some(prev) => {
            matches!(prev.error, DnsError::NoRecordsFound)
                && !matches!(candidate.error, DnsError::NoRecordsFound)
        }
    };
    if should_replace {
        *existing = Some(candidate);
    }
}

impl LookupContext {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        pool: AsyncResolver,
        resolver_pool: Arc<ResolverPool>,
        transport: TransportProtocol,
        delay: Option<delay::Delay>,
        query_plan: QueryPlan,
        recursion: bool,
    ) -> Self {
        Self {
            pool,
            resolver_pool,
            transport,
            delay,
            query_plan,
            recursion,
            query_counter: Arc::new(AtomicU64::new(0)),
            max_retries: 1,
        }
    }

    #[must_use]
    pub const fn with_retries(mut self, retries: usize) -> Self {
        self.max_retries = retries;
        self
    }

    #[must_use]
    pub fn with_retry_pass(&self, delay: Option<delay::Delay>, max_retries: usize) -> Self {
        Self {
            pool: self.pool.clone(),
            resolver_pool: Arc::clone(&self.resolver_pool),
            transport: self.transport.clone(),
            delay,
            query_plan: self.query_plan.clone(),
            recursion: self.recursion,
            query_counter: Arc::new(AtomicU64::new(0)),
            max_retries,
        }
    }

    #[must_use]
    pub fn total_queries(&self) -> u64 {
        self.query_counter.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn resolver_pool_capacity(&self) -> usize {
        self.resolver_pool.total_in_flight_capacity()
    }

    pub async fn execute_query(
        &self,
        fqdn: &str,
        query_type: QueryType,
    ) -> Result<(SocketAddr, DnsPacket), QueryFailure> {
        self.perform_query(fqdn, query_type).await
    }

    pub async fn execute_plan(
        &self,
        fqdn: &str,
        wildcard_records: Option<&HashSet<RData>>,
    ) -> Result<(SocketAddr, Vec<ResourceRecord>), QueryFailure> {
        let mut aggregated: Vec<ResourceRecord> = Vec::new();
        let mut first_failure: Option<QueryFailure> = None;
        let mut success_resolver: Option<SocketAddr> = None;

        match self.execute_query(fqdn, self.query_plan.primary).await {
            Ok((resolver, packet)) => {
                aggregated = packet.answers;
                success_resolver = Some(resolver);
            }
            Err(failure) => {
                let terminal = matches!(failure.error, DnsError::NonExistentDomain);
                if self.query_plan.gate_followups_on_primary_hit && terminal {
                    return Err(failure);
                }
                first_failure = Some(failure);
            }
        }

        for query_type in &self.query_plan.follow_ups {
            match self.execute_query(fqdn, *query_type).await {
                Ok((resolver, packet)) => {
                    if success_resolver.is_none() {
                        success_resolver = Some(resolver);
                    }
                    for record in packet.answers {
                        let duplicate = aggregated.iter().any(|existing| {
                            existing.class == record.class
                                && existing.data == record.data
                                && existing.name.eq_ignore_ascii_case(&record.name)
                        });
                        if !duplicate {
                            aggregated.push(record);
                        }
                    }
                }
                Err(failure) => {
                    update_failure(&mut first_failure, failure);
                }
            }
        }

        if let Some(wildcard_set) = wildcard_records {
            aggregated.retain(|record| !wildcard_set.contains(&record.data));
        }

        if !aggregated.is_empty() {
            let resolver = success_resolver.unwrap_or(resolver_selector::DEFAULT_RESOLVER);
            Ok((resolver, aggregated))
        } else if let Some(failure) = first_failure {
            Err(failure)
        } else {
            Err(QueryFailure {
                resolver: success_resolver.unwrap_or(resolver_selector::DEFAULT_RESOLVER),
                error: DnsError::NoRecordsFound,
            })
        }
    }

    fn select_resolver_for_attempt(
        &self,
        attempt: usize,
        tried_stack: &mut [SocketAddr; 4],
        tried_count: &mut usize,
        tried_heap: &mut Option<Vec<SocketAddr>>,
    ) -> (SocketAddr, Option<Arc<ResolverEntry>>) {
        let entry = if attempt == 0 {
            self.resolver_pool.select_entry()
        } else {
            let excluded = tried_heap
                .as_ref()
                .map_or_else(|| &tried_stack[..*tried_count], Vec::as_slice);
            self.resolver_pool
                .select_entry_excluding(excluded)
                .or_else(|| self.resolver_pool.select_entry())
        };
        let resolver = entry
            .as_ref()
            .map_or(resolver_selector::DEFAULT_RESOLVER, |selected| {
                selected.addr
            });

        if *tried_count < tried_stack.len() && tried_heap.is_none() {
            tried_stack[*tried_count] = resolver;
            *tried_count += 1;
        } else {
            let heap = tried_heap.get_or_insert_with(|| {
                let mut v = Vec::with_capacity(self.max_retries + 1);
                v.extend_from_slice(&tried_stack[..*tried_count]);
                v
            });
            heap.push(resolver);
        }

        (resolver, entry)
    }

    fn record_attempt_outcome(
        &self,
        entry: Option<&ResolverEntry>,
        error: Option<&DnsError>,
        latency: Duration,
    ) -> bool {
        let Some(error) = error else {
            if let Some(selected) = entry {
                selected.record_success(latency);
            }
            if let Some(delay) = &self.delay {
                delay.report_query_result(true);
            }
            return false;
        };

        match classify_dns_error(error) {
            AttemptClassification::HealthyNegative => {
                // Valid DNS negative replies (NXDOMAIN / NoRecordsFound) prove resolver health and RTT.
                if let Some(selected) = entry {
                    selected.record_success(latency);
                }
                if let Some(delay) = &self.delay {
                    delay.report_query_result(true);
                }
                false
            }
            AttemptClassification::ResolverFailure => {
                if let Some(selected) = entry {
                    self.resolver_pool.record_entry_failure(selected);
                }
                if let Some(delay) = &self.delay {
                    delay.report_query_result(false);
                }
                true
            }
            AttemptClassification::NonResolverError => false,
        }
    }

    async fn perform_query(
        &self,
        fqdn: &str,
        query_type: QueryType,
    ) -> Result<(SocketAddr, DnsPacket), QueryFailure> {
        const FALLBACK_RTO: Duration = Duration::from_millis(800);
        let mut tried_stack = [resolver_selector::DEFAULT_RESOLVER; 4];
        let mut tried_count = 0;
        let mut tried_heap: Option<Vec<SocketAddr>> = None;
        let mut last_failure = None;

        for attempt in 0..=self.max_retries {
            let (resolver, entry) = self.select_resolver_for_attempt(
                attempt,
                &mut tried_stack,
                &mut tried_count,
                &mut tried_heap,
            );

            // Item 5: Per-resolver in-flight caps (bounded concurrency, avoids bursts and drops)
            let permit = match entry.as_ref() {
                Some(selected) => self.resolver_pool.acquire_entry_permit(selected).await,
                None => None,
            };

            // Item 5: Per-resolver throttling / pacing
            if let (Some(selected), Some(delay)) = (entry.as_deref(), &self.delay) {
                let millis = delay.get_delay();
                if millis > 0 {
                    self.resolver_pool
                        .pace_entry(selected, Duration::from_millis(millis))
                        .await;
                }
            }

            // Item 7: Adaptive/tuned RTO based on EWMA latency
            let base_rto = entry.as_deref().map_or(FALLBACK_RTO, ResolverEntry::rto);
            let rto = if attempt == 0 {
                base_rto
            } else {
                (base_rto.saturating_mul(3) / 2).min(Duration::from_millis(1500))
            };

            let start = Instant::now();
            let result = self
                .pool
                .resolve_with_timeout(
                    resolver,
                    fqdn,
                    &query_type,
                    &self.transport,
                    self.recursion,
                    rto,
                )
                .await;
            let latency = start.elapsed();

            drop(permit);
            self.query_counter.fetch_add(1, Ordering::Relaxed);

            match result {
                Ok(packet) => {
                    self.record_attempt_outcome(entry.as_deref(), None, latency);
                    return Ok((resolver, packet));
                }
                Err(error) => {
                    let is_resolver_failure =
                        self.record_attempt_outcome(entry.as_deref(), Some(&error), latency);
                    let retryable = is_resolver_failure && attempt < self.max_retries;
                    last_failure = Some(QueryFailure { resolver, error });
                    if !retryable {
                        break;
                    }
                }
            }
        }

        Err(last_failure.unwrap_or_else(|| QueryFailure {
            resolver: resolver_selector::DEFAULT_RESOLVER,
            error: DnsError::Internal("No queries attempted".to_string()),
        }))
    }
}

pub async fn recv_batch<T>(
    rx: &tokio::sync::Mutex<tokio::sync::mpsc::Receiver<T>>,
    batch: &mut Vec<T>,
    max_batch: usize,
) -> bool {
    batch.clear();
    if max_batch == 0 {
        return false;
    }
    let mut guard = rx.lock().await;
    let Some(first) = guard.recv().await else {
        return false;
    };
    batch.push(first);
    while batch.len() < max_batch {
        match guard.try_recv() {
            Ok(item) => batch.push(item),
            Err(_) => break,
        }
    }
    drop(guard);
    true
}

fn format_query_result_line(
    args: &CommandArgs,
    label: &str,
    target_suffix: Option<&str>,
    resolver: SocketAddr,
    records: Option<&[ResourceRecord]>,
) -> Option<String> {
    if args.quiet {
        return None;
    }

    let clean_label = sanitize_terminal(label);
    let mut message = target_suffix.map_or_else(
        || format!("{}", clean_label.as_ref().cyan().bold()),
        |target| {
            let clean_target = sanitize_terminal(target);
            format!(
                "{}.{}",
                clean_label.as_ref().cyan().bold(),
                clean_target.as_ref().blue().italic()
            )
        },
    );

    if args.verbose || args.show_resolver {
        let _ = write!(message, " [resolver: {}]", resolver.to_string().magenta());
    }
    if !args.no_print_records
        && let Some(records) = records
        && !records.is_empty()
    {
        let response = create_query_response_string(records);
        let _ = write!(message, " {response}");
    }

    Some(message)
}

pub fn print_query_result(
    args: &CommandArgs,
    label: &str,
    target_suffix: Option<&str>,
    resolver: SocketAddr,
    records: Option<&[ResourceRecord]>,
) {
    if let Some(message) = format_query_result_line(args, label, target_suffix, resolver, records) {
        log_success!(message);
    }
}

fn format_query_error_line(
    args: &CommandArgs,
    label: &str,
    target_suffix: Option<&str>,
    resolver: SocketAddr,
    error: &DnsError,
    is_retry: bool,
) -> Option<String> {
    if args.quiet
        || args.no_print_errors
        || (!args.verbose
            && !is_retry
            && matches!(
                error,
                DnsError::NoRecordsFound | DnsError::NonExistentDomain
            ))
    {
        return None;
    }

    let clean_label = sanitize_terminal(label);
    let mut message = target_suffix.map_or_else(
        || format!("{}", clean_label.as_ref().red().bold()),
        |target| {
            let clean_target = sanitize_terminal(target);
            format!(
                "{}.{}",
                clean_label.as_ref().red().bold(),
                clean_target.as_ref().blue().italic()
            )
        },
    );

    if args.show_resolver {
        let _ = write!(message, " [resolver: {}]", resolver.to_string().magenta());
    }
    let error_text = error.to_string();
    let clean_error = sanitize_terminal(&error_text);
    let _ = write!(message, " {clean_error}");

    Some(message)
}

pub fn print_query_error(
    args: &CommandArgs,
    label: &str,
    target_suffix: Option<&str>,
    resolver: SocketAddr,
    error: &DnsError,
    is_retry: bool,
) {
    if let Some(message) =
        format_query_error_line(args, label, target_suffix, resolver, error, is_retry)
    {
        log_error!(message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::protocol::{DnsQuestion, RData, ResourceRecord, ResultCode};
    use crate::io::packet_buffer::PacketBuffer;
    use std::net::Ipv4Addr;
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn test_in_query_retry_alternate_resolver() {
        let s1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr1 = s1.local_addr().unwrap();

        let s2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr2 = s2.local_addr().unwrap();

        let s2_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((len, src)) = s2.recv_from(&mut buf).await
                && len >= 12
            {
                let id = u16::from_be_bytes([buf[0], buf[1]]);
                let mut response = DnsPacket::new();
                response.header.id = id;
                response.header.response = true;
                response.header.rescode = ResultCode::NOERROR;
                response
                    .questions
                    .push(DnsQuestion::new("retry.test".to_string(), QueryType::A));
                response.answers.push(ResourceRecord {
                    name: "retry.test".to_string(),
                    class: 1,
                    ttl: 300,
                    data: RData::A(Ipv4Addr::new(10, 0, 0, 1)),
                });
                let mut pb = PacketBuffer::new();
                if response.write(&mut pb).is_ok() {
                    let _ = s2.send_to(pb.get_buffer_to_pos(), src).await;
                }
            }
        });

        let resolver_pool = Arc::new(ResolverPool::new(vec![addr1, addr2], false));
        resolver_pool.record_success_with_latency(addr1, Duration::from_millis(5));

        let pool = AsyncResolver::new(Some(1)).await.unwrap();
        let query_plan = QueryPlan::new(&[QueryType::A]);
        let ctx = LookupContext::new(
            pool,
            resolver_pool.clone(),
            TransportProtocol::UDP,
            None,
            query_plan,
            true,
        );

        let result = ctx.execute_query("retry.test", QueryType::A).await;
        s2_task.abort();

        assert!(result.is_ok(), "Retry should succeed with addr2");
        let (resolved_addr, packet) = result.unwrap();
        assert_eq!(resolved_addr, addr2);
        assert_eq!(packet.answers.len(), 1);
    }

    #[tokio::test]
    async fn test_no_retry_when_disabled() {
        let s1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr1 = s1.local_addr().unwrap();

        let resolver_pool = Arc::new(ResolverPool::new(vec![addr1], false));
        resolver_pool.record_success_with_latency(addr1, Duration::from_millis(5));

        let pool = AsyncResolver::new(Some(1)).await.unwrap();
        let query_plan = QueryPlan::new(&[QueryType::A]);
        let ctx = LookupContext::new(
            pool,
            resolver_pool,
            TransportProtocol::UDP,
            None,
            query_plan,
            true,
        )
        .with_retries(0);

        let result = ctx.execute_query("fail.test", QueryType::A).await;
        assert!(result.is_err());
        assert_eq!(ctx.total_queries(), 1);
    }

    async fn spawn_mock_plan_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let handle = tokio::spawn(async move {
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
                    ("nx.test", QueryType::A) => {
                        resp.header.rescode = ResultCode::NXDOMAIN;
                    }
                    ("nx.test", QueryType::AAAA) => {
                        resp.header.rescode = ResultCode::NOERROR;
                        resp.answers.push(ResourceRecord {
                            name: q.name.clone(),
                            class: 1,
                            ttl: 60,
                            data: RData::AAAA("2001:db8::1".parse().unwrap()),
                        });
                    }
                    ("aaaa-only.test", QueryType::AAAA) => {
                        resp.header.rescode = ResultCode::NOERROR;
                        resp.answers.push(ResourceRecord {
                            name: q.name.clone(),
                            class: 1,
                            ttl: 60,
                            data: RData::AAAA("2001:db8::2".parse().unwrap()),
                        });
                    }
                    ("wildcard.test", QueryType::A) => {
                        resp.header.rescode = ResultCode::NOERROR;
                        resp.answers.push(ResourceRecord {
                            name: q.name.clone(),
                            class: 1,
                            ttl: 60,
                            data: RData::A(Ipv4Addr::new(9, 9, 9, 9)),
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
        (addr, handle)
    }

    #[tokio::test]
    async fn test_execute_plan_gates_nxdomain_and_runs_followups() {
        let (addr, server_task) = spawn_mock_plan_server().await;
        let resolver_pool = Arc::new(ResolverPool::new(vec![addr], false));
        let pool = AsyncResolver::new(Some(1)).await.unwrap();
        let query_plan = QueryPlan::new(&[QueryType::A, QueryType::AAAA]);
        let ctx = LookupContext::new(
            pool,
            resolver_pool,
            TransportProtocol::UDP,
            None,
            query_plan,
            true,
        )
        .with_retries(0);

        let nx_res = ctx.execute_plan("nx.test", None).await;
        assert!(matches!(
            nx_res,
            Err(QueryFailure {
                error: DnsError::NonExistentDomain,
                ..
            })
        ));
        // Primary A NXDOMAIN must short-circuit follow-up AAAA query.
        assert_eq!(ctx.total_queries(), 1);

        let aaaa_res = ctx.execute_plan("aaaa-only.test", None).await;
        assert!(aaaa_res.is_ok());
        let (_, records) = aaaa_res.unwrap();
        assert_eq!(records.len(), 1);
        assert!(records.iter().any(|r| matches!(r.data, RData::AAAA(_))));

        let mut wildcard = HashSet::new();
        wildcard.insert(RData::A(Ipv4Addr::new(9, 9, 9, 9)));
        let wild_res = ctx.execute_plan("wildcard.test", Some(&wildcard)).await;
        assert!(matches!(
            wild_res,
            Err(QueryFailure {
                error: DnsError::NoRecordsFound,
                ..
            })
        ));

        server_task.abort();
    }

    #[test]
    fn test_format_query_printers_quiet_suppression_and_sanitization() {
        use clap::Parser;

        colored::control::set_override(false);

        let base_args = CommandArgs::parse_from([
            "reccedns",
            "-m",
            "s",
            "-t",
            "example.com",
            "-d",
            "1.1.1.1",
            "-w",
            "words.txt",
        ]);
        let resolver: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let line = format_query_result_line(
            &base_args,
            "sub\x1b[31m",
            Some("example.com"),
            resolver,
            None,
        )
        .unwrap();
        assert!(!line.contains('\x1b'));
        assert!(line.contains("sub[31m.example.com"));

        // Suppressed on normal negative response without verbose/retry
        let nx = DnsError::NonExistentDomain;
        assert!(
            format_query_error_line(&base_args, "sub", Some("example.com"), resolver, &nx, false)
                .is_none()
        );
        // Printed on retry
        assert!(
            format_query_error_line(&base_args, "sub", Some("example.com"), resolver, &nx, true)
                .is_some()
        );

        let quiet_args = CommandArgs::parse_from([
            "reccedns",
            "-m",
            "s",
            "-t",
            "example.com",
            "-d",
            "1.1.1.1",
            "-w",
            "words.txt",
            "--quiet",
            "--json",
            "out.json",
        ]);
        assert!(
            format_query_result_line(&quiet_args, "sub", Some("example.com"), resolver, None)
                .is_none()
        );
        assert!(
            format_query_error_line(&quiet_args, "sub", Some("example.com"), resolver, &nx, true)
                .is_none()
        );
        // Verify public printer wrappers honor quiet mode as a no-op.
        print_query_result(&quiet_args, "sub", Some("example.com"), resolver, None);
        print_query_error(&quiet_args, "sub", Some("example.com"), resolver, &nx, true);

        let no_err_args = CommandArgs::parse_from([
            "reccedns",
            "-m",
            "s",
            "-t",
            "example.com",
            "-d",
            "1.1.1.1",
            "-w",
            "words.txt",
            "--no-print-errors",
        ]);
        assert!(
            format_query_error_line(
                &no_err_args,
                "sub",
                Some("example.com"),
                resolver,
                &nx,
                true
            )
            .is_none()
        );
    }

    #[test]
    fn test_query_plan_deduplicates_and_gates_without_a() {
        let dedup_plan = QueryPlan::new(&[QueryType::A, QueryType::A, QueryType::AAAA]);
        assert_eq!(dedup_plan.primary, QueryType::A);
        assert_eq!(dedup_plan.follow_ups, vec![QueryType::AAAA]);
        assert!(dedup_plan.gate_followups_on_primary_hit);

        let no_a_plan = QueryPlan::new(&[QueryType::AAAA, QueryType::TXT, QueryType::AAAA]);
        assert_eq!(no_a_plan.primary, QueryType::AAAA);
        assert_eq!(no_a_plan.follow_ups, vec![QueryType::TXT]);
        assert!(no_a_plan.gate_followups_on_primary_hit);

        let single_plan = QueryPlan::new(&[QueryType::A, QueryType::A]);
        assert!(!single_plan.gate_followups_on_primary_hit);
    }

    #[tokio::test]
    async fn test_perform_query_updates_ewma_latency_on_nxdomain() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((len, src)) = socket.recv_from(&mut buf).await
                && let Ok(mut req_pb) = PacketBuffer::from_slice(&buf[..len])
                && let Ok(req) = DnsPacket::from_buffer(&mut req_pb)
            {
                tokio::time::sleep(Duration::from_millis(2)).await;
                let mut resp = DnsPacket::new();
                resp.header.id = req.header.id;
                resp.header.response = true;
                resp.header.rescode = ResultCode::NXDOMAIN;
                resp.questions = req.questions;
                let mut pb = PacketBuffer::new();
                if resp.write(&mut pb).is_ok() {
                    let _ = socket.send_to(pb.get_buffer_to_pos(), src).await;
                }
            }
        });

        let resolver_pool = Arc::new(ResolverPool::new(vec![addr], false));
        assert_eq!(resolver_pool.rto(addr), Duration::from_millis(800));

        let pool = AsyncResolver::new(Some(1)).await.unwrap();
        let ctx = LookupContext::new(
            pool,
            resolver_pool.clone(),
            TransportProtocol::UDP,
            None,
            QueryPlan::new(&[QueryType::A]),
            true,
        )
        .with_retries(0);

        let res = ctx.execute_query("missing.test", QueryType::A).await;
        server_task.abort();

        assert!(matches!(
            res,
            Err(QueryFailure {
                error: DnsError::NonExistentDomain,
                ..
            })
        ));
        assert!(resolver_pool.rto(addr) < Duration::from_millis(800));
    }

    #[tokio::test]
    async fn test_execute_plan_preserves_followup_timeout_over_no_records() {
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
                if q.qtype == QueryType::A {
                    let mut resp = DnsPacket::new();
                    resp.header.id = req.header.id;
                    resp.header.response = true;
                    resp.header.rescode = ResultCode::NOERROR;
                    resp.questions.push(q.clone());
                    let mut pb = PacketBuffer::new();
                    if resp.write(&mut pb).is_ok() {
                        let _ = socket.send_to(pb.get_buffer_to_pos(), src).await;
                    }
                }
            }
        });

        let resolver_pool = Arc::new(ResolverPool::new(vec![addr], false));
        resolver_pool.record_success_with_latency(addr, Duration::from_millis(20));
        let pool = AsyncResolver::new(Some(1)).await.unwrap();
        let ctx = LookupContext::new(
            pool,
            resolver_pool,
            TransportProtocol::UDP,
            None,
            QueryPlan::new(&[QueryType::A, QueryType::AAAA]),
            true,
        )
        .with_retries(0);

        let res = ctx.execute_plan("nodata-then-timeout.test", None).await;
        server_task.abort();

        assert!(matches!(
            res,
            Err(QueryFailure {
                error: DnsError::Timeout(_),
                ..
            })
        ));
    }

    #[test]
    fn test_resolve_effective_query_types_expands_any_and_deduplicates() {
        let defaults = [QueryType::A, QueryType::AAAA];
        assert_eq!(resolve_effective_query_types(&[], &defaults), defaults);
        assert_eq!(
            resolve_effective_query_types(&[QueryType::ANY], &defaults),
            defaults
        );
        assert_eq!(
            resolve_effective_query_types(
                &[QueryType::MX, QueryType::ANY, QueryType::MX],
                &defaults
            ),
            vec![QueryType::MX, QueryType::A, QueryType::AAAA]
        );
        assert_eq!(
            resolve_effective_query_types(&[QueryType::A, QueryType::A, QueryType::TXT], &defaults),
            vec![QueryType::A, QueryType::TXT]
        );
    }

    #[tokio::test]
    async fn test_execute_plan_deduplicates_records_ignoring_ttl_and_case() {
        use std::net::Ipv4Addr;
        use tokio::net::UdpSocket;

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
                resp.header.rescode = ResultCode::NOERROR;
                resp.questions.push(q.clone());

                let (name, ttl) = if q.qtype == QueryType::A {
                    ("ALIAS.EXAMPLE.COM".to_string(), 300)
                } else {
                    ("alias.example.com".to_string(), 299)
                };
                resp.answers.push(ResourceRecord {
                    name,
                    class: 1,
                    ttl,
                    data: RData::CNAME("target.example.com".to_string()),
                });
                if q.qtype == QueryType::A {
                    resp.answers.push(ResourceRecord {
                        name: "target.example.com".to_string(),
                        class: 1,
                        ttl: 60,
                        data: RData::A(Ipv4Addr::new(93, 184, 216, 34)),
                    });
                }

                let mut pb = PacketBuffer::new();
                if resp.write(&mut pb).is_ok() {
                    let _ = socket.send_to(pb.get_buffer_to_pos(), src).await;
                }
            }
        });

        let resolver_pool = Arc::new(ResolverPool::new(vec![addr], false));
        let pool = AsyncResolver::new(Some(1)).await.unwrap();
        let ctx = LookupContext::new(
            pool,
            resolver_pool,
            TransportProtocol::UDP,
            None,
            QueryPlan::new(&[QueryType::A, QueryType::AAAA]),
            true,
        );

        let (_, records) = ctx.execute_plan("alias.example.com", None).await.unwrap();
        server_task.abort();

        let cname_count = records
            .iter()
            .filter(|r| matches!(r.data, RData::CNAME(_)))
            .count();
        assert_eq!(
            cname_count, 1,
            "CNAME with differing TTL/case was duplicated"
        );
        assert_eq!(records.len(), 2);
    }

    #[test]
    fn test_classify_dns_error_never_rewards_protocol_or_rcodes() {
        use crate::dns::protocol::{ProtocolError, ResultCode};

        let addr: SocketAddr = "1.1.1.1:53".parse().unwrap();

        assert_eq!(
            classify_dns_error(&DnsError::NoRecordsFound),
            AttemptClassification::HealthyNegative
        );
        assert_eq!(
            classify_dns_error(&DnsError::NonExistentDomain),
            AttemptClassification::HealthyNegative
        );

        for rcode in [
            ResultCode::SERVFAIL,
            ResultCode::REFUSED,
            ResultCode::NOTIMP,
        ] {
            assert_eq!(
                classify_dns_error(&DnsError::Nameserver(rcode)),
                AttemptClassification::ResolverFailure
            );
        }
        assert_eq!(
            classify_dns_error(&DnsError::ProtocolData(ProtocolError::FormatError)),
            AttemptClassification::ResolverFailure
        );
        assert_eq!(
            classify_dns_error(&DnsError::ProtocolData(ProtocolError::NotAResponse)),
            AttemptClassification::ResolverFailure
        );
        assert_eq!(
            classify_dns_error(&DnsError::Timeout(addr)),
            AttemptClassification::ResolverFailure
        );
        assert_eq!(
            classify_dns_error(&DnsError::Network {
                context: "send".to_string(),
                source: std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset"),
            }),
            AttemptClassification::ResolverFailure
        );

        assert_eq!(
            classify_dns_error(&DnsError::InvalidData("id mismatch".to_string())),
            AttemptClassification::NonResolverError
        );
        assert_eq!(
            classify_dns_error(&DnsError::Internal("closed".to_string())),
            AttemptClassification::NonResolverError
        );
    }
}
