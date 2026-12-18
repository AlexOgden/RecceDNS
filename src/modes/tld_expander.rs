use std::{
    cmp::{Reverse, max},
    collections::HashSet,
    fmt::Write as _,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use colored::Colorize;
use indicatif::ProgressBar;
use tokio::{
    sync::{Mutex, mpsc},
    task::JoinSet,
};

use crate::{
    dns::{
        async_resolver::AsyncResolver,
        error::DnsError,
        protocol::{QueryType, ResourceRecord},
        resolver_selector::ResolverPool,
    },
    io::{
        cli::{self, CommandArgs},
        interrupt::{self, InterruptHandle},
        json::RecceOutput,
        logger,
        validation::is_valid_domain_label,
        wordlist,
    },
    log_error, log_info, log_success, log_warn,
    modes::shared_state::{
        LookupContext, QueryPlan, print_query_error, print_query_result, recv_batch,
        resolve_effective_query_types,
    },
    network::http,
};

const IANA_TLD_URL: &str = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt";
const DEFAULT_QUERY_TYPES: &[QueryType] = &[QueryType::A, QueryType::AAAA];

type TldResult = Result<(String, SocketAddr, Vec<ResourceRecord>), (String, SocketAddr, DnsError)>;

#[derive(Clone)]
struct TldContext {
    lookup: LookupContext,
    base_domain: String,
}

pub async fn expand_tlds(cmd_args: &CommandArgs, dns_resolver_list: &[SocketAddr]) -> Result<()> {
    anyhow::ensure!(!dns_resolver_list.is_empty(), "No DNS resolvers available");

    let interrupted = interrupt::initialize_interrupt_handler();
    let tld_list_vec = get_tld_list(cmd_args, &interrupted).await?;
    let target_base_domain = strip_tld(&cmd_args.target, &tld_list_vec);

    let mut results_output = cmd_args
        .json
        .as_ref()
        .map(|_| RecceOutput::new(cmd_args.target.clone()));

    let num_threads = cmd_args
        .threads
        .unwrap_or_else(|| {
            let cpus = crate::cpu::count();
            if cpus > 6 {
                6
            } else {
                max(cpus.saturating_sub(1), 1)
            }
        })
        .clamp(1, cli::MAX_THREADS);

    if !cmd_args.quiet {
        let clean_domain = logger::sanitize_terminal(&target_base_domain);
        log_info!(format!(
            "Starting TLD expansion for {} with {} threads",
            clean_domain.as_ref().cyan().italic(),
            num_threads.to_string().bold()
        ));
    }

    let total_tlds = tld_list_vec.len() as u64;
    let progress_bar = (!cmd_args.quiet).then(|| {
        let pb = cli::setup_progress_bar(total_tlds);
        pb.set_message("Performing TLD expansion search...");
        pb
    });

    let start_time = Instant::now();
    let pool = AsyncResolver::new(None).await?;
    let query_types = resolve_effective_query_types(&cmd_args.query_types, DEFAULT_QUERY_TYPES);
    let shared_context = build_tld_context(
        &pool,
        cmd_args,
        dns_resolver_list,
        &query_types,
        target_base_domain.clone(),
    );

    let slot_limit = num_threads.saturating_mul(32).clamp(1, 4096);
    let (rx, mut workers) =
        spawn_tld_workers(tld_list_vec, &shared_context, slot_limit, &interrupted);

    let found_count = collect_tld_results(
        rx,
        cmd_args,
        &target_base_domain,
        total_tlds,
        progress_bar.as_ref(),
        &interrupted,
        &mut results_output,
    )
    .await;

    workers.abort_all();
    while workers.join_next().await.is_some() {}

    if let Some(pb) = progress_bar {
        pb.finish_and_clear();
    }
    pool.shutdown();

    if !cmd_args.quiet {
        let clean_domain = logger::sanitize_terminal(&target_base_domain);
        log_info!(
            format!(
                "Done! Found {} valid TLDs for {} in {:.2?}",
                found_count.to_string().bold(),
                clean_domain.as_ref().cyan().italic(),
                start_time.elapsed()
            ),
            true
        );
    }

    if let (Some(output), Some(file)) = (results_output, &cmd_args.json) {
        output.write_to_file_async(file, cmd_args.quiet).await?;
    }

    Ok(())
}

fn build_tld_context(
    pool: &AsyncResolver,
    cmd_args: &CommandArgs,
    dns_resolver_list: &[SocketAddr],
    query_types: &[QueryType],
    base_domain: String,
) -> Arc<TldContext> {
    let resolver_pool = Arc::new(ResolverPool::for_transport(
        dns_resolver_list.to_vec(),
        cmd_args.use_random,
        &cmd_args.transport_protocol,
    ));
    let lookup = LookupContext::new(
        pool.clone(),
        resolver_pool,
        cmd_args.transport_protocol.clone(),
        cmd_args.delay.clone(),
        QueryPlan::new(query_types),
        !cmd_args.no_recursion,
    )
    .with_retries(usize::from(!cmd_args.no_retry));

    Arc::new(TldContext {
        lookup,
        base_domain,
    })
}

fn spawn_tld_workers(
    tld_list: Vec<String>,
    shared_context: &Arc<TldContext>,
    slot_limit: usize,
    interrupted: &InterruptHandle,
) -> (mpsc::Receiver<TldResult>, JoinSet<()>) {
    const WORKER_BATCH_SIZE: usize = 8;

    let mut tasks = JoinSet::new();
    if tld_list.is_empty() {
        let (_tx, rx) = mpsc::channel(1);
        return (rx, tasks);
    }

    let pool_cap = shared_context.lookup.resolver_pool_capacity();
    let worker_count = slot_limit.min(pool_cap.max(1)).min(tld_list.len()).max(1);
    let buffer_size = tld_list.len().clamp(1, 1000);
    let (tx, rx) = mpsc::channel(buffer_size);
    let work_cap = worker_count.saturating_mul(2).clamp(16, 1024);
    let (work_tx, work_rx) = mpsc::channel(work_cap);

    let feeder_interrupted = interrupted.clone();
    tasks.spawn(async move {
        for tld in tld_list {
            if feeder_interrupted.is_interrupted() || work_tx.send(tld).await.is_err() {
                break;
            }
        }
    });

    let shared_rx = Arc::new(Mutex::new(work_rx));
    for _ in 0..worker_count {
        let work = Arc::clone(&shared_rx);
        let ctx = Arc::clone(shared_context);
        let task_tx = tx.clone();
        let worker_interrupted = interrupted.clone();

        tasks.spawn(async move {
            let mut fqdn_buf = String::with_capacity(ctx.base_domain.len() + 32);
            let mut batch = Vec::with_capacity(WORKER_BATCH_SIZE);

            while recv_batch(&work, &mut batch, WORKER_BATCH_SIZE).await {
                batch.reverse();
                while let Some(tld) = batch.pop() {
                    if worker_interrupted.is_interrupted() {
                        return;
                    }
                    let outcome = resolve_tld(ctx.as_ref(), tld, &mut fqdn_buf).await;
                    if task_tx.send(outcome).await.is_err() {
                        return;
                    }
                }
            }
        });
    }
    drop(tx);

    (rx, tasks)
}

fn format_tld_fqdn(base_domain: &str, tld: String) -> String {
    if base_domain.is_empty() {
        tld
    } else {
        format!("{base_domain}.{tld}")
    }
}

async fn collect_tld_results(
    mut rx: mpsc::Receiver<TldResult>,
    cmd_args: &CommandArgs,
    base_domain: &str,
    total_tlds: u64,
    progress_bar: Option<&ProgressBar>,
    interrupted: &InterruptHandle,
    results_output: &mut Option<RecceOutput>,
) -> usize {
    let mut found_count = 0usize;
    let mut error_count = 0usize;
    let mut processed: u64 = 0;
    let mut unrendered_count: u64 = 0;
    let mut last_pb_update = Instant::now();
    let mut cancel = interrupted.clone();

    loop {
        let received = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                if !cmd_args.quiet {
                    logger::clear_line();
                    log_warn!("Interrupted by user".to_string(), true);
                }
                break;
            }
            item = rx.recv() => match item {
                Some(v) => v,
                None => break,
            }
        };

        match received {
            Ok((tld, resolver, results)) => {
                found_count += 1;
                let fqdn = format_tld_fqdn(base_domain, tld);
                print_query_result(cmd_args, &fqdn, None, resolver, Some(&results));

                if let Some(output) = results_output.as_mut() {
                    output.add_result(fqdn, results);
                }
            }
            Err((tld, resolver, error)) => {
                let is_miss = matches!(
                    error,
                    DnsError::NoRecordsFound | DnsError::NonExistentDomain
                );
                if !is_miss {
                    error_count += 1;
                }
                if !cmd_args.quiet && !cmd_args.no_print_errors && (cmd_args.verbose || !is_miss) {
                    let fqdn = format_tld_fqdn(base_domain, tld);
                    print_query_error(cmd_args, &fqdn, None, resolver, &error, false);
                }
            }
        }

        processed += 1;
        unrendered_count += 1;

        if let Some(pb) = progress_bar
            && (last_pb_update.elapsed() >= Duration::from_millis(50) || unrendered_count >= 50)
        {
            cli::update_progress_bar_batch(
                pb,
                processed,
                total_tlds.max(processed),
                unrendered_count,
                Some(error_count),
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
            processed,
            total_tlds.max(processed),
            unrendered_count,
            Some(error_count),
            cmd_args.delay.as_ref(),
        );
    }

    found_count
}

async fn resolve_tld(ctx: &TldContext, tld: String, fqdn_buf: &mut String) -> TldResult {
    fqdn_buf.clear();
    if ctx.base_domain.is_empty() {
        fqdn_buf.push_str(&tld);
    } else {
        let _ = write!(fqdn_buf, "{}.{tld}", ctx.base_domain);
    }

    match ctx.lookup.execute_plan(fqdn_buf, None).await {
        Ok((resolver, records)) => Ok((tld, resolver, records)),
        Err(failure) => Err((tld, failure.resolver, failure.error)),
    }
}

fn strip_tld<T: AsRef<str>>(domain: &str, tld_list: impl IntoIterator<Item = T>) -> String {
    let normalized = domain.trim().trim_end_matches('.').replace(',', ".");
    let mut tlds: Vec<T> = tld_list.into_iter().collect();

    // Sort by normalized TLD length so "co.uk" always precedes "  .uk  ".
    tlds.sort_by_key(|t| Reverse(t.as_ref().trim().trim_start_matches('.').len()));

    for candidate in &tlds {
        let candidate = candidate.as_ref().trim().trim_start_matches('.');
        if candidate.is_empty() {
            continue;
        }

        if normalized.len() > candidate.len() {
            let split_idx = normalized.len() - candidate.len();
            if normalized.is_char_boundary(split_idx)
                && normalized.as_bytes()[split_idx - 1] == b'.'
                && normalized[split_idx..].eq_ignore_ascii_case(candidate)
            {
                return normalized[..split_idx - 1].to_string();
            }
        } else if normalized.eq_ignore_ascii_case(candidate) {
            // If the input domain *is* a TLD, return empty string
            return String::new();
        }
    }

    normalized
}

fn filter_custom_tld_lines(raw_lines: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::with_capacity(raw_lines.len());
    let mut cleaned = Vec::with_capacity(raw_lines.len());
    for line in raw_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let tld = trimmed
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !tld.is_empty() && tld.split('.').all(is_valid_domain_label) && seen.insert(tld.clone())
        {
            cleaned.push(tld);
        }
    }
    cleaned
}

async fn get_tld_list(
    cmd_args: &CommandArgs,
    interrupted: &InterruptHandle,
) -> Result<Vec<String>> {
    if let Some(wordlist_path) = &cmd_args.wordlist {
        let path = PathBuf::from(wordlist_path);
        let raw_lines = tokio::task::spawn_blocking(move || wordlist::read_raw_lines(&path))
            .await
            .map_err(|e| anyhow::anyhow!("Failed to read TLD wordlist task: {e}"))??;
        let tld_list = filter_custom_tld_lines(raw_lines);
        if !cmd_args.quiet {
            log_success!(format!("Using wordlist with {} TLDs", tld_list.len()));
        }
        Ok(tld_list)
    } else {
        let iana_list = retrieve_iana_tld_list(cmd_args, interrupted).await?;
        if !cmd_args.quiet {
            log_success!(format!(
                "Fetched IANA TLD list with {} TLDs",
                iana_list.len()
            ));
        }
        Ok(iana_list)
    }
}

async fn retrieve_iana_tld_list(
    cmd_args: &CommandArgs,
    interrupted: &InterruptHandle,
) -> Result<Vec<String>> {
    let spinner = (!cmd_args.quiet).then(|| {
        let s = cli::setup_basic_spinner();
        s.set_message("Fetching IANA TLD list...");
        s
    });

    let mut cancel = interrupted.clone();
    let max_attempts = 3;
    let tld_list = {
        let mut attempt = 1;
        loop {
            let fetch_result = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    if let Some(s) = &spinner {
                        s.finish_and_clear();
                    }
                    return Err(anyhow::anyhow!("Aborted by user"));
                }
                res = fetch_and_filter_tld_list() => res,
            };

            match fetch_result {
                Ok(list) => break list,
                Err(e) if attempt < max_attempts && !cmd_args.no_retry => {
                    if !cmd_args.quiet && !cmd_args.no_print_errors {
                        let err_text = e.to_string();
                        log_error!(format!(
                            "Attempt {attempt}/{max_attempts} failed: {}. Retrying...",
                            logger::sanitize_terminal(&err_text)
                        ));
                    }
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => {
                            if let Some(s) = &spinner {
                                s.finish_and_clear();
                            }
                            return Err(anyhow::anyhow!("Aborted by user"));
                        }
                        () = tokio::time::sleep(Duration::from_secs(2)) => {}
                    }
                    attempt += 1;
                }
                Err(e) => {
                    if let Some(s) = &spinner {
                        s.finish_and_clear();
                    }
                    return Err(e);
                }
            }
        }
    };
    if let Some(s) = spinner {
        s.finish_and_clear();
    }
    Ok(tld_list)
}

async fn fetch_and_filter_tld_list() -> Result<Vec<String>> {
    let body_bytes = http::get_bytes(IANA_TLD_URL)
        .await
        .context("Failed to fetch TLD list")?;

    let body = std::str::from_utf8(&body_bytes).context("TLD response was not valid UTF-8")?;

    let tld_list = body
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_ascii_lowercase)
        .collect();

    Ok(tld_list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::protocol::{DnsPacket, RData, ResultCode};
    use crate::io::packet_buffer::PacketBuffer;
    use clap::Parser;
    use std::net::Ipv4Addr;

    struct FileCleanup(PathBuf);
    impl Drop for FileCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn create_tld_set(tlds: &[&str]) -> HashSet<String> {
        tlds.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn test_resolve_effective_query_types_replaces_any_and_empty() {
        assert_eq!(
            resolve_effective_query_types(&[], DEFAULT_QUERY_TYPES),
            DEFAULT_QUERY_TYPES
        );
        assert_eq!(
            resolve_effective_query_types(&[QueryType::ANY], DEFAULT_QUERY_TYPES),
            DEFAULT_QUERY_TYPES
        );
        assert_eq!(
            resolve_effective_query_types(&[QueryType::A], DEFAULT_QUERY_TYPES),
            &[QueryType::A]
        );
        assert_eq!(
            resolve_effective_query_types(&[QueryType::MX, QueryType::TXT], DEFAULT_QUERY_TYPES),
            &[QueryType::MX, QueryType::TXT]
        );
    }

    #[test]
    fn test_strip_tld_simple() {
        let tlds = create_tld_set(&["com", "net"]);
        assert_eq!(strip_tld("example.com", &tlds), "example");
    }

    #[test]
    fn test_strip_tld_with_longer_tld_priority() {
        let tlds = create_tld_set(&["uk", "co.uk"]);
        assert_eq!(strip_tld("example.co.uk", &tlds), "example");
    }

    #[test]
    fn test_strip_tld_exact_match_returns_empty() {
        let tlds = create_tld_set(&["org"]);
        assert_eq!(strip_tld("org", &tlds), "");
    }

    #[test]
    fn test_strip_tld_no_match_returns_original() {
        let tlds = create_tld_set(&["com", "net"]);
        assert_eq!(strip_tld("example.org", &tlds), "example.org");
    }

    #[test]
    fn test_strip_tld_comma_replacement() {
        let tlds = create_tld_set(&["com"]);
        assert_eq!(strip_tld("example,com", &tlds), "example");
    }

    #[test]
    fn test_strip_tld_case_insensitive() {
        let tlds = create_tld_set(&["COM"]);
        assert_eq!(strip_tld("example.com", &tlds), "example");
    }

    #[test]
    fn test_strip_tld_input_is_tld_itself() {
        let tlds = create_tld_set(&["com", "net", "org"]);
        assert_eq!(strip_tld("com", &tlds), "");
    }

    #[test]
    fn test_strip_tld_input_is_longer_tld() {
        let tlds = create_tld_set(&["uk", "co.uk"]);
        assert_eq!(strip_tld("co.uk", &tlds), "");
    }

    #[test]
    fn test_strip_tld_preserves_partial_label_suffix() {
        let tlds = create_tld_set(&["com"]);
        assert_eq!(strip_tld("mycom", &tlds), "mycom");
    }

    #[test]
    fn test_strip_tld_trims_trailing_dot_and_filters_custom_wordlist() {
        let tlds = create_tld_set(&["com", "net"]);
        assert_eq!(strip_tld("example.com.", &tlds), "example");

        let filtered = filter_custom_tld_lines(vec![
            "# comment".to_string(),
            "  .COM  ".to_string(),
            "net".to_string(),
            "com".to_string(),
            String::new(),
        ]);
        assert_eq!(filtered, vec!["com", "net"]);
    }

    async fn spawn_mock_tld_dns() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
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
                let mut resp = DnsPacket::new();
                resp.header.id = req.header.id;
                resp.header.response = true;
                resp.questions = req.questions.clone();

                let is_any = req.questions.iter().any(|q| q.qtype == QueryType::ANY);
                let is_com_a = req
                    .questions
                    .iter()
                    .any(|q| q.name.eq_ignore_ascii_case("example.com") && q.qtype == QueryType::A);
                if is_any {
                    resp.header.rescode = ResultCode::REFUSED;
                } else if is_com_a {
                    resp.header.rescode = ResultCode::NOERROR;
                    resp.answers.push(ResourceRecord {
                        name: "example.com".to_string(),
                        class: 1,
                        ttl: 300,
                        data: RData::A(Ipv4Addr::new(93, 184, 216, 34)),
                    });
                } else {
                    resp.header.rescode = ResultCode::NXDOMAIN;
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
    async fn test_expand_tlds_wordlist_uses_default_query_types_and_writes_json() {
        let (addr, server_task) = spawn_mock_tld_dns().await;
        let tld_path =
            std::env::temp_dir().join(format!("reccedns_tlds_{}.txt", rand::random::<u64>()));
        let json_path =
            std::env::temp_dir().join(format!("reccedns_tlds_out_{}.json", rand::random::<u64>()));
        std::fs::write(&tld_path, "com\norg\n").unwrap();
        let _clean_tld = FileCleanup(tld_path.clone());
        let _clean_json = FileCleanup(json_path.clone());

        let addr_str = addr.to_string();
        let args = CommandArgs::try_parse_from([
            "reccedns",
            "-m",
            "t",
            "-t",
            "example.com",
            "-w",
            tld_path.to_str().unwrap(),
            "-d",
            &addr_str,
            "--no-dns-check",
            "--no-welcome",
            "--no-retry",
            "--quiet",
            "--json",
            json_path.to_str().unwrap(),
        ])
        .unwrap();

        let res = expand_tlds(&args, &[addr]).await;
        server_task.abort();
        assert!(res.is_ok(), "expand_tlds failed: {res:?}");

        let json = std::fs::read_to_string(&json_path).unwrap();
        assert!(json.contains("\"domain\": \"example.com\""));
        assert!(!json.contains("\"domain\": \"example.org\""));
    }

    #[tokio::test]
    async fn test_get_tld_list_preserves_leading_dots_and_strip_tld_trims_before_sort() {
        assert_eq!(strip_tld("example.co.uk", ["  .uk  ", "co.uk"]), "example");

        let tld_path =
            std::env::temp_dir().join(format!("reccedns_dot_tlds_{}.txt", rand::random::<u64>()));
        std::fs::write(
            &tld_path,
            "# comment\n.com\n.co.uk\n  .NET  \ninvalid..tld\n\n",
        )
        .unwrap();
        let _clean_tld = FileCleanup(tld_path.clone());

        let args = CommandArgs::try_parse_from([
            "reccedns",
            "-m",
            "t",
            "-t",
            "example.com",
            "-w",
            tld_path.to_str().unwrap(),
            "--quiet",
            "--json",
            "out.json",
        ])
        .unwrap();
        let (_tx, interrupted) = InterruptHandle::triggered(false);
        let tlds = get_tld_list(&args, &interrupted).await.unwrap();
        assert_eq!(tlds, vec!["com", "co.uk", "net"]);
    }

    #[tokio::test]
    async fn test_expand_tlds_rejects_empty_resolvers() {
        let args =
            CommandArgs::try_parse_from(["reccedns", "-m", "t", "-t", "example.com"]).unwrap();
        let err = expand_tlds(&args, &[]).await.unwrap_err();
        assert!(err.to_string().contains("No DNS resolvers available"));
    }
}
