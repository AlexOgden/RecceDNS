use std::{
    collections::HashSet,
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow};
use colored::Colorize;
use indicatif::ProgressBar;
use rand::RngExt;
use tokio::sync::{Semaphore, mpsc};

use crate::{
    dns::{
        async_resolver::AsyncResolver,
        error::DnsError,
        protocol::{QueryType, RData, ResourceRecord},
        resolver_selector::ResolverPool,
    },
    io::{
        cli::{self, CommandArgs},
        interrupt,
        json::RecceOutput,
        logger, wordlist,
    },
    log_info, log_question, log_warn,
    modes::shared_state::{LookupContext, QueryPlan, print_query_error, print_query_result},
    timing::delay::Delay,
};

type SubdomainResult =
    Result<(String, SocketAddr, HashSet<ResourceRecord>), (String, SocketAddr, DnsError)>;

#[derive(Clone)]
struct SubdomainContext {
    lookup: LookupContext,
    target: String,
    wildcard_records: Option<HashSet<RData>>,
}

const DEFAULT_QUERY_TYPES: &[QueryType] = &[QueryType::A, QueryType::AAAA];
const MAX_MUTATION_ROUNDS: usize = 3;
const MAX_FQDN_LEN: usize = 253;

pub async fn enumerate_subdomains(
    cmd_args: &CommandArgs,
    dns_resolver_list: &[SocketAddr],
) -> Result<()> {
    let interrupted = interrupt::initialize_interrupt_handler()?;
    let wildcard_records = handle_wildcard_prompt(cmd_args, dns_resolver_list).await?;

    let query_types: &[QueryType] = match cmd_args.query_types.as_slice() {
        [] | [QueryType::ANY] => DEFAULT_QUERY_TYPES,
        qt => qt,
    };

    let mut results_output = cmd_args
        .json
        .as_ref()
        .map(|_| RecceOutput::new(cmd_args.target.clone()));
    let mutator = build_mutator(cmd_args)?;
    let wordlist_path = cmd_args
        .wordlist
        .as_ref()
        .ok_or_else(|| anyhow!("Wordlist path is required for subdomain enumeration"))?;
    let num_threads = cmd_args
        .threads
        .unwrap_or_else(|| crate::cpu::count().saturating_sub(1).max(1));

    if !cmd_args.quiet {
        log_startup_banners(query_types, num_threads);
    }

    let mut total_subdomains = count_wordlist_lines(wordlist_path.clone()).await;
    let progress_bar = (!cmd_args.quiet).then(|| cli::setup_progress_bar(total_subdomains));

    let start_time = Instant::now();
    let slot_limit = num_threads.saturating_mul(64).clamp(num_threads, 4096);
    let buffer_size = slot_limit.saturating_mul(2).clamp(100, 4096);

    let pool = AsyncResolver::new(None).await?;
    let shared_context = build_subdomain_context(
        &pool,
        cmd_args,
        dns_resolver_list,
        query_types,
        wildcard_records,
    );

    let config = WorkerRunConfig {
        shared_context: shared_context.clone(),
        slot_limit,
        buffer_size,
        cmd_args,
        interrupted: &interrupted,
        progress_bar: progress_bar.as_ref(),
    };

    let mut found_count = 0;
    let mut failed_subdomains: Vec<String> = Vec::new();
    let mut processed_count: u64 = 0;

    let mut state = WorkerRunState {
        total_subdomains: &mut total_subdomains,
        processed_count: &mut processed_count,
        found_count: &mut found_count,
        failed_subdomains: &mut failed_subdomains,
        results_output: &mut results_output,
    };

    let work_rx =
        spawn_wordlist_feeder(wordlist_path, &cmd_args.target, slot_limit, &interrupted).await?;
    let discovered = run_worker_pool(work_rx, &config, &mut state).await;

    let mutations_generated = if let Some(mutator_ref) = &mutator {
        run_mutation_phase(mutator_ref, discovered, &config, &mut state).await
    } else {
        0
    };

    if let Some(pb) = &progress_bar {
        pb.finish_and_clear();
    }
    pool.shutdown();

    let retry_queries = maybe_retry_failed_subdomains(
        cmd_args,
        dns_resolver_list,
        shared_context.as_ref(),
        failed_subdomains,
        &interrupted,
        &mut found_count,
        &mut results_output,
    )
    .await?;

    if !cmd_args.quiet {
        let total_queries = shared_context.lookup.total_queries() + retry_queries;
        let message = format_summary_message(
            cmd_args.no_query_stats,
            found_count,
            start_time.elapsed(),
            processed_count,
            mutations_generated,
            total_queries,
        );
        log_info!(message, true);
    }

    if let (Some(output), Some(file)) = (results_output, &cmd_args.json) {
        output.write_to_file_async(file, cmd_args.quiet).await?;
    }

    Ok(())
}

fn log_startup_banners(query_types: &[QueryType], num_threads: usize) {
    log_info!(format!(
        "Using query types: {}",
        query_types
            .iter()
            .map(|t| format!("{t:?}"))
            .collect::<Vec<String>>()
            .join(", ")
            .bold()
    ));
    log_info!(format!(
        "Starting subdomain enumeration with {} threads",
        num_threads.to_string().bold()
    ));
}

async fn maybe_retry_failed_subdomains(
    cmd_args: &CommandArgs,
    dns_resolver_list: &[SocketAddr],
    base_ctx: &SubdomainContext,
    failed_subdomains: Vec<String>,
    interrupted: &Arc<AtomicBool>,
    found_count: &mut usize,
    results_output: &mut Option<RecceOutput>,
) -> Result<u64> {
    if failed_subdomains.is_empty() || cmd_args.no_retry {
        return Ok(0);
    }

    interrupted.store(false, Ordering::SeqCst);
    let (success_retries, retry_query_count) = process_failed_subdomains(
        cmd_args,
        dns_resolver_list,
        base_ctx,
        failed_subdomains,
        interrupted,
        results_output,
    )
    .await?;
    *found_count += success_retries;
    Ok(retry_query_count)
}

fn build_mutator(
    cmd_args: &CommandArgs,
) -> Result<Option<Arc<crate::modes::mutator::MutationEngine>>> {
    if cmd_args.mutate || cmd_args.mutate_rules.is_some() || cmd_args.mutate_words.is_some() {
        let engine = crate::modes::mutator::MutationEngine::new(
            cmd_args.mutate_rules.as_ref(),
            cmd_args.mutate_words.as_ref(),
        )?;
        if !cmd_args.quiet {
            log_info!(format!("Mutation engine {}", "enabled".bold()));
        }
        Ok(Some(Arc::new(engine)))
    } else {
        Ok(None)
    }
}

fn build_subdomain_context(
    pool: &AsyncResolver,
    cmd_args: &CommandArgs,
    dns_resolver_list: &[SocketAddr],
    query_types: &[QueryType],
    wildcard_records: Option<HashSet<RData>>,
) -> Arc<SubdomainContext> {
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

    Arc::new(SubdomainContext {
        lookup,
        target: cmd_args.target.clone(),
        wildcard_records,
    })
}

async fn count_wordlist_lines(path: String) -> u64 {
    tokio::task::spawn_blocking(move || wordlist::count_lines(&path).unwrap_or(0))
        .await
        .unwrap_or(0)
}

async fn spawn_wordlist_feeder(
    wordlist_path: &str,
    target: &str,
    slot_limit: usize,
    interrupted: &Arc<AtomicBool>,
) -> Result<mpsc::Receiver<String>> {
    let path = PathBuf::from(wordlist_path);
    let stream = tokio::task::spawn_blocking(move || wordlist::stream_subdomain_list(&path))
        .await
        .map_err(|e| anyhow!("Failed to open wordlist task: {e}"))??;

    let (work_tx, work_rx) = mpsc::channel(slot_limit);
    let feeder_interrupted = Arc::clone(interrupted);
    let target_len = target.len();

    tokio::task::spawn_blocking(move || {
        for line_res in stream {
            if feeder_interrupted.load(Ordering::SeqCst) {
                break;
            }
            let Ok(subdomain) = line_res else {
                continue;
            };
            if !is_valid_subdomain_candidate(&subdomain, target_len) {
                continue;
            }
            if work_tx.blocking_send(subdomain).is_err() {
                break;
            }
        }
    });

    Ok(work_rx)
}

fn is_valid_subdomain_candidate(subdomain: &str, target_len: usize) -> bool {
    if subdomain.is_empty() {
        return false;
    }
    if subdomain.len().saturating_add(1).saturating_add(target_len) > MAX_FQDN_LEN {
        return false;
    }
    subdomain
        .split('.')
        .all(|label| !label.is_empty() && label.len() <= 63)
}

async fn run_mutation_phase(
    mutator: &crate::modes::mutator::MutationEngine,
    mut discovered: Vec<String>,
    config: &WorkerRunConfig<'_>,
    state: &mut WorkerRunState<'_>,
) -> u64 {
    let mut mutations_generated = 0u64;
    let mut seen_mutations: HashSet<String> = discovered.iter().cloned().collect();
    let target_len = config.cmd_args.target.len();

    for _round in 0..MAX_MUTATION_ROUNDS {
        if discovered.is_empty() || config.interrupted.load(Ordering::SeqCst) {
            break;
        }

        let mutations =
            collect_mutation_candidates(mutator, &discovered, &mut seen_mutations, target_len);
        if mutations.is_empty() {
            break;
        }

        let mutation_count = mutations.len() as u64;
        *state.total_subdomains += mutation_count;
        mutations_generated += mutation_count;
        if let Some(pb) = config.progress_bar {
            pb.set_length(*state.total_subdomains);
        }

        let (mut_work_tx, mut_work_rx) = mpsc::channel(config.slot_limit);
        let mut_interrupted = Arc::clone(config.interrupted);
        tokio::spawn(async move {
            for mutated in mutations {
                if mut_interrupted.load(Ordering::SeqCst) {
                    break;
                }
                if mut_work_tx.send(mutated).await.is_err() {
                    break;
                }
            }
        });

        discovered = run_worker_pool(mut_work_rx, config, state).await;
    }

    mutations_generated
}

fn collect_mutation_candidates(
    mutator: &crate::modes::mutator::MutationEngine,
    discovered: &[String],
    seen: &mut HashSet<String>,
    target_len: usize,
) -> Vec<String> {
    let mut mutations = Vec::new();
    for sub in discovered {
        for mutated in mutator.mutate(sub) {
            if is_valid_subdomain_candidate(&mutated, target_len) && seen.insert(mutated.clone()) {
                mutations.push(mutated);
            }
        }
    }
    mutations
}

fn format_summary_message(
    no_query_stats: bool,
    found_count: usize,
    elapsed_time: Duration,
    processed_count: u64,
    mutations_generated: u64,
    total_queries: u64,
) -> String {
    if no_query_stats {
        format!(
            "Done! Found {} subdomains in {:.2?}",
            found_count.to_string().bold(),
            elapsed_time,
        )
    } else if mutations_generated > 0 {
        format!(
            "Done! Found {} subdomains in {:.2?} | Tested {} subdomains ({} mutations) | Executed {} queries",
            found_count.to_string().bold(),
            elapsed_time,
            processed_count.to_string().bold(),
            mutations_generated.to_string().bold(),
            total_queries.to_string().bold()
        )
    } else {
        format!(
            "Done! Found {} subdomains in {:.2?} | Tested {} subdomains | Executed {} queries",
            found_count.to_string().bold(),
            elapsed_time,
            processed_count.to_string().bold(),
            total_queries.to_string().bold()
        )
    }
}

struct WorkerRunConfig<'a> {
    shared_context: Arc<SubdomainContext>,
    slot_limit: usize,
    buffer_size: usize,
    cmd_args: &'a CommandArgs,
    interrupted: &'a Arc<AtomicBool>,
    progress_bar: Option<&'a ProgressBar>,
}

struct WorkerRunState<'a> {
    total_subdomains: &'a mut u64,
    processed_count: &'a mut u64,
    found_count: &'a mut usize,
    failed_subdomains: &'a mut Vec<String>,
    results_output: &'a mut Option<RecceOutput>,
}

async fn run_worker_pool(
    mut work_rx: mpsc::Receiver<String>,
    config: &WorkerRunConfig<'_>,
    state: &mut WorkerRunState<'_>,
) -> Vec<String> {
    let (result_tx, mut result_rx) = mpsc::channel(config.buffer_size);
    let semaphore = Arc::new(Semaphore::new(config.slot_limit));
    let feeder_ctx = config.shared_context.clone();
    let feeder_interrupted = Arc::clone(config.interrupted);

    tokio::spawn(async move {
        while let Some(subdomain) = work_rx.recv().await {
            if feeder_interrupted.load(Ordering::SeqCst) {
                break;
            }
            let Ok(permit) = semaphore.clone().acquire_owned().await else {
                break;
            };
            let ctx = feeder_ctx.clone();
            let task_tx = result_tx.clone();
            tokio::spawn(async move {
                let outcome = resolve_subdomain(ctx.as_ref(), &subdomain).await;
                let _ = task_tx.send(outcome).await;
                drop(permit);
            });
        }
    });

    collect_worker_outcomes(&mut result_rx, config, state).await
}

async fn collect_worker_outcomes(
    result_rx: &mut mpsc::Receiver<SubdomainResult>,
    config: &WorkerRunConfig<'_>,
    state: &mut WorkerRunState<'_>,
) -> Vec<String> {
    let mut discovered = Vec::new();
    let mut last_pb_update = Instant::now();
    let mut unrendered_count: u64 = 0;

    while let Some(received) = result_rx.recv().await {
        if config.interrupted.load(Ordering::SeqCst) {
            if !config.cmd_args.quiet {
                logger::clear_line();
                log_warn!("Interrupted by user");
            }
            break;
        }

        match received {
            Ok((subdomain, resolver, results)) => {
                *state.found_count += 1;
                print_query_result(
                    config.cmd_args,
                    &subdomain,
                    Some(&config.cmd_args.target),
                    resolver,
                    Some(&results),
                );

                if let Some(output) = state.results_output.as_mut() {
                    let records: Vec<ResourceRecord> = results.into_iter().collect();
                    output.add_result(format!("{subdomain}.{}", config.cmd_args.target), records);
                }

                discovered.push(subdomain);
            }
            Err((subdomain, resolver, error)) => {
                print_query_error(
                    config.cmd_args,
                    &subdomain,
                    Some(&config.cmd_args.target),
                    resolver,
                    &error,
                    false,
                );
                match error {
                    DnsError::NoRecordsFound | DnsError::NonExistentDomain => {}
                    _ => state.failed_subdomains.push(subdomain),
                }
            }
        }

        *state.processed_count += 1;
        unrendered_count += 1;

        if let Some(pb) = config.progress_bar
            && (last_pb_update.elapsed() >= Duration::from_millis(50) || unrendered_count >= 100)
        {
            cli::update_progress_bar_batch(
                pb,
                *state.processed_count,
                (*state.total_subdomains).max(*state.processed_count),
                unrendered_count,
                Some(state.failed_subdomains.len()),
                config.cmd_args.delay.as_ref(),
            );
            unrendered_count = 0;
            last_pb_update = Instant::now();
        }
    }

    if let Some(pb) = config.progress_bar
        && unrendered_count > 0
    {
        cli::update_progress_bar_batch(
            pb,
            *state.processed_count,
            (*state.total_subdomains).max(*state.processed_count),
            unrendered_count,
            Some(state.failed_subdomains.len()),
            config.cmd_args.delay.as_ref(),
        );
    }

    discovered
}

async fn resolve_subdomain(ctx: &SubdomainContext, subdomain: &str) -> SubdomainResult {
    let fqdn = format!("{subdomain}.{}", ctx.target);
    match ctx
        .lookup
        .execute_plan(&fqdn, ctx.wildcard_records.as_ref())
        .await
    {
        Ok((resolver, records)) => Ok((subdomain.to_string(), resolver, records)),
        Err(failure) => Err((subdomain.to_string(), failure.resolver, failure.error)),
    }
}

async fn process_failed_subdomains(
    cmd_args: &CommandArgs,
    dns_resolvers: &[SocketAddr],
    base_ctx: &SubdomainContext,
    failed_subdomains: Vec<String>,
    interrupt: &Arc<AtomicBool>,
    results_output: &mut Option<RecceOutput>,
) -> Result<(usize, u64)> {
    if !cmd_args.quiet {
        log_info!(
            format!(
                "Retrying {} failed subdomains",
                failed_subdomains.len().to_string().bold(),
            ),
            true
        );
    }

    let retry_pool = AsyncResolver::new(None).await?;
    let retry_delay = Delay::adaptive(75, 750);
    let retry_resolver_pool = Arc::new(ResolverPool::for_transport(
        dns_resolvers.to_vec(),
        cmd_args.use_random,
        &cmd_args.transport_protocol,
    ));

    let retry_lookup = LookupContext::new(
        retry_pool.clone(),
        retry_resolver_pool,
        cmd_args.transport_protocol.clone(),
        Some(retry_delay),
        base_ctx.lookup.query_plan.clone(),
        !cmd_args.no_recursion,
    )
    .with_retries(0);
    let retry_context = Arc::new(SubdomainContext {
        lookup: retry_lookup,
        target: base_ctx.target.clone(),
        wildcard_records: base_ctx.wildcard_records.clone(),
    });

    let num_threads = cmd_args
        .threads
        .unwrap_or_else(|| crate::cpu::count().saturating_sub(1).max(1));
    let retry_concurrency = (num_threads * 4).clamp(4, 64);
    let retry_semaphore = Arc::new(Semaphore::new(retry_concurrency));
    let (retry_tx, mut retry_rx) = mpsc::channel(retry_concurrency * 2);

    let feeder_interrupted = Arc::clone(interrupt);
    let feeder_ctx = retry_context.clone();
    tokio::spawn(async move {
        for subdomain in failed_subdomains {
            if feeder_interrupted.load(Ordering::SeqCst) {
                break;
            }
            let Ok(permit) = retry_semaphore.clone().acquire_owned().await else {
                break;
            };
            let ctx = feeder_ctx.clone();
            let task_tx = retry_tx.clone();
            tokio::spawn(async move {
                let outcome = resolve_subdomain(ctx.as_ref(), &subdomain).await;
                let _ = task_tx.send(outcome).await;
                drop(permit);
            });
        }
    });

    let mut found_count = 0;
    while let Some(result) = retry_rx.recv().await {
        if interrupt.load(Ordering::SeqCst) {
            break;
        }

        match result {
            Ok((name, resolver, results)) => {
                print_query_result(
                    cmd_args,
                    &name,
                    Some(&cmd_args.target),
                    resolver,
                    Some(&results),
                );
                if let Some(output) = results_output.as_mut() {
                    let records: Vec<ResourceRecord> = results.into_iter().collect();
                    output.add_result(format!("{name}.{}", cmd_args.target), records);
                }
                found_count += 1;
            }
            Err((name, resolver, error)) => {
                print_query_error(
                    cmd_args,
                    &name,
                    Some(&cmd_args.target),
                    resolver,
                    &error,
                    true,
                );
            }
        }
    }

    let total_queries = retry_context.lookup.total_queries();
    retry_pool.shutdown();

    Ok((found_count, total_queries))
}

async fn handle_wildcard_prompt(
    args: &CommandArgs,
    resolvers: &[SocketAddr],
) -> Result<Option<HashSet<RData>>> {
    let wildcard = check_wildcard_domain(args, resolvers).await?;
    if wildcard.is_some() {
        log_warn!("Warning: Wildcard domain detected. Results may include false positives!");
        log_question!("Do you want to continue? (y/n): ");

        let _ = io::Write::flush(&mut io::stdout());

        let input = tokio::task::spawn_blocking(|| {
            let mut input = String::new();
            io::stdin().read_line(&mut input).map(|_| input)
        })
        .await
        .map_err(|e| anyhow!("Failed to spawn blocking stdin task: {e}"))?
        .map_err(|e| anyhow!("Failed to read stdin: {e}"))?;

        if !matches!(input.trim().to_lowercase().as_str(), "y") {
            return Err(anyhow!("Aborted by user"));
        }
    }
    Ok(wildcard)
}

fn next_wildcard_probe(target: &str) -> (String, QueryType) {
    let mut rng = rand::rng();
    let random_subdomain: String = (0..8).map(|_| rng.random_range('a'..='z')).collect();
    let fqdn = format!("{random_subdomain}.{target}");
    let query_type = DEFAULT_QUERY_TYPES[rng.random_range(0..DEFAULT_QUERY_TYPES.len())];
    (fqdn, query_type)
}

async fn check_wildcard_domain(
    args: &CommandArgs,
    dns_resolvers: &[SocketAddr],
) -> Result<Option<HashSet<RData>>> {
    const ATTEMPTS: u8 = 3;

    let resolver = *dns_resolvers
        .first()
        .ok_or_else(|| anyhow!("No DNS resolvers available"))?;
    let resolver_pool = AsyncResolver::new(Some(1)).await?;

    let mut successful_resolutions = 0;
    let mut collected_records = HashSet::new();

    for _ in 0..ATTEMPTS {
        let (fqdn, query_type) = next_wildcard_probe(&args.target);

        if let Ok(response) = resolver_pool
            .resolve(resolver, &fqdn, &query_type, &args.transport_protocol, true)
            .await
        {
            successful_resolutions += 1;
            for answer in response.answers {
                collected_records.insert(answer.data);
            }
        }

        if successful_resolutions >= 2 {
            break;
        }
    }

    resolver_pool.shutdown();

    if successful_resolutions >= 2 {
        Ok(Some(collected_records))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::protocol::{DnsPacket, QueryType, RData, ResourceRecord, ResultCode};
    use crate::io::packet_buffer::PacketBuffer;
    use clap::Parser;
    use std::io::Write;
    use std::net::Ipv4Addr;

    struct FileCleanup(PathBuf);
    impl Drop for FileCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    async fn spawn_mock_dns_server<F>(responder: F) -> (SocketAddr, tokio::task::JoinHandle<()>)
    where
        F: Fn(&DnsPacket) -> (ResultCode, Vec<ResourceRecord>) + Send + Sync + 'static,
    {
        let mock_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();

        let task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, src)) = mock_socket.recv_from(&mut buf).await {
                let Ok(mut req_pb) = PacketBuffer::from_slice(&buf[..len]) else {
                    continue;
                };
                let Ok(req) = DnsPacket::from_buffer(&mut req_pb) else {
                    continue;
                };
                let (rescode, answers) = responder(&req);
                let mut response = DnsPacket::new();
                response.header.id = req.header.id;
                response.header.response = true;
                response.header.rescode = rescode;
                response.questions = req.questions;
                response.answers = answers;

                let mut pb = PacketBuffer::new();
                if response.write(&mut pb).is_ok() {
                    let _ = mock_socket.send_to(pb.get_buffer_to_pos(), src).await;
                }
            }
        });

        (mock_addr, task)
    }

    fn make_subdomain_args(
        wordlist: &std::path::Path,
        resolver: SocketAddr,
        extra: &[&str],
    ) -> CommandArgs {
        let addr_str = resolver.to_string();
        let mut argv = vec![
            "reccedns",
            "-m",
            "s",
            "-t",
            "example.com",
            "-w",
            wordlist.to_str().unwrap(),
            "-d",
            &addr_str,
            "--no-dns-check",
            "--no-welcome",
            "--quiet",
        ];
        argv.extend_from_slice(extra);
        CommandArgs::try_parse_from(argv).unwrap()
    }

    #[test]
    fn test_enumerate_subdomains_future_is_send() {
        fn assert_send<F: Future + Send>(_future: F) {}
        let path = std::env::temp_dir().join("reccedns_send_check.txt");
        let addr: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let args = make_subdomain_args(&path, addr, &["--no-retry"]);
        let resolvers = [addr];
        assert_send(enumerate_subdomains(&args, &resolvers));
    }

    #[test]
    fn test_is_valid_subdomain_candidate_bounds() {
        assert!(!is_valid_subdomain_candidate("", "example.com".len()));
        assert!(is_valid_subdomain_candidate("www", "example.com".len()));

        let too_long = format!(
            "{}.{}.{}.{}",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(62)
        );
        assert!(!is_valid_subdomain_candidate(
            &too_long,
            "example.com".len()
        ));

        let oversized_label = "a".repeat(64);
        assert!(!is_valid_subdomain_candidate(
            &oversized_label,
            "example.com".len()
        ));
    }

    #[tokio::test]
    async fn test_enumerate_subdomains_empty_wordlist_finishes_immediately() {
        let (mock_addr, server_task) =
            spawn_mock_dns_server(|_| (ResultCode::NXDOMAIN, vec![])).await;
        let empty_path =
            std::env::temp_dir().join(format!("reccedns_empty_{}.txt", rand::random::<u64>()));
        std::fs::File::create(&empty_path).unwrap();
        let _cleanup = FileCleanup(empty_path.clone());

        let cmd_args = make_subdomain_args(&empty_path, mock_addr, &["--no-retry"]);
        let start = Instant::now();
        let result = enumerate_subdomains(&cmd_args, &[mock_addr]).await;
        let elapsed = start.elapsed();

        server_task.abort();
        assert!(result.is_ok(), "enumerate_subdomains failed: {result:?}");
        assert!(
            elapsed < Duration::from_millis(100),
            "enumerate_subdomains took too long ({elapsed:?}), expected < 100ms"
        );
    }

    #[tokio::test]
    async fn test_enumerate_subdomains_empty_wordlist_with_mutator_finishes_immediately() {
        let (mock_addr, server_task) =
            spawn_mock_dns_server(|_| (ResultCode::NXDOMAIN, vec![])).await;
        let empty_path =
            std::env::temp_dir().join(format!("reccedns_empty_mut_{}.txt", rand::random::<u64>()));
        std::fs::File::create(&empty_path).unwrap();
        let _cleanup = FileCleanup(empty_path.clone());

        let cmd_args = make_subdomain_args(&empty_path, mock_addr, &["--mutate", "--no-retry"]);
        let start = Instant::now();
        let result = enumerate_subdomains(&cmd_args, &[mock_addr]).await;
        let elapsed = start.elapsed();

        server_task.abort();
        assert!(
            result.is_ok(),
            "enumerate_subdomains failed with mutate: {result:?}"
        );
        assert!(
            elapsed < Duration::from_millis(100),
            "enumerate_subdomains with mutate took too long ({elapsed:?}), expected < 100ms"
        );
    }

    #[tokio::test]
    async fn test_enumerate_subdomains_blank_lines_wordlist_finishes_immediately() {
        let (mock_addr, server_task) =
            spawn_mock_dns_server(|_| (ResultCode::NXDOMAIN, vec![])).await;
        let blank_path =
            std::env::temp_dir().join(format!("reccedns_blank_{}.txt", rand::random::<u64>()));
        {
            let mut f = std::fs::File::create(&blank_path).unwrap();
            f.write_all(b"\r\n\n   \n\t\r\n").unwrap();
        }
        let _cleanup = FileCleanup(blank_path.clone());

        let cmd_args = make_subdomain_args(&blank_path, mock_addr, &["--no-retry"]);
        let start = Instant::now();
        let result = enumerate_subdomains(&cmd_args, &[mock_addr]).await;
        let elapsed = start.elapsed();

        server_task.abort();
        assert!(result.is_ok(), "enumerate_subdomains failed: {result:?}");
        assert!(
            elapsed < Duration::from_millis(100),
            "enumerate_subdomains took too long ({elapsed:?}), expected < 100ms"
        );
    }

    #[tokio::test]
    async fn test_enumerate_subdomains_resolves_and_finds_subdomain() {
        let (mock_addr, server_task) = spawn_mock_dns_server(|req| {
            let is_www = req
                .questions
                .iter()
                .any(|q| q.name.eq_ignore_ascii_case("www.example.com") && q.qtype == QueryType::A);
            if is_www {
                (
                    ResultCode::NOERROR,
                    vec![ResourceRecord {
                        name: "www.example.com".to_string(),
                        class: 1,
                        ttl: 300,
                        data: RData::A(Ipv4Addr::new(93, 184, 216, 34)),
                    }],
                )
            } else {
                (ResultCode::NXDOMAIN, vec![])
            }
        })
        .await;

        let test_path =
            std::env::temp_dir().join(format!("reccedns_test_find_{}.txt", rand::random::<u64>()));
        {
            let mut f = std::fs::File::create(&test_path).unwrap();
            f.write_all(b"www\nnonexistent\n").unwrap();
        }
        let _cleanup = FileCleanup(test_path.clone());

        let cmd_args = make_subdomain_args(&test_path, mock_addr, &["--no-retry"]);
        let start = Instant::now();
        let result = enumerate_subdomains(&cmd_args, &[mock_addr]).await;
        let elapsed = start.elapsed();

        server_task.abort();
        assert!(result.is_ok(), "enumerate_subdomains failed: {result:?}");
        assert!(
            elapsed < Duration::from_millis(500),
            "enumerate_subdomains took too long ({elapsed:?})"
        );
    }

    #[tokio::test]
    async fn test_process_failed_subdomains_saves_retry_hits_to_json() {
        let (mock_addr, server_task) = spawn_mock_dns_server(|req| {
            let is_retry_hit = req.questions.iter().any(|q| {
                q.name.eq_ignore_ascii_case("retry.example.com") && q.qtype == QueryType::A
            });
            if is_retry_hit {
                (
                    ResultCode::NOERROR,
                    vec![ResourceRecord {
                        name: "retry.example.com".to_string(),
                        class: 1,
                        ttl: 60,
                        data: RData::A(Ipv4Addr::new(10, 20, 30, 40)),
                    }],
                )
            } else {
                (ResultCode::NXDOMAIN, vec![])
            }
        })
        .await;

        let dummy_wl =
            std::env::temp_dir().join(format!("reccedns_retry_wl_{}.txt", rand::random::<u64>()));
        std::fs::File::create(&dummy_wl).unwrap();
        let _cleanup = FileCleanup(dummy_wl.clone());

        let cmd_args = make_subdomain_args(&dummy_wl, mock_addr, &[]);
        let pool = AsyncResolver::new(Some(1)).await.unwrap();
        let resolvers = [mock_addr];
        let base_ctx = build_subdomain_context(&pool, &cmd_args, &resolvers, &[QueryType::A], None);
        let interrupted = Arc::new(AtomicBool::new(false));
        let mut results_output = Some(RecceOutput::new("example.com".to_string()));

        let (found, _) = process_failed_subdomains(
            &cmd_args,
            &resolvers,
            base_ctx.as_ref(),
            vec!["retry".to_string(), "missing".to_string()],
            &interrupted,
            &mut results_output,
        )
        .await
        .unwrap();

        pool.shutdown();
        server_task.abort();

        assert_eq!(found, 1);
        let output = results_output.unwrap();
        assert_eq!(output.results.len(), 1);
        assert_eq!(output.results[0].domain, "retry.example.com");
    }

    #[tokio::test]
    async fn test_mutation_phase_caps_at_max_rounds() {
        let (mock_addr, server_task) = spawn_mock_dns_server(|req| {
            if let Some(q) = req.questions.first()
                && q.qtype == QueryType::A
            {
                return (
                    ResultCode::NOERROR,
                    vec![ResourceRecord {
                        name: q.name.clone(),
                        class: 1,
                        ttl: 60,
                        data: RData::A(Ipv4Addr::new(127, 0, 0, 2)),
                    }],
                );
            }
            (ResultCode::NXDOMAIN, vec![])
        })
        .await;

        let words_path =
            std::env::temp_dir().join(format!("reccedns_mut_words_{}.txt", rand::random::<u64>()));
        let rules_path =
            std::env::temp_dir().join(format!("reccedns_mut_rules_{}.txt", rand::random::<u64>()));
        std::fs::write(&words_path, "v1\n").unwrap();
        std::fs::write(&rules_path, "[sub]-[word]\n").unwrap();
        let _clean_words = FileCleanup(words_path.clone());
        let _clean_rules = FileCleanup(rules_path.clone());

        let rules_str = rules_path.to_string_lossy().into_owned();
        let words_str = words_path.to_string_lossy().into_owned();
        let mutator =
            crate::modes::mutator::MutationEngine::new(Some(&rules_str), Some(&words_str)).unwrap();
        let cmd_args = make_subdomain_args(&words_path, mock_addr, &["--no-retry"]);
        let pool = AsyncResolver::new(Some(1)).await.unwrap();
        let shared_context =
            build_subdomain_context(&pool, &cmd_args, &[mock_addr], &[QueryType::A], None);
        let interrupted = Arc::new(AtomicBool::new(false));
        let mut total_subdomains = 1u64;
        let mut processed_count = 0u64;
        let mut found_count = 0usize;
        let mut failed_subdomains = Vec::new();
        let mut results_output = None;

        let config = WorkerRunConfig {
            shared_context,
            slot_limit: 4,
            buffer_size: 16,
            cmd_args: &cmd_args,
            interrupted: &interrupted,
            progress_bar: None,
        };
        let mut state = WorkerRunState {
            total_subdomains: &mut total_subdomains,
            processed_count: &mut processed_count,
            found_count: &mut found_count,
            failed_subdomains: &mut failed_subdomains,
            results_output: &mut results_output,
        };

        let generated =
            run_mutation_phase(&mutator, vec!["api".to_string()], &config, &mut state).await;

        pool.shutdown();
        server_task.abort();

        assert_eq!(generated, MAX_MUTATION_ROUNDS as u64);
        assert_eq!(found_count, MAX_MUTATION_ROUNDS);
    }
}
