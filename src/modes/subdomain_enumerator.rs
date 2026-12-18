use std::{
    collections::HashSet,
    fmt::Write as _,
    io::{self, IsTerminal},
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow};
use colored::Colorize;
use indicatif::ProgressBar;
use rand::RngExt;
use tokio::{
    sync::{Mutex, mpsc},
    task::{JoinHandle, JoinSet},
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
        logger, wordlist,
    },
    log_error, log_info, log_question, log_warn,
    modes::shared_state::{
        LookupContext, QueryPlan, is_retryable_dns_error, print_query_error, print_query_result,
        recv_batch, resolve_effective_query_types,
    },
    network::types::TransportProtocol,
    timing::delay::Delay,
};

type SubdomainResult =
    Result<(String, SocketAddr, Vec<ResourceRecord>), (String, SocketAddr, DnsError)>;

#[derive(Clone)]
struct SubdomainContext {
    lookup: LookupContext,
    target: String,
    wildcard_records: Option<HashSet<RData>>,
}

const DEFAULT_QUERY_TYPES: &[QueryType] = &[QueryType::A, QueryType::AAAA];
const MAX_MUTATION_ROUNDS: usize = 3;
const MAX_MUTATIONS_PER_ROUND: usize = 50_000;
const MAX_RETRY_QUEUE: usize = 50_000;
const MAX_FQDN_LEN: usize = 253;

pub async fn enumerate_subdomains(
    cmd_args: &CommandArgs,
    dns_resolver_list: &[SocketAddr],
) -> Result<()> {
    let query_types = resolve_effective_query_types(&cmd_args.query_types, DEFAULT_QUERY_TYPES);

    // Prompt for wildcards before installing Ctrl+C listener so stdin aborts cleanly.
    let wildcard_records =
        handle_wildcard_prompt(cmd_args, dns_resolver_list, &query_types).await?;
    let interrupted = interrupt::initialize_interrupt_handler();

    let mut results_output = cmd_args
        .json
        .as_ref()
        .map(|_| RecceOutput::new(cmd_args.target.clone()));
    let mutator = build_mutator(cmd_args).await?;
    let wordlist_path = cmd_args
        .wordlist
        .as_ref()
        .ok_or_else(|| anyhow!("Wordlist path is required for subdomain enumeration"))?;
    let num_threads = cmd_args
        .threads
        .unwrap_or_else(|| crate::cpu::count().saturating_sub(1).max(1))
        .clamp(1, cli::MAX_THREADS);

    if !cmd_args.quiet {
        log_startup_banners(&query_types, num_threads);
    }

    let mut total_subdomains = count_wordlist_lines(cmd_args.quiet, wordlist_path).await;
    let progress_bar = (!cmd_args.quiet).then(|| cli::setup_progress_bar(total_subdomains));

    let start_time = Instant::now();
    let slot_limit = num_threads.saturating_mul(64).clamp(1, 4096);
    let buffer_size = slot_limit.saturating_mul(2).clamp(100, 4096);

    let pool = AsyncResolver::new(None).await?;
    let shared_context = build_subdomain_context(
        &pool,
        cmd_args,
        dns_resolver_list,
        &query_types,
        wildcard_records,
    );

    let config = WorkerRunConfig {
        shared_context: shared_context.clone(),
        slot_limit,
        buffer_size,
        cmd_args,
        interrupted: &interrupted,
        progress_bar: progress_bar.as_ref(),
        collect_discovered: mutator.is_some(),
    };

    let mut found_count = 0;
    let mut failed_subdomains: Vec<String> = Vec::new();
    let mut processed_count: u64 = 0;

    let mut state = WorkerRunState {
        total_subdomains: &mut total_subdomains,
        processed_count: &mut processed_count,
        found_count: &mut found_count,
        failed_subdomains: &mut failed_subdomains,
        retry_cap_warned: false,
        results_output: &mut results_output,
    };

    let (work_rx, feeder_handle) = spawn_wordlist_feeder(
        wordlist_path,
        &cmd_args.target,
        slot_limit,
        cmd_args.quiet,
        &interrupted,
    )
    .await?;
    let discovered = run_worker_pool(work_rx, &config, &mut state).await;
    let _ = feeder_handle.await;

    let mutations_generated = if let Some(mutator_ref) = &mutator {
        run_mutation_phase(mutator_ref, discovered, &config, &mut state).await?
    } else {
        0
    };

    if let Some(pb) = &progress_bar {
        pb.finish_and_clear();
    }

    let retry_queries = maybe_retry_failed_subdomains(
        cmd_args,
        shared_context.as_ref(),
        failed_subdomains,
        &interrupted,
        &mut found_count,
        &mut results_output,
    )
    .await?;
    pool.shutdown();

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
    base_ctx: &SubdomainContext,
    failed_subdomains: Vec<String>,
    interrupted: &InterruptHandle,
    found_count: &mut usize,
    results_output: &mut Option<RecceOutput>,
) -> Result<u64> {
    if failed_subdomains.is_empty() || cmd_args.no_retry || interrupted.is_interrupted() {
        return Ok(0);
    }

    let (success_retries, retry_query_count) = process_failed_subdomains(
        cmd_args,
        base_ctx,
        failed_subdomains,
        interrupted,
        results_output,
    )
    .await?;
    *found_count += success_retries;
    Ok(retry_query_count)
}

async fn build_mutator(
    cmd_args: &CommandArgs,
) -> Result<Option<Arc<crate::modes::mutator::MutationEngine>>> {
    if cmd_args.mutate || cmd_args.mutate_rules.is_some() || cmd_args.mutate_words.is_some() {
        let rules = cmd_args.mutate_rules.clone();
        let words = cmd_args.mutate_words.clone();
        let engine = tokio::task::spawn_blocking(move || {
            crate::modes::mutator::MutationEngine::new(
                rules.as_deref().map(std::path::Path::new),
                words.as_deref().map(std::path::Path::new),
            )
        })
        .await
        .map_err(|e| anyhow!("Failed to load mutation engine task: {e}"))??;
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

async fn count_wordlist_lines(quiet: bool, path: &str) -> u64 {
    if quiet {
        return 0;
    }
    let path_owned = path.to_owned();
    tokio::task::spawn_blocking(move || wordlist::count_lines(&path_owned).unwrap_or(0))
        .await
        .unwrap_or(0)
}

async fn spawn_wordlist_feeder(
    wordlist_path: &str,
    target: &str,
    slot_limit: usize,
    quiet: bool,
    interrupted: &InterruptHandle,
) -> Result<(mpsc::Receiver<String>, JoinHandle<()>)> {
    let path = PathBuf::from(wordlist_path);
    let stream = tokio::task::spawn_blocking(move || wordlist::stream_subdomain_list(&path))
        .await
        .map_err(|e| anyhow!("Failed to open wordlist task: {e}"))??;

    let (work_tx, work_rx) = mpsc::channel(slot_limit);
    let feeder_interrupted = interrupted.clone();
    let target_len = target.len();

    let handle = tokio::task::spawn_blocking(move || {
        for line_res in stream {
            if feeder_interrupted.is_interrupted() {
                break;
            }
            let subdomain = match line_res {
                Ok(sub) => sub,
                Err(e) => {
                    if !quiet {
                        let err_text = e.to_string();
                        log_error!(format!(
                            "Error reading wordlist: {}",
                            logger::sanitize_terminal(&err_text)
                        ));
                    }
                    break;
                }
            };
            if !is_valid_subdomain_candidate(&subdomain, target_len) {
                continue;
            }
            if work_tx.blocking_send(subdomain).is_err() {
                break;
            }
        }
    });

    Ok((work_rx, handle))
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
    mutator: &Arc<crate::modes::mutator::MutationEngine>,
    mut discovered: Vec<String>,
    config: &WorkerRunConfig<'_>,
    state: &mut WorkerRunState<'_>,
) -> Result<u64> {
    let mut mutations_generated = 0u64;
    let mut seen_mutations: HashSet<String> = discovered.iter().cloned().collect();
    let target_len = config.cmd_args.target.len();

    for _round in 0..MAX_MUTATION_ROUNDS {
        if discovered.is_empty() || config.interrupted.is_interrupted() {
            break;
        }

        let mutator_ref = Arc::clone(mutator);
        let prev_discovered = std::mem::take(&mut discovered);
        let (mutations, next_seen) = tokio::task::spawn_blocking(move || {
            let mut seen = seen_mutations;
            let generated =
                collect_mutation_candidates(&mutator_ref, &prev_discovered, &mut seen, target_len);
            (generated, seen)
        })
        .await
        .map_err(|e| anyhow!("Mutation generation task failed: {e}"))?;
        seen_mutations = next_seen;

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
        let mut_interrupted = config.interrupted.clone();
        let feeder_handle = tokio::spawn(async move {
            for mutated in mutations {
                if mut_interrupted.is_interrupted() || mut_work_tx.send(mutated).await.is_err() {
                    break;
                }
            }
        });

        discovered = run_worker_pool(mut_work_rx, config, state).await;
        feeder_handle.abort();
        let _ = feeder_handle.await;
    }

    Ok(mutations_generated)
}

fn collect_mutation_candidates(
    mutator: &crate::modes::mutator::MutationEngine,
    discovered: &[String],
    seen: &mut HashSet<String>,
    target_len: usize,
) -> Vec<String> {
    let mut mutations = Vec::new();
    for sub in discovered {
        if mutations.len() >= MAX_MUTATIONS_PER_ROUND {
            break;
        }
        mutator.mutate_into(
            sub,
            seen,
            &mut mutations,
            MAX_MUTATIONS_PER_ROUND,
            |candidate| is_valid_subdomain_candidate(candidate, target_len),
        );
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
    interrupted: &'a InterruptHandle,
    progress_bar: Option<&'a ProgressBar>,
    collect_discovered: bool,
}

struct WorkerRunState<'a> {
    total_subdomains: &'a mut u64,
    processed_count: &'a mut u64,
    found_count: &'a mut usize,
    failed_subdomains: &'a mut Vec<String>,
    retry_cap_warned: bool,
    results_output: &'a mut Option<RecceOutput>,
}

async fn run_worker_pool(
    mut work_rx: mpsc::Receiver<String>,
    config: &WorkerRunConfig<'_>,
    state: &mut WorkerRunState<'_>,
) -> Vec<String> {
    const WORKER_BATCH_SIZE: usize = 8;

    let mut cancel = config.interrupted.clone();
    let first_item = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            if !config.cmd_args.quiet {
                logger::clear_line();
                log_warn!("Interrupted by user");
            }
            return Vec::new();
        }
        item = work_rx.recv() => match item {
            Some(v) => v,
            None => return Vec::new(),
        }
    };

    let (result_tx, result_rx) = mpsc::channel(config.buffer_size);
    let pool_cap = config.shared_context.lookup.resolver_pool_capacity();
    let worker_count = config.slot_limit.min(pool_cap.max(1)).max(1);
    let shared_rx = Arc::new(Mutex::new(work_rx));
    let mut first_pending = Some(first_item);
    let mut workers = JoinSet::new();

    for _ in 0..worker_count {
        let rx = Arc::clone(&shared_rx);
        let ctx = config.shared_context.clone();
        let task_tx = result_tx.clone();
        let worker_interrupted = config.interrupted.clone();
        let initial = first_pending.take();

        workers.spawn(async move {
            let mut fqdn_buf = String::with_capacity(ctx.target.len() + 64);
            let mut batch = Vec::with_capacity(WORKER_BATCH_SIZE);

            if let Some(subdomain) = initial {
                if worker_interrupted.is_interrupted() {
                    return;
                }
                let outcome = resolve_subdomain(ctx.as_ref(), subdomain, &mut fqdn_buf).await;
                if task_tx.send(outcome).await.is_err() {
                    return;
                }
            }

            while recv_batch(&rx, &mut batch, WORKER_BATCH_SIZE).await {
                batch.reverse();
                while let Some(subdomain) = batch.pop() {
                    if worker_interrupted.is_interrupted() {
                        return;
                    }
                    let outcome = resolve_subdomain(ctx.as_ref(), subdomain, &mut fqdn_buf).await;
                    if task_tx.send(outcome).await.is_err() {
                        return;
                    }
                }
            }
        });
    }
    drop(result_tx);

    let discovered = collect_worker_outcomes(result_rx, config, state).await;
    workers.abort_all();
    while workers.join_next().await.is_some() {}
    drop(shared_rx);

    discovered
}

async fn collect_worker_outcomes(
    mut result_rx: mpsc::Receiver<SubdomainResult>,
    config: &WorkerRunConfig<'_>,
    state: &mut WorkerRunState<'_>,
) -> Vec<String> {
    let mut discovered = Vec::new();
    let mut last_pb_update = Instant::now();
    let mut unrendered_count: u64 = 0;
    let mut cancel = config.interrupted.clone();

    loop {
        let received = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                if !config.cmd_args.quiet {
                    logger::clear_line();
                    log_warn!("Interrupted by user");
                }
                break;
            }
            item = result_rx.recv() => match item {
                Some(v) => v,
                None => break,
            }
        };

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
                    output.add_result(format!("{subdomain}.{}", config.cmd_args.target), results);
                }

                if config.collect_discovered {
                    discovered.push(subdomain);
                }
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
                if !config.cmd_args.no_retry && is_retryable_dns_error(&error) {
                    if state.failed_subdomains.len() < MAX_RETRY_QUEUE {
                        state.failed_subdomains.push(subdomain);
                    } else if !state.retry_cap_warned {
                        state.retry_cap_warned = true;
                        if !config.cmd_args.quiet {
                            log_warn!(format!(
                                "Retry queue reached limit of {MAX_RETRY_QUEUE} subdomains; additional failures skipped"
                            ));
                        }
                    }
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

async fn resolve_subdomain(
    ctx: &SubdomainContext,
    subdomain: String,
    fqdn_buf: &mut String,
) -> SubdomainResult {
    fqdn_buf.clear();
    let _ = write!(fqdn_buf, "{subdomain}.{}", ctx.target);
    match ctx
        .lookup
        .execute_plan(fqdn_buf, ctx.wildcard_records.as_ref())
        .await
    {
        Ok((resolver, records)) => Ok((subdomain, resolver, records)),
        Err(failure) => Err((subdomain, failure.resolver, failure.error)),
    }
}

fn spawn_retry_workers(
    failed_subdomains: Vec<String>,
    retry_context: &Arc<SubdomainContext>,
    retry_concurrency: usize,
    interrupt: &InterruptHandle,
) -> (mpsc::Receiver<SubdomainResult>, JoinSet<()>) {
    const RETRY_BATCH_SIZE: usize = 4;

    let mut tasks = JoinSet::new();
    if failed_subdomains.is_empty() {
        let (_tx, rx) = mpsc::channel(1);
        return (rx, tasks);
    }

    let worker_count = retry_concurrency.min(failed_subdomains.len().max(1)).max(1);
    let result_cap = retry_concurrency.saturating_mul(2).clamp(4, 128);
    let (retry_tx, retry_rx) = mpsc::channel(result_cap);
    let work_cap = worker_count.saturating_mul(2).clamp(4, 128);
    let (work_tx, work_rx) = mpsc::channel(work_cap);

    let feeder_interrupted = interrupt.clone();
    tasks.spawn(async move {
        for subdomain in failed_subdomains {
            if feeder_interrupted.is_interrupted() || work_tx.send(subdomain).await.is_err() {
                break;
            }
        }
    });

    let shared_rx = Arc::new(Mutex::new(work_rx));
    for _ in 0..worker_count {
        let rx = Arc::clone(&shared_rx);
        let ctx = Arc::clone(retry_context);
        let task_tx = retry_tx.clone();
        let worker_interrupted = interrupt.clone();

        tasks.spawn(async move {
            let mut fqdn_buf = String::with_capacity(ctx.target.len() + 64);
            let mut batch = Vec::with_capacity(RETRY_BATCH_SIZE);

            while recv_batch(&rx, &mut batch, RETRY_BATCH_SIZE).await {
                batch.reverse();
                while let Some(subdomain) = batch.pop() {
                    if worker_interrupted.is_interrupted() {
                        return;
                    }
                    let outcome = resolve_subdomain(ctx.as_ref(), subdomain, &mut fqdn_buf).await;
                    if task_tx.send(outcome).await.is_err() {
                        return;
                    }
                }
            }
        });
    }
    drop(retry_tx);

    (retry_rx, tasks)
}

async fn process_failed_subdomains(
    cmd_args: &CommandArgs,
    base_ctx: &SubdomainContext,
    failed_subdomains: Vec<String>,
    interrupt: &InterruptHandle,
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

    let retry_delay = Delay::adaptive(75, 750);
    let retry_lookup = base_ctx.lookup.with_retry_pass(Some(retry_delay), 0);
    let retry_context = Arc::new(SubdomainContext {
        lookup: retry_lookup,
        target: base_ctx.target.clone(),
        wildcard_records: base_ctx.wildcard_records.clone(),
    });

    let num_threads = cmd_args
        .threads
        .unwrap_or_else(|| crate::cpu::count().saturating_sub(1).max(1))
        .clamp(1, cli::MAX_THREADS);
    let retry_concurrency = num_threads.saturating_mul(4).clamp(4, 64);
    let (mut retry_rx, mut workers) = spawn_retry_workers(
        failed_subdomains,
        &retry_context,
        retry_concurrency,
        interrupt,
    );

    let mut found_count = 0;
    let mut cancel = interrupt.clone();
    loop {
        let result = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                if !cmd_args.quiet {
                    logger::clear_line();
                    log_warn!("Interrupted by user");
                }
                break;
            }
            item = retry_rx.recv() => match item {
                Some(v) => v,
                None => break,
            }
        };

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
                    output.add_result(format!("{name}.{}", cmd_args.target), results);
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

    drop(retry_rx);
    workers.abort_all();
    while workers.join_next().await.is_some() {}

    let total_queries = retry_context.lookup.total_queries();

    Ok((found_count, total_queries))
}

async fn handle_wildcard_prompt(
    args: &CommandArgs,
    resolvers: &[SocketAddr],
    query_types: &[QueryType],
) -> Result<Option<HashSet<RData>>> {
    let wildcard = check_wildcard_domain(args, resolvers, query_types).await?;
    if wildcard.is_some() {
        if args.quiet || !io::stdin().is_terminal() {
            if !args.quiet {
                log_warn!(
                    "Warning: Wildcard domain detected; auto-continuing in non-interactive mode with wildcard filtering active."
                );
            }
            return Ok(wildcard);
        }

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

fn next_wildcard_fqdn(target: &str) -> String {
    let mut rng = rand::rng();
    let random_subdomain: String = (0..8).map(|_| rng.random_range('a'..='z')).collect();
    format!("{random_subdomain}.{target}")
}

async fn probe_wildcard_attempt(
    resolver_pool: &AsyncResolver,
    dns_resolvers: &[SocketAddr],
    fqdn: &str,
    query_type: &QueryType,
    transport_protocol: &TransportProtocol,
    recursion: bool,
) -> Option<Vec<RData>> {
    for &resolver in dns_resolvers {
        match resolver_pool
            .resolve(resolver, fqdn, query_type, transport_protocol, recursion)
            .await
        {
            Ok(response) if !response.answers.is_empty() => {
                return Some(response.answers.into_iter().map(|a| a.data).collect());
            }
            Ok(_) | Err(DnsError::NoRecordsFound | DnsError::NonExistentDomain) => {
                return None;
            }
            Err(_) => {
                // Retry probe against next resolver on transport/timeout/RCODE failure.
            }
        }
    }
    None
}

async fn check_wildcard_domain(
    args: &CommandArgs,
    dns_resolvers: &[SocketAddr],
    query_types: &[QueryType],
) -> Result<Option<HashSet<RData>>> {
    const ATTEMPTS: u8 = 3;

    anyhow::ensure!(!dns_resolvers.is_empty(), "No DNS resolvers available");
    let resolver_pool = AsyncResolver::new(Some(1)).await?;
    let unique_types = resolve_effective_query_types(query_types, DEFAULT_QUERY_TYPES);

    let mut wildcard_detected = false;
    let mut collected_records = HashSet::new();

    for query_type in unique_types {
        let mut hits_for_type = 0u8;
        let mut type_records = Vec::new();
        for _ in 0..ATTEMPTS {
            let fqdn = next_wildcard_fqdn(&args.target);
            if let Some(answers) = probe_wildcard_attempt(
                &resolver_pool,
                dns_resolvers,
                &fqdn,
                &query_type,
                &args.transport_protocol,
                !args.no_recursion,
            )
            .await
            {
                hits_for_type += 1;
                type_records.extend(answers);
            }
        }
        if hits_for_type >= 2 {
            wildcard_detected = true;
            collected_records.extend(type_records);
        }
    }

    resolver_pool.shutdown();

    if wildcard_detected {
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
        let (_tx, interrupted) = InterruptHandle::triggered(false);
        let mut results_output = Some(RecceOutput::new("example.com".to_string()));

        let (found, _) = process_failed_subdomains(
            &cmd_args,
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

        let mutator = Arc::new(
            crate::modes::mutator::MutationEngine::new(Some(&rules_path), Some(&words_path))
                .unwrap(),
        );
        let cmd_args = make_subdomain_args(&words_path, mock_addr, &["--no-retry"]);
        let pool = AsyncResolver::new(Some(1)).await.unwrap();
        let shared_context =
            build_subdomain_context(&pool, &cmd_args, &[mock_addr], &[QueryType::A], None);
        let (_tx, interrupted) = InterruptHandle::triggered(false);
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
            collect_discovered: true,
        };
        let mut state = WorkerRunState {
            total_subdomains: &mut total_subdomains,
            processed_count: &mut processed_count,
            found_count: &mut found_count,
            failed_subdomains: &mut failed_subdomains,
            retry_cap_warned: false,
            results_output: &mut results_output,
        };

        let generated = run_mutation_phase(&mutator, vec!["api".to_string()], &config, &mut state)
            .await
            .unwrap();

        pool.shutdown();
        server_task.abort();

        assert_eq!(generated, MAX_MUTATION_ROUNDS as u64);
        assert_eq!(found_count, MAX_MUTATION_ROUNDS);
    }

    #[tokio::test]
    async fn test_check_wildcard_domain_deterministic_a_only_and_dual_stack() {
        let (mock_addr, server_task) = spawn_mock_dns_server(|req| {
            let Some(q) = req.questions.first() else {
                return (ResultCode::NXDOMAIN, vec![]);
            };
            match q.qtype {
                QueryType::A => (
                    ResultCode::NOERROR,
                    vec![ResourceRecord {
                        name: q.name.clone(),
                        class: 1,
                        ttl: 60,
                        data: RData::A(Ipv4Addr::new(203, 0, 113, 99)),
                    }],
                ),
                QueryType::AAAA => (
                    ResultCode::NOERROR,
                    vec![ResourceRecord {
                        name: q.name.clone(),
                        class: 1,
                        ttl: 60,
                        data: RData::AAAA("2001:db8::99".parse().unwrap()),
                    }],
                ),
                _ => (ResultCode::NXDOMAIN, vec![]),
            }
        })
        .await;

        let wl_path =
            std::env::temp_dir().join(format!("reccedns_wild_wl_{}.txt", rand::random::<u64>()));
        std::fs::File::create(&wl_path).unwrap();
        let _cleanup = FileCleanup(wl_path.clone());
        let args = make_subdomain_args(&wl_path, mock_addr, &["--no-retry"]);

        let detected = check_wildcard_domain(&args, &[mock_addr], &[QueryType::A, QueryType::AAAA])
            .await
            .unwrap()
            .expect("Dual-stack wildcard must always be detected");
        server_task.abort();

        assert!(detected.contains(&RData::A(Ipv4Addr::new(203, 0, 113, 99))));
        assert!(detected.contains(&RData::AAAA("2001:db8::99".parse().unwrap())));
    }

    #[tokio::test]
    async fn test_maybe_retry_skips_when_interrupted() {
        let wl_path =
            std::env::temp_dir().join(format!("reccedns_intr_wl_{}.txt", rand::random::<u64>()));
        std::fs::File::create(&wl_path).unwrap();
        let _cleanup = FileCleanup(wl_path.clone());

        let addr: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let args = make_subdomain_args(&wl_path, addr, &[]);
        let pool = AsyncResolver::new(Some(1)).await.unwrap();
        let base_ctx = build_subdomain_context(&pool, &args, &[addr], &[QueryType::A], None);
        let (_tx, interrupted) = InterruptHandle::triggered(true);
        let mut found_count = 0usize;
        let mut results_output = None;

        let retry_queries = maybe_retry_failed_subdomains(
            &args,
            base_ctx.as_ref(),
            vec!["sub".to_string()],
            &interrupted,
            &mut found_count,
            &mut results_output,
        )
        .await
        .unwrap();

        pool.shutdown();
        assert_eq!(retry_queries, 0);
        assert!(interrupted.is_interrupted());
    }

    #[tokio::test]
    async fn test_check_wildcard_ignores_empty_soa_and_fails_over_dead_resolver() {
        // 1. SOA returning NOERROR with empty answers must NOT trigger wildcard detection.
        let (soa_addr, soa_task) = spawn_mock_dns_server(|_| (ResultCode::NOERROR, vec![])).await;
        let wl_path =
            std::env::temp_dir().join(format!("reccedns_soa_wild_{}.txt", rand::random::<u64>()));
        std::fs::File::create(&wl_path).unwrap();
        let _cleanup = FileCleanup(wl_path.clone());
        let soa_args = make_subdomain_args(&wl_path, soa_addr, &["-q", "SOA", "--no-retry"]);
        let soa_res = check_wildcard_domain(&soa_args, &[soa_addr], &[QueryType::SOA])
            .await
            .unwrap();
        soa_task.abort();
        assert_eq!(soa_res, None);

        // 2. Dead first resolver fails over to second live resolver for wildcard probe.
        let dead_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_socket.local_addr().unwrap();
        drop(dead_socket);

        let (live_addr, live_task) = spawn_mock_dns_server(|req| {
            let Some(q) = req.questions.first() else {
                return (ResultCode::NXDOMAIN, vec![]);
            };
            (
                ResultCode::NOERROR,
                vec![ResourceRecord {
                    name: q.name.clone(),
                    class: 1,
                    ttl: 60,
                    data: RData::A(Ipv4Addr::new(198, 51, 100, 42)),
                }],
            )
        })
        .await;

        let failover_args = make_subdomain_args(&wl_path, live_addr, &["--no-retry"]);
        let detected =
            check_wildcard_domain(&failover_args, &[dead_addr, live_addr], &[QueryType::A])
                .await
                .unwrap()
                .expect("Wildcard probe must fail over past dead first resolver");
        live_task.abort();
        assert!(detected.contains(&RData::A(Ipv4Addr::new(198, 51, 100, 42))));
    }
}
