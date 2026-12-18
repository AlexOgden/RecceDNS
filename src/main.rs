mod cpu;
mod dns;
mod io;
mod modes;
mod network;
mod timing;

use std::net::SocketAddr;

use anyhow::Result;
use io::cli::{self, OperationMode};
use network::types::TransportProtocol;

fn main() -> Result<()> {
    let cmd_args = io::cli::get_parsed_args();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(run(cmd_args))
}

async fn run(cmd_args: cli::CommandArgs) -> Result<()> {
    if !cmd_args.no_welcome && !cmd_args.quiet {
        io::cli::print_ascii_art();
    }
    let dns_resolvers = initialize_dns_resolvers(&cmd_args).await?;
    if !cmd_args.quiet {
        log_argument_info(&cmd_args);
    }

    match cmd_args.operation_mode {
        OperationMode::BasicEnumeration => {
            modes::basic_enumerator::enumerate_records(&cmd_args, &dns_resolvers).await
        }
        OperationMode::CertSearch => modes::cert_search::search_certificates(&cmd_args).await,
        OperationMode::SubdomainEnumeration => {
            modes::subdomain_enumerator::enumerate_subdomains(&cmd_args, &dns_resolvers).await
        }
        OperationMode::ReverseIp => modes::reverse_ip::reverse_ip(&cmd_args, &dns_resolvers).await,
        OperationMode::TldExpansion => {
            modes::tld_expander::expand_tlds(&cmd_args, &dns_resolvers).await
        }
    }
}

fn log_argument_info(cmd_args: &cli::CommandArgs) {
    if cmd_args.transport_protocol == TransportProtocol::TCP {
        log_info!("Using TCP for DNS queries");
    }

    if let Some(delay) = &cmd_args.delay {
        log_info!(format!("Using Delay: {}", delay));
    }
}

async fn initialize_dns_resolvers(cmd_args: &cli::CommandArgs) -> Result<Vec<SocketAddr>> {
    if cmd_args.operation_mode == OperationMode::CertSearch {
        return Ok(Vec::new());
    }

    network::check::initialize_resolvers(
        cmd_args.dns_resolvers.as_deref(),
        &cmd_args.transport_protocol,
        network::check::ResolverInitOptions {
            no_dns_check: cmd_args.no_dns_check,
            no_public_fallback: cmd_args.no_public_fallback,
            quiet: cmd_args.quiet,
        },
    )
    .await
}
