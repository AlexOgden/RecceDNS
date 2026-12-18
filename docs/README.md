<p align="center">
	<h1 align="center" style="font-size:3em;">RecceDNS</h1>
</p>
<p align="center">
	<a title="Build Status" target="_blank" href="https://github.com/AlexOgden/RecceDNS/actions/workflows/cargo_test.yml"><img src="https://img.shields.io/github/actions/workflow/status/AlexOgden/RecceDNS/cargo_test.yml?style=flat-square&label=build"></a>
	<a title="Latest Release" target="_blank" href="https://github.com/AlexOgden/RecceDNS/releases/latest"><img src="https://img.shields.io/github/v/release/AlexOgden/RecceDNS?style=flat-square&color=aqua"></a>
	<a title="License" target="_blank" href="https://github.com/AlexOgden/RecceDNS/blob/master/LICENSE"><img src="https://img.shields.io/github/license/AlexOgden/RecceDNS?style=flat-square&color=blue"></a>
	<a title="Rust" target="_blank" href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/rust-1.92%2B-orange?style=flat-square&logo=rust"></a>
	<a title="Platform" target="_blank" href="https://github.com/AlexOgden/RecceDNS/releases"><img src="https://img.shields.io/badge/platform-windows%20%7C%20macos%20%7C%20linux-lightgrey?style=flat-square"></a>
</p>
<p align="center">
	<a title="GitHub Commits" target="_blank" href="https://github.com/AlexOgden/RecceDNS/commits/master"><img src="https://img.shields.io/github/commit-activity/m/AlexOgden/RecceDNS.svg?style=flat-square"></a>
	<a title="Last Commit" target="_blank" href="https://github.com/AlexOgden/RecceDNS/commits/master"><img src="https://img.shields.io/github/last-commit/AlexOgden/RecceDNS.svg?style=flat-square&color=FF9900"></a>
	<a title="Docker" target="_blank" href="https://ghcr.io/alexogden/reccedns"><img src="https://img.shields.io/badge/docker-ghcr.io-blue?style=flat-square&logo=docker"></a>
</p>

---

RecceDNS is a DNS enumeration/OSINT tool written in Rust 
that provides functionality to gather information about domain names. It performs various DNS queries to discover subdomains, IP addresses, and other DNS records associated with a target domain. The tool is designed to be fast, efficient, and easy to use. This tool places emphasis on high-performance subdomain bruteforcing with advanced functionality for rapid enumeration and rate limiting mitigation.

I originally started working on this project to learn Rust, improve on network programming, and gain a deeper understanding of DNS. This software includes its own stub resolver built from scratch, it is not a fully-featured DNS implementation and only supports the functionality required of it. I am still learning/improving my Rust skills, if you're experienced in Rust and think something could be improved, be more idiomatic, or any other suggestions, feel free to let me know or submit a pull request!

### Features

- Enumerate the following DNS records:
	- `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SOA`, `SRV`, `PTR` (plus `DNSKEY` for DNSSEC validation)
- Check if domain is using DNSSEC.
- Check for wildcard domains in subdomain enumeration (filters matching wildcard records, and auto-continues when `--quiet` is enabled or stdin is non-interactive).
- Check resolver(s) for NXDOMAIN hijacking.
- Automatic default DNS resolver discovery when `-d` is omitted:
	- Reads OS IPv4 resolvers (`/etc/resolv.conf` on Linux/macOS; active network adapters on Windows, prioritizing gateway-bearing interfaces).
	- Automatically falls back to built-in public IPv4 resolvers (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, `9.9.9.9`, `149.112.112.112`) if no OS IPv4 resolvers are found or all fail health checks.
	- Opt out of public fallback for strict internal/OPSEC runs with `--no-public-fallback` or `RECCEDNS_NO_PUBLIC_FALLBACK=true`. Explicitly specified `-d` resolvers never fall back to public resolvers.
- Support for multiple resolvers.
	- Read-only thread-local SWRR (sequential) or weighted random selection using EWMA latency (including RTT on valid `NXDOMAIN` / empty replies) and success rate.
	- Per-resolver in-flight concurrency caps (up to 32 parallel queries on UDP, 4 pooled TCP connections per resolver on TCP) with lock-free GCRA pacing to prevent rate limiting.
	- Progressive exponential backoff cooldown (doubling up to 60s) for failing or unresponsive resolvers.
- Support for both `UDP` and `TCP` (with pooled TCP connections and automatic stale-EOF reconnect).
- Bruteforce subdomains with a wordlist.
	- Show the resource record data for each subdomain or simply just show the domain.
	- Fast in-query failover retry against alternate resolvers upon packet drop/timeout, plus optional end-of-run retry pass (retried discoveries are included in `--json` output).
	- Adaptive query timeout (RTO) calculated dynamically from EWMA resolver latency (250ms–1500ms).
	- Use an optional delay between queries (Fixed, Random Range, and Adaptive).
	- **[Mutation Engine](./mutation_engine.md):** Automatically generate and test subdomain variations (e.g., `api-dev`, `test-api`) using built-in or custom rules and wordlists.
- SRV enumeration, use a wordlist with the query argument set to SRV to find common SRV records.
- Reverse IP PTR for a single IPv4/IPv6 address, CIDR notation, range, or comma-separated list (lazily streamed via `IpTargets` without upfront materialization of large ranges, with concurrent lookups, `--json`, and `--quiet` support).
- Search for subdomains based on Certificate Transparency using `crt.sh` over HTTPS (does not perform DNS queries).
- Expand TLD enumeration for a given domain on the full IANA TLD list over HTTPS.
- Coloured output with batched progress reporting across subdomain, reverse IP, and TLD modes.
- Output results to a JSON file.
- High Performance Features:
	- Fixed capacity-bounded worker pools (batched channel pulls, reusable per-worker buffers) and streamed wordlists for low-memory enumeration.
	- Latency-weighted multi-resolver pooling with automatic failover.
	- Dynamic per-resolver concurrency limits and rate pacing to mitigate throttling.
	- Adaptive query timeout (RTO) and windowed adaptive pacing delay.
	- Progressive exponential backoff cooldown for failing resolvers.
	- Asynchronous UDP socket pooling and pooled TCP connections — high query throughput without exhausting file descriptors.
	- Graceful interrupt handling - press <kbd>Ctrl</kbd>+<kbd>C</kbd> to stop enumeration and still get results.

## Getting Started

<details>
<summary>🔨 Cloning and Building from Source</summary>

To clone the repository and build the software, follow these steps:

1. **Clone the repository**:
	```sh
	git clone --depth 1 git@github.com:AlexOgden/RecceDNS.git
	cd reccedns
	```

2. **Install prerequisites**:
	
	Ensure you have Rust installed. If not, you can install it from [rust-lang.org](https://www.rust-lang.org/).

	**Windows users also need:**
	- **Visual Studio Build Tools** with the "Desktop development with C++" workload

3. **Build the project**:
	```sh
	cargo build --release
	```

4. **Run the tests** (optional):
	```sh
	cargo nextest run
	```

After building, you can find the executable in the `target/release` directory.

</details>

<details>
<summary>📦 Pre-Built Binaries</summary>

Pre-built binaries are available in the [releases](https://github.com/AlexOgden/RecceDNS/releases) section for the following platforms:

- Windows (x86_64)
- macOS (x86_64, arm64)
- Linux (x86_64, arm64, armv7)

You can download these binaries directly from the releases page without building from source.

</details>
<details>
<summary>🐳 Docker Images</summary>

Official Docker images are available:

**Usage Examples:**

```sh
docker pull ghcr.io/alexogden/reccedns:latest
docker run --rm -it ghcr.io/alexogden/reccedns:latest -m c -t github.com

```

Bind-mount a local wordlist and run subdomain enumeration:

```sh
docker run --rm -it \
	-v "$(pwd)/lists:/wordlists:ro" \
	ghcr.io/alexogden/reccedns:latest \
	-m s -d 1.1.1.1,1.0.0.1 -w /wordlists/subdomains-top1million-5000.txt -t github.com -T 20
```

See the [releases](https://github.com/AlexOgden/RecceDNS/releases) page for the latest versions.
</details>

## Arguments

> All command-line arguments can also be set using environment variables.  
> **CLI arguments always take precedence over environment variables.**


| Argument | Environment Variable | Description |
|----------|---------------------|-------------|
| `-m, --mode <MODE>` | `RECCEDNS_MODE` | **Operation mode**. Possible values:<br>• `b`: Basic Enumeration<br>• `s`: Subdomain Enumeration<br>• `r`: Reverse PTR IP<br>• `c`: Certificate Search<br>• `t`: TLD Expansion |
| `-t, --target <TARGET>` | `RECCEDNS_TARGET` | **Target domain or IP** (validated per mode).<br>• Modes `b`, `s`, `c`, `t`: valid domain name (e.g. `google.com`)<br>• Mode `r`: single IPv4/IPv6, CIDR, range, or comma-separated IP list (e.g. `192.168.2.3`, `192.168.2.0/24`, `2001:db8::/120`, `192.168.2.1-192.168.2.230`, `192.168.0.1,192.168.0.4`) |
| `-d, --dns-resolvers <DNS_RESOLVERS>` | `RECCEDNS_DNS_RESOLVERS` | *(Optional)* **DNS resolver(s)** (IPv4, comma-separated, or file path).<br>When omitted, automatically reads OS IPv4 resolvers (`/etc/resolv.conf` on Linux/macOS, active network adapters on Windows) and falls back to built-in public resolvers (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, `9.9.9.9`, `149.112.112.112`) if unavailable (disable fallback via `--no-public-fallback` / `RECCEDNS_NO_PUBLIC_FALLBACK`).<br>Provide a comma-separated list of IPv4 addresses, or a path to a file containing resolvers (one per line and/or CSV). Multiple resolvers can be selected randomly or sequentially (see `-r`).<br>**Custom port:** Append `:<port>` to specify a non-standard port (e.g., `1.1.1.1:5353`). Default port is `53`. |
| `-p, --protocol <TRANSPORT_PROTOCOL>` | `RECCEDNS_PROTOCOL` | *(Optional)* **Transport protocol** for DNS queries.<br>Values: `UDP` (default), `TCP` |
| `-w, --wordlist <WORDLIST>` | `RECCEDNS_WORDLIST` | **Path to wordlist**. Required for subdomain enumeration (`s`); optional custom TLD list for TLD expansion (`t`). |
| `-M, --mutate` | `RECCEDNS_MUTATE` | Enable the subdomain [Mutation Engine](./mutation_engine.md) with built-in default rules and words (`s` mode). |
| `--mutate-rules <MUTATE_RULES>` | `RECCEDNS_MUTATE_RULES` | Path to a custom mutation rules file (`s` mode; auto-enables mutation engine and uses built-in words if `--mutate-words` is omitted). |
| `--mutate-words <MUTATE_WORDS>` | `RECCEDNS_MUTATE_WORDS` | Path to a custom mutation wordlist file (`s` mode; auto-enables mutation engine and uses built-in rules if `--mutate-rules` is omitted). |
| `-v, --verbose` | `RECCEDNS_VERBOSE` | Print extra information. Default: `false` |
| `-q, --query-types <QUERY_TYPES>` | `RECCEDNS_QUERY_TYPES` | **Resource record(s) to query**.<br>Values: `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SOA`, `SRV`, `DNSKEY`, `PTR`, `ANY`.<br>Comma-separated list. Default `ANY` expands to `A,AAAA,CNAME,MX,TXT,NS,SOA` in basic mode (`b`) and `A,AAAA` in subdomain (`s`) and TLD (`t`) modes. |
| `--no-welcome` | `RECCEDNS_NO_WELCOME` | Don't show the welcome ASCII art. |
| `--no-dns-check` | `RECCEDNS_NO_DNS_CHECK` | Don't check if DNS servers are working before starting. |
| `--no-public-fallback` | `RECCEDNS_NO_PUBLIC_FALLBACK` | Don't fall back to built-in public DNS resolvers when `-d` is omitted and system resolvers are unavailable (`true`/`false` for env var). Explicitly supplied `-d` resolvers never fall back. |
| `--no-recursion` | `RECCEDNS_NO_RECURSION` | Set recursion-desired to false in DNS queries. |
| `--no-retry` | `RECCEDNS_NO_RETRY` | Disable retries: in-query resolver failover (`s`, `t`, `r`), end-of-run retry pass (`s`), and HTTP request retries (`c`, `t`). |
| `--no-print-records` | `RECCEDNS_NO_PRINT_RECORDS` | Don't print resolved DNS records in `s`, `t`, and `r` modes (show only discovered names/IPs). |
| `--no-query-stats` | `RECCEDNS_NO_QUERY_STATS` | Don't calculate or print end-of-run query statistics (`b`, `s`, `r`). |
| `--no-print-errors` | `RECCEDNS_NO_PRINT_ERRORS` | Suppress failed query and error messages across all modes (including retries). Use `-Q` with `--json` to silence all terminal output. |
| `--show-resolver` | `RECCEDNS_SHOW_RESOLVER` | Print which resolver was used for each query. |
| `-D, --delay <DELAY>` | `RECCEDNS_DELAY` | **Per-resolver query delay** (`s`, `r`, `t`).<br>• Fixed: <code>1000</code> (ms)<br>• Range: <code>100-200</code> (random ms)<br>• Adaptive: <code>A</code> or <code>A:10-750</code> (dynamic; <code>A</code> defaults to <code>10-500</code> ms) |
| `-r, --use-random` | `RECCEDNS_USE_RANDOM` | When multiple resolvers are provided, use random selection instead of sequential (both modes prioritize lower latency and responsive resolvers). |
| `--json <JSON>` | `RECCEDNS_JSON_OUTPUT` | Output results to a JSON file (`.json` appended if absent; path must be non-empty and not a directory). |
| `-Q, --quiet` | `RECCEDNS_QUIET` | Don't print results to the terminal (requires `--json`). Useful for large targets when outputting to JSON. |
| `-T, --threads <THREADS>` | `RECCEDNS_THREADS` | Number of threads for `s`, `r`, and `t` modes (`1`–`1024`).<br>Defaults to `max(logical cores - 1, 1)` in `s`/`r` and `min(max(logical cores - 1, 1), 6)` in `t`. |

## Example Usage

<details>
<summary>📋 Basic Enumeration</summary>

**Auto-Detected System Resolvers (with Public Fallback)**
```sh
reccedns -m b -t github.com
```

**Explicit Resolver**
```sh
reccedns -m b -d 1.1.1.1 -t github.com
```

**System Resolvers Only (Disable Public Fallback)**
```sh
reccedns -m b -t internal.corp --no-public-fallback
# or via environment variable:
RECCEDNS_NO_PUBLIC_FALLBACK=true reccedns -m b -t internal.corp
```

</details>

<details>
<summary>🔍 Subdomain Enumeration</summary>

**Default Records (A + AAAA) with Auto-Detected Resolvers**
```sh
reccedns -m s -w .\subdomains-top1million-5000.txt -t github.com
```

**Explicit Resolver & A (IPv4) Only**
```sh
reccedns -m s -d 1.1.1.1 -q a -w .\subdomains-top1million-5000.txt -t github.com
```

**SRV Enumeration**
```sh
reccedns -m s -d 1.1.1.1 -q srv -w .\srv_names.txt -t github.com
```

**Subdomain Mutations (Built-in Defaults)**
```sh
reccedns -m s -d 1.1.1.1 -w .\subdomains.txt -t github.com --mutate
```

**Subdomain Mutations (Custom Lists)**
```sh
reccedns -m s -d 1.1.1.1 -w .\subdomains.txt -t github.com --mutate-rules wordlists/mutation_rules.txt --mutate-words wordlists/mutation_words.txt
```

**Multiple Resolvers - Sequential Selection**
```sh
reccedns -m s -d 1.1.1.1,9.9.9.9,8.8.8.8 -q a,aaaa -w .\subdomains-top1million-5000.txt -t github.com
```

**Multiple Resolvers - Random Selection**
```sh
reccedns -m s -d 1.1.1.1,9.9.9.9,8.8.8.8 --use-random --show-resolver -q a -w .\subdomains-top1million-5000.txt -t github.com
```

**With Consistent Delay**
```sh
reccedns -m s -d 1.1.1.1 -w .\subdomains-top1million-5000.txt -t github.com --delay 50
```

**With Random-Range Delay**
```sh
reccedns -m s -d 1.1.1.1 -w .\subdomains-top1million-5000.txt -t github.com --delay 50-900
```

**With Adaptive Delay**
```sh
reccedns -m s -d 1.1.1.1 -w .\subdomains-top1million-5000.txt -t github.com --delay A:5-750
```

**With Specified Thread Count**
```sh
reccedns -m s -d 1.1.1.1 -w .\subdomains-top1million-5000.txt -t github.com -T 6
```

**Output to JSON**
```sh
reccedns -m s -d 1.1.1.1 -w .\combined_names.txt -t github.com -T 6 -q A,AAAA,MX --json query_output
```

**Suppress Error Output**
```sh
reccedns -m s -d 8.8.8.8 -w .\combined_names -t github.com -T 4 --no-print-errors
```

</details>

<details>
<summary>🔄 Reverse PTR IP Search</summary>

Supports concurrent reverse PTR lookups with lazy target streaming (`IpTargets`, avoiding upfront memory allocation on large CIDRs/ranges), `--json`, and `-Q, --quiet` output. Supports both IPv4 (capped at `/8`, `16,777,216` addresses) and IPv6 (capped at `/112`, `65,536` addresses).

**Single IP Address (Auto-Detected Resolvers)**
```sh
reccedns -m r -t 192.168.0.1
```

**CIDR Notation**
```sh
reccedns -m r -d 1.1.1.1 -t 192.168.0.0/24
```

**IP Range**
```sh
reccedns -m r -d 1.1.1.1 -t 192.168.0.0-192.168.1.254
```

**IP List**
```sh
reccedns -m r -d 1.1.1.1 -t 192.168.0.1,192.168.0.3,192.168.1.54
```

</details>

<details>
<summary>🔐 Certificate Search</summary>

Queries Certificate Transparency (`crt.sh`) over HTTPS, extracting matching subdomains from both common name (`common_name`) and SAN (`name_value`) entries. Does not perform DNS queries or require resolvers.

```sh
reccedns -m c -t github.com
```

</details>

<details>
<summary>🌐 TLD Expansion</summary>

**Check 'github' with the full list of IANA TLDs (Auto-Detected Resolvers)**
```sh
reccedns -m t -t github.com
```

**Don't Print the Actual DNS Records**
```sh
reccedns -m t -d 8.8.8.8 -t github.com --no-print-records
```

**Only Check Using `A` Records**
```sh
reccedns -m t -d 8.8.8.8 -t github.com -q a
```

**Check with `A` and `AAAA`**
```sh
reccedns -m t -d 8.8.8.8 -t github.com -q a,aaaa
```

**Provide a Wordlist with TLDs**
```sh
reccedns -m t -d 8.8.8.8 -t github.com -w tlds.txt
```

</details>
