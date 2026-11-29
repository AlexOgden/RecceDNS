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
- Check for wildcard domains.
- Check resolver(s) for NXDOMAIN hijacking.
- Support for multiple resolvers.
	- Latency-aware weighted selection (EWMA latency & success rate) or random/sequential selection.
	- Per-resolver in-flight concurrency caps (up to 32 parallel queries on UDP, 4 pooled TCP connections per resolver on TCP) with lock-free GCRA pacing to prevent rate limiting.
	- Progressive exponential backoff cooldown (doubling up to 60s) for failing or unresponsive resolvers.
- Support for both `UDP` and `TCP` (with pooled TCP connections and automatic stale-EOF reconnect).
- Bruteforce subdomains with a wordlist.
	- Show the resource record data for each subdomain or simply just show the domain.
	- Fast in-query failover retry against alternate resolvers upon packet drop/timeout, plus optional end-of-run retry pass (retried discoveries are included in `--json` output).
	- Adaptive query timeout (RTO) calculated dynamically from EWMA resolver latency (250ms–1500ms).
	- Use an optional delay between queries (Fixed, Random Range, and Adaptive).
	- **Mutation Engine:** Automatically generate and test subdomain variations (e.g., `api-dev`, `test-api`) using built-in or custom rules and wordlists.
- SRV enumeration, use a wordlist with the query argument set to SRV to find common SRV records.
- Reverse IP PTR for a single IP address, CIDR notation, range, or list (concurrent lookups with optional `--json` and `--quiet` support).
- Search for subdomains based on Certificate Transparency using `crt.sh` over HTTPS (`-d` optional).
- Expand TLD enumeration for a given domain on the full IANA TLD list over HTTPS.
- Coloured output with progress reporting on bruteforce subdomain enumeration.
- Output results to a JSON file.
- High Performance Features:
	- Bounded concurrency dispatch and streamed wordlists for low-memory subdomain enumeration.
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
	- **CMake** (required for building cryptographic dependencies)
	- **NASM** (optional, for optimized assembly routines)
	- **Visual Studio Build Tools** with "Desktop development with C++" workload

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
| `-t, --target <TARGET>` | `RECCEDNS_TARGET` | **Target base domain or IP** (single, CIDR, or range).<br>Examples: `google.com`, `192.168.2.3`, `192.168.2.0/24`, `192.168.2.1-192.168.2.230`, `192.168.0.1,192.168.0.4` |
| `-d, --dns-resolvers <DNS_RESOLVERS>` | `RECCEDNS_DNS_RESOLVERS` | **DNS resolver(s)** (IPv4, comma-separated, or file path).<br>Required for modes `b`, `s`, `r`, and `t`; optional for Certificate Search (`c`).<br>Provide a comma-separated list of IPv4 addresses, or a path to a file containing resolvers (one per line and/or CSV). Multiple resolvers can be selected randomly or sequentially (see `-r`).<br>**Custom port:** Append `:<port>` to specify a non-standard port (e.g., `1.1.1.1:5353`). Default port is `53`. |
| `-p, --protocol <TRANSPORT_PROTOCOL>` | `RECCEDNS_PROTOCOL` | *(Optional)* **Transport protocol** for DNS queries.<br>Values: `UDP` (default), `TCP` |
| `-w, --wordlist <WORDLIST>` | `RECCEDNS_WORDLIST` | **Path to wordlist**. Required for subdomain enumeration (`s`); optional custom TLD list for TLD expansion (`t`). |
| `-v, --verbose` | `RECCEDNS_VERBOSE` | Print extra information. Default: `false` |
| `-q, --query-types <QUERY_TYPE>` | `RECCEDNS_QUERY_TYPES` | **Resource-record(s) to query**.<br>Values: `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SOA`, `SRV`, `ANY` (default; expands to `A,AAAA` in subdomain and TLD modes).<br>Comma-separated list. Not all types available in every mode. |
| `--no-welcome` | `RECCEDNS_NO_WELCOME` | Don't show the welcome ASCII art. |
| `--no-dns-check` | `RECCEDNS_NO_DNS_CHECK` | Don't check if DNS servers are working before starting. |
| `--no-recursion` | `RECCEDNS_NO_RECURSION` | Set recursion-desired to false in DNS queries. |
| `--no-retry` | `RECCEDNS_NO_RETRY` | Don't retry failed queries (disables both fast in-query failover and the end-of-run retry pass). |
| `--no-print-records` | `RECCEDNS_NO_PRINT_RECORDS` | Don't print DNS records in subdomain enumeration (show only subdomains). |
| `--no-query-stats` | `RECCEDNS_NO_QUERY_STATS` | Don't calculate/print average query time. |
| `--no-print-errors` | `RECCEDNS_NO_PRINT_ERRORS` | Don't print failed queries during subdomain enumeration (errors still show on retry). Use `-Q` to silence all output. |
| `--show-resolver` | `RECCEDNS_SHOW_RESOLVER` | Print which resolver was used for each query. |
| `-D, --delay <MS\|RANGE\|ADAPTIVE>` | `RECCEDNS_DELAY` | **Delay between queries** (subdomain enumeration).<br>• Fixed: <code>1000</code> (ms)<br>• Range: <code>100-200</code> (random ms)<br>• Adaptive: <code>A</code> or <code>A:10-750</code> (dynamic, <code>A</code> alone uses <code>10-500</code> as the default range) |
| `-r, --use-random` | `RECCEDNS_USE_RANDOM` | When multiple resolvers are provided, use random selection instead of sequential (both modes prioritize lower latency and responsive resolvers). |
| `--json <path>` | `RECCEDNS_JSON_OUTPUT` | Output results to a JSON file. `.json` will be appended if not provided. |
| `-Q, --quiet` | `RECCEDNS_QUIET` | Don't print results to the terminal (requires `--json`). Useful for large targets when outputting to JSON. |
| `-T, --threads <N>` | `RECCEDNS_THREADS` | Number of threads for subdomain enumeration.<br>Defaults to (logical cores - 1). |

## Example Usage

<details>
<summary>📋 Basic Enumeration</summary>

```sh
reccedns -m b -d 1.1.1.1 -t github.com
```

</details>

<details>
<summary>🔍 Subdomain Enumeration</summary>

**Any Records**
```sh
reccedns -m s -d 1.1.1.1 -w .\subdomains-top1million-5000.txt -t github.com
```

**A (IPv4) Only**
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

**Don't Print Errors During Enumeration (still prints on retry)**
```sh
reccedns -m s -d 8.8.8.8 -w .\combined_names -t github.com -T 4 --no-print-errors
```

</details>

<details>
<summary>🔄 Reverse PTR IP Search</summary>

Supports concurrent reverse PTR lookups with `--json` and `-Q, --quiet` output. IPv4 CIDR/ranges are capped at `16,777,216` addresses (`/8`), and IPv6 CIDR/ranges at `65,536` addresses (`/112`).

**Single IP Address**
```sh
reccedns -m r -d 1.1.1.1 -t 192.168.0.1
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

Queries Certificate Transparency (`crt.sh`) over HTTPS, extracting matching subdomains from both common name (`common_name`) and SAN (`name_value`) entries. Does not require `-d`.

```sh
reccedns -m c -t github.com
```

</details>

<details>
<summary>🌐 TLD Expansion</summary>

**Check 'github' with the full list of IANA TLDs**
```sh
reccedns -m t -d 8.8.8.8 -t github.com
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
