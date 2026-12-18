# RecceDNS Mutation Engine

The RecceDNS Mutation Engine dynamically generates permutations of newly discovered subdomains on-the-fly. This technique (often called alteration) allows RecceDNS to discover undocumented environments by mutating known valid subdomains with common prefixes and suffixes.

For example, if the standard enumeration wordlist discovers `api.example.com`, the mutator can instantly test variations like:
- `api-dev.example.com`
- `dev-api.example.com`
- `api.dev.example.com`
- `api1.example.com`

## How it works
The mutator uses two components:
1. **Mutation Rules:** Define the syntax for how mutations should be constructed (e.g. `[sub]-[word]`).
2. **Mutation Words:** Define the wordlist to inject into the rules (e.g. `dev`, `staging`, `prod`).

Whenever subdomains resolve successfully in a pass, they are passed into the mutator to produce unique candidate permutations:
- Up to **4,096** permutations per discovered subdomain
- Up to **50,000** newly queued candidates per round
- Up to **3** recursive mutation rounds per run, deduplicated against all previously tested names and generated mutations
- Validated against DNS bounds: non-empty labels `<= 63` bytes and total candidate FQDN `<= 253` bytes

Generated candidates are queued and queried after the initial wordlist pass.

## Usage

You can enable the mutation engine using CLI flags or environment variables:
- `-M` or `--mutate` (`RECCEDNS_MUTATE`) — enables built-in default rules and words
- `--mutate-rules <FILE>` (`RECCEDNS_MUTATE_RULES`) — custom rules file
- `--mutate-words <FILE>` (`RECCEDNS_MUTATE_WORDS`) — custom wordlist file

Supplying `--mutate-rules` and/or `--mutate-words` automatically enables the mutation engine without needing `-M`/`--mutate`; omitted parts fall back to built-in defaults.

### Built-in Defaults
To use the built-in defaults for both rules and words, pass `--mutate`:

```sh
reccedns -m s -d 1.1.1.1 -t example.com -w subdomains.txt --mutate
```

### Custom Rules
Create a text file containing one rule per line. Blank lines and lines starting with `#` are ignored.

**Placeholders:**
- `[sub]` is replaced with the discovered subdomain (e.g., `api`).
- `[word]` is replaced by each word in the mutation wordlist. Rules without `[word]` (e.g., `internal-[sub]`) are also supported and evaluated once per discovered subdomain.

Example `rules.txt`:
```text
[sub]-[word]
[word]-[sub]
[sub][word]
[sub].[word]
```

### Custom Words
Create a wordlist file with one word per line. Blank lines and lines starting with `#` are ignored.

Example `words.txt`:
```text
dev
prod
staging
v1
v2
test
```

Built-in rules:
```text
[sub]-[word]
[word]-[sub]
[sub][word]
[word][sub]
```

Built-in words: `dev`, `staging`, `prod`, `test`, `api`, `v1`, `v2`.

Run with custom rules:
```sh
reccedns -m s -d 1.1.1.1 -t example.com -w subdomains.txt --mutate-rules rules.txt --mutate-words words.txt
```
