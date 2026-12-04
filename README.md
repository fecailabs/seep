# seep

A fast, dependency-free SQL injection scanner. seep tests every query and body parameter
with four complementary techniques — error-based, boolean-based blind, time-based blind
and union-based — across multiple quote contexts, and confirms each finding before
reporting it.

## Features

- **Error-based** detection with marker-carrying extraction payloads (extractvalue,
  updatexml, cast and convert) confirmed by the echoed marker, backed by error-message
  signatures for MySQL/MariaDB, PostgreSQL, Microsoft SQL Server, Oracle, SQLite and IBM
  Db2 drawn from each engine's own diagnostics.
- **Boolean-based blind** detection that calibrates against a two-request baseline noise
  floor, normalises out the echoed injection value, adds OR-based payloads and confirms
  over two independent rounds, so it survives dynamic pages and reflected input.
- **Time-based blind** detection that injects an engine-specific delay and requires the
  slow response to reproduce, suppressing network-jitter false positives.
- **Union-based** detection that counts columns with order-by probing and confirms a
  reflected marker.
- Query-string and `application/x-www-form-urlencoded` body parameters, across numeric,
  single-quote, double-quote and parenthesis contexts.
- Selectable techniques, repeatable headers, cookies, method override, proxy, insecure
  TLS, concurrency and per-worker delay.
- Human-readable and JSON output.
- A single static binary with no third-party dependencies.

## Install

```bash
go install github.com/fecailabs/seep@latest
```

Or build from source:

```bash
git clone https://github.com/fecailabs/seep
cd seep
go build -o seep .
```

## Usage

```bash
seep "https://target.example/item?id=1&cat=books"
```

Read targets from standard input:

```bash
cat urls.txt | seep
```

Test body parameters:

```bash
seep -d "user=admin&id=1" "https://target.example/login"
```

Select techniques and emit JSON:

```bash
seep -technique bt -json "https://target.example/item?id=1"
```

### Options

| Flag | Description |
| --- | --- |
| `-d` | Request body; enables POST parameter testing |
| `-X` | HTTP method override |
| `-H` | Custom header, repeatable |
| `-b` | Cookie header |
| `-p` | Comma-separated parameters to test (default: all) |
| `-technique` | Techniques to use: `b` boolean, `e` error, `t` time, `u` union (default `bet`) |
| `-dt` | Seconds of injected delay for time-based tests (default 5) |
| `-c` | Concurrent requests (default 20) |
| `-t` | Per-request timeout in seconds (default 15) |
| `-delay` | Milliseconds between requests per worker |
| `-k` | Skip TLS certificate verification |
| `-proxy` | HTTP or SOCKS proxy URL |
| `-a` | User-Agent |
| `-json` | Write results as JSON |
| `-o` | Write output to a file |
| `-nc` | Disable coloured output |
| `-q` | Suppress the banner |
| `-version` | Print the version and exit |

## Techniques

seep tests each parameter with the selected techniques in order and stops at the first
confirmed result for that parameter. Error-based and boolean-based tests are cheap;
time-based tests are gated behind an adaptive timeout and a reproduced-delay check;
union-based tests run only when requested.

## Scope

seep is for authorised security testing and research. Only test applications you own or
are explicitly permitted to assess.

## License

MIT, see [LICENSE](LICENSE).
