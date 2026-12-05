# Changelog

## 0.6.0

- Added `-tamper`: payload transforms applied to every injected request, so a
  confirmed injection and its extraction survive naive input filters —
  `space2comment`, `randomcase`, `equaltolike` and `versioned` (MySQL
  `/*! */`), composable in order.
- Added `-dump-all`: dump every non-system table of a database in one run.
- Added `-csv`: render dumps as CSV, with the database and table as leading
  columns, suitable for a file or a pipe.
- System databases and schemas (information_schema, mysql, pg_catalog, msdb,
  Oracle dictionary schemas, `sqlite_%`, and the rest) are now filtered from
  `-dbs`, `-tables` and `-dump-all` by default; `-system` includes them.

## 0.5.0

- Added arbitrary extraction with `-sql-query`: read the scalar result of any SQL
  expression through the injection.
- Added credential and privilege enumeration: `-users` lists database accounts,
  `-passwords` lists accounts with their stored password hashes (mysql.user,
  pg_shadow, sys.sql_logins, sys.user$), and `-is-dba` reports whether the current
  user is an administrator.
- Added `-file-read` to read a server-side file through the injection
  (LOAD_FILE on MySQL, pg_read_file on PostgreSQL, OPENROWSET on SQL Server).
- Added `-start` to begin a dump at a row offset, alongside `-limit`.

## 0.4.0

- Added a data-extraction engine. Once a parameter is confirmed injectable, seep
  reuses the same injection point to read the database out: `-banner` (version,
  current database, current user, host), `-dbs`, `-tables`, `-columns` and
  `-dump`, scoped with `-D`, `-T`, `-C` and bounded by `-limit`.
- Four extraction channels, selected automatically fastest-first or forced with
  `-channel`: union (in-band, full strings), error-based (extractvalue chunking
  for MySQL, cast-error leakage for PostgreSQL and SQL Server), boolean-blind and
  time-blind (binary-search inference over length and each character, with the
  character positions resolved concurrently).
- Engine-aware SQL for MySQL/MariaDB, PostgreSQL, Microsoft SQL Server, Oracle and
  SQLite, each with its own metadata catalogue, string functions, row pagination
  and schema scoping, fingerprinted from the target rather than trusted from the
  detection label.
- Added "function/column/table not found" messages to the error-signature set for
  MySQL, PostgreSQL, SQL Server and SQLite, and the blind oracle now treats any
  database error as a false condition, so a syntax error can no longer read as a
  true page.

## 0.3.1

- Fixed a false positive in error-based detection: the injected extraction marker is now
  confirmed only inside an actual database error (a tilde-prefixed `~marker` from
  extractvalue/updatexml, or the marker together with a database error signature), not
  merely reflected anywhere in the response body.


## 0.3.0

- Injection points extended beyond query and form parameters to JSON request-body string
  leaves, common request headers (User-Agent, Referer, X-Forwarded-For/Host) and cookie
  values, which are frequent real-world SQL injection sinks.

## 0.2.0

- Boolean-based detection now calibrates its decision against a two-request baseline noise
  floor and normalises out the echoed injection value, removing false positives from
  reflected payloads and false negatives on dynamic pages.
- Error-based detection adds marker-carrying extraction payloads (extractvalue, updatexml,
  cast and convert) that confirm by echoing an injected marker and no longer disable
  themselves when the baseline already contains a database error.
- Boolean payloads now include OR-based variants, which reveal injection on endpoints whose
  base query returns an empty result set.
- Time-based detection confirms with a doubled-delay scaling check, rejecting constant
  slow endpoints and load-induced jitter.
- Union column counting detects the boundary by response divergence as well as errors and
  reports an unknown count rather than guessing twelve.

## 0.1.0

Initial release.

- Error-based detection across six database engines with documentation-derived signatures.
- Boolean-based blind detection using response-similarity inference with a two-round confirmation.
- Time-based blind detection with a reproduced-delay confirmation to suppress jitter false positives.
- Union-based detection via order-by column counting and marker reflection.
- Query-string and application/x-www-form-urlencoded body parameters across multiple quote contexts.
- Selectable techniques, repeatable headers, cookies, proxy, method override and insecure TLS.
- Concurrent scanning with per-worker delay and adaptive timeout for time-based tests.
- Human-readable and JSON output.
