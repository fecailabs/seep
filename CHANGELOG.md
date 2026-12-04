# Changelog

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
