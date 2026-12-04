# Changelog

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
