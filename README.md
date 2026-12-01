# har-redact

[![CI](https://github.com/JangYS0/har-redact/actions/workflows/ci.yml/badge.svg)](https://github.com/JangYS0/har-redact/actions/workflows/ci.yml) ![Node >=18](https://img.shields.io/badge/node-%3E%3D18-339933?style=flat-square) ![Zero Dependencies](https://img.shields.io/badge/dependencies-0-0f172a?style=flat-square) ![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)

Zero-dependency CLI and ESM helper for scrubbing secrets from Chrome/Firefox/Edge **HAR 1.2** network captures before attaching them to Jira tickets, GitHub issues, or vendor support emails.

Need a visual waterfall timeline + one-click redaction without installing Node? Use the client-side browser companion (0 bytes uploaded): **[https://global-utils.com/en/har-analyzer](https://global-utils.com/en/har-analyzer)** (한국어: **[https://global-utils.com/ko/har-analyzer](https://global-utils.com/ko/har-analyzer)**).

## Why Chrome's Built-In "Sanitized HAR" Still Leaks Credentials

Starting in Chrome 130+, DevTools redacts `Cookie`, `Set-Cookie`, and `Authorization` headers by default when exporting a HAR. In real production apps, four high-risk surfaces still remain in plain text inside the exported `.har` JSON:

1. **Custom API & CSRF Headers:** `X-API-Key`, `X-Auth-Token`, `X-CSRF-Token`, `X-Amz-Security-Token`
2. **URL Query Parameters:** Presigned S3 URLs, WebSocket auth tickets, OAuth callbacks (`?token=`, `?code=`, `?api_key=`, `?X-Amz-Signature=`)
3. **`request.postData.text` JSON / GraphQL Variables:** Login payloads, `refresh_token` mutations, client secrets
4. **`response.content.text` JSON Bodies:** Newly minted `access_token` / `id_token` JWT strings returned by auth endpoints

`har-redact` scrubs all four while keeping HTTP status codes, `timings` (`blocked`, `dns`, `ssl`, `wait`, `receive`), and payload byte sizes intact so performance debugging still works.

## Quick Start

```bash
# Run built-in demo
node cli.mjs --demo

# Scrub a HAR file in place -> session.clean.har
node cli.mjs session.har

# Also strip all response bodies for minimal file size
node cli.mjs session.har session.clean.har --drop-bodies
```

## Related Zero-Upload Browser Utilities

- **[HAR Waterfall Analyzer & Sanitizer](https://global-utils.com/en/har-analyzer)** — Inspect TTFB bottlenecks, slow assets, and scrub HAR files in browser RAM
- **[Apache Parquet Viewer](https://global-utils.com/en/parquet-viewer)** — Inspect Parquet schema & rows locally without uploading files
- **[PostgreSQL EXPLAIN Visualizer](https://global-utils.com/en/sql-explain-visualizer)** — Flamegraph for `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)`
- **[LLM GPU VRAM Calculator](https://global-utils.com/en/gpu-vram-calculator)** — Exact GQA vs. DeepSeek MLA KV cache sizing

## License

MIT
