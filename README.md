# Sharbh Hub (`srx-hub`)

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active (static signed `TUF` + `DSSE` catalog builder, SigV4 presigner, and `WASI 0.3` manifests)
* **Standard:** ASD-STE100 Issue 9

## Overview

`SharbhDev/hub` builds `srx-hub`, a pure-Rust (`Apache-2.0`) static catalog publisher and verifier for Sharbh (`ADR-0014`).
It publishes a deterministic `< 2 MiB` signed catalog snapshot (`hub.sharbh.dev`) across Cloudflare Pages and Git sparse-index mirrors.
Multi-gigabyte model weight blobs stay federated on external HTTPS mirrors (Cloudflare R2, `OCI` 1.1 registries, S3, or Hugging Face mirrors).

## Trust Model and Rules

* **Single wire signature:** Uses `DSSE` v1.0 PAE with Ed25519 under a `TUF`-aligned hierarchy (offline M-of-N Root, per-class Targets, Snapshot, Timestamp, and Revocation Epoch).
* **Cross-class isolation:** A compromised theme key cannot sign a `Cedar` policy pack or `WASI 0.3` plugin.
* **Closed `P-13` SPDX allowlist:** Rejects copyleft and source-available metadata; permits `CC-BY-4.0` strictly on `ModelWeight` artifacts.
* **No public blind holdouts (`P-04`):** Rejects manifests marked `is_blind_holdout = true`.
* **Clean-room SigV4:** Signs R2/S3 `GET` presigned URLs in pure Rust with `HMAC-SHA256` and zero `aws-sdk-s3`.
* **`WASI 0.3` capability proofs:** Validates WIT world syntax, capability bounds, `Cedar` policy SHA-256 digests, and `.wasm` mirror URLs when `--allow-wasi-plugins` is set.

## Quick Start

Verify a static signed snapshot offline:

```text
srx-hub verify --snapshot ./dist/snapshot.json --root ./dist/root.json --allow-wasi-plugins
```

Emit a demo static catalog snapshot with Cloudflare Pages `_headers`:

```text
srx-hub demo-publish --out ./dist
```

Run the verification suite:

```text
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
