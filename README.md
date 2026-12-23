# Sharbh Hub (`srx-hub`)

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active (static signed `TUF` + `DSSE` catalog builder, SigV4 presigner, and `WASI 0.3` manifests)
* **Standard:** ASD-STE100 Issue 9

## Overview

`SharbhDev/hub` builds `srx-hub`, a pure-Rust (`Apache-2.0`) static catalog publisher and verifier for Sharbh (`ADR-0014`).
It publishes a deterministic `< 2 MiB` signed catalog snapshot (`hub.sharbh.dev`) across Cloudflare Pages and Git sparse-index mirrors.
Canonical `Apache-2.0` themes, skills, and `Cedar` policy packs live in [SharbhDev/catalog](https://github.com/SharbhDev/catalog).
Multi-gigabyte model weight blobs stay federated on external HTTPS mirrors (Cloudflare R2, `OCI` 1.1 registries, S3, or Hugging Face mirrors).

## Trust Model and Rules

* **Single wire signature:** Uses `DSSE` v1.0 PAE with Ed25519 under a `TUF`-aligned hierarchy (offline M-of-N Root, per-class Targets, Snapshot, Timestamp, and Revocation Epoch).
* **Cross-class isolation:** A compromised theme key cannot sign a `Cedar` policy pack or `WASI 0.3` plugin.
* **Closed `P-13` SPDX allowlist:** Rejects copyleft and source-available metadata; permits `CC-BY-4.0` strictly on `ModelWeight` artifacts.
* **No public blind holdouts (`P-04`):** Rejects manifests marked `is_blind_holdout = true`.
* **Clean-room SigV4:** Signs R2/S3 `GET` presigned URLs in pure Rust with `HMAC-SHA256` and zero `aws-sdk-s3`.
* **`WASI 0.3` capability proofs:** Validates WIT world syntax, capability bounds, `Cedar` policy SHA-256 digests, and `.wasm` mirror URLs when `--allow-wasi-plugins` is set.

## Automated Static Build and Cloudflare Pages Deploy

Workflow [.github/workflows/pages.yml](.github/workflows/pages.yml) checks out [SharbhDev/catalog](https://github.com/SharbhDev/catalog), builds all six Trinity origins (`sharbh`, `shulni`, `prangri` × `hub`, `market`), verifies `TUF` + `DSSE` signatures and display shard digests, enforces `snapshot.json <= 2 MiB`, enforces `<= 120 KiB` gzip per HTML page, forbids `.js`, `.wasm`, `<script>`, inline `style=`, `<input type="search">`, and `/all/`, checks `default-src 'none'` and `connect-src 'none'` in `_headers`, and runs an ephemeral-key dry-run publish across all six origins on every run.
It deploys live to Cloudflare Pages when `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` are set (on push to `main` or explicit `workflow_dispatch` with `publish_live=true`).
See [catalog/README.md](catalog/README.md) and [deploy/README.md](deploy/README.md) for secret names and bootstrap steps.

## Decoupled Marketplace Display Shards (`FF-173`)

`srx-hub publish` and `srx-hub demo-publish` emit paginated display metadata under `shards/<shard_id>.json` (`<= 100` rows per shard) and static `0 B JS` HTML under `marketplace/<shard_id>/index.html` with inline `<details id="<slug>">` and CSS `:target`. Only shard digests enter `TufSnapshotMetadata.display_shards`, so catalog growth stays outside the `< 2 MiB` snapshot limit. `Yanked` listings show a warning badge; `Tombstone` takedowns stay hidden from HTML pages and disable `srx plugin add`.

## Quick Start

Generate a `0600` CSPRNG Ed25519 signing seed inside `./keys` without printing the secret:

```text
srx-hub keygen --keys-dir ./keys --key-id root-1
```

Pack the five Trinity catalog seeds (`root-1`, `themes-1`, `skills-1`, `policies-1`, `evals-1`) into one `0600` `SRX_HUB_KEYS_JSON` file without printing secrets:

```text
srx-hub pack-keys --keys-dir ./keys --out ./srx-hub-keys.json
```

Audit a catalog file and verify every local artifact digest, byte size, SPDX license, and mirror URL:

```text
srx-hub catalog-check --catalog ./catalog.json --artifacts-dir .
```

Publish a signed static `< 2 MiB` catalog (`root.json`, `snapshot.json`, `index.json`, `index.html`, `style.css`, and `_headers` with `0 B JS`):

```text
srx-hub publish --catalog ./catalog.json --keys-dir ./keys --out ./dist --now-utc 1800000000
```

Presign a read-only R2 `GET` URL using environment variables `SRX_HUB_R2_ACCESS_KEY_ID` and `SRX_HUB_R2_SECRET_ACCESS_KEY` (never pass secrets on the command line):

```text
srx-hub presign --host bucket.r2.cloudflarestorage.com --path /weights/model.gguf --region auto --amz-date 20261223T120000Z --expires 900
```

Verify a static signed snapshot and its decoupled display shards offline:

```text
srx-hub verify --snapshot ./dist/snapshot.json --root ./dist/root.json --shards-dir ./dist/shards --allow-wasi-plugins
```

Emit a demo static catalog snapshot with Cloudflare Pages `_headers`:

```text
srx-hub demo-publish --out ./dist
```

Compute `BEP 52` WebSeed piece hashes, Merkle root, linear `SHA-256`, and a copyable `srx hub webseed-pull` command:

```text
srx-hub webseed-hash --file ./weights.gguf --piece-length 16384 --url https://hub.sharbh.dev/webseed/weights.gguf
```

Run the verification suite:

```text
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
