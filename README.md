# Sharbh Hub (`srx-hub`)

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active (static signed `TUF` + `DSSE` catalog builder, SigV4 presigner, and `WASI 0.3` manifests)
* **Standard:** ASD-STE100 Issue 9

## Overview

`Tantrh/hub` builds `srx-hub`, a pure-Rust (`Apache-2.0`) static catalog publisher and verifier for Sharbh (`ADR-0014`).
It publishes a deterministic `< 2 MiB` signed catalog snapshot (`hub.sharbh.dev`) across Cloudflare Pages and Git sparse-index mirrors.
Canonical `Apache-2.0` themes, skills, and `Cedar` policy packs live in [Tantrh/catalog](https://github.com/Tantrh/catalog).
Multi-gigabyte model weight blobs stay federated on external HTTPS mirrors (Cloudflare R2, `OCI` 1.1 registries, S3, or Hugging Face mirrors).

## Trust Model and Rules

* **Single wire signature:** Uses `DSSE` v1.0 PAE with Ed25519 under a `TUF`-aligned hierarchy (offline M-of-N Root, per-class Targets, Snapshot, Timestamp, and Revocation Epoch).
* **Cross-class isolation:** A compromised theme key cannot sign a `Cedar` policy pack or `WASI 0.3` plugin.
* **Closed `P-13` SPDX allowlist:** Rejects copyleft and source-available metadata; permits `CC-BY-4.0` strictly on `ModelWeight` artifacts.
* **No public blind holdouts (`P-04`):** Rejects manifests marked `is_blind_holdout = true`.
* **Clean-room SigV4:** Signs R2/S3 `GET` presigned URLs in pure Rust with `HMAC-SHA256` and zero `aws-sdk-s3`.
* **`WASI 0.3` capability proofs:** Validates WIT world syntax, capability bounds, `Cedar` policy SHA-256 digests, and `.wasm` mirror URLs when `--allow-wasi-plugins` is set.

## Automated Static Build and Cloudflare Pages Deploy

Workflow [.github/workflows/pages.yml](.github/workflows/pages.yml) checks out [Tantrh/catalog](https://github.com/Tantrh/catalog), builds all eight origins (`sharbh-hub`, `sharbh-market`, `shulni-hub`, `shulni-market`, `shulni-app`, `prangri-hub`, `prangri-market`, `prangri-app`; `mandrh` stays staged until post-`MN-1`), verifies `TUF` + `DSSE` signatures and display shard digests, enforces `snapshot.json <= 2 MiB`, enforces `<= 120 KiB` gzip per HTML page, forbids `.js`, `.wasm`, `<script>`, inline `style=`, `<input type="search">`, and `/all/`, checks `default-src 'none'`, `img-src 'self'`, and `connect-src 'none'` in `_headers`, and runs an ephemeral-key dry-run publish across all eight origins on every run.
`app.sharbh.dev` stays on Cloudflare Tunnel behind Access.
It runs on push to `main`, on `repository_dispatch` (`catalog-updated`), every six hours (`cron: "17 */6 * * *"`), or via `workflow_dispatch` with `publish_live=true`.
It deploys live to Cloudflare Pages when `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` are set.
See [catalog/README.md](catalog/README.md) and [deploy/README.md](deploy/README.md) for secret names and bootstrap steps.

## Static Routes and Decoupled Display Shards (`FF-173`)

`srx-hub publish` and `srx-hub demo-publish` emit these `0 B JS` static routes:

* `shards/<facet>-p<n>.json`: Paginated display metadata (`<= 100` rows per shard). Only shard digests enter `TufSnapshotMetadata.display_shards`, keeping catalog growth outside the `< 2 MiB` snapshot limit.
* `p/<slug>/index.html` (`Market`) and `marketplace/p/<slug>/index.html` (`Hub`): Dedicated package detail pages with breadcrumb navigation, **Signed Mirrors**, and SHA-256-verified **Verified Signed Source** previews (`<= 16 KiB` UTF-8).
* `objects/<id><ext>` (`Hub`): SHA-256-verified primary mirror artifacts emitted when `--artifacts-dir` is supplied.
* `mark.svg`: Standalone SVG brand favicon served under `img-src 'self'`.
* `feed.xml`: RFC 4287 Atom 1.0 signed catalog feed.
* `sitemap.xml`, `robots.txt`, `llms.txt`, and immutable content-hashed `style-<sha256-12>.css`.

`Yanked` listings show a warning badge; `Tombstone` takedowns stay hidden from HTML pages and disable `srx plugin add`.

## Install (`0.0.1`)

Pre-GA `0.0.1` binaries, manifests, and multi-arch OCI images ship on every supported channel.

| Channel | Command |
| :--- | :--- |
| **Homebrew** | `brew tap Tantrh/tap && brew install Tantrh/tap/srx-hub` |
| **Scoop (Windows)** | `scoop bucket add sharbh https://github.com/Tantrh/scoop-bucket && scoop install sharbh/srx-hub` |
| **Verified POSIX Installer** | `curl -fsSL https://sharbh.dev/install.sh \| sh -s -- --tool hub` |
| **Verified PowerShell Installer** | `iwr -useb https://sharbh.dev/install.ps1 \| iex` (pass `-Tool hub`) |
| **Nix Flake** | `nix run github:Tantrh/hub -- --version` (or `github:Tantrh/packages#srx-hub`) |
| **WinGet, AUR, Chocolatey** | Manifests live at [Tantrh/packages](https://github.com/Tantrh/packages) |
| **`cargo-binstall`** | `[package.metadata.binstall]` in `Cargo.toml` |
| **OCI Container (`linux/amd64`, `arm64`)** | `docker run --rm ghcr.io/tantrh/hub:0.0.1 --version` |

Verify `SHA256SUMS.sig` with OpenSSH and `.srx/allowed_signers` (principal `sarvex@hub`), or verify SLSA v1 provenance:

```sh
ssh-keygen -Y verify -f .srx/allowed_signers -I sarvex@hub -n file -s SHA256SUMS.sig < SHA256SUMS
gh attestation verify <archive-file> --repo Tantrh/hub
gh attestation verify oci://ghcr.io/tantrh/hub:0.0.1 --owner Tantrh
```

## Quick Start

Generate a `0600` CSPRNG Ed25519 signing seed inside `./keys` without printing the secret:

```text
srx-hub keygen --keys-dir ./keys --key-id root-1
```

Pack the five Trinity catalog seeds (`root-1`, `themes-1`, `skills-1`, `policies-1`, `evals-1`) into one `0600` `SRX_HUB_KEYS_JSON` file without printing secrets:

```text
srx-hub pack-keys --keys-dir ./keys --out ./srx-hub-keys.json
```

Unpack `SRX_HUB_KEYS_JSON` into `0600` `.key` files atomically without printing secrets:

```text
srx-hub unpack-keys --keys-dir ./keys --env SRX_HUB_KEYS_JSON --force
```

Audit a catalog file and verify every local artifact digest, byte size, SPDX license, and mirror URL:

```text
srx-hub catalog-check --catalog ./catalog.json --artifacts-dir .
```

Publish a signed static `< 2 MiB` catalog with verified `/objects/` mirrors, `/p/<slug>/` detail pages, `/mark.svg`, `/feed.xml`, immutable CSS, and `_headers` (`0 B JS`):

```text
srx-hub publish --catalog ./catalog.json --keys-dir ./keys --artifacts-dir . --out ./dist --now-utc 1800000000
```

Presign a read-only R2 `GET` URL using environment variables `SRX_HUB_R2_ACCESS_KEY_ID` and `SRX_HUB_R2_SECRET_ACCESS_KEY` (never pass secrets on the command line):

```text
srx-hub presign --host bucket.r2.cloudflarestorage.com --path /weights/model.gguf --region auto --amz-date 20261223T120000Z --expires 900
```

Verify a static signed snapshot and its decoupled display shards offline (`srx hub verify`, `search`, and `diff` default to the pinned live Trinity `root-1` key):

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
