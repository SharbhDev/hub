# Sharbh Hub Catalog Directory

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

## Purpose

Canonical source artifacts and `catalog.json` live in [SharbhDev/catalog](https://github.com/SharbhDev/catalog).
Copy or sync `catalog.json` from that repository here to enable signed builds in `.github/workflows/pages.yml`.
Do not commit private Ed25519 signing keys to Git.

## Required GitHub Secrets and Variables

* **`SRX_HUB_KEYS_JSON` (Secret):** JSON object mapping each `<key_id>` in `catalog.json` to its 64-character lowercase hex Ed25519 signing seed. The workflow writes temporary `0600` files inside `$RUNNER_TEMP/hub-keys` and deletes them in an `if: always()` step.
* **`HUB_PAGES_ENABLED` (Repository Variable):** Set to `true` only after configuring Cloudflare Pages.
* **`CLOUDFLARE_API_TOKEN` (Secret):** Scoped Cloudflare API token with Pages Edit permission.
* **`CLOUDFLARE_ACCOUNT_ID` (Secret):** Target Cloudflare account identifier for project `sharbh-hub`.

## Fallback Behavior

When `catalog/catalog.json` or `SRX_HUB_KEYS_JSON` is absent, `.github/workflows/pages.yml` builds and verifies a deterministic `demo-publish` snapshot without deploying live.
