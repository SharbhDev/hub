# Sharbh Hub Catalog Directory

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

## Purpose

Canonical source artifacts and Trinity catalog files (`catalog.json`, `shulni.json`, `prangri.json`) live in [SharbhDev/catalog](https://github.com/SharbhDev/catalog).
`.github/workflows/pages.yml` checks out `SharbhDev/catalog` into `_catalog/` automatically during CI builds.
For each Trinity brand (`sharbh`, `shulni`, `prangri`), the workflow resolves catalog files in this order:

1. `catalog/${brand}.json`
2. `catalog/catalog.json` (for `sharbh` only)
3. `_catalog/${brand}.json`
4. `_catalog/catalog.json` (for `sharbh` only)

Place local override files here only when testing a candidate catalog before pushing to `SharbhDev/catalog`.
Do not commit private Ed25519 signing keys to Git.

## Required GitHub Secrets and Variables

* **`SRX_HUB_KEYS_JSON` (Secret):** JSON object mapping each `<key_id>` in the catalog file to its 64-character lowercase hex Ed25519 signing seed. The workflow writes temporary `0600` files inside `$RUNNER_TEMP/hub-keys` and deletes them in an `if: always()` step.
* **`HUB_PAGES_ENABLED` (Repository Variable):** Set to `true` only after configuring Cloudflare Pages.
* **`CLOUDFLARE_API_TOKEN` (Secret):** Scoped Cloudflare API token with Pages Edit permission.
* **`CLOUDFLARE_ACCOUNT_ID` (Secret):** Target Cloudflare account identifier for the six Trinity Pages projects.

## Fallback and Dry-Run Verification

When `SRX_HUB_KEYS_JSON` is absent, `.github/workflows/pages.yml` emits deterministic `demo-publish` snapshots for all six Trinity origins.
Every `pages.yml` run also runs a dry-run publish and verify pass over `_catalog/` with ephemeral keys even without `SRX_HUB_KEYS_JSON`.
