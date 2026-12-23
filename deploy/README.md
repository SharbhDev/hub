# Trinity Cloudflare Pages and `TUF` Key Bootstrap (`srx-hub`)

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

## Six Trinity Cloudflare Pages Projects

Create six Cloudflare Pages projects before live deploy:

| Project Name | Custom Domain | Catalog Source (`SharbhDev/catalog`) |
| :--- | :--- | :--- |
| `sharbh-hub` | `https://hub.sharbh.dev/` | `catalog.json` |
| `sharbh-market` | `https://market.sharbh.dev/` | `catalog.json` |
| `shulni-hub` | `https://hub.shulni.dev/` | `shulni.json` |
| `shulni-market` | `https://market.shulni.dev/` | `shulni.json` |
| `prangri-hub` | `https://hub.prangri.dev/` | `prangri.json` |
| `prangri-market` | `https://market.prangri.dev/` | `prangri.json` |

## `TUF` Signing Key Bootstrap

1. Generate the five isolated Ed25519 signing seeds inside a `0700` directory:

```text
mkdir -p ./hub-keys && chmod 700 ./hub-keys
for k in root-1 themes-1 skills-1 policies-1 evals-1; do
  srx-hub keygen --keys-dir ./hub-keys --key-id "$k"
done
```

2. Pack the five seeds into one `0600` JSON secret file without printing secrets to stdout:

```text
srx-hub pack-keys --keys-dir ./hub-keys --out ./srx-hub-keys.json
```

3. Upload the packed file to GitHub Actions secret `SRX_HUB_KEYS_JSON`:

```text
gh secret set SRX_HUB_KEYS_JSON -R SharbhDev/hub < ./srx-hub-keys.json
```

4. Delete the packed local JSON file after upload:

```text
rm -f ./srx-hub-keys.json
```

## Cloudflare Secrets and Live Dispatch

1. Store a scoped Cloudflare Pages Edit API token in `CLOUDFLARE_API_TOKEN` on `SharbhDev/hub`.
2. Store the target Cloudflare account identifier in `CLOUDFLARE_ACCOUNT_ID` on `SharbhDev/hub`.
3. Trigger `.github/workflows/pages.yml` with `publish_live=true` to deploy all six origins.
4. Verify each live signed snapshot with `srx`:

```text
srx hub sync --brand sharbh --egress-tier internet_relay --root ./root.json --dest ./sharbh-snapshot.json
srx hub sync --brand shulni --egress-tier internet_relay --root ./root.json --dest ./shulni-snapshot.json
srx hub sync --brand prangri --egress-tier internet_relay --root ./root.json --dest ./prangri-snapshot.json
```

## Key Rotation and Offline Root Rules

* Keep an encrypted offline backup of `root-1.key` outside Git and outside CI runners.
* Never commit `.key` files or packed `srx-hub-keys.json` files to Git.
* Increment `root_version` and `revocation_epoch` in `SharbhDev/catalog` on every key rotation.
* Re-run `srx-hub pack-keys` and replace `SRX_HUB_KEYS_JSON` after rotation.
