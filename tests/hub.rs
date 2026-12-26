use ed25519_dalek::SigningKey;
use hub::dsse::{DsseError, TufRoleDelegation, sign_dsse_envelope};
use hub::marketplace::{CatalogListingMeta, build_marketplace_shards};
use hub::ops::{
    CatalogPublishSpec, HubOpsError, R2_ACCESS_KEY_ENV, R2_SECRET_KEY_ENV, presign_from_env,
    publish_catalog_from_files,
};
use hub::publish::{HUB_PAGES_HEADERS, HUB_STATIC_CSS, emit_static_hub_dir};
use hub::sigv4::{SigV4Error, SigV4PresignRequest, presign_r2_get_url};
use hub::tuf::{
    HUB_DEFAULT_TAP_ID, HUB_DSSE_MANIFEST_PAYLOAD_TYPE, HUB_MAX_DISPLAY_SHARD_GZIP_BYTES,
    HUB_SNAPSHOT_SCHEMA_VERSION, HubArtifactClass, HubError, HubListingStatus, HubManifest,
    HubSnapshotSigningKeys, HubSnapshotVersions, HubVerifyOptions, MirrorLocator, TufClientState,
    TufRevocationMetadata, TufRootMetadata, WasiCapabilityProof, build_signed_hub_snapshot,
    build_signed_hub_snapshot_with_shards, sha256_hex_lower, validate_display_shard,
    verify_static_hub_snapshot,
};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

fn key_hex(sk: &SigningKey) -> String {
    sk.verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn fixture_root() -> (
    TufRootMetadata,
    SigningKey,
    SigningKey,
    SigningKey,
    SigningKey,
) {
    let root_sk = SigningKey::from_bytes(&[1u8; 32]);
    let cedar_sk = SigningKey::from_bytes(&[2u8; 32]);
    let theme_sk = SigningKey::from_bytes(&[3u8; 32]);
    let wasi_sk = SigningKey::from_bytes(&[4u8; 32]);
    let mut keys = BTreeMap::new();
    keys.insert("root-1".to_owned(), key_hex(&root_sk));
    keys.insert("cedar-1".to_owned(), key_hex(&cedar_sk));
    keys.insert("theme-1".to_owned(), key_hex(&theme_sk));
    keys.insert("wasi-1".to_owned(), key_hex(&wasi_sk));
    let mut targets = BTreeMap::new();
    targets.insert(
        HubArtifactClass::CedarPolicyPack,
        TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["cedar-1".to_owned()],
        },
    );
    targets.insert(
        HubArtifactClass::Theme,
        TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["theme-1".to_owned()],
        },
    );
    targets.insert(
        HubArtifactClass::WasiPlugin,
        TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["wasi-1".to_owned()],
        },
    );
    let root_del = TufRoleDelegation {
        threshold: 1,
        key_ids: vec!["root-1".to_owned()],
    };
    let root = TufRootMetadata {
        schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
        version: 1,
        expires_utc_secs: 2_000_000_000,
        keys,
        root: root_del.clone(),
        timestamp: root_del.clone(),
        snapshot: root_del.clone(),
        revocation: root_del,
        targets,
    };
    (root, root_sk, cedar_sk, theme_sk, wasi_sk)
}

#[test]
fn static_hub_snapshot_publish_verify_and_wasi_proof_guards() {
    let (root, root_sk, cedar_sk, theme_sk, wasi_sk) = fixture_root();
    let rev = TufRevocationMetadata {
        epoch: 1,
        expires_utc_secs: 2_000_000_000,
        revoked_key_ids: vec![],
        revoked_manifest_sha256s: vec![],
    };
    let cedar = HubManifest {
        schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
        id: "policies-cedar/airgap".to_owned(),
        class: HubArtifactClass::CedarPolicyPack,
        version: "1.0.0".to_owned(),
        license_spdx: "Apache-2.0".to_owned(),
        sha256: sha256_hex_lower(b"cedar"),
        byte_size: 1024,
        chunk_size: 0,
        chunk_sha256s: vec![],
        mirrors: vec![MirrorLocator {
            url: "https://hub.sharbh.dev/objects/policies-cedar/airgap.tar".to_owned(),
            commit_oid: None,
            provider: "r2".to_owned(),
        }],
        canonical_chat_template: None,
        is_blind_holdout: false,
        wasi_capability_proof: None,
    };
    let wasi = HubManifest {
        schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
        id: "plugins-wasi/fmt-helper".to_owned(),
        class: HubArtifactClass::WasiPlugin,
        version: "0.4.0".to_owned(),
        license_spdx: "Apache-2.0".to_owned(),
        sha256: sha256_hex_lower(b"wasm-bytes"),
        byte_size: 8192,
        chunk_size: 0,
        chunk_sha256s: vec![],
        mirrors: vec![MirrorLocator {
            url: "https://hub.sharbh.dev/objects/plugins-wasi/fmt-helper.wasm".to_owned(),
            commit_oid: None,
            provider: "r2".to_owned(),
        }],
        canonical_chat_template: None,
        is_blind_holdout: false,
        wasi_capability_proof: Some(WasiCapabilityProof {
            wit_world: "sharbh:core/tool-host@1.0.0".to_owned(),
            declared_capabilities: vec!["blob_read".to_owned(), "tool_invoke:fmt.check".to_owned()],
            cedar_policy_sha256: sha256_hex_lower(b"permit(principal, action, resource);"),
            max_fuel_budget: 250_000,
            max_linear_memory_bytes: 32 * 1024 * 1024,
            max_wall_timeout_ms: 10_000,
            max_table_elements: 1_024,
        }),
    };
    let mut tkeys = BTreeMap::new();
    tkeys.insert(
        HubArtifactClass::CedarPolicyPack,
        vec![("cedar-1", &cedar_sk)],
    );
    tkeys.insert(HubArtifactClass::Theme, vec![("theme-1", &theme_sk)]);
    tkeys.insert(HubArtifactClass::WasiPlugin, vec![("wasi-1", &wasi_sk)]);
    let mut tvers = BTreeMap::new();
    tvers.insert(HubArtifactClass::CedarPolicyPack, 1);
    tvers.insert(HubArtifactClass::WasiPlugin, 1);
    let snap = build_signed_hub_snapshot(
        &root,
        &rev,
        &[cedar.clone(), wasi],
        &HubSnapshotVersions {
            generated_utc_secs: 1_800_000_000,
            expires_utc_secs: 2_000_000_000,
            timestamp_version: 1,
            snapshot_version: 1,
            targets_versions: tvers,
        },
        &HubSnapshotSigningKeys {
            root: vec![("root-1", &root_sk)],
            timestamp: vec![("root-1", &root_sk)],
            snapshot: vec![("root-1", &root_sk)],
            revocation: vec![("root-1", &root_sk)],
            targets: tkeys,
        },
    )
    .unwrap_or_else(|e| panic!("build snapshot: {e}"));

    let out_dir = std::env::temp_dir().join(format!("srx-hub-publish-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out_dir);
    let snap_len =
        emit_static_hub_dir(&out_dir, &root, &snap).unwrap_or_else(|e| panic!("publish: {e}"));
    assert!(snap_len < 2 * 1024 * 1024);
    assert_eq!(
        std::fs::read_to_string(out_dir.join("_headers")).unwrap_or_default(),
        HUB_PAGES_HEADERS
    );
    let snap_json = std::fs::read(out_dir.join("snapshot.json")).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&out_dir);

    // Default (allow_wasi_plugins = false) rejects WASI plugin.
    assert!(matches!(
        verify_static_hub_snapshot(
            &snap_json,
            &root,
            &TufClientState::default(),
            1_800_000_001,
            HubVerifyOptions::default(),
        ),
        Err(HubError::WasiPluginDisabled { .. })
    ));

    // Phase 4 opt-in succeeds.
    let verified = verify_static_hub_snapshot(
        &snap_json,
        &root,
        &TufClientState::default(),
        1_800_000_001,
        HubVerifyOptions {
            allow_wasi_plugins: true,
        },
    )
    .unwrap_or_else(|e| panic!("verify with wasi: {e}"));
    assert_eq!(verified.manifests.len(), 2);

    // Cross-class key violation: Theme key signing CedarPolicyPack rejected.
    let mut bad_snap = snap;
    let c_bytes = serde_json::to_vec(&cedar).unwrap_or_default();
    let evil_env = sign_dsse_envelope(
        HUB_DSSE_MANIFEST_PAYLOAD_TYPE,
        &c_bytes,
        &[("theme-1", &theme_sk)],
    )
    .unwrap_or_else(|e| panic!("sign evil: {e}"));
    bad_snap.manifest_envelopes.insert(cedar.id, evil_env);
    let bad_json = serde_json::to_vec(&bad_snap).unwrap_or_default();
    assert!(matches!(
        verify_static_hub_snapshot(
            &bad_json,
            &root,
            &TufClientState::default(),
            1_800_000_001,
            HubVerifyOptions {
                allow_wasi_plugins: true,
            },
        ),
        Err(HubError::Dsse(DsseError::CrossClassKeyViolation { .. }))
    ));
}

#[test]
fn sigv4_presigner_is_deterministic_and_bounds_expiry() {
    let secret = Zeroizing::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned());
    let req = SigV4PresignRequest {
        host: "bucket.r2.cloudflarestorage.com",
        path: "/weights/qwen3-coder.gguf",
        region: "auto",
        service: "s3",
        access_key_id: "AKIAIOSFODNN7EXAMPLE",
        secret_access_key: &secret,
        amz_date: "20261223T120000Z",
        expires_secs: 900,
    };
    let u1 = presign_r2_get_url(&req).unwrap_or_else(|e| panic!("presign: {e}"));
    let u2 = presign_r2_get_url(&req).unwrap_or_else(|e| panic!("presign: {e}"));
    assert_eq!(u1, u2);
    assert!(u1.starts_with("https://bucket.r2.cloudflarestorage.com/weights/qwen3-coder.gguf?"));
    assert!(u1.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
    assert!(u1.contains("&X-Amz-Signature="));

    let bad = SigV4PresignRequest {
        expires_secs: 7_200,
        ..req
    };
    assert!(matches!(
        presign_r2_get_url(&bad),
        Err(SigV4Error::InvalidExpiry)
    ));
}

#[test]
fn ops_publish_static_html_escaping_and_env_only_presign() {
    let dir = std::env::temp_dir().join(format!("srx_hub_ops_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let keys_dir = dir.join("keys");
    let out_dir = dir.join("dist");
    std::fs::create_dir_all(&keys_dir).unwrap_or_else(|e| panic!("mkdir keys: {e}"));

    let root_key_path = keys_dir.join("root-1.key");
    let theme_key_path = keys_dir.join("theme-1.key");
    std::fs::write(&root_key_path, format!("{}\n", "01".repeat(32)))
        .unwrap_or_else(|e| panic!("write root key: {e}"));
    std::fs::write(&theme_key_path, format!("{}\n", "02".repeat(32)))
        .unwrap_or_else(|e| panic!("write theme key: {e}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root_key_path, std::fs::Permissions::from_mode(0o644))
            .unwrap_or_else(|e| panic!("chmod 644: {e}"));
        std::fs::set_permissions(&theme_key_path, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod 600: {e}"));
    }

    let mut target_delegations = BTreeMap::new();
    target_delegations.insert(
        HubArtifactClass::Theme,
        TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["theme-1".to_owned()],
        },
    );
    let spec = CatalogPublishSpec {
        root_version: 1,
        snapshot_version: 1,
        timestamp_version: 1,
        revocation_epoch: 1,
        expires_utc_secs: 2_000_000_000,
        root_threshold: 1,
        root_key_ids: vec!["root-1".to_owned()],
        target_delegations,
        revoked_key_ids: vec![],
        revoked_manifest_sha256s: vec![],
        tap_id: HUB_DEFAULT_TAP_ID.to_owned(),
        listings: vec![],
        manifests: vec![HubManifest {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            id: "themes/dark<script>&test".to_owned(),
            class: HubArtifactClass::Theme,
            version: "1.0.0".to_owned(),
            license_spdx: "MIT".to_owned(),
            sha256: sha256_hex_lower(b"theme-bytes"),
            byte_size: 512,
            chunk_size: 0,
            chunk_sha256s: vec![],
            mirrors: vec![MirrorLocator {
                url: "https://hub.sharbh.dev/objects/themes/dark.toml".to_owned(),
                commit_oid: None,
                provider: "r2".to_owned(),
            }],
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: None,
        }],
    };
    let catalog_path = dir.join("catalog.json");
    std::fs::write(
        &catalog_path,
        serde_json::to_vec_pretty(&spec).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write catalog: {e}"));

    // Unsafe 0o644 key file must be rejected on Unix.
    #[cfg(unix)]
    assert!(matches!(
        publish_catalog_from_files(&catalog_path, &keys_dir, &out_dir, 1_800_000_000),
        Err(HubOpsError::UnsafeKeyFilePermissions { .. })
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root_key_path, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod 600: {e}"));
    }

    let snap_len = publish_catalog_from_files(&catalog_path, &keys_dir, &out_dir, 1_800_000_000)
        .unwrap_or_else(|e| panic!("publish failed: {e}"));
    assert!(snap_len > 0);
    for f in [
        "root.json",
        "snapshot.json",
        "index.json",
        "index.html",
        "style.css",
        "_headers",
    ] {
        assert!(out_dir.join(f).is_file(), "missing emitted file {f}");
    }

    let html = std::fs::read_to_string(out_dir.join("index.html"))
        .unwrap_or_else(|e| panic!("read html: {e}"));
    let lower = html.to_ascii_lowercase();
    assert!(!lower.contains("<script"));
    assert!(!lower.contains("style="));
    assert!(html.contains("themes/dark&lt;script&gt;&amp;test"));
    assert!(html.contains("srx hub verify --snapshot snapshot.json"));

    let headers = std::fs::read_to_string(out_dir.join("_headers"))
        .unwrap_or_else(|e| panic!("read headers: {e}"));
    assert!(headers.contains("style-src 'self'"));

    let snap_bytes =
        std::fs::read(out_dir.join("snapshot.json")).unwrap_or_else(|e| panic!("read snap: {e}"));
    let root_bytes =
        std::fs::read(out_dir.join("root.json")).unwrap_or_else(|e| panic!("read root: {e}"));
    let root: TufRootMetadata =
        serde_json::from_slice(&root_bytes).unwrap_or_else(|e| panic!("parse root: {e}"));
    assert!(
        verify_static_hub_snapshot(
            &snap_bytes,
            &root,
            &TufClientState::default(),
            1_800_000_001,
            HubVerifyOptions {
                allow_wasi_plugins: false,
            },
        )
        .is_ok()
    );

    // Env-only presign rejects missing credentials and succeeds when set.
    assert!(matches!(
        presign_from_env(
            "bucket.r2.cloudflarestorage.com",
            "/weights/model.gguf",
            "auto",
            "20261223T120000Z",
            900,
            |_| None,
        ),
        Err(HubOpsError::MissingEnvVar { name }) if name == R2_ACCESS_KEY_ENV
    ));
    let url = presign_from_env(
        "bucket.r2.cloudflarestorage.com",
        "/weights/model.gguf",
        "auto",
        "20261223T120000Z",
        900,
        |k| match k {
            R2_ACCESS_KEY_ENV => Some("AKIAEXAMPLE".to_owned()),
            R2_SECRET_KEY_ENV => Some("SECRETEXAMPLE".to_owned()),
            _ => None,
        },
    )
    .unwrap_or_else(|e| panic!("presign env: {e}"));
    assert!(url.contains("X-Amz-Signature="));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_publish_verify_and_presign_end_to_end() {
    let dir = std::env::temp_dir().join(format!("srx_hub_cli_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let keys_dir = dir.join("keys");
    let out_dir = dir.join("dist");
    std::fs::create_dir_all(&keys_dir).unwrap_or_else(|e| panic!("mkdir keys: {e}"));

    let root_key_path = keys_dir.join("root-cli.key");
    let theme_key_path = keys_dir.join("theme-cli.key");
    std::fs::write(&root_key_path, format!("{}\n", "0a".repeat(32)))
        .unwrap_or_else(|e| panic!("write root key: {e}"));
    std::fs::write(&theme_key_path, format!("{}\n", "0b".repeat(32)))
        .unwrap_or_else(|e| panic!("write theme key: {e}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root_key_path, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod 600: {e}"));
        std::fs::set_permissions(&theme_key_path, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod 600: {e}"));
    }

    let mut target_delegations = BTreeMap::new();
    target_delegations.insert(
        HubArtifactClass::Theme,
        TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["theme-cli".to_owned()],
        },
    );
    let spec = CatalogPublishSpec {
        root_version: 1,
        snapshot_version: 1,
        timestamp_version: 1,
        revocation_epoch: 1,
        expires_utc_secs: 2_000_000_000,
        root_threshold: 1,
        root_key_ids: vec!["root-cli".to_owned()],
        target_delegations,
        revoked_key_ids: vec![],
        revoked_manifest_sha256s: vec![],
        tap_id: HUB_DEFAULT_TAP_ID.to_owned(),
        listings: vec![],
        manifests: vec![HubManifest {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            id: "themes/cli-demo".to_owned(),
            class: HubArtifactClass::Theme,
            version: "1.0.0".to_owned(),
            license_spdx: "MIT".to_owned(),
            sha256: sha256_hex_lower(b"cli-theme"),
            byte_size: 256,
            chunk_size: 0,
            chunk_sha256s: vec![],
            mirrors: vec![MirrorLocator {
                url: "https://hub.sharbh.dev/objects/themes/cli-demo.toml".to_owned(),
                commit_oid: None,
                provider: "r2".to_owned(),
            }],
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: None,
        }],
    };
    let catalog_path = dir.join("catalog.json");
    std::fs::write(
        &catalog_path,
        serde_json::to_vec_pretty(&spec).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write catalog: {e}"));

    let bin = env!("CARGO_BIN_EXE_srx-hub");

    let pub_out = std::process::Command::new(bin)
        .args(["publish", "--catalog"])
        .arg(&catalog_path)
        .arg("--keys-dir")
        .arg(&keys_dir)
        .arg("--out")
        .arg(&out_dir)
        .args(["--now-utc", "1800000000"])
        .output()
        .unwrap_or_else(|e| panic!("run publish: {e}"));
    assert!(
        pub_out.status.success(),
        "publish failed: {}",
        String::from_utf8_lossy(&pub_out.stderr)
    );
    for f in [
        "root.json",
        "snapshot.json",
        "index.json",
        "index.html",
        "style.css",
        "_headers",
    ] {
        assert!(out_dir.join(f).is_file(), "missing emitted file {f}");
    }

    let ver_out = std::process::Command::new(bin)
        .args(["verify", "--snapshot"])
        .arg(out_dir.join("snapshot.json"))
        .arg("--root")
        .arg(out_dir.join("root.json"))
        .args(["--now-utc", "1800000001"])
        .output()
        .unwrap_or_else(|e| panic!("run verify: {e}"));
    assert!(
        ver_out.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&ver_out.stderr)
    );
    assert!(String::from_utf8_lossy(&ver_out.stdout).contains("hub snapshot verified:"));

    let pre_out = std::process::Command::new(bin)
        .args([
            "presign",
            "--host",
            "bucket.r2.cloudflarestorage.com",
            "--path",
            "/weights/qwen.gguf",
            "--region",
            "auto",
            "--amz-date",
            "20261223T120000Z",
            "--expires",
            "900",
        ])
        .env(R2_ACCESS_KEY_ENV, "AKIA_CLI_TEST")
        .env(R2_SECRET_KEY_ENV, "SECRET_CLI_TEST")
        .output()
        .unwrap_or_else(|e| panic!("run presign: {e}"));
    assert!(
        pre_out.status.success(),
        "presign failed: {}",
        String::from_utf8_lossy(&pre_out.stderr)
    );
    let url = String::from_utf8_lossy(&pre_out.stdout);
    let url = url.trim();
    assert!(url.starts_with("https://bucket.r2.cloudflarestorage.com/weights/qwen.gguf?"));
    assert!(url.contains("X-Amz-Signature="));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_keygen_writes_0600_key_and_publishes_verifiable_catalog() {
    let dir = std::env::temp_dir().join(format!("srx_hub_keygen_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let keys_dir = dir.join("keys");
    let out_dir = dir.join("dist");
    let bin = env!("CARGO_BIN_EXE_srx-hub");

    for kid in ["root-gen", "theme-gen"] {
        let out = std::process::Command::new(bin)
            .args(["keygen", "--keys-dir"])
            .arg(&keys_dir)
            .args(["--key-id", kid])
            .output()
            .unwrap_or_else(|e| panic!("run keygen {kid}: {e}"));
        assert!(
            out.status.success(),
            "keygen {kid} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let key_path = keys_dir.join(format!("{kid}.key"));
        let seed = std::fs::read_to_string(&key_path).unwrap_or_else(|e| panic!("read seed: {e}"));
        assert_eq!(seed.trim().len(), 64);
        assert!(!String::from_utf8_lossy(&out.stdout).contains(seed.trim()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path)
                .unwrap_or_else(|e| panic!("meta: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    // Overwrite without --force must fail.
    let dup = std::process::Command::new(bin)
        .args(["keygen", "--keys-dir"])
        .arg(&keys_dir)
        .args(["--key-id", "root-gen"])
        .output()
        .unwrap_or_else(|e| panic!("run dup keygen: {e}"));
    assert!(!dup.status.success());

    let mut target_delegations = BTreeMap::new();
    target_delegations.insert(
        HubArtifactClass::Theme,
        TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["theme-gen".to_owned()],
        },
    );
    let spec = CatalogPublishSpec {
        root_version: 1,
        snapshot_version: 1,
        timestamp_version: 1,
        revocation_epoch: 1,
        expires_utc_secs: 2_000_000_000,
        root_threshold: 1,
        root_key_ids: vec!["root-gen".to_owned()],
        target_delegations,
        revoked_key_ids: vec![],
        revoked_manifest_sha256s: vec![],
        tap_id: HUB_DEFAULT_TAP_ID.to_owned(),
        listings: vec![],
        manifests: vec![HubManifest {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            id: "themes/keygen-demo".to_owned(),
            class: HubArtifactClass::Theme,
            version: "1.0.0".to_owned(),
            license_spdx: "MIT".to_owned(),
            sha256: sha256_hex_lower(b"keygen-theme"),
            byte_size: 256,
            chunk_size: 0,
            chunk_sha256s: vec![],
            mirrors: vec![MirrorLocator {
                url: "https://hub.sharbh.dev/objects/themes/keygen-demo.toml".to_owned(),
                commit_oid: None,
                provider: "r2".to_owned(),
            }],
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: None,
        }],
    };
    let catalog_path = dir.join("catalog.json");
    std::fs::write(
        &catalog_path,
        serde_json::to_vec_pretty(&spec).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write catalog: {e}"));

    let pub_out = std::process::Command::new(bin)
        .args(["publish", "--catalog"])
        .arg(&catalog_path)
        .arg("--keys-dir")
        .arg(&keys_dir)
        .arg("--out")
        .arg(&out_dir)
        .args(["--now-utc", "1800000000"])
        .output()
        .unwrap_or_else(|e| panic!("run publish: {e}"));
    assert!(
        pub_out.status.success(),
        "publish failed: {}",
        String::from_utf8_lossy(&pub_out.stderr)
    );

    let ver_out = std::process::Command::new(bin)
        .args(["verify", "--snapshot"])
        .arg(out_dir.join("snapshot.json"))
        .arg("--root")
        .arg(out_dir.join("root.json"))
        .args(["--now-utc", "1800000001"])
        .output()
        .unwrap_or_else(|e| panic!("run verify: {e}"));
    assert!(
        ver_out.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&ver_out.stderr)
    );
    assert!(String::from_utf8_lossy(&ver_out.stdout).contains("hub snapshot verified:"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn marketplace_paginates_105_rows_commits_digests_and_hides_tombstones() {
    let (mut root, root_sk, _cedar_sk, _theme_sk, _wasi_sk) = fixture_root();
    let skill_sk = SigningKey::from_bytes(&[9u8; 32]);
    root.keys.insert("skill-1".to_owned(), key_hex(&skill_sk));
    root.targets.insert(
        HubArtifactClass::Skill,
        TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["skill-1".to_owned()],
        },
    );

    let mut manifests = Vec::new();
    let mut listings = Vec::new();
    for i in 0..105u32 {
        let id = format!("skills/pack-{i:03}");
        let sha = sha256_hex_lower(id.as_bytes());
        manifests.push(HubManifest {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            id: id.clone(),
            class: HubArtifactClass::Skill,
            version: "1.0.0".to_owned(),
            license_spdx: "MIT".to_owned(),
            sha256: sha,
            byte_size: 1024,
            chunk_size: 0,
            chunk_sha256s: vec![],
            mirrors: vec![MirrorLocator {
                url: format!("https://hub.sharbh.dev/objects/{id}.tar"),
                commit_oid: None,
                provider: "r2".to_owned(),
            }],
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: None,
        });
        if i == 0 {
            listings.push(CatalogListingMeta {
                id,
                summary: "Escape <script>alert(1)</script> cleanly".to_owned(),
                status: HubListingStatus::Active,
                facet: None,
                class: None,
                version: None,
                license_spdx: None,
                byte_size: None,
                sha256: None,
            });
        } else if i == 1 {
            listings.push(CatalogListingMeta {
                id,
                summary: "Deprecated pack".to_owned(),
                status: HubListingStatus::Yanked,
                facet: None,
                class: None,
                version: None,
                license_spdx: None,
                byte_size: None,
                sha256: None,
            });
        }
    }
    listings.push(CatalogListingMeta {
        id: "skills/removed-pack".to_owned(),
        summary: "Taken down".to_owned(),
        status: HubListingStatus::Tombstone,
        facet: None,
        class: Some(HubArtifactClass::Skill),
        version: Some("0.1.0".to_owned()),
        license_spdx: Some("MIT".to_owned()),
        byte_size: Some(64),
        sha256: Some(sha256_hex_lower(b"removed")),
    });

    let mp = build_marketplace_shards(
        HUB_DEFAULT_TAP_ID,
        &manifests,
        &listings,
        &[],
        root.version,
        2,
        4,
    )
    .unwrap_or_else(|e| panic!("build marketplace: {e}"));
    assert_eq!(mp.shards.len(), 2);
    assert_eq!(mp.shards[0].shard.shard_id, "skill-p0");
    assert_eq!(mp.shards[0].shard.rows.len(), 100);
    assert_eq!(mp.shards[1].shard.shard_id, "skill-p1");
    assert_eq!(mp.shards[1].shard.rows.len(), 6);

    let p0 = &mp.shards[0].html;
    let p1 = &mp.shards[1].html;
    assert!(p0.len() <= HUB_MAX_DISPLAY_SHARD_GZIP_BYTES);
    assert!(p1.len() <= HUB_MAX_DISPLAY_SHARD_GZIP_BYTES);
    assert!(mp.index_html.len() <= HUB_MAX_DISPLAY_SHARD_GZIP_BYTES);
    assert!(p0.contains("../skill-p1/"));
    assert!(p1.contains("../skill-p0/"));
    assert!(p0.contains("<details class=\"listing\" id=\"skills-pack-000\">"));
    assert!(mp.index_html.contains("class=\"filter-pill\""));
    assert!(mp.index_html.contains("class=\"catalog-bar\""));
    assert!(!mp.index_html.contains("class=\"apple-hero\""));
    assert!(!mp.index_html.contains("class=\"telemetry-rail\""));
    assert!(!mp.index_html.contains("class=\"forge-beam\""));
    assert!(mp.index_html.contains("id=\"morph-popover\""));
    assert!(!mp.index_html.contains("class=\"nx-flow-wrap\""));
    assert!(!mp.index_html.contains("class=\"nx-stepper"));
    assert!(!mp.index_html.contains("class=\"nx-gauges\""));
    assert!(!mp.index_html.contains("class=\"nx-island\""));
    assert!(mp.index_html.contains("class=\"nx-accordion\""));
    assert!(
        mp.index_html
            .contains("<a class=\"filter-pill\" href=\"skill-p0/\">")
    );
    let bar_pos = mp
        .index_html
        .find("class=\"catalog-bar\"")
        .unwrap_or_else(|| panic!("missing catalog-bar"));
    let card_pos = mp
        .index_html
        .find("class=\"pkg-card\"")
        .unwrap_or_else(|| panic!("missing pkg-card"));
    let verify_pos = mp
        .index_html
        .find("id=\"verify\"")
        .unwrap_or_else(|| panic!("missing verify section"));
    let faq_pos = mp
        .index_html
        .find("id=\"faq\"")
        .unwrap_or_else(|| panic!("missing faq section"));
    assert!(bar_pos < card_pos && card_pos < verify_pos && verify_pos < faq_pos);
    assert!(p0.contains("class=\"catalog-bar\""));
    assert!(!p0.contains("class=\"apple-hero\""));
    assert!(!p0.contains("class=\"telemetry-rail\""));
    assert!(p0.contains("aria-label=\"Pagination top\""));
    assert!(p0.contains("aria-label=\"Pagination bottom\""));
    assert!(!p0.contains("class=\"anchor\""));
    assert!(mp.index_html.contains("name=\"color-scheme\""));
    assert_eq!(mp.index_html.matches("class=\"pkg-card\"").count(), 24);
    assert_eq!(mp.packages.len(), 105);
    assert!(
        mp.packages.iter().all(|p| p.id != "skills/removed-pack"),
        "tombstoned row must not emit a package detail page"
    );
    let pkg0 = mp
        .packages
        .iter()
        .find(|p| p.id == "skills/pack-001")
        .unwrap_or_else(|| panic!("missing package page for skills/pack-001"));
    assert!(pkg0.html.len() <= HUB_MAX_DISPLAY_SHARD_GZIP_BYTES);
    assert!(
        pkg0.html
            .contains("srx plugin add hub/skills/pack-001@1.0.0 --egress-tier internet_relay")
    );
    assert!(
        pkg0.html
            .contains("srx hub verify --snapshot snapshot.json")
    );
    assert!(pkg0.html.contains("class=\"breadcrumb\""));
    assert!(pkg0.html.contains("class=\"detail-hero\""));
    assert!(pkg0.html.contains("Cryptographic Provenance Ledger"));
    assert!(mp.index_html.contains("href=\"p/skills-pack-000/\""));
    assert!(p0.contains("href=\"../p/skills-pack-000/\""));
    assert!(!mp.index_html.contains("removed-pack"));
    assert!(!mp.index_html.contains("/index.html\""));
    assert!(p0.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(p0.contains("Yanked"));
    assert!(p0.contains("srx plugin add hub/skills/pack-001@1.0.0"));
    assert!(!p0.contains("removed-pack"));
    assert!(!p1.contains("removed-pack"));
    for html in [&mp.index_html, p0, p1, &pkg0.html] {
        let lower = html.to_ascii_lowercase();
        assert!(!lower.contains("<script"));
        assert!(!lower.contains("style="));
        assert!(!lower.contains("type=\"search\""));
        assert!(!lower.contains("/marketplace/all/"));
    }
    let tomb = mp.shards[1]
        .shard
        .rows
        .iter()
        .find(|r| r.id == "skills/removed-pack")
        .unwrap_or_else(|| panic!("missing tombstone in shard json"));
    assert_eq!(tomb.install_command(), None);
    assert!(HUB_STATIC_CSS.contains("details.listing:target"));
    assert!(HUB_PAGES_HEADERS.contains("connect-src 'none'"));

    let digests: Vec<_> = mp.shards.iter().map(|s| s.digest.clone()).collect();
    let rev = TufRevocationMetadata {
        epoch: 4,
        expires_utc_secs: 2_000_000_000,
        revoked_key_ids: vec![],
        revoked_manifest_sha256s: vec![],
    };
    let mut tkeys = BTreeMap::new();
    tkeys.insert(HubArtifactClass::Skill, vec![("skill-1", &skill_sk)]);
    let mut tvers = BTreeMap::new();
    tvers.insert(HubArtifactClass::Skill, 2);
    let snap = build_signed_hub_snapshot_with_shards(
        &root,
        &rev,
        &manifests,
        &digests,
        &HubSnapshotVersions {
            generated_utc_secs: 1_800_000_000,
            expires_utc_secs: 2_000_000_000,
            timestamp_version: 2,
            snapshot_version: 2,
            targets_versions: tvers,
        },
        &HubSnapshotSigningKeys {
            root: vec![("root-1", &root_sk)],
            timestamp: vec![("root-1", &root_sk)],
            snapshot: vec![("root-1", &root_sk)],
            revocation: vec![("root-1", &root_sk)],
            targets: tkeys,
        },
    )
    .unwrap_or_else(|e| panic!("build snapshot with shards: {e}"));
    let snap_bytes = serde_json::to_vec(&snap).unwrap_or_else(|e| panic!("json: {e}"));
    let verified = verify_static_hub_snapshot(
        &snap_bytes,
        &root,
        &TufClientState::default(),
        1_800_000_001,
        HubVerifyOptions::default(),
    )
    .unwrap_or_else(|e| panic!("verify snapshot: {e}"));
    assert_eq!(verified.snapshot.display_shards.len(), 2);
    for (gen_shard, expected) in mp
        .shards
        .iter()
        .zip(verified.snapshot.display_shards.iter())
    {
        validate_display_shard(
            &gen_shard.shard,
            Some(expected),
            Some(&gen_shard.json_bytes),
        )
        .unwrap_or_else(|e| panic!("validate shard: {e}"));
    }
}

#[test]
fn cli_verify_shards_dir_accepts_valid_and_rejects_tampered_shard() {
    let dir = std::env::temp_dir().join(format!("srx_hub_shards_cli_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let bin = env!("CARGO_BIN_EXE_srx-hub");

    let pub_out = std::process::Command::new(bin)
        .args(["demo-publish", "--out"])
        .arg(&dir)
        .output()
        .unwrap_or_else(|e| panic!("run demo-publish: {e}"));
    assert!(
        pub_out.status.success(),
        "demo-publish failed: {}",
        String::from_utf8_lossy(&pub_out.stderr)
    );
    assert!(dir.join("marketplace").join("index.html").is_file());
    assert!(dir.join("shards").join("wasi_plugin-p0.json").is_file());
    assert!(!dir.join("marketplace").join("all").exists());

    let ver_ok = std::process::Command::new(bin)
        .args(["verify", "--snapshot"])
        .arg(dir.join("snapshot.json"))
        .arg("--root")
        .arg(dir.join("root.json"))
        .arg("--shards-dir")
        .arg(dir.join("shards"))
        .arg("--allow-wasi-plugins")
        .output()
        .unwrap_or_else(|e| panic!("run verify ok: {e}"));
    assert!(
        ver_ok.status.success(),
        "verify ok failed: {}",
        String::from_utf8_lossy(&ver_ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ver_ok.stdout).contains("shards=1"));

    let shard_path = dir.join("shards").join("wasi_plugin-p0.json");
    let mut bytes = std::fs::read(&shard_path).unwrap_or_else(|e| panic!("read shard: {e}"));
    bytes.push(b' ');
    std::fs::write(&shard_path, bytes).unwrap_or_else(|e| panic!("write tampered shard: {e}"));

    let ver_bad = std::process::Command::new(bin)
        .args(["verify", "--snapshot"])
        .arg(dir.join("snapshot.json"))
        .arg("--root")
        .arg(dir.join("root.json"))
        .arg("--shards-dir")
        .arg(dir.join("shards"))
        .arg("--allow-wasi-plugins")
        .output()
        .unwrap_or_else(|e| panic!("run verify bad: {e}"));
    assert!(!ver_bad.status.success());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn webseed_hash_streams_bep52_merkle_and_enforces_guards() {
    use sha2::{Digest, Sha256};

    let hex32 = |d: &[u8; 32]| -> String { d.iter().map(|b| format!("{b:02x}")).collect() };
    let pair_hash = |a: &[u8; 32], b: &[u8; 32]| -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(a);
        h.update(b);
        h.finalize().into()
    };

    let dir = std::env::temp_dir().join(format!("srx-hub-webseed-hash-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    let p0 = vec![0x11u8; 16 * 1024];
    let p1 = vec![0x22u8; 16 * 1024];
    let p2 = vec![0x33u8; 128];
    let mut full = Vec::with_capacity(32_896);
    full.extend_from_slice(&p0);
    full.extend_from_slice(&p1);
    full.extend_from_slice(&p2);
    let data_path = dir.join("demo.bin");
    std::fs::write(&data_path, &full).unwrap_or_else(|e| panic!("write data: {e}"));

    let h0: [u8; 32] = Sha256::digest(&p0).into();
    let h1: [u8; 32] = Sha256::digest(&p1).into();
    let h2: [u8; 32] = Sha256::digest(&p2).into();
    let expected_root = pair_hash(&pair_hash(&h0, &h1), &pair_hash(&h2, &[0u8; 32]));
    let expected_sha = hex32(&Sha256::digest(&full).into());

    let bin = env!("CARGO_BIN_EXE_srx-hub");
    let ok = std::process::Command::new(bin)
        .args(["webseed-hash", "--file"])
        .arg(&data_path)
        .args([
            "--piece-length",
            "16384",
            "--url",
            "https://hub.sharbh.dev/webseed/demo.bin",
        ])
        .output()
        .unwrap_or_else(|e| panic!("run webseed-hash: {e}"));
    assert!(
        ok.status.success(),
        "webseed-hash failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let val: serde_json::Value =
        serde_json::from_slice(&ok.stdout).unwrap_or_else(|e| panic!("parse json: {e}"));
    assert_eq!(val.get("bytes").and_then(|v| v.as_u64()), Some(32_896));
    assert_eq!(
        val.get("piece_length").and_then(|v| v.as_u64()),
        Some(16_384)
    );
    let hashes = val
        .get("piece_hashes")
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| panic!("missing piece_hashes"));
    assert_eq!(hashes.len(), 3);
    assert_eq!(hashes[0].as_str(), Some(hex32(&h0).as_str()));
    assert_eq!(hashes[1].as_str(), Some(hex32(&h1).as_str()));
    assert_eq!(hashes[2].as_str(), Some(hex32(&h2).as_str()));
    assert_eq!(
        val.get("merkle_root").and_then(|v| v.as_str()),
        Some(hex32(&expected_root).as_str())
    );
    assert_eq!(
        val.get("sha256").and_then(|v| v.as_str()),
        Some(expected_sha.as_str())
    );
    let pull_cmd = val
        .get("pull_command")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    assert!(pull_cmd.contains("srx hub webseed-pull"));
    assert!(pull_cmd.contains(&hex32(&expected_root)));
    assert!(pull_cmd.contains(&hex32(&h0)));
    assert!(pull_cmd.contains(&hex32(&h1)));
    assert!(pull_cmd.contains(&hex32(&h2)));

    // Empty file rejected.
    let empty = dir.join("empty.bin");
    std::fs::write(&empty, b"").unwrap_or_else(|e| panic!("write empty: {e}"));
    assert!(
        !std::process::Command::new(bin)
            .args(["webseed-hash", "--file"])
            .arg(&empty)
            .output()
            .unwrap_or_else(|e| panic!("run empty: {e}"))
            .status
            .success()
    );

    // Non-power-of-two piece length rejected.
    assert!(
        !std::process::Command::new(bin)
            .args(["webseed-hash", "--file"])
            .arg(&data_path)
            .args(["--piece-length", "20000"])
            .output()
            .unwrap_or_else(|e| panic!("run bad piece_length: {e}"))
            .status
            .success()
    );

    // Insecure http:// URL rejected.
    assert!(
        !std::process::Command::new(bin)
            .args(["webseed-hash", "--file"])
            .arg(&data_path)
            .args(["--url", "http://insecure.example/demo.bin"])
            .output()
            .unwrap_or_else(|e| panic!("run bad url: {e}"))
            .status
            .success()
    );

    // Unix symlink rejected.
    #[cfg(unix)]
    {
        let link = dir.join("link.bin");
        std::os::unix::fs::symlink(&data_path, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(
            !std::process::Command::new(bin)
                .args(["webseed-hash", "--file"])
                .arg(&link)
                .output()
                .unwrap_or_else(|e| panic!("run symlink: {e}"))
                .status
                .success()
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_trinity_brands_and_market_root_layout_enforce_zero_js_invariants() {
    let base = std::env::temp_dir().join(format!("srx_hub_trinity_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let bin = env!("CARGO_BIN_EXE_srx-hub");

    for (brand, mode, expected_title, expected_link) in [
        (
            "sharbh",
            "hub",
            "Sharbh Hub Catalog",
            "https://market.sharbh.dev/",
        ),
        (
            "sharbh",
            "market",
            "Sharbh Marketplace",
            "https://hub.sharbh.dev/",
        ),
        (
            "shulni",
            "hub",
            "Shulni Hub Catalog",
            "https://market.shulni.dev/",
        ),
        (
            "shulni",
            "market",
            "Shulni Marketplace",
            "https://hub.shulni.dev/",
        ),
        (
            "prangri",
            "hub",
            "Prangri Hub Catalog",
            "https://market.prangri.dev/",
        ),
        (
            "prangri",
            "market",
            "Prangri Marketplace",
            "https://hub.prangri.dev/",
        ),
        (
            "shulni",
            "app",
            "Shulni App Workbench",
            "https://market.shulni.dev/",
        ),
        (
            "prangri",
            "app",
            "Prangri App Workbench",
            "https://market.prangri.dev/",
        ),
    ] {
        let out_dir = base.join(format!("{brand}-{mode}"));
        let pub_out = std::process::Command::new(bin)
            .args(["demo-publish", "--brand", brand, "--mode", mode, "--out"])
            .arg(&out_dir)
            .output()
            .unwrap_or_else(|e| panic!("demo-publish {brand}/{mode}: {e}"));
        assert!(
            pub_out.status.success(),
            "demo-publish {brand}/{mode} failed: {}",
            String::from_utf8_lossy(&pub_out.stderr)
        );
        let ver_out = std::process::Command::new(bin)
            .args(["verify", "--snapshot"])
            .arg(out_dir.join("snapshot.json"))
            .arg("--root")
            .arg(out_dir.join("root.json"))
            .arg("--shards-dir")
            .arg(out_dir.join("shards"))
            .arg("--allow-wasi-plugins")
            .output()
            .unwrap_or_else(|e| panic!("verify {brand}/{mode}: {e}"));
        assert!(
            ver_out.status.success(),
            "verify {brand}/{mode} failed: {}",
            String::from_utf8_lossy(&ver_out.stderr)
        );
        let index_html = std::fs::read_to_string(out_dir.join("index.html"))
            .unwrap_or_else(|e| panic!("read index.html: {e}"));
        assert!(
            index_html.contains(expected_title),
            "{brand}/{mode}: {index_html}"
        );
        assert!(
            index_html.contains(expected_link),
            "{brand}/{mode}: {index_html}"
        );
        assert!(index_html.contains("<header class=\"site-header\">"));
        assert!(index_html.contains("class=\"cvd-toggle\""));
        if mode == "app" {
            assert!(index_html.contains("class=\"apple-hero\""));
            assert!(index_html.contains("class=\"telemetry-rail\""));
        } else {
            assert!(index_html.contains("class=\"catalog-bar\""));
            assert!(!index_html.contains("class=\"apple-hero\""));
            assert!(!index_html.contains("class=\"telemetry-rail\""));
            let bar_pos = index_html
                .find("class=\"catalog-bar\"")
                .unwrap_or_else(|| panic!("{brand}/{mode} missing catalog-bar"));
            let content_marker = if mode == "market" {
                "class=\"pkg-card\""
            } else {
                "<tbody>"
            };
            let content_pos = index_html
                .find(content_marker)
                .unwrap_or_else(|| panic!("{brand}/{mode} missing {content_marker}"));
            assert!(
                bar_pos < content_pos,
                "{brand}/{mode}: catalog-bar must precede catalog content"
            );
        }
        assert!(index_html.contains("href=\"/style-"));
        assert!(index_html.contains("<footer class=\"site-footer\">"));
        assert!(!index_html.contains("<h4>"));
        let hashed_css_present = std::fs::read_dir(&out_dir)
            .unwrap_or_else(|e| panic!("readdir out_dir: {e}"))
            .filter_map(Result::ok)
            .any(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with("style-") && n.ends_with(".css")
            });
        assert!(hashed_css_present, "{brand}/{mode} missing style-*.css");
        assert!(index_html.contains("<link rel=\"canonical\""));
        assert!(index_html.contains("<meta name=\"description\""));
        for origin in [
            "https://sharbh.dev/",
            "https://hub.sharbh.dev/",
            "https://market.sharbh.dev/",
            "https://app.sharbh.dev/",
            "https://shulni.dev/",
            "https://hub.shulni.dev/",
            "https://market.shulni.dev/",
            "https://app.shulni.dev/",
            "https://prangri.dev/",
            "https://hub.prangri.dev/",
            "https://market.prangri.dev/",
            "https://app.prangri.dev/",
        ] {
            assert!(
                index_html.contains(origin),
                "{brand}/{mode} missing footer origin {origin}"
            );
        }
        let not_found_html = std::fs::read_to_string(out_dir.join("404.html"))
            .unwrap_or_else(|e| panic!("read 404.html: {e}"));
        let robots_txt = std::fs::read_to_string(out_dir.join("robots.txt"))
            .unwrap_or_else(|e| panic!("read robots.txt: {e}"));
        assert!(robots_txt.contains("Sitemap:"));
        let sitemap_xml = std::fs::read_to_string(out_dir.join("sitemap.xml"))
            .unwrap_or_else(|e| panic!("read sitemap.xml: {e}"));
        assert!(sitemap_xml.contains("<urlset"));
        let feed_xml = std::fs::read_to_string(out_dir.join("feed.xml"))
            .unwrap_or_else(|e| panic!("read feed.xml: {e}"));
        assert!(feed_xml.contains("<feed xmlns=\"http://www.w3.org/2005/Atom\""));
        assert!(feed_xml.contains("<entry>"));
        assert!(feed_xml.contains("/p/"));
        let mark_svg = std::fs::read_to_string(out_dir.join("mark.svg"))
            .unwrap_or_else(|e| panic!("read mark.svg: {e}"));
        assert!(mark_svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
        assert!(!mark_svg.to_ascii_lowercase().contains("<script"));
        assert!(index_html.contains("rel=\"icon\""));
        assert!(index_html.contains("href=\"/mark.svg\""));
        assert!(index_html.contains("rel=\"alternate\" type=\"application/atom+xml\""));
        assert!(index_html.contains("property=\"og:image\""));
        assert!(index_html.contains("name=\"twitter:card\""));
        let llms_txt = std::fs::read_to_string(out_dir.join("llms.txt"))
            .unwrap_or_else(|e| panic!("read llms.txt: {e}"));
        assert!(llms_txt.contains("https://app.sharbh.dev/"));
        assert!(llms_txt.contains("https://app.shulni.dev/"));
        assert!(llms_txt.contains("https://app.prangri.dev/"));

        for html_check in [&index_html, &not_found_html] {
            let lower = html_check.to_ascii_lowercase();
            assert!(!lower.contains("<script"));
            assert!(!lower.contains("style="));
            assert!(!lower.contains("type=\"search\""));
        }

        if mode == "market" {
            assert!(out_dir.join("wasi_plugin-p0").join("index.html").is_file());
            assert!(!out_dir.join("marketplace").exists());
            assert!(index_html.contains("class=\"pkg-card\""));
            assert!(index_html.contains("href=\"wasi_plugin-p0/\""));
            assert!(!index_html.contains("/index.html\""));
            assert!(sitemap_xml.contains("/p/"));
            let p_dir = out_dir.join("p");
            assert!(p_dir.is_dir(), "{brand}/market missing /p/ dir");
            let pkg_count = std::fs::read_dir(&p_dir)
                .unwrap_or_else(|e| panic!("readdir p/: {e}"))
                .filter_map(Result::ok)
                .filter(|e| e.path().join("index.html").is_file())
                .count();
            assert!(pkg_count >= 1, "{brand}/market expected >= 1 detail page");
            for entry in std::fs::read_dir(&p_dir).unwrap_or_else(|e| panic!("readdir p/: {e}")) {
                let path = entry
                    .unwrap_or_else(|e| panic!("entry: {e}"))
                    .path()
                    .join("index.html");
                let pkg_html = std::fs::read_to_string(&path)
                    .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
                let lower = pkg_html.to_ascii_lowercase();
                assert!(!lower.contains("<script"));
                assert!(!lower.contains("style="));
                assert!(!lower.contains("type=\"search\""));
                assert!(pkg_html.len() < 120 * 1024);
                assert!(pkg_html.contains("srx plugin add"));
            }
        } else if mode == "hub" {
            assert!(out_dir.join("marketplace").join("index.html").is_file());
            assert!(index_html.contains("href=\"/marketplace/\""));
            assert!(index_html.contains("href=\"/marketplace/p/"));
            assert!(sitemap_xml.contains("/marketplace/p/"));
            assert!(
                out_dir
                    .join("marketplace")
                    .join("wasi_plugin-p0")
                    .join("index.html")
                    .is_file()
            );
            assert!(out_dir.join("marketplace").join("p").is_dir());
        } else if mode == "app" {
            assert!(index_html.contains("Workbench Recipes"));
            assert!(index_html.contains("Verified Brand Packages"));
            assert!(index_html.contains("/p/"));
        }
        let headers = std::fs::read_to_string(out_dir.join("_headers"))
            .unwrap_or_else(|e| panic!("read _headers: {e}"));
        assert!(headers.contains("default-src 'none'"));
        assert!(headers.contains("img-src 'self'"));
        assert!(headers.contains("connect-src 'none'"));
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cli_pack_keys_writes_0600_json_hides_secrets_and_enforces_guards() {
    let base = std::env::temp_dir().join(format!("srx-hub-pack-keys-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let keys_dir = base.join("keys");
    let packed_path = base.join("out").join("srx-hub-keys.json");
    let bin = env!("CARGO_BIN_EXE_srx-hub");

    let key_ids = ["root-1", "themes-1", "skills-1", "policies-1", "evals-1"];
    let mut pubkeys = std::collections::BTreeMap::new();
    let mut seeds = std::collections::BTreeMap::new();
    for key_id in key_ids {
        let out = std::process::Command::new(bin)
            .args(["keygen", "--keys-dir"])
            .arg(&keys_dir)
            .args(["--key-id", key_id])
            .output()
            .unwrap_or_else(|e| panic!("keygen {key_id}: {e}"));
        assert!(
            out.status.success(),
            "keygen {key_id} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let pk = stdout
            .split("pubkey=")
            .nth(1)
            .unwrap_or_else(|| panic!("missing pubkey in {stdout}"))
            .trim()
            .to_owned();
        let seed = std::fs::read_to_string(keys_dir.join(format!("{key_id}.key")))
            .unwrap_or_else(|e| panic!("read key {key_id}: {e}"))
            .trim()
            .to_owned();
        pubkeys.insert(key_id.to_owned(), pk);
        seeds.insert(key_id.to_owned(), seed);
    }

    let pack_out = std::process::Command::new(bin)
        .args(["pack-keys", "--keys-dir"])
        .arg(&keys_dir)
        .args(["--out"])
        .arg(&packed_path)
        .output()
        .unwrap_or_else(|e| panic!("pack-keys: {e}"));
    assert!(
        pack_out.status.success(),
        "pack-keys failed: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&pack_out.stdout);
    let stderr = String::from_utf8_lossy(&pack_out.stderr);
    assert!(stdout.contains("packed 5 signing key(s)"));
    for (key_id, pk) in &pubkeys {
        assert!(stdout.contains(&format!("{key_id}={pk}")));
    }
    for seed in seeds.values() {
        assert!(!stdout.contains(seed), "private seed leaked to stdout");
        assert!(!stderr.contains(seed), "private seed leaked to stderr");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&packed_path)
            .unwrap_or_else(|e| panic!("stat packed: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let packed_raw =
        std::fs::read_to_string(&packed_path).unwrap_or_else(|e| panic!("read packed: {e}"));
    let parsed: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&packed_raw).unwrap_or_else(|e| panic!("parse packed JSON: {e}"));
    assert_eq!(parsed.len(), 5);
    for (key_id, seed) in &seeds {
        assert_eq!(
            parsed.get(key_id).and_then(|v| v.as_str()),
            Some(seed.as_str())
        );
    }

    // Without --force, existing output fails.
    let no_force = std::process::Command::new(bin)
        .args(["pack-keys", "--keys-dir"])
        .arg(&keys_dir)
        .args(["--out"])
        .arg(&packed_path)
        .output()
        .unwrap_or_else(|e| panic!("pack-keys no-force: {e}"));
    assert!(!no_force.status.success());

    // With --force, overwrite succeeds and keeps 0600 mode.
    let with_force = std::process::Command::new(bin)
        .args(["pack-keys", "--keys-dir"])
        .arg(&keys_dir)
        .args(["--out"])
        .arg(&packed_path)
        .arg("--force")
        .output()
        .unwrap_or_else(|e| panic!("pack-keys force: {e}"));
    assert!(with_force.status.success());

    // Unsafe 0644 key file is rejected on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let root_key = keys_dir.join("root-1.key");
        std::fs::set_permissions(&root_key, std::fs::Permissions::from_mode(0o644))
            .unwrap_or_else(|e| panic!("chmod 0644: {e}"));
        let bad_mode = std::process::Command::new(bin)
            .args(["pack-keys", "--keys-dir"])
            .arg(&keys_dir)
            .args(["--out"])
            .arg(&packed_path)
            .arg("--force")
            .output()
            .unwrap_or_else(|e| panic!("pack-keys bad-mode: {e}"));
        assert!(!bad_mode.status.success());
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cli_catalog_check_verifies_digests_and_rejects_tamper_and_holdouts() {
    use sha2::{Digest, Sha256};

    let hex32 = |bytes: &[u8]| -> String {
        let d: [u8; 32] = Sha256::digest(bytes).into();
        d.iter().map(|b| format!("{b:02x}")).collect()
    };

    let base = std::env::temp_dir().join(format!("srx-hub-catalog-check-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("themes")).unwrap_or_else(|e| panic!("mkdir themes: {e}"));
    std::fs::create_dir_all(base.join("evals-smoke"))
        .unwrap_or_else(|e| panic!("mkdir evals: {e}"));

    let theme_bytes = b"[themes.demo]\npolarity = \"dark\"\n";
    let eval_bytes = br#"{"suite":"smoke","cases":[{"id":"c1","assert":"ok"}]}"#;
    let theme_path = base.join("themes").join("demo.toml");
    let eval_path = base.join("evals-smoke").join("demo.json");
    std::fs::write(&theme_path, theme_bytes).unwrap_or_else(|e| panic!("write theme: {e}"));
    std::fs::write(&eval_path, eval_bytes).unwrap_or_else(|e| panic!("write eval: {e}"));

    let build_catalog = |holdout: bool, extra_listing: bool| {
        let mut listings = vec![
            serde_json::json!({"id":"themes/demo","summary":"Demo theme.","status":"active"}),
            serde_json::json!({"id":"evals-smoke/demo","summary":"Public smoke.","status":"active"}),
        ];
        if extra_listing {
            listings.push(
                serde_json::json!({"id":"themes/missing","summary":"Dangling.","status":"active"}),
            );
        }
        serde_json::json!({
            "root_version": 1,
            "snapshot_version": 1,
            "timestamp_version": 1,
            "revocation_epoch": 1,
            "expires_utc_secs": 2000000000,
            "root_threshold": 1,
            "root_key_ids": ["root-1"],
            "target_delegations": {
                "theme": {"threshold": 1, "key_ids": ["themes-1"]},
                "eval_smoke_suite": {"threshold": 1, "key_ids": ["evals-1"]}
            },
            "tap_id": "hub",
            "listings": listings,
            "manifests": [
                {
                    "schema_version": 1,
                    "id": "themes/demo",
                    "class": "theme",
                    "version": "0.0.1",
                    "license_spdx": "Apache-2.0",
                    "sha256": hex32(theme_bytes),
                    "byte_size": theme_bytes.len(),
                    "chunk_size": 0,
                    "chunk_sha256s": [],
                    "mirrors": [{"url":"https://hub.sharbh.dev/objects/themes/demo.toml","commit_oid":null,"provider":"r2"}],
                    "canonical_chat_template": null,
                    "is_blind_holdout": false
                },
                {
                    "schema_version": 1,
                    "id": "evals-smoke/demo",
                    "class": "eval_smoke_suite",
                    "version": "0.0.1",
                    "license_spdx": "Apache-2.0",
                    "sha256": hex32(eval_bytes),
                    "byte_size": eval_bytes.len(),
                    "chunk_size": 0,
                    "chunk_sha256s": [],
                    "mirrors": [{"url":"https://hub.sharbh.dev/objects/evals-smoke/demo.json","commit_oid":null,"provider":"r2"}],
                    "canonical_chat_template": null,
                    "is_blind_holdout": holdout
                }
            ]
        })
    };

    let cat_path = base.join("catalog.json");
    let bin = env!("CARGO_BIN_EXE_srx-hub");

    // 1. Valid catalog passes.
    std::fs::write(
        &cat_path,
        serde_json::to_vec_pretty(&build_catalog(false, false))
            .unwrap_or_else(|e| panic!("encode: {e}")),
    )
    .unwrap_or_else(|e| panic!("write cat: {e}"));
    let ok = std::process::Command::new(bin)
        .args(["catalog-check", "--catalog"])
        .arg(&cat_path)
        .args(["--artifacts-dir"])
        .arg(&base)
        .output()
        .unwrap_or_else(|e| panic!("run ok: {e}"));
    assert!(
        ok.status.success(),
        "catalog-check ok failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("manifests=2 listings=2"));

    // 2. Blind holdout rejected.
    std::fs::write(
        &cat_path,
        serde_json::to_vec_pretty(&build_catalog(true, false))
            .unwrap_or_else(|e| panic!("encode holdout: {e}")),
    )
    .unwrap_or_else(|e| panic!("write holdout: {e}"));
    let holdout = std::process::Command::new(bin)
        .args(["catalog-check", "--catalog"])
        .arg(&cat_path)
        .args(["--artifacts-dir"])
        .arg(&base)
        .output()
        .unwrap_or_else(|e| panic!("run holdout: {e}"));
    assert!(!holdout.status.success());

    // 3. Dangling listing rejected.
    std::fs::write(
        &cat_path,
        serde_json::to_vec_pretty(&build_catalog(false, true))
            .unwrap_or_else(|e| panic!("encode dangling: {e}")),
    )
    .unwrap_or_else(|e| panic!("write dangling: {e}"));
    let dangling = std::process::Command::new(bin)
        .args(["catalog-check", "--catalog"])
        .arg(&cat_path)
        .args(["--artifacts-dir"])
        .arg(&base)
        .output()
        .unwrap_or_else(|e| panic!("run dangling: {e}"));
    assert!(!dangling.status.success());

    // 4. 1-byte tamper rejected.
    std::fs::write(
        &cat_path,
        serde_json::to_vec_pretty(&build_catalog(false, false))
            .unwrap_or_else(|e| panic!("encode valid2: {e}")),
    )
    .unwrap_or_else(|e| panic!("write valid2: {e}"));
    let mut tampered = eval_bytes.to_vec();
    tampered.push(b' ');
    std::fs::write(&eval_path, tampered).unwrap_or_else(|e| panic!("tamper eval: {e}"));
    let bad = std::process::Command::new(bin)
        .args(["catalog-check", "--catalog"])
        .arg(&cat_path)
        .args(["--artifacts-dir"])
        .arg(&base)
        .output()
        .unwrap_or_else(|e| panic!("run bad: {e}"));
    assert!(!bad.status.success());

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cli_publish_with_artifacts_dir_emits_objects_source_preview_and_rejects_tamper() {
    use sha2::{Digest, Sha256};

    let hex32 = |bytes: &[u8]| -> String {
        let d: [u8; 32] = Sha256::digest(bytes).into();
        d.iter().map(|b| format!("{b:02x}")).collect()
    };

    let base = std::env::temp_dir().join(format!("srx-hub-objects-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let art_dir = base.join("artifacts");
    let keys_dir = base.join("keys");
    let hub_out = base.join("hub-out");
    let market_out = base.join("market-out");
    std::fs::create_dir_all(art_dir.join("themes")).unwrap_or_else(|e| panic!("mkdir themes: {e}"));
    std::fs::create_dir_all(art_dir.join("policies-cedar"))
        .unwrap_or_else(|e| panic!("mkdir policies: {e}"));

    let theme_bytes = b"[themes.demo]\npolarity = \"dark\"\naccent = \"#EA580C\"\n";
    let policy_bytes = b"forbid(\n  principal,\n  action == Action::\"net\",\n  resource\n);\n";
    let theme_path = art_dir.join("themes").join("demo.toml");
    let policy_path = art_dir.join("policies-cedar").join("demo.cedar");
    std::fs::write(&theme_path, theme_bytes).unwrap_or_else(|e| panic!("write theme: {e}"));
    std::fs::write(&policy_path, policy_bytes).unwrap_or_else(|e| panic!("write policy: {e}"));

    let bin = env!("CARGO_BIN_EXE_srx-hub");
    for key_id in ["root-1", "themes-1", "policies-1"] {
        let out = std::process::Command::new(bin)
            .args(["keygen", "--keys-dir"])
            .arg(&keys_dir)
            .args(["--key-id", key_id])
            .output()
            .unwrap_or_else(|e| panic!("keygen {key_id}: {e}"));
        assert!(
            out.status.success(),
            "keygen {key_id} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let catalog = serde_json::json!({
        "root_version": 1,
        "snapshot_version": 1,
        "timestamp_version": 1,
        "revocation_epoch": 1,
        "expires_utc_secs": 2000000000,
        "root_threshold": 1,
        "root_key_ids": ["root-1"],
        "target_delegations": {
            "theme": {"threshold": 1, "key_ids": ["themes-1"]},
            "cedar_policy_pack": {"threshold": 1, "key_ids": ["policies-1"]}
        },
        "tap_id": "hub",
        "listings": [
            {"id": "themes/demo", "summary": "Demo theme.", "status": "active"},
            {"id": "policies-cedar/demo", "summary": "Demo Airgap policy.", "status": "active"}
        ],
        "manifests": [
            {
                "schema_version": 1,
                "id": "themes/demo",
                "class": "theme",
                "version": "0.0.1",
                "license_spdx": "Apache-2.0",
                "sha256": hex32(theme_bytes),
                "byte_size": theme_bytes.len(),
                "chunk_size": 0,
                "chunk_sha256s": [],
                "mirrors": [
                    {"url": "https://hub.sharbh.dev/objects/themes/demo.toml", "commit_oid": null, "provider": "r2"},
                    {"url": "https://raw.githubusercontent.com/SharbhDev/catalog/main/themes/demo.toml", "commit_oid": null, "provider": "github"}
                ],
                "canonical_chat_template": null,
                "is_blind_holdout": false
            },
            {
                "schema_version": 1,
                "id": "policies-cedar/demo",
                "class": "cedar_policy_pack",
                "version": "0.0.1",
                "license_spdx": "Apache-2.0",
                "sha256": hex32(policy_bytes),
                "byte_size": policy_bytes.len(),
                "chunk_size": 0,
                "chunk_sha256s": [],
                "mirrors": [
                    {"url": "https://hub.sharbh.dev/objects/policies-cedar/demo.cedar", "commit_oid": null, "provider": "r2"}
                ],
                "canonical_chat_template": null,
                "is_blind_holdout": false
            }
        ]
    });
    let cat_path = base.join("catalog.json");
    std::fs::write(
        &cat_path,
        serde_json::to_vec_pretty(&catalog).unwrap_or_else(|e| panic!("encode: {e}")),
    )
    .unwrap_or_else(|e| panic!("write cat: {e}"));

    // 1. Hub mode emits /objects/ + source previews + mirror links.
    let hub_pub = std::process::Command::new(bin)
        .args(["publish", "--catalog"])
        .arg(&cat_path)
        .args(["--keys-dir"])
        .arg(&keys_dir)
        .args(["--artifacts-dir"])
        .arg(&art_dir)
        .args([
            "--brand",
            "sharbh",
            "--mode",
            "hub",
            "--now-utc",
            "1800000000",
            "--out",
        ])
        .arg(&hub_out)
        .output()
        .unwrap_or_else(|e| panic!("publish hub: {e}"));
    assert!(
        hub_pub.status.success(),
        "publish hub failed: {}",
        String::from_utf8_lossy(&hub_pub.stderr)
    );
    assert_eq!(
        std::fs::read(hub_out.join("objects/themes/demo.toml"))
            .unwrap_or_else(|e| panic!("read obj theme: {e}")),
        theme_bytes
    );
    assert_eq!(
        std::fs::read(hub_out.join("objects/policies-cedar/demo.cedar"))
            .unwrap_or_else(|e| panic!("read obj policy: {e}")),
        policy_bytes
    );
    let hub_pkg =
        std::fs::read_to_string(hub_out.join("marketplace/p/policies-cedar-demo/index.html"))
            .unwrap_or_else(|e| panic!("read hub pkg: {e}"));
    assert!(hub_pkg.contains("Verified Signed Source"));
    assert!(hub_pkg.contains("https://hub.sharbh.dev/objects/policies-cedar/demo.cedar"));
    assert!(hub_pkg.contains("forbid("));
    assert!(!hub_pkg.to_ascii_lowercase().contains("<script"));
    assert!(!hub_pkg.to_ascii_lowercase().contains("style="));

    // 2. Market mode renders source previews + mirror links without duplicating /objects/.
    let market_pub = std::process::Command::new(bin)
        .args(["publish", "--catalog"])
        .arg(&cat_path)
        .args(["--keys-dir"])
        .arg(&keys_dir)
        .args(["--artifacts-dir"])
        .arg(&art_dir)
        .args([
            "--brand",
            "sharbh",
            "--mode",
            "market",
            "--now-utc",
            "1800000000",
            "--out",
        ])
        .arg(&market_out)
        .output()
        .unwrap_or_else(|e| panic!("publish market: {e}"));
    assert!(
        market_pub.status.success(),
        "publish market failed: {}",
        String::from_utf8_lossy(&market_pub.stderr)
    );
    assert!(!market_out.join("objects").exists());
    let market_pkg = std::fs::read_to_string(market_out.join("p/policies-cedar-demo/index.html"))
        .unwrap_or_else(|e| panic!("read market pkg: {e}"));
    assert!(market_pkg.contains("Verified Signed Source"));
    assert!(market_pkg.contains("forbid("));
    assert!(market_pkg.contains("Signed Mirrors"));
    assert!(!market_pkg.to_ascii_lowercase().contains("<script"));
    assert!(!market_pkg.to_ascii_lowercase().contains("style="));

    // 3. 1-byte tamper fails closed.
    let mut tampered = policy_bytes.to_vec();
    tampered.push(b' ');
    std::fs::write(&policy_path, tampered).unwrap_or_else(|e| panic!("tamper: {e}"));
    let bad_pub = std::process::Command::new(bin)
        .args(["publish", "--catalog"])
        .arg(&cat_path)
        .args(["--keys-dir"])
        .arg(&keys_dir)
        .args(["--artifacts-dir"])
        .arg(&art_dir)
        .args([
            "--brand",
            "sharbh",
            "--mode",
            "hub",
            "--now-utc",
            "1800000000",
            "--out",
        ])
        .arg(base.join("bad-out"))
        .output()
        .unwrap_or_else(|e| panic!("publish tamper: {e}"));
    assert!(!bad_pub.status.success());

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cli_publish_with_fonts_dir_emits_woff_csp_and_consistent_css_hash() {
    let base = std::env::temp_dir().join(format!("srx_hub_fonts_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let fonts_dir = base.join("web-fonts");
    let out_dir = base.join("dist-hub");
    let market_dir = base.join("dist-market");
    std::fs::create_dir_all(&fonts_dir).unwrap_or_else(|e| panic!("mkdir web-fonts: {e}"));

    // Build minimal valid SFNT TTF.
    let mut head = vec![0u8; 54];
    head[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    let mut name = b"Apache-2.0 Sharbh Mono Nerd Font test table payload ".repeat(6);
    while !name.len().is_multiple_of(4) {
        name.push(0);
    }
    let head_off = 12 + 2 * 16;
    let name_off = head_off + 56;
    let mut ttf = Vec::new();
    ttf.extend_from_slice(&0x0001_0000u32.to_be_bytes());
    ttf.extend_from_slice(&2u16.to_be_bytes());
    ttf.extend_from_slice(&32u16.to_be_bytes());
    ttf.extend_from_slice(&1u16.to_be_bytes());
    ttf.extend_from_slice(&0u16.to_be_bytes());
    ttf.extend_from_slice(b"head");
    ttf.extend_from_slice(&0x1234_5678u32.to_be_bytes());
    ttf.extend_from_slice(&(head_off as u32).to_be_bytes());
    ttf.extend_from_slice(&(head.len() as u32).to_be_bytes());
    ttf.extend_from_slice(b"name");
    ttf.extend_from_slice(&0x8765_4321u32.to_be_bytes());
    ttf.extend_from_slice(&(name_off as u32).to_be_bytes());
    ttf.extend_from_slice(&(name.len() as u32).to_be_bytes());
    ttf.extend_from_slice(&head);
    ttf.extend_from_slice(&[0u8; 2]);
    ttf.extend_from_slice(&name);

    let ttf_sha = sha256_hex_lower(&ttf);
    std::fs::write(fonts_dir.join("SharbhMonoNerdFont-Regular-latin.ttf"), &ttf)
        .unwrap_or_else(|e| panic!("write ttf: {e}"));
    let manifest = format!(
        "[[subset]]\nfilename = \"SharbhMonoNerdFont-Regular-latin.ttf\"\nfamily = \"Sharbh Mono Nerd Font\"\nweight = 400\nstyle = \"normal\"\nunicode_range = \"U+0020-007E\"\nsha256 = \"{ttf_sha}\"\n"
    );
    std::fs::write(fonts_dir.join("web-manifest.toml"), manifest)
        .unwrap_or_else(|e| panic!("write web-manifest.toml: {e}"));

    let bin = env!("CARGO_BIN_EXE_srx-hub");
    for (mode, dir, html_rel) in [
        ("hub", &out_dir, "marketplace/index.html"),
        ("market", &market_dir, "p/plugins-wasi-echo/index.html"),
    ] {
        let res = std::process::Command::new(bin)
            .args(["demo-publish", "--fonts-dir"])
            .arg(&fonts_dir)
            .args(["--brand", "sharbh", "--mode", mode, "--out"])
            .arg(dir)
            .output()
            .unwrap_or_else(|e| panic!("demo-publish {mode}: {e}"));
        assert!(
            res.status.success(),
            "demo-publish {mode} failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );

        let woff_files: Vec<_> = std::fs::read_dir(dir.join("fonts"))
            .unwrap_or_else(|e| panic!("read_dir fonts: {e}"))
            .filter_map(Result::ok)
            .collect();
        assert_eq!(woff_files.len(), 1);
        let woff_bytes =
            std::fs::read(woff_files[0].path()).unwrap_or_else(|e| panic!("read woff: {e}"));
        assert_eq!(&woff_bytes[0..4], b"wOFF");

        let headers = std::fs::read_to_string(dir.join("_headers"))
            .unwrap_or_else(|e| panic!("headers: {e}"));
        assert!(headers.contains("font-src 'self'"));
        assert!(headers.contains("/fonts/*"));
        assert!(headers.contains("Content-Type: font/woff"));
        assert!(headers.contains("immutable"));

        let index_html = std::fs::read_to_string(dir.join("index.html"))
            .unwrap_or_else(|e| panic!("index.html: {e}"));
        let not_found_html = std::fs::read_to_string(dir.join("404.html"))
            .unwrap_or_else(|e| panic!("404.html: {e}"));
        let sub_html = std::fs::read_to_string(dir.join(html_rel))
            .unwrap_or_else(|e| panic!("{html_rel}: {e}"));

        let marker = "href=\"/style-";
        let start = index_html
            .find(marker)
            .unwrap_or_else(|| panic!("missing hashed style link in index.html"));
        let rest = &index_html[start + 6..];
        let end = rest
            .find('"')
            .unwrap_or_else(|| panic!("unterminated css href"));
        let css_href = &rest[..end];
        let css_name = css_href.trim_start_matches('/');
        assert!(
            not_found_html.contains(css_href),
            "404.html must reference {css_href}"
        );
        assert!(
            sub_html.contains(css_href),
            "{html_rel} must reference {css_href}"
        );

        let css = std::fs::read_to_string(dir.join(css_name))
            .unwrap_or_else(|e| panic!("read {css_name}: {e}"));
        assert!(css.contains("@font-face"));
        assert!(css.contains("Sharbh Mono Nerd Font"));
        assert!(css.contains("src: url('/fonts/SharbhMonoNerdFont-Regular-latin-"));

        for html in [&index_html, &not_found_html, &sub_html] {
            let low = html.to_ascii_lowercase();
            assert!(!low.contains("<script"));
            assert!(!low.contains("style="));
        }
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn hub_gates_reject_manifests_that_clients_reject() {
    use hub::ops::verify_catalog_artifacts;

    let (mut root, root_sk, _cedar_sk, theme_sk, _wasi_sk) = fixture_root();
    root.targets.insert(
        HubArtifactClass::ModelWeight,
        TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["theme-1".to_owned()],
        },
    );
    let rev = TufRevocationMetadata {
        epoch: 1,
        expires_utc_secs: 2_000_000_000,
        revoked_key_ids: vec![],
        revoked_manifest_sha256s: vec![],
    };
    let theme_bytes = b"[themes.demo]\npolarity = \"dark\"\n";
    let theme = HubManifest {
        schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
        id: "themes/demo".to_owned(),
        class: HubArtifactClass::Theme,
        version: "1.0.0".to_owned(),
        license_spdx: "MIT".to_owned(),
        sha256: sha256_hex_lower(theme_bytes),
        byte_size: theme_bytes.len() as u64,
        chunk_size: 0,
        chunk_sha256s: vec![],
        mirrors: vec![MirrorLocator {
            url: "https://hub.sharbh.dev/objects/themes/demo.toml".to_owned(),
            commit_oid: None,
            provider: "r2".to_owned(),
        }],
        canonical_chat_template: None,
        is_blind_holdout: false,
        wasi_capability_proof: None,
    };
    let mut userinfo_url = theme.clone();
    userinfo_url.mirrors[0].url = "https://hub.sharbh.dev@evil.example/themes/demo.toml".to_owned();
    let mut zero_width_version = theme.clone();
    zero_width_version.version = "1.0.0\u{200B}".to_owned();
    let mut pickle_weight = theme.clone();
    pickle_weight.id = "weights/evil".to_owned();
    pickle_weight.class = HubArtifactClass::ModelWeight;
    pickle_weight.mirrors[0].url = "https://cdn.example/model.pkl".to_owned();

    let base = std::env::temp_dir().join(format!("srx-hub-client-rules-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("themes")).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::write(base.join("themes").join("demo.toml"), theme_bytes)
        .unwrap_or_else(|e| panic!("write theme: {e}"));
    let cat_path = base.join("catalog.json");
    let catalog_check = |manifest: &HubManifest| {
        let catalog = serde_json::json!({
            "root_version": 1,
            "snapshot_version": 1,
            "timestamp_version": 1,
            "revocation_epoch": 1,
            "expires_utc_secs": 2000000000,
            "root_key_ids": ["root-1"],
            "target_delegations": {
                "theme": {"threshold": 1, "key_ids": ["themes-1"]},
                "model_weight": {"threshold": 1, "key_ids": ["weights-1"]}
            },
            "manifests": [manifest],
        });
        std::fs::write(
            &cat_path,
            serde_json::to_vec(&catalog).unwrap_or_else(|e| panic!("encode: {e}")),
        )
        .unwrap_or_else(|e| panic!("write catalog: {e}"));
        verify_catalog_artifacts(&cat_path, &base)
    };
    let signed_verify = |manifest: &HubManifest| {
        let mut tkeys = BTreeMap::new();
        tkeys.insert(manifest.class, vec![("theme-1", &theme_sk)]);
        let mut tvers = BTreeMap::new();
        tvers.insert(manifest.class, 1);
        let snap = build_signed_hub_snapshot(
            &root,
            &rev,
            std::slice::from_ref(manifest),
            &HubSnapshotVersions {
                generated_utc_secs: 1_800_000_000,
                expires_utc_secs: 2_000_000_000,
                timestamp_version: 1,
                snapshot_version: 1,
                targets_versions: tvers,
            },
            &HubSnapshotSigningKeys {
                root: vec![("root-1", &root_sk)],
                timestamp: vec![("root-1", &root_sk)],
                snapshot: vec![("root-1", &root_sk)],
                revocation: vec![("root-1", &root_sk)],
                targets: tkeys,
            },
        )
        .unwrap_or_else(|e| panic!("build snapshot: {e}"));
        let snap_json = serde_json::to_vec(&snap).unwrap_or_default();
        verify_static_hub_snapshot(
            &snap_json,
            &root,
            &TufClientState::default(),
            1_800_000_001,
            HubVerifyOptions::default(),
        )
    };

    assert!(catalog_check(&theme).is_ok());
    assert!(signed_verify(&theme).is_ok());
    for (name, manifest) in [
        ("userinfo mirror URL", &userinfo_url),
        ("U+200B in version", &zero_width_version),
        (".pkl weight without chunk hashes", &pickle_weight),
    ] {
        assert!(
            catalog_check(manifest).is_err(),
            "catalog-check accepted {name}"
        );
        assert!(
            signed_verify(manifest).is_err(),
            "snapshot verify accepted {name}"
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn catalog_first_slot_filter_parity_and_hub_envelope_metadata() {
    let (mut root, root_sk, cedar_sk, theme_sk, wasi_sk) = fixture_root();
    let skill_sk = SigningKey::from_bytes(&[11u8; 32]);
    let eval_sk = SigningKey::from_bytes(&[12u8; 32]);
    let weight_sk = SigningKey::from_bytes(&[13u8; 32]);
    root.keys.insert("skill-1".to_owned(), key_hex(&skill_sk));
    root.keys.insert("eval-1".to_owned(), key_hex(&eval_sk));
    root.keys.insert("weight-1".to_owned(), key_hex(&weight_sk));
    root.targets.insert(
        HubArtifactClass::Skill,
        TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["skill-1".to_owned()],
        },
    );
    root.targets.insert(
        HubArtifactClass::EvalSmokeSuite,
        TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["eval-1".to_owned()],
        },
    );
    root.targets.insert(
        HubArtifactClass::ModelWeight,
        TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["weight-1".to_owned()],
        },
    );

    let manifests = vec![
        HubManifest {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            id: "themes/slot-demo".to_owned(),
            class: HubArtifactClass::Theme,
            version: "1.0.0".to_owned(),
            license_spdx: "Apache-2.0".to_owned(),
            sha256: sha256_hex_lower(b"t"),
            byte_size: 100,
            chunk_size: 0,
            chunk_sha256s: vec![],
            mirrors: vec![MirrorLocator {
                url: "https://hub.sharbh.dev/objects/themes/slot-demo.toml".to_owned(),
                commit_oid: None,
                provider: "r2".to_owned(),
            }],
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: None,
        },
        HubManifest {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            id: "skills/slot-demo".to_owned(),
            class: HubArtifactClass::Skill,
            version: "1.0.0".to_owned(),
            license_spdx: "MIT".to_owned(),
            sha256: sha256_hex_lower(b"s"),
            byte_size: 200,
            chunk_size: 0,
            chunk_sha256s: vec![],
            mirrors: vec![MirrorLocator {
                url: "https://hub.sharbh.dev/objects/skills/slot-demo.md".to_owned(),
                commit_oid: None,
                provider: "r2".to_owned(),
            }],
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: None,
        },
        HubManifest {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            id: "policies-cedar/slot-demo".to_owned(),
            class: HubArtifactClass::CedarPolicyPack,
            version: "1.0.0".to_owned(),
            license_spdx: "Apache-2.0".to_owned(),
            sha256: sha256_hex_lower(b"c"),
            byte_size: 150,
            chunk_size: 0,
            chunk_sha256s: vec![],
            mirrors: vec![MirrorLocator {
                url: "https://hub.sharbh.dev/objects/policies-cedar/slot-demo.cedar".to_owned(),
                commit_oid: None,
                provider: "r2".to_owned(),
            }],
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: None,
        },
        HubManifest {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            id: "evals-smoke/slot-demo".to_owned(),
            class: HubArtifactClass::EvalSmokeSuite,
            version: "1.0.0".to_owned(),
            license_spdx: "Apache-2.0".to_owned(),
            sha256: sha256_hex_lower(b"e"),
            byte_size: 300,
            chunk_size: 0,
            chunk_sha256s: vec![],
            mirrors: vec![MirrorLocator {
                url: "https://hub.sharbh.dev/objects/evals-smoke/slot-demo.jsonl".to_owned(),
                commit_oid: None,
                provider: "r2".to_owned(),
            }],
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: None,
        },
        HubManifest {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            id: "weights/slot-demo".to_owned(),
            class: HubArtifactClass::ModelWeight,
            version: "1.0.0".to_owned(),
            license_spdx: "Apache-2.0".to_owned(),
            sha256: sha256_hex_lower(b"m"),
            byte_size: 400,
            chunk_size: 0,
            chunk_sha256s: vec![],
            mirrors: vec![MirrorLocator {
                url: "https://hub.sharbh.dev/objects/weights/slot-demo.gguf".to_owned(),
                commit_oid: None,
                provider: "r2".to_owned(),
            }],
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: None,
        },
        HubManifest {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            id: "plugins-wasi/slot-demo".to_owned(),
            class: HubArtifactClass::WasiPlugin,
            version: "1.0.0".to_owned(),
            license_spdx: "Apache-2.0".to_owned(),
            sha256: sha256_hex_lower(b"w"),
            byte_size: 500,
            chunk_size: 0,
            chunk_sha256s: vec![],
            mirrors: vec![MirrorLocator {
                url: "https://hub.sharbh.dev/objects/plugins-wasi/slot-demo.wasm".to_owned(),
                commit_oid: None,
                provider: "r2".to_owned(),
            }],
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: Some(hub::tuf::WasiCapabilityProof {
                wit_world: "sharbh:core/tool-host@1.0.0".to_owned(),
                declared_capabilities: vec!["clock_read".to_owned()],
                cedar_policy_sha256: sha256_hex_lower(b"permit(principal, action, resource);"),
                max_fuel_budget: 1000,
                max_linear_memory_bytes: 1024 * 1024,
                max_wall_timeout_ms: 1000,
                max_table_elements: 64,
            }),
        },
    ];

    let mp = hub::marketplace::build_marketplace_shards_for_site(
        HUB_DEFAULT_TAP_ID,
        &manifests,
        &[],
        &[],
        root.version,
        7,
        9,
        hub::marketplace::HubBrand::Sharbh,
        hub::marketplace::SiteMode::Market,
    )
    .unwrap_or_else(|e| panic!("build 6-facet marketplace: {e}"));

    let css = hub::ui::render_foundry_css(hub::marketplace::HubBrand::Sharbh);
    for slot in 0..6 {
        let radio = format!("id=\"flt-s{slot}\"");
        assert!(mp.index_html.contains(&radio), "missing {radio}");
        let card_attr = format!("data-fslot=\"{slot}\"");
        assert!(mp.index_html.contains(&card_attr), "missing {card_attr}");
        assert!(
            css.contains(&format!(".catalog-scope:has(#flt-s{slot}:checked)")),
            "missing checked CSS rule for slot {slot}"
        );
        assert!(
            css.contains(&format!(".catalog-scope:has(#flt-s{slot}:focus-visible)")),
            "missing focus-visible CSS rule for slot {slot}"
        );
        assert!(
            css.contains(&format!(".pkg-card:not([data-fslot=\"{slot}\"])")),
            "missing hide CSS rule for slot {slot}"
        );
    }
    assert!(mp.index_html.contains("<h3 class=\"card-title\">"));
    assert!(mp.index_html.contains("class=\"catalog-bar\""));
    assert!(css.contains("user-select:all"));
    assert!(
        mp.index_html
            .contains("srx plugin add hub/themes/slot-demo@1.0.0 --egress-tier internet_relay")
    );
    assert!(
        mp.shards
            .iter()
            .find(|s| s.shard.facet == "theme")
            .is_some_and(|s| s.html.contains(
                "srx plugin add hub/themes/slot-demo@1.0.0 --egress-tier internet_relay"
            ))
    );
    let themes_pos = mp
        .index_html
        .find("<span>Themes</span>")
        .unwrap_or_else(|| panic!("missing Themes pill"));
    let skills_pos = mp
        .index_html
        .find("<span>Skills</span>")
        .unwrap_or_else(|| panic!("missing Skills pill"));
    let cedar_pos = mp
        .index_html
        .find("<span>Cedar Policies</span>")
        .unwrap_or_else(|| panic!("missing Cedar Policies pill"));
    assert!(
        themes_pos < skills_pos && skills_pos < cedar_pos,
        "facet pills must follow discovery order"
    );
    let card_theme = mp
        .index_html
        .find("data-facet=\"theme\"")
        .unwrap_or_else(|| panic!("missing theme card"));
    let card_skill = mp
        .index_html
        .find("data-facet=\"skill\"")
        .unwrap_or_else(|| panic!("missing skill card"));
    let card_cedar = mp
        .index_html
        .find("data-facet=\"cedar_policy_pack\"")
        .unwrap_or_else(|| panic!("missing cedar card"));
    assert!(
        card_theme < card_skill && card_skill < card_cedar,
        "cards must follow discovery order"
    );

    // Verify hub.* internal envelope decoding (Snap v7, CRL e9) + sha-cell + form-action 'none'.
    let mut tv = BTreeMap::new();
    let mut tkeys = BTreeMap::new();
    for (class, sk) in [
        (HubArtifactClass::Theme, &theme_sk),
        (HubArtifactClass::Skill, &skill_sk),
        (HubArtifactClass::CedarPolicyPack, &cedar_sk),
        (HubArtifactClass::EvalSmokeSuite, &eval_sk),
        (HubArtifactClass::ModelWeight, &weight_sk),
        (HubArtifactClass::WasiPlugin, &wasi_sk),
    ] {
        tv.insert(class, 7);
        tkeys.insert(class, vec![(class_key_id(class), sk)]);
    }
    let rev = TufRevocationMetadata {
        epoch: 9,
        expires_utc_secs: 2_000_000_000,
        revoked_key_ids: vec![],
        revoked_manifest_sha256s: vec![],
    };
    let snap = build_signed_hub_snapshot(
        &root,
        &rev,
        &manifests,
        &HubSnapshotVersions {
            generated_utc_secs: 1_800_000_000,
            expires_utc_secs: 2_000_000_000,
            timestamp_version: 7,
            snapshot_version: 7,
            targets_versions: tv,
        },
        &HubSnapshotSigningKeys {
            root: vec![("root-1", &root_sk)],
            timestamp: vec![("root-1", &root_sk)],
            snapshot: vec![("root-1", &root_sk)],
            revocation: vec![("root-1", &root_sk)],
            targets: tkeys,
        },
    )
    .unwrap_or_else(|e| panic!("build snapshot: {e}"));
    let hub_html =
        hub::publish::render_branded_hub_html(&root, &snap, hub::marketplace::HubBrand::Sharbh)
            .unwrap_or_else(|e| panic!("render hub html: {e}"));
    assert!(hub_html.contains("class=\"catalog-bar\""));
    assert!(hub_html.contains("Snap v7"));
    assert!(hub_html.contains("CRL e9"));
    assert!(hub_html.contains("class=\"sha-cell\""));
    assert!(!hub_html.contains("class=\"apple-hero\""));
    assert!(HUB_PAGES_HEADERS.contains("form-action 'none'"));
}

fn class_key_id(class: HubArtifactClass) -> &'static str {
    match class {
        HubArtifactClass::Theme => "theme-1",
        HubArtifactClass::Skill => "skill-1",
        HubArtifactClass::CedarPolicyPack => "cedar-1",
        HubArtifactClass::EvalSmokeSuite => "eval-1",
        HubArtifactClass::ModelWeight => "weight-1",
        HubArtifactClass::WasiPlugin => "wasi-1",
    }
}

#[test]
fn market_pins_brand_flagship_theme_first() {
    use hub::marketplace::{HubBrand, SiteMode, build_marketplace_shards_for_site};
    for (brand, flagship, other) in [
        (HubBrand::Sharbh, "themes/sharbh", "themes/aranya"),
        (HubBrand::Shulni, "themes/shulni", "themes/contrast"),
        (HubBrand::Prangri, "themes/prangri", "themes/contrast"),
    ] {
        let manifests: Vec<HubManifest> = [other, flagship]
            .into_iter()
            .map(|id| HubManifest {
                schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
                id: id.to_owned(),
                class: HubArtifactClass::Theme,
                version: "0.0.1".to_owned(),
                license_spdx: "Apache-2.0".to_owned(),
                sha256: sha256_hex_lower(id.as_bytes()),
                byte_size: 128,
                chunk_size: 0,
                chunk_sha256s: vec![],
                mirrors: vec![MirrorLocator {
                    url: format!("{}objects/{id}.toml", brand.hub_url()),
                    commit_oid: None,
                    provider: "r2".to_owned(),
                }],
                canonical_chat_template: None,
                is_blind_holdout: false,
                wasi_capability_proof: None,
            })
            .collect();
        let mp = build_marketplace_shards_for_site(
            brand.default_tap_id(),
            &manifests,
            &[],
            &[],
            1,
            1,
            1,
            brand,
            SiteMode::Market,
        )
        .unwrap_or_else(|e| panic!("build {} market: {e}", brand.slug()));
        let flagship_pos = mp
            .index_html
            .find(&format!("<span class=\"card-id\">{flagship}</span>"))
            .unwrap_or_else(|| panic!("missing flagship card {flagship}"));
        let other_pos = mp
            .index_html
            .find(&format!("<span class=\"card-id\">{other}</span>"))
            .unwrap_or_else(|| panic!("missing other card {other}"));
        assert!(
            flagship_pos < other_pos,
            "{}: expected {flagship} before {other}",
            brand.slug()
        );
    }
}

#[test]
fn catalog_bar_renders_trinity_tap_switcher_across_hub_and_market() {
    let base = std::env::temp_dir().join(format!("srx-hub-tap-switcher-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let bin = env!("CARGO_BIN_EXE_srx-hub");

    for brand in ["sharbh", "shulni", "prangri"] {
        for mode in ["hub", "market"] {
            let out_dir = base.join(format!("{brand}-{mode}"));
            let status = std::process::Command::new(bin)
                .args(["demo-publish", "--brand", brand, "--mode", mode, "--out"])
                .arg(&out_dir)
                .status()
                .unwrap_or_else(|e| panic!("demo-publish {brand}/{mode}: {e}"));
            assert!(status.success(), "demo-publish {brand}/{mode} failed");

            let html = std::fs::read_to_string(out_dir.join("index.html"))
                .unwrap_or_else(|e| panic!("read {brand}/{mode} index.html: {e}"));
            assert!(
                html.len() <= 122_880,
                "{brand}/{mode} html exceeds 122,880 B: {}",
                html.len()
            );
            let lower = html.to_ascii_lowercase();
            assert!(!lower.contains("<script"));
            assert!(!lower.contains("style="));
            assert!(html.contains("aria-label=\"Trinity taps\""));

            let prefix = if mode == "hub" { "hub" } else { "market" };
            for peer in ["sharbh", "shulni", "prangri"] {
                let expected_url = format!("https://{prefix}.{peer}.dev/");
                assert!(
                    html.contains(&expected_url),
                    "{brand}/{mode} missing {expected_url}"
                );
                let active_link =
                    format!("<a class=\"tap-pill\" href=\"{expected_url}\" aria-current=\"page\">");
                if peer == brand {
                    assert!(
                        html.contains(&active_link),
                        "{brand}/{mode} missing active tap link {active_link}"
                    );
                } else {
                    assert!(
                        !html.contains(&active_link),
                        "{brand}/{mode} unexpectedly marked {peer} active"
                    );
                }
            }

            if mode == "market" {
                assert!(
                    html.contains(&format!("srx hub search --brand {brand} --class")),
                    "{brand}/market missing brand-scoped shard table search command"
                );
                assert!(
                    html.contains("srx hub sync --brand all --egress-tier internet_relay"),
                    "{brand}/market missing --brand all FAQ entry"
                );
                let shard_html =
                    std::fs::read_to_string(out_dir.join("wasi_plugin-p0").join("index.html"))
                        .unwrap_or_else(|e| panic!("read {brand}/market shard html: {e}"));
                assert!(
                    shard_html.len() <= 122_880,
                    "{brand}/market shard html exceeds 122,880 B: {}",
                    shard_html.len()
                );
                assert!(
                    shard_html.contains("aria-label=\"Trinity taps\""),
                    "{brand}/market shard missing Trinity tap switcher"
                );
                assert!(
                    shard_html.contains(&format!("srx hub search --brand {brand} --class")),
                    "{brand}/market shard missing brand-scoped search command"
                );
                let p_dir = out_dir.join("p");
                let first_pkg = std::fs::read_dir(&p_dir)
                    .unwrap_or_else(|e| panic!("read {brand}/market p dir: {e}"))
                    .filter_map(Result::ok)
                    .map(|entry| entry.path().join("index.html"))
                    .find(|p| p.is_file())
                    .unwrap_or_else(|| panic!("{brand}/market missing package detail page"));
                let pkg_html = std::fs::read_to_string(&first_pkg)
                    .unwrap_or_else(|e| panic!("read {brand}/market pkg html: {e}"));
                assert!(
                    pkg_html.contains(&format!("srx hub search --brand {brand} --query")),
                    "{brand}/market detail missing brand-scoped search command"
                );
            }
        }
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn multi_catalog_publish_emits_structured_cards_and_peer_tap_badges() {
    use hub::marketplace::{HubBrand, SiteMode};
    use hub::ops::{generate_signing_key_file, publish_catalog_from_files_with_artifacts};

    let base = std::env::temp_dir().join(format!("srx-hub-rich-details-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let keys_dir = base.join("keys");
    let cat_dir = base.join("catalog");
    let out_dir = base.join("dist");
    std::fs::create_dir_all(cat_dir.join("skills")).unwrap_or_else(|e| panic!("mkdir skills: {e}"));
    std::fs::create_dir_all(cat_dir.join("themes")).unwrap_or_else(|e| panic!("mkdir themes: {e}"));
    std::fs::create_dir_all(cat_dir.join("policies-cedar"))
        .unwrap_or_else(|e| panic!("mkdir policies: {e}"));
    std::fs::create_dir_all(cat_dir.join("evals-smoke"))
        .unwrap_or_else(|e| panic!("mkdir evals: {e}"));
    for key_id in ["root-1", "themes-1", "skills-1", "policies-1", "evals-1"] {
        generate_signing_key_file(&keys_dir, key_id, true)
            .unwrap_or_else(|e| panic!("keygen {key_id}: {e}"));
    }

    let theme = "[themes.demo-dark.chrome]\nbg_canvas = \"#0D1117\"\nfg_primary = \"#F0F6FC\"\naccent_primary = \"#EA580C\"\naccent_on_primary = \"#FFFFFF\"\n";
    let skill =
        "# Shared Skill\n\n## Checklist\n\n1. Check signed root.\n2. Confirm airgap default.\n";
    let cedar = "// Block repo sync changes.\nforbid (principal, action == Action::\"hub_sync\", resource) when { context.config_layer == \"repo\" };\n";
    let eval_json = "{\"schema_version\":1,\"is_blind_holdout\":false,\"cases\":[{\"id\":\"k1\",\"rule\":\"r == 1\",\"sample\":\"s1\",\"expected\":\"pass\"}]}";

    std::fs::write(cat_dir.join("themes/sharbh.toml"), theme)
        .unwrap_or_else(|e| panic!("write theme: {e}"));
    std::fs::write(cat_dir.join("skills/shared.md"), skill)
        .unwrap_or_else(|e| panic!("write skill: {e}"));
    std::fs::write(cat_dir.join("policies-cedar/guard.cedar"), cedar)
        .unwrap_or_else(|e| panic!("write cedar: {e}"));
    std::fs::write(cat_dir.join("evals-smoke/smoke.json"), eval_json)
        .unwrap_or_else(|e| panic!("write eval: {e}"));

    let make_manifest = |id: &str, class: &str, ext: &str, bytes: &[u8]| {
        format!(
            "{{\"schema_version\":1,\"id\":\"{id}\",\"class\":\"{class}\",\"version\":\"0.0.1\",\"license_spdx\":\"Apache-2.0\",\"sha256\":\"{}\",\"byte_size\":{},\"chunk_size\":0,\"chunk_sha256s\":[],\"mirrors\":[{{\"url\":\"https://hub.sharbh.dev/objects/{id}{ext}\",\"commit_oid\":null,\"provider\":\"r2\"}}],\"canonical_chat_template\":null,\"is_blind_holdout\":false}}",
            sha256_hex_lower(bytes),
            bytes.len()
        )
    };
    let sharbh_json = format!(
        "{{\"root_version\":1,\"snapshot_version\":5,\"timestamp_version\":5,\"revocation_epoch\":1,\"expires_utc_secs\":2000000000,\"root_threshold\":1,\"root_key_ids\":[\"root-1\"],\"target_delegations\":{{\"theme\":{{\"threshold\":1,\"key_ids\":[\"themes-1\"]}},\"skill\":{{\"threshold\":1,\"key_ids\":[\"skills-1\"]}},\"cedar_policy_pack\":{{\"threshold\":1,\"key_ids\":[\"policies-1\"]}},\"eval_smoke_suite\":{{\"threshold\":1,\"key_ids\":[\"evals-1\"]}}}},\"tap_id\":\"hub\",\"listings\":[{{\"id\":\"themes/sharbh\",\"summary\":\"Theme\",\"status\":\"active\"}},{{\"id\":\"skills/shared\",\"summary\":\"Shared\",\"status\":\"active\"}},{{\"id\":\"policies-cedar/guard\",\"summary\":\"Guard\",\"status\":\"active\"}},{{\"id\":\"evals-smoke/smoke\",\"summary\":\"Smoke\",\"status\":\"active\"}}],\"manifests\":[{},{},{},{}]}}",
        make_manifest("themes/sharbh", "theme", ".toml", theme.as_bytes()),
        make_manifest("skills/shared", "skill", ".md", skill.as_bytes()),
        make_manifest(
            "policies-cedar/guard",
            "cedar_policy_pack",
            ".cedar",
            cedar.as_bytes(),
        ),
        make_manifest(
            "evals-smoke/smoke",
            "eval_smoke_suite",
            ".json",
            eval_json.as_bytes(),
        ),
    );
    let shulni_json = format!(
        "{{\"root_version\":1,\"snapshot_version\":5,\"timestamp_version\":5,\"revocation_epoch\":1,\"expires_utc_secs\":2000000000,\"root_threshold\":1,\"root_key_ids\":[\"root-1\"],\"target_delegations\":{{\"skill\":{{\"threshold\":1,\"key_ids\":[\"skills-1\"]}}}},\"tap_id\":\"shulni\",\"listings\":[{{\"id\":\"skills/shared\",\"summary\":\"Shared\",\"status\":\"active\"}}],\"manifests\":[{}]}}",
        make_manifest("skills/shared", "skill", ".md", skill.as_bytes()),
    );
    std::fs::write(cat_dir.join("catalog.json"), &sharbh_json)
        .unwrap_or_else(|e| panic!("write catalog.json: {e}"));
    std::fs::write(cat_dir.join("shulni.json"), &shulni_json)
        .unwrap_or_else(|e| panic!("write shulni.json: {e}"));

    publish_catalog_from_files_with_artifacts(
        &cat_dir.join("catalog.json"),
        &keys_dir,
        Some(&cat_dir),
        &out_dir,
        1_800_000_000,
        HubBrand::Sharbh,
        SiteMode::Market,
    )
    .unwrap_or_else(|e| panic!("publish sharbh market: {e}"));

    let checks = [
        ("themes-sharbh", "Palette &amp; WCAG Contrast Matrix"),
        ("skills-shared", "Verification Checklist"),
        ("policies-cedar-guard", "Cedar Policy Rule Summary"),
        ("evals-smoke-smoke", "Smoke Eval Cases"),
    ];
    for (slug, marker) in checks {
        let html = std::fs::read_to_string(out_dir.join("p").join(slug).join("index.html"))
            .unwrap_or_else(|e| panic!("read {slug}: {e}"));
        assert!(html.len() <= 122_880, "{slug} exceeded 122,880 B");
        assert!(html.contains(marker), "{slug} missing {marker}");
        assert!(!html.to_ascii_lowercase().contains("<script"));
        assert!(!html.to_ascii_lowercase().contains("style="));
        if slug == "skills-shared" {
            assert!(html.contains("Also Listed On"));
            assert!(html.contains("https://market.shulni.dev/p/skills-shared/"));
        }
    }

    let _ = std::fs::remove_dir_all(&base);
}
