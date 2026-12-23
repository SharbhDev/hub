use ed25519_dalek::SigningKey;
use hub::dsse::{DsseError, TufRoleDelegation, sign_dsse_envelope};
use hub::ops::{
    CatalogPublishSpec, HubOpsError, R2_ACCESS_KEY_ENV, R2_SECRET_KEY_ENV, presign_from_env,
    publish_catalog_from_files,
};
use hub::publish::{HUB_PAGES_HEADERS, emit_static_hub_dir};
use hub::sigv4::{SigV4Error, SigV4PresignRequest, presign_r2_get_url};
use hub::tuf::{
    HUB_DSSE_MANIFEST_PAYLOAD_TYPE, HUB_SNAPSHOT_SCHEMA_VERSION, HubArtifactClass, HubError,
    HubManifest, HubSnapshotSigningKeys, HubSnapshotVersions, HubVerifyOptions, MirrorLocator,
    TufClientState, TufRevocationMetadata, TufRootMetadata, WasiCapabilityProof,
    build_signed_hub_snapshot, sha256_hex_lower, verify_static_hub_snapshot,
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
    assert!(html.contains("srx hub verify --snapshot snapshot.json --root root.json"));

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
