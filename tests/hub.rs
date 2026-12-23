use ed25519_dalek::SigningKey;
use hub::dsse::{DsseError, TufRoleDelegation, sign_dsse_envelope};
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
