//! `e1c721a` plaintext state dirs. The bytes in `tests/fixtures` were written by
//! that commit's `persist_agent` with `SealPolicy { allow_encrypt: false }` and
//! the seed below. A load must not rewrite them.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tunnet::TunnetNode;
use tunnet_core::{
    DirectStateWithoutGenesis, SealPolicy, SealTier, StatePaths, UnsupportedSealMetaVersion,
};

const SEED: [u8; 32] = *b"tunnet-fixture-seed-------------";

fn policy() -> SealPolicy {
    SealPolicy {
        allow_encrypt: false,
    }
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn stage(name: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("tunnet-lav-meta-{name}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp dir");
    for file in ["state.json", "state.enc", "state.enc.meta"] {
        fs::copy(fixture(name).join(file), dir.join(file)).expect("copy fixture");
    }
    dir
}

fn files(dir: &Path) -> Vec<(&'static str, Vec<u8>)> {
    ["state.json", "state.enc", "state.enc.meta"]
        .into_iter()
        .map(|name| (name, fs::read(dir.join(name)).expect(name)))
        .collect()
}

fn assert_unchanged(dir: &Path, before: &[(&'static str, Vec<u8>)]) {
    let after = files(dir);
    assert_eq!(after, before, "load rewrote the state dir");
}

#[test]
fn e1c721a_managed_plaintext_loads_and_is_not_rewritten() {
    let dir = stage("e1c721a-managed-plaintext");
    let before = files(&dir);
    let paths = StatePaths::from_dir(dir.clone());
    let (identity, state, tier) = tunnet_core::load_agent(&paths, policy()).expect("load_agent");
    assert_eq!(tier, SealTier::Plaintext);
    assert_eq!(identity.secret_bytes, SEED);
    assert!(state.is_managed());
    assert_unchanged(&dir, &before);

    let started = std::thread::spawn({
        let dir = dir.clone();
        move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(20),
                    TunnetNode::builder()
                        .state_dir(dir.to_string_lossy().to_string())
                        .standalone(true)
                        .hostname("fixture")
                        .start(),
                )
                .await
            })
        }
    })
    .join()
    .expect("start thread");
    match started {
        Ok(Ok(_node)) => {}
        Ok(Err(err)) => {
            assert!(
                !matches!(err, tunnet::Error::StateLoad(_)),
                "start rejected the v1 state dir: {err}"
            );
            assert!(
                !err.to_string().contains("unsupported seal metadata"),
                "{err}"
            );
        }
        Err(_) => panic!("TunnetNode::start timed out"),
    }
    assert_unchanged(&dir, &before);
    let meta: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("state.enc.meta")).expect("meta"))
            .expect("meta json");
    assert_eq!(meta["version"], 1);
    assert_eq!(meta["tier"], "plaintext");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e1c721a_direct_plaintext_fails_without_inventing_genesis() {
    let dir = stage("e1c721a-direct-plaintext");
    let before = files(&dir);
    let paths = StatePaths::from_dir(dir.clone());
    let err = match tunnet_core::load_agent(&paths, policy()) {
        Ok(_) => panic!("direct v1 must fail"),
        Err(err) => err,
    };
    let typed = err
        .downcast_ref::<DirectStateWithoutGenesis>()
        .unwrap_or_else(|| panic!("expected DirectStateWithoutGenesis, got {err:#}"));
    assert_eq!(typed.path, paths.state_file());
    let msg = err.to_string();
    assert!(msg.contains("missing genesis"), "{msg}");
    assert!(msg.contains("not migrated"), "{msg}");
    assert_unchanged(&dir, &before);

    let started = std::thread::spawn({
        let dir = dir.clone();
        move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(async {
                TunnetNode::builder()
                    .state_dir(dir.to_string_lossy().to_string())
                    .standalone(true)
                    .hostname("fixture")
                    .start()
                    .await
            })
        }
    })
    .join()
    .expect("start thread");
    match started {
        Err(tunnet::Error::StateLoad(msg)) => {
            assert!(msg.contains("missing genesis"), "{msg}");
            assert!(msg.contains("not migrated"), "{msg}");
        }
        Ok(_) => panic!("expected StateLoad, start succeeded"),
        Err(err) => panic!("expected StateLoad, got {err}"),
    }
    assert_unchanged(&dir, &before);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn unknown_meta_version_is_a_typed_error() {
    let dir = stage("e1c721a-managed-plaintext");
    let before = files(&dir);
    let meta_path = dir.join("state.enc.meta");
    let mut meta: serde_json::Value =
        serde_json::from_slice(&fs::read(&meta_path).expect("meta")).expect("json");
    meta["version"] = serde_json::Value::from(3);
    fs::write(&meta_path, serde_json::to_vec_pretty(&meta).expect("bytes")).expect("write");
    let paths = StatePaths::from_dir(dir.clone());
    let err = match tunnet_core::load_agent(&paths, policy()) {
        Ok(_) => panic!("version 3 must fail"),
        Err(err) => err,
    };
    let typed = err
        .downcast_ref::<UnsupportedSealMetaVersion>()
        .unwrap_or_else(|| panic!("expected UnsupportedSealMetaVersion, got {err:#}"));
    assert_eq!(typed.version, 3);
    assert!(
        err.to_string()
            .contains("unsupported seal metadata version 3")
    );
    let restored = files(&dir);
    assert_eq!(restored[0], before[0]);
    assert_eq!(restored[1], before[1]);
    let _ = fs::remove_dir_all(&dir);
}
