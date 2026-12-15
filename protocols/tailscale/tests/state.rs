use std::fs;
use std::path::PathBuf;

use rand::RngCore;
use tailscale::state::{NodeState, StateError};

fn unique_temp_path(name: &str) -> PathBuf {
    let mut nonce = [0u8; 8];
    rand::rng().fill_bytes(&mut nonce);
    std::env::temp_dir()
        .join(format!("zero-tailscale-state-test-{}", hex::encode(nonce)))
        .join(name)
}

#[test]
fn node_state_json_round_trip_and_redacted_debug() {
    let generated = NodeState::generate();
    assert_eq!(generated.backend_log_id.len(), 64);
    assert!(generated
        .backend_log_id
        .bytes()
        .all(|b| b.is_ascii_hexdigit()));

    let debug_text = format!("{generated:?}");
    assert!(debug_text.contains("[REDACTED]"));
    assert!(!debug_text.contains(&generated.machine_private.to_text()));
    assert!(!debug_text.contains(&generated.node_private.to_text()));

    let bytes = generated.to_json_bytes().expect("serialize node state");
    let decoded = NodeState::from_json_bytes(&bytes).expect("parse node state");

    assert_eq!(
        decoded.machine_private.to_bytes(),
        generated.machine_private.to_bytes()
    );
    assert_eq!(
        decoded.node_private.to_bytes(),
        generated.node_private.to_bytes()
    );
    assert_eq!(decoded.backend_log_id, generated.backend_log_id);
}

#[test]
fn node_state_rejects_invalid_json_and_fields() {
    let bad_log_id = br#"{
        "version": 1,
        "machine_private": "privkey:0101010101010101010101010101010101010101010101010101010101010101",
        "node_private": "privkey:0202020202020202020202020202020202020202020202020202020202020202",
        "backend_log_id": "too-short"
    }"#;
    assert!(matches!(
        NodeState::from_json_bytes(bad_log_id),
        Err(StateError::InvalidBackendLogId)
    ));

    let bad_version = br#"{
        "version": 99,
        "machine_private": "privkey:0101010101010101010101010101010101010101010101010101010101010101",
        "node_private": "privkey:0202020202020202020202020202020202020202020202020202020202020202",
        "backend_log_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }"#;
    assert!(matches!(
        NodeState::from_json_bytes(bad_version),
        Err(StateError::UnsupportedVersion(99))
    ));
}

#[test]
fn load_or_create_persists_and_reloads_atomically() {
    let path = unique_temp_path("node-state.json");
    let dir = path.parent().unwrap().to_path_buf();

    let (created_state, created) = NodeState::load_or_create(&path).expect("create state file");
    assert!(created);
    assert!(path.is_file());

    let (loaded_state, created_again) = NodeState::load_or_create(&path).expect("load state file");
    assert!(!created_again);
    assert_eq!(
        loaded_state.machine_private.to_bytes(),
        created_state.machine_private.to_bytes()
    );
    assert_eq!(
        loaded_state.node_private.to_bytes(),
        created_state.node_private.to_bytes()
    );
    assert_eq!(loaded_state.backend_log_id, created_state.backend_log_id);

    // Overwriting an existing state file atomically (e.g. node key rotation) must succeed.
    let mut rotated = created_state.clone();
    rotated.node_private = tailscale::key::NodePrivate::generate();
    rotated.save_atomic(&path).expect("atomic overwrite");
    let (reloaded, created_third) = NodeState::load_or_create(&path).expect("reload rotated");
    assert!(!created_third);
    assert_eq!(
        reloaded.node_private.to_bytes(),
        rotated.node_private.to_bytes()
    );
    assert_eq!(
        reloaded.machine_private.to_bytes(),
        created_state.machine_private.to_bytes()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn node_state_rejects_oversized_file() {
    let path = unique_temp_path("oversized-state.json");
    let dir = path.parent().unwrap().to_path_buf();
    fs::create_dir_all(&dir).expect("create temp dir");
    fs::write(&path, vec![b' '; 65 * 1024]).expect("write oversized file");

    let err = NodeState::load_or_create(&path).expect_err("must reject oversized state file");
    assert!(
        matches!(err, StateError::FileTooLarge(_)),
        "expected FileTooLarge, got {err:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn node_state_rejects_symlink_on_load_and_save() {
    let target = unique_temp_path("real-state.json");
    let dir = target.parent().unwrap().to_path_buf();
    let (original, created) = NodeState::load_or_create(&target).expect("create target state");
    assert!(created);

    let link = dir.join("symlink-state.json");
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&target, &link).is_ok();
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_file(&target, &link).is_ok();
    #[cfg(not(any(unix, windows)))]
    let linked = false;

    if linked {
        let load_err = NodeState::load_or_create(&link).expect_err("must reject symlink on load");
        assert!(
            matches!(load_err, StateError::Symlink),
            "expected Symlink on load, got {load_err:?}"
        );

        let replacement = NodeState::generate();
        let save_err = replacement
            .save_atomic(&link)
            .expect_err("must reject symlink on save");
        assert!(
            matches!(save_err, StateError::Symlink),
            "expected Symlink on save, got {save_err:?}"
        );

        let (still_original, _) = NodeState::load_or_create(&target).expect("reload target");
        assert_eq!(
            still_original.node_private.to_bytes(),
            original.node_private.to_bytes()
        );
    }

    let _ = fs::remove_dir_all(&dir);
}
