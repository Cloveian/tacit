// a vault made with the TPM opens its index from local/index.tpm with no PIN, on a throwaway swtpm. one test, since
// TACIT_TPM is set for the whole process
#[cfg(test)]
#[cfg(feature = "tpm")]
#[path = "../../tacit-tpm/tests/common/swtpm.rs"]
mod common;

#[cfg(feature = "tpm")]
#[test]
fn the_index_opens_from_the_tpm_with_no_pin_and_only_the_index() {
    use tacit_core::keys::KeyKind;
    let Some(s) = common::swtpm() else { return };
    let tcti = format!("swtpm:host=127.0.0.1,port={}", s.port);
    // SAFETY: this test binary has one test and no other threads read the environment
    unsafe { std::env::set_var("TACIT_TPM", &tcti) };
    let root = std::env::temp_dir().join(format!("tacitd-index-tpm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (vault, made) =
        tacitd::make_vault(&root, b"twelve chars pin", b"password", Some(&tcti)).unwrap();
    tacitd::write_vault(&root, &vault, &made).unwrap();
    assert!(root.join("local/index.tpm").exists() && !root.join("local/index.key").exists());
    let keys = tacitd::opening::open_index_slot(&root).unwrap().unwrap();
    assert_eq!(
        keys.keys().map(|k| k.1).collect::<Vec<_>>(),
        [KeyKind::Index]
    );
    let _ = std::fs::remove_dir_all(&root);
}
