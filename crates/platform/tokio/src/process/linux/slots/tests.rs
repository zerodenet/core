use super::*;

#[test]
fn repeated_collection_retains_the_same_failed_close_and_other_receipts() {
    let mut originals = Originals::default();
    originals.open(ROOT, Path::new("/proc"), true).unwrap();
    originals
        .open(FILE, Path::new("/proc/self/comm"), false)
        .unwrap();
    originals.slots[FILE]
        .as_mut()
        .unwrap()
        .inject_close_error(std::io::Error::from_raw_os_error(libc::EIO));
    let first = originals.close_all().unwrap_err();
    assert_eq!(first.stage, Stage::Close);
    assert_eq!(first.reason, Reason::Io);
    assert_eq!(first.impact, Impact::Component);
    let repeated = originals.close_all().unwrap_err();
    assert!(Arc::ptr_eq(&first, &repeated));
    assert!(Arc::ptr_eq(&first, &originals.failure().unwrap()));
    assert_eq!(originals.closed, 1);
    assert!(originals.slots[ROOT].is_none());
    assert!(originals.slots[FILE].is_some());
    assert!(!originals.confirmed());
}
