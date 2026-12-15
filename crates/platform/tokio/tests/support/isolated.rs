//! Run a descriptor-sensitive test with its own process descriptor table.
//! Concurrent tests open, inspect and spawn with sockets in the same process.
//! A port-allocation lock cannot isolate those operations.
pub fn ran_in_child() -> bool {
    const CHILD: &str = "ZERO_DESCRIPTOR_TEST_CHILD";
    let thread = std::thread::current();
    let name = thread.name().expect("named test thread");
    if std::env::var(CHILD).as_deref() == Ok(name) {
        return false;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env(CHILD, name)
        .output()
        .expect("run the same test in an isolated process");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed"),
        "{name}: {}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    true
}
