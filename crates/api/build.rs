use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=ZERO_GIT_COMMIT");
    emit_git_rerun_paths();

    if let Some(commit) = std::env::var("ZERO_GIT_COMMIT")
        .ok()
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| is_full_git_sha(v))
        .or_else(|| git_output(&["rev-parse", "HEAD"]).filter(|v| is_full_git_sha(v)))
    {
        println!("cargo:rustc-env=ZERO_GIT_COMMIT={commit}");
    }

    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_owned());
    let raw_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_else(|_| "unknown".to_owned());
    let raw_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_else(|_| "unknown".to_owned());
    let raw_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    let os = match raw_os.as_str() {
        "macos" => "darwin",
        other => other,
    };
    let arch = match raw_arch.as_str() {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        other => other,
    };
    let abi = if !raw_env.is_empty() {
        raw_env.as_str()
    } else if os == "darwin" {
        "darwin"
    } else {
        "none"
    };

    println!("cargo:rustc-env=ZERO_BUILD_TARGET={target}");
    println!("cargo:rustc-env=ZERO_TARGET_OS={os}");
    println!("cargo:rustc-env=ZERO_TARGET_ARCH={arch}");
    println!("cargo:rustc-env=ZERO_TARGET_ABI={abi}");
}

fn is_full_git_sha(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn emit_git_rerun_paths() {
    if let Some(head_path) = git_output(&["rev-parse", "--git-path", "HEAD"]) {
        println!("cargo:rerun-if-changed={head_path}");
    }
    if let Some(symbolic_ref) = git_output(&["symbolic-ref", "-q", "HEAD"]) {
        if let Some(ref_path) = git_output(&["rev-parse", "--git-path", &symbolic_ref]) {
            println!("cargo:rerun-if-changed={ref_path}");
        }
    }
}

fn git_output(arguments: &[&str]) -> Option<String> {
    let output = Command::new("git").args(arguments).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    (!value.is_empty()).then_some(value)
}
