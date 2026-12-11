use openssl_src;
use std::env as std_env;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;

use super::env;

const CACHE_SCHEMA: &str = "v1-openssl-4.0.2";

pub fn get_openssl(target: &str) -> (Vec<PathBuf>, PathBuf) {
    println!("cargo:rerun-if-env-changed=ZERO_OPENSSL_CACHE_DIR");
    println!("cargo:rerun-if-env-changed=OPENSSL_CONFIG_DIR");
    if target.contains("msvc") {
        println!("cargo:rerun-if-env-changed=OPENSSL_RUST_USE_NASM");
    }

    let openssl_config_dir = env("OPENSSL_CONFIG_DIR");
    let cache_entry = cache_root().map(|root| {
        let key = cache_key(target, openssl_config_dir.as_deref());
        root.join(key)
    });

    if let Some(entry_dir) = cache_entry.as_deref() {
        if let Some((lib_dir, include_dir)) = try_cache_hit(entry_dir, target) {
            emit_vendored_metadata(&lib_dir);
            return (vec![lib_dir], include_dir);
        }
    }

    let mut openssl_src_build = openssl_src::Build::new();
    if let Some(value) = openssl_config_dir {
        openssl_src_build.openssl_dir(PathBuf::from(value));
    }

    let artifacts = openssl_src_build.build();
    if let Some(entry_dir) = cache_entry.as_deref() {
        match populate_cache(entry_dir, artifacts.lib_dir(), artifacts.include_dir()) {
            Ok((lib_dir, include_dir)) => {
                emit_vendored_metadata(&lib_dir);
                return (vec![lib_dir], include_dir);
            }
            Err(error) => {
                println!(
                    "cargo:warning=zero-openssl-cache: failed to populate {}: {error}",
                    entry_dir.display()
                );
            }
        }
    }

    let lib_dir = artifacts.lib_dir().to_path_buf();
    let include_dir = artifacts.include_dir().to_path_buf();
    emit_vendored_metadata(&lib_dir);
    (vec![lib_dir], include_dir)
}

fn emit_vendored_metadata(lib_dir: &Path) {
    println!("cargo:vendored=1");
    if let Some(root) = lib_dir.parent() {
        println!("cargo:root={}", root.display());
    }
}

fn cache_root() -> Option<PathBuf> {
    if let Some(explicit) = std_env::var_os("ZERO_OPENSSL_CACHE_DIR") {
        let trimmed = explicit.to_string_lossy().trim().to_owned();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("0")
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("false")
        {
            return None;
        }
        return Some(PathBuf::from(explicit));
    }
    if let Some(cargo_home) = std_env::var_os("CARGO_HOME") {
        if !cargo_home.is_empty() {
            return Some(PathBuf::from(cargo_home).join("zero-openssl-cache"));
        }
    }
    let home = std_env::var_os("HOME").or_else(|| std_env::var_os("USERPROFILE"))?;
    if home.is_empty() {
        return None;
    }
    Some(PathBuf::from(home).join(".cargo").join("zero-openssl-cache"))
}

fn cache_key(target: &str, openssl_config_dir: Option<&OsStr>) -> String {
    let crt = if std_env::var("CARGO_CFG_TARGET_FEATURE")
        .unwrap_or_default()
        .split(',')
        .any(|feature| feature.trim() == "crt-static")
    {
        "crt-static"
    } else {
        "crt-dynamic"
    };
    let asm = if target.contains("msvc") {
        if msvc_uses_nasm() {
            "nasm"
        } else {
            "noasm"
        }
    } else {
        "native"
    };
    let cfg_tag = match openssl_config_dir {
        Some(dir) => format!("cfg-{:016x}", fnv1a_64(dir.to_string_lossy().as_bytes())),
        None => "default".to_owned(),
    };
    format!("{CACHE_SCHEMA}-{target}-{crt}-{asm}-{cfg_tag}")
}

fn msvc_uses_nasm() -> bool {
    if let Ok(val) = std_env::var("OPENSSL_RUST_USE_NASM") {
        let lowered = val.trim().to_ascii_lowercase();
        if matches!(lowered.as_str(), "1" | "true" | "yes" | "on") {
            return true;
        }
        if matches!(lowered.as_str(), "0" | "false" | "no" | "off") {
            return false;
        }
    }
    #[cfg(windows)]
    {
        Command::new("cmd")
            .args(["/C", "where nasm"])
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn required_lib_files(target: &str) -> (&'static str, &'static str) {
    if target.contains("msvc") {
        ("libcrypto.lib", "libssl.lib")
    } else {
        ("libcrypto.a", "libssl.a")
    }
}

fn try_cache_hit(entry_dir: &Path, target: &str) -> Option<(PathBuf, PathBuf)> {
    let sentinel = entry_dir.join(".complete");
    let install_dir = entry_dir.join("install");
    let include_dir = install_dir.join("include");
    let lib_dir = install_dir.join("lib");
    let (crypto_lib, ssl_lib) = required_lib_files(target);
    if sentinel.is_file()
        && include_dir.join("openssl").join("opensslv.h").is_file()
        && lib_dir.join(crypto_lib).is_file()
        && lib_dir.join(ssl_lib).is_file()
    {
        Some((lib_dir, include_dir))
    } else {
        None
    }
}

fn populate_cache(
    entry_dir: &Path,
    src_lib_dir: &Path,
    src_include_dir: &Path,
) -> io::Result<(PathBuf, PathBuf)> {
    let parent = entry_dir.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "cache entry has no parent")
    })?;
    fs::create_dir_all(parent)?;

    let file_name = entry_dir
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("openssl");
    let tmp_dir = parent.join(format!(".tmp-{file_name}-{}", std::process::id()));
    if tmp_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    let copy_result = (|| -> io::Result<()> {
        let dst_install = tmp_dir.join("install");
        let dst_include = dst_install.join("include");
        let dst_lib = dst_install.join("lib");
        copy_dir_recursive(src_include_dir, &dst_include)?;
        copy_lib_files(src_lib_dir, &dst_lib)?;
        fs::write(tmp_dir.join(".complete"), b"ok\n")?;
        Ok(())
    })();

    if let Err(error) = copy_result {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(error);
    }

    if entry_dir.exists() && !entry_dir.join(".complete").is_file() {
        let _ = fs::remove_dir_all(entry_dir);
    }
    if let Err(error) = fs::rename(&tmp_dir, entry_dir) {
        let _ = fs::remove_dir_all(&tmp_dir);
        if !entry_dir.join(".complete").is_file() {
            return Err(error);
        }
    }

    let install_dir = entry_dir.join("install");
    Ok((install_dir.join("lib"), install_dir.join("include")))
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let dst_path = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path)?;
        } else if file_type.is_file() {
            fs::copy(entry.path(), dst_path)?;
        }
    }
    Ok(())
}

fn copy_lib_files(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.ends_with(".a")
            || name_str.ends_with(".lib")
            || name_str.ends_with(".pdb")
        {
            fs::copy(entry.path(), dst.join(name))?;
        }
    }
    Ok(())
}
