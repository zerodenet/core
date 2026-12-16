use std::io;
use std::sync::Arc;

use ring::digest::{Context, SHA256};

pub fn current_executable_sha256() -> io::Result<String> {
    // The deployment path can already point to the next generation at startup.
    #[cfg(target_os = "linux")]
    let path = std::path::PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let path = std::env::current_exe()?;
    sha256_file(path)
}

fn sha256_file(path: impl AsRef<std::path::Path>) -> io::Result<String> {
    let source = Arc::new(zero_runtime::configuration::ConfigurationSource::default());
    let (_, digest) = source.inspect_file_snapshot(path.as_ref(), |file| {
        let mut digest = Context::new(&SHA256);
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            digest.update(&buffer[..read]);
        }
        use std::fmt::Write;
        let mut hex = String::with_capacity(64);
        for byte in digest.finish().as_ref() {
            write!(hex, "{byte:02x}").expect("write to String");
        }
        Ok(hex)
    })?;
    digest
}
