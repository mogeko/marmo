//! External reference process management for ignored interop tests.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static CONFIG_ID: AtomicU64 = AtomicU64::new(0);

/// Resolves the reference binary, allowing a local override.
pub fn binary(default: &str, variable: &str) -> String {
    std::env::var(variable).unwrap_or_else(|_| default.to_owned())
}

/// A reference process and its generated configuration file.
pub struct ReferenceProcess {
    child: Child,
    config: PathBuf,
}

impl ReferenceProcess {
    /// Writes `config` to a temporary file and starts `program args <config>`.
    pub fn spawn(
        name: &'static str, program: &str, args: &[&str], config: &str, extension: &str,
    ) -> Self {
        let id = CONFIG_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "marmo-interop-{name}-{}-{id}.{extension}",
            std::process::id()
        ));
        std::fs::write(&path, config).expect("write reference config");
        let inherit = std::env::var_os("MARMO_INTEROP_LOG").is_some();
        let mut command = Command::new(program);
        command.args(args).arg(&path);
        if inherit {
            command.stdout(Stdio::inherit()).stderr(Stdio::inherit());
        } else {
            command.stdout(Stdio::null()).stderr(Stdio::null());
        }
        let child = command.spawn().unwrap_or_else(|error| {
            panic!("spawn {name} ({program}): {error}; install it or set its MARMO_*_BIN variable")
        });
        Self {
            child,
            config: path,
        }
    }
}

impl Drop for ReferenceProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.config);
    }
}
