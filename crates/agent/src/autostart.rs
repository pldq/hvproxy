//! Windows per-user autostart registration for the agent.
//!
//! The agent is a console application, not a Windows service, so autostart is
//! implemented as a value under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
//! Enabling writes the current executable and its arguments; disabling removes
//! the value. Both operations are idempotent.

use std::path::Path;
use std::sync::Arc;

/// Registry key that holds per-user logon autostart entries.
pub const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
/// Registry value name used by the agent.
pub const RUN_VALUE: &str = "hvproxy-agent";

type Handler = Arc<dyn Fn(bool) -> Result<(), String> + Send + Sync>;

/// Controls the agent's logon autostart entry.
#[derive(Clone)]
pub struct Autostart {
    handler: Handler,
}

impl std::fmt::Debug for Autostart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Autostart").finish_non_exhaustive()
    }
}

impl Autostart {
    /// Production autostart controller backed by the Windows registry, using
    /// the current executable and its command-line arguments.
    pub fn system() -> Self {
        let command = system_command();
        Self::with_handler(move |enabled| {
            let command = command.as_ref().map_err(|e| e.clone())?.as_str();
            apply_windows(enabled, command)
        })
    }

    /// A backend that succeeds without touching the system. Used by tests so
    /// they never modify the developer's own autostart entry.
    pub fn noop() -> Self {
        Self::with_handler(|_| Ok(()))
    }

    /// Creates a controller backed by a custom handler. Intended for tests.
    pub fn with_handler<F>(handler: F) -> Self
    where
        F: Fn(bool) -> Result<(), String> + Send + Sync + 'static,
    {
        Self {
            handler: Arc::new(handler),
        }
    }

    /// Enables or disables autostart. Idempotent.
    pub fn apply(&self, enabled: bool) -> Result<(), String> {
        (self.handler)(enabled)
    }
}

fn quote_arg(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\\\""))
}

/// Builds the command line stored in the Run value: the quoted executable
/// followed by each quoted argument.
pub fn build_run_command(exe: &Path, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(quote_arg(&exe.to_string_lossy()));
    for arg in args {
        parts.push(quote_arg(arg));
    }
    parts.join(" ")
}

fn system_command() -> Result<String, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("failed to resolve current executable: {e}"))?;
    let args: Vec<String> = std::env::args().skip(1).collect();
    Ok(build_run_command(&exe, &args))
}

/// Arguments for `reg add` that write an autostart command.
pub fn reg_add_args(command: &str) -> Vec<String> {
    vec![
        "add".into(),
        RUN_KEY.into(),
        "/v".into(),
        RUN_VALUE.into(),
        "/t".into(),
        "REG_SZ".into(),
        "/d".into(),
        command.into(),
        "/f".into(),
    ]
}

/// Arguments for `reg query` that check whether the autostart value exists.
pub fn reg_query_args() -> Vec<String> {
    vec![
        "query".into(),
        RUN_KEY.into(),
        "/v".into(),
        RUN_VALUE.into(),
    ]
}

/// Arguments for `reg delete` that remove the autostart value.
pub fn reg_delete_args() -> Vec<String> {
    vec![
        "delete".into(),
        RUN_KEY.into(),
        "/v".into(),
        RUN_VALUE.into(),
        "/f".into(),
    ]
}

#[cfg(windows)]
fn apply_windows(enabled: bool, command: &str) -> Result<(), String> {
    use std::process::Command;

    if enabled {
        let output = Command::new("reg")
            .args(reg_add_args(command))
            .output()
            .map_err(|e| format!("failed to run reg add: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "reg add failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        return Ok(());
    }

    // A missing value (or key) means autostart is already disabled.
    let query = Command::new("reg")
        .args(reg_query_args())
        .output()
        .map_err(|e| format!("failed to run reg query: {e}"))?;
    if !query.status.success() {
        return Ok(());
    }
    let output = Command::new("reg")
        .args(reg_delete_args())
        .output()
        .map_err(|e| format!("failed to run reg delete: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "reg delete failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn apply_windows(_enabled: bool, _command: &str) -> Result<(), String> {
    Err("autostart is only supported on Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn run_command_quotes_executable_and_args() {
        let cmd = build_run_command(
            Path::new(r"C:\Program Files\hvproxy\hvproxy-agent.exe"),
            &[
                "--service-guid".into(),
                "12345678-1234-1234-1234-123456789abc".into(),
                "--agent-id".into(),
                "vm\"1".into(),
            ],
        );
        assert_eq!(
            cmd,
            r#""C:\Program Files\hvproxy\hvproxy-agent.exe" "--service-guid" "12345678-1234-1234-1234-123456789abc" "--agent-id" "vm\"1""#
        );
    }

    #[test]
    fn reg_arguments_target_run_value() {
        let add = reg_add_args(r#""C:\a b\agent.exe" "--agent-id" "x""#);
        assert_eq!(add[0], "add");
        assert_eq!(add[2], "/v");
        assert_eq!(add[3], RUN_VALUE);
        assert_eq!(add[4], "/t");
        assert_eq!(add[5], "REG_SZ");
        assert_eq!(add[6], "/d");
        assert_eq!(add[7], r#""C:\a b\agent.exe" "--agent-id" "x""#);
        assert_eq!(add[8], "/f");

        let query = reg_query_args();
        assert_eq!(query[0], "query");
        assert_eq!(query[1], RUN_KEY);
        assert_eq!(query[3], RUN_VALUE);

        let delete = reg_delete_args();
        assert_eq!(delete[0], "delete");
        assert_eq!(delete[1], RUN_KEY);
        assert_eq!(delete[3], RUN_VALUE);
        assert_eq!(delete[4], "/f");
    }

    #[test]
    fn custom_handler_receives_state_and_errors_propagate() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&calls);
        let auto = Autostart::with_handler(move |enabled| {
            recorded.lock().unwrap().push(enabled);
            if enabled {
                Ok(())
            } else {
                Err("delete failed".into())
            }
        });
        assert!(auto.apply(true).is_ok());
        assert_eq!(auto.apply(false).unwrap_err(), "delete failed");
        assert_eq!(*calls.lock().unwrap(), vec![true, false]);
    }

    #[test]
    fn noop_backend_always_succeeds() {
        assert!(Autostart::noop().apply(true).is_ok());
        assert!(Autostart::noop().apply(false).is_ok());
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_reports_unsupported() {
        assert!(apply_windows(true, "cmd").is_err());
        assert!(apply_windows(false, "cmd").is_err());
    }
}
