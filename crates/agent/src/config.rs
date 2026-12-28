//! Agent-local configuration persistence (`config.toml` next to the executable).
//!
//! The host does not persist node configuration. The agent writes the config
//! delivered by the host into `config.toml` after successfully applying it,
//! and loads that file on startup so the config survives agent restarts.

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use hvproxy_proto::control::NodeConfig;

pub const CONFIG_FILE_NAME: &str = "config.toml";

/// Default config path: `config.toml` in the same directory as the executable.
pub fn default_config_path() -> PathBuf {
    match std::env::current_exe() {
        Ok(exe) => exe
            .parent()
            .map(|dir| dir.join(CONFIG_FILE_NAME))
            .unwrap_or_else(|| PathBuf::from(CONFIG_FILE_NAME)),
        Err(_) => PathBuf::from(CONFIG_FILE_NAME),
    }
}

/// Loads `config.toml`. Returns `Ok(None)` when the file does not exist.
pub fn load(path: &Path) -> io::Result<Option<NodeConfig>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    toml::from_str::<NodeConfig>(&text)
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Serializes `config` and writes it atomically (`config.toml.tmp` + rename).
///
/// On any error the previous `path` content is left untouched.
pub fn save(path: &Path, config: &NodeConfig) -> io::Result<()> {
    let text = toml::to_string_pretty(config)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        std::fs::create_dir_all(parent)?;
    }

    let tmp_path = temp_path(path);

    let write_result = (|| -> io::Result<()> {
        let mut file = std::fs::File::create(&tmp_path)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)
    })();

    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_result
}

fn temp_path(path: &Path) -> PathBuf {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(CONFIG_FILE_NAME);
    let name = format!(".{file_name}.{}.tmp", std::process::id());
    match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => parent.join(name),
        None => PathBuf::from(name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hvproxy_proto::tunnel::TunnelMode;

    fn sample() -> NodeConfig {
        NodeConfig {
            revision: 3,
            name: Some("build".into()),
            autostart: true,
            rules: vec![
                hvproxy_proto::control::RuleConfig {
                    id: "r1".into(),
                    name: Some("db".into()),
                    mode: TunnelMode::Local,
                    listen_addr: "127.0.0.1:8888".into(),
                    target_addr: Some("db.internal:5432".into()),
                    upstream_proxy: None,
                    enabled: true,
                },
                hvproxy_proto::control::RuleConfig {
                    id: "r2".into(),
                    name: None,
                    mode: TunnelMode::Proxy,
                    listen_addr: "127.0.0.1:8889".into(),
                    target_addr: None,
                    upstream_proxy: Some("http://10.0.0.1:3128".into()),
                    enabled: false,
                },
            ],
        }
    }

    #[test]
    fn default_path_is_next_to_executable() {
        let path = default_config_path();
        assert_eq!(path.file_name().unwrap(), CONFIG_FILE_NAME);
        let exe = std::env::current_exe().unwrap();
        assert_eq!(path.parent(), exe.parent());
    }

    #[test]
    fn missing_file_loads_as_none() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load(&dir.path().join(CONFIG_FILE_NAME)).unwrap(), None);
    }

    #[test]
    fn missing_autostart_defaults_to_false() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONFIG_FILE_NAME);
        std::fs::write(&path, b"revision = 1\nrules = []\n").unwrap();
        let cfg = load(&path).unwrap().unwrap();
        assert!(!cfg.autostart);
    }

    #[test]
    fn save_and_load_roundtrip_and_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONFIG_FILE_NAME);
        let cfg = sample();
        save(&path, &cfg).unwrap();
        assert_eq!(load(&path).unwrap(), Some(cfg.clone()));

        let mut updated = cfg;
        updated.revision = 4;
        updated.rules[0].mode = TunnelMode::Remote;
        updated.rules[0].target_addr = Some("127.0.0.1:22".into());
        updated.rules[0].enabled = false;
        save(&path, &updated).unwrap();
        assert_eq!(load(&path).unwrap(), Some(updated));
        assert!(std::fs::read_dir(dir.path())
            .unwrap()
            .all(|e| e.unwrap().file_name() == CONFIG_FILE_NAME));
    }

    #[test]
    fn invalid_toml_is_reported_not_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONFIG_FILE_NAME);
        std::fs::write(&path, b"revision = \"not-a-number\"").unwrap();
        let err = load(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn save_failure_preserves_previous_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONFIG_FILE_NAME);
        let cfg = sample();
        save(&path, &cfg).unwrap();
        let before = std::fs::read(&path).unwrap();

        // 占住临时文件名，使下一次写入在 rename 前失败
        let blocker = temp_path(&path);
        std::fs::create_dir(&blocker).unwrap();
        let mut updated = cfg.clone();
        updated.revision = 99;
        assert!(save(&path, &updated).is_err());

        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(load(&path).unwrap(), Some(cfg));
        std::fs::remove_dir(&blocker).unwrap();
        save(&path, &updated).unwrap();
        assert_eq!(load(&path).unwrap(), Some(updated));
    }
}
