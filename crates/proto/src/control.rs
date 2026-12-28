use std::io;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::consts::MAX_CONTROL_FRAME_LEN;
use crate::guid::HvGuid;
use crate::tunnel::TunnelMode;

/// Default rule id used for the initial/default rule of a node.
pub const DEFAULT_RULE_ID: &str = "default";

fn default_enabled() -> bool {
    true
}

/// One forwarding rule owned by a node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleConfig {
    /// Stable identifier chosen by the console; unique within a node.
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub mode: TunnelMode,
    #[serde(default)]
    pub listen_addr: String,
    #[serde(default)]
    pub target_addr: Option<String>,
    #[serde(default)]
    pub upstream_proxy: Option<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

/// Node-level forwarding configuration carried in control messages and stored
/// by the agent in `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConfig {
    pub revision: u64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    /// Whether the agent should register itself to start at Windows logon.
    #[serde(default)]
    pub autostart: bool,
}

/// Control-plane messages exchanged over the control stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ControlMessage {
    Hello {
        proto_version: u8,
        agent_id: String,
        hostname: String,
        version: String,
        os: String,
    },
    /// Sent by the agent right after Hello with the configuration currently
    /// persisted in its local `config.toml` (if any).
    ConfigReport {
        #[serde(default)]
        config: Option<NodeConfig>,
    },
    Config(NodeConfig),
    ConfigResult {
        revision: u64,
        ok: bool,
        error: Option<String>,
    },
    Stats {
        uptime_secs: u64,
        active_local_conns: u32,
        total_local_conns: u64,
        total_errors: u64,
        applied_revision: Option<u64>,
        dropped_logs: u64,
    },
    Log {
        ts_ms: u64,
        level: String,
        message: String,
    },
}

/// Writes one control frame: 4-byte big-endian length followed by UTF-8 JSON.
///
/// Returns `InvalidInput` if the serialized message exceeds
/// [`MAX_CONTROL_FRAME_LEN`]; nothing is written to `w` in that case.
pub async fn write_control_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    msg: &ControlMessage,
) -> io::Result<()> {
    let body =
        serde_json::to_vec(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if body.len() > MAX_CONTROL_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("control frame too large: {} bytes", body.len()),
        ));
    }
    let len = body.len() as u32;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(&body).await?;
    w.flush().await?;
    Ok(())
}

/// Reads one control frame.
///
/// Returns `Ok(None)` on a clean EOF before any byte of a frame is read.
/// Returns `InvalidData` if the length is zero or exceeds
/// [`MAX_CONTROL_FRAME_LEN`], or if the payload is not a valid [`ControlMessage`].
pub async fn read_control_frame<R: AsyncRead + Unpin>(
    r: &mut R,
) -> io::Result<Option<ControlMessage>> {
    let mut first = [0u8; 1];
    if r.read(&mut first).await? == 0 {
        return Ok(None);
    }
    let mut len_bytes = [0u8; 4];
    len_bytes[0] = first[0];
    r.read_exact(&mut len_bytes[1..]).await?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len == 0 || len > MAX_CONTROL_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid control frame length: {len}"),
        ));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Validates an agent identifier: 1..=80 characters from `[A-Za-z0-9._-]`.
pub fn validate_agent_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 80 && s.bytes().all(is_id_byte)
}

/// Validates a node identifier: 1..=120 characters from `[A-Za-z0-9._-]`,
/// excluding `.` and `..`.
pub fn validate_node_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 120 && s != "." && s != ".." && s.bytes().all(is_id_byte)
}

fn is_id_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

/// Derives a node id from a VM GUID; zero and loopback GUIDs yield `None`.
pub fn node_id_from_vmid(vmid: HvGuid) -> Option<String> {
    if vmid == HvGuid::ZERO || vmid == HvGuid::LOOPBACK {
        None
    } else {
        Some(format!("vm-{vmid}"))
    }
}

/// Derives a node id from an agent id.
pub fn node_id_from_agent_id(agent_id: &str) -> String {
    format!("agent-{agent_id}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::MAX_CONTROL_FRAME_LEN;
    use crate::guid::HvGuid;

    #[tokio::test]
    async fn all_variants_roundtrip() {
        let msgs = vec![
            ControlMessage::Hello {
                proto_version: 1,
                agent_id: "vm-1".into(),
                hostname: "VM1".into(),
                version: "0.1.0".into(),
                os: "windows".into(),
            },
            ControlMessage::ConfigReport {
                config: Some(NodeConfig {
                    revision: 3,
                    name: Some("build-vm".into()),
                    autostart: true,
                    rules: vec![
                        RuleConfig {
                            id: "r1".into(),
                            name: Some("db".into()),
                            mode: TunnelMode::Local,
                            listen_addr: "127.0.0.1:8888".into(),
                            target_addr: Some("db.internal:5432".into()),
                            upstream_proxy: None,
                            enabled: true,
                        },
                        RuleConfig {
                            id: "r2".into(),
                            name: None,
                            mode: TunnelMode::Proxy,
                            listen_addr: "127.0.0.1:8889".into(),
                            target_addr: None,
                            upstream_proxy: Some("http://10.0.0.1:3128".into()),
                            enabled: false,
                        },
                    ],
                }),
            },
            ControlMessage::ConfigReport { config: None },
            ControlMessage::Config(NodeConfig {
                revision: 3,
                name: Some("build-vm".into()),
                autostart: false,
                rules: vec![RuleConfig {
                    id: "r1".into(),
                    name: None,
                    mode: TunnelMode::Local,
                    listen_addr: "127.0.0.1:8888".into(),
                    target_addr: Some("db.internal:5432".into()),
                    upstream_proxy: None,
                    enabled: true,
                }],
            }),
            ControlMessage::ConfigResult {
                revision: 3,
                ok: false,
                error: Some("bind failed".into()),
            },
            ControlMessage::Stats {
                uptime_secs: 42,
                active_local_conns: 2,
                total_local_conns: 10,
                total_errors: 1,
                applied_revision: Some(3),
                dropped_logs: 0,
            },
            ControlMessage::Log {
                ts_ms: 1797912345678,
                level: "info".into(),
                message: "ready".into(),
            },
        ];
        for m in msgs {
            let mut buf = Vec::new();
            write_control_frame(&mut buf, &m).await.unwrap();
            let len = u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize;
            assert_eq!(len, buf.len() - 4);
            let mut rd = &buf[..];
            assert_eq!(read_control_frame(&mut rd).await.unwrap(), Some(m));
            assert_eq!(read_control_frame(&mut rd).await.unwrap(), None); // clean EOF
        }
    }

    #[tokio::test]
    async fn wire_json_has_internal_type_tag() {
        let mut buf = Vec::new();
        write_control_frame(
            &mut buf,
            &ControlMessage::Log {
                ts_ms: 1,
                level: "info".into(),
                message: "x".into(),
            },
        )
        .await
        .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&buf[4..]).unwrap();
        assert_eq!(v["type"], "Log");
    }

    #[test]
    fn rules_array_roundtrips_and_empty_rules_serializes() {
        let msg = ControlMessage::Config(NodeConfig {
            revision: 2,
            name: Some("n".into()),
            autostart: true,
            rules: vec![],
        });
        let json = serde_json::to_string(&msg).unwrap();
        assert_eq!(serde_json::from_str::<ControlMessage>(&json).unwrap(), msg);
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["autostart"], true);
    }

    #[test]
    fn rule_enabled_defaults_true_and_config_requires_revision() {
        let json =
            br#"{"type":"Config","revision":7,"rules":[{"id":"x","listen_addr":"127.0.0.1:1"}]}"#;
        let msg: ControlMessage = serde_json::from_slice(json).unwrap();
        match msg {
            ControlMessage::Config(cfg) => {
                assert_eq!(cfg.rules.len(), 1);
                assert!(cfg.rules[0].enabled);
                assert_eq!(cfg.rules[0].mode, TunnelMode::Proxy);
                assert!(!cfg.autostart);
            }
            other => panic!("unexpected {other:?}"),
        }
        let missing = br#"{"type":"Config","name":null}"#;
        assert!(serde_json::from_slice::<ControlMessage>(missing).is_err());
    }

    #[test]
    fn config_report_roundtrips_and_defaults_missing_config() {
        let msg = ControlMessage::ConfigReport {
            config: Some(NodeConfig {
                revision: 4,
                name: None,
                autostart: false,
                rules: vec![RuleConfig {
                    id: "r".into(),
                    name: Some("web".into()),
                    mode: TunnelMode::Remote,
                    listen_addr: "127.0.0.1:15432".into(),
                    target_addr: Some("127.0.0.1:5432".into()),
                    upstream_proxy: None,
                    enabled: true,
                }],
            }),
        };
        let json = serde_json::to_string(&msg).unwrap();
        assert_eq!(serde_json::from_str::<ControlMessage>(&json).unwrap(), msg);

        let empty: ControlMessage = serde_json::from_str(r#"{"type":"ConfigReport"}"#).unwrap();
        assert_eq!(empty, ControlMessage::ConfigReport { config: None });
    }

    #[test]
    fn config_mode_serializes_lowercase() {
        let msg = ControlMessage::Config(NodeConfig {
            revision: 1,
            name: None,
            autostart: false,
            rules: vec![
                RuleConfig {
                    id: "disabled".into(),
                    name: None,
                    mode: TunnelMode::Proxy,
                    listen_addr: "127.0.0.1:8889".into(),
                    target_addr: None,
                    upstream_proxy: None,
                    enabled: false,
                },
                RuleConfig {
                    id: "r1".into(),
                    name: None,
                    mode: TunnelMode::Remote,
                    listen_addr: "127.0.0.1:15432".into(),
                    target_addr: Some("127.0.0.1:5432".into()),
                    upstream_proxy: None,
                    enabled: true,
                },
            ],
        });
        let v: serde_json::Value = serde_json::to_value(&msg).unwrap();
        assert_eq!(v["rules"].as_array().unwrap().len(), 2);
        assert_eq!(v["rules"][0]["mode"], "proxy");
        assert_eq!(v["rules"][1]["mode"], "remote");
        assert_eq!(v["rules"][1]["target_addr"], "127.0.0.1:5432");
        assert!(v.get("mode").is_none());
        assert!(v.get("listen_addr").is_none());
    }

    #[tokio::test]
    async fn oversized_and_invalid_frames_rejected() {
        let mut buf = ((MAX_CONTROL_FRAME_LEN as u32) + 1).to_be_bytes().to_vec();
        buf.extend_from_slice(&[0u8; 8]);
        let err = read_control_frame(&mut &buf[..]).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        let bad = b"not json";
        let mut buf = (bad.len() as u32).to_be_bytes().to_vec();
        buf.extend_from_slice(bad);
        assert_eq!(
            read_control_frame(&mut &buf[..]).await.unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );

        let unknown = br#"{"type":"Nope"}"#;
        let mut buf = (unknown.len() as u32).to_be_bytes().to_vec();
        buf.extend_from_slice(unknown);
        assert_eq!(
            read_control_frame(&mut &buf[..]).await.unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn write_rejects_oversized_message() {
        let mut buf = Vec::new();
        let big = ControlMessage::Log {
            ts_ms: 1,
            level: "info".into(),
            message: "x".repeat(MAX_CONTROL_FRAME_LEN),
        };
        assert_eq!(
            write_control_frame(&mut buf, &big)
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert!(buf.is_empty());
    }

    #[test]
    fn id_validation_and_node_id_derivation() {
        assert!(validate_agent_id("abc.DEF_1-2"));
        for bad in ["", "a/b", "a b", "abc:def", &"a".repeat(81)] {
            assert!(!validate_agent_id(bad), "{bad}");
        }
        assert!(validate_node_id("vm-8f3a6b52-9c1e-4f2d-b7a4-6d2e8c9f1a30"));
        assert!(validate_node_id("agent-host_01"));
        for bad in ["", ".", "..", "../x", "a/b", &"a".repeat(121)] {
            assert!(!validate_node_id(bad), "{bad}");
        }
        let vmid = HvGuid::parse("8f3a6b52-9c1e-4f2d-b7a4-6d2e8c9f1a30").unwrap();
        assert_eq!(
            node_id_from_vmid(vmid).as_deref(),
            Some("vm-8f3a6b52-9c1e-4f2d-b7a4-6d2e8c9f1a30")
        );
        assert_eq!(node_id_from_vmid(HvGuid::ZERO), None);
        assert_eq!(node_id_from_vmid(HvGuid::LOOPBACK), None);
        assert_eq!(node_id_from_agent_id("abc"), "agent-abc");
    }
}
