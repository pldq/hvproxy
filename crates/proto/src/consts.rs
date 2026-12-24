use std::time::Duration;

use crate::guid::HvGuid;

pub const PROTO_VERSION: u8 = 1;
pub const DEFAULT_SERVICE_GUID: &str = "8f3a6b52-9c1e-4f2d-b7a4-6d2e8c9f1a30";
pub const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:8888";
pub const DEFAULT_INSTALL_BIND: &str = "0.0.0.0:18081";
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 10_000;
pub const STREAM_KIND_CONTROL: u8 = 0x01;
pub const STREAM_KIND_TUNNEL: u8 = 0x02;
pub const STREAM_KIND_REVERSE: u8 = 0x03;
/// Agent-initiated fixed-target tunnel used by remote port forwarding.
pub const STREAM_KIND_LOCAL_TUNNEL: u8 = 0x04;
pub const MAX_CONTROL_FRAME_LEN: usize = 1024 * 1024;
pub const MAX_TUNNEL_HEADER_LEN: usize = 1024;
/// Maximum length of a forwarding-rule identifier.
pub const MAX_RULE_ID_LEN: usize = 64;
pub const MAX_HTTP_REQUEST_HEADER: usize = 64 * 1024;
pub const MAX_UPSTREAM_RESPONSE_HEADER: usize = 8 * 1024;
pub const AGENT_LOG_QUEUE_CAP: usize = 512;
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
pub const TUNNEL_STATUS_TIMEOUT: Duration = Duration::from_secs(15);

pub fn default_service_guid() -> HvGuid {
    HvGuid::parse(DEFAULT_SERVICE_GUID).expect("valid default guid")
}
