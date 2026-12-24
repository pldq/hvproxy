use clap::Parser;

use hvproxy_agent::session::{
    default_hostname, detect_agent_id, run_forever, AgentArgs, AgentShared,
};
use hvproxy_proto::consts::default_service_guid;
use hvproxy_proto::control::validate_agent_id;
use hvproxy_proto::guid::HvGuid;
use tracing_subscriber::EnvFilter;

#[derive(clap::Parser)]
struct Cli {
    #[arg(long)]
    service_guid: Option<String>,
    #[arg(long, value_parser = ["parent", "loopback"], default_value = "parent")]
    vmid: String,
    #[arg(long, value_parser = parse_agent_id)]
    agent_id: Option<String>,
}

fn parse_agent_id(s: &str) -> Result<String, String> {
    if validate_agent_id(s) {
        Ok(s.to_string())
    } else {
        Err(format!(
            "invalid agent_id {s:?}: must match [A-Za-z0-9._-]{{1,80}}"
        ))
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("info"))
        .with_ansi(false)
        .init();

    let service_guid = match &cli.service_guid {
        Some(s) => {
            HvGuid::parse(s).map_err(|e| anyhow::anyhow!("invalid --service-guid {s:?}: {e}"))?
        }
        None => default_service_guid(),
    };
    let parent = if cli.vmid == "loopback" {
        HvGuid::LOOPBACK
    } else {
        HvGuid::PARENT
    };

    let args = AgentArgs {
        service_guid,
        parent,
        agent_id: cli.agent_id.unwrap_or_else(detect_agent_id),
        hostname: default_hostname(),
        version: env!("CARGO_PKG_VERSION").into(),
        os: "windows".into(),
    };
    let shared = AgentShared::new(args);
    shared.logs.info(format!(
        "hvproxy-agent {} starting: agent_id={} hostname={} parent={} service={}",
        env!("CARGO_PKG_VERSION"),
        shared.args.agent_id,
        shared.args.hostname,
        shared.args.parent,
        shared.args.service_guid
    ));
    shared.apply_local_config().await;
    run_forever(shared).await;
    Ok(())
}
