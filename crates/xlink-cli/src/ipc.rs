use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use xlink_core::{
    XlinkRuntime,
    pool::{BenchmarkReport, NodeStatusReport},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcEndpointFile {
    pub addr: SocketAddr,
    pub auth_secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcEnvelope {
    pub auth_secret: String,
    pub request: IpcRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Status,
    Ping {
        peer: String,
        count: u32,
    },
    Bench {
        peer: String,
        duration_secs: u64,
        udp_mbps: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcResponse {
    Status {
        report: Box<NodeStatusReport>,
    },
    Ping {
        peer_id: String,
        path_kind: String,
        samples_ms: Vec<f64>,
    },
    Bench {
        report: Box<BenchmarkReport>,
    },
    Error {
        message: String,
    },
}

pub async fn start_ipc_server(
    runtime: Arc<XlinkRuntime>,
    listen_override: Option<SocketAddr>,
    ipc_file_path: PathBuf,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    let bind_addr =
        listen_override.unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("Failed to bind local IPC server on {bind_addr}"))?;
    let actual_addr = listener.local_addr()?;

    let secret = format!("{:032x}", rand_u128());
    let info = IpcEndpointFile {
        addr: actual_addr,
        auth_secret: secret.clone(),
    };

    if let Some(parent) = ipc_file_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(&ipc_file_path, serde_json::to_vec_pretty(&info)?)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&ipc_file_path, fs::Permissions::from_mode(0o600));
    }

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let rt = runtime.clone();
            let expected_secret = secret.clone();
            tokio::spawn(async move {
                let _ = handle_ipc_conn(stream, rt, &expected_secret).await;
            });
        }
    });

    Ok((actual_addr, handle))
}

async fn handle_ipc_conn(
    stream: TcpStream,
    runtime: Arc<XlinkRuntime>,
    expected_secret: &str,
) -> Result<()> {
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    let mut line = String::new();
    if reader.read_line(&mut line).await? == 0 {
        return Ok(());
    }

    let env: IpcEnvelope = match serde_json::from_str(&line) {
        Ok(e) => e,
        Err(e) => {
            let resp = IpcResponse::Error {
                message: format!("Malformed IPC JSON: {e}"),
            };
            wr.write_all(&serde_json::to_vec(&resp)?).await?;
            wr.write_all(b"\n").await?;
            return Ok(());
        }
    };

    if env.auth_secret != expected_secret {
        let resp = IpcResponse::Error {
            message: "IPC authentication secret mismatch".to_string(),
        };
        wr.write_all(&serde_json::to_vec(&resp)?).await?;
        wr.write_all(b"\n").await?;
        return Ok(());
    }

    let resp = match env.request {
        IpcRequest::Status => IpcResponse::Status {
            report: Box::new(runtime.status().await),
        },
        IpcRequest::Ping { peer, count } => match execute_ping(&runtime, &peer, count).await {
            Ok((peer_id, path_kind, samples_ms)) => IpcResponse::Ping {
                peer_id,
                path_kind,
                samples_ms,
            },
            Err(e) => IpcResponse::Error {
                message: format!("{e:#}"),
            },
        },
        IpcRequest::Bench {
            peer,
            duration_secs,
            udp_mbps,
        } => match execute_bench(&runtime, &peer, duration_secs, udp_mbps).await {
            Ok(rep) => IpcResponse::Bench {
                report: Box::new(rep),
            },
            Err(e) => IpcResponse::Error {
                message: format!("{e:#}"),
            },
        },
    };

    wr.write_all(&serde_json::to_vec(&resp)?).await?;
    wr.write_all(b"\n").await?;
    Ok(())
}

pub async fn execute_ping(
    runtime: &XlinkRuntime,
    peer: &str,
    count: u32,
) -> Result<(String, String, Vec<f64>)> {
    let peer_id = runtime.pool.resolve_or_register_peer(peer)?;
    let mux = runtime.pool.get_or_connect(peer_id).await?;
    let mut samples = Vec::new();
    let rounds = count.clamp(1, 50);
    for idx in 0..rounds {
        let rtt = mux.ping(runtime.pool.outbound_token()).await?;
        samples.push(rtt.as_secs_f64() * 1000.0);
        if idx + 1 < rounds {
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }
    let (path_kind, _, _, _) = mux.inspect_path_summary();
    Ok((peer_id.to_string(), path_kind, samples))
}

pub async fn execute_bench(
    runtime: &XlinkRuntime,
    peer: &str,
    duration_secs: u64,
    udp_mbps: u64,
) -> Result<BenchmarkReport> {
    let peer_id = runtime.pool.resolve_or_register_peer(peer)?;
    let mux = runtime.pool.get_or_connect(peer_id).await?;
    mux.run_benchmark(
        runtime.pool.outbound_token(),
        Duration::from_secs(duration_secs.clamp(1, 60)),
        udp_mbps.clamp(1, 5000),
    )
    .await
}

pub async fn call_daemon_ipc(ipc_file_path: &Path, request: IpcRequest) -> Result<IpcResponse> {
    let raw = fs::read_to_string(ipc_file_path).with_context(|| {
        format!(
            "No running xlink daemon IPC file at {} (run `xlink up` first)",
            ipc_file_path.display()
        )
    })?;
    let info: IpcEndpointFile = serde_json::from_str(&raw)?;
    let stream = TcpStream::connect(info.addr)
        .await
        .with_context(|| format!("Could not connect to xlink daemon IPC at {}", info.addr))?;
    let (rd, mut wr) = stream.into_split();
    let env = IpcEnvelope {
        auth_secret: info.auth_secret,
        request,
    };
    wr.write_all(&serde_json::to_vec(&env)?).await?;
    wr.write_all(b"\n").await?;

    let mut reader = BufReader::new(rd);
    let mut line = String::new();
    if reader.read_line(&mut line).await? == 0 {
        bail!("Daemon closed IPC socket without response");
    }
    let resp: IpcResponse = serde_json::from_str(&line)?;
    Ok(resp)
}

fn rand_u128() -> u128 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id() as u128;
    let addr_entropy = (&raw const nanos as usize) as u128;
    nanos ^ (pid << 64) ^ addr_entropy.rotate_left(37)
}
