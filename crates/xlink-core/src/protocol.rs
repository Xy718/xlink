use std::net::{Ipv4Addr, SocketAddr};

use anyhow::{Result, bail};
use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::stun::NatKind;

pub const STREAM_MAGIC: &[u8; 4] = b"XLK1";
const DATAGRAM_MAGIC: u8 = 0xD1;
pub const DATAGRAM_HEADER_LEN: usize = 10;
const MAX_DATAGRAM_FRAGMENTS: usize = 64;
const REASSEMBLY_RING_SLOTS: usize = 256;

/// QUIC stream scheduling priority tiers to prevent bulk transfers from starving interactive traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum StreamPriority {
    Interactive = 100,
    Normal = 50,
    Bulk = 10,
}

impl StreamPriority {
    pub fn infer_for_port(port: u16) -> Self {
        match port {
            22 | 53 | 3389 | 5900 => Self::Interactive,
            445 | 2049 | 873 => Self::Bulk,
            _ => Self::Normal,
        }
    }
}

/// Wire command carried on the first frame of every QUIC bi-directional stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StreamCommand {
    TcpConnect = 0x01,
    UdpDatagramSession = 0x02,
    UdpReliableStream = 0x03,
    ReverseTcpBind = 0x04,
    ReverseTcpAccept = 0x05,
    Ping = 0x06,
    BenchStream = 0x07,
    BenchDatagram = 0x08,
    MeshSync = 0x09,
    NatPunch = 0x0A,
}

impl TryFrom<u8> for StreamCommand {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0x01 => Ok(Self::TcpConnect),
            0x02 => Ok(Self::UdpDatagramSession),
            0x03 => Ok(Self::UdpReliableStream),
            0x04 => Ok(Self::ReverseTcpBind),
            0x05 => Ok(Self::ReverseTcpAccept),
            0x06 => Ok(Self::Ping),
            0x07 => Ok(Self::BenchStream),
            0x08 => Ok(Self::BenchDatagram),
            0x09 => Ok(Self::MeshSync),
            0x0A => Ok(Self::NatPunch),
            other => bail!("Unknown XLK1 stream command: 0x{other:02x}"),
        }
    }
}

/// Stream handshake request sent by the stream initiator.
#[derive(Debug, Clone)]
pub struct OpenRequest {
    pub command: StreamCommand,
    pub session_id: u16,
    pub target_port: u16,
    pub target_host: String,
    pub auth_proof: [u8; 32],
}

impl OpenRequest {
    pub fn auth_context(command: StreamCommand, target_host: &str, target_port: u16) -> String {
        format!("{}:{target_host}:{target_port}", command as u8)
    }

    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let host_bytes = self.target_host.as_bytes();
        if host_bytes.len() > 255 {
            bail!("Target hostname exceeds 255 bytes");
        }
        let mut buf = BytesMut::with_capacity(42 + host_bytes.len());
        buf.put_slice(STREAM_MAGIC);
        buf.put_u8(self.command as u8);
        buf.put_u16(self.session_id);
        buf.put_u16(self.target_port);
        buf.put_slice(&self.auth_proof);
        buf.put_u8(host_bytes.len() as u8);
        buf.put_slice(host_bytes);
        writer.write_all(&buf).await?;
        Ok(())
    }

    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let mut fixed = [0u8; 42];
        reader.read_exact(&mut fixed).await?;
        if &fixed[0..4] != STREAM_MAGIC {
            bail!("Invalid XLK1 stream magic header");
        }
        let command = StreamCommand::try_from(fixed[4])?;
        let session_id = u16::from_be_bytes([fixed[5], fixed[6]]);
        let target_port = u16::from_be_bytes([fixed[7], fixed[8]]);
        let mut auth_proof = [0u8; 32];
        auth_proof.copy_from_slice(&fixed[9..41]);
        let host_len = fixed[41] as usize;

        let mut host_buf = vec![0u8; host_len];
        if host_len > 0 {
            reader.read_exact(&mut host_buf).await?;
        }
        let target_host = String::from_utf8(host_buf)?;

        Ok(Self {
            command,
            session_id,
            target_port,
            target_host,
            auth_proof,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ResponseStatus {
    Ok = 0x00,
    AuthFailed = 0x01,
    AclDenied = 0x02,
    ConnectFailed = 0x03,
}

impl TryFrom<u8> for ResponseStatus {
    type Error = anyhow::Error;

    fn try_from(v: u8) -> Result<Self> {
        match v {
            0x00 => Ok(Self::Ok),
            0x01 => Ok(Self::AuthFailed),
            0x02 => Ok(Self::AclDenied),
            0x03 => Ok(Self::ConnectFailed),
            other => bail!("Unknown response status 0x{other:02x}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct OpenResponse {
    pub status: ResponseStatus,
    pub message: String,
}

impl OpenResponse {
    pub fn ok() -> Self {
        Self {
            status: ResponseStatus::Ok,
            message: String::new(),
        }
    }

    pub fn err(status: ResponseStatus, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let msg = self.message.as_bytes();
        let len = msg.len().min(1024);
        let mut buf = BytesMut::with_capacity(3 + len);
        buf.put_u8(self.status as u8);
        buf.put_u16(len as u16);
        buf.put_slice(&msg[..len]);
        writer.write_all(&buf).await?;
        Ok(())
    }

    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let mut hdr = [0u8; 3];
        reader.read_exact(&mut hdr).await?;
        let status = ResponseStatus::try_from(hdr[0])?;
        let len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
        if len > 2048 {
            bail!("Response message exceeds 2048 bytes");
        }
        let mut msg_buf = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut msg_buf).await?;
        }
        Ok(Self {
            status,
            message: String::from_utf8_lossy(&msg_buf).into_owned(),
        })
    }
}

/// Summary returned by the remote peer after a `BenchDatagram` burst completes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DatagramBenchStats {
    pub packets_received: u64,
    pub bytes_received: u64,
    pub out_of_order_packets: u64,
    pub jitter_ms: f64,
}

///同Overlay网络组内的节点拓扑摘要条目(用于MeshSync自动交换组内成员视图)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MeshMemberBrief {
    pub alias: String,
    pub peer_id: String,
    #[serde(default)]
    pub ticket: Option<String>,
    #[serde(default)]
    pub connected: bool,
}

///连接建立后在同组对等节点间双向交换的Overlay拓扑与签名治理账本声明载荷
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MeshSyncPayload {
    pub node_id: String,
    pub node_name: String,
    pub network_id: String,
    pub network_name: String,
    #[serde(default)]
    pub ticket: Option<String>,
    #[serde(default)]
    pub members: Vec<MeshMemberBrief>,
    #[serde(default)]
    pub genesis: Option<crate::ledger::GroupGenesis>,
    #[serde(default)]
    pub gov_ops: Vec<crate::ledger::SignedGovOp>,
    #[serde(default)]
    pub join_voucher: Option<crate::ledger::SignedJoinGrant>,
    #[serde(default)]
    pub known_vouchers: Vec<(String, crate::ledger::SignedJoinGrant)>,
}

///双向自适应NAT穿透协商报文(通过已鉴权的QUIC控制流双向交换)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NatPunchOffer {
    pub protocol_version: u8,
    pub nat_kind: NatKind,
    ///本机活跃物理网卡绑定的局域网直连候选地址(用于同网段/跨子网内网直连及规避路由器NAT Hairpin/U-turn回环失效)
    #[serde(default)]
    pub lan_addrs: Vec<SocketAddr>,
    ///本机物理网卡绑定的全局单播IPv6候选地址(双端并发双向穿透状态化IPv6防火墙)
    #[serde(default)]
    pub global_v6_addrs: Vec<SocketAddr>,
    ///当本机具备公网IPv4或锥型NAT(NAT1~NAT3)时，专用穿透套接字实时测得的主公网IPv4:Port
    #[serde(default)]
    pub cone_external_v4: Option<SocketAddr>,
    ///多线负载均衡锥型NAT路由器在多条宽带出口上观测到的全部固定公网IPv4:Port候选
    #[serde(default)]
    pub cone_candidates_v4: Vec<SocketAddr>,
    ///当本机为对称型NAT(NAT4)时，实时STUN测得的主公网出口IPv4
    #[serde(default)]
    pub sym_public_ipv4: Option<Ipv4Addr>,
    ///多WAN企业路由器在多台STUN服务器上观测到的全部去重公网出口IPv4列表
    #[serde(default)]
    pub sym_public_ipv4s: Vec<Ipv4Addr>,
    ///当本机为对称型NAT(NAT4)时，连续探测套接字测得的基准公网端口与全量采样端口
    #[serde(default)]
    pub sym_base_port: Option<u16>,
    #[serde(default)]
    pub sym_sample_ports: Vec<u16>,
    ///连续相邻套接字测得的端口步长(p2 - p1)；绝对值1..=128表示顺序可预测NAT4，其余表示随机端口NAT4
    #[serde(default)]
    pub sym_port_stride: Option<i32>,
    ///16字节一次性随机会话盐值，双方合成BLAKE3会话密钥为所有UDP探测帧计算128位MAC防伪造
    pub punch_nonce: [u8; 16],
    ///本次穿透链路的单调递增代数ID，编码进CustomAddr以支持网络漫游后无缝重建新直连路径
    pub link_generation: u64,
}

///锥型NAT端完成本机多层NAT连接跟踪预热开洞后发给对称型NAT端的起跑同步信号
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NatPunchGo {
    pub go: bool,
    #[serde(default)]
    pub prewarmed_ports: usize,
}

///穿透双向确认信号(确保双端均已注册PunchedUdpLink后再发起直连QUIC握手，彻底消除首包竞态)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NatPunchCommit {
    pub ready: bool,
    pub path_label: String,
    #[serde(default)]
    pub observed_remote: Option<SocketAddr>,
}

/// Encodes an application UDP packet into one or more QUIC RFC 9221 Datagram frames
/// guaranteed to fit within `max_quic_datagram`.
pub fn encode_udp_datagram_frames(
    session_id: u16,
    seq: u32,
    payload: &[u8],
    max_quic_datagram: usize,
) -> Result<Vec<Bytes>> {
    let usable_mtu = max_quic_datagram
        .saturating_sub(DATAGRAM_HEADER_LEN)
        .max(256);

    if payload.len() <= usable_mtu {
        let mut buf = BytesMut::with_capacity(DATAGRAM_HEADER_LEN + payload.len());
        write_dgram_header(&mut buf, session_id, seq, 0, 1);
        if !payload.is_empty() {
            buf.put_slice(payload);
        }
        return Ok(vec![buf.freeze()]);
    }

    let frag_total = payload.len().div_ceil(usable_mtu);
    if frag_total > MAX_DATAGRAM_FRAGMENTS {
        bail!(
            "UDP packet ({} bytes) exceeds maximum fragment limit ({} * {} bytes)",
            payload.len(),
            MAX_DATAGRAM_FRAGMENTS,
            usable_mtu
        );
    }

    let mut frames = Vec::with_capacity(frag_total);
    for (idx, chunk) in payload.chunks(usable_mtu).enumerate() {
        let mut buf = BytesMut::with_capacity(DATAGRAM_HEADER_LEN + chunk.len());
        write_dgram_header(&mut buf, session_id, seq, idx as u8, frag_total as u8);
        buf.put_slice(chunk);
        frames.push(buf.freeze());
    }
    Ok(frames)
}

#[inline]
fn write_dgram_header(buf: &mut BytesMut, session_id: u16, seq: u32, frag_idx: u8, frag_total: u8) {
    buf.put_u8(DATAGRAM_MAGIC);
    buf.put_u8(frag_idx);
    buf.put_u8(frag_total);
    buf.put_u8(0);
    buf.put_u16(session_id);
    buf.put_u32(seq);
}

#[derive(Clone, Default)]
struct ReassemblySlot {
    key: u64,
    frag_total: u8,
    received_mask: u64,
    chunks: Vec<Option<Bytes>>,
}

/// Pre-allocated 256-slot O(1) ring-buffer UDP datagram reassembler.
///
/// Unfragmented packets (`frag_total == 1`) take a zero-copy `Bytes::slice` fast path.
/// Fragmented packets use fixed ring slots with `u64` bitmask tracking, naturally evicting
/// dropped incomplete frames without timers, locks, or memory growth.
pub struct UdpReassembler {
    slots: Vec<ReassemblySlot>,
}

impl Default for UdpReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpReassembler {
    pub fn new() -> Self {
        Self {
            slots: vec![ReassemblySlot::default(); REASSEMBLY_RING_SLOTS],
        }
    }

    pub fn ingest(&mut self, frame: Bytes) -> Option<(u16, Bytes)> {
        if frame.len() < DATAGRAM_HEADER_LEN || frame[0] != DATAGRAM_MAGIC {
            return None;
        }
        let frag_idx = frame[1];
        let frag_total = frame[2];
        if frag_total == 0
            || frag_idx >= frag_total
            || (frag_total as usize) > MAX_DATAGRAM_FRAGMENTS
        {
            return None;
        }
        let session_id = u16::from_be_bytes([frame[4], frame[5]]);
        let seq = u32::from_be_bytes([frame[6], frame[7], frame[8], frame[9]]);
        let payload = frame.slice(DATAGRAM_HEADER_LEN..);

        if frag_total == 1 {
            return Some((session_id, payload));
        }

        let key = ((session_id as u64) << 32) | (seq as u64);
        let slot_idx =
            ((seq as usize) ^ ((session_id as usize) << 4)) & (REASSEMBLY_RING_SLOTS - 1);
        let slot = &mut self.slots[slot_idx];

        if slot.key != key || slot.frag_total != frag_total {
            slot.key = key;
            slot.frag_total = frag_total;
            slot.received_mask = 0;
            slot.chunks.clear();
            slot.chunks.resize(frag_total as usize, None);
        }

        let bit = 1u64 << frag_idx;
        if (slot.received_mask & bit) != 0 {
            return None;
        }
        slot.received_mask |= bit;
        slot.chunks[frag_idx as usize] = Some(payload);

        let expected_mask = if frag_total == 64 {
            u64::MAX
        } else {
            (1u64 << frag_total) - 1
        };

        if slot.received_mask == expected_mask {
            let total_len: usize = slot
                .chunks
                .iter()
                .map(|c| c.as_ref().map_or(0, Bytes::len))
                .sum();
            let mut merged = BytesMut::with_capacity(total_len);
            for c in slot.chunks.drain(..).flatten() {
                merged.put(c);
            }
            slot.received_mask = 0;
            slot.frag_total = 0;
            return Some((session_id, merged.freeze()));
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_path_and_out_of_order_reassembly() {
        let single = b"short packet";
        let f1 = encode_udp_datagram_frames(9, 1, single, 1200).unwrap();
        assert_eq!(f1.len(), 1);
        let mut r = UdpReassembler::new();
        let (sid, out) = r.ingest(f1[0].clone()).unwrap();
        assert_eq!(sid, 9);
        assert_eq!(&out[..], single);

        // 1316-byte media packet over narrow 1150-byte initial QUIC datagram MTU
        let media: Vec<u8> = (0..1316).map(|i| (i % 251) as u8).collect();
        let f2 = encode_udp_datagram_frames(42, 777, &media, 1150).unwrap();
        assert_eq!(f2.len(), 2);
        assert!(r.ingest(f2[1].clone()).is_none());
        let (sid2, out2) = r.ingest(f2[0].clone()).unwrap();
        assert_eq!(sid2, 42);
        assert_eq!(&out2[..], &media[..]);

        // 32 KiB jumbo UDP packet
        let jumbo: Vec<u8> = (0..32_768).map(|i| (i & 0xFF) as u8).collect();
        let f3 = encode_udp_datagram_frames(5, 888, &jumbo, 1200).unwrap();
        let mut last = None;
        for frame in f3 {
            if let Some(res) = r.ingest(frame) {
                last = Some(res);
            }
        }
        assert_eq!(&last.unwrap().1[..], &jumbo[..]);
    }
}
