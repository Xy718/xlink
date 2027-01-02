//零服务器去中心化Overlay网络组治理账本：
//基于创世锚点GroupGenesis、联合群主Co-Owner节点密钥授权、签名操作集SignedGovOp(G-Set CRDT)与离线可验签入组通行证SignedJoinGrant
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use iroh::{EndpointId, SecretKey};
use iroh_base::Signature;
use rand::RngExt;
use serde::{Deserialize, Serialize};

use crate::config::{
    OverlayInviteTicket, XlinkTicket, normalize_network_id, preserve_parent_owner_if_root,
};

pub const CLOCK_SKEW_TOLERANCE_SECS: u64 = 300;
const DOMAIN_GENESIS_SIGN: &[u8] = b"xlink-group-genesis-v1\0";
const DOMAIN_GENESIS_ID: &[u8] = b"xlink-genesis-id-v1\0";
const DOMAIN_GOV_OP_SIGN: &[u8] = b"xlink-gov-op-v1\0";
const DOMAIN_GOV_OP_ID: &[u8] = b"xlink-gov-op-id-v1\0";
const DOMAIN_JOIN_GRANT_SIGN: &[u8] = b"xlink-join-grant-v1\0";

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn encode_sig_hex(sig: &Signature) -> String {
    data_encoding::HEXLOWER.encode(&sig.to_bytes())
}

fn decode_sig_hex(raw: &str) -> Result<Signature> {
    let bytes = data_encoding::HEXLOWER
        .decode(raw.trim().as_bytes())
        .context("无效的Ed25519签名十六进制编码")?;
    let arr: [u8; 64] = bytes
        .try_into()
        .map_err(|_| anyhow!("Ed25519签名长度必须为64字节"))?;
    Ok(Signature::from_bytes(&arr))
}

fn keyed_domain_digest(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

///Overlay网络组治理模式：Psk兼容对等共享密钥模式，Ledger启用零服务器多群主签名账本托管
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NetworkGovernanceMode {
    #[default]
    Psk,
    Ledger,
}

impl NetworkGovernanceMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Psk => "psk",
            Self::Ledger => "ledger",
        }
    }
}

///账本治理模式下的成员权限角色(Owner支持多个联合群主设备共治，彻底消除单机私钥单点故障)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupRole {
    Owner,
    Admin,
    Member,
}

impl GroupRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Member => "member",
        }
    }

    pub fn parse_role(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "owner" | "co_owner" | "co-owner" => Ok(Self::Owner),
            "admin" => Ok(Self::Admin),
            "member" => Ok(Self::Member),
            other => bail!("未知的网络组角色 '{other}'，可选值: owner / admin / member"),
        }
    }

    pub fn can_invite(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }

    pub fn can_manage_roles(self) -> bool {
        matches!(self, Self::Owner)
    }

    pub fn can_kick(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }
}

///创世群身份锚点：绑定network_id与建组节点的Ed25519公钥签名，派生不可伪造的genesis_hash
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupGenesis {
    pub version: u8,
    pub network_id: String,
    pub initial_name: String,
    #[serde(default)]
    pub initial_ula_subnet: Option<String>,
    pub founder_peer_id: EndpointId,
    pub created_at_unix: u64,
    pub founder_signature: String,
}

#[derive(Serialize)]
struct CanonicalGenesisPayload<'a> {
    version: u8,
    network_id: &'a str,
    initial_name: &'a str,
    initial_ula_subnet: Option<&'a str>,
    founder_peer_id: String,
    created_at_unix: u64,
}

impl GroupGenesis {
    pub fn create(
        network_id: &str,
        initial_name: &str,
        initial_ula_subnet: Option<String>,
        founder_secret: &SecretKey,
        created_at_unix: u64,
    ) -> Self {
        let nid = normalize_network_id(network_id);
        let clean_sub = initial_ula_subnet
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let founder_peer_id = founder_secret.public();
        let mut draft = Self {
            version: 1,
            network_id: nid,
            initial_name: initial_name.trim().to_string(),
            initial_ula_subnet: clean_sub,
            founder_peer_id,
            created_at_unix,
            founder_signature: String::new(),
        };
        let digest = draft.signing_digest();
        let sig = founder_secret.sign(&digest);
        draft.founder_signature = encode_sig_hex(&sig);
        draft
    }

    fn canonical_bytes(&self) -> Vec<u8> {
        let p = CanonicalGenesisPayload {
            version: self.version,
            network_id: &self.network_id,
            initial_name: &self.initial_name,
            initial_ula_subnet: self.initial_ula_subnet.as_deref(),
            founder_peer_id: self.founder_peer_id.to_string(),
            created_at_unix: self.created_at_unix,
        };
        serde_json::to_vec(&p).expect("canonical genesis serialization must succeed")
    }

    fn signing_digest(&self) -> [u8; 32] {
        keyed_domain_digest(DOMAIN_GENESIS_SIGN, &self.canonical_bytes())
    }

    pub fn genesis_hash(&self) -> String {
        let d = keyed_domain_digest(DOMAIN_GENESIS_ID, &self.canonical_bytes());
        data_encoding::HEXLOWER.encode(&d)
    }

    pub fn verify(&self) -> Result<()> {
        if self.version != 1 {
            bail!("不支持的GroupGenesis协议版本 {}", self.version);
        }
        let sig = decode_sig_hex(&self.founder_signature)?;
        let digest = self.signing_digest();
        self.founder_peer_id
            .verify(&digest, &sig)
            .map_err(|_| anyhow!("GroupGenesis创世签名校验失败"))
    }
}

///签名治理动作枚举
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GovAction {
    SetMemberRole {
        target: EndpointId,
        alias: String,
        role: GroupRole,
        #[serde(default)]
        ticket_hint: Option<String>,
    },
    RevokeMember {
        target: EndpointId,
        #[serde(default)]
        reason: Option<String>,
    },
    RevokeGrant {
        grant_id: String,
    },
    UpdateMeta {
        name: String,
        #[serde(default)]
        ula_subnet: Option<String>,
    },
}

fn action_order_rank(action: &GovAction) -> u8 {
    //同一lamport_seq并发操作按确定性安全优先级排序:SetMemberRole先于RevokeMember，确保同序号并发踢人始终优先(Revoke-Wins)
    match action {
        GovAction::UpdateMeta { .. } => 0,
        GovAction::SetMemberRole { .. } => 1,
        GovAction::RevokeGrant { .. } => 2,
        GovAction::RevokeMember { .. } => 3,
    }
}

///单条可独立验签的治理操作记录(G-Set CRDT元素)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedGovOp {
    pub op_id: String,
    pub genesis_hash: String,
    pub lamport_seq: u64,
    pub issued_at_unix: u64,
    pub actor_peer_id: EndpointId,
    #[serde(default)]
    pub parent_op_ids: Vec<String>,
    pub action: GovAction,
    pub signature: String,
}

#[derive(Serialize)]
struct CanonicalGovOpPayload<'a> {
    genesis_hash: &'a str,
    lamport_seq: u64,
    issued_at_unix: u64,
    actor_peer_id: String,
    parent_op_ids: &'a [String],
    action: &'a GovAction,
}

impl SignedGovOp {
    pub fn sign_new(
        genesis_hash: &str,
        lamport_seq: u64,
        issued_at_unix: u64,
        mut parent_op_ids: Vec<String>,
        action: GovAction,
        actor_secret: &SecretKey,
    ) -> Self {
        parent_op_ids.sort();
        parent_op_ids.dedup();
        let actor_peer_id = actor_secret.public();
        let mut draft = Self {
            op_id: String::new(),
            genesis_hash: genesis_hash.to_string(),
            lamport_seq,
            issued_at_unix,
            actor_peer_id,
            parent_op_ids,
            action,
            signature: String::new(),
        };
        draft.op_id = draft.compute_op_id();
        let digest = draft.signing_digest();
        let sig = actor_secret.sign(&digest);
        draft.signature = encode_sig_hex(&sig);
        draft
    }

    fn canonical_bytes(&self) -> Vec<u8> {
        let p = CanonicalGovOpPayload {
            genesis_hash: &self.genesis_hash,
            lamport_seq: self.lamport_seq,
            issued_at_unix: self.issued_at_unix,
            actor_peer_id: self.actor_peer_id.to_string(),
            parent_op_ids: &self.parent_op_ids,
            action: &self.action,
        };
        serde_json::to_vec(&p).expect("canonical gov op serialization must succeed")
    }

    fn compute_op_id(&self) -> String {
        let d = keyed_domain_digest(DOMAIN_GOV_OP_ID, &self.canonical_bytes());
        data_encoding::HEXLOWER.encode(&d)
    }

    fn signing_digest(&self) -> [u8; 32] {
        keyed_domain_digest(DOMAIN_GOV_OP_SIGN, &self.canonical_bytes())
    }

    pub fn verify_signature(&self) -> Result<()> {
        let expected_id = self.compute_op_id();
        if self.op_id != expected_id {
            bail!("治理操作op_id摘要不匹配");
        }
        let sig = decode_sig_hex(&self.signature)?;
        let digest = self.signing_digest();
        self.actor_peer_id
            .verify(&digest, &sig)
            .map_err(|_| anyhow!("治理操作Ed25519签名校验失败"))
    }
}

///由任一有效群主或管理员签发的离线可验签入组通行证(支持定向绑定公钥或限时免预交公钥两档模式)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedJoinGrant {
    pub grant_id: String,
    pub network_id: String,
    pub genesis_hash: String,
    pub issuer_peer_id: EndpointId,
    #[serde(default)]
    pub bound_peer_id: Option<EndpointId>,
    #[serde(default)]
    pub assigned_alias: Option<String>,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub signature: String,
}

#[derive(Serialize)]
struct CanonicalJoinGrantPayload<'a> {
    grant_id: &'a str,
    network_id: &'a str,
    genesis_hash: &'a str,
    issuer_peer_id: String,
    bound_peer_id: Option<String>,
    assigned_alias: Option<&'a str>,
    issued_at_unix: u64,
    expires_at_unix: u64,
}

impl SignedJoinGrant {
    pub fn sign_new(
        network_id: &str,
        genesis_hash: &str,
        bound_peer_id: Option<EndpointId>,
        assigned_alias: Option<String>,
        issued_at_unix: u64,
        expires_at_unix: u64,
        issuer_secret: &SecretKey,
    ) -> Result<Self> {
        if bound_peer_id.is_none() && expires_at_unix == 0 {
            bail!("未绑定目标节点公钥的通用邀请码必须设置过期时间");
        }
        let mut rand_bytes = [0u8; 16];
        rand::rng().fill(&mut rand_bytes);
        let grant_id = data_encoding::HEXLOWER.encode(&rand_bytes);
        let clean_alias = assigned_alias
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let mut draft = Self {
            grant_id,
            network_id: normalize_network_id(network_id),
            genesis_hash: genesis_hash.to_string(),
            issuer_peer_id: issuer_secret.public(),
            bound_peer_id,
            assigned_alias: clean_alias,
            issued_at_unix,
            expires_at_unix,
            signature: String::new(),
        };
        let digest = draft.signing_digest();
        let sig = issuer_secret.sign(&digest);
        draft.signature = encode_sig_hex(&sig);
        Ok(draft)
    }

    fn canonical_bytes(&self) -> Vec<u8> {
        let p = CanonicalJoinGrantPayload {
            grant_id: &self.grant_id,
            network_id: &self.network_id,
            genesis_hash: &self.genesis_hash,
            issuer_peer_id: self.issuer_peer_id.to_string(),
            bound_peer_id: self.bound_peer_id.map(|id| id.to_string()),
            assigned_alias: self.assigned_alias.as_deref(),
            issued_at_unix: self.issued_at_unix,
            expires_at_unix: self.expires_at_unix,
        };
        serde_json::to_vec(&p).expect("canonical join grant serialization must succeed")
    }

    fn signing_digest(&self) -> [u8; 32] {
        keyed_domain_digest(DOMAIN_JOIN_GRANT_SIGN, &self.canonical_bytes())
    }

    pub fn verify_signature(&self) -> Result<()> {
        if self.bound_peer_id.is_none() && self.expires_at_unix == 0 {
            bail!("拒绝无过期时间的未绑定公钥邀请凭证");
        }
        let sig = decode_sig_hex(&self.signature)?;
        let digest = self.signing_digest();
        self.issuer_peer_id
            .verify(&digest, &sig)
            .map_err(|_| anyhow!("入组通行证Ed25519签名校验失败"))
    }

    ///结合当前折叠出的群组治理状态校验指定对等节点持有的通行证是否有效
    pub fn verify_for_peer(
        &self,
        peer_id: EndpointId,
        state: &FoldedGovernanceState,
        now_unix: u64,
    ) -> Result<()> {
        if normalize_network_id(&self.network_id) != state.network_id {
            bail!("入组通行证所属网络组标识不匹配");
        }
        if self.genesis_hash != state.genesis_hash {
            bail!("入组通行证创世指纹不匹配");
        }
        self.verify_signature()?;
        if state.revoked_grant_ids.contains(&self.grant_id) {
            bail!("该入组邀请码已被群主或管理员作废");
        }
        if state.revoked_members.contains_key(&peer_id) {
            bail!("该节点已被移出网络组并处于吊销名单中");
        }
        let Some(issuer_entry) = state.active_members.get(&self.issuer_peer_id) else {
            bail!("签发该邀请码的管理节点已不在有效成员列表中");
        };
        if !issuer_entry.role.can_invite() {
            bail!("该邀请码的签发者不具备群主或管理员签发权限");
        }
        if let Some(bound) = self.bound_peer_id
            && bound != peer_id
        {
            bail!("该定向入组通行证已绑定其他设备公钥，无法在当前节点使用");
        }
        if self.expires_at_unix > 0
            && now_unix > self.expires_at_unix.saturating_add(CLOCK_SKEW_TOLERANCE_SECS)
        {
            bail!("该限时入组邀请码已过期");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoldedMemberEntry {
    pub peer_id: EndpointId,
    pub alias: String,
    pub role: GroupRole,
    pub updated_at_unix: u64,
    pub updated_by: EndpointId,
    pub ticket_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoldedRevokedEntry {
    pub peer_id: EndpointId,
    pub revoked_at_unix: u64,
    pub revoked_by: EndpointId,
    pub revoked_by_owner: bool,
    pub reason: Option<String>,
}

///由GroupGenesis + SignedGovOp集合确定性全序折叠得出的当前群组权限视图
#[derive(Debug, Clone)]
pub struct FoldedGovernanceState {
    pub network_id: String,
    pub genesis_hash: String,
    pub network_name: String,
    pub ula_subnet: Option<String>,
    pub founder_peer_id: EndpointId,
    pub max_lamport_seq: u64,
    pub applied_op_count: usize,
    pub head_op_ids: Vec<String>,
    pub active_members: BTreeMap<EndpointId, FoldedMemberEntry>,
    pub revoked_members: BTreeMap<EndpointId, FoldedRevokedEntry>,
    pub revoked_grant_ids: BTreeSet<String>,
}

impl FoldedGovernanceState {
    pub fn role_of(&self, peer_id: EndpointId) -> Option<GroupRole> {
        if self.revoked_members.contains_key(&peer_id) {
            return None;
        }
        self.active_members.get(&peer_id).map(|m| m.role)
    }

    pub fn owner_count(&self) -> usize {
        self.active_members
            .values()
            .filter(|m| m.role == GroupRole::Owner)
            .count()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedGrantBrief {
    pub grant_id: String,
    pub bound_peer_id: Option<String>,
    pub assigned_alias: Option<String>,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub revoked: bool,
    pub expired: bool,
}

#[derive(Debug, Clone)]
pub struct LedgerMergeOutcome {
    pub ops_added: usize,
    pub vouchers_added: usize,
    pub newly_revoked: Vec<EndpointId>,
    pub state: FoldedGovernanceState,
}

///每个账本托管网络组在本地磁盘(<state_dir>/ledgers/<network_id>.json)持久化的CRDT治理状态库
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupLedgerStore {
    pub genesis: GroupGenesis,
    #[serde(default)]
    pub ops: BTreeMap<String, SignedGovOp>,
    #[serde(default)]
    pub vouchers: BTreeMap<String, SignedJoinGrant>,
    #[serde(default)]
    pub issued_grants: Vec<SignedJoinGrant>,
}

impl GroupLedgerStore {
    ///创建全新账本托管网络组(建组节点自身成为创世Owner，并可选将既有对等节点纳入初始成员表)
    pub fn create_new(
        network_id: &str,
        name: &str,
        ula_subnet: Option<String>,
        founder_alias: &str,
        founder_ticket: Option<String>,
        founder_secret: &SecretKey,
        initial_members: &[(EndpointId, String, Option<String>)],
    ) -> Result<Self> {
        let now = current_unix_secs();
        let genesis = GroupGenesis::create(network_id, name, ula_subnet, founder_secret, now);
        let g_hash = genesis.genesis_hash();
        let mut store = Self {
            genesis,
            ops: BTreeMap::new(),
            vouchers: BTreeMap::new(),
            issued_grants: Vec::new(),
        };

        let mut seq = 1u64;
        let founder_op = SignedGovOp::sign_new(
            &g_hash,
            seq,
            now,
            Vec::new(),
            GovAction::SetMemberRole {
                target: founder_secret.public(),
                alias: founder_alias.trim().to_string(),
                role: GroupRole::Owner,
                ticket_hint: founder_ticket,
            },
            founder_secret,
        );
        let mut heads = vec![founder_op.op_id.clone()];
        store.ops.insert(founder_op.op_id.clone(), founder_op);

        for (pid, alias, ticket_hint) in initial_members {
            if *pid == founder_secret.public() {
                continue;
            }
            seq += 1;
            let op = SignedGovOp::sign_new(
                &g_hash,
                seq,
                now,
                heads.clone(),
                GovAction::SetMemberRole {
                    target: *pid,
                    alias: alias.clone(),
                    role: GroupRole::Member,
                    ticket_hint: ticket_hint.clone(),
                },
                founder_secret,
            );
            heads = vec![op.op_id.clone()];
            store.ops.insert(op.op_id.clone(), op);
        }

        let _ = store.fold_state()?;
        Ok(store)
    }

    pub fn from_invite_snapshot(
        genesis: GroupGenesis,
        ops: Vec<SignedGovOp>,
        my_peer_id: EndpointId,
        join_grant: SignedJoinGrant,
        now_unix: u64,
    ) -> Result<Self> {
        genesis.verify()?;
        let g_hash = genesis.genesis_hash();
        let mut op_map = BTreeMap::new();
        for op in ops {
            if op.genesis_hash == g_hash && op.verify_signature().is_ok() {
                op_map.insert(op.op_id.clone(), op);
            }
        }
        let mut store = Self {
            genesis,
            ops: op_map,
            vouchers: BTreeMap::new(),
            issued_grants: Vec::new(),
        };
        let state = store.fold_state()?;
        if state.role_of(my_peer_id).is_none() {
            join_grant.verify_for_peer(my_peer_id, &state, now_unix)?;
        }
        store.vouchers.insert(my_peer_id.to_string(), join_grant);
        Ok(store)
    }

    pub fn ledger_file_path(state_dir: &Path, network_id: &str) -> PathBuf {
        let nid = normalize_network_id(network_id);
        state_dir.join("ledgers").join(format!("{nid}.json"))
    }

    pub fn load_from_dir(state_dir: &Path, network_id: &str) -> Result<Option<Self>> {
        let path = Self::ledger_file_path(state_dir, network_id);
        if !path.is_file() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("读取网络组签名账本 {} 失败", path.display()))?;
        let parsed: Self = serde_json::from_str(&raw)
            .with_context(|| format!("解析网络组签名账本 {} 失败", path.display()))?;
        parsed.genesis.verify()?;
        let _ = parsed.fold_state()?;
        Ok(Some(parsed))
    }

    pub fn save_to_dir(&self, state_dir: &Path) -> Result<()> {
        let dir = state_dir.join("ledgers");
        fs::create_dir_all(&dir)
            .with_context(|| format!("创建签名账本目录 {} 失败", dir.display()))?;
        preserve_parent_owner_if_root(&dir);

        let dst = Self::ledger_file_path(state_dir, &self.genesis.network_id);
        let tmp = dir.join(format!(
            ".{}.json.tmp.{}",
            normalize_network_id(&self.genesis.network_id),
            std::process::id()
        ));
        let body = serde_json::to_vec_pretty(self)?;
        fs::write(&tmp, body)?;
        preserve_parent_owner_if_root(&tmp);
        fs::rename(&tmp, &dst)?;
        preserve_parent_owner_if_root(&dst);
        Ok(())
    }

    pub fn remove_from_dir(state_dir: &Path, network_id: &str) {
        let dst = Self::ledger_file_path(state_dir, network_id);
        let _ = fs::remove_file(dst);
    }

    ///按确定性全序回放所有合法SignedGovOp，得出全网无分叉一致的成员角色表与吊销黑名单
    pub fn fold_state(&self) -> Result<FoldedGovernanceState> {
        self.genesis.verify()?;
        let g_hash = self.genesis.genesis_hash();
        let nid = normalize_network_id(&self.genesis.network_id);

        let mut active_members: BTreeMap<EndpointId, FoldedMemberEntry> = BTreeMap::new();
        active_members.insert(
            self.genesis.founder_peer_id,
            FoldedMemberEntry {
                peer_id: self.genesis.founder_peer_id,
                alias: format!("founder-{}", self.genesis.founder_peer_id.fmt_short()),
                role: GroupRole::Owner,
                updated_at_unix: self.genesis.created_at_unix,
                updated_by: self.genesis.founder_peer_id,
                ticket_hint: None,
            },
        );
        let mut revoked_members: BTreeMap<EndpointId, FoldedRevokedEntry> = BTreeMap::new();
        let mut revoked_grant_ids: BTreeSet<String> = BTreeSet::new();
        let mut network_name = self.genesis.initial_name.clone();
        let mut ula_subnet = self.genesis.initial_ula_subnet.clone();

        let mut valid_ops: Vec<&SignedGovOp> = self
            .ops
            .values()
            .filter(|op| op.genesis_hash == g_hash && op.verify_signature().is_ok())
            .collect();

        valid_ops.sort_by(|a, b| {
            a.lamport_seq
                .cmp(&b.lamport_seq)
                .then_with(|| action_order_rank(&a.action).cmp(&action_order_rank(&b.action)))
                .then_with(|| a.issued_at_unix.cmp(&b.issued_at_unix))
                .then_with(|| a.actor_peer_id.to_string().cmp(&b.actor_peer_id.to_string()))
                .then_with(|| a.op_id.cmp(&b.op_id))
        });

        let mut max_lamport_seq = 0u64;
        let mut applied_op_count = 0usize;
        let mut referenced_parents: BTreeSet<String> = BTreeSet::new();
        let mut applied_ids: Vec<String> = Vec::new();

        for op in valid_ops {
            max_lamport_seq = max_lamport_seq.max(op.lamport_seq);
            if revoked_members.contains_key(&op.actor_peer_id) {
                continue;
            }
            let Some(actor_role) = active_members.get(&op.actor_peer_id).map(|m| m.role) else {
                continue;
            };
            if !matches!(actor_role, GroupRole::Owner | GroupRole::Admin) {
                continue;
            }

            let authorized = match &op.action {
                GovAction::SetMemberRole {
                    target,
                    alias,
                    role,
                    ticket_hint,
                } => match actor_role {
                    GroupRole::Owner => {
                        let cur_is_owner = active_members
                            .get(target)
                            .is_some_and(|m| m.role == GroupRole::Owner);
                        let owner_cnt = active_members
                            .values()
                            .filter(|m| m.role == GroupRole::Owner)
                            .count();
                        //禁止将组内唯一剩余的群主降级，防止全组进入零群主锁死态
                        if cur_is_owner && *role != GroupRole::Owner && owner_cnt <= 1 {
                            false
                        } else {
                            revoked_members.remove(target);
                            let prev_hint = active_members
                                .get(target)
                                .and_then(|m| m.ticket_hint.clone());
                            let clean_alias = if alias.trim().is_empty() {
                                active_members
                                    .get(target)
                                    .map(|m| m.alias.clone())
                                    .unwrap_or_else(|| format!("peer-{}", target.fmt_short()))
                            } else {
                                alias.trim().to_string()
                            };
                            active_members.insert(
                                *target,
                                FoldedMemberEntry {
                                    peer_id: *target,
                                    alias: clean_alias,
                                    role: *role,
                                    updated_at_unix: op.issued_at_unix,
                                    updated_by: op.actor_peer_id,
                                    ticket_hint: ticket_hint.clone().or(prev_hint),
                                },
                            );
                            true
                        }
                    }
                    GroupRole::Admin => {
                        let target_is_privileged = active_members
                            .get(target)
                            .is_some_and(|m| matches!(m.role, GroupRole::Owner | GroupRole::Admin));
                        let revoked_by_owner = revoked_members
                            .get(target)
                            .is_some_and(|r| r.revoked_by_owner);
                        if *role != GroupRole::Member || target_is_privileged || revoked_by_owner {
                            false
                        } else {
                            revoked_members.remove(target);
                            let clean_alias = if alias.trim().is_empty() {
                                format!("peer-{}", target.fmt_short())
                            } else {
                                alias.trim().to_string()
                            };
                            active_members.insert(
                                *target,
                                FoldedMemberEntry {
                                    peer_id: *target,
                                    alias: clean_alias,
                                    role: GroupRole::Member,
                                    updated_at_unix: op.issued_at_unix,
                                    updated_by: op.actor_peer_id,
                                    ticket_hint: ticket_hint.clone(),
                                },
                            );
                            true
                        }
                    }
                    GroupRole::Member => false,
                },
                GovAction::RevokeMember { target, reason } => match actor_role {
                    GroupRole::Owner => {
                        let target_is_owner = active_members
                            .get(target)
                            .is_some_and(|m| m.role == GroupRole::Owner);
                        let owner_cnt = active_members
                            .values()
                            .filter(|m| m.role == GroupRole::Owner)
                            .count();
                        //当存在2台及以上联合群主设备时，允许吊销任意损坏或遗失的旧群主设备；仅剩最后1台群主时禁止自毁
                        if target_is_owner && owner_cnt <= 1 {
                            false
                        } else {
                            active_members.remove(target);
                            revoked_members.insert(
                                *target,
                                FoldedRevokedEntry {
                                    peer_id: *target,
                                    revoked_at_unix: op.issued_at_unix,
                                    revoked_by: op.actor_peer_id,
                                    revoked_by_owner: true,
                                    reason: reason.clone(),
                                },
                            );
                            true
                        }
                    }
                    GroupRole::Admin => {
                        let target_is_privileged = active_members
                            .get(target)
                            .is_some_and(|m| matches!(m.role, GroupRole::Owner | GroupRole::Admin));
                        if target_is_privileged {
                            false
                        } else {
                            active_members.remove(target);
                            revoked_members.insert(
                                *target,
                                FoldedRevokedEntry {
                                    peer_id: *target,
                                    revoked_at_unix: op.issued_at_unix,
                                    revoked_by: op.actor_peer_id,
                                    revoked_by_owner: false,
                                    reason: reason.clone(),
                                },
                            );
                            true
                        }
                    }
                    GroupRole::Member => false,
                },
                GovAction::RevokeGrant { grant_id } => {
                    if !grant_id.trim().is_empty() {
                        revoked_grant_ids.insert(grant_id.trim().to_string());
                        true
                    } else {
                        false
                    }
                }
                GovAction::UpdateMeta { name, ula_subnet: sub } => {
                    if actor_role == GroupRole::Owner {
                        if !name.trim().is_empty() {
                            network_name = name.trim().to_string();
                        }
                        ula_subnet = sub
                            .as_ref()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty());
                        true
                    } else {
                        false
                    }
                }
            };

            if authorized {
                applied_op_count += 1;
                for pid in &op.parent_op_ids {
                    referenced_parents.insert(pid.clone());
                }
                applied_ids.push(op.op_id.clone());
            }
        }

        let mut head_op_ids: Vec<String> = applied_ids
            .into_iter()
            .filter(|id| !referenced_parents.contains(id))
            .collect();
        if head_op_ids.len() > 8 {
            head_op_ids = head_op_ids.split_off(head_op_ids.len() - 8);
        }

        Ok(FoldedGovernanceState {
            network_id: nid,
            genesis_hash: g_hash,
            network_name,
            ula_subnet,
            founder_peer_id: self.genesis.founder_peer_id,
            max_lamport_seq,
            applied_op_count,
            head_op_ids,
            active_members,
            revoked_members,
            revoked_grant_ids,
        })
    }

    ///由本地授权管理节点(Owner或Admin)追加并签发一条新的治理操作
    pub fn append_signed_action(
        &mut self,
        actor_secret: &SecretKey,
        action: GovAction,
    ) -> Result<(SignedGovOp, FoldedGovernanceState)> {
        let before = self.fold_state()?;
        let actor_id = actor_secret.public();
        let Some(role) = before.role_of(actor_id) else {
            bail!("当前节点不在该网络组有效成员列表中，无权执行群组管理操作");
        };
        match &action {
            GovAction::SetMemberRole {
                target,
                role: target_role,
                ..
            } => match role {
                GroupRole::Owner => {
                    if before.role_of(*target) == Some(GroupRole::Owner)
                        && *target_role != GroupRole::Owner
                        && before.owner_count() <= 1
                    {
                        bail!("不能将网络组内唯一剩余的群主降级，请先指定另一台联合群主设备");
                    }
                }
                GroupRole::Admin => {
                    if *target_role != GroupRole::Member {
                        bail!("管理员仅可接纳普通成员，任命管理员或联合群主需由群主操作");
                    }
                    if matches!(
                        before.role_of(*target),
                        Some(GroupRole::Owner | GroupRole::Admin)
                    ) {
                        bail!("管理员无权修改群主或其他管理员的角色");
                    }
                }
                GroupRole::Member => bail!("当前节点为普通成员，无权修改成员角色"),
            },
            GovAction::RevokeMember { target, .. } => match role {
                GroupRole::Owner => {
                    if before.role_of(*target) == Some(GroupRole::Owner)
                        && before.owner_count() <= 1
                    {
                        bail!("不能吊销网络组内唯一剩余的群主设备");
                    }
                }
                GroupRole::Admin => {
                    if matches!(
                        before.role_of(*target),
                        Some(GroupRole::Owner | GroupRole::Admin)
                    ) {
                        bail!("管理员仅可移出普通成员，无法吊销群主或其他管理员");
                    }
                }
                GroupRole::Member => bail!("当前节点为普通成员，无权移出其他成员"),
            },
            GovAction::RevokeGrant { .. } => {
                if !role.can_invite() {
                    bail!("仅群主或管理员可作废入组邀请码");
                }
            }
            GovAction::UpdateMeta { .. } => {
                if role != GroupRole::Owner {
                    bail!("仅群主可修改网络组全局配置");
                }
            }
        }

        let next_seq = before.max_lamport_seq + 1;
        let now = current_unix_secs();
        let op = SignedGovOp::sign_new(
            &before.genesis_hash,
            next_seq,
            now,
            before.head_op_ids.clone(),
            action.clone(),
            actor_secret,
        );
        if let GovAction::RevokeMember { target, .. } = &action {
            self.vouchers.remove(&target.to_string());
        }
        self.ops.insert(op.op_id.clone(), op.clone());
        let after = self.fold_state()?;
        Ok((op, after))
    }

    ///签发一张新的入组通行证并记录至本地已签发列表以便后续随时作废
    pub fn issue_join_grant(
        &mut self,
        issuer_secret: &SecretKey,
        bound_peer_id: Option<EndpointId>,
        assigned_alias: Option<String>,
        ttl_secs: Option<u64>,
    ) -> Result<SignedJoinGrant> {
        let state = self.fold_state()?;
        let issuer_id = issuer_secret.public();
        let Some(role) = state.role_of(issuer_id) else {
            bail!("当前节点不是该网络组的有效成员");
        };
        if !role.can_invite() {
            bail!("当前节点为普通成员，仅群主或管理员可签发入组邀请码");
        }
        let now = current_unix_secs();
        let effective_ttl = match (bound_peer_id, ttl_secs) {
            (Some(_), Some(0)) | (Some(_), None) => 0,
            (Some(_), Some(s)) => now.saturating_add(s),
            (None, Some(s)) if s > 0 => now.saturating_add(s),
            (None, _) => now.saturating_add(86_400),
        };
        let grant = SignedJoinGrant::sign_new(
            &state.network_id,
            &state.genesis_hash,
            bound_peer_id,
            assigned_alias,
            now,
            effective_ttl,
            issuer_secret,
        )?;
        self.issued_grants.push(grant.clone());
        if self.issued_grants.len() > 64 {
            let drain_n = self.issued_grants.len() - 64;
            self.issued_grants.drain(0..drain_n);
        }
        Ok(grant)
    }

    ///增量求并集合并对端MeshSync同步来的SignedGovOp操作集与入组通行证
    pub fn merge_remote(
        &mut self,
        incoming_genesis: Option<&GroupGenesis>,
        incoming_ops: &[SignedGovOp],
        incoming_vouchers: &[(String, SignedJoinGrant)],
        remote_join_voucher: Option<(EndpointId, &SignedJoinGrant)>,
        now_unix: u64,
    ) -> Result<LedgerMergeOutcome> {
        let g_hash = self.genesis.genesis_hash();
        if let Some(rem_gen) = incoming_genesis
            && rem_gen.genesis_hash() != g_hash
        {
            bail!("对端GroupGenesis创世指纹与本地网络组不一致");
        }

        let prev_state = self.fold_state()?;
        let mut ops_added = 0usize;
        for op in incoming_ops {
            if op.genesis_hash != g_hash || self.ops.contains_key(&op.op_id) {
                continue;
            }
            if op.verify_signature().is_ok() {
                self.ops.insert(op.op_id.clone(), op.clone());
                ops_added += 1;
            }
        }

        let next_state = self.fold_state()?;

        //清理任何已被新操作吊销的缓存通行证
        self.vouchers.retain(|pid_str, grant| {
            pid_str
                .parse::<EndpointId>()
                .ok()
                .is_some_and(|pid| grant.verify_for_peer(pid, &next_state, now_unix).is_ok())
        });

        let mut vouchers_added = 0usize;
        if let Some((rem_id, grant)) = remote_join_voucher
            && next_state.role_of(rem_id).is_none()
            && grant.verify_for_peer(rem_id, &next_state, now_unix).is_ok()
        {
            let key = rem_id.to_string();
            if !self.vouchers.contains_key(&key) {
                self.vouchers.insert(key, grant.clone());
                vouchers_added += 1;
            }
        }

        for (pid_str, grant) in incoming_vouchers {
            if self.vouchers.contains_key(pid_str) {
                continue;
            }
            if let Ok(pid) = pid_str.parse::<EndpointId>()
                && next_state.role_of(pid).is_none()
                && grant.verify_for_peer(pid, &next_state, now_unix).is_ok()
            {
                self.vouchers.insert(pid_str.clone(), grant.clone());
                vouchers_added += 1;
            }
        }

        let newly_revoked: Vec<EndpointId> = next_state
            .revoked_members
            .keys()
            .filter(|pid| !prev_state.revoked_members.contains_key(*pid))
            .copied()
            .collect();

        Ok(LedgerMergeOutcome {
            ops_added,
            vouchers_added,
            newly_revoked,
            state: next_state,
        })
    }

    ///判断指定对等节点当前是否获准访问本账本托管组的数据流
    pub fn is_peer_authorized_for_data(
        &self,
        peer_id: EndpointId,
        state: &FoldedGovernanceState,
        now_unix: u64,
    ) -> bool {
        if state.revoked_members.contains_key(&peer_id) {
            return false;
        }
        if state.active_members.contains_key(&peer_id) {
            return true;
        }
        self.vouchers
            .get(&peer_id.to_string())
            .is_some_and(|g| g.verify_for_peer(peer_id, state, now_unix).is_ok())
    }

    pub fn issued_grant_briefs(
        &self,
        state: &FoldedGovernanceState,
        now_unix: u64,
    ) -> Vec<IssuedGrantBrief> {
        self.issued_grants
            .iter()
            .rev()
            .map(|g| IssuedGrantBrief {
                grant_id: g.grant_id.clone(),
                bound_peer_id: g.bound_peer_id.map(|id| id.to_string()),
                assigned_alias: g.assigned_alias.clone(),
                issued_at_unix: g.issued_at_unix,
                expires_at_unix: g.expires_at_unix,
                revoked: state.revoked_grant_ids.contains(&g.grant_id),
                expired: g.expires_at_unix > 0 && now_unix > g.expires_at_unix,
            })
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapPeerEntry {
    pub alias: String,
    pub ticket: String,
}

///新一代零服务器签名账本入组邀请凭证(`xlknet2:<base64url>`)，内置多引导节点与离线签名通行证
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverlayLedgerInviteTicket {
    pub network_id: String,
    pub network_name: String,
    #[serde(default)]
    pub ula_subnet: Option<String>,
    pub token: String,
    pub bootstrap_alias: String,
    pub bootstrap_ticket: String,
    #[serde(default)]
    pub bootstrap_peers: Vec<BootstrapPeerEntry>,
    pub genesis: GroupGenesis,
    #[serde(default)]
    pub gov_ops: Vec<SignedGovOp>,
    pub join_grant: SignedJoinGrant,
}

impl OverlayLedgerInviteTicket {
    pub fn encode(&self) -> Result<String> {
        let json = serde_json::to_vec(self)?;
        Ok(format!(
            "xlknet2:{}",
            data_encoding::BASE64URL_NOPAD.encode(&json)
        ))
    }

    pub fn decode(raw: &str) -> Result<Self> {
        let body = raw
            .trim()
            .strip_prefix("xlknet2:")
            .ok_or_else(|| anyhow!("无效的签名账本邀请码前缀，应以xlknet2:开头"))?;
        let bytes = data_encoding::BASE64URL_NOPAD
            .decode(body.as_bytes())
            .context("签名账本邀请码Base64解码失败")?;
        let mut parsed: Self =
            serde_json::from_slice(&bytes).context("签名账本邀请码JSON载荷无效")?;
        parsed.network_id = normalize_network_id(&parsed.network_id);
        if parsed.token.trim().is_empty() {
            bail!("签名账本邀请码缺少组接入密钥");
        }
        XlinkTicket::decode(&parsed.bootstrap_ticket)
            .context("签名账本邀请码内的引导节点Ticket无效")?;
        for bp in &parsed.bootstrap_peers {
            XlinkTicket::decode(&bp.ticket).context("签名账本邀请码内的备用引导Ticket无效")?;
        }
        parsed.genesis.verify()?;
        parsed.join_grant.verify_signature()?;
        Ok(parsed)
    }

    pub fn all_bootstrap_peers(&self) -> Vec<BootstrapPeerEntry> {
        let mut out = vec![BootstrapPeerEntry {
            alias: self.bootstrap_alias.clone(),
            ticket: self.bootstrap_ticket.clone(),
        }];
        for bp in &self.bootstrap_peers {
            if !out.iter().any(|e| e.ticket == bp.ticket) {
                out.push(bp.clone());
            }
        }
        out
    }
}

///统一兼容解析xlknet1:(PSK对等模式)与xlknet2:(零服务器签名账本模式)两种入组凭证
#[derive(Debug, Clone)]
pub enum ParsedNetworkInvite {
    Psk(OverlayInviteTicket),
    Ledger(Box<OverlayLedgerInviteTicket>),
}

impl ParsedNetworkInvite {
    pub fn decode(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.starts_with("xlknet2:") {
            Ok(Self::Ledger(Box::new(OverlayLedgerInviteTicket::decode(
                trimmed,
            )?)))
        } else if trimmed.starts_with("xlknet1:") {
            Ok(Self::Psk(OverlayInviteTicket::decode(trimmed)?))
        } else {
            bail!("无效的网络组邀请码前缀，应以xlknet2:或xlknet1:开头")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn co_owner_crdt_merge_offline_concurrent_ops_and_broken_device_revocation() {
        let mac_sk = SecretKey::generate();
        let win_sk = SecretKey::generate();
        let peer_c_sk = SecretKey::generate();
        let peer_d_sk = SecretKey::generate();
        let intruder_sk = SecretKey::generate();

        //1.Mac建组成为创世Owner，并将家里Windows直接提升为联合群主(Co-Owner)，免拷贝任何私钥文件
        let mut mac_store = GroupLedgerStore::create_new(
            "team-mesh",
            "核心研发组",
            Some("fd55:1122:3344:5566::/64".to_string()),
            "macbook-pro",
            None,
            &mac_sk,
            &[(peer_c_sk.public(), "node-c".to_string(), None)],
        )
        .unwrap();

        mac_store
            .append_signed_action(
                &mac_sk,
                GovAction::SetMemberRole {
                    target: win_sk.public(),
                    alias: "home-windows".to_string(),
                    role: GroupRole::Owner,
                    ticket_hint: None,
                },
            )
            .unwrap();

        //同步初始状态至家里Windows
        let mut win_store = mac_store.clone();
        assert_eq!(win_store.fold_state().unwrap().owner_count(), 2);

        //2.双端断网离线并发操作:Mac离线踢掉node-c，同时Windows离线接纳node-d
        let (mac_kick_op, _) = mac_store
            .append_signed_action(
                &mac_sk,
                GovAction::RevokeMember {
                    target: peer_c_sk.public(),
                    reason: Some("设备离职回收".to_string()),
                },
            )
            .unwrap();
        let (win_add_op, _) = win_store
            .append_signed_action(
                &win_sk,
                GovAction::SetMemberRole {
                    target: peer_d_sk.public(),
                    alias: "node-d".to_string(),
                    role: GroupRole::Admin,
                    ticket_hint: None,
                },
            )
            .unwrap();
        assert_eq!(mac_kick_op.lamport_seq, win_add_op.lamport_seq);

        //3.恢复联网后双向乱序求并集合并:两边最终状态100%一致且两个并发操作全部无损保留
        let win_ops: Vec<SignedGovOp> = win_store.ops.values().cloned().collect();
        let mac_ops: Vec<SignedGovOp> = mac_store.ops.values().cloned().collect();
        let now = current_unix_secs();

        mac_store
            .merge_remote(Some(&win_store.genesis), &win_ops, &[], None, now)
            .unwrap();
        win_store
            .merge_remote(Some(&mac_store.genesis), &mac_ops, &[], None, now)
            .unwrap();

        let s_mac = mac_store.fold_state().unwrap();
        let s_win = win_store.fold_state().unwrap();
        assert_eq!(s_mac.active_members, s_win.active_members);
        assert_eq!(s_mac.revoked_members, s_win.revoked_members);
        assert!(s_mac.revoked_members.contains_key(&peer_c_sk.public()));
        assert_eq!(s_mac.role_of(peer_d_sk.public()), Some(GroupRole::Admin));

        //4.防私自拉人与防定向通行证被盗转发
        assert!(
            mac_store
                .issue_join_grant(&intruder_sk, None, None, Some(3600))
                .is_err(),
            "非管理节点严禁签发邀请码"
        );
        let bound_target = SecretKey::generate();
        let targeted_grant = win_store
            .issue_join_grant(
                &peer_d_sk,
                Some(bound_target.public()),
                Some("partner-dev".to_string()),
                Some(0),
            )
            .unwrap();
        assert!(
            targeted_grant
                .verify_for_peer(bound_target.public(), &s_win, now)
                .is_ok()
        );
        assert!(
            targeted_grant
                .verify_for_peer(intruder_sk.public(), &s_win, now)
                .is_err(),
            "绑定设备公钥的定向通行证被转发给第三方设备时必须拒绝"
        );

        //5.模拟创世建组的Mac电脑硬盘损坏遗失:Windows联合群主可直接吊销旧Mac公钥，且禁止吊销最后唯一剩余群主
        win_store
            .append_signed_action(
                &win_sk,
                GovAction::RevokeMember {
                    target: mac_sk.public(),
                    reason: Some("旧笔记本报废吊销".to_string()),
                },
            )
            .unwrap();
        let after_revoke_founder = win_store.fold_state().unwrap();
        assert_eq!(after_revoke_founder.owner_count(), 1);
        assert!(after_revoke_founder.revoked_members.contains_key(&mac_sk.public()));
        assert!(
            win_store
                .append_signed_action(
                    &win_sk,
                    GovAction::RevokeMember {
                        target: win_sk.public(),
                        reason: None,
                    },
                )
                .is_err(),
            "最后唯一剩余的群主严禁自毁锁死网络组"
        );
    }
}
