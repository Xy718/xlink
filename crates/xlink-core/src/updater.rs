use std::{
    cmp::Ordering,
    collections::HashSet,
    fs,
    io::{Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use futures_util::StreamExt;
use iroh::dns::{DNS_TIMEOUT, DnsResolver};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command as TokioCommand,
    sync::{Mutex as AsyncMutex, watch},
};

use crate::{
    config::{DEFAULT_UPDATE_REPO, UpdateSection},
    endpoint::build_clean_dns_resolver,
};

pub const XLINK_VERSION: &str = env!("CARGO_PKG_VERSION");
const DNS_STAGGERING_MS: &[u64] = &[200, 300, 600, 1000, 2000, 3000];
const GH_TOKEN_CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GhReleaseAsset {
    #[serde(default)]
    pub id: u64,
    pub name: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub browser_download_url: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub digest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GhReleaseItem {
    pub tag_name: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub assets: Vec<GhReleaseAsset>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReleaseVersionInfo {
    pub version: String,
    pub tag_name: String,
    /// `"newer"` | `"current"` | `"older"`
    pub relation: String,
    pub is_latest: bool,
    pub published_at: String,
    pub release_url: String,
    pub release_notes: String,
    pub asset_name: String,
    pub asset_size: u64,
}

#[derive(Debug, Clone)]
struct CachedReleaseEntry {
    info: ReleaseVersionInfo,
    semver: [u32; 3],
    archive_asset: GhReleaseAsset,
    sums_asset: Option<GhReleaseAsset>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateStatus {
    pub current_version: String,
    pub latest_version: String,
    pub target_version: String,
    pub has_update: bool,
    pub behind_count: usize,
    pub releases: Vec<ReleaseVersionInfo>,
    pub release_notes: String,
    pub published_at: String,
    pub release_url: String,
    pub asset_name: String,
    pub asset_size: u64,
    pub repo: String,
    /// `"custom_token"` | `"env_token"` | `"gh_cli"` | `"public"` | `"none"`
    pub auth_source: String,
    pub has_custom_token: bool,
    pub gh_installed: bool,
    /// `"idle"` | `"starting"` | `"waiting_browser"` | `"succeeded"` | `"error"`
    pub gh_login_phase: String,
    pub gh_user_code: String,
    pub gh_verification_url: String,
    pub gh_login_error: String,
    /// `"idle"` | `"checking"` | `"downloading"` | `"verifying"` | `"installing"` | `"restarting"` | `"done"` | `"error"`
    pub phase: String,
    pub state_seq: u64,
    pub pipeline_run_id: u64,
    pub progress_pct: u8,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub message: String,
    pub last_checked_at: String,
    pub last_checked_unix: u64,
    pub error: String,
}

impl Default for UpdateStatus {
    fn default() -> Self {
        Self {
            current_version: XLINK_VERSION.to_string(),
            latest_version: String::new(),
            target_version: String::new(),
            has_update: false,
            behind_count: 0,
            releases: Vec::new(),
            release_notes: String::new(),
            published_at: String::new(),
            release_url: String::new(),
            asset_name: String::new(),
            asset_size: 0,
            repo: DEFAULT_UPDATE_REPO.to_string(),
            auth_source: "public".to_string(),
            has_custom_token: false,
            gh_installed: false,
            gh_login_phase: "idle".to_string(),
            gh_user_code: String::new(),
            gh_verification_url: String::new(),
            gh_login_error: String::new(),
            phase: "idle".to_string(),
            state_seq: 1,
            pipeline_run_id: 0,
            progress_pct: 0,
            downloaded_bytes: 0,
            total_bytes: 0,
            message: String::new(),
            last_checked_at: String::new(),
            last_checked_unix: 0,
            error: String::new(),
        }
    }
}

struct UpdaterInner {
    api_base_url: String,
    target_install_override: Option<PathBuf>,
    current_ver_override: Option<String>,
    skip_restart: bool,
    disable_gh_cli: bool,
    update_cfg: UpdateSection,
    gh_bin_cache: Option<(Instant, Option<PathBuf>)>,
    gh_token_cache: Option<(Instant, String)>,
    gh_login_cancel: Option<watch::Sender<bool>>,
    gh_login_seq: u64,
    state_seq: u64,
    pipeline_run_id: u64,
    releases: Vec<CachedReleaseEntry>,
    best_archive: Option<GhReleaseAsset>,
    best_sums: Option<GhReleaseAsset>,
    status: UpdateStatus,
}

/// Self-updater modeled after `my-home-ip`'s production updater:
/// supports GitHub private/public releases, `gh` CLI & custom token auth, device-flow web login,
/// monotonic progress barriers, SHA-256 verification, atomic `.app`/`.exe` swap, and auto-restart.
#[derive(Clone)]
pub struct XlinkUpdater {
    inner: Arc<StdMutex<UpdaterInner>>,
    check_lock: Arc<AsyncMutex<()>>,
    gh_token_lock: Arc<AsyncMutex<()>>,
    shutdown_hook: Arc<StdMutex<Option<Arc<dyn Fn() + Send + Sync>>>>,
}

pub fn is_active_pipeline_phase(phase: &str) -> bool {
    matches!(
        phase,
        "downloading" | "verifying" | "installing" | "restarting"
    )
}

/// Parses strict `"vX.Y.Z"` or `"X.Y.Z"` tags, rejecting pre-releases (`-rc1`) or build suffixes.
pub fn parse_strict_semver(tag: &str) -> Option<[u32; 3]> {
    let clean = tag.trim().strip_prefix('v').unwrap_or(tag.trim());
    let mut parts = clean.split('.');
    let major_s = parts.next()?;
    let minor_s = parts.next()?;
    let patch_s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if major_s.is_empty()
        || minor_s.is_empty()
        || patch_s.is_empty()
        || !major_s.bytes().all(|b| b.is_ascii_digit())
        || !minor_s.bytes().all(|b| b.is_ascii_digit())
        || !patch_s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some([
        major_s.parse().ok()?,
        minor_s.parse().ok()?,
        patch_s.parse().ok()?,
    ])
}

pub fn compare_semver(a: [u32; 3], b: [u32; 3]) -> Ordering {
    a[0].cmp(&b[0])
        .then_with(|| a[1].cmp(&b[1]))
        .then_with(|| a[2].cmp(&b[2]))
}

/// Strips signed query strings (such as S3 pre-signed tokens) from error messages.
pub fn sanitize_update_error(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for token in raw.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        if (token.contains("http://") || token.contains("https://"))
            && let Some(q_idx) = token.find('?')
        {
            out.push_str(&token[..q_idx]);
            if token.ends_with(')') || token.ends_with('"') || token.ends_with('\'') {
                out.push(token.chars().last().unwrap());
            }
        } else {
            out.push_str(token);
        }
    }
    //折叠iroh-dns多轮重试拼接出的重复超时堆栈，呈现简洁清晰的可读报错
    if out.contains("error resolving DNS") && out.contains("Request timed out") {
        if let Some(idx) = out.find("dns error:") {
            return format!(
                "{}无法解析GitHub域名或连接超时，请检查本机网络与系统代理连通性",
                &out[..idx]
            );
        }
    }
    out
}

pub fn format_byte_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Selects the matching release archive (`.tar.gz` / `.zip`) and optional `SHA256SUMS.txt` for `(target_os, target_arch)`.
pub fn select_matching_archive_for_os(
    assets: &[GhReleaseAsset],
    target_os: &str,
    target_arch: &str,
) -> Option<(GhReleaseAsset, Option<GhReleaseAsset>)> {
    let mut sums_asset = None;
    let mut exact_match = None;
    let mut os_fallback = None;

    let want_arm64 = target_arch == "aarch64" || target_arch == "arm64";
    let want_x64 = target_arch == "x86_64" || target_arch == "amd64" || target_arch == "x64";

    for asset in assets {
        let lower = asset.name.trim().to_ascii_lowercase();
        if lower == "sha256sums.txt" {
            sums_asset = Some(asset.clone());
            continue;
        }

        let is_archive = lower.ends_with(".zip") || lower.ends_with(".tar.gz");
        if !is_archive {
            continue;
        }
        // Skip installer-only bundles (.dmg, .msi, -setup.exe, .deb are already excluded by is_archive)
        let is_win = lower.contains("windows") || lower.contains("win-");
        let is_mac = lower.contains("macos") || lower.contains("darwin") || lower.contains("apple");
        let is_linux = lower.contains("linux");

        let os_matches = match target_os {
            "windows" => is_win && lower.ends_with(".zip"),
            "macos" => is_mac && !is_win && !is_linux,
            "linux" => is_linux && !is_win && !is_mac,
            _ => false,
        };
        if !os_matches {
            continue;
        }

        let has_arm_tag = lower.contains("arm64") || lower.contains("aarch64");
        let has_x64_tag =
            lower.contains("x64") || lower.contains("x86_64") || lower.contains("amd64");

        let arch_matches = (want_arm64 && has_arm_tag) || (want_x64 && has_x64_tag);
        if arch_matches && exact_match.is_none() {
            // Prefer .tar.gz on macOS/Linux (preserves symlinks/exec bits natively) and .zip on Windows
            exact_match = Some(asset.clone());
        } else if !has_arm_tag && !has_x64_tag && os_fallback.is_none() {
            os_fallback = Some(asset.clone());
        } else if os_fallback.is_none() && target_os == "macos" && want_arm64 && has_x64_tag {
            // Apple Silicon Rosetta fallback only if no arm64 asset exists
            os_fallback = Some(asset.clone());
        }
    }

    exact_match
        .or(os_fallback)
        .map(|arch_asset| (arch_asset, sums_asset))
}

/// Parses expected 64-char hex SHA-256 from either `SHA256SUMS.txt` or GitHub API's `asset.digest` (`"sha256:..."`).
pub fn parse_expected_sha256(
    sums_content: Option<&str>,
    asset_name: &str,
    asset_digest: Option<&str>,
) -> Option<String> {
    if let Some(text) = sums_content {
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut fields = trimmed.split_whitespace();
            if let (Some(hash_hex), Some(raw_file)) = (fields.next(), fields.last()) {
                let clean_name = raw_file.trim_start_matches('*');
                let base_name = Path::new(clean_name)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(clean_name);
                if base_name == asset_name
                    && hash_hex.len() == 64
                    && hash_hex.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Some(hash_hex.to_ascii_lowercase());
                }
            }
        }
    }

    if let Some(d) = asset_digest {
        let trimmed = d.trim();
        if let Some(hex_part) = trimmed
            .strip_prefix("sha256:")
            .or_else(|| trimmed.strip_prefix("SHA256:"))
            && hex_part.len() == 64
            && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hex_part.to_ascii_lowercase());
        }
    }
    None
}

impl XlinkUpdater {
    pub fn new(update_cfg: UpdateSection) -> Self {
        let _ = cleanup_stale_old_binaries();
        let repo = effective_repo(&update_cfg);
        let has_custom = update_cfg
            .github_token
            .as_ref()
            .is_some_and(|t| !t.trim().is_empty());
        let mut status = UpdateStatus::default();
        status.repo = repo;
        status.has_custom_token = has_custom;

        Self {
            inner: Arc::new(StdMutex::new(UpdaterInner {
                api_base_url: "https://api.github.com".to_string(),
                target_install_override: None,
                current_ver_override: None,
                skip_restart: false,
                disable_gh_cli: true,
                update_cfg,
                gh_bin_cache: None,
                gh_token_cache: None,
                gh_login_cancel: None,
                gh_login_seq: 0,
                state_seq: 1,
                pipeline_run_id: 0,
                releases: Vec::new(),
                best_archive: None,
                best_sums: None,
                status,
            })),
            check_lock: Arc::new(AsyncMutex::new(())),
            gh_token_lock: Arc::new(AsyncMutex::new(())),
            shutdown_hook: Arc::new(StdMutex::new(None)),
        }
    }

    pub fn set_shutdown_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self.shutdown_hook.lock().expect("mutex poisoned") = Some(hook);
    }

    pub fn configure_for_test(
        &self,
        api_base_url: String,
        target_install_path: PathBuf,
        current_ver: &str,
    ) {
        let mut g = self.inner.lock().expect("mutex poisoned");
        g.api_base_url = api_base_url.trim_end_matches('/').to_string();
        g.target_install_override = Some(target_install_path);
        g.current_ver_override = Some(current_ver.to_string());
        g.status.current_version = current_ver.to_string();
        g.skip_restart = true;
        g.disable_gh_cli = true;
    }

    pub fn sync_update_config(&self, next: UpdateSection) {
        let mut g = self.inner.lock().expect("mutex poisoned");
        g.status.repo = effective_repo(&next);
        g.status.has_custom_token = next
            .github_token
            .as_ref()
            .is_some_and(|t| !t.trim().is_empty());
        g.update_cfg = next;
    }

    pub fn invalidate_gh_cache(&self) {
        let mut g = self.inner.lock().expect("mutex poisoned");
        g.gh_bin_cache = None;
        g.gh_token_cache = None;
    }

    /// Spawns the silent background update check loop (10s after boot, then every 2 hours).
    pub fn spawn_auto_check_loop(&self, mut shutdown_rx: watch::Receiver<bool>) {
        let updater = self.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = shutdown_rx.changed() => return,
                _ = tokio::time::sleep(Duration::from_secs(10)) => {}
            }
            if updater.is_auto_check_enabled() {
                let _ = updater.check_for_updates().await;
            }

            let mut ticker = tokio::time::interval(Duration::from_secs(2 * 3600));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = ticker.tick() => {
                        if updater.is_auto_check_enabled() {
                            let _ = updater.check_for_updates().await;
                        }
                    }
                }
            }
        });
    }

    fn is_auto_check_enabled(&self) -> bool {
        self.inner.lock().expect("mutex poisoned").update_cfg.auto_check
    }

    /// Fast snapshot query: uses pure in-memory state during active checks/downloads or clean public mode without spawning `gh`.
    pub async fn snapshot(&self) -> UpdateStatus {
        {
            let g = self.inner.lock().expect("mutex poisoned");
            if is_active_pipeline_phase(&g.status.phase) || g.status.phase == "checking" {
                return build_snapshot_locked(&g, None, None);
            }
            let gh_login_busy = matches!(
                g.status.gh_login_phase.as_str(),
                "starting" | "waiting_browser" | "error"
            ) || !g.status.gh_login_error.is_empty();
            if g.status.auth_source == "public" && g.status.error.is_empty() && !gh_login_busy {
                return build_snapshot_locked(&g, Some("public".to_string()), None);
            }
        }

        let (_, auth_src) = self.resolve_auth_token().await;
        let gh_installed = self.resolve_gh_binary(false).is_some();

        let g = self.inner.lock().expect("mutex poisoned");
        let effective_auth = if g.status.auth_source == "public" && g.status.error.is_empty() {
            "public".to_string()
        } else {
            auth_src
        };
        build_snapshot_locked(&g, Some(effective_auth), Some(gh_installed))
    }

    pub fn resolve_gh_binary(&self, force_refresh: bool) -> Option<PathBuf> {
        {
            let g = self.inner.lock().expect("mutex poisoned");
            if g.disable_gh_cli {
                return None;
            }
            if !force_refresh
                && let Some((ts, ref cached)) = g.gh_bin_cache
            {
                let ttl = if cached.is_some() {
                    Duration::from_secs(60)
                } else {
                    Duration::from_secs(10)
                };
                if ts.elapsed() < ttl {
                    return cached.clone();
                }
            }
        }

        let found = find_gh_binary();
        let mut g = self.inner.lock().expect("mutex poisoned");
        g.gh_bin_cache = Some((Instant::now(), found.clone()));
        found
    }

    pub async fn resolve_auth_token(&self) -> (String, String) {
        {
            let g = self.inner.lock().expect("mutex poisoned");
            if let Some(ref tok) = g.update_cfg.github_token {
                let t = tok.trim();
                if !t.is_empty() {
                    return (t.to_string(), "custom_token".to_string());
                }
            }
            for env_key in ["XLINK_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"] {
                if let Ok(val) = std::env::var(env_key)
                    && !val.trim().is_empty()
                {
                    return (val.trim().to_string(), "env_token".to_string());
                }
            }
            if g.disable_gh_cli {
                return (String::new(), "none".to_string());
            }
            if let Some((ts, ref cached_tok)) = g.gh_token_cache
                && ts.elapsed() < GH_TOKEN_CACHE_TTL
            {
                let src = if cached_tok.is_empty() {
                    "none"
                } else {
                    "gh_cli"
                };
                return (cached_tok.clone(), src.to_string());
            }
        }

        let _guard = self.gh_token_lock.lock().await;
        {
            let g = self.inner.lock().expect("mutex poisoned");
            if let Some((ts, ref cached_tok)) = g.gh_token_cache
                && ts.elapsed() < GH_TOKEN_CACHE_TTL
            {
                let src = if cached_tok.is_empty() {
                    "none"
                } else {
                    "gh_cli"
                };
                return (cached_tok.clone(), src.to_string());
            }
        }

        let mut resolved = String::new();
        if let Some(gh_bin) = self.resolve_gh_binary(false) {
            resolved = query_gh_cli_token(&gh_bin).await.unwrap_or_default();
        }
        if resolved.is_empty() {
            resolved = read_gh_hosts_yml_token().unwrap_or_default();
        }

        {
            let mut g = self.inner.lock().expect("mutex poisoned");
            g.gh_token_cache = Some((Instant::now(), resolved.clone()));
        }

        if !resolved.is_empty() {
            (resolved, "gh_cli".to_string())
        } else {
            (String::new(), "none".to_string())
        }
    }

    pub async fn check_for_updates(&self) -> Result<UpdateStatus> {
        let _check_guard = self.check_lock.lock().await;

        let (base_url, repo, cur_ver_str) = {
            let mut g = self.inner.lock().expect("mutex poisoned");
            if is_active_pipeline_phase(&g.status.phase) {
                return Ok(build_snapshot_locked(&g, None, None));
            }
            g.status.phase = "checking".to_string();
            g.status.error.clear();
            g.status.message = "正在检查 GitHub Release 新版本...".to_string();
            bump_seq(&mut g);
            let cur = effective_current_version(&g);
            (g.api_base_url.clone(), effective_repo(&g.update_cfg), cur)
        };

        let api_url = format!("{base_url}/repos/{repo}/releases?per_page=30");
        let is_official_github_api = base_url.eq_ignore_ascii_case("https://api.github.com");

        // 1. Try anonymous public GitHub REST API first (zero credentials required for public repos).
        let mut auth_src = "public".to_string();
        let mut parsed_releases: Option<Vec<GhReleaseItem>> = None;
        let anon_res = do_github_get(&api_url, None, Some("application/vnd.github+json")).await;

        let anon_fail_status = match anon_res {
            Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                Ok(body_bytes) => match serde_json::from_slice::<Vec<GhReleaseItem>>(&body_bytes) {
                    Ok(list) => {
                        parsed_releases = Some(list);
                        None
                    }
                    Err(e) => {
                        let msg = format!("解析 Release JSON 失败: {e}");
                        self.finish_check_with_error(&auth_src, &msg);
                        return Ok(self.snapshot().await);
                    }
                },
                Err(e) => {
                    let msg = format!(
                        "读取 Release 响应失败: {}",
                        sanitize_update_error(&e.to_string())
                    );
                    self.finish_check_with_error(&auth_src, &msg);
                    return Ok(self.snapshot().await);
                }
            },
            Ok(resp) => Some(resp.status().as_u16()),
            Err(err) => {
                // If api.github.com is unreachable, try public github.com Atom/assets feed before failing.
                if is_official_github_api
                    && let Ok(web_list) = fetch_public_github_web_releases(&repo).await
                    && !web_list.is_empty()
                {
                    parsed_releases = Some(web_list);
                    None
                } else {
                    let msg = format!(
                        "请求 GitHub Release 失败: {}",
                        sanitize_update_error(&format!("{err:#}"))
                    );
                    self.finish_check_with_error(&auth_src, &msg);
                    return Ok(self.snapshot().await);
                }
            }
        };

        // 2. When shared proxy egress IP hits api.github.com 60/hr anonymous rate limit (403/429),
        //    fall back to public github.com releases.atom + expanded_assets without requiring any token.
        if parsed_releases.is_none()
            && is_official_github_api
            && matches!(anon_fail_status, Some(403 | 429))
            && let Ok(web_list) = fetch_public_github_web_releases(&repo).await
            && !web_list.is_empty()
        {
            parsed_releases = Some(web_list);
            auth_src = "public".to_string();
        }

        // 3. Only when anonymous access fails (e.g. 404 on a private fork, or web fallback also blocked),
        //    fall back to configured token / env token / gh CLI credentials.
        let raw_releases: Vec<GhReleaseItem> = if let Some(list) = parsed_releases {
            list
        } else {
            let (token, tok_src) = self.resolve_auth_token().await;
            if token.is_empty() {
                auth_src = "none".to_string();
                let code = anon_fail_status.unwrap_or(500);
                let err_msg = match code {
                    404 => format!(
                        "仓库 {repo} 为私有仓库或不存在，HTTP 404，请在下方填入只读访问令牌"
                    ),
                    403 | 429 => "GitHub匿名接口触发访问限流，请稍后重试或配置访问令牌提升配额".to_string(),
                    401 => "仓库需要访问凭证，HTTP 401，请在下方填入只读访问令牌".to_string(),
                    c => format!("获取GitHub Release列表失败，HTTP {c}"),
                };
                self.finish_check_with_error(&auth_src, &err_msg);
                return Ok(self.snapshot().await);
            }

            auth_src = tok_src;
            let authed_resp = match do_github_get(
                &api_url,
                Some(token.as_str()),
                Some("application/vnd.github+json"),
            )
            .await
            {
                Ok(r) => r,
                Err(err) => {
                    let msg = format!(
                        "请求 GitHub Release 失败: {}",
                        sanitize_update_error(&format!("{err:#}"))
                    );
                    self.finish_check_with_error(&auth_src, &msg);
                    return Ok(self.snapshot().await);
                }
            };

            let status_code = authed_resp.status();
            if !status_code.is_success() {
                if auth_src == "gh_cli" {
                    self.invalidate_gh_cache();
                }
                let err_msg = match status_code.as_u16() {
                    401 => "GitHub访问令牌已失效，HTTP 401，请更新只读访问令牌".to_string(),
                    404 => format!(
                        "无法访问私有仓库 {repo}，HTTP 404，请确认令牌具备该仓库Contents只读权限"
                    ),
                    403 | 429 => "GitHub接口触发访问限流或令牌权限不足，请检查令牌是否包含仓库只读权限".to_string(),
                    code => format!("获取GitHub Release列表失败，HTTP {code}"),
                };
                self.finish_check_with_error(&auth_src, &err_msg);
                return Ok(self.snapshot().await);
            }

            let body_bytes = match authed_resp.bytes().await {
                Ok(b) => b,
                Err(e) => {
                    let msg = format!(
                        "读取 Release 响应失败: {}",
                        sanitize_update_error(&e.to_string())
                    );
                    self.finish_check_with_error(&auth_src, &msg);
                    return Ok(self.snapshot().await);
                }
            };

            match serde_json::from_slice(&body_bytes) {
                Ok(list) => list,
                Err(e) => {
                    let msg = format!("解析 Release JSON 失败: {e}");
                    self.finish_check_with_error(&auth_src, &msg);
                    return Ok(self.snapshot().await);
                }
            }
        };

        let cur_ver = parse_strict_semver(&cur_ver_str).unwrap_or([0, 0, 0]);
        let mut seen_versions = HashSet::new();
        let mut entries = Vec::new();

        for rel in raw_releases {
            if rel.draft || rel.prerelease {
                continue;
            }
            let Some(ver) = parse_strict_semver(&rel.tag_name) else {
                continue;
            };
            let Some((arch_asset, sums_asset)) =
                select_matching_archive_for_os(&rel.assets, std::env::consts::OS, std::env::consts::ARCH)
            else {
                continue;
            };

            let clean_ver = format!("{}.{}.{}", ver[0], ver[1], ver[2]);
            if !seen_versions.insert(clean_ver.clone()) {
                continue;
            }

            let pub_at = format_iso_timestamp(rel.published_at.as_deref().unwrap_or(""));
            let relation = match compare_semver(ver, cur_ver) {
                Ordering::Greater => "newer",
                Ordering::Equal => "current",
                Ordering::Less => "older",
            }
            .to_string();

            entries.push(CachedReleaseEntry {
                info: ReleaseVersionInfo {
                    version: clean_ver,
                    tag_name: rel.tag_name,
                    relation,
                    is_latest: false,
                    published_at: pub_at,
                    release_url: rel.html_url,
                    release_notes: rel.body.unwrap_or_default().trim().to_string(),
                    asset_name: arch_asset.name.clone(),
                    asset_size: arch_asset.size,
                },
                semver: ver,
                archive_asset: arch_asset,
                sums_asset,
            });
        }

        entries.sort_by(|a, b| compare_semver(b.semver, a.semver));

        let mut infos = Vec::with_capacity(entries.len());
        let mut behind_count = 0usize;
        let mut newer_note_parts = Vec::new();

        for (idx, entry) in entries.iter_mut().enumerate() {
            if idx == 0 && compare_semver(entry.semver, cur_ver) != Ordering::Less {
                entry.info.is_latest = true;
            }
            if entry.info.relation == "newer" {
                behind_count += 1;
                if !entry.info.release_notes.is_empty() {
                    let mut hdr = format!("### v{}", entry.info.version);
                    if !entry.info.published_at.is_empty() {
                        hdr.push_str(&format!(" ({})", entry.info.published_at));
                    }
                    newer_note_parts.push(format!("{hdr}\n\n{}", entry.info.release_notes));
                }
            }
            infos.push(entry.info.clone());
        }

        let (now_str, now_unix) = current_hms_and_unix();
        {
            let mut g = self.inner.lock().expect("mutex poisoned");
            if !is_active_pipeline_phase(&g.status.phase) {
                g.status.phase = "idle".to_string();
                g.status.error.clear();
                g.status.message.clear();
            }
            g.status.auth_source = auth_src;
            g.status.last_checked_at = now_str;
            g.status.last_checked_unix = now_unix;
            g.status.releases = infos;
            g.status.behind_count = behind_count;

            if let Some(best) = entries.first() {
                if compare_semver(best.semver, cur_ver) == Ordering::Less {
                    g.status.latest_version = cur_ver_str;
                    g.status.has_update = false;
                    g.status.release_notes.clear();
                    g.status.published_at.clear();
                    g.status.release_url.clear();
                    g.status.asset_name.clear();
                    g.status.asset_size = 0;
                    g.best_archive = None;
                    g.best_sums = None;
                } else {
                    g.status.latest_version = best.info.version.clone();
                    g.status.has_update = behind_count > 0;
                    g.status.release_notes = if behind_count > 1 && !newer_note_parts.is_empty() {
                        newer_note_parts.join("\n\n---\n\n")
                    } else {
                        best.info.release_notes.clone()
                    };
                    g.status.published_at = best.info.published_at.clone();
                    g.status.release_url = best.info.release_url.clone();
                    g.status.asset_name = best.info.asset_name.clone();
                    g.status.asset_size = best.info.asset_size;
                    g.best_archive = Some(best.archive_asset.clone());
                    g.best_sums = best.sums_asset.clone();
                }
            } else {
                g.status.latest_version = cur_ver_str;
                g.status.has_update = false;
                g.status.behind_count = 0;
                g.status.release_notes.clear();
                g.status.asset_name.clear();
                g.status.asset_size = 0;
                g.best_archive = None;
                g.best_sums = None;
            }
            g.releases = entries;
            bump_seq(&mut g);
        }

        Ok(self.snapshot().await)
    }

    fn finish_check_with_error(&self, auth_src: &str, err_msg: &str) {
        let (now_str, now_unix) = current_hms_and_unix();
        let mut g = self.inner.lock().expect("mutex poisoned");
        if !is_active_pipeline_phase(&g.status.phase) {
            g.status.phase = "idle".to_string();
            g.status.auth_source = auth_src.to_string();
            g.status.error = err_msg.to_string();
            g.status.message.clear();
        }
        g.status.last_checked_at = now_str;
        g.status.last_checked_unix = now_unix;
        bump_seq(&mut g);
    }

    /// Starts downloading, SHA-256 verifying, atomically installing, and restarting into `target_version`
    /// (or latest release when `target_version` is `None`/empty).
    pub async fn start_apply_update(&self, target_version: Option<String>) -> Result<UpdateStatus> {
        let target_trimmed = target_version.unwrap_or_default().trim().to_string();

        let need_check = {
            let g = self.inner.lock().expect("mutex poisoned");
            if is_active_pipeline_phase(&g.status.phase) {
                bail!("更新任务正在进行中");
            }
            g.releases.is_empty()
                || (target_trimmed.is_empty() && (!g.status.has_update || g.best_archive.is_none()))
        };

        if need_check {
            let st = self.check_for_updates().await?;
            if !st.error.is_empty() {
                bail!("{}", st.error);
            }
        }

        let (chosen_archive, chosen_sums, chosen_ver_str, skip_restart) = {
            let mut g = self.inner.lock().expect("mutex poisoned");
            if is_active_pipeline_phase(&g.status.phase) {
                bail!("更新任务正在进行中");
            }
            let cur_str = effective_current_version(&g);
            let cur_ver = parse_strict_semver(&cur_str).unwrap_or([0, 0, 0]);

            let (arch, sums, ver_str) = if target_trimmed.is_empty() {
                let Some(ref best_arch) = g.best_archive else {
                    bail!("当前已是最新版本，无需更新");
                };
                if !g.status.has_update {
                    bail!("当前已是最新版本，无需更新");
                }
                (
                    best_arch.clone(),
                    g.best_sums.clone(),
                    g.status.latest_version.clone(),
                )
            } else {
                let want_ver = parse_strict_semver(&target_trimmed)
                    .ok_or_else(|| anyhow!("指定的目标版本号格式无效"))?;
                let clean_want = format!("{}.{}.{}", want_ver[0], want_ver[1], want_ver[2]);
                if compare_semver(want_ver, cur_ver) == Ordering::Equal {
                    bail!("当前已是 v{clean_want}，无需重复安装");
                }
                let found = g
                    .releases
                    .iter()
                    .find(|r| compare_semver(r.semver, want_ver) == Ordering::Equal)
                    .ok_or_else(|| anyhow!("未找到适用于当前系统的 v{clean_want} 正式版安装包"))?;
                (
                    found.archive_asset.clone(),
                    found.sums_asset.clone(),
                    found.info.version.clone(),
                )
            };

            g.pipeline_run_id += 1;
            g.status.pipeline_run_id = g.pipeline_run_id;
            g.status.target_version = ver_str.clone();
            g.status.phase = "downloading".to_string();
            g.status.progress_pct = 3;
            g.status.downloaded_bytes = 0;
            g.status.total_bytes = arch.size;
            g.status.error.clear();
            g.status.message = format!("准备下载 v{ver_str} 安装包...");
            bump_seq(&mut g);

            (arch, sums, ver_str, g.skip_restart)
        };

        if skip_restart {
            self.run_apply_pipeline(chosen_archive, chosen_sums, chosen_ver_str)
                .await?;
            return Ok(self.snapshot().await);
        }

        let updater = self.clone();
        tokio::spawn(async move {
            let _ = updater
                .run_apply_pipeline(chosen_archive, chosen_sums, chosen_ver_str)
                .await;
        });

        Ok(self.snapshot().await)
    }

    fn set_pipeline_error(&self, err: anyhow::Error) -> anyhow::Error {
        let clean = sanitize_update_error(&format!("{err:#}"));
        let mut g = self.inner.lock().expect("mutex poisoned");
        g.status.phase = "error".to_string();
        g.status.error = clean;
        g.status.message.clear();
        bump_seq(&mut g);
        err
    }

    async fn run_apply_pipeline(
        &self,
        archive_asset: GhReleaseAsset,
        sums_asset: Option<GhReleaseAsset>,
        target_ver_str: String,
    ) -> Result<()> {
        let is_public_source = {
            self.inner.lock().expect("mutex poisoned").status.auth_source == "public"
        };
        let token = if is_public_source {
            String::new()
        } else {
            self.resolve_auth_token().await.0
        };
        let tok_opt = if token.is_empty() {
            None
        } else {
            Some(token.as_str())
        };

        // Step 1: Resolve expected SHA-256 from SHA256SUMS.txt or verified GitHub asset.digest
        let mut sums_text = None;
        if let Some(ref sa) = sums_asset {
            let (s_url, s_tok, s_accept) = select_asset_download_target(sa, tok_opt);
            if !s_url.is_empty()
                && let Ok(resp) = do_github_get(&s_url, s_tok, s_accept).await
                && resp.status().is_success()
                && let Ok(bytes) = resp.bytes().await
            {
                sums_text = Some(String::from_utf8_lossy(&bytes).into_owned());
            }
        }

        let Some(expected_sha) = parse_expected_sha256(
            sums_text.as_deref(),
            &archive_asset.name,
            archive_asset.digest.as_deref(),
        ) else {
            return Err(self.set_pipeline_error(anyhow!(
                "该 Release 缺少有效的 SHA256 校验摘要，出于安全考虑已中止自动更新"
            )));
        };

        let tmp_dir = std::env::temp_dir().join(format!(
            "xlink-autoupdate-{}-{}",
            std::process::id(),
            unix_now_secs()
        ));
        if let Err(e) = fs::create_dir_all(&tmp_dir) {
            return Err(self.set_pipeline_error(anyhow!("创建临时更新目录失败: {e}")));
        }
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = TempDirGuard(tmp_dir.clone());

        // Step 2: Stream archive while hashing SHA-256 and updating monotonic progress (with up to 3 automatic retries on transient CDN drop)
        let (dl_url, dl_tok, dl_accept) = select_asset_download_target(&archive_asset, tok_opt);
        let archive_path = tmp_dir.join(&archive_asset.name);
        let mut actual_sha = String::new();
        let mut last_dl_err = None;

        for attempt in 1..=3u8 {
            let resp = match do_github_get(&dl_url, dl_tok, dl_accept).await {
                Ok(r) => r,
                Err(e) => {
                    last_dl_err = Some(anyhow!("下载更新包失败: {e:#}"));
                    if attempt < 3 {
                        tokio::time::sleep(Duration::from_millis(700 * u64::from(attempt))).await;
                        continue;
                    }
                    break;
                }
            };
            if !resp.status().is_success() {
                let code = resp.status().as_u16();
                last_dl_err = Some(anyhow!("下载更新包返回HTTP {code}"));
                if attempt < 3 && resp.status().is_server_error() {
                    tokio::time::sleep(Duration::from_millis(700 * u64::from(attempt))).await;
                    continue;
                }
                break;
            }

            let total_size = resp.content_length().unwrap_or(archive_asset.size);
            let mut out_file = match fs::File::create(&archive_path) {
                Ok(f) => f,
                Err(e) => {
                    return Err(self.set_pipeline_error(anyhow!("创建临时安装包文件失败: {e}")));
                }
            };

            let mut hasher = Sha256::new();
            let mut downloaded = 0u64;
            let mut stream = resp.bytes_stream();
            let mut stream_failed = None;

            while let Some(chunk_res) = stream.next().await {
                let chunk = match chunk_res {
                    Ok(c) => c,
                    Err(e) => {
                        stream_failed = Some(anyhow!("下载流中断: {e}"));
                        break;
                    }
                };
                if let Err(e) = out_file.write_all(&chunk) {
                    return Err(self.set_pipeline_error(anyhow!("写入更新包失败: {e}")));
                }
                hasher.update(&chunk);
                downloaded += chunk.len() as u64;

                let pct = if total_size > 0 {
                    (5 + (downloaded.saturating_mul(77) / total_size)).clamp(5, 82) as u8
                } else {
                    45
                };

                let mut g = self.inner.lock().expect("mutex poisoned");
                g.status.downloaded_bytes = g.status.downloaded_bytes.max(downloaded);
                g.status.total_bytes = total_size;
                g.status.progress_pct = g.status.progress_pct.max(pct);
                g.status.message = format!("正在下载v{target_ver_str}安装包...");
                bump_seq(&mut g);
            }

            if let Some(err) = stream_failed {
                last_dl_err = Some(err);
                if attempt < 3 {
                    tokio::time::sleep(Duration::from_millis(800 * u64::from(attempt))).await;
                    continue;
                }
                break;
            }

            if let Err(e) = out_file.flush() {
                return Err(self.set_pipeline_error(anyhow!("刷新更新包缓存失败: {e}")));
            }
            drop(out_file);
            actual_sha = data_encoding::HEXLOWER.encode(&hasher.finalize());
            last_dl_err = None;
            break;
        }

        if let Some(err) = last_dl_err {
            return Err(self.set_pipeline_error(err));
        }

        // Step 3: Verify SHA-256
        {
            let mut g = self.inner.lock().expect("mutex poisoned");
            g.status.phase = "verifying".to_string();
            g.status.progress_pct = g.status.progress_pct.max(86);
            g.status.message = "正在校验SHA256签名与安装包完整性...".to_string();
            bump_seq(&mut g);
        }

        if !actual_sha.eq_ignore_ascii_case(&expected_sha) {
            return Err(self.set_pipeline_error(anyhow!(
                "安装包SHA256校验不一致，期望 {}...，实际 {}...，已安全中止",
                &expected_sha[..12],
                &actual_sha[..12]
            )));
        }

        // Step 4: Platform-specific atomic replacement & restart
        let (override_path, skip_restart) = {
            let g = self.inner.lock().expect("mutex poisoned");
            (g.target_install_override.clone(), g.skip_restart)
        };

        if let Err(e) = self
            .install_verified_archive(&tmp_dir, &archive_path, override_path, skip_restart)
            .await
        {
            return Err(self.set_pipeline_error(e));
        }

        Ok(())
    }

    async fn install_verified_archive(
        &self,
        tmp_dir: &Path,
        archive_path: &Path,
        target_override: Option<PathBuf>,
        skip_restart: bool,
    ) -> Result<()> {
        let extract_dir = tmp_dir.join("extracted");
        fs::create_dir_all(&extract_dir)?;
        extract_archive(archive_path, &extract_dir)?;

        #[cfg(target_os = "macos")]
        {
            let new_app_src = locate_macos_app_bundle(&extract_dir)
                .ok_or_else(|| anyhow!("更新包结构无效：未找到 Xlink.app"))?;
            let new_daemon = new_app_src.join("Contents/MacOS/xlink");
            let new_gui = new_app_src.join("Contents/MacOS/xlink-gui");
            if !new_daemon.is_file() {
                bail!("更新包结构无效：缺少 Contents/MacOS/xlink");
            }
            if !new_gui.is_file() {
                bail!("更新包结构无效：缺少 Contents/MacOS/xlink-gui");
            }

            let _ = std::process::Command::new("/usr/bin/xattr")
                .args(["-cr"])
                .arg(&new_app_src)
                .status();

            let target_app = resolve_macos_target_app_path(target_override.as_deref());
            {
                let mut g = self.inner.lock().expect("mutex poisoned");
                g.status.phase = "installing".to_string();
                g.status.progress_pct = g.status.progress_pct.max(94);
                g.status.message = format!("正在原子替换 {}...", target_app.display());
                bump_seq(&mut g);
            }

            let parent_dir = target_app
                .parent()
                .ok_or_else(|| anyhow!("无效的目标应用路径 {}", target_app.display()))?;
            fs::create_dir_all(parent_dir)
                .with_context(|| format!("目标应用目录不可写: {}", parent_dir.display()))?;

            let stage_app = parent_dir.join(".Xlink.app.update-staging");
            let backup_app = parent_dir.join(".Xlink.app.update-backup");
            let _ = fs::remove_dir_all(&stage_app);
            let _ = fs::remove_dir_all(&backup_app);

            let ditto_out = std::process::Command::new("/usr/bin/ditto")
                .arg(&new_app_src)
                .arg(&stage_app)
                .output()
                .context("调用 ditto 复制新版本失败")?;
            if !ditto_out.status.success() {
                let _ = fs::remove_dir_all(&stage_app);
                bail!(
                    "写入目标目录失败，权限不足: {}",
                    String::from_utf8_lossy(&ditto_out.stderr).trim()
                );
            }
            let _ = std::process::Command::new("/usr/bin/xattr")
                .args(["-cr"])
                .arg(&stage_app)
                .status();

            let had_existing = target_app.exists();
            if had_existing {
                fs::rename(&target_app, &backup_app).with_context(|| {
                    let _ = fs::remove_dir_all(&stage_app);
                    format!("备份旧版本应用 {} 失败", target_app.display())
                })?;
            }

            if let Err(e) = fs::rename(&stage_app, &target_app) {
                if had_existing {
                    let _ = fs::rename(&backup_app, &target_app);
                }
                let _ = fs::remove_dir_all(&stage_app);
                bail!("替换新版本应用失败，已自动回滚旧版本: {e}");
            }
            let _ = fs::remove_dir_all(&backup_app);

            // Keep ~/.local/bin/xlink symlink pointed to the updated app bundle CLI if user has ~/.local/bin
            if let Some(home) = user_home_dir() {
                let local_bin_link = home.join(".local/bin/xlink");
                if local_bin_link.exists() || local_bin_link.is_symlink() {
                    let _ = fs::remove_file(&local_bin_link);
                    #[cfg(unix)]
                    let _ = std::os::unix::fs::symlink(
                        target_app.join("Contents/MacOS/xlink"),
                        &local_bin_link,
                    );
                }
            }

            if skip_restart {
                self.mark_done_without_restart();
                return Ok(());
            }

            self.mark_restarting("更新已完成，正在重启新版本服务与窗口...");
            let hook = self.shutdown_hook.lock().expect("mutex poisoned").clone();
            spawn_macos_restart_sequence(target_app, hook);
            return Ok(());
        }

        #[cfg(windows)]
        {
            let src_dir = locate_flat_binaries_dir(&extract_dir, "xlink.exe")
                .ok_or_else(|| anyhow!("更新包结构无效：缺少 xlink.exe"))?;
            let install_dir = resolve_binary_install_dir(target_override.as_deref());
            {
                let mut g = self.inner.lock().expect("mutex poisoned");
                g.status.phase = "installing".to_string();
                g.status.progress_pct = g.status.progress_pct.max(94);
                g.status.message = format!("正在替换 {} 中的程序文件...", install_dir.display());
                bump_seq(&mut g);
            }
            fs::create_dir_all(&install_dir)?;

            for entry in fs::read_dir(&src_dir)? {
                let entry = entry?;
                let ft = entry.file_type()?;
                if !ft.is_file() {
                    continue;
                }
                let fname = entry.file_name();
                let name_str = fname.to_string_lossy();
                if name_str.ends_with(".exe") || name_str.ends_with(".dll") {
                    let dst = install_dir.join(&fname);
                    copy_file_atomic_windows(&entry.path(), &dst)
                        .with_context(|| format!("更新文件 {name_str} 失败"))?;
                }
            }

            if skip_restart {
                self.mark_done_without_restart();
                return Ok(());
            }

            self.mark_restarting("更新已完成，正在重启新版本程序...");
            let hook = self.shutdown_hook.lock().expect("mutex poisoned").clone();
            spawn_windows_restart_sequence(&install_dir, hook);
            return Ok(());
        }

        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let src_dir = locate_flat_binaries_dir(&extract_dir, "xlink")
                .ok_or_else(|| anyhow!("更新包结构无效：缺少 xlink 可执行文件"))?;
            let install_dir = resolve_binary_install_dir(target_override.as_deref());
            {
                let mut g = self.inner.lock().expect("mutex poisoned");
                g.status.phase = "installing".to_string();
                g.status.progress_pct = g.status.progress_pct.max(94);
                g.status.message = format!("正在原子替换 {} 中的程序文件...", install_dir.display());
                bump_seq(&mut g);
            }
            fs::create_dir_all(&install_dir)?;

            for bin_name in ["xlink", "xlink-gui"] {
                let candidate = src_dir.join(bin_name);
                if candidate.is_file() {
                    let stage = install_dir.join(format!(".{bin_name}.update-stage"));
                    let dst = install_dir.join(bin_name);
                    fs::copy(&candidate, &stage)?;
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&stage, fs::Permissions::from_mode(0o755));
                    }
                    fs::rename(&stage, &dst)?;
                }
            }

            if skip_restart {
                self.mark_done_without_restart();
                return Ok(());
            }

            self.mark_restarting("更新已完成，正在重启新版本程序...");
            let hook = self.shutdown_hook.lock().expect("mutex poisoned").clone();
            spawn_linux_restart_sequence(hook);
            return Ok(());
        }
    }

    fn mark_done_without_restart(&self) {
        let mut g = self.inner.lock().expect("mutex poisoned");
        g.status.phase = "done".to_string();
        g.status.progress_pct = 100;
        g.status.has_update = false;
        g.status.message = "更新安装完成".to_string();
        bump_seq(&mut g);
    }

    fn mark_restarting(&self, msg: &str) {
        let mut g = self.inner.lock().expect("mutex poisoned");
        g.status.phase = "restarting".to_string();
        g.status.progress_pct = 100;
        g.status.message = msg.to_string();
        bump_seq(&mut g);
    }

    /// Starts non-interactive `gh auth login --web` device flow and streams the `XXXX-XXXX` code to GUI/CLI.
    pub async fn start_gh_login(&self) -> Result<UpdateStatus> {
        let Some(gh_bin) = self.resolve_gh_binary(true) else {
            bail!("未在本机检测到GitHub CLI gh，请直接在下方填入GitHub访问令牌");
        };

        let (seq, mut cancel_rx) = {
            let mut g = self.inner.lock().expect("mutex poisoned");
            if g.status.gh_login_phase == "starting"
                || g.status.gh_login_phase == "waiting_browser"
            {
                return Ok(build_snapshot_locked(&g, None, Some(true)));
            }
            if let Some(prev) = g.gh_login_cancel.take() {
                let _ = prev.send(true);
            }
            let (tx, rx) = watch::channel(false);
            g.gh_login_seq += 1;
            let seq = g.gh_login_seq;
            g.gh_login_cancel = Some(tx);
            g.status.gh_login_phase = "starting".to_string();
            g.status.gh_user_code.clear();
            g.status.gh_verification_url = "https://github.com/login/device".to_string();
            g.status.gh_login_error.clear();
            if !is_active_pipeline_phase(&g.status.phase) {
                g.status.error.clear();
            }
            bump_seq(&mut g);
            (seq, rx)
        };

        let mut cmd = TokioCommand::new(&gh_bin);
        cmd.args([
            "auth",
            "login",
            "--hostname",
            "github.com",
            "--git-protocol",
            "https",
            "--web",
        ])
        .env("NO_COLOR", "1")
        .env("GH_PROMPT_DISABLED", "1")
        .env_remove("GH_TOKEN")
        .env_remove("GITHUB_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

        #[cfg(windows)]
        {
            cmd.creation_flags(0x0800_0000);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let mut g = self.inner.lock().expect("mutex poisoned");
                if g.gh_login_seq == seq {
                    g.gh_login_cancel = None;
                    g.status.gh_login_phase = "error".to_string();
                    g.status.gh_login_error = format!("启动 GitHub CLI 登录失败: {e}");
                    bump_seq(&mut g);
                }
                bail!("启动 GitHub CLI 登录失败: {e}");
            }
        };

        let stderr = child.stderr.take();
        let stdout = child.stdout.take();
        let updater = self.clone();

        tokio::spawn(async move {
            let up_line = updater.clone();
            let parse_stream = async move {
                if let Some(err_pipe) = stderr {
                    let mut lines = BufReader::new(err_pipe).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        up_line.observe_gh_device_line(seq, &line);
                    }
                }
            };
            let up_out = updater.clone();
            let parse_stdout = async move {
                if let Some(out_pipe) = stdout {
                    let mut lines = BufReader::new(out_pipe).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        up_out.observe_gh_device_line(seq, &line);
                    }
                }
            };

            tokio::select! {
                _ = cancel_rx.changed() => {
                    let _ = child.kill().await;
                    let mut g = updater.inner.lock().expect("mutex poisoned");
                    if g.gh_login_seq == seq {
                        g.gh_login_cancel = None;
                        g.status.gh_login_phase = "idle".to_string();
                        g.status.gh_user_code.clear();
                        g.status.gh_login_error.clear();
                        bump_seq(&mut g);
                    }
                    return;
                }
                _ = tokio::time::sleep(Duration::from_secs(600)) => {
                    let _ = child.kill().await;
                    let mut g = updater.inner.lock().expect("mutex poisoned");
                    if g.gh_login_seq == seq {
                        g.gh_login_cancel = None;
                        g.status.gh_login_phase = "error".to_string();
                        g.status.gh_user_code.clear();
                        g.status.gh_login_error = "等待浏览器授权超时，请重新点击登录".to_string();
                        bump_seq(&mut g);
                    }
                    return;
                }
                status_res = async {
                    let (_, _, st) = tokio::join!(parse_stream, parse_stdout, child.wait());
                    st
                } => {
                    match status_res {
                        Ok(exit) if exit.success() => {
                            updater.invalidate_gh_cache();
                            let still_current = {
                                let mut g = updater.inner.lock().expect("mutex poisoned");
                                let ok = g.gh_login_seq == seq;
                                if ok {
                                    g.gh_login_cancel = None;
                                    g.status.gh_login_phase = "succeeded".to_string();
                                    g.status.gh_user_code.clear();
                                    g.status.gh_login_error.clear();
                                    if !is_active_pipeline_phase(&g.status.phase) {
                                        g.status.error.clear();
                                    }
                                    bump_seq(&mut g);
                                }
                                ok
                            };
                            if still_current {
                                let _ = updater.check_for_updates().await;
                            }
                        }
                        Ok(exit) => {
                            let mut g = updater.inner.lock().expect("mutex poisoned");
                            if g.gh_login_seq == seq {
                                g.gh_login_cancel = None;
                                g.status.gh_login_phase = "error".to_string();
                                g.status.gh_user_code.clear();
                                g.status.gh_login_error = format!("GitHub CLI登录未完成，退出码 {:?}", exit.code());
                                bump_seq(&mut g);
                            }
                        }
                        Err(e) => {
                            let mut g = updater.inner.lock().expect("mutex poisoned");
                            if g.gh_login_seq == seq {
                                g.gh_login_cancel = None;
                                g.status.gh_login_phase = "error".to_string();
                                g.status.gh_user_code.clear();
                                g.status.gh_login_error = format!("GitHub CLI 登录异常: {e}");
                                bump_seq(&mut g);
                            }
                        }
                    }
                }
            }
        });

        // Wait up to 1.2s so if `gh` prints the one-time code immediately, the initial response carries it
        let deadline = Instant::now() + Duration::from_millis(1200);
        while Instant::now() < deadline {
            {
                let g = self.inner.lock().expect("mutex poisoned");
                if g.gh_login_seq != seq
                    || g.status.gh_login_phase == "error"
                    || g.status.gh_login_phase == "succeeded"
                    || !g.status.gh_user_code.is_empty()
                {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        }

        Ok(self.snapshot().await)
    }

    pub async fn cancel_gh_login(&self) -> UpdateStatus {
        {
            let mut g = self.inner.lock().expect("mutex poisoned");
            if let Some(tx) = g.gh_login_cancel.take() {
                let _ = tx.send(true);
            }
            g.gh_login_seq += 1;
            if g.status.gh_login_phase == "starting"
                || g.status.gh_login_phase == "waiting_browser"
            {
                g.status.gh_login_phase = "idle".to_string();
            }
            g.status.gh_user_code.clear();
            g.status.gh_login_error.clear();
            bump_seq(&mut g);
        }
        self.snapshot().await
    }

    fn observe_gh_device_line(&self, seq: u64, raw_line: &str) {
        let (code, url) = parse_gh_device_flow_line(raw_line);
        if code.is_none() && url.is_none() {
            return;
        }
        let mut g = self.inner.lock().expect("mutex poisoned");
        if g.gh_login_seq == seq {
            if let Some(c) = code {
                g.status.gh_user_code = c;
            }
            if let Some(u) = url {
                g.status.gh_verification_url = u;
            }
            g.status.gh_login_phase = "waiting_browser".to_string();
            g.status.gh_login_error.clear();
            bump_seq(&mut g);
        }
    }
}

// ---------------- Internal Helpers ----------------

fn bump_seq(g: &mut UpdaterInner) {
    g.state_seq += 1;
    g.status.state_seq = g.state_seq;
}

fn effective_current_version(g: &UpdaterInner) -> String {
    g.current_ver_override
        .clone()
        .unwrap_or_else(|| XLINK_VERSION.to_string())
}

fn effective_repo(cfg: &UpdateSection) -> String {
    let trimmed = cfg.repo.trim();
    if trimmed.is_empty() || !trimmed.contains('/') {
        DEFAULT_UPDATE_REPO.to_string()
    } else {
        trimmed.to_string()
    }
}

fn build_snapshot_locked(
    g: &UpdaterInner,
    auth_override: Option<String>,
    gh_installed_override: Option<bool>,
) -> UpdateStatus {
    let mut st = g.status.clone();
    st.state_seq = g.state_seq.max(1);
    st.current_version = effective_current_version(g);
    st.repo = effective_repo(&g.update_cfg);
    st.has_custom_token = g
        .update_cfg
        .github_token
        .as_ref()
        .is_some_and(|t| !t.trim().is_empty());
    if let Some(src) = auth_override {
        st.auth_source = src;
    } else if st.auth_source.is_empty() || st.auth_source == "none" {
        if st.has_custom_token {
            st.auth_source = "custom_token".to_string();
        } else if g
            .gh_token_cache
            .as_ref()
            .is_some_and(|(_, t)| !t.is_empty())
        {
            st.auth_source = "gh_cli".to_string();
        }
    }
    if let Some(inst) = gh_installed_override {
        st.gh_installed = inst;
    } else if !g.disable_gh_cli
        && g.gh_bin_cache.as_ref().is_some_and(|(_, p)| p.is_some())
    {
        st.gh_installed = true;
    }
    st
}

fn select_asset_download_target<'a>(
    asset: &'a GhReleaseAsset,
    token: Option<&'a str>,
) -> (String, Option<&'a str>, Option<&'static str>) {
    // Private GitHub repos require requesting `asset.url` with Bearer token + `Accept: application/octet-stream`
    // (which returns 302 to a pre-signed objects.githubusercontent.com URL).
    if let Some(tok) = token
        && !tok.is_empty()
        && !asset.url.trim().is_empty()
    {
        return (
            asset.url.trim().to_string(),
            Some(tok),
            Some("application/octet-stream"),
        );
    }
    if !asset.browser_download_url.trim().is_empty() {
        return (asset.browser_download_url.trim().to_string(), None, None);
    }
    (
        asset.url.trim().to_string(),
        token,
        Some("application/octet-stream"),
    )
}

struct CleanReqwestDnsResolver(DnsResolver);

impl reqwest::dns::Resolve for CleanReqwestDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let resolver = self.0.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs = resolver
                .lookup_ipv4_ipv6_staggered(host, DNS_TIMEOUT, DNS_STAGGERING_MS)
                .await
                .map(|iter| iter.map(|ip| SocketAddr::new(ip, 0)).collect::<Vec<_>>())
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
            let boxed: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(boxed)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UpdaterHttpMode {
    ///走操作系统显式配置的HTTP/HTTPS本地代理(兼容Windows注册表Internet Settings与macOS scutil及环境变量)
    SystemProxy(String),
    ///不走HTTP代理，使用系统原生getaddrinfo解析(完美兼容Clash Verge/Mihomo/Sing-box TUN Fake-IP透明分流及普通直连网络)
    OsNativeNoProxy,
    ///不走代理且使用反污染物理网卡UDP/TCP/DoH纯净DNS(用于无代理环境下ISP本地DNS污染回退)
    CleanDnsNoProxy,
}

///解析环境变量或Windows注册表ProxyServer字段为reqwest可用的HTTP代理URL
pub(crate) fn parse_system_proxy_server_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return None;
    }

    let candidate = if trimmed.contains('=') || trimmed.contains(';') {
        let mut https_val = None;
        let mut http_val = None;
        for part in trimmed.split(';') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if let Some((k, v)) = p.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim();
                if val.is_empty() {
                    continue;
                }
                if key == "https" {
                    https_val = Some(val);
                } else if key == "http" {
                    http_val = Some(val);
                }
            }
        }
        https_val.or(http_val)?
    } else {
        trimmed
    };

    let clean = candidate.trim().trim_end_matches('/');
    if clean.is_empty() {
        return None;
    }
    let lower = clean.to_ascii_lowercase();
    if lower.starts_with("socks") {
        //reqwest当前未开启socks特性，跳过纯socks条目以便自动落入OS TUN或直连通道
        return None;
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        Some(clean.to_string())
    } else {
        Some(format!("http://{clean}"))
    }
}

fn detect_os_system_https_proxy() -> Option<String> {
    for key in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        if let Ok(val) = std::env::var(key)
            && let Some(parsed) = parse_system_proxy_server_value(&val)
        {
            return Some(parsed);
        }
    }

    #[cfg(windows)]
    {
        if let Some(win_proxy) = query_windows_registry_system_proxy() {
            return Some(win_proxy);
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(mac_proxy) = query_macos_scutil_system_proxy() {
            return Some(mac_proxy);
        }
    }

    None
}

#[cfg(windows)]
fn query_windows_registry_system_proxy() -> Option<String> {
    use std::ffi::c_void;
    type Hkey = isize;
    const HKEY_CURRENT_USER: Hkey = -2147483647i32 as isize; // 0x80000001
    const RRF_RT_REG_SZ: u32 = 0x0000_0002;
    const RRF_RT_REG_DWORD: u32 = 0x0000_0010;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegGetValueW(
            hkey: Hkey,
            lpsubkey: *const u16,
            lpvalue: *const u16,
            dwflags: u32,
            pdwtype: *mut u32,
            pvdata: *mut c_void,
            pcbdata: *mut u32,
        ) -> i32;
    }

    let subkey: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\0"
        .encode_utf16()
        .collect();
    let enable_name: Vec<u16> = "ProxyEnable\0".encode_utf16().collect();
    let server_name: Vec<u16> = "ProxyServer\0".encode_utf16().collect();

    let mut enabled: u32 = 0;
    let mut enabled_len = std::mem::size_of::<u32>() as u32;
    //SAFETY:只读查询当前用户Internet Settings下的DWORD与UTF-16字符串缓冲区，长度受pcbdata严格约束
    let rc_en = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            enable_name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&raw mut enabled).cast(),
            &raw mut enabled_len,
        )
    };
    if rc_en != 0 || enabled == 0 {
        return None;
    }

    let mut buf = [0u16; 512];
    let mut byte_len = (buf.len() * std::mem::size_of::<u16>()) as u32;
    let rc_srv = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            server_name.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &raw mut byte_len,
        )
    };
    if rc_srv != 0 || byte_len < 2 {
        return None;
    }
    let u16_len = (byte_len as usize / 2).min(buf.len());
    let end = buf[..u16_len]
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(u16_len);
    let raw = String::from_utf16_lossy(&buf[..end]);
    parse_system_proxy_server_value(&raw)
}

#[cfg(target_os = "macos")]
fn query_macos_scutil_system_proxy() -> Option<String> {
    let out = std::process::Command::new("/usr/sbin/scutil")
        .arg("--proxy")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut https_en = false;
    let mut https_host = String::new();
    let mut https_port = String::new();
    let mut http_en = false;
    let mut http_host = String::new();
    let mut http_port = String::new();

    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "HTTPSEnable" => https_en = val == "1",
            "HTTPSProxy" => https_host = val.to_string(),
            "HTTPSPort" => https_port = val.to_string(),
            "HTTPEnable" => http_en = val == "1",
            "HTTPProxy" => http_host = val.to_string(),
            "HTTPPort" => http_port = val.to_string(),
            _ => {}
        }
    }

    if https_en && !https_host.is_empty() && !https_port.is_empty() {
        return parse_system_proxy_server_value(&format!("{https_host}:{https_port}"));
    }
    if http_en && !http_host.is_empty() && !http_port.is_empty() {
        return parse_system_proxy_server_value(&format!("{http_host}:{http_port}"));
    }
    None
}

fn build_http_client(mode: &UpdaterHttpMode) -> Result<reqwest::Client> {
    let tls_cfg = iroh::tls::CaTlsConfig::default()
        .client_config(iroh::tls::default_provider())
        .map_err(|e| anyhow!("TLS client config error: {e}"))?;

    let connect_to = match mode {
        UpdaterHttpMode::SystemProxy(_) => Duration::from_secs(8),
        UpdaterHttpMode::OsNativeNoProxy => Duration::from_secs(8),
        UpdaterHttpMode::CleanDnsNoProxy => Duration::from_secs(10),
    };

    let mut builder = reqwest::Client::builder()
        .tls_backend_preconfigured(tls_cfg)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_to)
        .timeout(Duration::from_secs(240));

    match mode {
        UpdaterHttpMode::SystemProxy(proxy_url) => {
            builder = builder.proxy(
                reqwest::Proxy::all(proxy_url)
                    .with_context(|| format!("Invalid system proxy '{proxy_url}'"))?,
            );
        }
        UpdaterHttpMode::OsNativeNoProxy => {}
        UpdaterHttpMode::CleanDnsNoProxy => {
            builder =
                builder.dns_resolver(CleanReqwestDnsResolver(build_clean_dns_resolver(&[])));
        }
    }
    builder.build().context("Failed to build updater HTTP client")
}

/// Performs an HTTP GET following up to 10 redirects while stripping `Authorization` and `Accept`
/// headers whenever crossing host boundaries (e.g. `api.github.com` -> `objects.githubusercontent.com`),
/// cascading across System Proxy -> OS Native/TUN DNS -> Clean Anti-Poisoning DNS.
async fn do_github_get(
    initial_url: &str,
    token: Option<&str>,
    accept: Option<&str>,
) -> Result<reqwest::Response> {
    let parsed_init = url::Url::parse(initial_url)?;
    let is_loopback = matches!(
        parsed_init.host_str(),
        Some("127.0.0.1") | Some("localhost") | Some("::1")
    );

    let modes = if is_loopback {
        vec![UpdaterHttpMode::OsNativeNoProxy]
    } else {
        let mut m = Vec::with_capacity(3);
        if let Some(sys_proxy) = detect_os_system_https_proxy() {
            m.push(UpdaterHttpMode::SystemProxy(sys_proxy));
        }
        m.push(UpdaterHttpMode::OsNativeNoProxy);
        m.push(UpdaterHttpMode::CleanDnsNoProxy);
        m
    };

    let rounds: u8 = if is_loopback { 3 } else { 2 };
    let mut last_err = None;

    for attempt in 1..=rounds {
        for mode in &modes {
            match do_github_get_once_with_mode(&parsed_init, token, accept, mode).await {
                Ok(resp) => return Ok(resp),
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
        if attempt < rounds {
            tokio::time::sleep(Duration::from_millis(450 * u64::from(attempt))).await;
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("GitHub请求失败")))
}

async fn do_github_get_once_with_mode(
    parsed_init: &url::Url,
    token: Option<&str>,
    accept: Option<&str>,
    mode: &UpdaterHttpMode,
) -> Result<reqwest::Response> {
    let client = build_http_client(mode)?;
    let origin_host = parsed_init.host_str().unwrap_or_default().to_ascii_lowercase();

    let mut current_url = parsed_init.clone();
    for _hop in 0..10 {
        let same_host = current_url
            .host_str()
            .unwrap_or_default()
            .eq_ignore_ascii_case(&origin_host);

        let mut req = client
            .get(current_url.clone())
            .header("User-Agent", format!("Xlink-Updater/{XLINK_VERSION}"));

        if same_host {
            if let Some(acc) = accept
                && !acc.is_empty()
            {
                req = req.header("Accept", acc);
            }
            if let Some(tok) = token
                && !tok.is_empty()
            {
                req = req.header("Authorization", format!("Bearer {tok}"));
            }
        }

        let resp = req.send().await?;
        let status = resp.status();
        if status.is_redirection()
            && let Some(loc) = resp.headers().get(reqwest::header::LOCATION)
            && let Ok(loc_str) = loc.to_str()
        {
            current_url = current_url
                .join(loc_str)
                .or_else(|_| url::Url::parse(loc_str))
                .context("Invalid redirect Location URL")?;
            continue;
        }
        return Ok(resp);
    }

    bail!("HTTP 重定向次数过多")
}

/// Fallback public GitHub Release discovery via `github.com/{repo}/releases.atom` and
/// `github.com/{repo}/releases/expanded_assets/{tag}` when `api.github.com` hits 60/hr IP rate limits.
async fn fetch_public_github_web_releases(repo: &str) -> Result<Vec<GhReleaseItem>> {
    let atom_url = format!("https://github.com/{repo}/releases.atom");
    let atom_resp = do_github_get(&atom_url, None, Some("application/atom+xml")).await?;
    if !atom_resp.status().is_success() {
        bail!("releases.atom HTTP {}", atom_resp.status().as_u16());
    }
    let atom_xml = String::from_utf8_lossy(&atom_resp.bytes().await?).into_owned();
    let mut items = parse_github_releases_atom(&atom_xml, repo);
    if items.is_empty() {
        return Ok(items);
    }

    let mut tasks = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let assets_url = format!(
            "https://github.com/{repo}/releases/expanded_assets/{}",
            item.tag_name
        );
        tasks.push(tokio::spawn(async move {
            let assets = match do_github_get(&assets_url, None, Some("text/html")).await {
                Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                    Ok(b) => parse_github_expanded_assets_html(&String::from_utf8_lossy(&b)),
                    Err(_) => Vec::new(),
                },
                _ => Vec::new(),
            };
            (idx, assets)
        }));
    }

    for task in tasks {
        if let Ok((idx, assets)) = task.await
            && let Some(slot) = items.get_mut(idx)
        {
            slot.assets = assets;
        }
    }

    Ok(items)
}

fn parse_github_releases_atom(atom_xml: &str, repo: &str) -> Vec<GhReleaseItem> {
    let mut out = Vec::new();
    let mut rest = atom_xml;

    while let Some(start) = rest.find("<entry>") {
        let after_start = &rest[start + "<entry>".len()..];
        let Some(end) = after_start.find("</entry>") else {
            break;
        };
        let entry = &after_start[..end];
        rest = &after_start[end + "</entry>".len()..];

        let mut html_url = String::new();
        let mut tag_name = String::new();
        if let Some(href_pos) = entry.find("href=\"") {
            let after_href = &entry[href_pos + "href=\"".len()..];
            if let Some(q_end) = after_href.find('"') {
                html_url = xml_unescape(&after_href[..q_end]);
                if let Some(t_pos) = html_url.find("/releases/tag/") {
                    tag_name = html_url[t_pos + "/releases/tag/".len()..]
                        .trim_matches('/')
                        .to_string();
                }
            }
        }
        if tag_name.is_empty()
            && let Some(id_txt) = extract_xml_tag_text(entry, "id")
            && let Some((_, tail)) = id_txt.rsplit_once('/')
        {
            tag_name = tail.trim().to_string();
        }
        if tag_name.is_empty() || parse_strict_semver(&tag_name).is_none() {
            continue;
        }
        if html_url.is_empty() {
            html_url = format!("https://github.com/{repo}/releases/tag/{tag_name}");
        }

        let name = extract_xml_tag_text(entry, "title")
            .map(|s| xml_unescape(&s))
            .unwrap_or_else(|| tag_name.clone());
        let published_at = extract_xml_tag_text(entry, "updated").map(|s| s.trim().to_string());
        let body = extract_xml_tag_text(entry, "content")
            .map(|raw| atom_html_to_markdown(&xml_unescape(&raw)))
            .filter(|s| !s.is_empty());

        out.push(GhReleaseItem {
            tag_name,
            name,
            body,
            draft: false,
            prerelease: false,
            published_at,
            html_url,
            assets: Vec::new(),
        });
        if out.len() >= 12 {
            break;
        }
    }

    out
}

fn parse_github_expanded_assets_html(html: &str) -> Vec<GhReleaseAsset> {
    let mut assets = Vec::new();
    let mut seen = HashSet::new();
    let mut rest = html;
    let mut next_id = 1u64;

    while let Some(li_pos) = rest.find("<li") {
        let after_li = &rest[li_pos + "<li".len()..];
        let Some(li_end) = after_li.find("</li>") else {
            break;
        };
        let block = &after_li[..li_end];
        rest = &after_li[li_end + "</li>".len()..];

        let Some(href_pos) = block.find("href=\"") else {
            continue;
        };
        let after_href = &block[href_pos + "href=\"".len()..];
        let Some(q_end) = after_href.find('"') else {
            continue;
        };
        let raw_href = xml_unescape(&after_href[..q_end]);
        if !raw_href.contains("/releases/download/") {
            continue;
        }
        let Some((_, file_name)) = raw_href.rsplit_once('/') else {
            continue;
        };
        let name = file_name.trim().to_string();
        if name.is_empty() || !seen.insert(name.clone()) {
            continue;
        }

        let browser_download_url = if raw_href.starts_with("http://") || raw_href.starts_with("https://") {
            raw_href
        } else if raw_href.starts_with('/') {
            format!("https://github.com{raw_href}")
        } else {
            format!("https://github.com/{raw_href}")
        };

        let mut digest = None;
        if let Some(sha_pos) = block.find("sha256:") {
            let after_sha = &block[sha_pos + "sha256:".len()..];
            if after_sha
                .as_bytes()
                .get(..64)
                .is_some_and(|b| b.iter().all(|c| c.is_ascii_hexdigit()))
            {
                digest = Some(format!("sha256:{}", after_sha[..64].to_ascii_lowercase()));
            }
        }

        let size = parse_asset_size_from_li(block);
        assets.push(GhReleaseAsset {
            id: next_id,
            name,
            url: String::new(),
            browser_download_url,
            size,
            digest,
        });
        next_id += 1;
    }

    assets
}

fn parse_asset_size_from_li(block: &str) -> u64 {
    let mut scan = block;
    while let Some(gt) = scan.find('>') {
        let after_gt = &scan[gt + 1..];
        let Some(lt) = after_gt.find('<') else {
            break;
        };
        let text = after_gt[..lt].trim();
        if let Some(bytes) = parse_human_byte_size(text) {
            return bytes;
        }
        scan = &after_gt[lt + 1..];
    }
    0
}

fn parse_human_byte_size(text: &str) -> Option<u64> {
    let mut parts = text.split_whitespace();
    let num_str = parts.next()?;
    let unit = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let val: f64 = num_str.parse().ok()?;
    if !val.is_finite() || val < 0.0 {
        return None;
    }
    let mult: f64 = match unit.to_ascii_uppercase().as_str() {
        "B" | "BYTE" | "BYTES" => 1.0,
        "KB" | "KIB" => 1024.0,
        "MB" | "MIB" => 1024.0 * 1024.0,
        "GB" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((val * mult).round() as u64)
}

fn extract_xml_tag_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let start = xml.find(&open_prefix)?;
    let after_open = &xml[start + open_prefix.len()..];
    let gt = after_open.find('>')?;
    let content_start = &after_open[gt + 1..];
    let end = content_start.find(&close_tag)?;
    Some(&content_start[..end])
}

fn xml_unescape(raw: &str) -> String {
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn atom_html_to_markdown(html: &str) -> String {
    let mut s = html
        .replace("\r\n", "\n")
        .replace("<h1>", "\n# ")
        .replace("<h2>", "\n## ")
        .replace("<h3>", "\n### ")
        .replace("<h4>", "\n#### ")
        .replace("</h1>", "\n")
        .replace("</h2>", "\n")
        .replace("</h3>", "\n")
        .replace("</h4>", "\n")
        .replace("<li>", "\n- ")
        .replace("</li>", "")
        .replace("<ul>", "\n")
        .replace("</ul>", "\n")
        .replace("<ol>", "\n")
        .replace("</ol>", "\n")
        .replace("<p>", "\n")
        .replace("</p>", "\n")
        .replace("<br>", "\n")
        .replace("<br/>", "\n")
        .replace("<br />", "\n")
        .replace("<strong>", "**")
        .replace("</strong>", "**")
        .replace("<b>", "**")
        .replace("</b>", "**")
        .replace("<code>", "`")
        .replace("</code>", "`");

    // Strip any remaining HTML tags
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    s = xml_unescape(&out);

    let mut clean_lines = Vec::new();
    let mut prev_blank = true;
    for line in s.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if !prev_blank {
                clean_lines.push(String::new());
                prev_blank = true;
            }
        } else {
            clean_lines.push(trimmed.to_string());
            prev_blank = false;
        }
    }
    clean_lines.join("\n").trim().to_string()
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn find_gh_binary() -> Option<PathBuf> {
    let home = user_home_dir();
    let mut candidates = Vec::new();

    #[cfg(windows)]
    {
        for key in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(base) = std::env::var_os(key) {
                candidates.push(PathBuf::from(base).join("GitHub CLI").join("gh.exe"));
            }
        }
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let l = PathBuf::from(local);
            candidates.push(l.join("Programs").join("GitHub CLI").join("gh.exe"));
            candidates.push(l.join("Microsoft").join("WinGet").join("Links").join("gh.exe"));
        }
        if let Some(ref h) = home {
            candidates.push(h.join("scoop").join("shims").join("gh.exe"));
        }
        if let Some(pd) = std::env::var_os("ProgramData") {
            candidates.push(PathBuf::from(pd).join("chocolatey").join("bin").join("gh.exe"));
        }
    }

    #[cfg(not(windows))]
    {
        candidates.push(PathBuf::from("/opt/homebrew/bin/gh"));
        candidates.push(PathBuf::from("/usr/local/bin/gh"));
        candidates.push(PathBuf::from("/usr/bin/gh"));
        if let Some(ref h) = home {
            candidates.push(h.join(".local/bin/gh"));
        }
    }

    for c in candidates {
        if c.is_file() {
            return Some(c);
        }
    }

    let bin_name = if cfg!(windows) { "gh.exe" } else { "gh" };
    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            let cand = dir.join(bin_name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

async fn query_gh_cli_token(gh_bin: &Path) -> Option<String> {
    let mut cmd = TokioCommand::new(gh_bin);
    cmd.args(["auth", "token", "--hostname", "github.com"])
        .env("NO_COLOR", "1")
        .env("GH_PROMPT_DISABLED", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000);
    }

    let out = tokio::time::timeout(Duration::from_millis(2500), cmd.output())
        .await
        .ok()?
        .ok()?;
    if out.status.success() {
        let tok = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !tok.is_empty() {
            return Some(tok);
        }
    }

    //macOS以root身份运行LaunchDaemon时，切回当前桌面登录用户的Keychain上下文读取gh登录态
    #[cfg(target_os = "macos")]
    if unsafe { libc::geteuid() } == 0 {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = fs::metadata("/dev/console") {
            let uid = meta.uid();
            if uid > 0 {
                let mut asuser = TokioCommand::new("/bin/launchctl");
                asuser
                    .args([
                        "asuser",
                        &uid.to_string(),
                        "/usr/bin/sudo",
                        "-u",
                        &format!("#{uid}"),
                        "-H",
                    ])
                    .arg(gh_bin)
                    .args(["auth", "token", "--hostname", "github.com"])
                    .env("NO_COLOR", "1")
                    .env("GH_PROMPT_DISABLED", "1")
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null());
                if let Ok(Ok(u_out)) =
                    tokio::time::timeout(Duration::from_millis(2500), asuser.output()).await
                    && u_out.status.success()
                {
                    let tok = String::from_utf8_lossy(&u_out.stdout).trim().to_string();
                    if !tok.is_empty() {
                        return Some(tok);
                    }
                }
            }
        }
    }

    None
}

fn read_gh_hosts_yml_token() -> Option<String> {
    let home = user_home_dir();
    let mut candidates = Vec::new();
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            candidates.push(PathBuf::from(appdata).join("GitHub CLI").join("hosts.yml"));
        }
        if let Some(ref h) = home {
            candidates.push(
                h.join("AppData")
                    .join("Roaming")
                    .join("GitHub CLI")
                    .join("hosts.yml"),
            );
        }
    }
    if let Some(ref h) = home {
        candidates.push(h.join(".config").join("gh").join("hosts.yml"));
    }

    for path in candidates {
        if let Ok(content) = fs::read_to_string(&path) {
            for line in content.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("oauth_token:") {
                    let tok = rest.trim().trim_matches('"').trim_matches('\'');
                    if !tok.is_empty() {
                        return Some(tok.to_string());
                    }
                }
            }
        }
    }
    None
}

fn parse_gh_device_flow_line(raw: &str) -> (Option<String>, Option<String>) {
    let clean = strip_ansi_codes(raw);
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return (None, None);
    }

    let mut found_code = None;
    for word in trimmed.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
        let bytes = word.as_bytes();
        if bytes.len() == 9
            && bytes[4] == b'-'
            && bytes[..4]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            && bytes[5..]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            found_code = Some(word.to_string());
            break;
        }
    }

    let mut found_url = None;
    if let Some(idx) = trimmed.find("https://") {
        let rest = &trimmed[idx..];
        let end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, ')' | '"' | '\''))
            .unwrap_or(rest.len());
        let url_cand = rest[..end].trim_end_matches(['.', ',', ';']);
        if url_cand.contains("/login/device") || url_cand.contains("/login/oauth") {
            found_url = Some(url_cand.to_string());
        }
    }

    (found_code, found_url)
}

fn strip_ansi_codes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            let _ = chars.next();
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn current_hms_and_unix() -> (String, u64) {
    let secs = unix_now_secs();
    // Format HH:MM:SS in local time on Unix/Windows, falling back cleanly
    let hms = format_unix_hms_local(secs);
    (hms, secs)
}

fn format_unix_hms_local(unix_secs: u64) -> String {
    #[cfg(unix)]
    unsafe {
        let t = unix_secs as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        if !libc::localtime_r(&raw const t, &raw mut tm).is_null() {
            return format!(
                "{:02}:{:02}:{:02}",
                tm.tm_hour, tm.tm_min, tm.tm_sec
            );
        }
    }
    let rem = unix_secs % 86400;
    format!(
        "{:02}:{:02}:{:02}",
        (rem / 3600 + 8) % 24,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn format_iso_timestamp(iso: &str) -> String {
    // Converts "2026-12-28T11:25:10Z" -> "2026-12-28 11:25"
    let trimmed = iso.trim();
    if trimmed.len() >= 16 && trimmed.as_bytes()[10] == b'T' {
        format!("{} {}", &trimmed[..10], &trimmed[11..16])
    } else {
        trimmed.to_string()
    }
}

// ---------------- Archive Extraction & Platform Installers ----------------

pub fn extract_archive(archive_path: &Path, dest_dir: &Path) -> Result<()> {
    let lower = archive_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    if lower.ends_with(".zip") {
        #[cfg(target_os = "macos")]
        {
            let out = std::process::Command::new("/usr/bin/ditto")
                .args(["-x", "-k"])
                .arg(archive_path)
                .arg(dest_dir)
                .output()
                .context("调用 ditto 解压 zip 失败")?;
            if out.status.success() {
                return Ok(());
            }
        }
        return extract_zip_pure_rust(archive_path, dest_dir);
    }

    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        let tar_bin = if cfg!(target_os = "macos") {
            "/usr/bin/tar"
        } else if cfg!(windows) {
            r"C:\Windows\System32\tar.exe"
        } else {
            "tar"
        };
        let out = std::process::Command::new(tar_bin)
            .arg("-xzf")
            .arg(archive_path)
            .arg("-C")
            .arg(dest_dir)
            .output()
            .with_context(|| format!("调用 {tar_bin} 解压更新包失败"))?;
        if !out.status.success() {
            bail!(
                "解压 tar.gz 失败: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        return Ok(());
    }

    bail!("不支持的更新包格式: {}", archive_path.display())
}

/// Pure-Rust ZIP extractor using `flate2` + `crc32fast` (supports Stored & Deflate entries,
/// validates CRC32, and enforces strict path-traversal protection).
pub fn extract_zip_pure_rust(zip_path: &Path, dest_dir: &Path) -> Result<()> {
    let data = fs::read(zip_path)
        .with_context(|| format!("读取 ZIP 文件 {} 失败", zip_path.display()))?;
    if data.len() < 22 {
        bail!("ZIP 文件过小或已损坏");
    }

    // Locate End of Central Directory (EOCD) signature 0x06054b50 from tail
    let min_eocd_pos = data.len().saturating_sub(65557);
    let mut eocd_offset = None;
    for pos in (min_eocd_pos..=data.len() - 22).rev() {
        if data[pos..pos + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd_offset = Some(pos);
            break;
        }
    }
    let eocd = eocd_offset.ok_or_else(|| anyhow!("无效的 ZIP 归档：未找到中央目录结尾"))?;
    let total_entries = u16::from_le_bytes([data[eocd + 10], data[eocd + 11]]) as usize;
    let cd_offset = u32::from_le_bytes([
        data[eocd + 16],
        data[eocd + 17],
        data[eocd + 18],
        data[eocd + 19],
    ]) as usize;

    let mut cursor = cd_offset;
    for _ in 0..total_entries {
        if cursor + 46 > data.len() || data[cursor..cursor + 4] != [0x50, 0x4b, 0x01, 0x02] {
            bail!("ZIP 中央目录条目损坏");
        }
        let method = u16::from_le_bytes([data[cursor + 10], data[cursor + 11]]);
        let expected_crc = u32::from_le_bytes([
            data[cursor + 16],
            data[cursor + 17],
            data[cursor + 18],
            data[cursor + 19],
        ]);
        let comp_size = u32::from_le_bytes([
            data[cursor + 20],
            data[cursor + 21],
            data[cursor + 22],
            data[cursor + 23],
        ]) as usize;
        let uncomp_size = u32::from_le_bytes([
            data[cursor + 24],
            data[cursor + 25],
            data[cursor + 26],
            data[cursor + 27],
        ]) as usize;
        let name_len = u16::from_le_bytes([data[cursor + 28], data[cursor + 29]]) as usize;
        let extra_len = u16::from_le_bytes([data[cursor + 30], data[cursor + 31]]) as usize;
        let comment_len = u16::from_le_bytes([data[cursor + 32], data[cursor + 33]]) as usize;
        let local_hdr_off = u32::from_le_bytes([
            data[cursor + 42],
            data[cursor + 43],
            data[cursor + 44],
            data[cursor + 45],
        ]) as usize;

        if cursor + 46 + name_len > data.len() {
            bail!("ZIP 文件名越界");
        }
        let raw_name = String::from_utf8_lossy(&data[cursor + 46..cursor + 46 + name_len]);
        cursor += 46 + name_len + extra_len + comment_len;

        let is_dir = raw_name.ends_with('/') || raw_name.ends_with('\\');
        let Some(safe_rel) = sanitize_relative_archive_path(&raw_name) else {
            continue;
        };
        let out_path = dest_dir.join(safe_rel);
        if is_dir {
            fs::create_dir_all(&out_path)?;
            continue;
        }

        if local_hdr_off + 30 > data.len()
            || data[local_hdr_off..local_hdr_off + 4] != [0x50, 0x4b, 0x03, 0x04]
        {
            bail!("ZIP 本地文件头损坏");
        }
        let l_name_len =
            u16::from_le_bytes([data[local_hdr_off + 26], data[local_hdr_off + 27]]) as usize;
        let l_extra_len =
            u16::from_le_bytes([data[local_hdr_off + 28], data[local_hdr_off + 29]]) as usize;
        let payload_start = local_hdr_off + 30 + l_name_len + l_extra_len;
        let payload_end = payload_start.saturating_add(comp_size);
        if payload_end > data.len() {
            bail!("ZIP 数据块越界");
        }
        let slice = &data[payload_start..payload_end];

        let decoded = match method {
            0 => slice.to_vec(),
            8 => {
                let mut decoder = flate2::read::DeflateDecoder::new(slice);
                let mut buf = Vec::with_capacity(uncomp_size.min(128 * 1024 * 1024));
                decoder
                    .by_ref()
                    .take(256 * 1024 * 1024)
                    .read_to_end(&mut buf)
                    .context("解压 Deflate 数据流失败")?;
                buf
            }
            other => bail!("不支持的 ZIP 压缩算法 ({other})"),
        };

        let mut crc = crc32fast::Hasher::new();
        crc.update(&decoded);
        if crc.finalize() != expected_crc {
            bail!("ZIP 条目 {raw_name} CRC32 校验失败");
        }

        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&out_path, &decoded)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(0o755));
        }
    }
    Ok(())
}

fn sanitize_relative_archive_path(raw: &str) -> Option<PathBuf> {
    let normalized = raw.replace('\\', "/");
    let mut clean = PathBuf::new();
    for seg in normalized.split('/') {
        let s = seg.trim();
        if s.is_empty() || s == "." {
            continue;
        }
        if s == ".." || s.contains(':') {
            return None;
        }
        clean.push(s);
    }
    if clean.as_os_str().is_empty() {
        None
    } else {
        Some(clean)
    }
}

#[cfg(target_os = "macos")]
fn locate_macos_app_bundle(extract_dir: &Path) -> Option<PathBuf> {
    let direct = extract_dir.join("Xlink.app");
    if direct.is_dir() {
        return Some(direct);
    }
    if let Ok(entries) = fs::read_dir(extract_dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                if p.extension().and_then(|s| s.to_str()) == Some("app") {
                    return Some(p);
                }
                let nested = p.join("Xlink.app");
                if nested.is_dir() {
                    return Some(nested);
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn resolve_macos_target_app_path(override_path: Option<&Path>) -> PathBuf {
    if let Some(p) = override_path {
        return p.to_path_buf();
    }
    if let Ok(exe) = std::env::current_exe() {
        let resolved = fs::canonicalize(&exe).unwrap_or(exe);
        let s = resolved.to_string_lossy();
        if let Some(idx) = s.find(".app/Contents/MacOS/") {
            let bundle = PathBuf::from(&s[..idx + 4]);
            if !s.contains("/target/") && !s.starts_with("/tmp/") && !s.starts_with("/private/tmp/")
            {
                return bundle;
            }
        }
    }
    let sys_apps = PathBuf::from("/Applications/Xlink.app");
    if sys_apps.exists() || is_dir_writable(Path::new("/Applications")) {
        return sys_apps;
    }
    if let Some(home) = user_home_dir() {
        return home.join("Applications/Xlink.app");
    }
    sys_apps
}

#[cfg(target_os = "macos")]
fn is_dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".xlink-write-probe-{}", std::process::id()));
    if fs::File::create(&probe).is_ok() {
        let _ = fs::remove_file(&probe);
        true
    } else {
        false
    }
}

#[cfg(target_os = "macos")]
fn spawn_macos_restart_sequence(
    target_app: PathBuf,
    shutdown_hook: Option<Arc<dyn Fn() + Send + Sync>>,
) {
    let is_gui_proc = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .is_some_and(|n| n.contains("gui"));
    let gui_was_open = is_gui_proc
        || std::process::Command::new("/usr/bin/pgrep")
            .args(["-x", "xlink-gui"])
            .status()
            .is_ok_and(|s| s.success());

    let uid = unsafe { libc::geteuid() };
    let app_escaped = target_app.display().to_string().replace('\'', "'\\''");
    let reopen_clause = if gui_was_open {
        format!(
            "/usr/bin/killall xlink-gui >/dev/null 2>&1 || true; sleep 0.3; /usr/bin/open -a '{app_escaped}' >/dev/null 2>&1 || true;"
        )
    } else {
        String::new()
    };

    let script = format!(
        "sleep 0.5; \
         if [ \"{uid}\" = \"0\" ] && /bin/launchctl print system/com.xlink.daemon >/dev/null 2>&1; then \
           /bin/launchctl kickstart -k system/com.xlink.daemon >/dev/null 2>&1 || true; \
         elif /bin/launchctl print gui/{uid}/com.xlink.daemon >/dev/null 2>&1; then \
           /bin/launchctl kickstart -k gui/{uid}/com.xlink.daemon >/dev/null 2>&1 || true; \
         fi; \
         {reopen_clause}"
    );

    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(400));
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args(["-c", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            use std::os::unix::process::CommandExt;
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let _ = cmd.spawn();
        std::thread::sleep(Duration::from_millis(150));
        if let Some(h) = shutdown_hook {
            h();
        }
        std::thread::sleep(Duration::from_millis(120));
        std::process::exit(0);
    });
}

#[cfg(not(target_os = "macos"))]
fn locate_flat_binaries_dir(extract_dir: &Path, required_bin: &str) -> Option<PathBuf> {
    if extract_dir.join(required_bin).is_file() {
        return Some(extract_dir.to_path_buf());
    }
    if let Ok(entries) = fs::read_dir(extract_dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() && p.join(required_bin).is_file() {
                return Some(p);
            }
        }
    }
    None
}

///剥离Windows std::fs::canonicalize产生的\\?\扩展设备路径前缀，避免Win32 Shell与进度提示出现非法前缀
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn strip_windows_verbatim_prefix(raw: &str) -> String {
    if raw.len() >= 8 && raw[..8].eq_ignore_ascii_case(r"\\?\UNC\") {
        format!(r"\\{}", &raw[8..])
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.to_string()
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn ps_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

///生成零cmd转义、零黑框且精确等待旧进程释放端口的Windows PowerShell重启脚本
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn build_windows_restart_powershell_script(
    old_pid: u32,
    install_dir_str: &str,
    target_exe_str: &str,
    gui_exe_str: &str,
    args: &[String],
    has_elevated_task: bool,
    is_daemon_proc: bool,
) -> String {
    let clean_dir = strip_windows_verbatim_prefix(install_dir_str);
    let clean_target = strip_windows_verbatim_prefix(target_exe_str);
    let clean_gui = strip_windows_verbatim_prefix(gui_exe_str);

    let q_dir = ps_single_quote(&clean_dir);
    let q_target = ps_single_quote(&clean_target);
    let q_gui = ps_single_quote(&clean_gui);

    let args_clause = if args.is_empty() {
        String::new()
    } else {
        let joined = args
            .iter()
            .map(|a| ps_single_quote(a))
            .collect::<Vec<_>>()
            .join(", ");
        format!(" -ArgumentList @({joined})")
    };

    let mut lines = vec![
        "$ErrorActionPreference = 'SilentlyContinue'".to_string(),
        format!("$dir = {q_dir}"),
        format!("$target = {q_target}"),
        format!("$gui = {q_gui}"),
        format!("Wait-Process -Id {old_pid} -Timeout 8 -ErrorAction SilentlyContinue"),
        "Start-Sleep -Milliseconds 180".to_string(),
        "Get-ChildItem -LiteralPath $dir -Filter '*.old*' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue".to_string(),
    ];

    if has_elevated_task {
        if is_daemon_proc {
            lines.push(format!(
                "Get-Process -Name 'xlink-gui' -ErrorAction SilentlyContinue | Where-Object {{ $_.Id -ne {old_pid} }} | Stop-Process -Force -ErrorAction SilentlyContinue"
            ));
            lines.push("& schtasks.exe /End /TN 'XlinkDaemon' | Out-Null".to_string());
            lines.push("& schtasks.exe /Run /TN 'XlinkDaemon' | Out-Null".to_string());
            lines.push("Start-Sleep -Milliseconds 350".to_string());
            lines.push("Start-Process -FilePath $gui -WorkingDirectory $dir".to_string());
        } else {
            lines.push("& schtasks.exe /End /TN 'XlinkDaemon' | Out-Null".to_string());
            lines.push("& schtasks.exe /Run /TN 'XlinkDaemon' | Out-Null".to_string());
            lines.push("Start-Sleep -Milliseconds 350".to_string());
            lines.push(format!(
                "Start-Process -FilePath $target -WorkingDirectory $dir{args_clause}"
            ));
        }
    } else {
        lines.push(format!(
            "Start-Process -FilePath $target -WorkingDirectory $dir{args_clause}"
        ));
    }

    lines.join("; ")
}

///将PowerShell脚本编码为-EncodedCommand所需的UTF-16LE Base64字符串，彻底消除命令行引号与中文编码问题
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn encode_powershell_utf16le_base64(script: &str) -> String {
    let mut utf16le = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        utf16le.extend_from_slice(&unit.to_le_bytes());
    }
    data_encoding::BASE64.encode(&utf16le)
}

#[cfg(not(target_os = "macos"))]
fn resolve_binary_install_dir(override_path: Option<&Path>) -> PathBuf {
    if let Some(p) = override_path {
        return PathBuf::from(strip_windows_verbatim_prefix(&p.to_string_lossy()));
    }
    if let Ok(exe) = std::env::current_exe() {
        let resolved = fs::canonicalize(&exe).unwrap_or(exe);
        if let Some(dir) = resolved.parent() {
            return PathBuf::from(strip_windows_verbatim_prefix(&dir.to_string_lossy()));
        }
    }
    PathBuf::from(".")
}

#[cfg(windows)]
fn copy_file_atomic_windows(src: &Path, dst: &Path) -> Result<()> {
    let parent = dst
        .parent()
        .ok_or_else(|| anyhow!("无效的目标路径 {}", dst.display()))?;
    fs::create_dir_all(parent)?;

    let stage_dir = parent.join("_update_stage");
    fs::create_dir_all(&stage_dir)?;
    let file_name = dst
        .file_name()
        .ok_or_else(|| anyhow!("缺少文件名 {}", dst.display()))?;
    let staged_path = stage_dir.join(file_name);

    fs::copy(src, &staged_path)?;
    // Allow AV minifilter real-time scan to settle before renaming active binary
    std::thread::sleep(Duration::from_millis(120));
    let ok_staged = fs::metadata(&staged_path).is_ok_and(|m| m.len() > 0);
    if !ok_staged {
        let _ = fs::remove_dir_all(&stage_dir);
        bail!("更新文件落地时被本机安全软件拦截删除，请将安装目录加入安全软件信任区后重试");
    }

    let mut old_backup = PathBuf::from(format!("{}.old", dst.display()));
    let had_existing = dst.exists();
    if had_existing {
        let _ = fs::remove_file(&old_backup);
        if fs::rename(dst, &old_backup).is_err() {
            old_backup = PathBuf::from(format!("{}.old.{}", dst.display(), unix_now_secs()));
            fs::rename(dst, &old_backup)?;
        }
    }

    if let Err(e) = fs::rename(&staged_path, dst) {
        if had_existing {
            let _ = fs::rename(&old_backup, dst);
        }
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(e.into());
    }

    if !fs::metadata(dst).is_ok_and(|m| m.len() > 0) {
        if had_existing {
            let _ = fs::rename(&old_backup, dst);
        }
        let _ = fs::remove_dir_all(&stage_dir);
        bail!("替换更新文件后被安全软件拦截移除，已自动回滚原程序");
    }

    let _ = fs::remove_file(&old_backup);
    let _ = fs::remove_dir_all(&stage_dir);
    Ok(())
}

#[cfg(windows)]
fn spawn_windows_restart_sequence(
    install_dir: &Path,
    shutdown_hook: Option<Arc<dyn Fn() + Send + Sync>>,
) {
    use std::os::windows::process::CommandExt;

    let clean_install_dir = PathBuf::from(strip_windows_verbatim_prefix(
        &install_dir.to_string_lossy(),
    ));
    let current_exe =
        std::env::current_exe().unwrap_or_else(|_| clean_install_dir.join("xlink-gui.exe"));
    let exe_name = current_exe
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "xlink-gui.exe".to_string());
    let target_exe = clean_install_dir.join(&exe_name);
    let gui_exe = clean_install_dir.join("xlink-gui.exe");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let is_daemon_proc =
        args.iter().any(|a| a == "--daemon") || exe_name.eq_ignore_ascii_case("xlink.exe");
    let has_elevated_task = std::process::Command::new("schtasks.exe")
        .args(["/Query", "/TN", "XlinkDaemon"])
        .creation_flags(0x0800_0000)
        .output()
        .is_ok_and(|o| o.status.success());
    let old_pid = std::process::id();

    let ps_script = build_windows_restart_powershell_script(
        old_pid,
        &clean_install_dir.to_string_lossy(),
        &target_exe.to_string_lossy(),
        &gui_exe.to_string_lossy(),
        &args,
        has_elevated_task,
        is_daemon_proc,
    );
    let encoded_cmd = encode_powershell_utf16le_base64(&ps_script);

    let ps_bin = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .map(|root| root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("powershell.exe"));

    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        if let Some(h) = shutdown_hook {
            h();
        }
        let spawned = std::process::Command::new(&ps_bin)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-WindowStyle",
                "Hidden",
                "-EncodedCommand",
                &encoded_cmd,
            ])
            .creation_flags(0x0800_0000)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();

        if spawned.is_err() {
            //精简系统缺失PowerShell时，直接通过Win32 CreateProcessW原生重拉起目标程序(零cmd.exe与start转义)
            let _ = std::process::Command::new(&target_exe)
                .args(&args)
                .current_dir(&clean_install_dir)
                .creation_flags(0x0000_0008)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }

        std::thread::sleep(Duration::from_millis(120));
        std::process::exit(0);
    });
}

#[cfg(all(unix, not(target_os = "macos")))]
fn spawn_linux_restart_sequence(shutdown_hook: Option<Arc<dyn Fn() + Send + Sync>>) {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("xlink-gui"));
    let args: Vec<String> = std::env::args().skip(1).collect();

    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(350));
        if let Some(h) = shutdown_hook {
            h();
        }
        let _ = std::process::Command::new(exe)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        std::thread::sleep(Duration::from_millis(120));
        std::process::exit(0);
    });
}

fn cleanup_stale_old_binaries() -> Result<()> {
    let Ok(exe) = std::env::current_exe() else {
        return Ok(());
    };
    let Some(dir) = exe.parent() else {
        return Ok(());
    };
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.contains(".exe.old")
                || name.contains(".dll.old")
                || name.ends_with(".update-stage")
            {
                let _ = fs::remove_file(e.path());
            } else if name == "_update_stage" {
                let _ = fs::remove_dir_all(e.path());
            }
        }
    }
    Ok(())
}

// ---------------- Unit & Local Mock Pipeline Tests ----------------

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    fn build_uncompressed_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();

        for &(name, content) in entries {
            let local_offset = out.len() as u32;
            let name_bytes = name.as_bytes();
            let mut crc_hasher = crc32fast::Hasher::new();
            crc_hasher.update(content);
            let crc = crc_hasher.finalize();
            let size = content.len() as u32;

            // Local file header
            out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // method 0 (stored)
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(content);

            // Central directory header
            cd.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&size.to_le_bytes());
            cd.extend_from_slice(&size.to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&local_offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }

        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);

        // EOCD
        out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn semver_asset_matching_and_sha256_parsing() {
        assert_eq!(parse_strict_semver("v0.1.2"), Some([0, 1, 2]));
        assert_eq!(parse_strict_semver("1.10.3"), Some([1, 10, 3]));
        assert_eq!(parse_strict_semver("v0.1.2-rc1"), None);
        assert_eq!(
            compare_semver([0, 1, 2], [0, 1, 0]),
            Ordering::Greater
        );

        let assets = vec![
            GhReleaseAsset {
                id: 1,
                name: "xlink-macos-arm64.tar.gz".into(),
                url: "https://api.github.com/assets/1".into(),
                browser_download_url: String::new(),
                size: 100,
                digest: Some("sha256:6bd1332b333279b4e13299b7f1ead5d13e5f16319b8540451caa04f84feafab3".into()),
            },
            GhReleaseAsset {
                id: 2,
                name: "xlink-windows-x64-portable.zip".into(),
                url: "https://api.github.com/assets/2".into(),
                browser_download_url: String::new(),
                size: 200,
                digest: None,
            },
            GhReleaseAsset {
                id: 20,
                name: "Xlink_0.1.10_x64-setup.exe".into(),
                url: "https://api.github.com/assets/20".into(),
                browser_download_url: String::new(),
                size: 210,
                digest: None,
            },
            GhReleaseAsset {
                id: 21,
                name: "Xlink_0.1.10_x64_en-US.msi".into(),
                url: "https://api.github.com/assets/21".into(),
                browser_download_url: String::new(),
                size: 220,
                digest: None,
            },
            GhReleaseAsset {
                id: 3,
                name: "SHA256SUMS.txt".into(),
                url: "https://api.github.com/assets/3".into(),
                browser_download_url: String::new(),
                size: 64,
                digest: None,
            },
        ];

        let (mac_a, sums) = select_matching_archive_for_os(&assets, "macos", "aarch64").unwrap();
        assert_eq!(mac_a.name, "xlink-macos-arm64.tar.gz");
        assert!(sums.is_some());

        let (win_a, _) = select_matching_archive_for_os(&assets, "windows", "x86_64").unwrap();
        assert_eq!(win_a.name, "xlink-windows-x64-portable.zip");

        let sha = parse_expected_sha256(None, &mac_a.name, mac_a.digest.as_deref()).unwrap();
        assert_eq!(
            sha,
            "6bd1332b333279b4e13299b7f1ead5d13e5f16319b8540451caa04f84feafab3"
        );

        let sums_txt = "3898d2acdca5ef2c52f9d235345e8b948a114feb691262266e3f206a0c19771e  xlink-windows-x64-portable.zip\n";
        let sha_win = parse_expected_sha256(Some(sums_txt), &win_a.name, None).unwrap();
        assert_eq!(
            sha_win,
            "3898d2acdca5ef2c52f9d235345e8b948a114feb691262266e3f206a0c19771e"
        );

        let (code, url) = parse_gh_device_flow_line(
            "! First copy your one-time code: AB12-CD34 and open https://github.com/login/device",
        );
        assert_eq!(code.as_deref(), Some("AB12-CD34"));
        assert_eq!(url.as_deref(), Some("https://github.com/login/device"));
    }

    #[test]
    fn pure_rust_zip_extracts_and_blocks_traversal() {
        let zip_bytes = build_uncompressed_zip(&[
            ("xlink-gui.exe", b"gui-binary-v2"),
            ("xlink.exe", b"cli-binary-v2"),
            ("../evil.txt", b"blocked"),
        ]);
        let tmp = std::env::temp_dir().join(format!("xlink-zip-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let zip_file = tmp.join("test.zip");
        fs::write(&zip_file, &zip_bytes).unwrap();

        let out_dir = tmp.join("out");
        extract_zip_pure_rust(&zip_file, &out_dir).unwrap();
        assert_eq!(fs::read(out_dir.join("xlink.exe")).unwrap(), b"cli-binary-v2");
        assert_eq!(fs::read(out_dir.join("xlink-gui.exe")).unwrap(), b"gui-binary-v2");
        assert!(!tmp.join("evil.txt").exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn end_to_end_check_verify_and_atomic_flat_binary_swap() {
        let tmp = std::env::temp_dir().join(format!("xlink-e2e-flat-upd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let install_dir = tmp.join("install");
        fs::create_dir_all(&install_dir).unwrap();

        let (archive_name, entries): (&str, Vec<(&str, &[u8])>) = if cfg!(windows) {
            fs::write(install_dir.join("xlink.exe"), b"old-v0.1.0-cli").unwrap();
            fs::write(install_dir.join("xlink-gui.exe"), b"old-v0.1.0-gui").unwrap();
            fs::write(install_dir.join("wintun.dll"), b"old-wintun-dll").unwrap();
            (
                "xlink-windows-x64-portable.zip",
                vec![
                    ("xlink.exe", b"new-v0.1.10-cli"),
                    ("xlink-gui.exe", b"new-v0.1.10-gui"),
                    ("wintun.dll", b"new-wintun-dll"),
                ],
            )
        } else {
            fs::write(install_dir.join("xlink"), b"old-v0.1.0-cli").unwrap();
            fs::write(install_dir.join("xlink-gui"), b"old-v0.1.0-gui").unwrap();
            (
                "xlink-linux-x64.zip",
                vec![
                    ("xlink", b"new-v0.1.10-cli"),
                    ("xlink-gui", b"new-v0.1.10-gui"),
                ],
            )
        };

        let zip_bytes = build_uncompressed_zip(&entries);
        let sha_hex = data_encoding::HEXLOWER.encode(&Sha256::digest(&zip_bytes));
        let sums_body = format!("{sha_hex}  {archive_name}\n");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let zip_arc = Arc::new(zip_bytes);
        let sums_arc = Arc::new(sums_body);
        let sha_clone = sha_hex.clone();
        let archive_owned = archive_name.to_string();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let z = zip_arc.clone();
                let s = sums_arc.clone();
                let sh = sha_clone.clone();
                let aname = archive_owned.clone();
                tokio::spawn(async move {
                    let mut req_buf = vec![0u8; 4096];
                    let n = sock.read(&mut req_buf).await.unwrap_or(0);
                    let req_line = String::from_utf8_lossy(&req_buf[..n]);
                    if req_line.starts_with("GET /repos/Xy718/xlink/releases") {
                        let json = serde_json::json!([
                            {
                                "tag_name": "v0.1.10",
                                "name": "Xlink v0.1.10",
                                "body": "- 支持Windows安装器与在线热更新",
                                "draft": false,
                                "prerelease": false,
                                "published_at": "2026-12-30T18:30:00Z",
                                "html_url": "https://github.com/Xy718/xlink/releases/tag/v0.1.10",
                                "assets": [
                                    {
                                        "id": 300,
                                        "name": "Xlink_0.1.10_x64-setup.exe",
                                        "url": format!("http://{srv_addr}/assets/300"),
                                        "browser_download_url": "",
                                        "size": 128
                                    },
                                    {
                                        "id": 301,
                                        "name": aname,
                                        "url": format!("http://{srv_addr}/assets/301"),
                                        "browser_download_url": "",
                                        "size": z.len(),
                                        "digest": format!("sha256:{sh}")
                                    },
                                    {
                                        "id": 302,
                                        "name": "SHA256SUMS.txt",
                                        "url": format!("http://{srv_addr}/assets/302"),
                                        "browser_download_url": "",
                                        "size": s.len()
                                    }
                                ]
                            }
                        ])
                        .to_string();
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            json.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(json.as_bytes()).await;
                    } else if req_line.starts_with("GET /assets/302") {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            s.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(s.as_bytes()).await;
                    } else if req_line.starts_with("GET /assets/301") {
                        let hdr = format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://{srv_addr}/cdn/{aname}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                    } else if req_line.starts_with("GET /cdn/") {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            z.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(&z).await;
                    }
                });
            }
        });

        let mut ucfg = UpdateSection::default();
        ucfg.github_token = Some("mock-pat-token".to_string());
        let updater = XlinkUpdater::new(ucfg);
        updater.configure_for_test(format!("http://{srv_addr}"), install_dir.clone(), "0.1.0");

        let checked = updater.check_for_updates().await.unwrap();
        assert!(checked.has_update);
        assert_eq!(checked.latest_version, "0.1.10");

        let done = updater.start_apply_update(None).await.unwrap();
        assert_eq!(done.phase, "done");
        assert_eq!(done.progress_pct, 100);

        if cfg!(windows) {
            assert_eq!(fs::read(install_dir.join("xlink.exe")).unwrap(), b"new-v0.1.10-cli");
            assert_eq!(fs::read(install_dir.join("xlink-gui.exe")).unwrap(), b"new-v0.1.10-gui");
            assert_eq!(fs::read(install_dir.join("wintun.dll")).unwrap(), b"new-wintun-dll");
        } else {
            assert_eq!(fs::read(install_dir.join("xlink")).unwrap(), b"new-v0.1.10-cli");
            assert_eq!(fs::read(install_dir.join("xlink-gui")).unwrap(), b"new-v0.1.10-gui");
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn end_to_end_check_verify_and_atomic_macos_bundle_swap() {
        let tmp = std::env::temp_dir().join(format!("xlink-e2e-upd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        // Prepare an existing v0.1.0 Xlink.app target
        let target_app = tmp.join("Xlink.app");
        fs::create_dir_all(target_app.join("Contents/MacOS")).unwrap();
        fs::write(target_app.join("Contents/MacOS/xlink"), b"old-v0.1.0-cli").unwrap();
        fs::write(target_app.join("Contents/MacOS/xlink-gui"), b"old-v0.1.0-gui").unwrap();

        // Build a valid v0.1.2 zip archive containing Xlink.app
        let zip_bytes = build_uncompressed_zip(&[
            ("Xlink.app/Contents/MacOS/xlink", b"new-v0.1.2-cli"),
            ("Xlink.app/Contents/MacOS/xlink-gui", b"new-v0.1.2-gui"),
        ]);
        let sha_hex = data_encoding::HEXLOWER.encode(&Sha256::digest(&zip_bytes));
        let sums_body = format!("{sha_hex}  xlink-macos-arm64.zip\n");

        // Spin up local mock GitHub API + CDN server
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let zip_arc = Arc::new(zip_bytes);
        let sums_arc = Arc::new(sums_body);
        let sha_clone = sha_hex.clone();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let z = zip_arc.clone();
                let s = sums_arc.clone();
                let sh = sha_clone.clone();
                tokio::spawn(async move {
                    let mut req_buf = vec![0u8; 4096];
                    let n = sock.read(&mut req_buf).await.unwrap_or(0);
                    let req_line = String::from_utf8_lossy(&req_buf[..n]);
                    if req_line.starts_with("GET /repos/Xy718/xlink/releases") {
                        let json = serde_json::json!([
                            {
                                "tag_name": "v0.1.2",
                                "name": "Xlink v0.1.2",
                                "body": "- 支持自动在线更新与回滚",
                                "draft": false,
                                "prerelease": false,
                                "published_at": "2026-12-29T07:30:00Z",
                                "html_url": "https://github.com/Xy718/xlink/releases/tag/v0.1.2",
                                "assets": [
                                    {
                                        "id": 101,
                                        "name": "xlink-macos-arm64.zip",
                                        "url": format!("http://{srv_addr}/assets/101"),
                                        "browser_download_url": "",
                                        "size": z.len(),
                                        "digest": format!("sha256:{sh}")
                                    },
                                    {
                                        "id": 102,
                                        "name": "SHA256SUMS.txt",
                                        "url": format!("http://{srv_addr}/assets/102"),
                                        "browser_download_url": "",
                                        "size": s.len()
                                    }
                                ]
                            }
                        ])
                        .to_string();
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            json.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(json.as_bytes()).await;
                    } else if req_line.starts_with("GET /assets/102") {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            s.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(s.as_bytes()).await;
                    } else if req_line.starts_with("GET /assets/101") {
                        // Simulate 302 redirect to ensure redirect follower works
                        let hdr = format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://{srv_addr}/cdn/xlink-macos-arm64.zip\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                    } else if req_line.starts_with("GET /cdn/xlink-macos-arm64.zip") {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            z.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(&z).await;
                    }
                });
            }
        });

        let mut ucfg = UpdateSection::default();
        ucfg.github_token = Some("mock-pat-token".to_string());
        let updater = XlinkUpdater::new(ucfg);
        updater.configure_for_test(format!("http://{srv_addr}"), target_app.clone(), "0.1.0");

        let checked = updater.check_for_updates().await.unwrap();
        assert!(checked.has_update);
        assert_eq!(checked.auth_source, "public");
        assert_eq!(checked.latest_version, "0.1.2");
        assert_eq!(checked.behind_count, 1);

        let done = updater.start_apply_update(None).await.unwrap();
        assert_eq!(done.phase, "done");
        assert_eq!(done.progress_pct, 100);
        assert_eq!(
            fs::read(target_app.join("Contents/MacOS/xlink")).unwrap(),
            b"new-v0.1.2-cli"
        );
        assert_eq!(
            fs::read(target_app.join("Contents/MacOS/xlink-gui")).unwrap(),
            b"new-v0.1.2-gui"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn private_repo_404_falls_back_to_configured_token() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut req_buf = vec![0u8; 4096];
                    let n = sock.read(&mut req_buf).await.unwrap_or(0);
                    let req_txt = String::from_utf8_lossy(&req_buf[..n]).to_ascii_lowercase();
                    if req_txt.contains("authorization: bearer valid-private-pat") {
                        let json = serde_json::json!([
                            {
                                "tag_name": "v0.1.4",
                                "name": "Xlink v0.1.4",
                                "body": "- 私有分支发布",
                                "draft": false,
                                "prerelease": false,
                                "published_at": "2026-12-30T07:10:00Z",
                                "html_url": "https://github.com/acme/xlink-private/releases/tag/v0.1.4",
                                "assets": [
                                    {
                                        "id": 201,
                                        "name": "xlink-macos-arm64.tar.gz",
                                        "url": format!("http://{srv_addr}/assets/201"),
                                        "browser_download_url": "",
                                        "size": 1024,
                                        "digest": "sha256:6bd1332b333279b4e13299b7f1ead5d13e5f16319b8540451caa04f84feafab3"
                                    },
                                    {
                                        "id": 202,
                                        "name": "xlink-windows-x64-portable.zip",
                                        "url": format!("http://{srv_addr}/assets/202"),
                                        "browser_download_url": "",
                                        "size": 1024,
                                        "digest": "sha256:3898d2acdca5ef2c52f9d235345e8b948a114feb691262266e3f206a0c19771e"
                                    },
                                    {
                                        "id": 203,
                                        "name": "xlink-linux-x64.tar.gz",
                                        "url": format!("http://{srv_addr}/assets/203"),
                                        "browser_download_url": "",
                                        "size": 1024,
                                        "digest": "sha256:3898d2acdca5ef2c52f9d235345e8b948a114feb691262266e3f206a0c19771e"
                                    }
                                ]
                            }
                        ])
                        .to_string();
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            json.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(json.as_bytes()).await;
                    } else {
                        let body = r#"{"message":"Not Found"}"#;
                        let hdr = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(body.as_bytes()).await;
                    }
                });
            }
        });

        let tmp = std::env::temp_dir().join(format!("xlink-priv-upd-{}", std::process::id()));
        // Without token: anonymous 404 sets auth_source = "none" and surfaces clear error
        let mut ucfg_no_tok = UpdateSection::default();
        ucfg_no_tok.repo = "acme/xlink-private".to_string();
        let upd_no_tok = XlinkUpdater::new(ucfg_no_tok);
        upd_no_tok.configure_for_test(format!("http://{srv_addr}"), tmp.clone(), "0.1.3");
        let failed = upd_no_tok.check_for_updates().await.unwrap();
        assert_eq!(failed.auth_source, "none");
        assert!(failed.error.contains("404"));

        // With token: anonymous 404 falls back to custom_token and succeeds
        let mut ucfg_tok = UpdateSection::default();
        ucfg_tok.repo = "acme/xlink-private".to_string();
        ucfg_tok.github_token = Some("valid-private-pat".to_string());
        let upd_tok = XlinkUpdater::new(ucfg_tok);
        upd_tok.configure_for_test(format!("http://{srv_addr}"), tmp, "0.1.3");
        let ok = upd_tok.check_for_updates().await.unwrap();
        assert!(ok.error.is_empty());
        assert_eq!(ok.auth_source, "custom_token");
        assert_eq!(ok.latest_version, "0.1.4");
        assert!(ok.has_update);
    }

    #[test]
    fn github_atom_and_expanded_assets_parsers_extract_metadata() {
        let atom = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>tag:github.com,2008:Repository/1/v0.1.4</id>
    <updated>2026-12-30T07:10:34Z</updated>
    <link rel="alternate" type="text/html" href="https://github.com/Xy718/xlink/releases/tag/v0.1.4"/>
    <title>Xlink v0.1.4</title>
    <content type="html">&lt;h3&gt;体验加固&lt;/h3&gt;&lt;ul&gt;&lt;li&gt;&lt;strong&gt;零弹窗&lt;/strong&gt;：支持 &lt;code&gt;--daemon&lt;/code&gt;&lt;/li&gt;&lt;/ul&gt;</content>
  </entry>
</feed>"#;
        let entries = parse_github_releases_atom(atom, "Xy718/xlink");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].tag_name, "v0.1.4");
        let body = entries[0].body.as_deref().unwrap();
        assert!(body.contains("### 体验加固"));
        assert!(body.contains("- **零弹窗**：支持 `--daemon`"));

        let assets_html = r#"
<ul>
  <li class="Box-row">
    <a href="/Xy718/xlink/releases/download/v0.1.4/xlink-macos-arm64.tar.gz"><span>xlink-macos-arm64.tar.gz</span></a>
    <span>sha256:b3a214b3591f7afa53b99c4ec95ed67c9d64db3d7208ac38da776fe07cc8eb36</span>
    <span>21.5 MB</span>
  </li>
  <li class="Box-row">
    <a href="/Xy718/xlink/archive/refs/tags/v0.1.4.zip"><span>Source code</span> (zip)</a>
  </li>
</ul>"#;
        let assets = parse_github_expanded_assets_html(assets_html);
        assert_eq!(assets.len(), 1);
        assert_eq!(assets[0].name, "xlink-macos-arm64.tar.gz");
        assert_eq!(
            assets[0].browser_download_url,
            "https://github.com/Xy718/xlink/releases/download/v0.1.4/xlink-macos-arm64.tar.gz"
        );
        assert_eq!(
            assets[0].digest.as_deref(),
            Some("sha256:b3a214b3591f7afa53b99c4ec95ed67c9d64db3d7208ac38da776fe07cc8eb36")
        );
        assert!(assets[0].size > 20 * 1024 * 1024);
    }

    #[tokio::test]
    async fn parse_windows_and_env_proxy_formats_and_disable_gh_cli_by_default() {
        assert_eq!(
            parse_system_proxy_server_value("127.0.0.1:7897").as_deref(),
            Some("http://127.0.0.1:7897")
        );
        assert_eq!(
            parse_system_proxy_server_value("http://127.0.0.1:7890/").as_deref(),
            Some("http://127.0.0.1:7890")
        );
        assert_eq!(
            parse_system_proxy_server_value(
                "http=127.0.0.1:7890;https=127.0.0.1:7891;socks=127.0.0.1:7892"
            )
            .as_deref(),
            Some("http://127.0.0.1:7891")
        );
        assert_eq!(
            parse_system_proxy_server_value("socks5://127.0.0.1:1080"),
            None
        );

        let noisy_dns_err = "error sending request for url (https://api.github.com/repos/Xy718/xlink/releases): client error (Connect): dns error: error resolving DNS: no calls succeeded: [Resolve failed, IPv4: Request timed out, IPv6: Request timed out]";
        let cleaned = sanitize_update_error(noisy_dns_err);
        assert!(cleaned.contains("无法解析GitHub域名或连接超时"));
        assert!(!cleaned.contains("IPv4: Request timed out"));

        let upd = XlinkUpdater::new(UpdateSection::default());
        let snap = upd.snapshot().await;
        assert!(!snap.gh_installed, "updater must not probe or expose GitHub CLI");
        assert_ne!(snap.auth_source, "gh_cli");
    }

    #[test]
    fn windows_verbatim_prefix_strip_and_powershell_restart_encoding_eliminate_cmd_backslash_bug() {
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\C:\Users\Alice\AppData\Local\Xlink"),
            r"C:\Users\Alice\AppData\Local\Xlink"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\UNC\fileserver\share\Xlink"),
            r"\\fileserver\share\Xlink"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"C:\Users\Alice\AppData\Local\Xlink"),
            r"C:\Users\Alice\AppData\Local\Xlink"
        );

        let script = build_windows_restart_powershell_script(
            4242,
            r"\\?\C:\Users\测试 & O'Neil\AppData\Local\Xlink",
            r"\\?\C:\Users\测试 & O'Neil\AppData\Local\Xlink\xlink-gui.exe",
            r"\\?\C:\Users\测试 & O'Neil\AppData\Local\Xlink\xlink-gui.exe",
            &["--config".to_string(), r"C:\Users\测试 & O'Neil\.xlink\xlink.toml".to_string()],
            false,
            false,
        );
        assert!(!script.contains(r"\\?\"), "restart script must strip \\\\?\\ verbatim prefix");
        assert!(!script.contains("start \"\""), "restart script must never invoke cmd start \"\"");
        assert!(script.contains("Wait-Process -Id 4242"));
        assert!(script.contains(r"'C:\Users\测试 & O''Neil\AppData\Local\Xlink\xlink-gui.exe'"));
        assert!(script.contains("Start-Process -FilePath $target -WorkingDirectory $dir -ArgumentList @('--config', 'C:\\Users\\测试 & O''Neil\\.xlink\\xlink.toml')"));

        let b64 = encode_powershell_utf16le_base64(&script);
        let decoded_bytes = data_encoding::BASE64.decode(b64.as_bytes()).unwrap();
        assert_eq!(decoded_bytes.len() % 2, 0);
        let u16_units: Vec<u16> = decoded_bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let roundtrip = String::from_utf16(&u16_units).unwrap();
        assert_eq!(roundtrip, script);

        //验证特权计划任务模式下先等待旧进程并执行/End再执行/Run，避免IgnoreNew丢弃启动请求
        let daemon_script = build_windows_restart_powershell_script(
            9001,
            r"C:\Users\demo\AppData\Local\Xlink",
            r"C:\Users\demo\AppData\Local\Xlink\xlink-gui.exe",
            r"C:\Users\demo\AppData\Local\Xlink\xlink-gui.exe",
            &["--daemon".to_string()],
            true,
            true,
        );
        let end_pos = daemon_script.find("/End /TN 'XlinkDaemon'").unwrap();
        let run_pos = daemon_script.find("/Run /TN 'XlinkDaemon'").unwrap();
        assert!(end_pos < run_pos);
    }
}
