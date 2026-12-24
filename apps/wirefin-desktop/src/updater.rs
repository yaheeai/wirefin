use std::cmp::Ordering;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateReleaseInfo {
    pub version: String,
    pub published_at: Option<String>,
    pub release_notes: String,
    pub download_url: String,
    pub asset_name: Option<String>,
    pub size_bytes: Option<u64>,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub enum UpdatePhase {
    #[default]
    Idle,
    Checking,
    UpToDate {
        checked_version: String,
    },
    Available(UpdateReleaseInfo),
    Downloading {
        release: UpdateReleaseInfo,
        downloaded_bytes: u64,
        total_bytes: Option<u64>,
    },
    Downloaded {
        release: UpdateReleaseInfo,
        package_path: PathBuf,
        verified_sha256: bool,
    },
    Error {
        release: Option<UpdateReleaseInfo>,
        message: String,
    },
}

impl UpdatePhase {
    pub fn has_actionable_update(&self) -> bool {
        matches!(
            self,
            Self::Available(_)
                | Self::Downloading { .. }
                | Self::Downloaded { .. }
                | Self::Error {
                    release: Some(_),
                    ..
                }
        )
    }

    pub fn is_busy(&self) -> bool {
        matches!(self, Self::Checking | Self::Downloading { .. })
    }

    pub fn release(&self) -> Option<&UpdateReleaseInfo> {
        match self {
            Self::Available(release)
            | Self::Downloading { release, .. }
            | Self::Downloaded { release, .. } => Some(release),
            Self::Error { release, .. } => release.as_ref(),
            Self::Idle | Self::Checking | Self::UpToDate { .. } => None,
        }
    }

    pub fn progress_ratio(&self) -> Option<f32> {
        match self {
            Self::Downloading {
                downloaded_bytes,
                total_bytes: Some(total),
                ..
            } if *total > 0 => Some((*downloaded_bytes as f32 / *total as f32).clamp(0.0, 1.0)),
            Self::Downloaded { .. } => Some(1.0),
            _ => None,
        }
    }
}

pub fn normalize_version(v: &str) -> String {
    let trimmed = v.trim();
    trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed)
        .trim()
        .to_string()
}

fn split_semver(v: &str) -> ([u64; 3], Option<String>) {
    let norm = normalize_version(v);
    let no_build = norm.split('+').next().unwrap_or(&norm);
    let (core, pre) = match no_build.split_once('-') {
        Some((c, p)) => {
            let p = p.trim();
            (
                c,
                if p.is_empty() {
                    None
                } else {
                    Some(p.to_string())
                },
            )
        }
        None => (no_build, None),
    };
    let mut parts = [0u64; 3];
    for (idx, seg) in core.split('.').take(3).enumerate() {
        parts[idx] = seg.trim().parse::<u64>().unwrap_or(0);
    }
    (parts, pre)
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let mut ia = a.split('.');
    let mut ib = b.split('.');
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(sa), Some(sb)) => {
                if sa == sb {
                    continue;
                }
                match (sa.parse::<u64>(), sb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => return na.cmp(&nb),
                    (Ok(_), Err(_)) => return Ordering::Less,
                    (Err(_), Ok(_)) => return Ordering::Greater,
                    (Err(_), Err(_)) => return sa.cmp(sb),
                }
            }
        }
    }
}

pub fn compare_semver(a: &str, b: &str) -> Ordering {
    let (core_a, pre_a) = split_semver(a);
    let (core_b, pre_b) = split_semver(b);
    match core_a.cmp(&core_b) {
        Ordering::Equal => match (pre_a, pre_b) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(pa), Some(pb)) => compare_prerelease(&pa, &pb),
        },
        other => other,
    }
}

pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    compare_semver(candidate, current) == Ordering::Greater
}

fn platform_key_candidates() -> Vec<String> {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let mut keys = Vec::new();
    let os_aliases: &[&str] = match os {
        "macos" => &["macos", "darwin"],
        "windows" => &["windows", "win"],
        other => &[other],
    };
    let arch_aliases: &[&str] = match arch {
        "aarch64" => &["aarch64", "arm64"],
        "x86_64" => &["x86_64", "amd64", "x64"],
        other => &[other],
    };
    for o in os_aliases {
        for a in arch_aliases {
            keys.push(format!("{o}-{a}"));
        }
    }
    if os == "macos" {
        keys.push("macos-universal".to_string());
        keys.push("darwin-universal".to_string());
    }
    keys
}

fn is_checksum_or_sig_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        ".sha256", ".sha512", ".sha1", ".md5", ".sig", ".asc", ".txt", ".sum",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
        || lower.contains("checksum")
}

fn asset_has_token(lower_name: &str, token: &str) -> bool {
    // Split on common filename delimiters so e.g. "darwin" never matches Windows "win",
    // while multi-part arch tokens like "x86_64" still match cleanly.
    lower_name
        .split(['-', '.', '/', ' '])
        .any(|part| part == token || part.split('_').any(|sub| sub == token))
}

fn pick_best_github_asset(assets: &[Value]) -> Option<&Value> {
    pick_best_github_asset_for(assets, std::env::consts::OS, std::env::consts::ARCH)
}

fn pick_best_github_asset_for<'a>(assets: &'a [Value], os: &str, arch: &str) -> Option<&'a Value> {
    let os_tokens: &[&str] = match os {
        "macos" => &["macos", "darwin", "osx", "apple"],
        "windows" => &["windows", "win64", "win32", "win"],
        "linux" => &["linux"],
        other => &[other],
    };
    let arch_tokens: &[&str] = match arch {
        "aarch64" => &["aarch64", "arm64"],
        "x86_64" => &["x86_64", "amd64", "x64"],
        other => &[other],
    };
    let preferred_exts: &[&str] = match os {
        "macos" => &[".dmg", ".zip", ".pkg", ".tar.gz", ".tgz"],
        "windows" => &[".msi", ".exe", ".zip"],
        "linux" => &[".appimage", ".deb", ".rpm", ".tar.gz", ".tgz"],
        _ => &[".tar.gz", ".zip"],
    };

    let mut best: Option<(i32, &Value)> = None;

    for asset in assets {
        let name = asset.get("name").and_then(Value::as_str).unwrap_or("");
        let url = asset
            .get("browser_download_url")
            .and_then(Value::as_str)
            .unwrap_or("");
        if url.is_empty() {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if is_checksum_or_sig_name(&lower) {
            continue;
        }

        // Require an explicit OS match so we never silently download another OS's binary.
        let os_matched = os_tokens.iter().any(|tok| asset_has_token(&lower, tok));
        if !os_matched {
            continue;
        }

        let mut score = 40i32;
        if arch_tokens.iter().any(|tok| asset_has_token(&lower, tok)) {
            score += 30;
        } else if asset_has_token(&lower, "universal") {
            score += 18;
        }
        if let Some(ext_idx) = preferred_exts.iter().position(|ext| lower.ends_with(ext)) {
            score += (20 - ext_idx as i32 * 3).max(2);
        }

        if best.is_none_or(|(best_score, _)| score > best_score) {
            best = Some((score, asset));
        }
    }

    best.map(|(_, a)| a)
}

fn extract_asset_sha256(asset: &Value) -> Option<String> {
    if let Some(raw) = non_empty_str(asset.get("sha256")) {
        return Some(raw);
    }
    // GitHub Releases API exposes `"digest": "sha256:<64-hex>"`.
    let digest = non_empty_str(asset.get("digest"))?;
    let hex_part = digest
        .strip_prefix("sha256:")
        .or_else(|| digest.strip_prefix("SHA256:"))?;
    let trimmed = hex_part.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn find_sha256sums_url(raw_json: &str) -> Option<String> {
    let val: Value = serde_json::from_str(raw_json).ok()?;
    let assets = val.get("assets")?.as_array()?;
    for asset in assets {
        let name = asset.get("name").and_then(Value::as_str).unwrap_or("");
        let lower = name.to_ascii_lowercase();
        if lower == "sha256sums.txt" || lower == "sha256sums" || lower.ends_with(".sha256") {
            if let Some(url) = non_empty_str(asset.get("browser_download_url")) {
                return Some(url);
            }
        }
    }
    None
}

fn parse_sha256sums_for_asset(sums_text: &str, asset_name: &str) -> Option<String> {
    let target = Path::new(asset_name)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(asset_name);
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(file_part) = parts.next() else {
            continue;
        };
        let clean_name = file_part.trim_start_matches('*').trim_start_matches("./");
        let base_name = Path::new(clean_name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(clean_name);
        if base_name == target && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hash.to_string());
        }
    }
    None
}

fn fetch_sha256_from_sums_url(
    url: &str,
    asset_name: &str,
    current_version: &str,
) -> Option<String> {
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return None;
    }
    let user_agent = format!("User-Agent: Wirefin/{}", normalize_version(current_version));
    let mut cmd = Command::new("curl");
    suppress_windows_console(&mut cmd);
    let output = cmd
        .args([
            "-fsSL",
            "--connect-timeout",
            "8",
            "--max-time",
            "15",
            "-H",
            &user_agent,
            url,
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_sha256sums_for_asset(&text, asset_name)
}

fn non_empty_str(val: Option<&Value>) -> Option<String> {
    val.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub fn parse_update_manifest(raw_json: &str) -> Result<UpdateReleaseInfo, String> {
    let val: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("Invalid update manifest JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "Update manifest root must be a JSON object".to_string())?;

    // Format 1: Wirefin direct JSON manifest
    if let Some(raw_ver) = non_empty_str(obj.get("version")) {
        let version = normalize_version(&raw_ver);
        if version.is_empty() {
            return Err("Update manifest has empty version".to_string());
        }
        let published_at = non_empty_str(obj.get("published_at"));
        let release_notes = obj
            .get("release_notes")
            .or_else(|| obj.get("notes"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_string();

        let mut download_url =
            non_empty_str(obj.get("download_url")).or_else(|| non_empty_str(obj.get("url")));
        let mut asset_name = non_empty_str(obj.get("asset_name"));
        let mut size_bytes = obj.get("size_bytes").and_then(Value::as_u64);
        let mut sha256 = non_empty_str(obj.get("sha256"));

        if let Some(platforms) = obj.get("platforms").and_then(Value::as_object) {
            for key in platform_key_candidates() {
                if let Some(plat) = platforms.get(&key).and_then(Value::as_object) {
                    if let Some(url) = non_empty_str(plat.get("download_url"))
                        .or_else(|| non_empty_str(plat.get("url")))
                    {
                        download_url = Some(url);
                    }
                    if let Some(name) = non_empty_str(plat.get("asset_name")) {
                        asset_name = Some(name);
                    }
                    if let Some(sz) = plat.get("size_bytes").and_then(Value::as_u64) {
                        size_bytes = Some(sz);
                    }
                    if let Some(hash) = non_empty_str(plat.get("sha256")) {
                        sha256 = Some(hash);
                    }
                    break;
                }
            }
        }

        let download_url = download_url
            .ok_or_else(|| "Update manifest is missing download_url / platform url".to_string())?;
        return Ok(UpdateReleaseInfo {
            version,
            published_at,
            release_notes,
            download_url,
            asset_name,
            size_bytes,
            sha256,
        });
    }

    // Format 2: GitHub / Gitea Releases API JSON
    if let Some(raw_tag) =
        non_empty_str(obj.get("tag_name")).or_else(|| non_empty_str(obj.get("name")))
    {
        let version = normalize_version(&raw_tag);
        if version.is_empty() {
            return Err("Release JSON has empty tag_name".to_string());
        }
        let published_at = non_empty_str(obj.get("published_at"));
        let release_notes = obj
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_string();
        let assets = obj
            .get("assets")
            .and_then(Value::as_array)
            .ok_or_else(|| "Release JSON is missing assets array".to_string())?;
        let asset = pick_best_github_asset(assets)
            .ok_or_else(|| "No downloadable release asset found for this platform".to_string())?;
        let download_url = non_empty_str(asset.get("browser_download_url"))
            .ok_or_else(|| "Selected release asset is missing browser_download_url".to_string())?;
        let asset_name = non_empty_str(asset.get("name"));
        let size_bytes = asset.get("size").and_then(Value::as_u64);
        let sha256 = extract_asset_sha256(asset);

        return Ok(UpdateReleaseInfo {
            version,
            published_at,
            release_notes,
            download_url,
            asset_name,
            size_bytes,
            sha256,
        });
    }

    Err(
        "Unrecognized update manifest format (expected Wirefin JSON or GitHub/Gitea release)"
            .to_string(),
    )
}

pub const DEFAULT_UPDATE_FEED_URL: &str =
    "https://api.github.com/repos/yaheeai/wirefin/releases/latest";

/// Background periodic update-check interval while the desktop app remains open (4 hours).
/// Keeps GitHub API usage well within the 60 req/hr unauthenticated limit (~0.25 req/hr).
pub const AUTO_UPDATE_CHECK_INTERVAL: Duration = Duration::from_secs(4 * 60 * 60);

pub fn effective_feed_url(settings_url: &str) -> Option<String> {
    if let Ok(env_url) = std::env::var("WIREFIN_UPDATE_FEED_URL") {
        let trimmed = env_url.trim();
        if matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "off" | "none" | "disabled" | "false"
        ) {
            return None;
        }
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let trimmed = settings_url.trim();
    if trimmed.is_empty() {
        Some(DEFAULT_UPDATE_FEED_URL.to_string())
    } else {
        Some(trimmed.to_string())
    }
}

fn strip_file_url(url: &str) -> Option<PathBuf> {
    if let Some(rest) = url.strip_prefix("file://") {
        #[cfg(windows)]
        let path_str = rest.strip_prefix('/').unwrap_or(rest);
        #[cfg(not(windows))]
        let path_str = rest;
        Some(PathBuf::from(path_str))
    } else {
        let p = PathBuf::from(url);
        if p.exists() { Some(p) } else { None }
    }
}

#[cfg(target_os = "windows")]
fn suppress_windows_console(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(target_os = "windows"))]
fn suppress_windows_console(_cmd: &mut Command) {}

pub fn check_for_update_blocking(
    current_version: &str,
    feed_url: &str,
) -> Result<Option<UpdateReleaseInfo>, String> {
    let trimmed = feed_url.trim();
    if trimmed.is_empty() {
        return Err("Update feed URL is empty".to_string());
    }

    let raw_json = if let Some(local_path) = strip_file_url(trimmed) {
        fs::read_to_string(&local_path).map_err(|e| {
            format!(
                "Failed to read local update feed {}: {e}",
                local_path.display()
            )
        })?
    } else if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let user_agent = format!("User-Agent: Wirefin/{}", normalize_version(current_version));
        let mut cmd = Command::new("curl");
        suppress_windows_console(&mut cmd);
        let output = cmd
            .args([
                "-fsSL",
                "--connect-timeout",
                "10",
                "--max-time",
                "20",
                "-H",
                "Accept: application/json",
                "-H",
                &user_agent,
                trimmed,
            ])
            .output()
            .map_err(|e| format!("Failed to run curl for update check: {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(if stderr.is_empty() {
                format!("Update check failed (curl exit {})", output.status)
            } else {
                format!("Update check failed: {stderr}")
            });
        }
        String::from_utf8(output.stdout)
            .map_err(|e| format!("Update feed returned non-UTF-8 response: {e}"))?
    } else {
        return Err(format!("Unsupported update feed scheme: {trimmed}"));
    };

    let mut info = parse_update_manifest(&raw_json)?;
    if !is_newer_version(current_version, &info.version) {
        return Ok(None);
    }
    if info.sha256.is_none()
        && let Some(asset_name) = info.asset_name.as_deref()
        && let Some(sums_url) = find_sha256sums_url(&raw_json)
    {
        info.sha256 = fetch_sha256_from_sums_url(&sums_url, asset_name, current_version);
    }
    Ok(Some(info))
}

fn update_cache_dir() -> PathBuf {
    dirs::cache_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("wirefin")
        .join("updates")
}

fn sanitize_asset_filename(release: &UpdateReleaseInfo) -> String {
    if let Some(name) = release.asset_name.as_deref()
        && let Some(file_name) = Path::new(name).file_name().and_then(|n| n.to_str())
        && !file_name.trim().is_empty()
    {
        return file_name.trim().to_string();
    }
    let without_query = release
        .download_url
        .split(['?', '#'])
        .next()
        .unwrap_or(&release.download_url);
    if let Some(last) = without_query.rsplit('/').next()
        && !last.trim().is_empty()
        && !last.contains(':')
    {
        return last.trim().to_string();
    }
    format!("wirefin-update-{}.bin", normalize_version(&release.version))
}

fn probe_content_length(url: &str) -> Option<u64> {
    let mut cmd = Command::new("curl");
    suppress_windows_console(&mut cmd);
    let output = cmd
        .args(["-fsIL", "--connect-timeout", "10", "--max-time", "15", url])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let headers = String::from_utf8_lossy(&output.stdout);
    let mut last_len = None;
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
            && let Ok(len) = v.trim().parse::<u64>()
        {
            last_len = Some(len);
        }
    }
    last_len
}

static DOWNLOAD_PART_SEQ: AtomicU64 = AtomicU64::new(1);

fn set_shared_phase_if_active(
    shared: &Arc<Mutex<UpdatePhase>>,
    cancel: &Arc<AtomicBool>,
    phase: UpdatePhase,
) {
    if cancel.load(AtomicOrdering::Relaxed) {
        return;
    }
    if let Ok(mut guard) = shared.lock()
        && !cancel.load(AtomicOrdering::Relaxed)
    {
        *guard = phase;
    }
}

fn verify_digest_if_expected(expected: Option<&str>, actual_hex: &str) -> Result<bool, String> {
    let Some(expected_raw) = expected.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    if actual_hex.eq_ignore_ascii_case(expected_raw) {
        Ok(true)
    } else {
        Err(format!(
            "SHA-256 checksum mismatch (expected {expected_raw}, got {actual_hex})"
        ))
    }
}

pub fn download_update_blocking(
    release: &UpdateReleaseInfo,
    shared_phase: &Arc<Mutex<UpdatePhase>>,
    cancel: &Arc<AtomicBool>,
) -> Result<(PathBuf, bool), String> {
    let cache_dir = update_cache_dir();
    fs::create_dir_all(&cache_dir).map_err(|e| {
        format!(
            "Failed to create update cache dir {}: {e}",
            cache_dir.display()
        )
    })?;

    let filename = sanitize_asset_filename(release);
    let final_path = cache_dir.join(&filename);
    let attempt_id = DOWNLOAD_PART_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let part_path = cache_dir.join(format!(
        "{filename}.{}.{attempt_id}.part",
        std::process::id()
    ));
    let _ = fs::remove_file(&part_path);

    if cancel.load(AtomicOrdering::Relaxed) {
        return Err("Download cancelled".to_string());
    }

    if let Some(local_src) = strip_file_url(&release.download_url) {
        let mut src = File::open(&local_src)
            .map_err(|e| format!("Failed to open local package {}: {e}", local_src.display()))?;
        let total_bytes = release
            .size_bytes
            .or_else(|| src.metadata().ok().map(|m| m.len()));
        let mut out = File::create(&part_path)
            .map_err(|e| format!("Failed to create temp file {}: {e}", part_path.display()))?;

        let mut hasher = Sha256::new();
        let mut buf = [0u8; 32 * 1024];
        let mut downloaded = 0u64;
        let mut last_report_bytes = 0u64;
        let mut last_report_time = Instant::now();

        set_shared_phase_if_active(
            shared_phase,
            cancel,
            UpdatePhase::Downloading {
                release: release.clone(),
                downloaded_bytes: 0,
                total_bytes,
            },
        );

        loop {
            if cancel.load(AtomicOrdering::Relaxed) {
                drop(out);
                let _ = fs::remove_file(&part_path);
                return Err("Download cancelled".to_string());
            }
            let n = src
                .read(&mut buf)
                .map_err(|e| format!("Failed reading local package: {e}"))?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])
                .map_err(|e| format!("Failed writing update file: {e}"))?;
            hasher.update(&buf[..n]);
            downloaded += n as u64;

            if downloaded - last_report_bytes >= 64 * 1024
                || last_report_time.elapsed() >= Duration::from_millis(40)
            {
                last_report_bytes = downloaded;
                last_report_time = Instant::now();
                set_shared_phase_if_active(
                    shared_phase,
                    cancel,
                    UpdatePhase::Downloading {
                        release: release.clone(),
                        downloaded_bytes: downloaded,
                        total_bytes,
                    },
                );
            }
        }
        out.flush()
            .map_err(|e| format!("Failed flushing update file: {e}"))?;
        drop(out);

        if cancel.load(AtomicOrdering::Relaxed) {
            let _ = fs::remove_file(&part_path);
            return Err("Download cancelled".to_string());
        }

        let actual_hex = hex::encode(hasher.finalize());
        let verified = match verify_digest_if_expected(release.sha256.as_deref(), &actual_hex) {
            Ok(v) => v,
            Err(err) => {
                let _ = fs::remove_file(&part_path);
                return Err(err);
            }
        };
        fs::rename(&part_path, &final_path)
            .map_err(|e| format!("Failed to finalize update file: {e}"))?;
        return Ok((final_path, verified));
    }

    if !release.download_url.starts_with("http://") && !release.download_url.starts_with("https://")
    {
        return Err(format!(
            "Unsupported update download URL scheme: {}",
            release.download_url
        ));
    }

    if cancel.load(AtomicOrdering::Relaxed) {
        return Err("Download cancelled".to_string());
    }

    let total_bytes = release
        .size_bytes
        .or_else(|| probe_content_length(&release.download_url));

    if cancel.load(AtomicOrdering::Relaxed) {
        return Err("Download cancelled".to_string());
    }

    set_shared_phase_if_active(
        shared_phase,
        cancel,
        UpdatePhase::Downloading {
            release: release.clone(),
            downloaded_bytes: 0,
            total_bytes,
        },
    );

    let mut cmd = Command::new("curl");
    suppress_windows_console(&mut cmd);
    let mut child = cmd
        .args([
            "-fL",
            "--silent",
            "--show-error",
            "--connect-timeout",
            "15",
            "--max-time",
            "600",
            &release.download_url,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn curl for update download: {e}"))?;

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Failed to capture curl stdout".to_string())?;
    let stderr_handle = child.stderr.take().map(|mut err| {
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = err.read_to_string(&mut s);
            s
        })
    });

    let mut out = match File::create(&part_path) {
        Ok(f) => f,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "Failed to create temp file {}: {e}",
                part_path.display()
            ));
        }
    };

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    let mut downloaded = 0u64;
    let mut last_report_bytes = 0u64;
    let mut last_report_time = Instant::now();

    loop {
        if cancel.load(AtomicOrdering::Relaxed) {
            let _ = child.kill();
            let _ = child.wait();
            drop(out);
            let _ = fs::remove_file(&part_path);
            return Err("Download cancelled".to_string());
        }
        match stdout.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if let Err(e) = out.write_all(&buf[..n]) {
                    let _ = child.kill();
                    let _ = child.wait();
                    drop(out);
                    let _ = fs::remove_file(&part_path);
                    return Err(format!("Failed writing update file: {e}"));
                }
                hasher.update(&buf[..n]);
                downloaded += n as u64;
                if downloaded - last_report_bytes >= 64 * 1024
                    || last_report_time.elapsed() >= Duration::from_millis(40)
                {
                    last_report_bytes = downloaded;
                    last_report_time = Instant::now();
                    set_shared_phase_if_active(
                        shared_phase,
                        cancel,
                        UpdatePhase::Downloading {
                            release: release.clone(),
                            downloaded_bytes: downloaded,
                            total_bytes,
                        },
                    );
                }
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(out);
                let _ = fs::remove_file(&part_path);
                return Err(format!("Failed reading update stream: {e}"));
            }
        }
    }

    if let Err(e) = out.flush() {
        let _ = child.wait();
        drop(out);
        let _ = fs::remove_file(&part_path);
        return Err(format!("Failed flushing update file: {e}"));
    }
    drop(out);

    let status = child
        .wait()
        .map_err(|e| format!("Failed waiting for curl process: {e}"))?;
    let stderr_text = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default()
        .trim()
        .to_string();

    if !status.success() {
        let _ = fs::remove_file(&part_path);
        return Err(if stderr_text.is_empty() {
            format!("Update download failed (curl exit {status})")
        } else {
            format!("Update download failed: {stderr_text}")
        });
    }

    if cancel.load(AtomicOrdering::Relaxed) {
        let _ = fs::remove_file(&part_path);
        return Err("Download cancelled".to_string());
    }

    let actual_hex = hex::encode(hasher.finalize());
    let verified = match verify_digest_if_expected(release.sha256.as_deref(), &actual_hex) {
        Ok(v) => v,
        Err(err) => {
            let _ = fs::remove_file(&part_path);
            return Err(err);
        }
    };

    fs::rename(&part_path, &final_path)
        .map_err(|e| format!("Failed to finalize update file: {e}"))?;

    Ok((final_path, verified))
}

/// If `exe` resides inside a macOS `.app` bundle (`.../Wirefin.app/Contents/MacOS/<bin>`),
/// returns the path to the enclosing `.app` bundle directory.
pub(crate) fn detect_macos_app_bundle(exe: &Path) -> Option<PathBuf> {
    let macos_dir = exe.parent()?;
    if macos_dir.file_name()?.to_str()? != "MacOS" {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name()?.to_str()? != "Contents" {
        return None;
    }
    let app_bundle = contents_dir.parent()?;
    let is_app = app_bundle
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("app"));
    if is_app {
        Some(app_bundle.to_path_buf())
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn spawn_macos_inplace_update(package_path: &Path, exe: &Path, pid: u32) -> Result<bool, String> {
    let lower = package_path.to_string_lossy().to_ascii_lowercase();
    let is_dmg = lower.ends_with(".dmg");
    let is_tar_gz = lower.ends_with(".tar.gz") || lower.ends_with(".tgz");

    if let Some(app_bundle) = detect_macos_app_bundle(exe)
        && (is_dmg || is_tar_gz)
    {
        let script = r#"
trap '' HUP
PID="$1"
PKG="$2"
TARGET_APP="$3"
MODE="$4"

LOG_DIR="${HOME:-/tmp}/Library/Caches/wirefin"
mkdir -p "$LOG_DIR" 2>/dev/null || LOG_DIR="/tmp"
LOG="$LOG_DIR/update.log"
log() { printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG" 2>/dev/null || true; }

log "start pid=$PID mode=$MODE pkg=$PKG target=$TARGET_APP"

# Wait for the running app process to exit cleanly (up to 25s)
i=0
while kill -0 "$PID" 2>/dev/null && [ "$i" -lt 125 ]; do
  sleep 0.2
  i=$((i + 1))
done
if kill -0 "$PID" 2>/dev/null; then
  log "warn: previous pid $PID still alive after wait; proceeding cautiously"
fi

TARGET_PARENT="$(dirname "$TARGET_APP")"
MOUNT_STAGE="$(mktemp -d /tmp/wirefin-update-mnt.XXXXXX)" || { log "mktemp mount stage failed"; open "$PKG"; exit 1; }
APP_STAGE="$(mktemp -d "${TARGET_PARENT}/.wirefin-update.XXXXXX" 2>/dev/null || mktemp -d /tmp/wirefin-update-app.XXXXXX)"
MOUNT_DIR=""
cleanup() {
  if [ -n "$MOUNT_DIR" ]; then
    hdiutil detach "$MOUNT_DIR" -force >/dev/null 2>&1 || true
  fi
  rm -rf "$MOUNT_STAGE" "$APP_STAGE" >/dev/null 2>&1 || true
}
trap cleanup EXIT

NEW_APP=""
if [ "$MODE" = "dmg" ]; then
  MOUNT_DIR="$MOUNT_STAGE/mnt"
  mkdir -p "$MOUNT_DIR"
  if hdiutil attach -nobrowse -noautoopen -noverify -readonly -mountpoint "$MOUNT_DIR" "$PKG" >>"$LOG" 2>&1; then
    SRC_APP="$(find "$MOUNT_DIR" -maxdepth 2 -name '*.app' -type d | head -n 1)"
    log "mounted dmg, found app: ${SRC_APP:-<none>}"
    if [ -n "$SRC_APP" ]; then
      if ditto "$SRC_APP" "$APP_STAGE/Wirefin.app" >>"$LOG" 2>&1; then
        NEW_APP="$APP_STAGE/Wirefin.app"
      else
        log "ditto from dmg failed"
      fi
    fi
    hdiutil detach "$MOUNT_DIR" -force >/dev/null 2>&1 || true
    MOUNT_DIR=""
  else
    log "hdiutil attach failed"
  fi
else
  if tar -xzf "$PKG" -C "$APP_STAGE" >>"$LOG" 2>&1; then
    NEW_APP="$(find "$APP_STAGE" -maxdepth 2 -name '*.app' -type d | head -n 1)"
    log "extracted tar.gz, found app: ${NEW_APP:-<none>}"
  else
    log "tar extract failed"
  fi
fi

if [ -z "$NEW_APP" ] || [ ! -d "$NEW_APP" ]; then
  log "fallback: no extracted .app found, opening package"
  open "$PKG"
  exit 1
fi

xattr -dr com.apple.quarantine "$NEW_APP" >/dev/null 2>&1 || true

BACKUP="${TARGET_APP}.wirefin-backup"
rm -rf "$BACKUP" >/dev/null 2>&1 || true

REPLACED=0
if mv "$TARGET_APP" "$BACKUP" >>"$LOG" 2>&1; then
  if mv "$NEW_APP" "$TARGET_APP" >>"$LOG" 2>&1; then
    REPLACED=1
  elif ditto "$NEW_APP" "$TARGET_APP" >>"$LOG" 2>&1; then
    REPLACED=1
  else
    log "move/ditto into target failed; restoring backup"
    mv "$BACKUP" "$TARGET_APP" >>"$LOG" 2>&1 || true
  fi
else
  log "cannot move existing target app (likely permissions)"
fi

if [ "$REPLACED" -eq 1 ]; then
  rm -rf "$BACKUP" >/dev/null 2>&1 || true
  log "in-place update succeeded; relaunching $TARGET_APP"
  open -n "$TARGET_APP" >>"$LOG" 2>&1 || open "$TARGET_APP" >>"$LOG" 2>&1 || true
  exit 0
fi

# Fallback (e.g. non-admin user updating root-owned /Applications/Wirefin.app)
log "fallback: opening package manually"
open "$PKG"
exit 1
"#;
        Command::new("/bin/sh")
            .args(["-c", script, "_"])
            .arg(pid.to_string())
            .arg(package_path)
            .arg(&app_bundle)
            .arg(if is_dmg { "dmg" } else { "tar" })
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed to launch macOS in-place updater: {e}"))?;
        return Ok(true);
    }

    // Running as a standalone binary (not inside a .app bundle) with a .dmg or .tar.gz archive:
    if is_dmg || is_tar_gz {
        let script = r#"
trap '' HUP
PID="$1"
PKG="$2"
TARGET_EXE="$3"
MODE="$4"

LOG_DIR="${HOME:-/tmp}/Library/Caches/wirefin"
mkdir -p "$LOG_DIR" 2>/dev/null || LOG_DIR="/tmp"
LOG="$LOG_DIR/update.log"
log() { printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG" 2>/dev/null || true; }

log "standalone update start pid=$PID mode=$MODE pkg=$PKG target=$TARGET_EXE"

i=0
while kill -0 "$PID" 2>/dev/null && [ "$i" -lt 125 ]; do
  sleep 0.2
  i=$((i + 1))
done

STAGE="$(mktemp -d /tmp/wirefin-update.XXXXXX)" || { open "$PKG"; exit 1; }
MOUNT_DIR=""
cleanup() {
  if [ -n "$MOUNT_DIR" ]; then
    hdiutil detach "$MOUNT_DIR" -force >/dev/null 2>&1 || true
  fi
  rm -rf "$STAGE" >/dev/null 2>&1 || true
}
trap cleanup EXIT

NEW_BIN=""
if [ "$MODE" = "dmg" ]; then
  MOUNT_DIR="$STAGE/mnt"
  mkdir -p "$MOUNT_DIR"
  if hdiutil attach -nobrowse -noautoopen -noverify -readonly -mountpoint "$MOUNT_DIR" "$PKG" >>"$LOG" 2>&1; then
    SRC_BIN="$(find "$MOUNT_DIR" -maxdepth 4 -name 'wirefin-desktop' -type f | head -n 1)"
    if [ -n "$SRC_BIN" ] && cp -f "$SRC_BIN" "$STAGE/wirefin-desktop" >>"$LOG" 2>&1; then
      NEW_BIN="$STAGE/wirefin-desktop"
    fi
    hdiutil detach "$MOUNT_DIR" -force >/dev/null 2>&1 || true
    MOUNT_DIR=""
  fi
else
  if tar -xzf "$PKG" -C "$STAGE" >>"$LOG" 2>&1; then
    NEW_BIN="$(find "$STAGE" -maxdepth 4 -name 'wirefin-desktop' -type f | head -n 1)"
  fi
fi

if [ -n "$NEW_BIN" ] && [ -f "$NEW_BIN" ]; then
  xattr -d com.apple.quarantine "$NEW_BIN" >/dev/null 2>&1 || true
  if cp -f "$NEW_BIN" "${TARGET_EXE}.new" >>"$LOG" 2>&1 && chmod +x "${TARGET_EXE}.new" && mv -f "${TARGET_EXE}.new" "$TARGET_EXE" >>"$LOG" 2>&1; then
    log "standalone update succeeded; relaunching $TARGET_EXE"
    "$TARGET_EXE" >/dev/null 2>&1 &
    exit 0
  fi
fi
log "standalone update fallback: opening package"
open "$PKG"
"#;
        Command::new("/bin/sh")
            .args(["-c", script, "_"])
            .arg(pid.to_string())
            .arg(package_path)
            .arg(exe)
            .arg(if is_dmg { "dmg" } else { "tar" })
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed to launch macOS archive updater: {e}"))?;
        return Ok(true);
    }

    if lower.ends_with(".pkg") || lower.ends_with(".zip") || lower.ends_with(".app") {
        Command::new("open")
            .arg(package_path)
            .spawn()
            .map_err(|e| format!("Failed to open update package: {e}"))?;
        return Ok(false);
    }

    // Direct standalone binary fallback
    Command::new("/bin/sh")
        .args([
            "-c",
            "trap '' HUP; sleep 0.6; mv -f \"$1\" \"$2\" && chmod +x \"$2\" && exec \"$2\"",
            "_",
        ])
        .arg(package_path)
        .arg(exe)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed to schedule update replacement: {e}"))?;
    Ok(true)
}

/// Launches the downloaded update package.
/// Returns `Ok(true)` when an automated in-place install & relaunch has been scheduled
/// (caller should exit immediately), or `Ok(false)` when the package was merely handed
/// to an external installer/file manager so the app should stay open.
pub fn install_and_restart(package_path: &Path) -> Result<bool, String> {
    #[cfg(not(target_os = "macos"))]
    let lower = package_path.to_string_lossy().to_ascii_lowercase();

    #[cfg(target_os = "macos")]
    {
        let exe = std::env::current_exe()
            .map_err(|e| format!("Failed to resolve current executable: {e}"))?;
        return spawn_macos_inplace_update(package_path, &exe, std::process::id());
    }

    #[cfg(target_os = "windows")]
    {
        if lower.ends_with("-setup.exe") || lower.ends_with(".exe") {
            // Inno Setup `wirefin.iss` handles unelevated relaunch via
            // `[Run] ... skipifnotsilent runasoriginaluser`, so do not pass `/RESTARTAPPLICATIONS`.
            Command::new(package_path)
                .args(["/SILENT", "/SP-", "/CLOSEAPPLICATIONS"])
                .spawn()
                .map_err(|e| format!("Failed to launch Windows installer: {e}"))?;
            return Ok(true);
        }
        if lower.ends_with(".msi") || lower.ends_with(".zip") {
            Command::new("cmd")
                .args(["/C", "start", ""])
                .arg(package_path)
                .spawn()
                .map_err(|e| format!("Failed to launch update package: {e}"))?;
            return Ok(false);
        }
    }

    #[cfg(target_os = "linux")]
    {
        if lower.ends_with(".appimage")
            || lower.ends_with(".deb")
            || lower.ends_with(".rpm")
            || lower.ends_with(".tar.gz")
            || lower.ends_with(".tgz")
        {
            Command::new("xdg-open")
                .arg(package_path)
                .spawn()
                .map_err(|e| format!("Failed to open update package: {e}"))?;
            return Ok(false);
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let exe = std::env::current_exe()
            .map_err(|e| format!("Failed to resolve current executable: {e}"))?;
        Command::new("/bin/sh")
            .args([
                "-c",
                "sleep 0.6; mv -f \"$1\" \"$2\" && chmod +x \"$2\" && exec \"$2\"",
                "_",
            ])
            .arg(package_path)
            .arg(exe)
            .spawn()
            .map_err(|e| format!("Failed to schedule update replacement: {e}"))?;
        Ok(true)
    }

    #[cfg(not(unix))]
    {
        Err(format!(
            "Unsupported update package format: {}",
            package_path.display()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparisons_and_normalization() {
        assert_eq!(normalize_version(" v0.2.3 "), "0.2.3");
        assert_eq!(normalize_version("V1.0.0-beta.1"), "1.0.0-beta.1");
        assert_eq!(compare_semver("0.2.0", "0.1.9"), Ordering::Greater);
        assert_eq!(compare_semver("v1.0.0", "1.0.0"), Ordering::Equal);
        assert_eq!(compare_semver("1.0.0", "1.0.0-rc.1"), Ordering::Greater);
        assert_eq!(
            compare_semver("1.0.0-beta.10", "1.0.0-beta.2"),
            Ordering::Greater
        );
        assert_eq!(compare_semver("0.1.0", "0.1.1"), Ordering::Less);
        assert!(is_newer_version("0.1.0", "v0.2.0"));
        assert!(!is_newer_version("0.2.0", "0.2.0"));
        assert!(!is_newer_version("0.2.0", "0.2.0-rc.1"));
    }

    #[test]
    fn parses_wirefin_direct_manifest_with_platform_override() {
        let keys = platform_key_candidates();
        let active_key = &keys[0];
        let json = format!(
            r#"{{
                "version": "v0.2.0",
                "published_at": "2026-12-22",
                "notes": "Bug fixes and speedups",
                "url": "https://example.com/fallback.zip",
                "platforms": {{
                    "{active_key}": {{
                        "download_url": "https://example.com/wirefin-0.2.0.dmg",
                        "asset_name": "wirefin-0.2.0.dmg",
                        "size_bytes": 123456,
                        "sha256": "deadbeef"
                    }}
                }}
            }}"#
        );
        let parsed = parse_update_manifest(&json).unwrap();
        assert_eq!(parsed.version, "0.2.0");
        assert_eq!(parsed.published_at.as_deref(), Some("2026-12-22"));
        assert_eq!(parsed.release_notes, "Bug fixes and speedups");
        assert_eq!(parsed.download_url, "https://example.com/wirefin-0.2.0.dmg");
        assert_eq!(parsed.asset_name.as_deref(), Some("wirefin-0.2.0.dmg"));
        assert_eq!(parsed.size_bytes, Some(123456));
        assert_eq!(parsed.sha256.as_deref(), Some("deadbeef"));
    }

    #[test]
    fn parses_github_release_manifest() {
        let json = r#"{
            "tag_name": "v0.3.0",
            "published_at": "2026-12-20T08:00:00Z",
            "body": "- Feature A\n- Feature B",
            "assets": [
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": "https://example.com/SHA256SUMS.txt",
                    "size": 128
                },
                {
                    "name": "Wirefin-0.3.0-macos-arm64.dmg",
                    "browser_download_url": "https://example.com/Wirefin-0.3.0-macos-arm64.dmg",
                    "size": 30000000
                },
                {
                    "name": "Wirefin-0.3.0-macos-x86_64.dmg",
                    "browser_download_url": "https://example.com/Wirefin-0.3.0-macos-x86_64.dmg",
                    "size": 30500000
                },
                {
                    "name": "Wirefin-0.3.0-windows-x86_64-setup.exe",
                    "browser_download_url": "https://example.com/Wirefin-0.3.0-windows-x86_64-setup.exe",
                    "size": 27000000
                },
                {
                    "name": "Wirefin-0.3.0-linux-x86_64.AppImage",
                    "browser_download_url": "https://example.com/Wirefin-0.3.0-linux-x86_64.AppImage",
                    "size": 28000000
                },
                {
                    "name": "Wirefin-0.3.0-linux-arm64.deb",
                    "browser_download_url": "https://example.com/Wirefin-0.3.0-linux-arm64.deb",
                    "size": 27500000
                }
            ]
        }"#;
        let parsed = parse_update_manifest(json).unwrap();
        assert_eq!(parsed.version, "0.3.0");
        assert_eq!(parsed.release_notes, "- Feature A\n- Feature B");
        assert!(!parsed.download_url.contains("SHA256SUMS"));
        assert!(parsed.asset_name.is_some());
        assert!(parsed.size_bytes.unwrap() > 1000);
    }

    #[test]
    fn phase_actionable_and_progress_ratio() {
        let info = UpdateReleaseInfo {
            version: "0.2.0".to_string(),
            published_at: Some("2026-12-22".to_string()),
            release_notes: "- Release notes".to_string(),
            download_url: "https://example.com/wirefin-0.2.0.dmg".to_string(),
            asset_name: Some("wirefin-0.2.0.dmg".to_string()),
            size_bytes: Some(200),
            sha256: None,
        };
        assert!(!UpdatePhase::Idle.has_actionable_update());
        assert!(!UpdatePhase::Checking.has_actionable_update());
        assert!(UpdatePhase::Checking.is_busy());
        assert!(
            !UpdatePhase::UpToDate {
                checked_version: "0.1.0".to_string()
            }
            .has_actionable_update()
        );
        assert!(UpdatePhase::Available(info.clone()).has_actionable_update());
        assert_eq!(UpdatePhase::Available(info.clone()).progress_ratio(), None);

        let dl = UpdatePhase::Downloading {
            release: info.clone(),
            downloaded_bytes: 50,
            total_bytes: Some(200),
        };
        assert!(dl.has_actionable_update());
        assert!(dl.is_busy());
        assert_eq!(dl.progress_ratio(), Some(0.25));

        let dl_over = UpdatePhase::Downloading {
            release: info.clone(),
            downloaded_bytes: 300,
            total_bytes: Some(200),
        };
        assert_eq!(dl_over.progress_ratio(), Some(1.0));

        let done = UpdatePhase::Downloaded {
            release: info.clone(),
            package_path: PathBuf::from("/tmp/wirefin.dmg"),
            verified_sha256: true,
        };
        assert!(done.has_actionable_update());
        assert!(!done.is_busy());
        assert_eq!(done.progress_ratio(), Some(1.0));

        let err_with_release = UpdatePhase::Error {
            release: Some(info),
            message: "network timeout".to_string(),
        };
        assert!(err_with_release.has_actionable_update());
        let err_no_release = UpdatePhase::Error {
            release: None,
            message: "bad feed".to_string(),
        };
        assert!(!err_no_release.has_actionable_update());
    }

    #[test]
    fn effective_feed_url_defaults_to_github_releases() {
        if std::env::var("WIREFIN_UPDATE_FEED_URL").is_err() {
            assert_eq!(
                effective_feed_url("").as_deref(),
                Some(DEFAULT_UPDATE_FEED_URL)
            );
            assert_eq!(
                effective_feed_url("https://custom.example.org/latest.json").as_deref(),
                Some("https://custom.example.org/latest.json")
            );
        }
    }

    #[test]
    fn detects_macos_app_bundle_from_executable_path() {
        assert_eq!(
            detect_macos_app_bundle(Path::new(
                "/Applications/Wirefin.app/Contents/MacOS/wirefin-desktop"
            )),
            Some(PathBuf::from("/Applications/Wirefin.app"))
        );
        assert_eq!(
            detect_macos_app_bundle(Path::new(
                "/Users/dev/wirefin/target/release/wirefin-desktop"
            )),
            None
        );
        assert_eq!(
            detect_macos_app_bundle(Path::new(
                "/Applications/NotBundle/Contents/MacOS/wirefin-desktop"
            )),
            None
        );
    }

    #[test]
    fn github_release_picker_prefers_native_installers_over_archives() {
        let json = r#"{
            "tag_name": "v0.2.0",
            "published_at": "2026-12-24T08:00:00Z",
            "body": "Installer release",
            "assets": [
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": "https://example.com/SHA256SUMS.txt",
                    "size": 512
                },
                {
                    "name": "wirefin-v0.2.0-aarch64-apple-darwin.tar.gz",
                    "browser_download_url": "https://example.com/wirefin-v0.2.0-aarch64-apple-darwin.tar.gz",
                    "size": 14000000
                },
                {
                    "name": "Wirefin-v0.2.0-macos-arm64.dmg",
                    "browser_download_url": "https://example.com/Wirefin-v0.2.0-macos-arm64.dmg",
                    "size": 14500000
                },
                {
                    "name": "Wirefin-v0.2.0-macos-x86_64.dmg",
                    "browser_download_url": "https://example.com/Wirefin-v0.2.0-macos-x86_64.dmg",
                    "size": 15000000
                },
                {
                    "name": "wirefin-v0.2.0-x86_64-pc-windows-msvc.zip",
                    "browser_download_url": "https://example.com/wirefin-v0.2.0-x86_64-pc-windows-msvc.zip",
                    "size": 13500000
                },
                {
                    "name": "Wirefin-v0.2.0-windows-x86_64-setup.exe",
                    "browser_download_url": "https://example.com/Wirefin-v0.2.0-windows-x86_64-setup.exe",
                    "size": 13800000
                },
                {
                    "name": "wirefin-v0.2.0-x86_64-unknown-linux-gnu.tar.gz",
                    "browser_download_url": "https://example.com/wirefin-v0.2.0-x86_64-unknown-linux-gnu.tar.gz",
                    "size": 22000000
                },
                {
                    "name": "wirefin-v0.2.0-linux-amd64.deb",
                    "browser_download_url": "https://example.com/wirefin-v0.2.0-linux-amd64.deb",
                    "size": 22100000
                },
                {
                    "name": "wirefin-v0.2.0-linux-arm64.deb",
                    "browser_download_url": "https://example.com/wirefin-v0.2.0-linux-arm64.deb",
                    "size": 22200000
                }
            ]
        }"#;
        let parsed = parse_update_manifest(json).unwrap();
        let name = parsed.asset_name.unwrap();
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        assert_eq!(name, "Wirefin-v0.2.0-macos-arm64.dmg");
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        assert_eq!(name, "Wirefin-v0.2.0-macos-x86_64.dmg");
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        assert_eq!(name, "Wirefin-v0.2.0-windows-x86_64-setup.exe");
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        assert_eq!(name, "wirefin-v0.2.0-linux-amd64.deb");
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        assert_eq!(name, "wirefin-v0.2.0-linux-arm64.deb");
    }

    #[test]
    fn github_asset_picker_never_confuses_darwin_with_windows_or_wrong_os() {
        let assets: Vec<Value> = serde_json::from_str(
            r#"[
                {"name": "wirefin-v0.2.0-aarch64-apple-darwin.tar.gz", "browser_download_url": "https://example.com/mac.tar.gz"},
                {"name": "Wirefin-v0.2.0-windows-x86_64-setup.exe", "browser_download_url": "https://example.com/win.exe"}
            ]"#,
        )
        .unwrap();
        let win_arm = pick_best_github_asset_for(&assets, "windows", "aarch64").unwrap();
        assert_eq!(
            win_arm.get("name").and_then(Value::as_str),
            Some("Wirefin-v0.2.0-windows-x86_64-setup.exe")
        );
        // No Linux asset exists -> must return None instead of downloading a macOS/Windows asset.
        assert!(pick_best_github_asset_for(&assets, "linux", "x86_64").is_none());
    }

    #[test]
    fn extracts_github_digest_and_parses_sha256sums() {
        let digest_asset: Value = serde_json::from_str(
            r#"{"name": "Wirefin.dmg", "digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#,
        )
        .unwrap();
        assert_eq!(
            extract_asset_sha256(&digest_asset).as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );

        let sums = "\
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  Wirefin-v0.2.0-macos-arm64.dmg\n\
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb *Wirefin-v0.2.0-windows-x86_64-setup.exe\n";
        assert_eq!(
            parse_sha256sums_for_asset(sums, "Wirefin-v0.2.0-windows-x86_64-setup.exe").as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        assert_eq!(parse_sha256sums_for_asset(sums, "other.deb"), None);
    }
}
