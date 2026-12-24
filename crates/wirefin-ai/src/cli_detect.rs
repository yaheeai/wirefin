//! Local AI CLI auto-discovery for macOS, Linux, and Windows.
//!
//! Scans `PATH` plus common user/package-manager binary directories (Homebrew, `~/.local/bin`,
//! npm/pnpm/bun/cargo/volta/nvm) so GUI launches outside a login shell still detect every
//! installed AI CLI accurately without hardcoding uninstalled tools.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{CliAgentConfig, CliAgentKind};

struct KnownCliSpec {
    id: &'static str,
    kind: CliAgentKind,
    display_name: &'static str,
    binaries: &'static [&'static str],
    extra_args: &'static [&'static str],
}

const KNOWN_CLI_SPECS: &[KnownCliSpec] = &[
    KnownCliSpec {
        id: "agy-cli",
        kind: CliAgentKind::Antigravity,
        display_name: "Antigravity CLI (agy)",
        binaries: &["agy"],
        extra_args: &[],
    },
    KnownCliSpec {
        id: "claude-cli",
        kind: CliAgentKind::ClaudeCode,
        display_name: "Claude Code",
        binaries: &["claude"],
        extra_args: &[],
    },
    KnownCliSpec {
        id: "codex-cli",
        kind: CliAgentKind::Codex,
        display_name: "Codex CLI",
        binaries: &["codex"],
        extra_args: &[],
    },
    KnownCliSpec {
        id: "gemini-cli",
        kind: CliAgentKind::GeminiCli,
        display_name: "Gemini CLI",
        binaries: &["gemini"],
        extra_args: &[],
    },
    KnownCliSpec {
        id: "qwen-cli",
        kind: CliAgentKind::Custom,
        display_name: "Qwen Code",
        binaries: &["qwen"],
        extra_args: &["-p"],
    },
    KnownCliSpec {
        id: "opencode-cli",
        kind: CliAgentKind::Custom,
        display_name: "OpenCode",
        binaries: &["opencode"],
        extra_args: &["run"],
    },
    KnownCliSpec {
        id: "kimi-cli",
        kind: CliAgentKind::Custom,
        display_name: "Kimi CLI",
        binaries: &["kimi"],
        extra_args: &["-p"],
    },
    KnownCliSpec {
        id: "cursor-agent-cli",
        kind: CliAgentKind::Custom,
        display_name: "Cursor Agent",
        binaries: &["cursor-agent"],
        extra_args: &["-p"],
    },
    KnownCliSpec {
        id: "aider-cli",
        kind: CliAgentKind::Custom,
        display_name: "Aider",
        binaries: &["aider"],
        extra_args: &["--yes-always", "--message"],
    },
    KnownCliSpec {
        id: "amp-cli",
        kind: CliAgentKind::Custom,
        display_name: "Amp CLI",
        binaries: &["amp"],
        extra_args: &["-x"],
    },
    KnownCliSpec {
        id: "goose-cli",
        kind: CliAgentKind::Custom,
        display_name: "Goose CLI",
        binaries: &["goose"],
        extra_args: &["run", "-t"],
    },
    KnownCliSpec {
        id: "cline-cli",
        kind: CliAgentKind::Custom,
        display_name: "Cline CLI",
        binaries: &["cline"],
        extra_args: &["-y"],
    },
    KnownCliSpec {
        id: "copilot-cli",
        kind: CliAgentKind::Custom,
        display_name: "GitHub Copilot CLI",
        binaries: &["copilot"],
        extra_args: &["-p"],
    },
    KnownCliSpec {
        id: "codebuddy-cli",
        kind: CliAgentKind::Custom,
        display_name: "CodeBuddy CLI",
        binaries: &["codebuddy"],
        extra_args: &["-p"],
    },
    KnownCliSpec {
        id: "kiro-cli",
        kind: CliAgentKind::Custom,
        display_name: "Kiro CLI",
        binaries: &["kiro-cli"],
        extra_args: &["chat", "--no-interactive"],
    },
    KnownCliSpec {
        id: "aichat-cli",
        kind: CliAgentKind::Custom,
        display_name: "AIChat",
        binaries: &["aichat"],
        extra_args: &[],
    },
    KnownCliSpec {
        id: "llm-cli",
        kind: CliAgentKind::Custom,
        display_name: "LLM CLI",
        binaries: &["llm"],
        extra_args: &[],
    },
    KnownCliSpec {
        id: "sgpt-cli",
        kind: CliAgentKind::Custom,
        display_name: "ShellGPT",
        binaries: &["sgpt"],
        extra_args: &[],
    },
];

/// Collects candidate binary search directories (`PATH` plus standard macOS/Linux/Windows locations).
pub fn cli_search_dirs() -> Vec<PathBuf> {
    let mut dirs_out: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut push_dir = |p: PathBuf| {
        if !p.as_os_str().is_empty() && seen.insert(p.clone()) {
            dirs_out.push(p);
        }
    };

    if let Some(path_os) = env::var_os("PATH") {
        for dir in env::split_paths(&path_os) {
            push_dir(dir);
        }
    }

    #[cfg(unix)]
    {
        for sys_dir in [
            "/opt/homebrew/bin",
            "/opt/homebrew/sbin",
            "/usr/local/bin",
            "/usr/bin",
        ] {
            push_dir(PathBuf::from(sys_dir));
        }
        if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
            for rel in [
                ".local/bin",
                ".gemini/antigravity/bin",
                "Library/Application Support/Antigravity/bin",
                ".codebuddy/bin",
                ".npm-global/bin",
                ".pnpm",
                "Library/pnpm",
                ".bun/bin",
                ".volta/bin",
                ".cargo/bin",
                "go/bin",
                ".asdf/shims",
                ".mise/shims",
            ] {
                push_dir(home.join(rel));
            }
            // Also probe nvm node versions (newest sorted descending)
            let nvm_dir = home.join(".nvm/versions/node");
            if let Ok(entries) = fs::read_dir(&nvm_dir) {
                let mut versions: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path().join("bin"))
                    .filter(|p| p.is_dir())
                    .collect();
                versions.sort();
                versions.reverse();
                for v in versions {
                    push_dir(v);
                }
            }
        }
    }

    #[cfg(windows)]
    {
        if let Some(appdata) = env::var_os("APPDATA").map(PathBuf::from) {
            push_dir(appdata.join("npm"));
        }
        if let Some(local) = env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            push_dir(local.join("pnpm"));
            push_dir(local.join("Programs"));
        }
        if let Some(profile) = env::var_os("USERPROFILE").map(PathBuf::from) {
            push_dir(profile.join(".cargo").join("bin"));
            push_dir(profile.join(".bun").join("bin"));
            push_dir(profile.join(".local").join("bin"));
        }
    }

    dirs_out
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn binary_candidates_for_platform(trimmed: &str, is_windows: bool) -> Vec<String> {
    if is_windows {
        let lower = trimmed.to_ascii_lowercase();
        if lower.ends_with(".exe")
            || lower.ends_with(".cmd")
            || lower.ends_with(".bat")
            || lower.ends_with(".com")
        {
            vec![trimmed.to_string()]
        } else {
            vec![
                format!("{trimmed}.exe"),
                format!("{trimmed}.cmd"),
                format!("{trimmed}.bat"),
                format!("{trimmed}.com"),
            ]
        }
    } else {
        vec![trimmed.to_string()]
    }
}

/// Resolves a binary name or explicit path against `search_dirs`.
pub fn resolve_binary_in_dirs(binary: &str, search_dirs: &[PathBuf]) -> Option<PathBuf> {
    let trimmed = binary.trim();
    if trimmed.is_empty() {
        return None;
    }
    let direct = Path::new(trimmed);
    if direct.components().count() > 1 {
        return is_executable_file(direct).then(|| direct.to_path_buf());
    }

    let candidates = binary_candidates_for_platform(trimmed, cfg!(windows));

    for dir in search_dirs {
        for cand in &candidates {
            let full = dir.join(cand);
            if is_executable_file(&full) {
                return Some(full);
            }
        }
    }
    None
}

/// Checks whether a configured CLI executable currently exists on this machine.
pub fn is_cli_installed(executable: &str) -> bool {
    let dirs = cli_search_dirs();
    resolve_binary_in_dirs(executable, &dirs).is_some()
}

/// Discovers all supported AI CLIs currently installed on this machine using `search_dirs`.
pub fn discover_cli_agents_in_dirs(search_dirs: &[PathBuf]) -> Vec<CliAgentConfig> {
    let mut found = Vec::new();
    for spec in KNOWN_CLI_SPECS {
        for bin in spec.binaries {
            if let Some(resolved) = resolve_binary_in_dirs(bin, search_dirs) {
                found.push(CliAgentConfig {
                    id: spec.id.to_string(),
                    kind: spec.kind,
                    display_name: spec.display_name.to_string(),
                    executable: resolved.to_string_lossy().to_string(),
                    extra_args: spec.extra_args.iter().map(|s| (*s).to_string()).collect(),
                    selected_model: None,
                    enabled: true,
                });
                break;
            }
        }
    }
    found
}

/// Discovers all supported AI CLIs installed on the current host.
pub fn discover_installed_cli_agents() -> Vec<CliAgentConfig> {
    let dirs = cli_search_dirs();
    discover_cli_agents_in_dirs(&dirs)
}

/// Synchronizes a persisted `cli_agents` list against the actually installed local CLIs:
/// - Keeps user `enabled` / `selected_model` / `extra_args` overrides for installed CLIs;
/// - Updates resolved executable paths for auto-detected CLIs;
/// - Drops stale auto-detected / legacy hardcoded entries that are not installed on this host;
/// - Preserves user-added custom CLIs whose executable resolves on disk.
pub fn sync_cli_agents_with_dirs(
    existing: &mut Vec<CliAgentConfig>,
    search_dirs: &[PathBuf],
) -> usize {
    let detected = discover_cli_agents_in_dirs(search_dirs);
    let known_ids: HashSet<&str> = KNOWN_CLI_SPECS.iter().map(|s| s.id).collect();
    let prev = std::mem::take(existing);

    let mut merged: Vec<CliAgentConfig> = Vec::new();
    for mut det in detected {
        if let Some(old) = prev.iter().find(|a| a.id == det.id) {
            det.enabled = old.enabled;
            det.selected_model = old.selected_model.clone();
            if !old.extra_args.is_empty() {
                det.extra_args = old.extra_args.clone();
            }
        }
        merged.push(det);
    }

    // Keep user-defined custom CLIs that are not in KNOWN_CLI_SPECS and still exist on disk
    for old in prev {
        if !known_ids.contains(old.id.as_str())
            && !merged.iter().any(|m| m.id == old.id)
            && resolve_binary_in_dirs(&old.executable, search_dirs).is_some()
        {
            merged.push(old);
        }
    }

    let count = merged.len();
    *existing = merged;
    count
}

/// Synchronizes `existing` against the local machine's installed AI CLIs.
pub fn sync_installed_cli_agents(existing: &mut Vec<CliAgentConfig>) -> usize {
    let dirs = cli_search_dirs();
    sync_cli_agents_with_dirs(existing, &dirs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_fake_exec(dir: &Path, name: &str) -> PathBuf {
        #[cfg(windows)]
        let file_name = format!("{name}.exe");
        #[cfg(not(windows))]
        let file_name = name.to_string();
        let p = dir.join(file_name);
        fs::write(&p, "#!/bin/sh\necho ok\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).unwrap();
        }
        p
    }

    #[test]
    fn discovers_only_actually_installed_clis_and_preserves_preferences() {
        let tmp = env::temp_dir().join(format!("wirefin-cli-detect-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let agy_path = make_fake_exec(&tmp, "agy");
        let claude_path = make_fake_exec(&tmp, "claude");
        let kimi_path = make_fake_exec(&tmp, "kimi");
        let custom_path = make_fake_exec(&tmp, "my-corp-ai");

        let mut list = vec![
            CliAgentConfig {
                id: "claude-cli".into(),
                kind: CliAgentKind::ClaudeCode,
                display_name: "Claude Code".into(),
                executable: "claude".into(),
                extra_args: Vec::new(),
                selected_model: Some("sonnet".into()),
                enabled: false,
            },
            // Uninstalled legacy hardcoded entry should be dropped
            CliAgentConfig {
                id: "codex-cli".into(),
                kind: CliAgentKind::Codex,
                display_name: "Codex CLI".into(),
                executable: "codex".into(),
                extra_args: Vec::new(),
                selected_model: None,
                enabled: true,
            },
            // Valid user custom CLI should be preserved
            CliAgentConfig {
                id: "custom-corp".into(),
                kind: CliAgentKind::Custom,
                display_name: "Corp AI".into(),
                executable: custom_path.to_string_lossy().to_string(),
                extra_args: vec!["--ask".into()],
                selected_model: None,
                enabled: true,
            },
        ];

        let count = sync_cli_agents_with_dirs(&mut list, std::slice::from_ref(&tmp));
        assert_eq!(count, 4);
        assert!(list.iter().all(|a| a.id != "codex-cli"));

        let agy = list.iter().find(|a| a.id == "agy-cli").unwrap();
        assert_eq!(agy.kind, CliAgentKind::Antigravity);
        assert_eq!(agy.executable, agy_path.to_string_lossy());
        assert!(agy.enabled);

        let claude = list.iter().find(|a| a.id == "claude-cli").unwrap();
        assert_eq!(claude.executable, claude_path.to_string_lossy());
        assert!(!claude.enabled);
        assert_eq!(claude.selected_model.as_deref(), Some("sonnet"));

        let kimi = list.iter().find(|a| a.id == "kimi-cli").unwrap();
        assert_eq!(kimi.executable, kimi_path.to_string_lossy());
        assert!(kimi.enabled);

        assert!(list.iter().any(|a| a.id == "custom-corp"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn windows_candidates_exclude_extensionless_shims() {
        let cands = binary_candidates_for_platform("claude", true);
        assert_eq!(
            cands,
            vec!["claude.exe", "claude.cmd", "claude.bat", "claude.com"]
        );
        assert!(!cands.iter().any(|c| c == "claude"));
        assert_eq!(
            binary_candidates_for_platform("codex.cmd", true),
            vec!["codex.cmd"]
        );
        assert_eq!(
            binary_candidates_for_platform("claude", false),
            vec!["claude"]
        );
    }
}
