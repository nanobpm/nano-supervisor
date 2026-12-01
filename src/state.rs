//! Daemon state read from disk: the c8ctl-nano state home and the `config.json`
//! hires map, plus the rank×capability job-type matrix each hire subscribes to.
//!
//! This mirrors the Node plugin (`c8ctl-plugin.js`): the state home is
//! `$C8CTL_NANO_HOME`, else the platform data dir (`~/.local/share/c8ctl-nano`
//! on Linux and — since #100 — macOS, with a legacy
//! `~/Library/Application Support/c8ctl-nano` fallback), and hires
//! live under `config.json`'s `hires` object keyed by name.

use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::Deserialize;

/// The transport a hire's harness speaks. `pipe` feeds the agent a JSON job
/// payload on stdin; `acp` drives it over the Agent Client Protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Pipe,
    Acp,
}

impl Protocol {
    fn parse(raw: &str) -> Protocol {
        match raw.trim().to_ascii_lowercase().as_str() {
            "acp" => Protocol::Acp,
            // Tolerant like the Node plugin: an unknown/legacy value falls back
            // to the safe `pipe` default rather than failing the whole hire.
            _ => Protocol::Pipe,
        }
    }

    /// Parse a protocol override token (`acp`/`pipe`), returning `None` for an
    /// unrecognised value so the caller keeps the hire's configured protocol
    /// rather than forcing a wrong one. Used for the `NANO_AGENTIC_PROTOCOL`
    /// harness override (issue #10), which must not silently coerce a typo to
    /// `pipe` the way the tolerant hire-field parse does.
    pub fn parse_override(raw: &str) -> Option<Protocol> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "acp" => Some(Protocol::Acp),
            "pipe" => Some(Protocol::Pipe),
            _ => None,
        }
    }
}

/// One hire (persisted agent profile) from `config.json`.
#[derive(Debug, Clone)]
pub struct Hire {
    pub name: String,
    pub rank: String,
    pub command: String,
    pub args: Vec<String>,
    pub model: String,
    pub capabilities: Vec<String>,
    pub protocol: Protocol,
    /// Sandbox mode. The MVP daemon only runs the `none` (host) sandbox; a
    /// container sandbox is refused up front.
    pub sandbox: String,
    pub env: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawHire {
    #[serde(default)]
    rank: String,
    #[serde(default)]
    command: String,
    #[serde(default)]
    args: Option<Vec<String>>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    capabilities: Option<Vec<String>>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    sandbox: Option<String>,
    #[serde(default)]
    env: Option<std::collections::BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct Config {
    #[serde(default)]
    hires: std::collections::BTreeMap<String, RawHire>,
}

/// The c8ctl-nano state home (`$C8CTL_NANO_HOME` or the platform default).
///
/// This is where `config.json` (hires) and `connection.json` live. On macOS the
/// default is now the space-free `~/.local/share/c8ctl-nano` (matching Linux,
/// issue #100), but an existing install whose state still lives in the legacy
/// `~/Library/Application Support/c8ctl-nano` (and has no new-style dir yet)
/// keeps reading it there, so hires/config keep working after an upgrade.
/// Agent workspaces never follow that legacy fallback — see [`workspace_home`].
///
/// Divergence from the Node plugin (`c8ctl-plugin.js`): the plugin still
/// defaults to the legacy macOS path; the legacy-dir fallback here keeps both
/// reading the same `config.json` on existing installs.
pub fn state_home() -> Option<PathBuf> {
    resolve_state_home(&env_lookup, cfg!(target_os = "macos"), &|p| p.exists())
}

/// Root under which agent job workspaces (`agent-runs/…`) are created:
/// `$C8CTL_NANO_HOME` when set, else the space-free platform default
/// (`~/.local/share/c8ctl-nano`, honouring `$XDG_DATA_HOME`). Unlike
/// [`state_home`] it never resolves to the legacy macOS
/// `~/Library/Application Support` path, whose space breaks many builds
/// (jemalloc `configure`, npx wrappers, `%20`-encoded URLs, …).
pub fn workspace_home() -> Option<PathBuf> {
    resolve_workspace_home(&env_lookup)
}

/// The legacy macOS state home (`~/Library/Application Support/c8ctl-nano`).
pub fn legacy_macos_state_home(home: &std::path::Path) -> PathBuf {
    home.join("Library/Application Support/c8ctl-nano")
}

/// True when `path` contains any whitespace character.
pub fn path_has_whitespace(path: &std::path::Path) -> bool {
    path.to_string_lossy().chars().any(char::is_whitespace)
}

/// Startup warning text for a workspace root containing whitespace, or `None`
/// when the path is space-free.
/// `remedy` names how to change the root for the calling command (the worker
/// honours `C8CTL_NANO_HOME`; the daemon only `--runs-dir`).
pub fn whitespace_warning(path: &std::path::Path, remedy: &str) -> Option<String> {
    path_has_whitespace(path).then(|| {
        format!(
            "agent workspace root {} contains whitespace, which breaks many builds agents run; \
             {remedy}",
            path.display()
        )
    })
}

/// Remedy text for `c8ctl nano work`, whose workspace root follows `C8CTL_NANO_HOME`.
pub const WORK_WHITESPACE_REMEDY: &str =
    "set C8CTL_NANO_HOME (or --runs-dir) to a path without spaces";
/// Remedy text for the daemon, whose runs dir is controlled only by `--runs-dir`.
pub const DAEMON_WHITESPACE_REMEDY: &str = "pass --runs-dir with a path without spaces";

/// State files whose presence marks a directory as holding c8ctl-nano state.
const STATE_FILES: &[&str] = &["config.json", "connection.json"];

fn env_lookup(key: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(key).filter(|v| !v.is_empty())
}

fn default_data_home(env: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> Option<PathBuf> {
    let home = env("HOME")?;
    let base = match env("XDG_DATA_HOME") {
        Some(x) => PathBuf::from(x),
        None => PathBuf::from(home).join(".local/share"),
    };
    Some(base.join("c8ctl-nano"))
}

fn resolve_workspace_home(env: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> Option<PathBuf> {
    if let Some(o) = env("C8CTL_NANO_HOME") {
        return Some(PathBuf::from(o));
    }
    default_data_home(env)
}

fn resolve_state_home(
    env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
    macos: bool,
    exists: &dyn Fn(&std::path::Path) -> bool,
) -> Option<PathBuf> {
    if let Some(o) = env("C8CTL_NANO_HOME") {
        return Some(PathBuf::from(o));
    }
    let new = default_data_home(env)?;
    // Key on state FILES, not the directory: worker workspaces are created
    // under the new dir (`agent-runs/…`), so its mere existence must not flip
    // an existing install away from its legacy hires/pin.
    let has_state = |d: &std::path::Path| STATE_FILES.iter().any(|f| exists(&d.join(f)));
    if macos && !has_state(&new) {
        let legacy = legacy_macos_state_home(std::path::Path::new(&env("HOME")?));
        if has_state(&legacy) {
            return Some(legacy);
        }
    }
    Some(new)
}

/// Path to `config.json` under the state home.
pub fn config_file() -> Option<PathBuf> {
    state_home().map(|d| d.join("config.json"))
}

/// Read and normalize the hires map from a specific `config.json` path. A
/// missing file yields an empty list; a malformed file is an error the caller
/// surfaces. The daemon composes this with [`config_file`].
pub fn read_hires_from(path: &std::path::Path) -> Result<Vec<Hire>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let cfg: Config =
        serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))?;
    let mut hires = Vec::new();
    for (name, raw) in cfg.hires {
        hires.push(normalize(name, raw));
    }
    hires.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(hires)
}

fn normalize(name: String, raw: RawHire) -> Hire {
    Hire {
        rank: raw.rank.trim().to_ascii_lowercase(),
        command: raw.command.trim().to_string(),
        args: raw.args.unwrap_or_default(),
        model: raw.model.unwrap_or_default().trim().to_string(),
        capabilities: normalize_capabilities(raw.capabilities.unwrap_or_default()),
        protocol: Protocol::parse(raw.protocol.as_deref().unwrap_or("pipe")),
        sandbox: raw
            .sandbox
            .unwrap_or_else(|| "none".into())
            .trim()
            .to_ascii_lowercase(),
        env: raw.env.unwrap_or_default(),
        name,
    }
}

/// Deduplicate, trim, lowercase and sort capability tokens (canonical order so
/// the combined job type is predictable), matching the Node plugin.
pub fn normalize_capabilities(caps: Vec<String>) -> Vec<String> {
    let set: BTreeSet<String> = caps
        .into_iter()
        .map(|c| c.trim().to_ascii_lowercase())
        .filter(|c| !c.is_empty())
        .collect();
    set.into_iter().collect()
}

/// The job-type matrix a hire subscribes to, from its rank and sorted
/// capabilities `[c1, c2, ...]`:
///   - `rank`                  (rank alone)
///   - `rank:c1`, `rank:c2`    (rank + a single capability, "spread")
///   - `rank:c1+c2+...`        (rank + all capabilities combined; only when >1)
pub fn job_type_matrix(rank: &str, capabilities: &[String]) -> Vec<String> {
    let mut tokens = vec![rank.to_string()];
    for c in capabilities {
        tokens.push(format!("{rank}:{c}"));
    }
    if capabilities.len() > 1 {
        tokens.push(format!("{rank}:{}", capabilities.join("+")));
    }
    // Dedup while preserving order.
    let mut seen = BTreeSet::new();
    tokens
        .into_iter()
        .filter(|t| seen.insert(t.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matrix_rank_only() {
        assert_eq!(job_type_matrix("senior", &[]), vec!["senior"]);
    }

    #[test]
    fn matrix_spread_and_combined() {
        let caps = normalize_capabilities(vec!["Review".into(), "feature".into()]);
        // Normalized/sorted: ["feature", "review"].
        assert_eq!(
            job_type_matrix("senior", &caps),
            vec![
                "senior",
                "senior:feature",
                "senior:review",
                "senior:feature+review",
            ]
        );
    }

    #[test]
    fn matrix_single_cap_has_no_combined() {
        let caps = normalize_capabilities(vec!["pr-review".into()]);
        assert_eq!(
            job_type_matrix("senior", &caps),
            vec!["senior", "senior:pr-review"]
        );
    }

    #[test]
    fn protocol_defaults_to_pipe() {
        assert_eq!(Protocol::parse("weird"), Protocol::Pipe);
        assert_eq!(Protocol::parse("ACP"), Protocol::Acp);
        assert_eq!(Protocol::parse(" pipe "), Protocol::Pipe);
    }

    #[test]
    fn reads_hires_from_config() {
        let dir = std::env::temp_dir().join(format!("nano-state-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        std::fs::write(
            &path,
            r#"{"hires":{"coder":{"rank":"Senior","command":"nano-coder","capabilities":["pr-review"],"protocol":"acp"}}}"#,
        )
        .unwrap();
        let hires = read_hires_from(&path).unwrap();
        assert_eq!(hires.len(), 1);
        let h = &hires[0];
        assert_eq!(h.name, "coder");
        assert_eq!(h.rank, "senior");
        assert_eq!(h.protocol, Protocol::Acp);
        assert_eq!(h.capabilities, vec!["pr-review"]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn missing_config_is_empty() {
        let path = std::env::temp_dir().join("nano-state-does-not-exist.json");
        assert!(read_hires_from(&path).unwrap().is_empty());
    }

    fn env_of(
        pairs: &'static [(&'static str, &'static str)],
    ) -> impl Fn(&str) -> Option<std::ffi::OsString> {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).into())
        }
    }

    #[test]
    fn macos_default_has_no_whitespace() {
        let env = env_of(&[("HOME", "/Users/a b")]);
        let ws = resolve_workspace_home(&env).unwrap();
        assert_eq!(ws, PathBuf::from("/Users/a b/.local/share/c8ctl-nano"));
        // Fresh macOS install: state home is the space-free default too.
        let env = env_of(&[("HOME", "/Users/ab")]);
        let st = resolve_state_home(&env, true, &|_| false).unwrap();
        assert_eq!(st, PathBuf::from("/Users/ab/.local/share/c8ctl-nano"));
        assert!(!path_has_whitespace(&st));
        assert!(!path_has_whitespace(&resolve_workspace_home(&env).unwrap()));
    }

    #[test]
    fn override_wins_everywhere() {
        let env = env_of(&[("HOME", "/Users/ab"), ("C8CTL_NANO_HOME", "/x/y")]);
        assert_eq!(resolve_workspace_home(&env).unwrap(), PathBuf::from("/x/y"));
        assert_eq!(
            resolve_state_home(&env, true, &|_| true).unwrap(),
            PathBuf::from("/x/y")
        );
    }

    #[test]
    fn legacy_macos_dir_keeps_config_but_not_workspaces() {
        let env = env_of(&[("HOME", "/Users/ab")]);
        let legacy = PathBuf::from("/Users/ab/Library/Application Support/c8ctl-nano");
        let l2 = legacy.join("config.json");
        let st = resolve_state_home(&env, true, &move |p| p == l2.as_path()).unwrap();
        assert_eq!(st, legacy);
        // A connection pin alone also keeps the legacy dir selected.
        let l3 = legacy.join("connection.json");
        let st = resolve_state_home(&env, true, &move |p| p == l3.as_path()).unwrap();
        assert_eq!(st, legacy);
        // Regression: creating workspaces under the new root (the dir and
        // `agent-runs/` exist, but no state files) must not switch away.
        let new = PathBuf::from("/Users/ab/.local/share/c8ctl-nano");
        let (n2, l4) = (new.clone(), legacy.join("config.json"));
        let st = resolve_state_home(&env, true, &move |p| {
            p == n2.as_path() || p == n2.join("agent-runs").as_path() || p == l4.as_path()
        })
        .unwrap();
        assert_eq!(st, legacy);
        // Workspaces stay space-free regardless.
        let ws = resolve_workspace_home(&env).unwrap();
        assert!(!path_has_whitespace(&ws));
        // Once the new dir holds state it wins over the legacy one.
        let st = resolve_state_home(&env, true, &|_| true).unwrap();
        assert_eq!(st, PathBuf::from("/Users/ab/.local/share/c8ctl-nano"));
        // Non-macOS never consults the legacy dir.
        let st = resolve_state_home(&env, false, &|_| true).unwrap();
        assert_eq!(st, PathBuf::from("/Users/ab/.local/share/c8ctl-nano"));
    }

    #[test]
    fn whitespace_warning_names_path_and_override() {
        let w = whitespace_warning(std::path::Path::new("/a b/c"), WORK_WHITESPACE_REMEDY).unwrap();
        assert!(w.contains("/a b/c") && w.contains("C8CTL_NANO_HOME"));
        let d =
            whitespace_warning(std::path::Path::new("/a b/c"), DAEMON_WHITESPACE_REMEDY).unwrap();
        assert!(d.contains("--runs-dir") && !d.contains("C8CTL_NANO_HOME"));
        assert!(
            whitespace_warning(std::path::Path::new("/ab/c"), WORK_WHITESPACE_REMEDY).is_none()
        );
    }
}
