//! Agent-job toolchain environment and the toolchain doctor (issue #102).
//!
//! Agent jobs on worker hosts need the toolchains the target repos expect:
//!
//! - **Rust:** the rustup proxies (and `wasm-pack` etc.) live in
//!   `~/.cargo/bin`. A daemon started from a service manager often has no
//!   `~/.cargo/bin` on its PATH, or has `/usr/bin/cargo` (a distro cargo with
//!   no `rustup`) ahead of it, so a repo pinned via `rust-toolchain.toml` and a
//!   `make fmt` that calls `rustup` fail. [`job_path`] puts `~/.cargo/bin` at
//!   the FRONT of the job PATH.
//! - **.NET:** `dotnet restore` fails (NU1900) when `~/.nuget/packages` / the
//!   NuGet http-cache are not writable from the agent sandbox.
//!   [`toolchain_env`] points `NUGET_PACKAGES`, `NUGET_HTTP_CACHE_PATH` and
//!   `DOTNET_CLI_HOME` at per-job directories under the run directory, which
//!   is already inside the agent's writable root.
//!
//! [`doctor`] checks the host for the toolchains known repos pin and prints the
//! exact install command for anything missing. It runs at worker startup (as
//! warnings) and on demand via `supervisor doctor`.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Rust toolchains pinned (via `rust-toolchain.toml`) by repos the fleet
/// works on. Extend with `NANO_DOCTOR_RUST_TOOLCHAINS` (comma-separated).
pub const KNOWN_RUST_TOOLCHAINS: &[&str] = &["1.99.0", "nightly-2026-06-26"];

/// `~/.cargo/bin` (honouring `$CARGO_HOME`).
pub fn cargo_bin(home: Option<&Path>, cargo_home: Option<&Path>) -> Option<PathBuf> {
    match cargo_home {
        Some(c) if !c.as_os_str().is_empty() => Some(c.join("bin")),
        _ => home
            .filter(|h| !h.as_os_str().is_empty())
            .map(|h| h.join(".cargo/bin")),
    }
}

/// The job PATH: `cargo_bin` first, then the inherited PATH with any other
/// occurrence of `cargo_bin` removed, so `/usr/bin/cargo` can never shadow
/// the rustup proxy.
pub fn job_path(cargo_bin: &Path, inherited: Option<&OsString>) -> Option<OsString> {
    let mut parts = vec![cargo_bin.to_path_buf()];
    if let Some(p) = inherited {
        parts.extend(std::env::split_paths(p).filter(|e| e != cargo_bin));
    }
    std::env::join_paths(parts).ok()
}

/// Per-job writable NuGet / dotnet dirs under `run_dir`.
pub fn dotnet_env(run_dir: &Path) -> Vec<(String, String)> {
    let root = run_dir.join("toolchain");
    let s = |p: PathBuf| p.to_string_lossy().into_owned();
    vec![
        ("NUGET_PACKAGES".into(), s(root.join("nuget/packages"))),
        (
            "NUGET_HTTP_CACHE_PATH".into(),
            s(root.join("nuget/http-cache")),
        ),
        ("DOTNET_CLI_HOME".into(), s(root.join("dotnet-home"))),
    ]
}

/// The toolchain env for an agent job, built from the daemon's environment.
/// Pushed beneath the hire env, so a hire can still override any of it.
pub fn toolchain_env(run_dir: &Path) -> Vec<(String, String)> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let cargo_home = std::env::var_os("CARGO_HOME").map(PathBuf::from);
    toolchain_env_from(
        run_dir,
        home.as_deref(),
        cargo_home.as_deref(),
        std::env::var_os("PATH").as_ref(),
    )
}

pub fn toolchain_env_from(
    run_dir: &Path,
    home: Option<&Path>,
    cargo_home: Option<&Path>,
    inherited_path: Option<&OsString>,
) -> Vec<(String, String)> {
    let mut env = Vec::new();
    if let Some(bin) = cargo_bin(home, cargo_home) {
        if let Some(p) = job_path(&bin, inherited_path) {
            env.push(("PATH".into(), p.to_string_lossy().into_owned()));
        }
    }
    env.extend(dotnet_env(run_dir));
    env
}

/// One doctor finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub name: String,
    pub ok: bool,
    pub detail: String,
    /// Exact install command when the check failed.
    pub fix: Option<String>,
}

/// Probe results the doctor evaluates; separated from the probing so the
/// verdict logic is unit-testable.
#[derive(Debug, Default, Clone)]
pub struct Probe {
    pub rustup: Option<PathBuf>,
    /// `rustup toolchain list` output, when rustup ran.
    pub toolchains: Option<String>,
    pub mold: Option<PathBuf>,
    pub is_linux: bool,
    /// `dotnet --list-sdks` output, when dotnet ran.
    pub dotnet_sdks: Option<String>,
    pub dotnet: Option<PathBuf>,
}

fn find_on_path(bin: &str, path: Option<&OsString>) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    std::env::split_paths(path?).map(|d| d.join(bin)).find(|c| {
        std::fs::metadata(c)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    })
}

fn run_capture(exe: &Path, args: &[&str], path: Option<&OsString>) -> Option<String> {
    let mut cmd = std::process::Command::new(exe);
    cmd.args(args).stdin(std::process::Stdio::null());
    if let Some(p) = path {
        cmd.env("PATH", p);
    }
    let out = cmd.output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Probe the host using the same PATH an agent job gets.
pub fn probe() -> Probe {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let cargo_home = std::env::var_os("CARGO_HOME").map(PathBuf::from);
    let inherited = std::env::var_os("PATH");
    let path = cargo_bin(home.as_deref(), cargo_home.as_deref())
        .and_then(|b| job_path(&b, inherited.as_ref()))
        .or(inherited);
    let rustup = find_on_path("rustup", path.as_ref());
    let toolchains = rustup
        .as_deref()
        .and_then(|r| run_capture(r, &["toolchain", "list"], path.as_ref()));
    let dotnet = find_on_path("dotnet", path.as_ref());
    let dotnet_sdks = dotnet
        .as_deref()
        .and_then(|d| run_capture(d, &["--list-sdks"], path.as_ref()));
    Probe {
        rustup,
        toolchains,
        mold: find_on_path("mold", path.as_ref()),
        is_linux: cfg!(target_os = "linux"),
        dotnet_sdks,
        dotnet,
    }
}

/// Toolchains the doctor expects: the built-in list plus
/// `NANO_DOCTOR_RUST_TOOLCHAINS`.
pub fn wanted_toolchains(extra: Option<&str>) -> Vec<String> {
    let mut v: Vec<String> = KNOWN_RUST_TOOLCHAINS
        .iter()
        .map(|s| s.to_string())
        .collect();
    for t in extra
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        if !v.iter().any(|x| x == t) {
            v.push(t.to_string());
        }
    }
    v
}

fn has_toolchain(list: &str, want: &str) -> bool {
    // `rustup toolchain list` lines look like `1.99.0-x86_64-unknown-linux-gnu (default)`.
    list.lines().any(|l| {
        let name = l.split_whitespace().next().unwrap_or("");
        name == want || name.starts_with(&format!("{want}-"))
    })
}

/// Agent jobs run `dotnet restore`/`build`/`test` on net8.0 projects, which
/// need an SDK (a runtime alone cannot build). An 8.x SDK also bundles the
/// net8.0 runtime the tests run on.
fn has_dotnet8_sdk(sdks: &str) -> bool {
    // `8.0.404 [/usr/share/dotnet/sdk]`
    sdks.lines().any(|l| {
        l.split_whitespace()
            .next()
            .is_some_and(|v| v.starts_with("8."))
    })
}

/// Evaluate a probe into checks.
pub fn evaluate(p: &Probe, wanted: &[String]) -> Vec<Check> {
    let mut checks = Vec::new();
    let rustup_fix =
        "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y".to_string();
    checks.push(match &p.rustup {
        Some(r) => Check {
            name: "rustup".into(),
            ok: true,
            detail: format!("on the job PATH at {}", r.display()),
            fix: None,
        },
        None => Check {
            name: "rustup".into(),
            ok: false,
            detail: "not on the job PATH (~/.cargo/bin)".into(),
            fix: Some(rustup_fix),
        },
    });
    for t in wanted {
        let ok = p.toolchains.as_deref().is_some_and(|l| has_toolchain(l, t));
        checks.push(Check {
            name: format!("rust toolchain {t}"),
            ok,
            detail: if ok {
                "installed".into()
            } else if p.rustup.is_none() {
                "not checked (no rustup)".into()
            } else {
                "not installed".into()
            },
            fix: (!ok).then(|| format!("rustup toolchain install {t} --component rustfmt,clippy")),
        });
    }
    if p.is_linux {
        checks.push(Check {
            name: "mold".into(),
            ok: p.mold.is_some(),
            detail: match &p.mold {
                Some(m) => format!("at {}", m.display()),
                None => "not on the job PATH".into(),
            },
            fix: p
                .mold
                .is_none()
                .then(|| "sudo apt-get install -y mold".into()),
        });
    }
    let ok = p.dotnet_sdks.as_deref().is_some_and(has_dotnet8_sdk);
    checks.push(Check {
        name: ".NET 8 SDK".into(),
        ok,
        detail: if ok {
            "installed".into()
        } else if p.dotnet.is_none() {
            "dotnet not on the job PATH".into()
        } else {
            "no .NET 8.x SDK installed (`dotnet --list-sdks`)".into()
        },
        fix: (!ok).then(|| {
            "curl -sSL https://dot.net/v1/dotnet-install.sh | bash -s -- --channel 8.0".into()
        }),
    });
    checks
}

/// Probe the host and evaluate.
pub fn doctor() -> Vec<Check> {
    let extra = std::env::var("NANO_DOCTOR_RUST_TOOLCHAINS").ok();
    evaluate(&probe(), &wanted_toolchains(extra.as_deref()))
}

/// Render one check as a report line.
pub fn render(c: &Check) -> String {
    match (&c.fix, c.ok) {
        (_, true) => format!("ok      {}: {}", c.name, c.detail),
        (Some(f), false) => format!("MISSING {}: {} — install: {f}", c.name, c.detail),
        (None, false) => format!("MISSING {}: {}", c.name, c.detail),
    }
}

/// `supervisor doctor`: print every check; exit status 1 when any is missing.
pub fn doctor_cmd() -> anyhow::Result<()> {
    let checks = doctor();
    for c in &checks {
        println!("{}", render(c));
    }
    if checks.iter().any(|c| !c.ok) {
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cargo_bin_leads_and_is_deduped() {
        let bin = PathBuf::from("/h/.cargo/bin");
        let inh = OsString::from("/usr/bin:/h/.cargo/bin:/bin");
        let p = job_path(&bin, Some(&inh)).unwrap();
        assert_eq!(p, OsString::from("/h/.cargo/bin:/usr/bin:/bin"));
    }

    #[test]
    fn cargo_home_overrides_home() {
        assert_eq!(
            cargo_bin(Some(Path::new("/h")), Some(Path::new("/c"))),
            Some(PathBuf::from("/c/bin"))
        );
        assert_eq!(
            cargo_bin(Some(Path::new("/h")), None),
            Some(PathBuf::from("/h/.cargo/bin"))
        );
        assert_eq!(cargo_bin(None, None), None);
    }

    #[test]
    fn env_has_path_and_writable_nuget_dirs_under_run_dir() {
        let env = toolchain_env_from(
            Path::new("/runs/r1"),
            Some(Path::new("/h")),
            None,
            Some(&OsString::from("/usr/bin")),
        );
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("PATH"), Some("/h/.cargo/bin:/usr/bin"));
        for k in ["NUGET_PACKAGES", "NUGET_HTTP_CACHE_PATH", "DOTNET_CLI_HOME"] {
            assert!(get(k).unwrap().starts_with("/runs/r1/toolchain/"), "{k}");
        }
    }

    #[test]
    fn doctor_reports_missing_with_install_commands() {
        let p = Probe {
            is_linux: true,
            ..Default::default()
        };
        let checks = evaluate(&p, &wanted_toolchains(None));
        assert!(checks.iter().all(|c| !c.ok && c.fix.is_some()));
        assert!(checks.iter().any(|c| c.name == "mold"));
        assert!(render(&checks[0]).contains("install: curl"));
    }

    #[test]
    fn doctor_passes_a_provisioned_host() {
        let p = Probe {
            rustup: Some("/h/.cargo/bin/rustup".into()),
            toolchains: Some(
                "stable-x86_64-unknown-linux-gnu (default)\n1.99.0-x86_64-unknown-linux-gnu\nnightly-2026-06-26-x86_64-unknown-linux-gnu\n".into(),
            ),
            mold: Some("/usr/bin/mold".into()),
            is_linux: true,
            dotnet: Some("/usr/bin/dotnet".into()),
            dotnet_sdks: Some("8.0.404 [/usr/share/dotnet/sdk]\n".into()),
        };
        let checks = evaluate(&p, &wanted_toolchains(Some("1.99.0, ")));
        assert!(checks.iter().all(|c| c.ok), "{checks:?}");
    }

    #[test]
    fn dotnet10_sdk_alone_is_not_net8() {
        assert!(!has_dotnet8_sdk("10.0.100 [/x]\n"));
        assert!(has_dotnet8_sdk("10.0.100 [/x]\n8.0.404 [/x]\n"));
    }

    #[test]
    fn runtime_only_host_fails_and_fix_installs_sdk() {
        // A host with only the runtime reports no SDKs.
        let p = Probe {
            rustup: None,
            toolchains: None,
            mold: None,
            is_linux: false,
            dotnet: Some("/usr/bin/dotnet".into()),
            dotnet_sdks: Some(String::new()),
        };
        let c = evaluate(&p, &[])
            .into_iter()
            .find(|c| c.name == ".NET 8 SDK")
            .unwrap();
        assert!(!c.ok);
        let fix = c.fix.unwrap();
        assert!(
            fix.contains("--channel 8.0") && !fix.contains("--runtime"),
            "{fix}"
        );
    }
}
