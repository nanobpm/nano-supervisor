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
    /// `dotnet --list-runtimes` output, when dotnet ran.
    pub dotnet_runtimes: Option<String>,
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

/// Upper bound for one doctor probe. The doctor runs synchronously at worker
/// startup, so a stalled executable must never block the worker.
pub const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

fn run_capture(exe: &Path, args: &[&str], path: Option<&OsString>) -> Option<String> {
    run_capture_timeout(exe, args, path, PROBE_TIMEOUT)
}

/// Run `exe args`, returning stdout on success. A probe that exceeds
/// `timeout` is killed and reaped and counts as a failed probe (`None`).
fn run_capture_timeout(
    exe: &Path,
    args: &[&str],
    path: Option<&OsString>,
    timeout: std::time::Duration,
) -> Option<String> {
    use std::io::Read;
    use std::process::Stdio;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(p) = path {
        cmd.env("PATH", p);
    }
    let mut child = cmd.spawn().ok()?;
    // Drain stdout on a thread so a chatty probe cannot block on a full pipe.
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        let _ = tx.send(buf);
    });
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(20))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    // A grandchild may still hold the pipe open; never wait past the deadline.
    let left = deadline.saturating_duration_since(std::time::Instant::now());
    let out = rx
        .recv_timeout(left.max(std::time::Duration::from_millis(100)))
        .ok()?;
    status
        .success()
        .then(|| String::from_utf8_lossy(&out).into_owned())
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
    let dotnet_runtimes = dotnet
        .as_deref()
        .and_then(|d| run_capture(d, &["--list-runtimes"], path.as_ref()));
    Probe {
        rustup,
        toolchains,
        mold: find_on_path("mold", path.as_ref()),
        is_linux: cfg!(target_os = "linux"),
        dotnet_sdks,
        dotnet_runtimes,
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

/// net8.0 projects run on the `Microsoft.NETCore.App` 8.x runtime.
fn has_dotnet8_runtime(runtimes: &str) -> bool {
    // `Microsoft.NETCore.App 8.0.11 [/usr/share/dotnet/shared/Microsoft.NETCore.App]`
    runtimes.lines().any(|l| {
        let mut it = l.split_whitespace();
        it.next() == Some("Microsoft.NETCore.App") && it.next().is_some_and(|v| v.starts_with("8."))
    })
}

/// Building net8.0 projects needs an SDK of major 8 or newer (a .NET 10 SDK
/// builds net8.0 targets; the runtime is checked separately).
fn has_net8_capable_sdk(sdks: &str) -> bool {
    // `10.0.100 [/usr/share/dotnet/sdk]`
    sdks.lines().any(|l| {
        l.split_whitespace()
            .next()
            .and_then(|v| v.split('.').next())
            .and_then(|m| m.parse::<u32>().ok())
            .is_some_and(|m| m >= 8)
    })
}

/// The dotnet root the worker actually uses: the directory of the resolved
/// `dotnet` executable (following symlinks such as `/usr/bin/dotnet`).
fn dotnet_root(dotnet: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(dotnet)
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
}

/// Install command for a .NET 8 component that lands where the worker finds
/// it: into the existing dotnet root when there is one, otherwise into
/// `/usr/local/share/dotnet` with `dotnet` linked onto the default PATH.
fn dotnet_fix(root: Option<&Path>, runtime_only: bool) -> String {
    let kind = if runtime_only {
        " --runtime dotnet"
    } else {
        ""
    };
    let script = "curl -sSL https://dot.net/v1/dotnet-install.sh -o /tmp/dotnet-install.sh";
    match root {
        Some(r) => format!(
            "{script} && sudo bash /tmp/dotnet-install.sh --channel 8.0{kind} --install-dir '{}'",
            r.display()
        ),
        None => format!(
            "{script} && sudo bash /tmp/dotnet-install.sh --channel 8.0{kind} --install-dir /usr/local/share/dotnet && sudo ln -sf /usr/local/share/dotnet/dotnet /usr/local/bin/dotnet"
        ),
    }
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
    let root = p.dotnet.as_deref().and_then(dotnet_root);
    let missing = |what: &str| {
        if p.dotnet.is_none() {
            "dotnet not on the job PATH".to_string()
        } else {
            format!("{what} not installed")
        }
    };
    let ok = p
        .dotnet_runtimes
        .as_deref()
        .is_some_and(has_dotnet8_runtime);
    checks.push(Check {
        name: ".NET 8 runtime".into(),
        ok,
        detail: if ok {
            "installed".into()
        } else {
            missing("Microsoft.NETCore.App 8.x")
        },
        fix: (!ok).then(|| dotnet_fix(root.as_deref(), true)),
    });
    let ok = p.dotnet_sdks.as_deref().is_some_and(has_net8_capable_sdk);
    checks.push(Check {
        name: ".NET SDK (8+)".into(),
        ok,
        detail: if ok {
            "installed".into()
        } else {
            missing("a .NET SDK >= 8")
        },
        fix: (!ok).then(|| dotnet_fix(root.as_deref(), false)),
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
            dotnet_runtimes: Some("Microsoft.NETCore.App 8.0.11 [/x]\n".into()),
        };
        let checks = evaluate(&p, &wanted_toolchains(Some("1.99.0, ")));
        assert!(checks.iter().all(|c| c.ok), "{checks:?}");
    }

    #[test]
    fn sdk10_with_runtime8_passes() {
        let p = Probe {
            dotnet: Some("/usr/bin/dotnet".into()),
            dotnet_sdks: Some("10.0.100 [/x/sdk]\n".into()),
            dotnet_runtimes: Some("Microsoft.NETCore.App 8.0.11 [/x]\n".into()),
            ..Default::default()
        };
        let checks = evaluate(&p, &[]);
        assert!(
            checks
                .iter()
                .filter(|c| c.name.contains(".NET"))
                .all(|c| c.ok),
            "{checks:?}"
        );
    }

    #[test]
    fn runtime_and_sdk_detected_separately() {
        assert!(!has_dotnet8_runtime("Microsoft.NETCore.App 10.0.0 [/x]\n"));
        assert!(!has_dotnet8_runtime(
            "Microsoft.AspNetCore.App 8.0.11 [/x]\n"
        ));
        assert!(has_dotnet8_runtime("Microsoft.NETCore.App 8.0.11 [/x]\n"));
        assert!(!has_net8_capable_sdk("6.0.100 [/x]\n7.0.1 [/x]\n"));
        assert!(has_net8_capable_sdk("8.0.404 [/x]\n"));
        assert!(has_net8_capable_sdk("10.0.100 [/x]\n"));
        assert!(!has_net8_capable_sdk("garbage\n"));
    }

    #[test]
    fn runtime_only_host_fails_sdk_check() {
        let p = Probe {
            dotnet: Some("/nonexistent/dotnet".into()),
            dotnet_sdks: Some(String::new()),
            dotnet_runtimes: Some("Microsoft.NETCore.App 8.0.11 [/x]\n".into()),
            ..Default::default()
        };
        let checks = evaluate(&p, &[]);
        let sdk = checks.iter().find(|c| c.name == ".NET SDK (8+)").unwrap();
        assert!(!sdk.ok);
        assert!(
            checks
                .iter()
                .find(|c| c.name == ".NET 8 runtime")
                .unwrap()
                .ok
        );
    }

    #[test]
    fn dotnet_fix_targets_the_workers_dotnet_root() {
        let f = dotnet_fix(Some(Path::new("/usr/lib/dotnet")), false);
        assert!(
            f.contains("--install-dir '/usr/lib/dotnet'") && !f.contains("--runtime"),
            "{f}"
        );
        let f = dotnet_fix(None, true);
        assert!(
            f.contains("--runtime dotnet")
                && f.contains("ln -sf /usr/local/share/dotnet/dotnet /usr/local/bin/dotnet"),
            "{f}"
        );
    }

    #[test]
    fn probe_times_out_and_counts_as_failed() {
        let start = std::time::Instant::now();
        let out = run_capture_timeout(
            Path::new("/bin/sh"),
            &["-c", "sleep 30"],
            None,
            std::time::Duration::from_millis(200),
        );
        assert!(out.is_none());
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        let out = run_capture_timeout(
            Path::new("/bin/sh"),
            &["-c", "echo hi"],
            None,
            PROBE_TIMEOUT,
        );
        assert_eq!(out.as_deref(), Some("hi\n"));
    }
}
