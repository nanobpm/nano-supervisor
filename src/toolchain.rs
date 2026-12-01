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
//!   `DOTNET_CLI_HOME` at per-job directories inside the agent's workspace
//!   (the sandbox's writable root): `<run>/repo/.git/nano-toolchain` for a
//!   repository job (never tracked by git), else `<run>/toolchain`.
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
    match inherited {
        Some(p) => parts.extend(std::env::split_paths(p).filter(|e| e != cargo_bin)),
        // An unset PATH means "the OS default search path"; exporting only
        // cargo_bin would hide `sh`, `git` and system-installed hires.
        None => parts.extend(
            DEFAULT_SYSTEM_PATH
                .iter()
                .map(PathBuf::from)
                .filter(|e| e != cargo_bin),
        ),
    }
    std::env::join_paths(parts).ok()
}

/// System search dirs used when the daemon has no PATH at all.
pub const DEFAULT_SYSTEM_PATH: &[&str] =
    &["/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/// Per-job toolchain dir inside the agent's writable workspace. A repository
/// job's workspace is `<run>/repo` (the sandbox grants it, not `<run>`), so
/// use its `.git` dir: writable, and never part of the worktree. A job
/// without a checkout runs in `<run>` itself.
pub fn toolchain_root(run_dir: &Path) -> PathBuf {
    let git_dir = run_dir.join("repo").join(".git");
    match std::fs::symlink_metadata(&git_dir) {
        Ok(m) if m.is_dir() => git_dir.join("nano-toolchain"),
        _ => run_dir.join("toolchain"),
    }
}

/// Per-job writable NuGet / dotnet dirs inside the agent workspace.
pub fn dotnet_env(run_dir: &Path) -> Vec<(String, String)> {
    let root = toolchain_root(run_dir);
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
    /// rustup's default host triple (`rustup show` "Default host:").
    pub rust_host: Option<String>,
    /// Discovered executables built for another CPU architecture than this
    /// host: `(tool, path, architectures found in its header)`. Such a tool is
    /// treated as absent (never executed) and reported as a failed check.
    pub foreign: Vec<(String, PathBuf, Vec<String>)>,
}

/// The CPU architecture this host runs, in Rust's `std::env::consts::ARCH`
/// spelling.
pub const HOST_ARCH: &str = std::env::consts::ARCH;

/// CPU architectures an executable's ELF / Mach-O (incl. universal) header
/// declares, in `std::env::consts::ARCH` spelling. `None` when the format is
/// not recognised (e.g. a shell-script wrapper) — such a file is not judged.
pub fn binary_arches(header: &[u8]) -> Option<Vec<String>> {
    let u16le = |o: usize| {
        header
            .get(o..o + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    let u16be = |o: usize| {
        header
            .get(o..o + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
    };
    let u32le = |o: usize| {
        header
            .get(o..o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let u32be = |o: usize| {
        header
            .get(o..o + 4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    };
    let named = |a: &str| Some(vec![a.to_string()]);
    if header.starts_with(b"\x7fELF") {
        let machine = match header.get(5) {
            Some(1) => u16le(18)?,
            Some(2) => u16be(18)?,
            _ => return None,
        };
        let class64 = header.get(4) == Some(&2);
        return match machine {
            3 => named("x86"),
            62 => named("x86_64"),
            40 => named("arm"),
            183 => named("aarch64"),
            243 if class64 => named("riscv64"),
            243 => named("riscv32"),
            8 => named(if class64 { "mips64" } else { "mips" }),
            20 => named("powerpc"),
            21 => named("powerpc64"),
            22 => named("s390x"),
            258 => named("loongarch64"),
            other => named(&format!("elf-machine-{other}")),
        };
    }
    fn macho(cpu: u32) -> String {
        match cpu {
            7 => "x86".into(),
            0x0100_0007 => "x86_64".into(),
            12 => "arm".into(),
            0x0100_000c => "aarch64".into(),
            0x0200_000c => "aarch64".into(), // arm64_32
            18 => "powerpc".into(),
            0x0100_0012 => "powerpc64".into(),
            other => format!("macho-cpu-{other:#x}"),
        }
    }
    match u32le(0)? {
        // MH_MAGIC / MH_MAGIC_64 (little-endian file)
        0xfeed_face | 0xfeed_facf => return Some(vec![macho(u32le(4)?)]),
        _ => {}
    }
    match u32be(0)? {
        0xfeed_face | 0xfeed_facf => Some(vec![macho(u32be(4)?)]),
        // FAT_MAGIC / FAT_MAGIC_64 (always big-endian). Java class files share
        // 0xcafebabe; their "count" (the class version) is far above any real
        // universal binary's slice count.
        m @ (0xcafe_babe | 0xcafe_babf) => {
            let n = u32be(4)? as usize;
            if n == 0 || n > 16 {
                return None;
            }
            let stride = if m == 0xcafe_babe { 20 } else { 32 };
            let mut v = Vec::new();
            for i in 0..n {
                v.push(macho(u32be(8 + i * stride)?));
            }
            Some(v)
        }
        _ => None,
    }
}

/// Header-declared architectures of the executable at `path` (symlinks
/// followed), or `None` when unreadable / not a recognised binary.
fn file_arches(path: &Path) -> Option<Vec<String>> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    let mut buf = [0u8; 512];
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    binary_arches(&buf[..n])
}

/// `Some(arches)` when `path` is a recognised binary that cannot run natively
/// on `host` (none of its slices is `host`).
fn foreign_arches(path: &Path, host: &str) -> Option<Vec<String>> {
    file_arches(path).filter(|a| !a.iter().any(|x| x == host))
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
    use std::process::Stdio;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // Scrubbed environment: a probe never sees the daemon's credentials
    // (Camunda client secrets, GitHub tokens, ...). Only non-secret locator
    // variables the toolchains need are passed through.
    cmd.env_clear();
    for (k, v) in probe_env(std::env::vars_os()) {
        cmd.env(k, v);
    }
    if let Some(p) = path {
        cmd.env("PATH", p);
    }
    // Own process group, so a timeout tears down wrapper descendants too
    // (rustup/dotnet shims), not just the direct child.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    // Die with the caller: if the daemon exits mid-probe (the doctor runs on a
    // detached thread), neither the timeout nor `group` below would run, so
    // register the probe's group with the parent-death watchdog, as the
    // ACP/pipe launch paths do.
    let mut child = cmd.spawn().ok()?;
    let mut group = crate::pdeath::GroupGuard::new(Some(child.id()));
    #[cfg(unix)]
    crate::pdeath::watch(child.id());
    // Drain stdout on a thread so a chatty probe cannot block on a full pipe.
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(read_capped(&mut stdout, PROBE_OUTPUT_CAP));
    });
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        // Detect the leader's exit WITHOUT reaping it, so its pid stays
        // reserved and the group identity stays verifiable while the group is
        // killed below (issue #104): a probe that succeeds must not leave
        // descendants running.
        let exited = leader_exited(&mut child);
        match exited {
            Ok(true) => {
                group.kill_group_if_ours();
                match child.wait() {
                    Ok(st) => break st,
                    Err(_) => {
                        group.disarm();
                        return None;
                    }
                }
            }
            Ok(false) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(20))
            }
            _ => {
                group.kill_group_if_ours();
                let _ = child.kill();
                let _ = child.wait();
                group.disarm();
                return None;
            }
        }
    };
    // A grandchild may still hold the pipe open; never wait past the deadline.
    let left = deadline.saturating_duration_since(std::time::Instant::now());
    let out = match rx.recv_timeout(left.max(std::time::Duration::from_millis(100))) {
        Ok(out) => out,
        Err(_) => {
            // A descendant still holds stdout: kill the group so it (and the
            // reader thread blocked on it) do not leak.
            group.kill_group_if_ours();
            group.disarm();
            return None;
        }
    };
    // A wrapper may have left a background helper that redirected stdout away
    // from our pipe: tear the (identity-checked) group down before disarming.
    group.kill_group_if_ours();
    group.disarm();
    // `out` is dropped when this returns: only the redacted copy survives.
    status
        .success()
        .then(|| redact_secrets(&String::from_utf8_lossy(&out)))
}

/// Whether the probe leader has exited, without reaping it on Unix
/// (`waitid(WNOWAIT)`), so the caller can still kill its process group under a
/// verifiable identity before reaping.
fn leader_exited(child: &mut std::process::Child) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        loop {
            // SAFETY: zeroed siginfo_t is a valid out-param for waitid.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::waitid(
                    libc::P_PID,
                    child.id() as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if rc == 0 {
                // WNOHANG with no state change leaves si_pid == 0.
                return Ok(unsafe { info.si_pid() } != 0);
            }
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
    #[cfg(not(unix))]
    {
        child.try_wait().map(|s| s.is_some())
    }
}

/// Bytes of probe stdout kept (head and tail halves); the rest is discarded
/// while streaming, so a runaway probe cannot exhaust daemon memory.
pub const PROBE_OUTPUT_CAP: usize = 64 * 1024;

/// Environment variables a probe may inherit: locators only, never secrets.
const PROBE_ENV_ALLOW: &[&str] = &[
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "DOTNET_ROOT",
    "DOTNET_CLI_TELEMETRY_OPTOUT",
];

fn looks_secret_name(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "AUTH",
        "API_KEY",
        "PRIVATE",
    ]
    .iter()
    .any(|w| n.contains(w))
}

/// The allow-listed subset of `vars`, minus anything credential-named.
fn probe_env(vars: impl Iterator<Item = (OsString, OsString)>) -> Vec<(OsString, OsString)> {
    vars.filter(|(k, _)| {
        k.to_str()
            .is_some_and(|k| PROBE_ENV_ALLOW.contains(&k) && !looks_secret_name(k))
    })
    .collect()
}

/// Read all of `r`, keeping at most `cap` bytes: the first `cap/2` and the
/// last `cap/2`, with a truncation marker between them.
fn read_capped(r: &mut impl std::io::Read, cap: usize) -> Vec<u8> {
    let half = cap / 2;
    let mut head = Vec::with_capacity(half.min(8192));
    let mut tail = std::collections::VecDeque::<u8>::new();
    let mut dropped = false;
    let mut chunk = [0u8; 8192];
    loop {
        let n = match r.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let mut data = &chunk[..n];
        if head.len() < half {
            let take = (half - head.len()).min(data.len());
            head.extend_from_slice(&data[..take]);
            data = &data[take..];
        }
        tail.extend(data);
        while tail.len() > half {
            tail.pop_front();
            dropped = true;
        }
    }
    if dropped {
        head.extend_from_slice(b"\n...[probe output truncated]...\n");
    }
    head.extend(tail);
    head
}

/// Mask credential-looking values: `NAME=value` / `NAME: value` where NAME
/// looks secret, bearer tokens, and well-known token prefixes.
pub(crate) fn redact_secrets(s: &str) -> String {
    const PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghs_",
        "ghu_",
        "ghr_",
        "github_pat_",
        "sk-",
        "xoxb-",
        "AKIA",
    ];
    let mut out = String::with_capacity(s.len());
    for (i, line) in s.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        if let Some(pos) = line.find(['=', ':']) {
            let key = line[..pos].trim().rsplit(' ').next().unwrap_or("");
            if looks_secret_name(key) {
                out.push_str(&line[..=pos]);
                out.push_str("[REDACTED]");
                continue;
            }
        }
        let mut redact_next = false;
        let words: Vec<String> = line
            .split(' ')
            .map(|w| {
                let bearer = redact_next && !w.is_empty();
                redact_next = w.eq_ignore_ascii_case("bearer");
                if bearer
                    || PREFIXES.iter().any(|p| {
                        w.trim_start_matches(['"', '\'']).starts_with(p) && w.len() > p.len() + 8
                    })
                {
                    "[REDACTED]".to_string()
                } else {
                    w.to_string()
                }
            })
            .collect();
        out.push_str(&words.join(" "));
    }
    out
}

/// Probe the host using the same PATH an agent job gets.
pub fn probe() -> Probe {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let cargo_home = std::env::var_os("CARGO_HOME").map(PathBuf::from);
    let inherited = std::env::var_os("PATH");
    let path = cargo_bin(home.as_deref(), cargo_home.as_deref())
        .and_then(|b| job_path(&b, inherited.as_ref()))
        .or(inherited);
    let mut foreign = Vec::new();
    let mut native = |name: &str| {
        let found = find_on_path(name, path.as_ref())?;
        match foreign_arches(&found, HOST_ARCH) {
            Some(arches) => {
                foreign.push((name.to_string(), found, arches));
                None
            }
            None => Some(found),
        }
    };
    let rustup = native("rustup");
    let dotnet = native("dotnet");
    // mold is only required (and only checked) on Linux; elsewhere a stray
    // foreign-arch mold on PATH must not fail the doctor.
    let mold = if cfg!(target_os = "linux") {
        native("mold")
    } else {
        None
    };
    let toolchains = rustup
        .as_deref()
        .and_then(|r| run_capture(r, &["toolchain", "list"], path.as_ref()));
    let rust_host = rustup
        .as_deref()
        .and_then(|r| run_capture(r, &["show"], path.as_ref()))
        .and_then(|o| parse_default_host(&o));
    let dotnet_sdks = dotnet
        .as_deref()
        .and_then(|d| run_capture(d, &["--list-sdks"], path.as_ref()));
    let dotnet_runtimes = dotnet
        .as_deref()
        .and_then(|d| run_capture(d, &["--list-runtimes"], path.as_ref()));
    Probe {
        rustup,
        toolchains,
        mold,
        is_linux: cfg!(target_os = "linux"),
        dotnet_sdks,
        dotnet_runtimes,
        dotnet,
        rust_host,
        foreign,
    }
}

/// `Default host: aarch64-apple-darwin` from `rustup show`.
fn parse_default_host(out: &str) -> Option<String> {
    out.lines()
        .find_map(|l| l.trim().strip_prefix("Default host:"))
        .map(|h| h.trim().to_string())
        .filter(|h| is_host_triple(h))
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

fn has_toolchain(list: &str, want: &str, host: Option<&str>) -> bool {
    // `rustup toolchain list` lines look like `1.99.0-x86_64-unknown-linux-gnu (default)`.
    list.lines().any(|l| {
        let name = l.split_whitespace().next().unwrap_or("");
        if name == want {
            return true;
        }
        // An unqualified request resolves to rustup's default host: a
        // toolchain for another host does not satisfy it.
        if let Some(h) = host {
            return name == format!("{want}-{h}");
        }
        // Host unknown: fall back to any host triple.
        name.strip_prefix(want)
            .and_then(|r| r.strip_prefix('-'))
            .is_some_and(is_host_triple)
    })
}

/// A rustup host-triple suffix (`x86_64-unknown-linux-gnu`), as opposed to a
/// further channel qualifier such as a nightly date (`2026-06-26-x86_64-...`).
fn is_host_triple(s: &str) -> bool {
    let first = s.split('-').next().unwrap_or("");
    s.contains('-') && !first.is_empty() && !first.chars().all(|c| c.is_ascii_digit())
}

/// POSIX single-quote a value for a copy-pasteable shell command.
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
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
    // Fresh private temp dir: a predictable shared /tmp path could be
    // swapped by another local user before `sudo` runs it.
    let fetch = "d=$(mktemp -d) && curl -sSfL https://dot.net/v1/dotnet-install.sh -o \"$d/dotnet-install.sh\"";
    let run = format!("sudo bash \"$d/dotnet-install.sh\" --channel 8.0{kind}");
    let cleanup = "; rc=$?; rm -rf \"$d\"; (exit $rc)";
    match root {
        Some(r) => format!(
            "{fetch} && {run} --install-dir {}{cleanup}",
            shell_quote(&r.display().to_string())
        ),
        None => format!(
            "{fetch} && {run} --install-dir /usr/local/share/dotnet && sudo ln -sf /usr/local/share/dotnet/dotnet /usr/local/bin/dotnet{cleanup}"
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
        let ok = p
            .toolchains
            .as_deref()
            .is_some_and(|l| has_toolchain(l, t, p.rust_host.as_deref()));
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
            fix: (!ok).then(|| {
                // The probe PATH is not the operator's shell PATH: name the
                // discovered rustup explicitly so the command runs as pasted.
                let rustup = p
                    .rustup
                    .as_deref()
                    .map(|r| shell_quote(&r.display().to_string()))
                    .unwrap_or_else(|| "rustup".into());
                format!(
                    "{rustup} toolchain install {} --component rustfmt,clippy",
                    shell_quote(t)
                )
            }),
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
    for (tool, path, arches) in &p.foreign {
        checks.push(Check {
            name: format!("{tool} architecture"),
            ok: false,
            detail: format!(
                "{} is built for {} but this host is {HOST_ARCH}; it was ignored",
                path.display(),
                arches.join("/")
            ),
            fix: Some(format!(
                "reinstall {tool} for {HOST_ARCH} (remove or replace {})",
                shell_quote(&path.display().to_string())
            )),
        });
    }
    checks
}

/// Probe the host and evaluate.
pub fn doctor() -> Vec<Check> {
    let extra = std::env::var("NANO_DOCTOR_RUST_TOOLCHAINS").ok();
    evaluate(&probe(), &wanted_toolchains(extra.as_deref()))
}

/// Log every missing check (never fatal). Called after the engine banner by
/// both `work` and the fleet `daemon`.
pub fn warn_missing() {
    for c in doctor().iter().filter(|c| !c.ok) {
        crate::runtime::log(&format!("toolchain doctor: {}", render(c)));
    }
}

/// Run [`warn_missing`] on a detached background thread so slow or stalled
/// probes never delay the caller (e.g. the daemon's control-socket readiness).
pub fn spawn_warn_missing() {
    let spawned = std::thread::Builder::new()
        .name("toolchain-doctor".into())
        .spawn(warn_missing);
    if let Err(e) = spawned {
        crate::runtime::log(&format!("toolchain doctor: could not start check: {e}"));
    }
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
            rust_host: Some("x86_64-unknown-linux-gnu".into()),
            foreign: Vec::new(),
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

    #[test]
    fn dated_nightly_does_not_satisfy_undated_request() {
        let list = "nightly-2026-06-26-x86_64-unknown-linux-gnu\n1.99.0-x86_64-unknown-linux-gnu\n";
        assert!(!has_toolchain(list, "nightly", None));
        assert!(has_toolchain(list, "nightly-2026-06-26", None));
        assert!(has_toolchain(list, "1.99.0", None));
        assert!(has_toolchain(
            "nightly-aarch64-apple-darwin\n",
            "nightly",
            None
        ));
    }

    #[test]
    fn unqualified_toolchain_must_match_default_host() {
        let list = "1.99.0-x86_64-apple-darwin\n";
        assert!(!has_toolchain(list, "1.99.0", Some("aarch64-apple-darwin")));
        assert!(has_toolchain(list, "1.99.0", Some("x86_64-apple-darwin")));
        // Explicitly host-qualified requests stay exact.
        assert!(has_toolchain(
            list,
            "1.99.0-x86_64-apple-darwin",
            Some("aarch64-apple-darwin")
        ));
        assert!(!has_toolchain(
            list,
            "1.99.0-aarch64-apple-darwin",
            Some("aarch64-apple-darwin")
        ));
        assert_eq!(
            parse_default_host("Default host: aarch64-apple-darwin\nrustup home: /x\n").as_deref(),
            Some("aarch64-apple-darwin")
        );
        assert_eq!(parse_default_host("nothing\n"), None);
    }

    #[test]
    fn unset_path_keeps_system_defaults() {
        let env = toolchain_env_from(Path::new("/runs/r1"), Some(Path::new("/h")), None, None);
        let path = env.iter().find(|(n, _)| n == "PATH").unwrap().1.clone();
        assert!(path.starts_with("/h/.cargo/bin:"), "{path}");
        assert!(path.split(':').any(|d| d == "/usr/bin"), "{path}");
        assert!(path.split(':').any(|d| d == "/bin"), "{path}");
    }

    #[test]
    fn repo_job_toolchain_dirs_live_in_the_workspace_git_dir() {
        let run = std::env::temp_dir().join(format!("nano-tc-{}", std::process::id()));
        std::fs::create_dir_all(run.join("repo/.git")).unwrap();
        let env = dotnet_env(&run);
        for (_, v) in &env {
            assert!(
                v.starts_with(&*run.join("repo/.git/nano-toolchain").to_string_lossy()),
                "{v}"
            );
        }
        let _ = std::fs::remove_dir_all(&run);
    }

    #[cfg(unix)]
    #[test]
    fn successful_probe_reaps_background_helper() {
        let dir = std::env::temp_dir().join(format!("nano-tc-bg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pidf = dir.join("pid");
        let script = format!(
            "sleep 30 >/dev/null 2>&1 & echo $! > {}; echo ok",
            pidf.display()
        );
        let out = run_capture_timeout(Path::new("/bin/sh"), &["-c", &script], None, PROBE_TIMEOUT);
        assert_eq!(out.as_deref(), Some("ok\n"));
        let pid = std::fs::read_to_string(&pidf).unwrap().trim().to_string();
        std::thread::sleep(std::time::Duration::from_millis(200));
        let alive = std::process::Command::new("kill")
            .args(["-0", &pid])
            .status()
            .unwrap()
            .success();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!alive, "background helper {pid} survived the probe");
    }

    fn elf(class: u8, data: u8, machine: u16) -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h[..4].copy_from_slice(b"\x7fELF");
        h[4] = class;
        h[5] = data;
        let m = if data == 1 {
            machine.to_le_bytes()
        } else {
            machine.to_be_bytes()
        };
        h[18..20].copy_from_slice(&m);
        h
    }

    #[test]
    fn detects_elf_and_macho_architectures() {
        assert_eq!(binary_arches(&elf(2, 1, 62)).unwrap(), ["x86_64"]);
        assert_eq!(binary_arches(&elf(2, 1, 183)).unwrap(), ["aarch64"]);
        assert_eq!(binary_arches(&elf(2, 2, 22)).unwrap(), ["s390x"]);
        // Thin Mach-O 64 (little-endian on disk).
        let mut m = 0xfeed_facfu32.to_le_bytes().to_vec();
        m.extend(0x0100_000cu32.to_le_bytes());
        assert_eq!(binary_arches(&m).unwrap(), ["aarch64"]);
        // Universal binary with x86_64 + arm64 slices.
        let mut fat = 0xcafe_babeu32.to_be_bytes().to_vec();
        fat.extend(2u32.to_be_bytes());
        for cpu in [0x0100_0007u32, 0x0100_000c] {
            fat.extend(cpu.to_be_bytes());
            fat.extend([0u8; 16]);
        }
        assert_eq!(binary_arches(&fat).unwrap(), ["x86_64", "aarch64"]);
        // Scripts and Java class files are not judged.
        assert_eq!(binary_arches(b"#!/bin/sh\nexec x\n"), None);
        let mut class = 0xcafe_babeu32.to_be_bytes().to_vec();
        class.extend([0, 0, 0, 65]);
        assert_eq!(binary_arches(&class), None);
    }

    #[test]
    fn wrong_arch_binary_is_rejected_and_reported() {
        let dir = std::env::temp_dir().join(format!("nano-tc-arch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let other = if HOST_ARCH == "s390x" { 62 } else { 22 };
        let bad = dir.join("rustup");
        std::fs::write(&bad, elf(2, 2, other)).unwrap();
        assert!(foreign_arches(&bad, HOST_ARCH).is_some());
        let script = dir.join("dotnet");
        std::fs::write(&script, "#!/bin/sh\n").unwrap();
        assert!(foreign_arches(&script, HOST_ARCH).is_none());
        // The running test binary is native by definition.
        let me = std::env::current_exe().unwrap();
        assert_eq!(foreign_arches(&me, HOST_ARCH), None, "{me:?}");
        let _ = std::fs::remove_dir_all(&dir);

        let p = Probe {
            foreign: vec![("rustup".into(), bad.clone(), vec!["s390x".into()])],
            ..Default::default()
        };
        let checks = evaluate(&p, &[]);
        let c = checks
            .iter()
            .find(|c| c.name == "rustup architecture")
            .unwrap();
        assert!(!c.ok && c.detail.contains("s390x") && c.detail.contains(HOST_ARCH));
        assert!(!checks.iter().find(|c| c.name == "rustup").unwrap().ok);
    }

    #[cfg(unix)]
    #[test]
    fn successful_probe_reaps_nested_descendants_holding_no_pipe() {
        let dir = std::env::temp_dir().join(format!("nano-tc-nest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pidf = dir.join("pid");
        // A grandchild (via a backgrounded subshell) detached from stdout.
        let script = format!(
            "( sleep 30 >/dev/null 2>&1 & echo $! > {} ) >/dev/null 2>&1; echo ok",
            pidf.display()
        );
        let out = run_capture_timeout(Path::new("/bin/sh"), &["-c", &script], None, PROBE_TIMEOUT);
        assert_eq!(out.as_deref(), Some("ok\n"));
        let pid = std::fs::read_to_string(&pidf).unwrap().trim().to_string();
        std::thread::sleep(std::time::Duration::from_millis(200));
        let alive = std::process::Command::new("kill")
            .args(["-0", &pid])
            .status()
            .unwrap()
            .success();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!alive, "grandchild {pid} survived a successful probe");
    }

    #[test]
    fn dotnet_fix_uses_private_temp_dir() {
        for f in [
            dotnet_fix(Some(Path::new("/usr/lib/dotnet")), false),
            dotnet_fix(None, true),
        ] {
            assert!(!f.contains("/tmp/dotnet-install.sh"), "{f}");
            assert!(
                f.starts_with("d=$(mktemp -d)") && f.contains("rm -rf \"$d\""),
                "{f}"
            );
        }
        assert!(dotnet_fix(Some(Path::new("/o'x")), false).contains("'/o'\\''x'"));
    }

    #[test]
    fn toolchain_fix_names_discovered_rustup() {
        let p = Probe {
            rustup: Some(PathBuf::from("/home/u/.cargo/bin/rustup")),
            toolchains: Some(String::new()),
            ..Default::default()
        };
        let checks = evaluate(&p, &["1.99.0".to_string()]);
        let c = checks
            .iter()
            .find(|c| c.name == "rust toolchain 1.99.0")
            .unwrap();
        assert!(c
            .fix
            .as_deref()
            .unwrap()
            .starts_with("'/home/u/.cargo/bin/rustup' toolchain install"));
    }

    #[test]
    fn probe_timeout_kills_descendants_holding_stdout() {
        let start = std::time::Instant::now();
        // The leader exits at once; a background descendant keeps stdout open.
        // The group is killed as soon as the leader exits, so the probe
        // neither hangs nor leaves the descendant running.
        let out = run_capture_timeout(
            Path::new("/bin/sh"),
            &["-c", "sleep 30 & echo $! ; exit 0"],
            None,
            std::time::Duration::from_millis(300),
        );
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        let out = out.expect("probe must capture the leader's output");
        let pid = out.trim();
        assert!(
            pid.parse::<u32>().is_ok(),
            "unexpected probe output {pid:?}"
        );
        {
            std::thread::sleep(std::time::Duration::from_millis(200));
            let alive = std::process::Command::new("kill")
                .args(["-0", pid])
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap()
                .success();
            assert!(!alive, "descendant {pid} survived the probe");
        }
    }

    #[test]
    fn probe_env_and_argv_carry_no_secrets() {
        let vars = [
            ("HOME", "/home/u"),
            ("CAMUNDA_CLIENT_SECRET", "s3cr3t"),
            ("GITHUB_TOKEN", "ghp_abcdefghijklmnop"),
            ("ZEEBE_CLIENT_ID", "id"),
            ("CARGO_HOME", "/c"),
        ]
        .map(|(k, v)| (OsString::from(k), OsString::from(v)));
        let env = probe_env(vars.into_iter());
        let names: Vec<_> = env.iter().map(|(k, _)| k.to_str().unwrap()).collect();
        assert_eq!(names, ["HOME", "CARGO_HOME"]);
        // End to end: the child sees neither the secret env nor any argv secret.
        std::env::set_var("NANO_TEST_PROBE_SECRET_TOKEN", "leak-me-please");
        let out = run_capture_timeout(
            Path::new("/bin/sh"),
            &["-c", "env; echo \"$0 $*\""],
            None,
            PROBE_TIMEOUT,
        )
        .unwrap();
        assert!(!out.contains("leak-me-please"), "{out}");
        assert!(!out.contains("NANO_TEST_PROBE_SECRET_TOKEN"), "{out}");
    }

    #[test]
    fn redacts_credential_looking_output() {
        let r = redact_secrets(
            "ok 1.0\nGITHUB_TOKEN=abc\nAuthorization: Bearer xyz\nuse ghp_0123456789abcdef now",
        );
        assert!(
            !r.contains("abc") && !r.contains("xyz") && !r.contains("ghp_0123"),
            "{r}"
        );
        assert!(r.starts_with("ok 1.0\n"));
    }

    #[test]
    fn ten_megabyte_probe_output_is_capped() {
        let out = run_capture_timeout(
            Path::new("/bin/sh"),
            &[
                "-c",
                "echo HEAD; head -c 10485760 /dev/zero | tr '\\0' x; echo; echo TAIL",
            ],
            None,
            std::time::Duration::from_secs(30),
        )
        .unwrap();
        assert!(out.len() <= PROBE_OUTPUT_CAP + 64, "{}", out.len());
        assert!(out.starts_with("HEAD\n") && out.ends_with("TAIL\n"));
        assert!(out.contains("truncated"));
    }
}
