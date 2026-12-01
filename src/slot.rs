//! A worker slot: one capacity-1 worker that services a hire's whole
//! rank×capability job-type matrix, one job at a time — the job core shared by
//! `daemon` (N slots) and `work` (one slot), mirroring the Node plugin's worker.
//!
//! A slot is a single tokio task that round-robins its job types (so capacity is
//! naturally one — while it runs an agent it polls nothing). It uses leased
//! activation + lease-refresh fencing ([`crate::jobs`],
//! [`crate::runtime::refresh_loop`]) and handles each job: payload assembly,
//! repo clone, ACP/pipe execution, the re-emit nudge, and result settlement.
//!
//! The per-job execution runs on its own spawned task so a panic in one slot
//! fails only that job — the slot loop catches the join error, fails the job
//! (preserving retries), and carries on.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{bail, Context, Result};
use camunda_orchestration_sdk::models::ActivatedJobResult;
use serde_json::{json, Map, Value};
use tokio::sync::watch;

use crate::acp::Agent;
use crate::envelope::{self, Envelope};
use crate::jobs::{Job, Jobs};
use crate::result;
use crate::runtime::{log, refresh_loop};
use crate::state::{Hire, Protocol};

/// Per-type long-poll cap when a slot round-robins several job types.
const MULTI_TYPE_POLL_CAP: Duration = Duration::from_secs(1);

/// Why a slot (and the daemon) is shutting down. A single boolean watch could
/// not tell an operator's graceful stop apart from a slot's fatal
/// misconfiguration or a `--force` cancel, so every flip looked fatal and every
/// flip cancelled in-flight work (nanobpm/nano-supervisor#8). This enum carries
/// the reason explicitly, with a strict precedence so a higher-severity reason
/// is never downgraded by a concurrent lower one:
///
/// `Running` < `Drain` < `Cancel` < `Fatal`.
///
///   * `Drain`  — a graceful stop (operator `stop`, Ctrl-C, SIGTERM): stop
///     taking NEW work but let the in-flight job finish within the drain grace
///     window; exit zero.
///   * `Cancel` — a forced stop (`stop --force`): abort in-flight work now;
///     exit zero.
///   * `Fatal`  — an unrecoverable slot misconfiguration (an unleased activation
///     while leasing is enabled, the default): abort in-flight work now and exit
///     NON-zero so the failure is loud.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) enum Shutdown {
    #[default]
    Running,
    Drain,
    Cancel,
    Fatal,
}

impl Shutdown {
    fn precedence(self) -> u8 {
        match self {
            Shutdown::Running => 0,
            Shutdown::Drain => 1,
            Shutdown::Cancel => 2,
            Shutdown::Fatal => 3,
        }
    }

    /// Whether any shutdown has been requested (the slot stops taking new work).
    pub(crate) fn is_shutdown(self) -> bool {
        self != Shutdown::Running
    }

    /// Whether the in-flight job must be ABORTED rather than allowed to drain.
    /// A graceful `Drain` lets the current job finish; `Cancel`/`Fatal` do not.
    pub(crate) fn aborts_inflight(self) -> bool {
        matches!(self, Shutdown::Cancel | Shutdown::Fatal)
    }
}

/// Publish `want` on a shutdown watch without ever downgrading a
/// higher-precedence reason already settled there (Fatal > Cancel > Drain >
/// Running). This is what keeps a fatal slot flip from being masked into a clean
/// exit by a concurrent operator `stop`, and a plain `stop` from clobbering a
/// `--force` already in flight. Returns whether the settled reason advanced.
pub(crate) fn request_shutdown(tx: &watch::Sender<Shutdown>, want: Shutdown) -> bool {
    tx.send_if_modified(|cur| {
        if want.precedence() > cur.precedence() {
            *cur = want;
            true
        } else {
            false
        }
    })
}

/// Everything a slot needs, shared (via `Arc`) across its per-job tasks.
#[derive(Debug, Clone)]
pub struct SlotConfig {
    pub hire: Hire,
    /// The worker name reported to the engine — distinct from the Node
    /// supervisor's so the daemon's jobs can be told apart.
    pub worker_name: String,
    /// The hire's job-type matrix, polled round-robin.
    pub job_types: Vec<String>,
    pub recovery_window: Duration,
    pub idle_timeout: Duration,
    pub poll_timeout: Duration,
    pub clone_timeout: Duration,
    pub runs_dir: PathBuf,
    /// Ask the engine for a lease on each activation.
    pub with_lease: bool,
    /// Refuse to run unfenced: an unleased activation shuts the process down
    /// (the daemon leases by default; opt out with `--no-lease`). `work`
    /// requests leases but, like the Node plugin, runs unfenced when the engine
    /// does not issue one.
    pub require_lease: bool,
    /// Stop after handling this many jobs (`work --max-jobs`); `None` = forever.
    pub max_jobs: Option<usize>,
    /// Propagate a per-job task PANIC as a slot crash instead of logging it and
    /// carrying on. `true` for standalone `work` (a swallowed panic would let
    /// the slot return `Ok(())` and the process exit 0, telling the supervisor
    /// the worker stopped cleanly when it crashed); `false` for the `daemon`,
    /// whose explicit policy is that one panicked job fails only that job.
    pub propagate_job_panic: bool,
    /// Keep per-job run directories instead of reaping them (`--keep-runs`).
    pub keep_runs: bool,
    /// The connection this worker is pinned to (issue #41), used to seed every
    /// agent's isolated c8ctl config dir: the agent's own `c8` commands see
    /// exactly the job's engine and nothing else, and its `c8 use profile`
    /// writes stay inside the run directory.
    pub connection: crate::pin::ConnectionPin,
    /// The pinned connection fully resolved, when it names a c8ctl profile —
    /// the seed content for the agent's isolated `profiles.json`.
    pub connection_profile: Option<crate::profile::Profile>,
    /// The shared agentic-hub client (issue #10), when `NANO_AGENTIC` enabled it.
    /// One connection per daemon is multiplexed across all slots; each job opens
    /// a session on it for presence, live transcript, and inbound steer. `None`
    /// runs every job exactly as before, with no hub connection.
    pub hub: Option<std::sync::Arc<crate::hub::HubClient>>,
    /// The `NANO_AGENTIC_PROTOCOL` harness override (`pipe`/`acp`), resolved
    /// INDEPENDENTLY of the hub connection: it is a work-time harness override
    /// (the reference worker applies it with or without visibility enabled), so
    /// it must reach protocol dispatch even when `hub` is `None`. `None` means
    /// no override — the hire's configured protocol stands.
    pub protocol_override: Option<String>,
}

/// Run the slot until `shutdown` is set. Never returns an error — a slot is
/// resilient, logging and retrying transient failures — so one wedged engine
/// can't take the daemon down.
pub async fn run(
    jobs: Jobs,
    cfg: Arc<SlotConfig>,
    mut shutdown: watch::Receiver<Shutdown>,
    fatal: watch::Sender<Shutdown>,
) {
    log(&format!(
        "slot {} up: types {:?} (recovery {}s, poll {}s, idle {}s, lease {}, protocol {:?})",
        cfg.worker_name,
        cfg.job_types,
        cfg.recovery_window.as_secs(),
        cfg.poll_timeout.as_secs(),
        cfg.idle_timeout.as_secs(),
        if cfg.with_lease { "on" } else { "off" },
        cfg.hire.protocol,
    ));
    let mut next = 0usize;
    let mut handled = 0usize;
    // Consecutive activation failures, for the reconnect backoff below. Reset by
    // any successful activation (even an empty batch — reaching the engine at
    // all means the connection is healthy again).
    let mut activation_failures = 0u32;
    loop {
        if cfg.max_jobs.is_some_and(|max| handled >= max) {
            log(&format!(
                "slot {} handled {handled} job(s) (--max-jobs); stopping",
                cfg.worker_name
            ));
            return;
        }
        if shutdown.borrow().is_shutdown() {
            log(&format!("slot {} draining", cfg.worker_name));
            return;
        }
        let job_type = &cfg.job_types[next % cfg.job_types.len()];
        next = next.wrapping_add(1);
        // One long-poll per type, round-robin: with several types a full-length
        // poll on an idle type would hold a waiting job on another type for the
        // whole window, so cap each poll to keep pickup latency ~one cycle.
        let poll = if cfg.job_types.len() > 1 {
            cfg.poll_timeout.min(MULTI_TYPE_POLL_CAP)
        } else {
            cfg.poll_timeout
        };

        let batch = tokio::select! {
            // Bias the drain watch ahead of activation: if SIGTERM makes
            // `shutdown` ready in the same tick an activation response arrives,
            // the shutdown arm must win so the slot does not lease/start newly
            // returned work while draining was requested.
            biased;
            _ = shutdown.changed() => continue,
            b = jobs.activate(job_type, &cfg.worker_name, cfg.recovery_window, poll, cfg.with_lease) => b,
        };
        let batch = match batch {
            Ok(b) => b,
            Err(e) => {
                activation_failures = activation_failures.saturating_add(1);
                // Bounded exponential backoff with equal jitter, interruptible by
                // the drain watch. A fixed 5s retry let a fleet of idle slots
                // hammer an unreachable gateway — each attempt opening fresh TCP
                // connections the kernel then holds in `TIME_WAIT` — until the
                // host's ephemeral port range was exhausted and the gateway (and
                // every other local client) became unreachable
                // (nanobpm/nano-supervisor#23). The backoff bounds each slot to
                // ~one reconnect attempt per 30s at the ceiling, and the equal
                // jitter's nonzero `cap/2` floor spreads a fleet's retries so a
                // recovering gateway is not hit by every slot in the same tick.
                // The engine is still polled promptly once it answers: the
                // streak resets on the first successful activation.
                let wait = crate::runtime::activation_backoff(activation_failures);
                log(&format!(
                    "slot {} activation of {job_type:?} failed ({activation_failures} in a row): {e:#}; retrying in {:.1}s",
                    cfg.worker_name,
                    wait.as_secs_f64()
                ));
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => continue,
                    _ = tokio::time::sleep(wait) => {}
                }
                continue;
            }
        };
        activation_failures = 0;
        // Re-check the drain watch before touching the returned batch: `select!`
        // resolves the activation the instant it is ready, but a SIGTERM may have
        // set `shutdown` while `activate` was in flight. Starting these jobs now
        // would lease/run work after draining was requested, so drop the batch
        // (the activations simply expire and are redelivered) and stop the slot.
        if shutdown.borrow().is_shutdown() {
            log(&format!("slot {} draining", cfg.worker_name));
            return;
        }
        for job in batch {
            if cfg.require_lease && job.lease.is_none() {
                // Leasing is on by default (opt out with `--no-lease`); its
                // contract is to fail LOUDLY when the engine does not issue
                // leases. Merely skipping would leave the activation to expire
                // and be re-delivered forever — a silent spin that never fences.
                // If the engine returns an unleased activation here it will do so
                // for every job, so the requested fencing is impossible: shut the
                // whole daemon down loudly instead of running on unfenced.
                log(&format!(
                    "slot {}: job {} activated without a lease token while leasing is enabled (the \
                     default; opt out with --no-lease); the engine is not issuing leases, so the \
                     requested fencing is impossible — shutting the daemon down instead of running \
                     unfenced",
                    cfg.worker_name,
                    job.job.job_key.value()
                ));
                let _ = request_shutdown(&fatal, Shutdown::Fatal);
                return;
            }
            // Run the job on its own task and ABORT it (not detach) when the slot
            // is asked to CANCEL (a `--force` stop or a fatal shutdown). A plain
            // graceful `Drain` instead lets the in-flight job finish within the
            // daemon's drain grace window — only the NEXT job is withheld.
            // Awaiting `handle` directly would let a drain timeout that aborts the
            // OUTER slot task drop `handle` mid-await — detaching its inner
            // `execute`/agent, which could keep writing under `runs_dir` after
            // `work::run` tears the namespace down and returns. Wrap the spawned
            // per-job task in `AbortOnDrop` so that ANY drop aborts (never
            // detaches) it: the explicit cancel path below still aborts+joins
            // through `.0`, but if the OUTER slot task is itself aborted (e.g. the
            // daemon's drain grace expires and `drain_within_deadline` aborts this
            // slot's JoinHandle) the guard's drop aborts the job rather than
            // letting a bare `JoinHandle` drop detach it. Its inner `execute`
            // handle is likewise `AbortOnDrop`, and the execute child processes
            // are `kill_on_drop`, so the whole per-job tree is torn down and no
            // job outlives the slot.
            let mut job_task = AbortOnDrop(tokio::spawn(handle(jobs.clone(), cfg.clone(), job)));
            loop {
                tokio::select! {
                    // Bias the drain watch: if a shutdown lands in the same tick
                    // the job finishes, the shutdown arm is observed first so a
                    // `Cancel`/`Fatal` still aborts (and a `Drain` still records
                    // that no further jobs should start).
                    biased;
                    changed = shutdown.changed() => {
                        // A closed watch (sender dropped) is treated as a cancel:
                        // the daemon is tearing down, so do not keep running.
                        let abort = changed.is_err() || shutdown.borrow().aborts_inflight();
                        if abort {
                            log(&format!(
                                "slot {} draining; aborting in-flight job",
                                cfg.worker_name
                            ));
                            job_task.0.abort();
                            // Join the aborted task so the execute/agent is fully
                            // torn down before the slot returns (abort err is
                            // expected).
                            let _ = (&mut job_task.0).await;
                            return;
                        }
                        // Graceful drain: stop taking NEW work, but let this job
                        // finish. Keep waiting for it to complete — or for a later
                        // escalation to `Cancel`/`Fatal`, which the next
                        // `changed()` surfaces and the branch above then aborts.
                        log(&format!(
                            "slot {} draining; letting the in-flight job finish",
                            cfg.worker_name
                        ));
                        continue;
                    }
                    r = &mut job_task.0 => {
                        // Surface a panic in the job task rather than swallowing it.
                        // In standalone `work` mode a swallowed panic would let the
                        // slot return `Ok(())` and the process exit 0 — the
                        // supervisor-visible clean-exit failure `work::run`'s join
                        // propagation exists to prevent — so re-raise it to crash the
                        // slot task (its `JoinHandle` carries the panic up to
                        // `work::run`, which exits non-zero). A cancellation (drain
                        // abort) is never a crash, and the daemon keeps its explicit
                        // per-job resilience policy (log and carry on).
                        if job_panic_is_fatal(&r, cfg.propagate_job_panic) {
                            log(&format!(
                                "slot {} job task panicked; propagating as a worker crash",
                                cfg.worker_name
                            ));
                            std::panic::resume_unwind(r.unwrap_err().into_panic());
                        }
                        if let Err(e) = r {
                            if !e.is_cancelled() {
                                log(&format!("slot {} job task failed: {e:#}", cfg.worker_name));
                            }
                        }
                        break;
                    }
                }
            }
            handled += 1;
            // A graceful drain requested while this job ran means no further work:
            // stop now rather than starting the next job in this batch.
            if shutdown.borrow().is_shutdown() {
                log(&format!("slot {} draining", cfg.worker_name));
                return;
            }
        }
    }
}

/// Whether a finished per-job task's join outcome must crash the slot (so a
/// standalone `work` process exits non-zero) rather than being logged and
/// skipped. Only a PANIC in standalone work mode (`propagate == true`) is
/// fatal: a cancellation (drain abort) never is, a clean completion never is,
/// and the daemon (`propagate == false`) always keeps its job-level resilience.
/// Pure/testable; the caller re-raises the panic when this returns `true`.
fn job_panic_is_fatal(r: &Result<(), tokio::task::JoinError>, propagate: bool) -> bool {
    matches!(r, Err(e) if propagate && e.is_panic())
}

/// Reconcile the join outcome of the inner `execute` task into the job's settle
/// result.
///
/// `handle` runs `execute` on its OWN spawned task (so a drain/loss can abort it
/// without killing the slot loop). That extra task is a second place a per-job
/// PANIC can hide: a panic surfaces here as `Err(JoinError)` on the *inner*
/// handle, NOT as a panic of the `handle` task the slot loop's
/// `job_panic_is_fatal` check guards. Downgrading it to a plain `anyhow::Error`
/// (the old behaviour) let a standalone `work` process fail only the job and
/// still exit 0 — the exact swallowed-crash the `propagate_job_panic` flag
/// exists to prevent. So in standalone mode (`propagate == true`) re-raise a
/// panic here, which panics the `handle` task; the slot loop then re-raises it
/// again up to `work::run`'s join handle for a non-zero exit. The daemon
/// (`propagate == false`) keeps its job-level resilience: the panic is
/// downgraded to a failed job and the slot loop carries on. A cancellation is
/// never a panic (`is_panic()` gates the re-raise), so a drain abort still
/// downgrades cleanly.
fn reconcile_exec_join<T>(
    key: &str,
    r: std::result::Result<Result<T>, tokio::task::JoinError>,
    propagate: bool,
) -> Result<T> {
    match r {
        Ok(inner) => inner,
        Err(join) => {
            if propagate && join.is_panic() {
                log(&format!(
                    "slot job {key} task panicked; propagating as a worker crash"
                ));
                std::panic::resume_unwind(join.into_panic());
            }
            Err(anyhow::anyhow!("slot task for job {key} panicked: {join}"))
        }
    }
}

/// Decide whether a raced job outcome is still ours to settle.
///
/// [`handle`] races job execution against activation loss with `select!`. That
/// macro can pick the completed-`exec` branch (`Some(..)`) even when the
/// refresher set the loss watch to `true` in the same tick, so the raw outcome
/// must be downgraded to "lost" (`None`) whenever the activation was fenced —
/// otherwise a job would be `complete`/`fail`ed with a stale lease after a
/// 404/409. Keyed only on the post-select watch value, so it is pure/testable.
fn reconcile_lost<T>(outcome: Option<T>, lost: bool) -> Option<T> {
    if lost {
        None
    } else {
        outcome
    }
}

/// A spawned task's [`JoinHandle`](tokio::task::JoinHandle) that **aborts** its
/// task when dropped, instead of tokio's default of *detaching* it.
///
/// [`handle`] spawns the per-job `execute` task and is itself spawned by the
/// slot loop ([`run`]), which `abort()`s the `handle` task when the slot drains
/// (or when a drain timeout aborts the whole slot mid-await). Aborting `handle`
/// drops its in-flight locals — including the inner `execute` handle. A bare
/// `JoinHandle` drop would **detach** `execute`, leaving the agent running and
/// still writing under `runs_dir` after `work::run` tore the namespace down and
/// returned. Wrapping it so drop aborts the task guarantees the whole per-job
/// tree (whose child processes are `kill_on_drop`) is torn down with the slot —
/// no job outlives it. The explicit abort on the activation-loss path still
/// works through `.0`; a second abort from this drop on an already-finished or
/// already-aborted task is a harmless no-op.
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn handle(
    jobs: Jobs,
    cfg: Arc<SlotConfig>,
    Job {
        job,
        lease,
        dispatched_at,
    }: Job,
) {
    let key = job.job_key.value().to_string();
    // The lease was started by the engine at dispatch; `dispatched_at` (derived
    // in `Jobs::activate` from the engine's `deadline`) is the conservative
    // lower bound we thread into the refresher. A separate `Instant::now()` here
    // would be LATER than dispatch by the response-transit + spawn gap, so it
    // would over-grant the first window — the exact overrun the reviewer flagged.
    let started = dispatched_at;
    // Validate the engine-supplied key BEFORE it is used to build any request
    // path. The refresher below (`extend`) and the `complete`/`fail` settle all
    // interpolate it into `/jobs/{key}` on the Nano backend, so a malformed key
    // must be rejected up front — and an activation we cannot even address must
    // not be settled. Drop it and let the engine redeliver.
    if let Err(e) = crate::jobs::validate_job_key(&key) {
        log(&format!(
            "job {key}: refusing malformed engine key ({e:#}); not spawning refresher and not settling"
        ));
        return;
    }
    log(&format!(
        "job {key} activated on {} (type {}, retries {}, lease {})",
        cfg.worker_name,
        job.r#type,
        job.retries,
        lease.as_deref().unwrap_or("none")
    ));

    // Keep the activation alive while the agent works; a 404/409 fences us out.
    let refreshes = Arc::new(AtomicUsize::new(0));
    let (lost_tx, mut lost_rx) = watch::channel(false);
    let (stop_tx, stop_rx) = watch::channel(false);
    let refresher = tokio::spawn(refresh_loop(
        jobs.clone(),
        key.clone(),
        lease.clone(),
        cfg.recovery_window,
        // Base the refresher's initial lease deadline on `started` (=
        // `dispatched_at`, derived in `Jobs::activate` from the engine's
        // `deadline` — before validation/logging/spawn) rather than an
        // `Instant::now()` taken inside the loop: the lease began at dispatch,
        // so the earlier timestamp avoids over-granting the first window by the
        // response-transit + validation/logging/spawn gap.
        started,
        refreshes.clone(),
        lost_tx,
        stop_rx,
    ));

    // Run the job on its own task so a panic fails only THIS job (the slot loop
    // survives). Race it against activation loss so a superseded worker stops.
    // `handle` is itself spawned by `run` (below) and aborted when the slot
    // drains; the `AbortOnDrop` wrapper makes that cancellation abort this inner
    // task too — never detach it (see `run`). Returning here (rather than
    // aborting) leaves the task running so the slot can settle the job; only a
    // drain/loss aborts it.
    let mut exec = AbortOnDrop(tokio::spawn(execute(
        cfg.clone(),
        key.clone(),
        job.clone(),
        jobs.clone(),
    )));
    let raced = tokio::select! {
        r = &mut exec.0 => Some(reconcile_exec_join(&key, r, cfg.propagate_job_panic)),
        // Drop the watch guard immediately; the abort/await happens below.
        _ = lost_rx.wait_for(|lost| *lost) => None,
    };
    // Pre-settlement fence check. `select!` can pick the `exec` branch even when
    // the refresher set `lost` to true in the same tick (both futures ready), so
    // re-check the watch before settling. The refresher is NOT stopped yet: a
    // `complete`/`fail` request can take up to 30s while the recovery window may
    // be ~1s, so stopping here would let the activation expire mid-settlement and
    // fence the very request that settles the job. The refresher keeps the
    // activation alive through settlement and is stopped only after it returns.
    let outcome = reconcile_lost(raced, *lost_rx.borrow());
    if outcome.is_none() {
        // We lost the activation: actually stop the agent instead of detaching
        // the task. Aborting drops the execute future, whose child processes are
        // spawned `kill_on_drop`, so the clone/agent tree is torn down before we
        // return.
        exec.0.abort();
        let _ = (&mut exec.0).await;
    }
    let elapsed = started.elapsed().as_secs_f32();
    let n = refreshes.load(Ordering::Relaxed);

    match outcome {
        None => log(&format!(
            "job {key}: activation lost after {elapsed:.1}s; agent stopped, job NOT settled (the engine will redeliver it)"
        )),
        Some(Ok(Settle::Complete(vars))) => {
            // Keep the refresher alive through the completion request so the
            // activation cannot expire while `complete` is in flight.
            let result = jobs.complete(&key, vars, &lease).await;
            stop_refresher(stop_tx, refresher).await;
            match result {
                Ok(()) => log(&format!(
                    "job {key} completed in {elapsed:.1}s (refreshes={n})"
                )),
                Err(e) => log(&format!("job {key}: complete failed: {e:#}")),
            }
        }
        Some(outcome) => {
            let (msg, vars) = match outcome {
                Ok(Settle::Fail { message, vars }) => (message, vars),
                // An infrastructure error (provisioning, run-dir setup, a
                // panic) before the agent could run.
                Err(e) => (format!("agent \"{}\" failed: {e:#}", cfg.hire.name), None),
                Ok(Settle::Complete(_)) => unreachable!("handled above"),
            };
            let retries = (job.retries - 1).max(0);
            let msg = truncate(&msg, 2000);
            // Keep the refresher alive through the failure request so the
            // activation cannot expire while `fail` is in flight.
            let result = jobs.fail(&key, retries, &msg, vars, &lease).await;
            stop_refresher(stop_tx, refresher).await;
            match result {
                Ok(()) => log(&format!(
                    "job {key} failed after {elapsed:.1}s (refreshes={n}, retries left {retries}): {msg}"
                )),
                Err(e2) => log(&format!(
                    "job {key}: fail failed: {e2:#} (original error: {msg})"
                )),
            }
        }
    }
}

/// Stop the lease refresher and wait for it to fully exit. Signal a graceful
/// stop and AWAIT the task — never `abort()`: aborting could cancel an in-flight
/// `extend`, dropping the very request that would report a 404/409 fence. A
/// graceful stop lets any in-flight extend run to completion first; once the
/// task is joined no further writes to the loss watch can happen.
async fn stop_refresher(stop_tx: watch::Sender<bool>, refresher: tokio::task::JoinHandle<()>) {
    let _ = stop_tx.send(true);
    let _ = refresher.await;
}

/// Restrict a directory to owner-only access (mode 0700) on Unix, so job data
/// placed under the shared temp directory is not readable/traversable by other
/// local users. A no-op when the path is absent. Used only by the non-Unix
/// path-based prepare fallback (Unix preparation chmods through the pinned fd
/// instead); kept non-Unix-only so a Unix build has no dead code.
#[cfg(not(unix))]
fn restrict_dir_mode(dir: &Path) -> Result<()> {
    let _ = dir;
    Ok(())
}

/// Bail when `dir` (or the runs root above it) is a symlink. The check/remove/
/// create sequence in [`execute`] is not atomic: another local process can swap
/// a numeric job dir — or the runs root — for a symlink between operations, so
/// the agent cwd and `restrict_dir_mode` would otherwise target a path outside
/// `runs_dir`. `symlink_metadata` inspects the link itself rather than
/// following it, so a dangling or replaced link is still caught.
///
/// On Unix the pinned prepare/sweep paths refuse a symlink atomically at the
/// no-follow open instead, so this path-based check is only reached by the
/// non-Unix fallback (and the tests exercising the rejection).
#[cfg(any(not(target_os = "linux"), test))]
pub(crate) fn reject_symlink(dir: &Path) -> Result<()> {
    if std::fs::symlink_metadata(dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        bail!(
            "refusing to use symlinked path {} (possible local symlink attack)",
            dir.display()
        );
    }
    Ok(())
}

/// Bail when any *existing ancestor* of `dir` is a symlink. [`reject_symlink`]
/// only inspects the leaf `runs_dir` / `run_dir`, but `create_dir_all` follows a
/// symlinked ancestor: if a configurable `--runs-dir` (or an `$XDG_STATE_HOME`
/// state root) is missing under a world-writable parent, another local user can
/// pre-create a symlinked ancestor so the job directory is materialised outside
/// the intended root — and the leaf check cannot see it, because the final path
/// is then a real directory at the redirected location. Walking every existing
/// ancestor and rejecting the first symlink refuses that redirection before we
/// create or touch job data. A non-existent ancestor (`symlink_metadata` errors)
/// is skipped: `create_dir_all` will materialise it as a fresh real directory,
/// not follow a link. Paired with the leaf [`reject_symlink`] and re-run after
/// the non-atomic create, this closes the whole chain to symlink redirection.
///
/// On Unix the runs root is now materialised no-follow component-by-component
/// ([`crate::saferoot::DirHandle::open_or_create_root_nofollow`]), so this
/// path-based whole-chain check is only reached by the non-Unix fallback (and
/// the tests exercising the rejection) — exactly like [`reject_symlink`].
#[cfg(any(not(unix), test))]
pub(crate) fn reject_symlinked_ancestors(dir: &Path) -> Result<()> {
    for ancestor in dir.ancestors() {
        if std::fs::symlink_metadata(ancestor)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            bail!(
                "refusing to use {}: ancestor {} is a symlink (possible local symlink attack)",
                dir.display(),
                ancestor.display()
            );
        }
    }
    Ok(())
}

/// Bail when any component of `dir` strictly *below* `anchor` is a symlink,
/// leaving the anchor itself and its own ancestors unchecked (the anchor is
/// trusted: on macOS the system temp base contains the platform symlink `/var` →
/// `/private/var`). [`reject_symlinked_ancestors`] walks the whole chain to the
/// filesystem root, which would reject that legitimate platform link. When the
/// trusted base is known, the operator-controlled tail beneath it is the part a
/// same-UID attacker can plant a link in — so validate exactly that tail
/// no-follow, on the ORIGINAL (pre-canonicalization) path, before
/// [`canonicalize_existing_base`] resolves the trusted anchor's platform links.
/// `anchor` must be an ancestor of `dir` (or equal to it); components at or
/// above `anchor` are trusted and skipped. A non-existent component is skipped:
/// `create_dir_all` materialises it as a fresh real directory, not a link.
/// Two path-based fallbacks use this (and the tests exercising the rejection):
/// the non-Unix run-dir bootstrap, and the non-Linux agent-`c8ctl`-seed
/// fallback ([`create_agent_c8ctl_dir_path_based`], reached on macOS where the
/// strict whole-chain no-follow open would reject legitimate platform symlinks
/// like `/var` → `/private/var`). On Linux the worker-namespace bootstrap and
/// the seed both materialise/pin no-follow (`open_or_create_root_nofollow` /
/// `open_root_nofollow`) instead, closing the check→create race rather than
/// merely re-checking after it — so this path-based check is compiled off there
/// (outside tests). Gated `not(target_os = "linux")` (not `not(unix)`) so the
/// macOS seed fallback can anchor its ancestor check at the trusted runs root.
#[cfg(any(not(target_os = "linux"), test))]
pub(crate) fn reject_symlinked_ancestors_below(dir: &Path, anchor: &Path) -> Result<()> {
    // Walk dir's ancestors from the leaf up to (but not past) `anchor`, stopping
    // before the anchor's own (trusted) ancestors. The anchor itself is trusted:
    // break at it WITHOUT inspecting its own type, so a platform symlink in the
    // anchor (macOS `/var`) is not rejected.
    for ancestor in dir.ancestors() {
        if ancestor == anchor {
            break;
        }
        if std::fs::symlink_metadata(ancestor)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            bail!(
                "refusing to use {}: component {} is a symlink (possible local symlink attack)",
                dir.display(),
                ancestor.display()
            );
        }
    }
    Ok(())
}

/// Canonicalize only the *existing* prefix of `dir`, leaving any not-yet-created
/// trailing components unresolved. This resolves PLATFORM symlinks in a trusted
/// base (macOS `/var` → `/private/var`, where the system temp dir lives) so the
/// no-follow [`reject_symlink`] / [`reject_symlinked_ancestors`] checks do not
/// reject a legitimate temp root — while a USER-planted symlink in the
/// not-yet-created tail (e.g. the worker's own `rust-worker-<pid>` leaf) is left
/// unresolved and so still rejected by those checks. A symlinked ancestor of the
/// existing base is resolved here (the base is trusted), but a symlinked
/// ancestor of the *canonical* base is still caught by the re-validation.
pub(crate) fn canonicalize_existing_base(dir: &Path) -> Result<PathBuf> {
    // Collect the leading components that already exist on disk.
    let mut existing = PathBuf::new();
    let mut rest: Vec<&std::ffi::OsStr> = Vec::new();
    let mut split = false;
    for comp in dir.components() {
        if split {
            rest.push(comp.as_os_str());
            continue;
        }
        let mut candidate = existing.clone();
        candidate.push(comp.as_os_str());
        if candidate.exists() {
            existing = candidate;
        } else {
            // First component that does not (yet) exist: everything from here on
            // is the unresolved tail.
            split = true;
            rest.push(comp.as_os_str());
        }
    }
    // Canonicalize the existing prefix (resolves platform symlinks), then
    // re-attach the unresolved tail. If nothing exists, fall back to the
    // current directory as the anchor.
    let base = if existing.as_os_str().is_empty() {
        std::env::current_dir().context("resolving current directory for run-dir base")?
    } else {
        std::fs::canonicalize(&existing)
            .with_context(|| format!("canonicalizing existing base {}", existing.display()))?
    };
    let mut out = base;
    for comp in rest {
        out.push(comp);
    }
    Ok(out)
}

/// The per-job run directory, prepared once and carried as a pinned, no-follow
/// capability: every later step that needs to *enter* or *name* the run dir
/// derives it from this handle (fd-relative `open_child` / fd-recovered
/// `path()`), never by re-resolving the path — so a same-UID actor swapping or
/// replacing a path component after preparation cannot redirect a launch or
/// the ACP session workspace outside the validated tree (#35).
pub(crate) struct PreparedRun {
    /// The pinned run directory (opened no-follow, held by fd).
    cwd: crate::safecwd::CwdHandle,
}

impl PreparedRun {
    /// The pinned run directory itself, for a job with no repository (the
    /// agent and the HEAD probe run in the run dir directly).
    pub(crate) fn agent_cwd(&self) -> &crate::safecwd::CwdHandle {
        &self.cwd
    }
}

/// Prepare a per-job run directory under `runs_dir` with the full symlink and
/// permission hardening, wiping any stale prior-attempt contents. Shared by the
/// `daemon` and `work` (both run jobs through [`execute`]) so every run gets
/// identical protection: reject a symlinked leaf / ancestor before *and* after
/// the non-atomic remove+create (a local process can swap the fresh dir for a
/// link in between), then restrict both the runs root and the job dir to 0700 so
/// the clone, prompt-derived files, and `result.json` are not readable by other
/// local users regardless of umask — this still matters when `runs_dir` falls
/// back to a shared system temp location.
pub(crate) fn prepare_run_dir(
    runs_dir: &Path,
    run_dir: &Path,
) -> Result<crate::safecwd::CwdHandle> {
    #[cfg(unix)]
    {
        prepare_run_dir_pinned(runs_dir, run_dir).map_err(|e| match e {
            crate::saferoot::PinError::Io(e) => {
                anyhow::Error::new(e).context(format!("preparing run dir {}", run_dir.display()))
            }
        })
    }
    #[cfg(not(unix))]
    {
        prepare_run_dir_path_based(runs_dir, run_dir)
    }
}

/// `prepare_run_dir` dispatched to the blocking pool. Preparing a run dir wipes
/// any stale prior-attempt checkout (a recursive removal); run inline on a Tokio
/// worker thread that can block the executor long enough to starve the lease
/// refresher (especially on a single-core host) and lose the very lease this job
/// is running under. Use this from async contexts; `prepare_run_dir` remains for
/// synchronous callers and tests.
pub(crate) async fn prepare_run_dir_blocking(
    runs_dir: PathBuf,
    run_dir: PathBuf,
) -> Result<crate::safecwd::CwdHandle> {
    // The wipe/create is synchronous; a panic in the blocking task surfaces as a
    // `JoinError`, which we treat as the prepare failing (the run dir state is
    // then unknown, so failing the job is the safe outcome).
    tokio::task::spawn_blocking(move || prepare_run_dir(&runs_dir, &run_dir))
        .await
        .map_err(|e| anyhow::Error::new(e).context("prepare_run_dir blocking task panicked"))?
}

/// `prepare_run_dir` via a no-follow handle pinned to the runs root: the
/// stale-wipe, create, and 0700 chmod of both the root and the job dir all
/// happen *relative to that pinned handle*, so a same-UID actor cannot swap
/// `runs_dir` (or an ancestor) for a symlink between a check and the operation
/// and redirect the remove/create outside the workspace — and the job-dir
/// handle preparation returns is the *exact* inode it wiped and secured, so the
/// launch never reopens `run_dir` by path (which a same-UID actor could have
/// replaced with an ordinary, unprepared tree in between). This is the atomic
/// fix the path-based `reject_symlink` re-checks can only approximate.
/// `run_dir` is always `<runs_dir>/<key>` (a single, engine-validated numeric
/// component), so its `file_name()` is the child directory to prepare.
#[cfg(unix)]
fn prepare_run_dir_pinned(
    runs_dir: &Path,
    run_dir: &Path,
) -> std::result::Result<crate::safecwd::CwdHandle, crate::saferoot::PinError> {
    use crate::saferoot::{DirHandle, PinError};
    let name = run_dir.file_name().ok_or_else(|| {
        PinError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("run dir {} has no final component", run_dir.display()),
        ))
    })?;
    // Bootstrap: the runs root must exist before it can be opened no-follow.
    // Materialise it by walking and creating each missing component RELATIVE to
    // its already-pinned parent (`open_or_create_root_nofollow`), never via a
    // path-based `create_dir_all`: a path-based create *follows* a symlinked
    // ancestor, so a same-UID actor swapping a writable ancestor for a symlink
    // between a no-follow check and the create could redirect the materialised
    // root into an attacker-chosen target — building the run dir outside the
    // workspace before the no-follow open ever ran. The component-wise
    // create+pin closes that window: each step is anchored on the previous
    // step's pinned inode, and an existing or swapped-in symlinked component is
    // refused by the no-follow open rather than followed.
    let root = DirHandle::open_or_create_root_nofollow(runs_dir, 0o700)?;
    // DEFER THE WIPE for a retained checkout. `prepare_child_dir` below wipes
    // `<name>` unconditionally — correct for an ordinary retry, but WRONG when
    // the prior attempt was RETAINED (a completed run whose unpushed commits
    // live only in `<name>`) and then redelivered after a failed/fenced
    // `jobs.complete`: that wipe would destroy the only copy of the work. When
    // `<name>/<RETENTION_MARKER>` is present, set the retained dir aside
    // (rename it to a unique quarantine sibling) instead of wiping it, so the
    // redelivery gets a fresh `<name>` while the retained work survives for
    // recovery / the `sweep_stale_runs` cadence. See [`RETENTION_MARKER`].
    quarantine_retained_run_dir(&root, name)?;
    let child = root.prepare_child_dir(name, 0o700).map_err(PinError::Io)?;
    // Carry the EXACT pinned child inode preparation just created and secured
    // into the launch — never reopen `run_dir` by path, which a same-UID actor
    // could have swapped for an ordinary (unwiped, unsecured) tree in between.
    Ok(crate::safecwd::CwdHandle::from_fd(child.into_fd()))
}

/// Defer the wipe of a RETAINED run dir on redelivery. When `<name>` carries a
/// [`RETENTION_MARKER`] file, the prior attempt was a completed-but-unpushed run
/// whose only copy of the agent's work lives in `<name>`; wiping it (the
/// `prepare_child_dir` the caller is about to do) would destroy that work if
/// this activation is a redelivery after a failed/fenced `jobs.complete`. Set
/// the retained dir aside — rename `<name>` to a unique quarantine sibling —
/// so the caller can prepare a fresh `<name>` while the retained work survives
/// for recovery and the `sweep_stale_runs` cadence.
///
/// Everything is relative to the pinned `root` handle (`renameat`/`fstatat`),
/// so a same-UID actor swapping an ancestor cannot redirect the check or the
/// rename outside the runs root.
///
/// TOCTOU-hardened: the check and the wipe are made atomic by renaming FIRST.
/// A naive "open `<name>`, stat its marker, drop the handle, then let
/// `prepare_child_dir` wipe `<name>`" sequence leaves a window: after the
/// pinned child is inspected and dropped, a same-UID actor can replace `<name>`
/// with a *marked* retained checkout before `prepare_child_dir` runs, and that
/// checkout is then wiped despite carrying the marker. To close it, `<name>` is
/// renamed to a unique sibling up front — `renameat` atomically detaches
/// whatever inode `<name>` currently names — and THAT renamed inode is then
/// inspected through a pinned handle and either deleted (unmarked) or kept
/// (marked). The path `<name>` is never touched again, so a swap of `<name>`
/// after the rename cannot redirect the wipe onto a different, marked checkout.
///
/// A dir that definitively has no marker (`NotFound`) is an ordinary stale
/// attempt and is deleted (it was already renamed aside, so the deletion still
/// targets the exact inspected inode). A symlinked `<name>` is left untouched
/// (the rename would target the link, not a retained checkout) and handed to
/// the caller's no-follow wipe as usual. The marker LOOKUP fails closed: any
/// open/stat error other than "definitively absent" (a transient I/O or
/// permission failure) is propagated — with the dir already set aside under its
/// quarantine name, never wiped — so preparation stops rather than risk
/// destroying a possibly-retained checkout whose marker could not be read.
#[cfg(unix)]
fn quarantine_retained_run_dir(
    root: &crate::saferoot::DirHandle,
    name: &std::ffi::OsStr,
) -> std::result::Result<(), crate::saferoot::PinError> {
    use crate::saferoot::PinError;
    // Rename `<name>` aside to a unique quarantine sibling FIRST. The suffix
    // mirrors the per-activation fallback-branch uniqueness (`process_rand_token`
    // + pid + clock + a process-local sequence), so concurrent redeliveries can
    // never collide on the quarantine name. This is the atomic step that closes
    // the check-then-wipe race: whatever inode `<name>` names right now is moved
    // to `quarantine`, and every later step (inspect / delete / keep) acts on
    // `quarantine`, never on the `<name>` path again.
    let quarantine = std::ffi::OsString::from(format!(
        "{}.retained-{}-{}-{}-{}",
        name.to_string_lossy(),
        process_rand_token(),
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
        ACTIVATION_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    match root.rename_child(name, &quarantine) {
        Ok(()) => {}
        // `NotFound`: no `<name>` exists at all — nothing to quarantine or wipe;
        // the caller's `prepare_child_dir` will simply create it fresh.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        // A symlinked or plain-file `<name>` is not a retained checkout (the
        // rename would target the link itself). Rename it aside too so the
        // caller starts clean, then fall through to the inspect step below,
        // which classifies it as "no marker" and deletes it via the pinned
        // no-follow `remove_tree`. Any OTHER rename error (a transient I/O or
        // permission failure) is propagated so preparation stops rather than
        // risk wiping a possibly-retained checkout.
        Err(e) => return Err(PinError::Io(e)),
    }

    // `<name>` is now detached; inspect the renamed inode `<quarantine>` through
    // a pinned no-follow handle. FAIL CLOSED: only a definitively-NOT-retained
    // leaf is deleted — `NotFound` (no marker) or a non-directory `<quarantine>`
    // (a symlink or plain file is not a retained checkout). Any OTHER open/stat
    // error (a transient I/O or permission failure) leaves the marker's presence
    // UNKNOWN, and the dir may hold the only copy of retained unpushed work:
    // propagate the error so preparation stops WITHOUT deleting it. The dir is
    // already safely set aside under `quarantine`, so it survives regardless.
    let marker_absent = |e: std::io::Error| -> std::result::Result<bool, PinError> {
        // The no-follow dir open refuses a symlinked `<quarantine>` with ELOOP
        // (or ENOTDIR when O_DIRECTORY is checked first, or the portable
        // post-open check's InvalidInput); a plain-file `<quarantine>` fails it
        // with ENOTDIR. None of these is a real retained checkout directory, so
        // each is treated as "no marker" and deleted below.
        let raw = e.raw_os_error();
        let not_a_checkout_dir = e.kind() == std::io::ErrorKind::InvalidInput
            || raw == Some(libc::ELOOP)
            || raw == Some(libc::ENOTDIR);
        if e.kind() == std::io::ErrorKind::NotFound || not_a_checkout_dir {
            Ok(true)
        } else {
            Err(PinError::Io(std::io::Error::new(
                e.kind(),
                format!(
                    "could not determine whether run dir {} carries a retention marker; \
                     refusing to wipe a possibly-retained checkout",
                    name.to_string_lossy()
                ),
            )))
        }
    };
    // Keep the pinned handle we inspect through: the "no marker" wipe below must
    // delete the EXACT inode we validated here, not a replacement a same-UID
    // actor could rename onto `<quarantine>` after the inspected handle is
    // dropped. `None` means `<quarantine>` is not a real directory (a symlink or
    // plain file, or already gone) — there is no inode to pin, so it is unlinked
    // as a non-directory entry instead.
    let mut inspected: Option<crate::saferoot::DirHandle> = None;
    let marker_present = match root.open_child_dir(&quarantine, false) {
        Ok(child) => {
            let present = match child.symlink_metadata(std::ffi::OsStr::new(RETENTION_MARKER)) {
                Ok(m) => !m.is_dir || m.is_symlink, // a regular file / symlink marker
                Err(e) => {
                    if marker_absent(e)? {
                        false
                    } else {
                        unreachable!("marker_absent returns Ok(true) or Err")
                    }
                }
            };
            inspected = Some(child);
            present
        }
        Err(e) => {
            if marker_absent(e)? {
                false
            } else {
                unreachable!("marker_absent returns Ok(true) or Err")
            }
        }
    };
    if !marker_present {
        // An ordinary stale attempt (no retention marker): delete the renamed
        // inode. Delete through the EXACT inode we just inspected — never a
        // by-name re-resolution — so a same-UID actor who renames
        // `<quarantine>` aside and drops a marked retained checkout at that name
        // in the window after inspection cannot trick this into wiping the
        // replacement (check-then-wipe TOCTOU). `remove_inspected_dir` empties
        // through the pinned handle and removes only an empty entry
        // (`AT_REMOVEDIR`), so a non-empty swapped-in checkout fails closed.
        match inspected {
            Some(child) => root
                .remove_inspected_dir(&quarantine, &child)
                .map_err(PinError::Io)?,
            // Not a directory (symlink / plain file): unlink the entry itself.
            // `remove_nondir` fails `EISDIR` if it was swapped for a directory,
            // so a replacement checkout is never descended into or wiped.
            None => root.remove_nondir(&quarantine).map_err(PinError::Io)?,
        }
        return Ok(());
    }
    // Retained: keep the renamed dir aside. It keeps its mtime and is aged out
    // by `sweep_stale_runs` like any retained run.
    log(&format!(
        "run dir {} carries a retention marker — setting it aside as {} instead of wiping, so a \
         settlement-failure redelivery cannot destroy the retained (unpushed) work",
        name.to_string_lossy(),
        quarantine.to_string_lossy()
    ));
    Ok(())
}

/// Path-based `prepare_run_dir`: the non-Unix fallback (no `openat`/`fchmod`
/// pinned-handle support — not a supported daemon host). Rejects a symlinked
/// leaf / ancestor before *and* after the non-atomic remove+create — a
/// best-effort approximation of the pinned-handle guarantee that cannot fully
/// close the TOCTOU window. Every Unix host uses the pinned
/// [`prepare_run_dir_pinned`] instead.
#[cfg(not(unix))]
fn prepare_run_dir_path_based(
    runs_dir: &Path,
    run_dir: &Path,
) -> Result<crate::safecwd::CwdHandle> {
    reject_symlink(runs_dir)?;
    reject_symlink(run_dir)?;
    reject_symlinked_ancestors(run_dir)?;
    if run_dir.exists() {
        std::fs::remove_dir_all(run_dir)
            .with_context(|| format!("clearing stale {}", run_dir.display()))?;
    }
    std::fs::create_dir_all(run_dir).with_context(|| format!("creating {}", run_dir.display()))?;
    reject_symlink(runs_dir)?;
    reject_symlink(run_dir)?;
    reject_symlinked_ancestors(run_dir)?;
    restrict_dir_mode(runs_dir)?;
    restrict_dir_mode(run_dir)?;
    // Pin the prepared dir no-follow and hand the handle back, so the caller
    // carries the validated inode into the launch rather than reopening the
    // path (this backend cannot pin atomically, but a leaf re-open right after
    // the final no-follow checks above is the closest this fallback gets).
    crate::safecwd::CwdHandle::open(run_dir)
        .with_context(|| format!("pinning prepared run dir {}", run_dir.display()))
}

/// Reap a completed run directory under `runs_dir` with the same pinned
/// no-follow guarantee as [`prepare_run_dir`]: the removal happens *relative to*
/// a no-follow pinned handle on the runs root, so a same-UID actor cannot swap
/// `run_dir` (or an ancestor) for a symlink between the job's completion and
/// this cleanup and redirect a path-based `remove_dir_all` into deleting an
/// unrelated tree outside the workspace. Falls back to a plain `remove_dir_all`
/// only on a non-Unix host (no pinned-handle support). `run_dir` is always
/// `<runs_dir>/<key>` (a single engine-validated component), so its
/// `file_name()` is the child to remove. A missing dir is treated as success.
pub(crate) fn reap_run_dir(runs_dir: &Path, run_dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use crate::saferoot::{DirHandle, PinError};
        if let Some(name) = run_dir.file_name() {
            match DirHandle::open_root_nofollow(runs_dir, false) {
                Ok(root) => return root.remove_tree(name),
                // A refused symlinked root (ELOOP) or any other error is a real,
                // security-relevant outcome — surface it, never retry the weaker
                // path-based remove that would follow the very link we refused.
                Err(PinError::Io(e)) => return Err(e),
            }
        }
    }
    #[cfg(not(unix))]
    let _ = runs_dir;
    match std::fs::remove_dir_all(run_dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// `reap_run_dir` dispatched to the blocking pool. Reaping removes a job's whole
/// checkout (a recursive removal); run inline on a Tokio worker thread it can
/// block the executor long enough to starve the lease refresher (especially on a
/// single-core host) and lose the lease before `complete_job` lands, redelivering
/// the job. Use this from async contexts; `reap_run_dir` remains for synchronous
/// callers and tests. Best-effort like the caller: a panic in the blocking task
/// is logged and swallowed, never propagated.
pub(crate) async fn reap_run_dir_blocking(runs_dir: PathBuf, run_dir: PathBuf, key: &str) {
    let label = run_dir.clone();
    let outcome = tokio::task::spawn_blocking(move || reap_run_dir(&runs_dir, &run_dir)).await;
    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(e)) => log(&format!(
            "job {key}: failed to reap run dir {}: {e:#}",
            label.display()
        )),
        Err(join) => log(&format!(
            "job {key}: reap_run_dir blocking task panicked for {}: {join}",
            label.display()
        )),
    }
}

/// Write the retention marker into a RETAINED run dir, dispatched to the
/// blocking pool. The marker write performs a file `fsync` *and* a directory
/// `fsync` (durability: a redelivery must observe the marker, see
/// [`crate::safecwd::CwdHandle::write_child_file`]), and the fail-closed
/// fallback renames the retained dir aside. Both are synchronous filesystem
/// operations; run inline on a Tokio worker thread immediately before job
/// settlement they can block the executor on a slow/unhealthy filesystem long
/// enough to starve the lease refresher and lose this job's lease — the same
/// failure mode [`reap_run_dir_blocking`] avoids. Dispatch them off the worker
/// thread instead.
///
/// FAIL CLOSED is preserved end to end: a marker-write failure still
/// quarantines the retained dir (on the blocking pool), and if the blocking
/// task itself panics — leaving neither the marker nor its in-task quarantine
/// guaranteed — the dir is quarantined from here as a last resort, so a
/// settlement-failure redelivery can never wipe the only copy of the unpushed
/// work.
async fn write_retention_marker_blocking(
    cwd: crate::safecwd::CwdHandle,
    runs_dir: PathBuf,
    run_dir: PathBuf,
    key: &str,
) {
    let k = key.to_string();
    let task_runs_dir = runs_dir.clone();
    let task_run_dir = run_dir.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        if let Err(e) = cwd.write_child_file(std::ffi::OsStr::new(RETENTION_MARKER), b"retained\n")
        {
            log(&format!(
                "job {k}: could not durably write the retention marker into the pinned run dir \
                 ({e}); quarantining the retained checkout now so a settlement-failure \
                 redelivery cannot wipe the only copy of the unpushed work"
            ));
            quarantine_unmarked_retained_run(&task_runs_dir, &task_run_dir, &k);
        }
    })
    .await;
    if let Err(join) = outcome {
        // The blocking task panicked: neither the marker write nor its in-task
        // fallback quarantine is guaranteed to have run, so fail closed by
        // quarantining the retained dir from here. This backstop rename is
        // cheap (no `fsync`) and only reached on a panic, so running it inline
        // does not meaningfully risk starving the lease refresher.
        log(&format!(
            "job {key}: retention-marker blocking task panicked for {} ({join}); quarantining the \
             retained checkout as a fail-closed backstop so a redelivery cannot wipe the only \
             copy of the unpushed work",
            run_dir.display()
        ));
        quarantine_unmarked_retained_run(&runs_dir, &run_dir, key);
    }
}

/// Fail-closed backstop for the retention marker: when the marker cannot be
/// durably written into a run dir we have decided to RETAIN (disk-full,
/// permission, I/O error), set the retained dir aside immediately — rename
/// `<run_dir>` to a unique quarantine sibling under the runs root — so a
/// settlement-failure redelivery finds no `<key>` to wipe and starts fresh,
/// while the only copy of the unpushed work survives for recovery / the
/// `sweep_stale_runs` cadence. This is the same rename-aside
/// [`quarantine_retained_run_dir`] performs, done eagerly because the marker
/// that would normally trigger it could not be written.
///
/// Best-effort and pinned no-follow like [`reap_run_dir`]: the rename is
/// relative to a no-follow pinned handle on the runs root, so a same-UID actor
/// cannot redirect it. A failure (e.g. the dir was already reaped/renamed, or
/// the runs root is unavailable) is only logged — the run is still retained in
/// memory this run, and losing the quarantine is no worse than the pre-fix
/// best-effort marker behaviour. Non-Unix hosts fall back to a path-based
/// rename (not a supported daemon host).
#[cfg(unix)]
fn quarantine_unmarked_retained_run(runs_dir: &Path, run_dir: &Path, key: &str) {
    use crate::saferoot::DirHandle;
    let Some(name) = run_dir.file_name() else {
        return;
    };
    let quarantine = std::ffi::OsString::from(format!(
        "{}.retained-{}-{}-{}-{}",
        name.to_string_lossy(),
        process_rand_token(),
        std::process::id(),
        SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
        ACTIVATION_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let outcome = DirHandle::open_root_nofollow(runs_dir, false)
        .map_err(|e| match e {
            crate::saferoot::PinError::Io(e) => e,
        })
        .and_then(|root| root.rename_child(name, &quarantine));
    match outcome {
        Ok(()) => log(&format!(
            "job {key}: set the retained run dir {} aside as {} (its retention marker could not be \
             written), so a redelivery cannot wipe the only copy of the unpushed work",
            run_dir.display(),
            quarantine.to_string_lossy()
        )),
        Err(e) => log(&format!(
            "job {key}: could not quarantine the retained run dir {} after the marker write \
             failed ({e}); it is retained in memory this run but is not guarded against a \
             settlement-failure redelivery wipe",
            run_dir.display()
        )),
    }
}

/// Non-Unix fallback for [`quarantine_unmarked_retained_run`]: no pinned-handle
/// rename, so rename by path. Best-effort — not a supported daemon host.
#[cfg(not(unix))]
fn quarantine_unmarked_retained_run(runs_dir: &Path, run_dir: &Path, key: &str) {
    let Some(name) = run_dir.file_name() else {
        return;
    };
    let quarantine = runs_dir.join(format!(
        "{}.retained-{}-{}",
        name.to_string_lossy(),
        std::process::id(),
        ACTIVATION_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    if let Err(e) = std::fs::rename(run_dir, &quarantine) {
        log(&format!(
            "job {key}: could not quarantine the retained run dir {} after the marker write \
             failed ({e})",
            run_dir.display()
        ));
    }
}

/// How long a *failed* run directory is retained under `runs_dir` for
/// post-mortem inspection before it is swept. Successful runs are reaped
/// immediately on completion (see [`execute`]); only failed runs — which bail
/// via `?` and are deliberately left in place — accumulate. On a long-lived
/// daemon that retention is otherwise unbounded, so leftover failed runs are
/// deleted once they age past this window (3 days).
pub(crate) const FAILED_RUN_RETENTION: Duration = Duration::from_secs(3 * 24 * 60 * 60);

/// Name of the retention marker file written into a run dir when [`execute`]
/// decides to RETAIN it (a completed run whose provisioned commits were not
/// pushed, or that finalize flagged for stranded/incomplete work). The marker
/// makes that retention decision durable across a settlement failure: `execute`
/// returns `Settle::Complete` and the caller sends `jobs.complete` *afterward*,
/// so if that completion fails or is fenced the engine redelivers the SAME job
/// key and the next `execute` would otherwise `prepare_run_dir` → wipe the
/// retained checkout, destroying the only copy of the unpushed work. While the
/// marker is present, [`prepare_run_dir`] defers the wipe — it sets the retained
/// dir aside (quarantine) instead of removing it — so a redelivery cannot
/// destroy retained work before settlement durability is confirmed. The
/// quarantined dir is aged out by `sweep_stale_runs` like any retained run.
///
/// The marker is a durability HINT, not a security boundary: it is written after
/// the agent has finished, inside the `0700` run dir. A same-UID agent could
/// plant or remove it, but that only ever steers the wipe in the *conservative*
/// direction (preserve rather than delete) or reverts to the pre-marker
/// behaviour — it can never cause work to be deleted that would otherwise be
/// kept, nor keep a dir the sweep would not already retain.
pub(crate) const RETENTION_MARKER: &str = ".nano-retain-unpushed";

/// Process-global set of run directories currently being serviced by a slot.
///
/// [`sweep_stale_runs`] reaps aged directories purely from their mtime, but an
/// in-flight agent can legitimately run *longer* than [`FAILED_RUN_RETENTION`]
/// without ever writing to its run dir (so its mtime ages out) — and a
/// *different* slot runs the sweep at the start of every job. Without this
/// guard, that concurrent sweep could delete a live checkout out from under a
/// still-running agent, corrupting its work or losing its result. Every slot
/// registers its run dir here for the duration of the job (see
/// [`ActiveRunGuard`]) and the sweep skips any registered path, so only genuinely
/// abandoned (failed, post-mortem) directories are ever removed.
///
/// Registrations are **reference-counted**: a job dir is keyed by job key and so
/// is reused across retries, and an old attempt's [`ActiveRunGuard`] can still be
/// dropping (its `execute` future unwinding) while the retry has already
/// registered the same path. A plain set would let that late drop unregister the
/// path out from under the live retry, re-exposing its checkout to the sweep. The
/// count keeps the path registered until the *last* overlapping guard drops.
fn active_runs() -> &'static Mutex<HashMap<PathBuf, usize>> {
    static ACTIVE: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();
    ACTIVE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// RAII registration of an in-flight run directory in [`active_runs`]. The dir
/// is protected from the sweep from construction until this guard drops, which
/// covers every exit path of [`execute`] — normal return, an early `?` bail, or
/// a panic — so a registration can never leak and permanently pin a dir.
struct ActiveRunGuard(PathBuf);

impl ActiveRunGuard {
    fn new(run_dir: &Path) -> Self {
        if let Ok(mut map) = active_runs().lock() {
            *map.entry(run_dir.to_path_buf()).or_insert(0) += 1;
        }
        ActiveRunGuard(run_dir.to_path_buf())
    }
}

impl Drop for ActiveRunGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = active_runs().lock() {
            if let Some(count) = map.get_mut(&self.0) {
                *count -= 1;
                if *count == 0 {
                    map.remove(&self.0);
                }
            }
        }
    }
}

/// Per-run-dir **exclusive execution claims**.
///
/// The refcounted [`active_runs`] registry protects a run dir from the *sweep*,
/// but it deliberately permits *overlapping* registrations (a retry registers
/// while the superseded attempt's guard is still dropping). That is correct for
/// sweep-protection but is NOT workspace ownership: [`execute`] *wipes and
/// recreates* the run dir in [`prepare_run_dir`]. If a lease expires and the
/// engine redelivers the job to a second slot before the first observes the
/// fence, both attempts would otherwise mutate the same path — the retry's wipe
/// could delete the first agent's live checkout/`result.json`, and the retry's
/// fresh checkout could be polluted by the first agent's not-yet-killed writes
/// (or its `remove_dir_all`/`create_dir_all` could race those writes and fail).
///
/// This map hands each run dir a single async mutex, so [`RunClaim::acquire`]
/// gives exactly one attempt exclusive ownership of the workspace. A retry
/// `await`s the claim and only wipes/runs once the superseded attempt has fully
/// released it — which happens when that attempt's `execute` future drops, i.e.
/// after its abort has torn the process tree down (`kill_on_drop`). So no two
/// attempts ever own the workspace at once. The wait is bounded: the only way a
/// second attempt for a key exists is lease expiry, which fences and tears down
/// the first.
fn run_claims() -> &'static Mutex<HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>> {
    static CLAIMS: OnceLock<Mutex<HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    CLAIMS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// RAII exclusive claim on a run dir (see [`run_claims`]). Held for the whole
/// duration an attempt mutates its workspace; dropping it releases the claim and
/// prunes the map entry when no other attempt references it, so the claim table
/// cannot grow without bound across distinct job keys.
struct RunClaim {
    run_dir: PathBuf,
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl RunClaim {
    async fn acquire(run_dir: &Path) -> RunClaim {
        // Clone-or-create the per-path lock under the brief std mutex, then await
        // exclusive ownership of it. Acquiring the inner lock is NOT done while
        // holding the std mutex, so a long-held claim never blocks claims on
        // other run dirs.
        let lock = {
            let mut map = run_claims()
                .lock()
                // The map is only ever touched for these brief, panic-free entry
                // ops, so poisoning is effectively impossible; recover the guard
                // rather than panic (matching `active_runs`' fail-safe style) so a
                // claim still enforces exclusivity even after unrelated poisoning.
                .unwrap_or_else(|e| e.into_inner());
            map.entry(run_dir.to_path_buf())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };
        let guard = lock.lock_owned().await;
        RunClaim {
            run_dir: run_dir.to_path_buf(),
            guard: Some(guard),
        }
    }
}

impl Drop for RunClaim {
    fn drop(&mut self) {
        // Release the lock FIRST so a waiter can proceed, then prune the map
        // entry if nothing else references it. `strong_count == 1` means only the
        // map holds the `Arc` (our owned guard — which also held a clone — is now
        // dropped and no other attempt is parked on or owns it), so it is safe to
        // remove. A concurrent `acquire` serialises on the same std mutex: if it
        // cloned the `Arc` first the count is >= 2 and we leave the entry for it
        // to prune later; if we remove first it simply inserts a fresh lock. Any
        // waiter that already owns the lock keeps it alive via its own clone.
        drop(self.guard.take());
        let mut map = run_claims().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(lock) = map.get(&self.run_dir) {
            if Arc::strong_count(lock) == 1 {
                map.remove(&self.run_dir);
            }
        }
    }
}

/// Whether `path` is a currently in-flight run dir that must not be swept.
/// Only the tests probe this directly; the sweep itself uses the atomic
/// [`remove_if_inactive`] so the check and the removal stay one locked step.
#[cfg(test)]
fn is_active_run(path: &Path) -> bool {
    active_runs()
        .lock()
        .map(|map| map.contains_key(path))
        .unwrap_or(false)
}

/// Test-only seam for the check/remove TOCTOU regression test: when armed with a
/// `(path, closure)`, [`remove_if_inactive`] invokes the closure after the active
/// check has found that exact path inactive but BEFORE the removal runs, letting a
/// test land a registration in that window. `None` in every non-test build and
/// whenever no test has armed it, so production behaviour is unchanged. The hook
/// is PATH-SCOPED — it fires (and clears) only for the path it was armed with — so
/// unrelated sweeps running concurrently in other tests never trip it, and because
/// it is taken out of the slot BEFORE firing, a panicking test cannot leave the
/// hook armed for its neighbours.
#[cfg(test)]
type RemovePauseHook = Box<dyn FnOnce() + Send>;
#[cfg(test)]
static REMOVE_IF_INACTIVE_PAUSE: Mutex<Option<(std::path::PathBuf, RemovePauseHook)>> =
    Mutex::new(None);

/// Process-local monotonically increasing sequence folded into the per-activation
/// fallback-branch suffix (`nano/agent-work/<base>-<rand>-<pid>-<nanos>-<seq>`).
/// All slots share the worker PID and can observe the same wall-clock tick, so
/// the timestamp alone is not unique; this counter guarantees two activations in
/// one process never mint the same suffix. `Relaxed` ordering suffices — only the
/// fetch_add's atomicity/uniqueness matters, not any happens-before edge.
static ACTIVATION_SEQ: AtomicUsize = AtomicUsize::new(0);

/// A per-process random token folded into every fallback-branch suffix so the
/// suffix is unique ACROSS worker processes, not merely across slots in one
/// process. `pid`+`nanos`+`seq` is only process-local: two *separate* workers
/// can share a PID (PID 1 is common in containers), both start `ACTIVATION_SEQ`
/// at 0, and observe the same wall-clock tick — then they cut the identical
/// fallback ref and one activation's push is rejected non-fast-forward. The
/// fallback contract requires uniqueness per activation across the whole fleet,
/// so we mix in a token drawn once from the OS CSPRNG (matching the mirrored
/// worker's per-run UUID). Generated lazily and cached for the process's life.
fn process_rand_token() -> &'static str {
    static TOKEN: OnceLock<String> = OnceLock::new();
    TOKEN.get_or_init(|| {
        let mut buf = [0u8; 8];
        // Prefer the OS CSPRNG. Never panic if it is unavailable — a weaker
        // token still beats cutting no branch at all, so fall back to stirring
        // together pid, a high-res timestamp, and a live stack address (ASLR).
        let have_os_entropy = std::fs::File::open("/dev/urandom")
            .and_then(|mut f| {
                use std::io::Read;
                f.read_exact(&mut buf)
            })
            .is_ok();
        if !have_os_entropy {
            let seed = (std::process::id() as u128)
                ^ ((&buf as *const _ as usize) as u128)
                ^ std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
            buf = (seed as u64).to_le_bytes();
        }
        buf.iter().map(|b| format!("{b:02x}")).collect()
    })
}

/// Atomically check `path` against [`active_runs`] and, when it is not
/// registered, remove it — all while holding the active-runs mutex. This closes
/// the check/remove TOCTOU that a bare `is_active_run` + `remove_*` pair leaves
/// open: a retry's [`ActiveRunGuard::new`] registers the run dir under the same
/// mutex, so holding the lock across the check and the removal guarantees no
/// registration can slip in between and have its live workspace deleted out from
/// under it. `remove` performs the actual deletion (pinned `remove_tree` or the
/// path-based fallback); it runs with the lock held, so it must stay quick and
/// must not itself try to acquire [`active_runs`]. Returns `true` when the path
/// was inactive and the removal was attempted.
fn remove_if_inactive(path: &Path, remove: impl FnOnce()) -> bool {
    let map = match active_runs().lock() {
        Ok(m) => m,
        // A poisoned mutex means a panicking slot may still hold a registration;
        // fail closed (treat as active) rather than risk deleting a live run.
        Err(_) => return false,
    };
    if map.contains_key(path) {
        return false;
    }
    // Test-only: let the regression test park the sweep exactly here — after
    // the check, before the removal — so it can attempt a registration in the
    // window the atomic fix closes. A correct (locked) implementation blocks
    // that registration until the delete is decided; the pre-fix pair held no
    // lock here, so the registration landed and the live run was deleted. The
    // hook is PATH-SCOPED: it fires (and clears) only for the exact path the
    // test armed it with, so unrelated sweeps running concurrently in other
    // tests never trip it (test isolation).
    #[cfg(test)]
    {
        let armed = REMOVE_IF_INACTIVE_PAUSE
            .lock()
            .ok()
            .and_then(|mut slot| match slot.as_ref() {
                Some((p, _)) if p == path => slot.take().map(|(_, hook)| hook),
                _ => None,
            });
        if let Some(pause) = armed {
            pause();
        }
    }
    // The lock is held continuously from the check through the removal, so no
    // `ActiveRunGuard::new` can register `path` in between — the retry blocks on
    // the mutex until the delete finishes, then registers a path that no longer
    // exists (its own `prepare_run_dir` recreates it). The removal is therefore
    // never of a live run.
    remove();
    true
}

/// Best-effort sweep of stale retained run directories under `runs_dir`.
///
/// Successful runs are reaped the instant their result is captured, so the only
/// directories that linger here are *failed* runs kept for post-mortem. This
/// bounds that retention: any entry whose last modification is older than
/// [`FAILED_RUN_RETENTION`] is removed — **unless** it is a currently in-flight
/// run (registered in [`active_runs`]), which is skipped no matter how stale its
/// mtime looks, so a long-running agent's live checkout is never reaped by a
/// concurrent slot's sweep. A symlinked root (or one reached through a symlinked
/// ancestor) is refused up front — `read_dir`/`remove_dir_all` follow such a
/// link, so a symlinked `runs_dir` could otherwise redirect the sweep to delete
/// aged directories outside the configured workspace. Entirely best-effort: a
/// `read_dir`/`metadata`/`remove` failure is logged and skipped, never fatal,
/// because reaping old debris must not block servicing a new job.
///
/// `recurse_namespaces` selects WHAT the top-level entries are:
///   - `false` — each top-level entry IS a job run (an explicit `--runs-dir`, or
///     a worker's own `cfg.runs_dir` namespace). Sweep those entries by mtime and
///     **never descend** into them: a retained failed run holds its own repo
///     checkout and scratch dirs, which are not independent runs and must not be
///     aged out individually (that would corrupt post-mortem data).
///   - `true` — `runs_dir` is the SHARED `agent-runs` parent, so each top-level
///     entry is a *worker namespace* (`rust-worker-<pid>`), not a run. A namespace
///     is NEVER removed wholesale by its own mtime (a live worker's namespace can
///     age out immediately under `--reap-age 0`); instead the sweep refuses to
///     touch a namespace whose owning process is still alive (cross-process
///     liveness), and only descends into our own or a dead worker's namespace to
///     reap its aged, inactive child runs — then removes that namespace only if
///     it is left empty.
pub(crate) fn sweep_stale_runs(runs_dir: &Path, max_age: Duration, recurse_namespaces: bool) {
    #[cfg(unix)]
    {
        // The pinned sweep handles every outcome on Unix (reaping, or skipping
        // with a log on a refused/errored root), so there is nothing further.
        if let Err(crate::saferoot::PinError::Io(e)) =
            sweep_stale_runs_pinned(runs_dir, max_age, recurse_namespaces)
        {
            // A refused symlinked root (ELOOP) or any other error: skip the
            // sweep entirely rather than risk traversing a redirected root —
            // exactly the behaviour the path-based version's up-front reject
            // provided, now enforced atomically at open time.
            log(&format!(
                "skipping stale-run sweep of {}: {e} (possible local symlink attack)",
                runs_dir.display()
            ));
        }
    }
    #[cfg(not(unix))]
    sweep_stale_runs_path_based(runs_dir, max_age, recurse_namespaces);
}

/// `sweep_stale_runs` dispatched to the blocking pool. The sweep is a recursive
/// filesystem removal; run inline on a Tokio worker thread it can block the
/// executor long enough to starve the lease refresher (especially on a
/// single-core host) and lose an active job's lease. Use this from async
/// contexts; `sweep_stale_runs` remains for synchronous callers and tests.
pub(crate) async fn sweep_stale_runs_blocking(
    runs_dir: PathBuf,
    max_age: Duration,
    recurse_namespaces: bool,
) {
    // The sweep is best-effort and self-logging; a panic or a cancelled spawn
    // must not propagate, so discard the join outcome.
    let _ = tokio::task::spawn_blocking(move || {
        sweep_stale_runs(&runs_dir, max_age, recurse_namespaces);
    })
    .await;
}

/// Parse a worker-namespace dir name (`rust-worker-<pid>`) and report its owner
/// PID together with whether that process is still alive:
///   - `Some((pid, true))`  — a parseable owner PID whose process is still live
///   - `Some((pid, false))` — a parseable owner PID whose process is gone
///   - `None`               — not a `rust-worker-<pid>` namespace this binary owns
///     (e.g. a Node worker's `worker-<incarnation>`, or any other sibling); the
///     caller must leave it untouched, since it may be another live owner's tree.
fn namespace_owner_liveness(name: &std::ffi::OsStr) -> Option<(i32, bool)> {
    let pid: i32 = name.to_str()?.strip_prefix("rust-worker-")?.parse().ok()?;
    Some((pid, process_is_alive(pid)))
}

/// Whether `pid` names a live process. Best-effort; a reused PID can read as
/// alive, which only *defers* reaping — never a wrongful delete.
#[cfg(unix)]
fn process_is_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    // `kill(pid, 0)` sends no signal: 0 => alive; EPERM => alive but not ours;
    // ESRCH => no such process.
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Non-Unix fallback: assume alive so we never delete a namespace that might
/// still be owned by a live process we cannot probe.
#[cfg(not(unix))]
fn process_is_alive(_pid: i32) -> bool {
    true
}

/// `sweep_stale_runs` via an `openat2(RESOLVE_NO_SYMLINKS)` handle pinned to the
/// runs root: `read_dir`, the per-entry `lstat`, and every `remove` run
/// *relative to that pinned handle* with the `*at` syscalls, never re-resolving
/// the path. A same-UID actor can therefore not swap `runs_dir` (or an
/// ancestor) for a symlink between the check and the traversal to redirect the
/// sweep's deletions outside the workspace — the race path-based re-checks
/// cannot atomically close. Descent into an aged run dir is likewise no-follow,
/// so a symlink *inside* a swept dir deletes the link, never its target.
#[cfg(unix)]
fn sweep_stale_runs_pinned(
    runs_dir: &Path,
    max_age: Duration,
    recurse_namespaces: bool,
) -> std::result::Result<(), crate::saferoot::PinError> {
    use crate::saferoot::{DirHandle, PinError};
    let root = match DirHandle::open_root_nofollow(runs_dir, false) {
        Ok(h) => h,
        // A missing runs_dir (first job) is nothing to sweep — not an error;
        // the prepare path will (re)create and validate it.
        Err(PinError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    // `execute` registers each in-flight run by its `normalize_run_path` form
    // (absolute AND lexically parent-free), so derive the comparison key with
    // the matching lexical resolver — even when `runs_dir` is relative or
    // parent-relative. `std::path::absolute` would keep an interior `..`,
    // producing a different registry key for the same directory and letting
    // the sweep reap a live run (#36). `resolve_run_path` collapses rather
    // than refuses, so the key always resolves.
    let runs_abs =
        crate::safecwd::resolve_run_path(runs_dir).unwrap_or_else(|_| runs_dir.to_path_buf());
    let now = SystemTime::now();
    let self_pid = std::process::id() as i32;
    for name in root.entry_names().map_err(PinError::Io)? {
        let meta = match root.symlink_metadata(&name) {
            Ok(m) => m,
            Err(_) => continue,
        };
        // Only sweep real directories — never follow a symlink (which could
        // point outside runs_dir), and leave stray files be.
        if !meta.is_dir || meta.is_symlink {
            continue;
        }

        if !recurse_namespaces {
            // Top-level entry IS a job run: age it by its own mtime, never
            // descend into it (its repo checkout / scratch dirs are not runs).
            // The active check and the removal are one atomic step (under the
            // active-runs mutex) so a retry registering this same path cannot
            // slip in between and have its live workspace deleted.
            if is_aged_out(meta.modified, now, max_age) {
                let path = runs_abs.join(&name);
                remove_if_inactive(&path, || reap_pinned(&root, &name, &path, max_age));
            }
            continue;
        }

        // Shared-parent mode: this entry is a worker NAMESPACE, not a run, and
        // is NEVER removed wholesale by its own mtime. Honour cross-process
        // liveness — a live owner's namespace (even aged under `--reap-age 0`)
        // is left entirely untouched, as its child runs may be in-flight in that
        // other process and are not in *our* `active_runs`.
        let owner_dead = match namespace_owner_liveness(&name) {
            // Another live owner (or a different-target namespace we don't own):
            // do not touch it or any of its descendants.
            None => continue,
            Some((pid, true)) if pid != self_pid => continue,
            Some((_, alive)) => !alive,
        };
        // Our own namespace, or a dead worker's: descend one level (pinned,
        // no-follow) and reap aged, inactive child runs. Readable (`trav =
        // false`): the child is enumerated and stat'd, not merely traversed.
        let child = match root.open_child_dir(&name, false) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let child_abs = runs_abs.join(&name);
        for sub in child.entry_names().map_err(PinError::Io)? {
            let smeta = match child.symlink_metadata(&sub) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if !smeta.is_dir || smeta.is_symlink {
                continue;
            }
            if !is_aged_out(smeta.modified, now, max_age) {
                continue;
            }
            // Atomic check-and-remove (see the top-level branch): a retry can
            // register this same child path between a bare check and the delete.
            let cpath = child_abs.join(&sub);
            remove_if_inactive(&cpath, || reap_pinned(&child, &sub, &cpath, max_age));
        }
        // A dead worker's namespace that is now empty (every child reaped, none
        // retained) is itself removed, so repeated crashes don't leak empty
        // namespaces. Only when empty: a non-aged retained failed run must
        // survive for post-mortem, and `remove_tree` on a non-empty dir would
        // erase it. Never remove our OWN namespace here — `work` does that on
        // its clean exit, also only when empty.
        if owner_dead && child.entry_names().map(|e| e.is_empty()).unwrap_or(false) {
            if let Err(e) = root.remove_tree(&name) {
                log(&format!(
                    "failed to remove empty stale namespace {}: {e:#}",
                    child_abs.display()
                ));
            }
        }
    }
    Ok(())
}

/// Reap a single aged run dir `name` (relative to pinned `dir`), logging the
/// outcome. Shared by the top-level and one-level-descent sweep paths.
#[cfg(unix)]
fn reap_pinned(
    dir: &crate::saferoot::DirHandle,
    name: &std::ffi::OsStr,
    path: &Path,
    max_age: Duration,
) {
    match dir.remove_tree(name) {
        Ok(()) => log(&format!(
            "swept stale run dir {} (older than {}d)",
            path.display(),
            max_age.as_secs() / 86_400
        )),
        Err(e) => log(&format!(
            "failed to sweep stale run dir {}: {e:#}",
            path.display()
        )),
    }
}

/// Whether a directory's `modified` time is older than `max_age`. Keep the dir
/// when the platform withholds a modified time rather than risk deleting a
/// fresh run.
fn is_aged_out(modified: Option<SystemTime>, now: SystemTime, max_age: Duration) -> bool {
    modified
        .and_then(|m| now.duration_since(m).ok())
        .is_some_and(|age| age >= max_age)
}

/// Path-based `sweep_stale_runs`: the non-Unix fallback (no pinned-handle
/// support — not a supported daemon host). Rejects a symlinked root/ancestor up
/// front, then reads and removes by path — a best-effort approximation that
/// cannot fully close the check/traverse TOCTOU the pinned version does. Every
/// Unix host uses the pinned [`sweep_stale_runs_pinned`] instead.
#[cfg(not(unix))]
fn sweep_stale_runs_path_based(runs_dir: &Path, max_age: Duration, recurse_namespaces: bool) {
    // Refuse to traverse a symlinked root, or one reached through a symlinked
    // ancestor, before touching it: `read_dir` (and the `remove_dir_all` below)
    // follow such a link, so a symlinked `--runs-dir` — or an attacker-planted
    // symlinked ancestor under a world-writable parent — could redirect the
    // sweep to delete aged directories *outside* the configured workspace.
    // `prepare_run_dir` validates the same root, but only when a job is later
    // provisioned — after this sweep has already read and deleted — so the
    // check has to be repeated here, before the very first `read_dir`.
    if reject_symlink(runs_dir).is_err() || reject_symlinked_ancestors(runs_dir).is_err() {
        log(&format!(
            "skipping stale-run sweep of {}: symlinked root or ancestor (possible local symlink attack)",
            runs_dir.display()
        ));
        return;
    }
    let entries = match std::fs::read_dir(runs_dir) {
        Ok(e) => e,
        // A missing runs_dir (first job) or an unreadable one is nothing to
        // sweep — the normal prepare path will (re)create/validate it.
        Err(_) => return,
    };
    let now = SystemTime::now();
    let self_pid = std::process::id() as i32;
    for entry in entries.flatten() {
        let path = entry.path();
        // Only sweep directories (real ones — never follow a symlink, which
        // could point outside runs_dir); leave any stray files be.
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if !meta.is_dir() {
            continue;
        }

        if !recurse_namespaces {
            // Top-level entry IS a job run: age it by its own mtime, never
            // descend into it (its repo checkout / scratch dirs are not runs).
            // Atomic check-and-remove (see the pinned branch). Resolve with the
            // same lexical form `execute` registers by, so the key matches even
            // for a relative/parent-relative `runs_dir` (#36).
            let abs = crate::safecwd::resolve_run_path(&path).unwrap_or_else(|_| path.clone());
            if is_aged_out(meta.modified().ok(), now, max_age) {
                remove_if_inactive(&abs, || reap_path(&path, max_age));
            }
            continue;
        }

        // Shared-parent mode: this entry is a worker NAMESPACE, not a run, and
        // is NEVER removed wholesale by its own mtime. Honour cross-process
        // liveness — a live owner's namespace is left entirely untouched, as its
        // children may be in-flight in that other process.
        let name = match path.file_name() {
            Some(n) => n,
            None => continue,
        };
        let owner_dead = match namespace_owner_liveness(name) {
            None => continue,
            Some((pid, true)) if pid != self_pid => continue,
            Some((_, alive)) => !alive,
        };
        // Our own namespace, or a dead worker's: descend one level and reap
        // aged, inactive child runs, still never following symlinks.
        let children = match std::fs::read_dir(&path) {
            Ok(c) => c,
            Err(_) => continue,
        };
        for child in children.flatten() {
            let cpath = child.path();
            let cmeta = match std::fs::symlink_metadata(&cpath) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if !cmeta.is_dir() {
                continue;
            }
            // Resolve with the same lexical form `execute` registers by, so the
            // key matches even for a relative runs root (#36).
            let cabs = crate::safecwd::resolve_run_path(&cpath).unwrap_or_else(|_| cpath.clone());
            if !is_aged_out(cmeta.modified().ok(), now, max_age) {
                continue;
            }
            // Atomic check-and-remove (see the pinned branch).
            remove_if_inactive(&cabs, || reap_path(&cpath, max_age));
        }
        // Remove a dead worker's now-empty namespace (see the pinned version);
        // only when empty, so a retained failed run survives. Never our own.
        if owner_dead
            && std::fs::read_dir(&path)
                .map(|mut d| d.next().is_none())
                .unwrap_or(false)
        {
            if let Err(e) = std::fs::remove_dir(&path) {
                log(&format!(
                    "failed to remove empty stale namespace {}: {e:#}",
                    path.display()
                ));
            }
        }
    }
}

/// Reap a single aged run dir at `path` by path (the non-Unix fallback sweep),
/// logging the outcome. Unix sweeps reap through the pinned handle instead.
#[cfg(not(unix))]
fn reap_path(path: &Path, max_age: Duration) {
    match std::fs::remove_dir_all(path) {
        Ok(()) => log(&format!(
            "swept stale run dir {} (older than {}d)",
            path.display(),
            max_age.as_secs() / 86_400
        )),
        Err(e) => log(&format!(
            "failed to sweep stale run dir {}: {e:#}",
            path.display()
        )),
    }
}

/// Redact any embedded userinfo (`user:token@`) from a URL's authority before
/// logging it. A repository URL from the task envelope may carry an HTTPS
/// credential (`https://x-access-token:<pat>@host/...`); logging it verbatim
/// would leak the secret into the daemon's stdout/journal. Every `scheme://…`
/// occurrence in the string is stripped — not just the first — so a value
/// carrying two credential-bearing URLs (e.g. a prompt or task field) never
/// forwards the second token. Only `http`/`https` authorities are redacted:
/// other schemes carry a *login*, not a secret — `ssh://git@host` uses `git`
/// as the required SSH username — so stripping their userinfo would corrupt an
/// otherwise-valid remote handed to the agent via the ACP prompt / pipe
/// payload. This mirrors `provision::scrub_url_credentials`, which likewise
/// scopes its scrub to HTTP(S). Non-URL or credential-free inputs are returned
/// unchanged.
pub(crate) fn redact_url(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(pos) = rest.find("://") {
        let after = pos + 3;
        // Only an HTTP(S) authority's userinfo is a credential to redact; for any
        // other scheme the userinfo is a login we must preserve verbatim.
        let redact = {
            let scheme = url_scheme_before(&rest[..pos]);
            scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
        };
        out.push_str(&rest[..after]);
        let tail = &rest[after..];
        // The authority runs until the first character that cannot be part of it
        // (path/query/fragment separators, or any whitespace/quoting that ends
        // the URL inside surrounding prose).
        let auth_end = tail
            .find(|c: char| {
                matches!(
                    c,
                    '/' | '?' | '#' | '"' | '\'' | '<' | '>' | ')' | ']' | '}' | '|' | '\\' | '`'
                ) || c.is_whitespace()
            })
            .unwrap_or(tail.len());
        let authority = &tail[..auth_end];
        match authority.rfind('@') {
            Some(at) if redact => out.push_str(&authority[at + 1..]),
            _ => out.push_str(authority),
        }
        rest = &tail[auth_end..];
    }
    out.push_str(rest);
    out
}

/// Extract the URL scheme immediately preceding a `://` separator: the trailing
/// run of scheme-valid characters (`[A-Za-z0-9+.-]`) in `prefix` (the substring
/// before the `://`). Mirrors `provision::scheme_of` — `slot` cannot see that
/// private helper — so `redact_url`'s scheme scoping matches the scrub's.
fn url_scheme_before(prefix: &str) -> &str {
    let start = prefix
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
        .map(|i| i + 1)
        .unwrap_or(0);
    &prefix[start..]
}

/// How a finished job is settled — mirrors the Node plugin's settle block.
#[derive(Debug)]
pub(crate) enum Settle {
    /// Complete with these variables.
    Complete(HashMap<String, Value>),
    /// Fail (retries decremented) with this message and optional variables.
    Fail {
        message: String,
        vars: Option<HashMap<String, Value>>,
    },
}

/// The job-variable key the Node plugin stores its result envelope under.
pub(crate) const AGENT_RESULT_KEY: &str = "io.nanobpm.agentResult";

/// The Node plugin's per-stream capture cap (`MAX_CAPTURE_BYTES`, 1 MiB).
const MAX_CAPTURE_BYTES: usize = 1_048_576;

/// The Node plugin's cap on the prior output echoed into the re-emit nudge.
/// The plugin slices the tail with `.slice(-24000)`, so the cap counts UTF-16
/// code units (an astral character is a surrogate pair and costs two), not
/// Unicode scalar values.
const NUDGE_CONTEXT_CAP_CHARS: usize = 24_000;

/// What one agent invocation produced (the Node plugin's `result` object).
#[derive(Debug, Default)]
struct RunResult {
    ok: bool,
    stdout: String,
    truncated: bool,
    exit_code: Option<i32>,
    error: Option<String>,
    timed_out: bool,
    /// ACP `session/update` activity (the transcript turns Node counts).
    has_turns: bool,
    /// The ACP prompt response's canonical `_meta.outcome` (plugin 1.70.1):
    /// `{status, summary}` only. It is non-empty evidence (threaded through
    /// empty detection) and is recorded separately as
    /// `io.nanobpm.agentResult.outcome`, but it contributes fallback RESULT
    /// variables only via the blocked-only mapping (`acp::outcome_result_vars`)
    /// at candidate selection. `None` for the pipe protocol (no ACP outcome
    /// channel).
    acp_outcome: Option<Map<String, Value>>,
}

/// Best-effort `git rev-parse HEAD` of a checkout, for the empty-job detector's
/// "did the agent commit anything" signal. Returns `None` when `dir` is not a
/// git work tree (a no-repository run dir) or git fails — both read as "no
/// commits", which is the safe default (a genuinely empty no-git run is still
/// failed; only a *repository* run gets the commit signal). Never fails the job.
///
/// The checkout is AGENT-CONTROLLED by the time of the post-run probe, so the
/// probe must be bounded: a run can leave blocking Git metadata behind (for
/// example `.git/HEAD` replaced by a FIFO), and an unbounded synchronous
/// `Command::output()` on a Tokio worker thread would then hang forever — the
/// job would never settle and a small runtime would be starved. The probe
/// therefore runs under [`GIT_HEAD_TIMEOUT`]: a git that has not exited by then
/// is killed and reaped, and the read reports `None` ("no commits" — the safe
/// default above) instead of hanging settlement.
fn git_head(dir: &crate::safecwd::CwdHandle) -> Option<String> {
    git_head_timeout(dir, GIT_HEAD_TIMEOUT)
}

/// `git_head` dispatched to the blocking pool. The probe polls a spawned
/// `Command` with `thread::sleep` (see `git_head_timeout`); run inline on a
/// Tokio worker thread that occupies the worker for the whole probe, and a
/// wedged agent-controlled checkout (e.g. `.git/HEAD` a FIFO) then holds it for
/// the full [`GIT_HEAD_TIMEOUT`] — long enough to starve the lease refresher
/// (especially on a single-core host) and lose the very lease this job runs
/// under. Use this from async contexts; `git_head` remains for synchronous
/// callers and tests. Best-effort like the probe itself: a panicked or
/// cancelled blocking task reads as `None` ("no commits"), the safe default.
pub(crate) async fn git_head_blocking(dir: crate::safecwd::CwdHandle) -> Option<String> {
    tokio::task::spawn_blocking(move || git_head(&dir))
        .await
        .ok()
        .flatten()
}

/// Post-run working-tree verdict for a provisioned checkout, dispatched to the
/// blocking pool like [`git_head_blocking`]. `Some(false)` is a PROVEN-clean
/// tree (no uncommitted edits); `Some(true)` is a dirty tree (edits that were
/// never committed, so neither `pushed` nor the HEAD compare sees them); `None`
/// means the check could not run (timeout / wedged checkout / non-git dir).
/// Callers treat anything other than `Some(false)` as "not provably clean" and
/// fail closed — preserving the checkpoint and retaining the checkout — because
/// a dirty tree's only durable copy of that work is the WIP checkpoint and its
/// only local copy is the run dir (nanobpm/nano-supervisor#82). Best-effort and
/// bounded for the same reason as the HEAD probe: a wedged agent-controlled
/// checkout must never stall settlement or starve the runtime.
pub(crate) async fn git_worktree_dirty_blocking(dir: crate::safecwd::CwdHandle) -> Option<bool> {
    tokio::task::spawn_blocking(move || git_worktree_dirty_timeout(&dir, GIT_HEAD_TIMEOUT))
        .await
        .ok()
        .flatten()
}

/// Bounded `git status --porcelain` probe. Returns `Some(true)` when the tree
/// carries any change (porcelain output non-empty), `Some(false)` when it is
/// clean (git exited 0 with empty output), and `None` when the probe could not
/// conclude — a non-zero exit (e.g. a non-git dir), a timeout on a wedged
/// checkout, or a spawn/read error. Mirrors the hardening of
/// [`git_head_timeout`]: pinned no-follow entry through the capability handle,
/// null stdin, piped stdout owned by the deadline, and a kill+reap on timeout so
/// a git wedged on agent-planted blocking metadata cannot hang forever.
fn git_worktree_dirty_timeout(dir: &crate::safecwd::CwdHandle, timeout: Duration) -> Option<bool> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    // Resolve `git` to a trusted ABSOLUTE path on a sanitized PATH, exactly as
    // `GitRunner::run_in` and the provisioning launcher do (provision.rs
    // `trusted_cli`): the child `fchdir`s into the agent-controlled checkout, so
    // a bare `git` lookup with an empty/`.`/relative PATH entry ahead of the
    // system git could exec an agent-planted binary. That binary exiting 0 with
    // empty stdout would falsely read a dirty tree clean, letting finalize delete
    // the only durable copy. The sanitized PATH also constrains git's own
    // subprocesses. A resolution failure fails closed to `None` ("unknown").
    let (git_exe, safe_path) = crate::provision::trusted_cli("git").ok()?;
    let mut cmd = Command::new(&git_exe);
    cmd.env("PATH", &safe_path);
    // `--untracked-files=all` (not the config-honouring default): a local or
    // global `status.showUntrackedFiles=no` must not hide untracked work from
    // this probe — checkpointing's `git add -A` captures it, so omitting it
    // here would read a dirty tree as clean and let finalize delete the only
    // durable copy (nanobpm/nano-supervisor#82). `-c core.fsmonitor=false`
    // pins the fsmonitor hook OFF: an agent-configured `core.fsmonitor` command
    // would otherwise run during `git status` in this daemon process.
    // `--ignore-submodules=none` overrides any `submodule.<name>.ignore`
    // (including one committed in `.gitmodules`): without it a `status`-hiding
    // `=all`/`=dirty` setting lets an initialized submodule carry uncommitted
    // work while this probe prints nothing — the same read-dirty-as-clean class
    // as the untracked and suppression-flag bypasses — so finalize would reap
    // that submodule's only local copy. Checkpointing's `git add -A` records the
    // submodule's gitlink, so the probe must not under-report it here.
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        "status",
        "--porcelain",
        "--untracked-files=all",
        "--ignore-submodules=none",
    ])
    .env("GIT_CONFIG_NOSYSTEM", "1")
    .env("GIT_TERMINAL_PROMPT", "0")
    .env("GIT_OPTIONAL_LOCKS", "0")
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    // Strip the daemon's engine-connection secrets before spawning, matching
    // `GitRunner::run_in` and provision.rs: this probe runs for provisioned
    // checkouts even when checkpointing is disabled, and a repo-configured
    // hook/helper reachable from `git status` would otherwise inherit
    // daemon-only `CAMUNDA_*`/`ZEEBE_*` secrets and basic-auth passwords.
    for k in SENSITIVE_DAEMON_ENV {
        cmd.env_remove(k);
    }
    // Strip git's environment-based config-injection channels too, so a tainted
    // daemon environment cannot re-enable an fsmonitor hook (or inject any
    // other config) above the `-c` pins.
    for k in crate::provision::GIT_CONFIG_INJECTION_ENV {
        cmd.env_remove(k);
    }
    dir.apply_std(&mut cmd).ok()?;
    let mut child = cmd.spawn().ok()?;
    let deadline = Instant::now() + timeout;
    // Take stdout and drain it CONCURRENTLY with the wait: the verdict only
    // needs "did git print anything", so the reader keeps a bounded
    // first-bytes indicator instead of the whole listing. Without this, a
    // porcelain listing larger than the pipe capacity makes git block writing
    // while the wait loop below blocks on exit — a healthy but very dirty
    // checkout would then always pay the full timeout and be killed.
    let mut out = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut first = [0u8; 1];
        let nonempty = match out.as_mut().map(|o| o.read(&mut first)) {
            Some(Ok(n)) => n > 0,
            // No pipe or a read error: signal "unknown" (None) to the caller.
            _ => return None,
        };
        if nonempty {
            // Drain the rest so git never blocks on a full pipe, DISCARDING it
            // into the null sink: the verdict was settled by the first byte, so
            // retaining the listing (a `Vec` of every reported path) would grow
            // daemon memory with the dirtiness of the tree, multiplied by
            // concurrent probes, for bytes we never inspect. A read error leaves
            // the verdict "unknown" (None) to the caller — fail closed.
            let drained = out.as_mut().map(|o| std::io::copy(o, &mut std::io::sink()));
            if !matches!(drained, Some(Ok(_))) {
                return None;
            }
        }
        Some(nonempty)
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(GIT_HEAD_POLL),
            Ok(None) => {
                let _ = child.kill();
                break None;
            }
            Err(_) => break None,
        }
    };
    let _ = child.wait();
    // Join the drainer (bounded: the pipe is closed once git exits or is
    // killed). A read failure fails closed to `None` ("unknown").
    let nonempty = reader.join().ok().flatten()?;
    if !status.is_some_and(|s| s.success()) {
        return None;
    }
    // Fail closed when index suppression flags may be hiding modifications.
    // `git status` honours `--assume-unchanged` / `--skip-worktree`: a tracked
    // file edited after being flagged reports no modification, so the porcelain
    // probe above can read clean while the working tree carries unpublished
    // work. Checkpointing builds a FRESH index from HEAD (`git add -A`), which
    // ignores those flags and captures the edit — so a "clean" verdict here
    // would let finalize delete both the checkpoint and the checkout, losing the
    // only durable copy. When the status reads clean, refuse to prove clean
    // while any flagged entry is present (`None` = "unknown", retained not
    // reaped). Only a clean status with NO suppression flags is `Some(false)`.
    // The suppression check is a second Git child; pass the SAME `deadline` so
    // it shares the remaining budget instead of starting a fresh timeout past
    // the point this probe already committed to.
    if !nonempty && git_index_suppression_present(dir, &git_exe, &safe_path, deadline) {
        return None;
    }
    Some(nonempty)
}

/// Whether the checkout's index carries any `--assume-unchanged` or
/// `--skip-worktree` entry — the suppression flags that let `git status` hide a
/// working-tree modification from [`git_worktree_dirty_timeout`]. Detected via
/// `git ls-files -v`: a lowercase tag letter (`h`, `s`, …) marks a flagged
/// entry, an uppercase letter an unflagged one. Any spawn/read failure fails
/// closed to `true` (treated as "suppression present"), so a probe that cannot
/// rule out hidden work never reports the tree clean.
///
/// This is a SECOND Git child spawned after the timed `git status` probe, so it
/// shares that probe's remaining `deadline` rather than starting a fresh budget:
/// an `ls-files` wedged on checkout metadata or filesystem I/O must not block
/// `execute` past the point the caller already committed to, and aborting
/// `execute` cannot cancel the `spawn_blocking` closure running this. stdout is
/// drained concurrently and the child is killed + reaped on expiry, mirroring
/// [`git_worktree_dirty_timeout`]. The verdict is a single boolean, so the
/// reader streams the per-line tag byte and DISCARDS the filename — it never
/// buffers the listing, which for a large checkout would otherwise grow daemon
/// memory by the full tracked-file set on every completed job, multiplied by
/// concurrent slots.
fn git_index_suppression_present(
    dir: &crate::safecwd::CwdHandle,
    git_exe: &std::path::Path,
    safe_path: &std::ffi::OsStr,
    deadline: Instant,
) -> bool {
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(git_exe);
    cmd.env("PATH", safe_path);
    cmd.args(["ls-files", "-v"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for k in SENSITIVE_DAEMON_ENV {
        cmd.env_remove(k);
    }
    for k in crate::provision::GIT_CONFIG_INJECTION_ENV {
        cmd.env_remove(k);
    }
    if dir.apply_std(&mut cmd).is_err() {
        return true;
    }
    let Ok(mut child) = cmd.spawn() else {
        return true;
    };
    // Drain stdout CONCURRENTLY with the wait, keeping only a boolean "saw a
    // flagged tag" instead of the listing. Each line is `<tag> <path>`; the tag
    // encodes the suppression flags: `--assume-unchanged` LOWERCASES the state
    // letter (`H`→`h`, `M`→`m`, …), while `--skip-worktree` replaces it with an
    // UPPERCASE `S`. So a flagged entry is either a lowercase tag or `S`.
    // Untracked (`?`) / ignored (`!`) lines never appear here (no `-o`/`-i`),
    // and an unflagged tracked entry is an uppercase non-`S` letter — neither is
    // treated as suppression. A read error fails closed to `true` ("unknown").
    //
    // Wrap the raw `ChildStdout` in a `BufReader` before the per-byte scan:
    // `ChildStdout` is unbuffered, so reading a byte at a time off it would
    // issue one `read(2)` syscall per byte of every tracked filename — on a
    // large checkout that is a syscall storm that can burn the shared deadline.
    // `BufReader` serves each byte from a fixed-size in-memory buffer (one
    // syscall per buffer-fill, not per byte) while keeping memory bounded to
    // that fixed buffer — it never accumulates the listing.
    let out = child.stdout.take().map(std::io::BufReader::new);
    let reader = std::thread::spawn(move || {
        let mut out = out;
        let mut flagged = false;
        let mut byte = [0u8; 1];
        // Whether the next byte read is a line's tag byte (the first byte).
        let mut at_line_start = true;
        loop {
            match out.as_mut().map(|o| std::io::Read::read(o, &mut byte)) {
                Some(Ok(0)) => break Some(flagged), // clean EOF
                Some(Ok(_)) => {
                    if at_line_start {
                        // Only the tag byte is inspected; the filename is dropped.
                        if byte[0].is_ascii_lowercase() || byte[0] == b'S' {
                            flagged = true;
                        }
                        at_line_start = false;
                    }
                    if byte[0] == b'\n' {
                        at_line_start = true;
                    }
                }
                // No pipe or a read error: signal "unknown" (fail closed).
                _ => return None,
            }
        }
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(GIT_HEAD_POLL),
            Ok(None) => {
                // Past the shared deadline: kill + reap so a wedged `ls-files`
                // cannot block settlement, and fail closed to "unknown".
                let _ = child.kill();
                break None;
            }
            Err(_) => break None,
        }
    };
    let _ = child.wait();
    // Join the drainer (bounded: the pipe is closed once git exits or is
    // killed). A read failure fails closed to `true` ("unknown").
    let flagged = reader.join().ok().flatten();
    if !status.is_some_and(|s| s.success()) {
        return true;
    }
    // `None` from the reader (no pipe / read error) fails closed to `true`.
    flagged.unwrap_or(true)
}

/// Upper bound on one `git rev-parse HEAD` probe of an agent-controlled
/// checkout. A healthy read is milliseconds; 5s is generous headroom for a
/// loaded host while still bounding a blocked one well under any activation
/// recovery window, so a wedged probe can never stall settlement (or starve a
/// small runtime's Tokio worker threads) indefinitely.
const GIT_HEAD_TIMEOUT: Duration = Duration::from_secs(5);

/// Poll interval while waiting for the bounded `git rev-parse` probe to exit.
const GIT_HEAD_POLL: Duration = Duration::from_millis(10);

fn git_head_timeout(dir: &crate::safecwd::CwdHandle, timeout: Duration) -> Option<String> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    // Resolve `git` to a trusted ABSOLUTE path on a sanitized PATH (provision.rs
    // `trusted_cli`), exactly as `git_worktree_dirty_timeout` and
    // `GitRunner::run_in` do: the child `fchdir`s into the agent-controlled
    // checkout, so a bare `git` lookup with an empty/`.`/relative PATH entry
    // ahead of the system git could exec an agent-planted binary that spoofs the
    // pre/post HEAD the empty-job detector relies on. A resolution failure fails
    // closed to `None`.
    let (git_exe, safe_path) = crate::provision::trusted_cli("git").ok()?;
    let mut cmd = Command::new(git_exe);
    cmd.env("PATH", &safe_path);
    cmd.args(["rev-parse", "--verify", "HEAD"])
        // An agent-controlled checkout could carry a prompt/sidebar config; keep
        // the invocation minimal and non-interactive.
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        // stdin must not be inherited: a git that blocks reading it (a hostile
        // checkout's config can arrange that) would otherwise never finish.
        // stdout is piped (not `output()`) so the deadline below owns the wait
        // instead of blocking unboundedly inside `Child::wait_with_output`.
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // Enter the checkout through the pinned run-dir capability (`fchdir` in the
    // child's `pre_exec`) rather than re-resolving a path at spawn time: the
    // handle was opened no-follow at provisioning, so a same-UID actor swapping
    // a path component between provisioning and this probe cannot redirect
    // `git rev-parse` to an attacker repo and spoof the pre/post HEAD that is
    // the empty-job detector's only "did the agent commit" signal (#35, as for
    // the git()/agent launches).
    dir.apply_std(&mut cmd).ok()?;
    let mut child = cmd.spawn().ok()?;
    // Bounded wait: poll `try_wait` so a git wedged on agent-planted blocking
    // metadata (e.g. `.git/HEAD` a FIFO) is killed and reaped at the deadline
    // rather than waited on forever. Killing also guarantees no git child is
    // left running once this thread moves on.
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(GIT_HEAD_POLL),
            Ok(None) => {
                let _ = child.kill();
                break None;
            }
            Err(_) => break None,
        }
    };
    // Reap the child (a no-op once `try_wait` observed the exit; collects the
    // zombie after a kill) so a timed-out probe never leaks one.
    let _ = child.wait();
    if !status.is_some_and(|s| s.success()) {
        return None;
    }
    // The child has exited, so this read returns at EOF without blocking.
    let mut buf = Vec::new();
    child.stdout.take()?.read_to_end(&mut buf).ok()?;
    let sha = String::from_utf8_lossy(&buf).trim().to_string();
    if sha.is_empty() {
        None
    } else {
        Some(sha)
    }
}

/// The empty-job detector's "did the agent commit anything" signal, as a pure
/// function of the pre/post HEAD and whether this job provisioned a repository.
/// Mirrors Node's non-empty `gitResult.commits`: any HEAD advance is a commit,
/// and — for a newly provisioned (initially HEAD-less) repository — the
/// *appearance* of a first commit (`before` `None`, `after` `Some`) is a commit
/// too, so a quiet pipe agent that made its first commit is not misread as an
/// empty run and retried. A non-repository run dir (`before`/`after` both
/// `None`) stays "no commits".
fn detect_commits(before: Option<&str>, after: Option<&str>, provisioned: bool) -> bool {
    match (before, after) {
        (Some(b), Some(a)) => b != a,
        (None, Some(_)) => provisioned,
        _ => false,
    }
}

/// Fallback "the run dir holds agent work" decision when finalize reported no
/// enumerated `commits`. `retain` (finalize's incomplete/failed-scan signal) and
/// `work_found` (stranded work the enumeration deliberately cleared) EACH mean
/// the job-keyed run dir may hold the ONLY copy of agent work even though the
/// checkout HEAD never moved (`head_has_commits` false). Either one must make the
/// run count as having commits, so a retained/stranded result is never misread as
/// empty and failed — a failure retries the job and the retry wipes the run dir,
/// destroying the very work `retain`/`work_found` was protecting (e.g. finalize
/// returns `retain=true, commits=[], work_found=false` after an inconclusive
/// branch/reflog scan).
///
/// EXCEPTION — `unborn_no_ref`: finalize PROVED the repository is still in the
/// unborn/no-ref state it was provisioned in (no commit on any ref), so the
/// run dir holds no agent work and the `retain` it carries is only the
/// fail-closed "cannot prove completeness" guard of a repo with no anchor —
/// not evidence a commit exists. Letting that retain count as commits would
/// turn a quiet no-op agent on an empty base into `has_commits = true` and
/// bypass the empty-result failure contract, so the unborn verdict disregards
/// `retain` here. Reaping is unaffected (`retain` still keeps the dir; the
/// stale-run sweep ages it out).
fn retained_result_counts_as_commits(
    retain: bool,
    work_found: bool,
    unborn_no_ref: bool,
    head_has_commits: bool,
) -> bool {
    if unborn_no_ref {
        return head_has_commits;
    }
    retain || work_found || head_has_commits
}

/// Whether a successfully-completed run's directory may be reaped. A provisioned
/// checkout that advanced HEAD (`has_commits`) whose commits were NOT pushed
/// (`!pushed`) holds work that lives ONLY in the run dir, so reaping would
/// destroy the single copy of work the job just reported successful. Retain
/// those (they are aged out later by `sweep_stale_runs`); reap everything else —
/// non-repository runs, provisioned runs that made no commit, and provisioned
/// runs whose commits finalize PUSHED to the origin (durable off-box).
///
/// `retained` is finalize's explicit stranded-work/incomplete-scan signal
/// ([`crate::provision::GitResult::retain`]). It forces retention INDEPENDENTLY
/// of the HEAD compare: a side-branch/detached commit that is then abandoned
/// leaves the final HEAD unchanged (so `has_commits` reads false) while the only
/// copy of that work sits in the run dir — the HEAD compare alone would reap it.
///
/// `workspace_clean` is the post-run working-tree verdict for a PROVISIONED
/// checkout: `false` means the tree still holds UNCOMMITTED edits (or the check
/// could not prove it clean — fail closed). Such edits were never committed, so
/// neither `pushed` nor the HEAD compare sees them: their only durable copy is
/// the WIP checkpoint, and their only LOCAL copy is this run dir. Reaping it
/// would destroy that local copy (and the checkpoint is a soon-GC'd safety net),
/// so a provisioned run whose tree is not provably clean is retained like an
/// unpushed one (nanobpm/nano-supervisor#82). A non-provisioned run has no
/// checkout to hold edits, so its caller passes `workspace_clean = true`.
fn may_reap_completed_run(
    provisioned: bool,
    has_commits: bool,
    pushed: bool,
    retained: bool,
    workspace_clean: bool,
) -> bool {
    if retained {
        return false;
    }
    if provisioned && !workspace_clean {
        return false;
    }
    !(provisioned && has_commits && !pushed)
}

/// Whether the WIP/recovery checkpoint refs may be DELETED on finalize. The
/// checkpoint is a safety net for UNPUBLISHED work, so a bare `Settle::Complete`
/// is not enough: the work must be durably published — its commits reached the
/// real branch (`pushed`), or there was nothing to publish (`!has_commits`) — the
/// working tree must be provably CLEAN (`workspace_clean`), and the checkout must
/// not be flagged for retention (`!retained`). Otherwise the work may live ONLY
/// in the soon-reaped run dir, so the checkpoint must be preserved for a resumed
/// run to adopt.
///
/// `workspace_clean` closes the uncommitted-edits gap: `pushed` confirms
/// publication of COMMITS, and `!has_commits` only means no commit was made —
/// NEITHER proves the working tree is free of unpublished edits. A run can
/// return a valid result (e.g. a blocked ACP outcome) while leaving checkpointed
/// edits uncommitted; those edits exist only in the WIP checkpoint, so deleting
/// it — even when commits were pushed — would strand them. We therefore require
/// a positive clean verdict (dirty, or an inconclusive check, reads `false` and
/// preserves the checkpoint) before declaring the work durable
/// (nanobpm/nano-supervisor#82).
fn checkpoint_deletion_durable(
    complete: bool,
    retained: bool,
    pushed: bool,
    has_commits: bool,
    workspace_clean: bool,
) -> bool {
    complete && !retained && workspace_clean && (pushed || !has_commits)
}

async fn execute(
    cfg: Arc<SlotConfig>,
    key: String,
    job: ActivatedJobResult,
    jobs: Jobs,
) -> Result<Settle> {
    let custom_headers: Map<String, Value> = job.custom_headers.clone().into_iter().collect();
    let variables: Map<String, Value> = job.variables.clone().into_iter().collect();
    let env = envelope::assemble(&custom_headers, &variables);
    if env.prompt.as_deref().is_none_or(|p| p.trim().is_empty()) {
        bail!("job carries no prompt (task.prompt / prompt / task)");
    }

    // Per-job working directory; the repo (when present) is cloned inside it.
    // The dir is keyed by job key and so is reused across retries — wipe any
    // prior attempt's checkout and stale `result.json` first, so a retry starts
    // from a clean slate. Validate the key against the engine's numeric format
    // *before* joining it to a path (a malformed `../` key must never make
    // `remove_dir_all` / `create_dir_all` operate outside `runs_dir`).
    crate::jobs::validate_job_key(&key)?;
    // Absolute AND lexically resolved, so the agent (whose cwd is inside
    // `run_dir`) and the worker resolve `AGENT_RESULT_FILE` identically, and so
    // every launch backend resolves the same path. `normalize_run_path`
    // resolves only a LEADING `..` (e.g. a parent-relative `--runs-dir ../runs`)
    // against the trusted cwd and REFUSES any interior `..`: a lexical collapse
    // of an interior `..` is unsafe across a symlinked component (the Linux
    // `openat2` open would accept it while the portable `O_NOFOLLOW` chain
    // resolves it fd-relative — NOT path resolution — so a renamed ancestor
    // could silently redirect the descent). Resolving at this input boundary
    // (trusted prefix only; the not-yet-created job-dir tail stays literal)
    // gives both backends one identical, parent-free path (#35/#36). Purely
    // lexical — the symlink hardening in `prepare_run_dir` still inspects the
    // real on-disk structure.
    let run_dir =
        crate::safecwd::normalize_run_path(&cfg.runs_dir.join(&key)).with_context(|| {
            format!(
                "resolving absolute run dir under {}",
                cfg.runs_dir.display()
            )
        })?;
    // Claim exclusive ownership of this run dir BEFORE wiping/preparing it, so a
    // concurrent attempt for the same key (a lease-recovery redelivery to another
    // slot) cannot wipe our live checkout or share the workspace. The claim is
    // held for the whole job; a superseded attempt releases it when its aborted
    // `execute` future drops, so the wait here is bounded.
    let _claim = RunClaim::acquire(&run_dir).await;
    // Register this run dir as in-flight for the whole job so a concurrent
    // slot's retention sweep can never reap it.
    let _active = ActiveRunGuard::new(&run_dir);
    // `cfg.runs_dir` is this worker's own namespace, so its top-level entries
    // are job runs, not namespaces: sweep them directly, never descending into a
    // retained failed run's own checkout/scratch dirs. Gated on `--keep-runs`
    // like every other age-based reaper (startup/cadence in `work.rs`, the
    // per-completion cleanup below): that flag promises retained failed runs are
    // kept for post-mortem, so this per-job reap must not delete them either.
    if !cfg.keep_runs {
        sweep_stale_runs_blocking(cfg.runs_dir.clone(), FAILED_RUN_RETENTION, false).await;
    }
    // Prepare the run dir and carry the EXACT pinned capability it returns
    // through provisioning, the agent launches, and the HEAD probes. Preparation
    // pins the inode it wiped and secured (0700) and hands that fd back, so we
    // never reopen the job dir by path afterwards — a same-UID actor replacing
    // the job dir (or an ancestor) with an ordinary directory tree between
    // preparation and a reopen would pass no-follow resolution yet bind a
    // different, unsecured inode from the one preparation validated (#35).
    let prepared = PreparedRun {
        cwd: prepare_run_dir_blocking(cfg.runs_dir.clone(), run_dir.clone()).await?,
    };
    // The `branch` envelope's base/create/push selection, parsed once so the
    // pre-agent work-branch cut and the post-agent finalize agree on it.
    let branch_cfg = env.normalized.get("branch").and_then(|v| v.as_object());
    let branch_base = branch_cfg
        .and_then(|b| b.get("base"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let branch_create = branch_cfg
        .and_then(|b| b.get("create"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let branch_push = branch_cfg
        .and_then(|b| b.get("push"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let (agent_cwd, git_prep) = match &env.repository {
        Some(repo) => {
            log(&format!(
                "job {key}: cloning {} ({})",
                redact_url(&repo.url),
                repo.provider
            ));
            // `provision` returns the pinned checkout handle it used for every
            // git step; carry THAT exact inode into the agent/HEAD launches
            // rather than reopening `repo` by name (which a same-UID actor could
            // swap between the opens) (#35).
            let cwd = crate::provision::provision(repo, prepared.agent_cwd(), cfg.clone_timeout)
                .await
                .context("provisioning repository")?;
            // Cut the work branch the agent commits onto BEFORE it runs, so
            // finalize has a pushable branch (never the shared base).
            //
            // The fallback-branch suffix must be unique PER ACTIVATION, not per
            // job: the job `key` is stable across redelivery, so if this push
            // lands but the lease is lost before completion, the retry
            // wipes/reclones, regenerates the SAME fallback name from the base,
            // and its later push is rejected non-fast-forward against the first
            // attempt's branch. A fresh per-activation id makes each attempt's
            // fallback distinct. `key` stays the job/run-directory identity.
            //
            // Uniqueness: `pid` + wall-clock nanos alone is NOT enough — every
            // slot shares the worker PID, and two concurrent slots can observe
            // the SAME clock tick (or the clock can move backward), recreating
            // the very collision the suffix exists to prevent. Fold in a
            // process-local monotonically increasing sequence so two activations
            // can never mint the same suffix even on an identical timestamp, AND
            // a per-process random token (`process_rand_token`) so the suffix is
            // unique across SEPARATE workers too — they can share a PID (PID 1 in
            // containers), both start the sequence at 0, and observe the same
            // tick, which `pid`+`nanos`+`seq` alone would not disambiguate.
            let activation = format!(
                "{}-{}-{}-{}",
                process_rand_token(),
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                ACTIVATION_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let prep = crate::provision::prepare_work_branch(
                &cwd,
                repo,
                branch_base.as_deref(),
                branch_create.as_deref(),
                branch_push,
                &activation,
                cfg.clone_timeout,
            )
            .await;
            (cwd, Some(prep))
        }
        None => {
            // No repository: the agent and HEAD probes run in the run dir
            // itself. Dup the pinned handle fallibly — a dup failure (e.g.
            // descriptor exhaustion, EMFILE) must surface as a normal job
            // error here, not a worker-crashing panic from `Clone`.
            let cwd = prepared
                .agent_cwd()
                .try_clone()
                .context("dup the pinned run-dir handle")?;
            (cwd, None)
        }
    };
    // Baseline HEAD of the agent's checkout, captured BEFORE the agent runs so
    // the empty-job detector can tell whether the agent committed anything.
    // Node feeds `gitResult.commits`/`pushed` into `detectEmptyAgentJob`; the
    // Rust worker's `finalize_git` stage enumerates and pushes the agent's
    // commits, but its enumeration is authoritative ONLY when it finds commits —
    // a rev-list failure (or a >1 MiB stdout-tail truncation inside `git()`)
    // also reads as an empty list. This pre/post `rev-parse` of HEAD is the
    // best-effort fallback for that case (any advance = a commit); `None` for a
    // non-git run dir (no repository) or when HEAD can't be read — treated as
    // "no commits".
    // Dup the pinned handle FALLIBLY: this probe is best-effort (a failure is
    // already `None` = "HEAD unreadable"), so a dup failure (descriptor
    // exhaustion, EMFILE) must yield `None` here, never a worker-crashing
    // panic from `Clone` — the same class as the launch-cwd dup above.
    let start_head = match agent_cwd.try_clone() {
        Ok(cwd) => git_head_blocking(cwd).await,
        Err(_) => None,
    };

    // WIP checkpointing (#66): restore any prior interrupted workspace, launch
    // the throttled orphan sweep, and start the periodic background checkpointer
    // so this attempt's work survives an abrupt interruption (crash / SLA cancel)
    // even when the job future is aborted before settlement. Best-effort: a
    // failure degrades to transcript-only resume and never fails the job. The
    // guard is held until settlement (`finish` below), and its `Drop` stops the
    // loop if the future is aborted first.
    let mut checkpoint_guard: Option<crate::checkpoint::integration::CheckpointGuard> = None;
    let mut checkpoint_note: Option<String> = None;
    if let (Some(repo), Some(prep)) = (env.repository.as_ref(), git_prep.as_ref()) {
        let started = crate::checkpoint::integration::start(
            &agent_cwd,
            &repo.url,
            branch_push,
            prep.working_branch.as_deref(),
            branch_base.as_deref(),
            // Provisioning's effective base (configured base, else remote default,
            // else the checked-out branch the fallback was cut from) — recorded as
            // the snapshot BaseRef so a retry on a generated fallback branch
            // recognises its checkpoint even when `branch.base` is omitted.
            prep.effective_base.as_deref(),
            job.element_instance_key.value(),
            job.element_id.value(),
            &key,
            start_head.as_deref(),
            &Value::Object(variables.clone()),
            jobs.clone(),
        )
        .await;
        checkpoint_guard = started.guard;
        checkpoint_note = started.restore_note;
    }

    let result_file = run_dir.join("result.json");
    let agent_env = build_agent_env(
        &cfg,
        &key,
        &job,
        &result_file,
        &run_dir,
        Some(prepared.agent_cwd()),
    )?;
    let mut payload = build_agent_payload(&cfg, &job, &env);
    // Fold the restored-checkpoint note into the agent prompt so a resumed run is
    // told its workspace already carries interrupted WIP (append after redaction,
    // which `build_agent_payload` already applied).
    if let Some(note) = &checkpoint_note {
        if let Some(prompt) = payload.get("prompt").and_then(|v| v.as_str()) {
            let combined = format!("{prompt}{note}");
            payload["prompt"] = Value::String(combined);
        }
    }
    // Use the EFFECTIVE protocol (the hub's `NANO_AGENTIC_PROTOCOL` override, if
    // any), resolved in one place, so this `acp` flag — which selects the
    // result-nudge encoding below — never diverges from how `run_agent` actually
    // drives the agent. Computing it from `cfg.hire.protocol` alone would wrap a
    // `pipe → acp` nudge in pipe framing (or send raw ACP text to a pipe harness)
    // on the override path.
    let acp = effective_protocol(&cfg) == Protocol::Acp;

    // Agentic hub (issue #10): open ONE session for this job, shared across the
    // first turn and any result-nudge turn (the Node worker's per-job
    // `relaySession`). Opening it here — not per `run_agent` call — means the
    // job is CLAIMed exactly once and RELEASEd exactly once (on `close` below),
    // so the nudge turn reuses the same stream + CLAIM instead of re-registering
    // and overwriting the stream-keyed RELEASE barrier. Absent the hub, this is
    // `None` and both turns run unchanged.
    //
    // Gate on the EFFECTIVE `acp` protocol: only ACP turns attach a transcript
    // bridge or steer (see `run_agent`), so a `Protocol::Pipe` job has nothing
    // to relay. CLAIMing a session for a pipe job would make a default pipe job
    // appear owned on the hub with no transcript/steer ever flowing — the
    // pipe/PTY relay adapter is deferred scope (#10). Skip the session entirely
    // until it exists.
    let mut hub_session = cfg.hub.as_ref().filter(|_| acp).map(|hub| {
        // Worker identity (instance) + declared capability for presence,
        // matching the Node emit client's `register {instance, capability}`
        // (`cognition` = hire rank, `family` = hire model). Gated by
        // `should_register_hub_session` (ACP-only); `acp` here is that same
        // effective-protocol flag computed above.
        debug_assert_eq!(acp, should_register_hub_session(&cfg));
        let capability = serde_json::json!({
            "cognition": cfg.hire.rank,
            "family": cfg.hire.model,
            "host": crate::daemon::short_hostname(),
        });
        hub.register_session(&cfg.worker_name, capability, &key)
    });

    // First turn: every protocol receives the JSON job payload (Node's
    // `buildAgentStdin` — ACP delivers it verbatim as the `session/prompt` text).
    let first = run_agent(
        &cfg,
        &key,
        &agent_cwd,
        &payload.to_string(),
        &agent_env,
        hub_session.as_mut(),
    )
    .await;

    // Result-nudge (Node #678): a clean run that produced output but no usable
    // result gets exactly ONE bounded "emit your result now" turn, in a fresh
    // agent process in the same workspace, writing to the same result file.
    // Select the first EFFECTIVE result across file → stdout → ACP-outcome
    // sources (plugin 1.70.1), not merely the first that parses, so a `{}`
    // result file does not shadow a usable stdout sentinel or ACP outcome. The
    // ACP outcome contributes only its BLOCKED-only result mapping
    // (`outcome_result_vars`): a `completed` outcome derives no result vars, so
    // it must not suppress this nudge.
    let already = result::select_effective_result([
        result::read_result_file(&result_file),
        result::parse_result_from_stdout(&first.stdout),
        first
            .acp_outcome
            .as_ref()
            .and_then(crate::acp::outcome_result_vars),
    ]);
    let mut run = first;
    if run.ok
        && !run.stdout.trim().is_empty()
        && !already
            .as_ref()
            .is_some_and(result::has_effective_result_vars)
    {
        let nudge_text = build_result_nudge_prompt(&run.stdout);
        let stdin = if acp {
            nudge_text
        } else {
            nudge_payload(&payload, &nudge_text).to_string()
        };
        let nudge = run_agent(
            &cfg,
            &key,
            &agent_cwd,
            &stdin,
            &agent_env,
            hub_session.as_mut(),
        )
        .await;
        if let Some(e) = &nudge.error {
            log(&format!("job {key}: re-emit nudge rerun failed — {e}"));
        }
        let joined = if nudge.stdout.is_empty() {
            std::mem::take(&mut run.stdout)
        } else {
            format!("{}\n{}", run.stdout, nudge.stdout)
        };
        let (text, capped) = cap_stdout_tail(joined);
        run.stdout = text;
        // Merge the nudge run's OWN collector-level truncation too: if the ACP
        // transcript / pipe capture dropped bytes while reading the second
        // invocation, that output is incomplete even when the joined tail still
        // fits this second cap (so `capped` is false), e.g. because UTF-8
        // boundary trimming left it just under the limit. Dropping `nudge.truncated`
        // would mislabel such a run `truncated: false`.
        run.truncated = run.truncated || nudge.truncated || capped;
        run.has_turns = run.has_turns || nudge.has_turns;
        // Propagate the nudge's latest outcome (plugin 1.70.1): the second turn's
        // explicit outcome supersedes the first's, and is the one that attests to
        // this recovery attempt.
        if nudge.acp_outcome.is_some() {
            run.acp_outcome = nudge.acp_outcome;
        }
        let recovered = result::select_effective_result([
            result::read_result_file(&result_file),
            result::parse_result_from_stdout(&run.stdout),
            run.acp_outcome
                .as_ref()
                .and_then(crate::acp::outcome_result_vars),
        ])
        .is_some_and(|r| result::has_effective_result_vars(&r));
        log(&format!(
            "job {key}: no result on the first turn — {}",
            if recovered {
                "recovered it via one re-emit nudge"
            } else {
                "re-emit nudge did not recover one"
            }
        ));
    }

    // Agentic hub (issue #10): both turns are done — close the job's session.
    // This flushes the final turn's transcript tail on the runtime (bounded,
    // non-parking) and enqueues the job's single RELEASE behind its drain
    // barrier, so the RELEASE never overtakes the tail on the wire. After this
    // the session's `Drop` is a no-op (the barrier is already armed). Opened
    // once before the first turn and shared across the nudge, the job is thus
    // CLAIMed once and RELEASEd once.
    if let Some(session) = hub_session.as_mut() {
        session.close().await;
    }

    // Read the agent's structured result, selecting the first EFFECTIVE source
    // across file → stdout → ACP-outcome (plugin 1.70.1), and remove the result
    // channel, as the Node plugin does. The ACP outcome contributes only its
    // BLOCKED-only result mapping (`outcome_result_vars`): a `completed`
    // outcome derives no result vars, so it injects no guessed top-level
    // `status`. The canonical outcome is recorded SEPARATELY in the envelope as
    // `io.nanobpm.agentResult.outcome` (see `build_result_envelope`).
    let raw_result = result::select_effective_result([
        result::read_result_file(&result_file),
        result::parse_result_from_stdout(&run.stdout),
        run.acp_outcome
            .as_ref()
            .and_then(crate::acp::outcome_result_vars),
    ]);
    let _ = std::fs::remove_file(&result_file);
    let name = &cfg.hire.name;

    // Git finalize: enumerate the agent's commits on the work branch and push
    // it to the fallback `nano/agent-work/...` branch (the agent opened no PR of
    // its own). Only on a clean agent run — a failed run is retried, so its
    // partial work must not be published. `None` for an unprovisioned run (no
    // `gitResult`, so no branch/commits/pushed completion variables).
    let git_result = match (env.repository.as_ref(), git_prep.as_ref()) {
        (Some(repo), Some(prep)) if run.ok => {
            // `task.allowPr` gates PR reconciliation (issue #49): only a run that
            // was asked to open a PR looks the provider PR up to populate the
            // `pullRequest` completion variable. Mirrors Node's
            // `envelope.task?.allowPr` gate in `finalizeGit`.
            let allow_pr = env
                .normalized
                .get("task")
                .and_then(|t| t.get("allowPr"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            Some(
                crate::provision::finalize_git(&agent_cwd, prep, repo, allow_pr, cfg.clone_timeout)
                    .await,
            )
        }
        _ => None,
    };

    // Node's `gitResult.commits.length > 0` / `pushed === true` empty-detection
    // signals. A repository agent that advanced the checkout HEAD committed
    // real work, so it is NOT empty even with no stdout/result; failing it
    // would burn a retry. When finalize ran, its commit enumeration is
    // authoritative ONLY when it found commits: a rev-list failure (or a
    // >1 MiB stdout-tail truncation inside `git()`) also reads as an empty
    // list, so an empty enumeration falls back to the pre/post HEAD compare
    // rather than condemning a quiet committing agent as an empty run. A
    // NON-repository run dir reads "no commits".
    let provisioned = env.repository.is_some();
    let pushed = git_result.as_ref().is_some_and(|g| g.pushed);
    // Finalize's explicit stranded-work / incomplete-scan signal. When set, the
    // run dir may hold the only copy of agent work (a side-branch/detached
    // commit, or a scan that failed open), so it must be retained regardless of
    // what the pre/post HEAD compare concludes about `has_commits`.
    let retain = git_result.as_ref().is_some_and(|g| g.retain);
    // Finalize's "real work exists" signal, DISTINCT from `retain` (incomplete
    // scan) and from `commits` (which the stranded-work paths deliberately
    // clear). A quiet commit-only run that strands work on a side branch or a
    // detached HEAD leaves the final HEAD unchanged AND `commits` empty, so
    // neither the enumeration nor the pre/post HEAD compare would see it — and
    // the empty-job detector would fail the run as "empty", its retry wiping the
    // job-keyed dir that holds the only copy. Treat `work_found` as commits.
    let work_found = git_result.as_ref().is_some_and(|g| g.work_found);
    // Finalize's PROVEN-unborn verdict: the repo is still in the empty/no-ref
    // state it was provisioned in, so the run dir holds no agent work and the
    // `retain` accompanying it is only the fail-closed "cannot prove
    // completeness" guard of a repo with no anchor — not evidence a commit
    // exists. The empty-result check must disregard that retain (a quiet no-op
    // agent on an unborn base must still fail as empty); reaping still honours
    // `retain` itself below.
    let unborn_no_ref = git_result.as_ref().is_some_and(|g| g.unborn_no_ref);
    // The post-run HEAD probe is best-effort too: dup the pinned handle
    // fallibly so a dup failure (EMFILE) reads as `None` ("HEAD unreadable"),
    // not a `Clone` panic — mirroring `start_head` above.
    let end_head = match agent_cwd.try_clone() {
        Ok(cwd) => git_head_blocking(cwd).await,
        Err(_) => None,
    };
    // Post-run working-tree verdict for a provisioned checkout: `pushed`/HEAD see
    // only COMMITS, so a run that left checkpointed edits UNCOMMITTED (e.g. a
    // blocked ACP outcome) would otherwise look durable while its only copies are
    // the WIP checkpoint and this soon-reaped run dir. Probe cleanliness so the
    // checkpoint-deletion and reap decisions below can fail closed on any tree
    // that is not PROVABLY clean. A non-provisioned run has no checkout to hold
    // edits, so it is clean by construction; an inconclusive probe (`None`) or a
    // dirty tree both read as "not clean" (nanobpm/nano-supervisor#82).
    let workspace_clean = if provisioned {
        match agent_cwd.try_clone() {
            Ok(cwd) => matches!(git_worktree_dirty_blocking(cwd).await, Some(false)),
            Err(_) => false,
        }
    } else {
        true
    };
    let has_commits = match &git_result {
        Some(g) if !g.commits.is_empty() => true,
        _ => {
            // `retain` (an incomplete/failed scan) and `work_found` (stranded
            // work the enumeration deliberately cleared) each mean the run dir
            // may hold the ONLY copy of agent work, even with `commits` empty and
            // the checkout HEAD unchanged. Treat BOTH as "has commits" so a
            // retained result cannot fall through to the empty-result path below:
            // failing it there would retry the job, and the retry wipes the
            // job-keyed run dir — destroying the very work `retain` was protecting
            // (e.g. finalize returns `retain=true, commits=[], work_found=false`
            // after a branch/reflog scan failed inconclusively). The exception is
            // `unborn_no_ref`: finalize PROVED the repo still has no commit
            // anywhere, so its retain is no evidence of work (see the helper).
            retained_result_counts_as_commits(
                retain,
                work_found,
                unborn_no_ref,
                detect_commits(start_head.as_deref(), end_head.as_deref(), provisioned),
            )
        }
    };

    // Build the audit envelope AFTER finalization so the canonical
    // `io.nanobpm.agentResult` record carries the git outcome too — NOT only the
    // flat `branch`/`commits`/`pushed`/`pullRequest` completion variables set
    // below. Mirrors the Node plugin's single `buildResultEnvelope(result, {
    // …, git })` call: a consumer reading the versioned envelope must see the
    // same git result as one reading the top-level vars (thread parity). `git`
    // is `None` for an unprovisioned run or a failed run (finalize was skipped),
    // so the envelope then carries no git fields — exactly as before.
    let git_envelope = git_result.as_ref().map(|g| GitEnvelope {
        git: g,
        remote: env.repository.as_ref().map(|r| redact_url(&r.url)),
        base_sha: start_head.as_deref(),
        head_sha: end_head.as_deref(),
    });
    let envelope =
        build_result_envelope(&run, &cfg.hire.sandbox, raw_result.as_ref(), git_envelope);
    let envelope_vars = || HashMap::from([(AGENT_RESULT_KEY.to_string(), envelope.clone())]);

    let settle = if !run.ok {
        let detail = run.error.clone().unwrap_or_else(|| match run.exit_code {
            Some(c) => format!("exit code {c}"),
            None => "terminated by signal".to_string(),
        });
        Settle::Fail {
            message: format!("agent \"{name}\" failed: {detail}"),
            vars: Some(envelope_vars()),
        }
    } else if let Some(reason) = result::detect_empty(
        raw_result.as_ref(),
        &run.stdout,
        run.has_turns,
        has_commits,
        pushed,
        run.acp_outcome.is_some(),
    ) {
        Settle::Fail {
            message: format!("agent \"{name}\" produced an empty result: {reason}"),
            vars: Some(envelope_vars()),
        }
    } else {
        let mut vars: HashMap<String, Value> = raw_result
            .as_ref()
            .map(result::sanitize_result_vars)
            .unwrap_or_default();
        if vars.is_empty() {
            log(&format!(
                "job {key}: agent returned no usable result vars — write a JSON object of result \
                 variables to $AGENT_RESULT_FILE (or print a \"::nano:result:: {{…}}\" line)"
            ));
        }
        vars.insert(AGENT_RESULT_KEY.into(), envelope.clone());
        vars.insert("output".into(), json!(run.stdout));
        vars.insert("exitCode".into(), json!(0));
        vars.insert("agent".into(), json!(name));
        vars.insert("truncated".into(), json!(run.truncated));
        // Surface the finalize outcome (`gitResult`) as completion variables,
        // mirroring the Node plugin's `branch`/`commits`/`pushed`/`pullRequest`.
        if let Some(g) = &git_result {
            vars.insert("branch".into(), json!(g.branch));
            vars.insert("commits".into(), json!(g.commits));
            vars.insert("pushed".into(), json!(g.pushed));
            vars.insert("pullRequest".into(), g.pr.clone().unwrap_or(Value::Null));
        }
        Settle::Complete(vars)
    };

    // Finalize checkpointing (#66): the WIP + recovery refs are a safety net for
    // UNPUBLISHED work, so they may be deleted ONLY once the work is durably
    // published — i.e. the run settled successfully AND its commits reached the
    // real branch (`pushed`), or there was nothing to publish (`!has_commits`),
    // AND finalize did not flag the checkout for retention (`!retain`). A
    // `Settle::Complete` is NOT by itself proof of durable success: a completed
    // round can still leave commits only in this (soon-reaped) run dir. When the
    // work is not durably published, STOP the loop but LEAVE the last checkpoint
    // on the remote for a resumed run to adopt. Must run while the checkout still
    // exists (the reap below may delete the run dir).
    if let Some(guard) = checkpoint_guard.take() {
        let durable = checkpoint_deletion_durable(
            matches!(settle, Settle::Complete(_)),
            retain,
            pushed,
            has_commits,
            workspace_clean,
        );
        guard.finish(durable).await;
    }

    // Reap the run directory unless `--keep-runs`. Only successful runs are
    // reaped here; a failed run is left for post-mortem and aged out by
    // `sweep_stale_runs`. Best-effort, pinned no-follow (see `reap_run_dir`), and
    // dispatched to the blocking pool so a large checkout removal cannot stall
    // the executor and starve the lease refresher before `complete_job` lands.
    //
    // DO NOT reap a provisioned checkout whose commits were not pushed: those
    // commits are not durable — they live ONLY in this run dir, so deleting it
    // would destroy the single copy of work the job just reported successful.
    // `retain` (finalize's stranded-work/incomplete-scan signal) also forces
    // retention independently of the HEAD compare. Retain such a run (like a
    // failed one) for recovery; `sweep_stale_runs` ages it out on the cadence.
    //
    // The reapability DECISION (and its durable retention marker) runs for EVERY
    // completed run — `--keep-runs` gates only the actual reap, NOT the marker.
    // The marker must be written even when `--keep-runs` keeps the dir this
    // time: if `jobs.complete` then fails or is fenced, the engine redelivers
    // the SAME job key and the next `execute` runs `prepare_run_dir`, which
    // wipes an UNMARKED dir — destroying the only copy of the unpushed work
    // despite both the retention decision and `--keep-runs`. So compute
    // reapability unconditionally and write the marker whenever the run is
    // non-reapable; only the destructive reap is skipped under `--keep-runs`.
    if matches!(settle, Settle::Complete(_)) {
        if may_reap_completed_run(provisioned, has_commits, pushed, retain, workspace_clean) {
            // Reapable (nothing durable to lose): delete the dir unless the
            // operator asked to keep run dirs for post-mortem.
            if !cfg.keep_runs {
                reap_run_dir_blocking(cfg.runs_dir.clone(), run_dir.clone(), &key).await;
            }
        } else {
            // Make the retention durable BEFORE returning: `execute` hands
            // `Settle::Complete` back and the caller sends `jobs.complete`
            // *afterward*, so if that completion fails or is fenced the engine
            // redelivers the SAME job key and the next `execute` would
            // `prepare_run_dir` → wipe this retained checkout, destroying the
            // only copy of the unpushed work. Drop a retention marker so that
            // redelivery's prepare defers the wipe (sets the dir aside) instead
            // of removing it — see [`RETENTION_MARKER`].
            //
            // The marker is written FD-RELATIVE to the pinned run-dir handle
            // (`prepared.cwd`) with create/no-follow semantics, never by path:
            // a same-UID actor that renames/replaces `run_dir` (or plants a
            // symlink at the marker path) after preparation cannot redirect the
            // write outside the retained inode or trick us into truncating a
            // symlink target — the write lands in the exact directory
            // preparation pinned (#35).
            //
            // FAIL CLOSED: the marker is the only thing standing between this
            // retained checkout and a redelivery wipe, so a write failure
            // (disk-full, permission, I/O) must NOT leave the only unpushed
            // copy sitting at the wipable job path. If the marker cannot be
            // durably created, atomically set the retained dir aside
            // (quarantine) right now — the same rename-aside a redelivery's
            // prepare would do — so the work survives even without its marker.
            //
            // The marker write (file + directory `fsync`) and that fallback
            // quarantine are dispatched to the blocking pool, NOT run inline on
            // this Tokio worker thread: like the reap above, a slow/unhealthy
            // filesystem could otherwise block the executor here — right before
            // settlement — long enough to starve the lease refresher and lose
            // this job's lease. Fail-closed behaviour is retained (see
            // `write_retention_marker_blocking`).
            write_retention_marker_blocking(
                prepared.cwd,
                cfg.runs_dir.clone(),
                run_dir.clone(),
                &key,
            )
            .await;
            log(&format!(
                "job {key}: retaining run dir {} — provisioned checkout holds commits that were \
                 not pushed (or finalize flagged stranded/incomplete work), so they are not \
                 durable; reaping would delete their only copy (aged out later by sweep_stale_runs)",
                run_dir.display()
            ));
        }
    }
    Ok(settle)
}

/// Resolve the EFFECTIVE harness protocol for this hire: the `NANO_AGENTIC_PROTOCOL`
/// override (`pipe`/`acp`) when present and recognised, otherwise the hire's
/// configured protocol. Resolved in ONE place so every consumer — `run_agent`'s
/// dispatch and the caller's result-nudge encoding — agrees on the protocol under
/// an override (an unrecognised value is ignored, so the configured protocol
/// stands). The override is a work-time harness selector, NOT a hub setting: it
/// is read from `SlotConfig::protocol_override`, which is populated independently
/// of the optional hub client, so it applies even when visibility is off or has
/// no URL (matching the reference worker).
fn effective_protocol(cfg: &SlotConfig) -> Protocol {
    cfg.protocol_override
        .as_deref()
        .and_then(crate::state::Protocol::parse_override)
        .unwrap_or(cfg.hire.protocol)
}

/// Whether to open (and CLAIM) a job-level hub session for this job. True only
/// when the hub is configured AND the effective protocol is ACP: only ACP turns
/// attach a transcript bridge or steer, so a `Protocol::Pipe` job has nothing to
/// relay. CLAIMing a session for a pipe job would make a default pipe job appear
/// owned on the hub with no transcript/steer ever flowing — the pipe/PTY relay
/// adapter is deferred scope (#10). Gating here keeps ownership honest until it
/// exists.
fn should_register_hub_session(cfg: &SlotConfig) -> bool {
    cfg.hub.is_some() && effective_protocol(cfg) == Protocol::Acp
}

/// Run the hired agent once with `stdin` (the ACP prompt text, or the pipe
/// harness's stdin) and report what happened. Never errors: a harness failure is
/// a failed [`RunResult`], settled by the caller.
async fn run_agent(
    cfg: &SlotConfig,
    key: &str,
    cwd: &crate::safecwd::CwdHandle,
    stdin: &str,
    env: &[(String, String)],
    hub_session: Option<&mut crate::hub::HubSession>,
) -> RunResult {
    // `NANO_AGENTIC_PROTOCOL` is a harness-protocol override (the referenced
    // worker's `pipe`/`acp` selector), not a WebSocket subprotocol. Resolve it
    // through the shared `effective_protocol` so this dispatch and the caller's
    // nudge encoding can never disagree — an unrecognised value is ignored (the
    // hire's configured protocol stands) rather than coerced.
    let protocol = effective_protocol(cfg);
    match protocol {
        Protocol::Acp => {
            // Plugin 1.70.1 parity: a plain ACP hire whose command carries no
            // ACP selector is launched with `--acp` appended, so the agent starts
            // in ACP mode and the JSON-RPC handshake succeeds (otherwise it boots
            // in its default/non-ACP mode and the handshake fails). A hire that
            // already selects ACP is spawned unchanged (never doubled).
            let args = crate::daemon::acp_spawn_args(&cfg.hire);
            let mut agent = match Agent::spawn(&cfg.hire.command, &args, cwd, env) {
                Ok(a) => a,
                Err(e) => {
                    return RunResult {
                        error: Some(format!("{e:#}")),
                        ..RunResult::default()
                    }
                }
            };
            // Agentic hub (issue #10): attach this turn to the job's session so
            // its live transcript appears on the hub and inbound steer reaches
            // the running ACP turn. The session is opened ONCE per job by the
            // caller (`execute`) and shared across both the first run and any
            // result-nudge turn (the Node worker's per-job relaySession), so the
            // job is CLAIMed/RELEASEd exactly once and its stream-keyed RELEASE
            // barrier is never overwritten by a second registration. This opens
            // a fresh transcript bridge for THIS turn; `detach_turn` below
            // flushes its tail without releasing the job.
            let mut hub_session = hub_session;
            if let Some(session) = hub_session.as_mut() {
                if let Some((transcript, steer)) = session.open_turn() {
                    agent.attach_hub(transcript, steer);
                }
            }
            // Name the pinned directory for the log line, recovered through
            // the fd so a post-prepare rename cannot put a stale pathname in
            // the log; fall back to the raw handle debug if it cannot be read.
            let whereami = cwd
                .path()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "<pinned run dir>".to_string());
            log(&format!(
                "job {key}: acp agent pid {} in {}",
                agent.pid().unwrap_or(0),
                whereami
            ));
            let out = agent.run(cwd, stdin, cfg.idle_timeout).await;
            // Reclaim the job-keyed steer receiver BEFORE `shutdown` consumes
            // the agent, so it can be returned to the session for the next turn.
            let steer_back = agent.take_steer();
            agent.shutdown().await;
            // Flush THIS turn's transcript tail on the runtime (bounded) WITHOUT
            // releasing the job: the session is job-level and shared with any
            // result-nudge turn, so the RELEASE is enqueued only when the caller
            // (`execute`) closes the session after the final turn. `detach_turn`
            // awaits the bridge drain without parking a Tokio worker thread, so
            // this turn's tail is buffered ahead of the next turn (or the single
            // job-level RELEASE), preserving tail-before-RELEASE on the wire.
            // Returning the steer receiver first keeps the next turn steerable.
            if let Some(session) = hub_session.as_mut() {
                session.restore_steer(steer_back);
                session.detach_turn().await;
            }
            match out {
                Ok(o) => {
                    log(&format!(
                        "job {key}: acp turn ended ({}; {} update(s), {} tool call(s), {} permission(s) granted)",
                        o.stop_reason, o.updates, o.tool_calls, o.permissions_granted
                    ));
                    let (stdout, capped) = cap_stdout_tail(o.text);
                    // `Agent::run` already bounds the transcript to 1 MiB while
                    // reading; combine its truncation flag with this second cap
                    // so a truncated ACP transcript is not misreported as whole.
                    RunResult {
                        ok: true,
                        stdout,
                        truncated: capped || o.truncated,
                        exit_code: Some(0),
                        has_turns: o.effective_turns > 0,
                        acp_outcome: o.outcome,
                        ..RunResult::default()
                    }
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    RunResult {
                        timed_out: msg.contains("idle"),
                        error: Some(msg),
                        ..RunResult::default()
                    }
                }
            }
        }
        Protocol::Pipe => {
            let whereami = cwd
                .path()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "<pinned run dir>".to_string());
            log(&format!("job {key}: pipe agent in {whereami}"));
            match crate::pipe::run(
                &cfg.hire.command,
                &cfg.hire.args,
                cwd,
                env,
                stdin,
                cfg.idle_timeout,
            )
            .await
            {
                Ok(o) => {
                    let (stdout, capped) = cap_stdout_tail(o.stdout);
                    let error = o.idle_timed_out.then(|| {
                        format!(
                            "agent produced no output for {}s (idle timeout)",
                            cfg.idle_timeout.as_secs()
                        )
                    });
                    // `pipe::run` already bounds stdout to 1 MiB while reading;
                    // combine its truncation flag with this second cap so output
                    // the collector dropped is not misreported as complete.
                    RunResult {
                        ok: o.exit_code == Some(0) && !o.idle_timed_out,
                        stdout,
                        truncated: capped || o.truncated,
                        exit_code: o.exit_code,
                        timed_out: o.idle_timed_out,
                        error,
                        has_turns: false,
                        acp_outcome: None,
                    }
                }
                Err(e) => RunResult {
                    error: Some(format!("{e:#}")),
                    ..RunResult::default()
                },
            }
        }
    }
}

/// Cap a string to [`MAX_CAPTURE_BYTES`] of UTF-8, keeping the TAIL (so a
/// trailing `::nano:result::` sentinel survives) on a char boundary — the Node
/// plugin's `capStdoutTail`. Returns `(text, truncated)`.
fn cap_stdout_tail(s: String) -> (String, bool) {
    if s.len() <= MAX_CAPTURE_BYTES {
        return (s, false);
    }
    let mut start = s.len() - MAX_CAPTURE_BYTES;
    while !s.is_char_boundary(start) {
        start += 1;
    }
    (s[start..].to_string(), true)
}

/// The re-emit nudge prompt — the Node plugin's `buildResultNudgePrompt` (with a
/// result file, which this worker always provides).
fn build_result_nudge_prompt(prior_stdout: &str) -> String {
    // The Node plugin echoes the prior output's TAIL via `.slice(-24000)`, which
    // counts UTF-16 code units, not scalar values. Cut by code units so an
    // astral-heavy tail keeps Node's intended length (an emoji costs two units).
    let ctx = crate::acp::tail_utf16(prior_stdout, NUDGE_CONTEXT_CAP_CHARS);
    [
        "You already completed the task in your previous turn, but you did NOT emit a",
        "machine-readable result, so the orchestrator cannot read your status and the",
        "run cannot advance.",
        "",
        "Do NOT redo the work, re-run tools, edit files, push, or open/modify a PR. Just",
        "emit the result for the work you already did: a single flat JSON object of your",
        "result variables (at minimum {\"status\":\"...\"}).",
        "",
        "Write it to the file named by the AGENT_RESULT_FILE environment variable, e.g.:",
        "",
        "    printf '%s' '{\"status\":\"...\",\"summary\":\"...\"}' > \"$AGENT_RESULT_FILE\"",
        "",
        "If you truly cannot write that file, print exactly one line: ::nano:result:: {json}",
        "",
        "Your previous output (reference — derive the status/summary from it):",
        "-----",
        &ctx,
    ]
    .join("\n")
}

/// The non-ACP nudge stdin: the JSON job payload with its prompt fields (the
/// top-level `prompt` and `task.task.prompt`) replaced by the nudge text.
fn nudge_payload(payload: &Value, nudge: &str) -> Value {
    let mut p = payload.clone();
    p["prompt"] = json!(nudge);
    if let Some(task) = p.get_mut("task").and_then(|t| t.get_mut("task")) {
        if task.is_object() {
            task["prompt"] = json!(nudge);
        }
    }
    p
}

/// The git-finalize outcome threaded into [`build_result_envelope`] so the
/// canonical `io.nanobpm.agentResult` record carries the same git result as the
/// flat completion variables. Mirrors the `git` option of the Node plugin's
/// `buildResultEnvelope`: `remote` is the credential-scrubbed clone URL,
/// `base_sha`/`head_sha` are the pre-/post-run HEADs, and the rest come from the
/// finalize [`GitResult`].
struct GitEnvelope<'a> {
    git: &'a crate::provision::GitResult,
    remote: Option<String>,
    base_sha: Option<&'a str>,
    head_sha: Option<&'a str>,
}

/// The audit envelope stored under `io.nanobpm.agentResult` — the Node plugin's
/// `buildResultEnvelope`. When `git` is `Some` (a provisioned run that reached
/// finalization), its outcome is embedded here too, so the versioned envelope
/// and the flat `branch`/`commits`/`pushed`/`pullRequest` completion variables
/// agree; a `None` git (unprovisioned or failed run) leaves the envelope
/// git-free, matching the host (`sandbox: none`) run without git.
fn build_result_envelope(
    run: &RunResult,
    sandbox: &str,
    agent_result: Option<&Map<String, Value>>,
    git: Option<GitEnvelope>,
) -> Value {
    let status = if run.ok {
        "completed"
    } else if run.timed_out {
        "timedOut"
    } else {
        "failed"
    };
    let mut env = json!({
        "schemaVersion": 1,
        "status": status,
        "sandbox": sandbox,
        "image": null,
        "output": run.stdout,
        "truncated": run.truncated,
        "stderrTruncated": false,
        "exitCode": run.exit_code,
        "signal": null,
        "error": run.error,
    });
    if let Some(r) = agent_result {
        env["result"] = Value::Object(r.clone());
    }
    // Plugin 1.70.1: record the canonical ACP outcome SEPARATELY from the
    // selected `result`. The `result` field is the blocked-only result mapping
    // (or a file/stdout result); the canonical `{status, summary}` outcome is a
    // distinct audit record, preserved even when a file/stdout result shadows
    // it in `result`, and never carrying the synthesized `question`.
    if let Some(outcome) = &run.acp_outcome {
        env["outcome"] = Value::Object(outcome.clone());
    }
    // Embed the git-finalize outcome so a consumer reading the versioned
    // envelope sees the same result as one reading the flat completion
    // variables. Mirrors the Node plugin's `if (git) { … }` block
    // (`repository`/`branch`/`baseSha`/`headSha`/`commits`/`pushed`/`pr`). The
    // Rust `GitResult` does not track the push-failure detail fields
    // (`pushError`/`pushFailed`/`strandedCommits`/`scanError`/`branchMismatch`),
    // so those are omitted here as they are from the flat vars; `pr` is emitted
    // only when populated, exactly as Node's `if (git.pr)`.
    if let Some(g) = git {
        env["repository"] = g.remote.map(Value::String).unwrap_or(Value::Null);
        env["branch"] = g
            .git
            .branch
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null);
        env["baseSha"] = g.base_sha.map(|s| json!(s)).unwrap_or(Value::Null);
        env["headSha"] = g.head_sha.map(|s| json!(s)).unwrap_or(Value::Null);
        env["commits"] = json!(g.git.commits);
        env["pushed"] = json!(g.git.pushed);
        if let Some(pr) = &g.git.pr {
            env["pr"] = pr.clone();
        }
    }
    env
}

/// The JSON job payload every harness receives — the Node plugin's
/// `buildAgentPayload`, with clone credentials scrubbed from every string.
fn build_agent_payload(cfg: &SlotConfig, job: &ActivatedJobResult, env: &Envelope) -> Value {
    let variables: Map<String, Value> = job.variables.clone().into_iter().collect();
    let custom_headers: Map<String, Value> = job.custom_headers.clone().into_iter().collect();
    let mut payload = json!({
        "jobKey": job.job_key.value(),
        "jobType": job.r#type,
        "processInstanceKey": job.process_instance_key.value(),
        "elementInstanceKey": job.element_instance_key.value(),
        "elementId": job.element_id.value(),
        "bpmnProcessId": job.process_definition_id.value(),
        "prompt": env.prompt,
        "task": env.normalized,
        "variables": variables,
        "customHeaders": custom_headers,
        "profile": {
            "name": cfg.hire.name,
            "rank": cfg.hire.rank,
            "model": cfg.hire.model,
            "capabilities": cfg.hire.capabilities,
        },
    });
    // Strip clone-credential userinfo from any URL anywhere in the payload before
    // it reaches the agent: the envelope can carry a credential-bearing
    // repository URL that `provision` supports for the clone, but the agent
    // already receives a checkout and never needs that token. `redact_url` is a
    // no-op on strings without `scheme://user:secret@` userinfo.
    redact_credential_urls(&mut payload);
    payload
}

/// Recursively rewrite every string in `value` through [`redact_url`], stripping
/// embedded `user:secret@` userinfo from any credential-bearing URL while leaving
/// all other strings untouched.
fn redact_credential_urls(value: &mut Value) {
    match value {
        Value::String(s) => {
            let redacted = redact_url(s);
            if redacted != *s {
                *s = redacted;
            }
        }
        Value::Array(items) => items.iter_mut().for_each(redact_credential_urls),
        Value::Object(map) => map.values_mut().for_each(redact_credential_urls),
        _ => {}
    }
}

/// The daemon's own engine-connection credentials, read from its environment by
/// [`crate::profile`]. A coding agent never needs them, so they are stripped
/// from the inherited environment at every agent launch (`acp` and `pipe`) —
/// otherwise a daemon configured via ambient `CAMUNDA_*`/`ZEEBE_*` OAuth or
/// basic-auth secrets would expose those secrets to the agent, which could read
/// and exfiltrate them even with `NANO_AGENTIC=off`. The `*_REST_ADDRESS`
/// connection URLs are stripped for the same reason: an operator may embed
/// HTTP(S) userinfo (`https://user:secret@host`) directly in the address, so the
/// URL itself carries an engine credential that must not be inherited by an
/// agent. The `NANO_AGENTIC_*`
/// credentials are stripped for the same reason: `NANO_AGENTIC=off` disables the
/// visibility channel but does not stop a host agent from reading an inherited
/// agentic token/secret out of its environment. Deployment secrets the agent
/// legitimately needs (e.g. its own GitHub credentials for push) are delivered
/// through the deliberate `hire.env` channel and are re-applied after this strip,
/// so an explicitly hired value is unaffected.
pub(crate) const SENSITIVE_DAEMON_ENV: &[&str] = &[
    "CAMUNDA_CLIENT_ID",
    "CAMUNDA_CLIENT_SECRET",
    "CAMUNDA_BASIC_AUTH_USERNAME",
    "CAMUNDA_BASIC_AUTH_PASSWORD",
    "ZEEBE_CLIENT_ID",
    "ZEEBE_CLIENT_SECRET",
    "ZEEBE_BASIC_AUTH_USERNAME",
    "ZEEBE_BASIC_AUTH_PASSWORD",
    "CAMUNDA_REST_ADDRESS",
    "ZEEBE_REST_ADDRESS",
    "NANO_AGENTIC_TOKEN",
    "NANO_AGENTIC_SECRET",
    "NANO_AGENTIC_CREDENTIAL",
];

/// The environment every harness gets: the reserved `AGENT_*`/`NANO_*` vars, the
/// result-file path, the agentic off-switch, and the hire's own env last-but-one
/// (reserved vars always win).
fn build_agent_env(
    cfg: &SlotConfig,
    key: &str,
    job: &ActivatedJobResult,
    result_file: &std::path::Path,
    run_dir: &std::path::Path,
    run_dir_handle: Option<&crate::safecwd::CwdHandle>,
) -> Result<Vec<(String, String)>> {
    let mut env: Vec<(String, String)> = Vec::new();
    // #283: a headless agent has no interactive terminal, so any git command that
    // launches an editor (a `commit` without `-m`, a `rebase -i`/`merge` without a
    // message) blocks until the idle timeout. Point every editor git might spawn at
    // its built-in `:` no-op for BOTH launch protocols. Pushed FIRST — beneath the
    // hire env and the reserved vars below — so an explicit `hire.env` override
    // still wins, while these defaults override any ambient `EDITOR`/`VISUAL`
    // inherited from the daemon's environment.
    for (k, v) in [
        ("GIT_EDITOR", ":"),
        ("GIT_SEQUENCE_EDITOR", ":"),
        ("EDITOR", ":"),
        ("VISUAL", ":"),
    ] {
        env.push((k.to_string(), v.to_string()));
    }
    // #102: toolchain env — `~/.cargo/bin` at the front of PATH and per-job
    // writable NuGet/dotnet dirs under the run dir. Beneath the hire env so a
    // hire can still override it.
    env.extend(crate::toolchain::toolchain_env(run_dir));
    // Hire-configured env next, so reserved vars below can never be shadowed.
    for (k, v) in &cfg.hire.env {
        env.push((k.clone(), v.clone()));
    }
    env.push(("NANO_JOB_KEY".into(), key.to_string()));
    env.push(("NANO_AGENT_NAME".into(), cfg.worker_name.clone()));
    // #40: mark this process tree as an agent run. A supervisor/worker that an
    // agent tries to start reads these and refuses to daemonise (see
    // `main::guard_nested_supervisor`), so a job can never spawn a phantom fleet
    // that escapes its teardown. `NANO_AGENT_RUN` is the run identity (the job
    // key); `NANO_AGENT_RUN_DIR` is its working-directory root, so a host sweep
    // can also find descendants by cwd.
    env.push(("NANO_AGENT_RUN".into(), key.to_string()));
    env.push((
        "NANO_AGENT_RUN_DIR".into(),
        run_dir.to_string_lossy().into_owned(),
    ));
    // MVP: the agentic visibility channel is off (host sandbox only).
    env.push(("NANO_AGENTIC".into(), "off".into()));
    env.push((
        "AGENT_RESULT_FILE".into(),
        result_file.to_string_lossy().into_owned(),
    ));
    env.push(("AGENT_PROFILE".into(), cfg.hire.name.clone()));
    env.push(("AGENT_RANK".into(), cfg.hire.rank.clone()));
    env.push(("AGENT_MODEL".into(), cfg.hire.model.clone()));
    env.push(("AGENT_CAPABILITIES".into(), cfg.hire.capabilities.join(",")));
    env.push(("AGENT_JOB_TYPE".into(), job.r#type.clone()));
    // Issue #41, proposal 3: quarantine the agent's c8ctl session. Agents run
    // as the same OS user as the operator, so an agent's `c8 use profile`
    // otherwise rewrites the operator's global `~/.config/c8ctl/session.json`
    // and the next supervisor/worker start follows it onto a different engine.
    // Point the agent at an isolated per-run config dir, seeded with exactly
    // the pinned connection, so its profile changes stay inside the run and
    // its own `c8` commands see only the job's engine.
    //
    // This FAILS CLOSED: if the isolated dir cannot be created/secured/seeded,
    // propagate the error so the caller fails the job BEFORE launching the
    // agent. Running the agent unisolated would let its `c8 use profile` land
    // on the operator's global session — the exact write this prevents — so a
    // best-effort skip here would silently reopen the incident.
    //
    // ISSUE #51: `C8CTL_DATA_DIR` is c8ctl's *entire* user-data root, so
    // redirecting it would also hide the operator's installed `c8` plugins
    // (e.g. `c8 nano`) from the agent — c8ctl has no finer lever (it ignores
    // `C8CTL_CONFIG_DIR`; see `profile.rs`). Rather than drop the plugins, the
    // seeder links the operator's real plugins dir back into this isolated root
    // (`<run dir>/c8ctl/plugins` → `<default data dir>/plugins`), so the agent's
    // `c8` resolves plugins from the operator's install while its
    // `session.json`/`profiles.json` writes stay quarantined in the run dir.
    // The link is created by US (never the agent), and only when the operator
    // actually has a plugins dir to share. On Linux it goes through the same
    // pinned no-follow handle as the seed files; the non-Linux branch
    // (create_agent_c8ctl_dir_path_based) creates it with
    // `std::os::unix::fs::symlink` after its own symlink checks, so the
    // pinned-handle guarantee is Linux-only.
    let dir = seed_agent_c8ctl_dir(cfg, result_file, run_dir_handle)?;
    // RESIDUAL RISK (#46, accepted): the seed WRITE is pinned to the run-dir
    // inode (via `run_dir_handle`, no-follow), but `C8CTL_DATA_DIR` is still
    // exported as the nominal PATH (`<run dir>/c8ctl`), which the agent's `c8`
    // re-resolves by name at read time. A same-UID sibling could therefore swap
    // `run_dir` for a different directory between seed and the agent's later `c8`
    // invocation, redirecting those reads/writes. We accept this read-side
    // TOCTOU rather than binding the export to the inode: the only robust fixes
    // are a cwd-relative export (fragile — the external agent may `chdir` before
    // calling `c8`) or an inherited non-CLOEXEC dir fd exported as
    // `/proc/self/fd/N` (Linux-only, and depends on the external `c8` binary
    // accepting a procfs path as its data dir, which we cannot verify). Neither
    // is warranted under this PR's same-UID threat model: an actor who can swap
    // `run_dir` already shares the UID and can edit the `0600` seed files — or
    // the operator's global config — directly, so the export adds no new
    // boundary here. The plugins link seeded alongside (issue #51) shares the
    // same read-side property: an actor who can swap `run_dir` already shares
    // the UID.
    env.push(("C8CTL_DATA_DIR".into(), dir.to_string_lossy().into_owned()));
    Ok(env)
}

/// Synthetic c8ctl profile name for an env-only / `--base-url` pin that has no
/// named c8ctl profile. Seeded as the agent's `activeProfile` so its `c8` still
/// resolves the pinned engine (issue #41).
const PINNED_ENGINE_PROFILE: &str = "pinned";

/// Create the per-run isolated c8ctl config dir (`<run dir>/c8ctl`, `0700`)
/// and seed it from the worker's pinned connection: a `session.json` whose
/// `activeProfile` is the pinned profile and a `profiles.json` carrying only
/// that profile's **non-secret connection identity**, both written `0600`.
/// Returns the dir to export as `C8CTL_DATA_DIR`.
///
/// The dir is created for EVERY job. A `CAMUNDA_*`-env (or `--base-url`) pin
/// has no c8ctl profile object, so the seed profile is SYNTHESIZED from the
/// pinned `base_url` under a stable name (`PINNED_ENGINE_PROFILE`) — the agent
/// still gets a `session.json`/`profiles.json` naming exactly the pinned
/// engine, because the ACP/pipe launchers strip `CAMUNDA_REST_ADDRESS` so the
/// agent's `c8` has no other way to see it. An agent without `C8CTL_DATA_DIR`
/// would instead inherit the operator's ambient c8ctl session, and its
/// `c8 use profile X` would rewrite the operator's global
/// `~/.config/c8ctl/session.json` — the exact write that retargeted the fleet
/// in the issue-#41 incident. With the env var pointing inside the run dir,
/// that write lands in the (per-run) dir instead and is reaped with the run.
///
/// FAILS CLOSED: every error propagates. The agent must never launch
/// unisolated (its `c8` would reach the operator's global config), so the
/// caller fails the job on any error here rather than skipping the override.
///
/// Symlink-race-hardened like the run-directory provisioning
/// ([`prepare_run_dir`]): on Linux the dir and its files are created through
/// pinned no-follow handles, *anchored on the retained run-directory capability*
/// (`run_dir_handle`, the pinned fd `execute` carries in `PreparedRun`) rather
/// than by re-resolving `run_dir` by name — so a same-UID sibling can neither
/// plant `<run dir>/c8ctl` (or a seed file) as a symlink nor swap the whole run
/// dir for a different ordinary directory to redirect the create/write onto the
/// operator's config (#35/#46). Only a non-Linux host falls back to the
/// best-effort path-based seed; on Linux (including pre-5.6 kernels) the pinned
/// path stays on fd-relative handles, degrading from `openat2` to the portable
/// `O_NOFOLLOW` `openat` chain — never to the path-based seed. The dir is derived from `result_file`
/// (`<run dir>/result.json` → its parent is the run dir) so the env builder's
/// unit tests stay pure; those tests pass no handle and exercise the path-based
/// (or reopen) fallback.
fn seed_agent_c8ctl_dir(
    cfg: &SlotConfig,
    result_file: &std::path::Path,
    run_dir_handle: Option<&crate::safecwd::CwdHandle>,
) -> Result<PathBuf> {
    let run_dir = result_file
        .parent()
        .context("the agent result file has no parent run dir")?
        .to_path_buf();
    // Seed only the non-secret connection IDENTITY — never the daemon's engine
    // credentials (clientSecret / basic-auth password). The agent runs as the
    // same OS user, so a 0600 file does not hide its contents from the agent;
    // `connection_identity()` strips every credential field.
    let profile = cfg
        .connection_profile
        .as_ref()
        .map(crate::profile::Profile::connection_identity)
        .map(|mut identity| {
            // A named profile may omit `baseUrl`, in which case the worker
            // resolved the engine from the ambient `CAMUNDA_*`/`ZEEBE_*` env and
            // fingerprinted THAT URL (`resolved_base_url`). Seeding the bare
            // identity would hand the agent a profile with no engine, so its
            // `c8` could not reach the engine the worker is pinned to. Backfill
            // the pinned connection URL (redacted like the env-only branch
            // below) so the agent targets the SAME engine (issue #41).
            if identity.base_url.is_none() {
                identity.base_url = cfg.connection.base_url.as_deref().map(redact_url);
            }
            identity
        })
        .or_else(|| {
            // No cached `Profile` object to clone: synthesize the non-secret
            // connection identity from the pinned `base_url` so the agent's
            // `c8` still resolves the pinned engine. This covers the two pins
            // that carry only a URL:
            //   * a profile pin whose `Profile` was not cached — keep its name;
            //   * an ENV-ONLY pin (`CAMUNDA_*` / `--base-url`, no c8ctl profile)
            //     — give it a synthetic profile name so the seeded
            //     `session.json`'s `activeProfile` can point at it. Without this
            //     an env-only pin seeds NO files, and because the ACP/pipe
            //     launchers strip `CAMUNDA_REST_ADDRESS`/`ZEEBE_REST_ADDRESS`
            //     the agent's `c8` would see no engine at all — contradicting
            //     the pin's promise to show the agent exactly the pinned engine.
            // Strip any embedded HTTP(S) userinfo exactly like
            // `connection_identity` (the pinned URL may carry a credential).
            cfg.connection
                .base_url
                .as_deref()
                .map(|url| crate::profile::Profile {
                    name: cfg
                        .connection
                        .profile
                        .clone()
                        .unwrap_or_else(|| PINNED_ENGINE_PROFILE.to_string()),
                    base_url: Some(redact_url(url)),
                    ..Default::default()
                })
        });
    // Issue #51: resolve the operator's plugins dir ONCE here (not inside the
    // pinned seeder, which must stay pure path I/O) and thread it down so both
    // the pinned and path-based seeders link it into the isolated dir. `None`
    // when the operator has no plugins to share — the seed then omits the link.
    let plugins_src = crate::profile::c8ctl_plugins_dir();
    create_agent_c8ctl_dir(
        &run_dir,
        profile.as_ref(),
        plugins_src.as_deref(),
        run_dir_handle,
    )
}

/// Create `<run dir>/c8ctl` (wiping any stale/planted entry), restrict it to
/// `0700`, and write the seed files — dispatching to the pinned no-follow
/// implementation on Linux and the path-based fallback elsewhere. Returns the
/// created dir.
///
/// `plugins_src`, when set, is the operator's real plugins dir: the seeder
/// links it in as `<c8ctl>/plugins` so the agent's `c8` still resolves plugins
/// from the operator's install even though its data root is relocated for
/// session/profile isolation (issue #51).
///
/// `run_dir_handle` is the EXACT pinned run-directory capability `execute`
/// retained (`PreparedRun`) — when present (production), the Linux path seeds
/// *relative to that fd* instead of reopening `run_dir` by name, so a same-UID
/// actor that swaps `run_dir` for a different ordinary directory between
/// preparation and here cannot redirect the wipe/seed onto an inode that was
/// never prepared or secured (#35/#46). `None` (the unit tests, which hold no
/// handle) falls back to the path-based reopen.
fn create_agent_c8ctl_dir(
    run_dir: &Path,
    profile: Option<&crate::profile::Profile>,
    plugins_src: Option<&Path>,
    run_dir_handle: Option<&crate::safecwd::CwdHandle>,
) -> Result<PathBuf> {
    let dir = run_dir.join("c8ctl");
    #[cfg(target_os = "linux")]
    {
        use crate::saferoot::{DirHandle, PinError};
        // Prefer the retained run-dir capability; only reopen by path when no
        // handle was threaded (unit tests). Either way we seed through a
        // DirHandle pinned to the run-dir inode.
        let seeded = match run_dir_handle {
            Some(handle) => {
                let fd = handle
                    .try_clone_fd()
                    .map_err(PinError::Io)
                    .map_err(|e| anyhow_from_pin(e, &dir))?;
                seed_agent_c8ctl_pinned(&DirHandle::from_fd(fd), profile, plugins_src)
            }
            None => {
                let root = DirHandle::open_root_nofollow(run_dir, false)
                    .map_err(|e| anyhow_from_pin(e, &dir))?;
                seed_agent_c8ctl_pinned(&root, profile, plugins_src)
            }
        };
        // A refused symlinked component (ELOOP) or any other I/O error is a
        // real, security-relevant outcome — surface it, never retry the
        // weaker path-based create that would follow the very link refused.
        seeded.map_err(|e| anyhow_from_pin(e, &dir))?;
        Ok(dir)
    }
    // Non-Linux: the strict no-follow chain would refuse legitimate platform
    // symlinks in the run path (macOS `/var` -> `/private/var`), so seed via the
    // path-based fallback, which still fails closed on a symlinked `c8ctl` leaf.
    #[cfg(not(target_os = "linux"))]
    {
        let _ = run_dir_handle;
        create_agent_c8ctl_dir_path_based(run_dir, &dir, profile, plugins_src)?;
        Ok(dir)
    }
}

/// Map a `PinError` from the pinned c8ctl seed onto a job error that names the
/// config dir. Every variant is a real, security-relevant failure to surface —
/// the caller fails the job rather than launching the agent unisolated.
#[cfg(target_os = "linux")]
fn anyhow_from_pin(e: crate::saferoot::PinError, dir: &Path) -> anyhow::Error {
    match e {
        crate::saferoot::PinError::Io(e) => anyhow::Error::new(e).context(format!(
            "seeding the agent's isolated c8ctl config dir {}",
            dir.display()
        )),
    }
}

/// Seed `<pinned run dir>/c8ctl` relative to an already-pinned run-directory
/// handle: wipe any stale/planted `c8ctl`, recreate it 0700, and write each
/// seed file through `O_CREAT | O_EXCL` no-follow handles. Every step is
/// anchored on `root`'s fd, so nothing is resolved by path and a planted
/// symlink (or a swapped run dir) cannot redirect the create/write.
#[cfg(target_os = "linux")]
fn seed_agent_c8ctl_pinned(
    root: &crate::saferoot::DirHandle,
    profile: Option<&crate::profile::Profile>,
    plugins_src: Option<&Path>,
) -> std::result::Result<(), crate::saferoot::PinError> {
    use crate::saferoot::PinError;
    use std::ffi::OsStr;
    // Wipe any stale/planted `c8ctl` entry and recreate it 0700, relative to the
    // pinned run-dir handle — `prepare_child_dir` fails closed on a planted
    // symlink rather than following it. RETAIN the returned handle: it is
    // pinned to the exact inode just created and mode-restricted, so seeding
    // through it (instead of reopening `c8ctl` by name) leaves no window in
    // which a same-UID sibling can rename the prepared child aside and
    // substitute a different ordinary directory for the seed writes to land in.
    let c8 = root
        .prepare_child_dir(OsStr::new("c8ctl"), 0o700)
        .map_err(PinError::Io)?;
    if let Some(profile) = profile {
        // Write each seed file through the retained handle with
        // `O_CREAT | O_EXCL` no-follow, so a seed-file symlink planted in the
        // tiny window cannot redirect the write outside the run dir.
        for (name, bytes) in seed_c8ctl_files(profile).map_err(PinError::Io)? {
            c8.write_new_child_file(OsStr::new(name), bytes.as_bytes(), 0o600)
                .map_err(PinError::Io)?;
        }
    }
    // Issue #51: link the operator's plugins dir in as `<c8ctl>/plugins` so the
    // agent's `c8` resolves plugins from the operator's install while its
    // session/profile writes stay isolated. Created through the retained,
    // freshly-prepared handle: `symlinkat` is anchored on the pinned 0700 inode
    // and fails closed (`EEXIST`) on anything already at `plugins`, so a planted
    // entry cannot be followed. We do NOT write files THROUGH the link — only
    // the agent's own `c8` traverses it — so it deliberately escapes the
    // no-follow root; that is the whole point of #51.
    if let Some(src) = plugins_src {
        c8.symlink_child(OsStr::new("plugins"), src)
            .map_err(PinError::Io)?;
    }
    Ok(())
}

/// Path-based fallback (non-Linux; on Linux the pinned path handles pre-5.6
/// kernels internally): reject a symlinked leaf, create the dir, restrict it, then write
/// the seed files. This cannot fully close the TOCTOU window — hence the pinned
/// path above — but is the best available guarantee where `openat2` is
/// unavailable, and still fails closed on a symlinked `c8ctl` leaf.
///
/// Also rejects a symlinked **ancestor** below the trusted runs root (the run
/// dir itself): `reject_symlink(dir)` only inspects the final `c8ctl` leaf after
/// the OS has already resolved its ancestors, so a same-UID sibling that swaps
/// the prepared `run_dir` for a symlink to (e.g.) the parent of the operator's
/// real `c8ctl` config would have `dir` resolve onto that config — and the
/// `remove_dir_all(dir)` below would then delete/reseed it, the exact write this
/// quarantine exists to prevent. `run_dir` is the no-follow-prepared,
/// 0700-owned anchor; its parent (the runs root) and above — including macOS
/// platform links like `/var` — stay trusted, so we only reject links in the
/// operator-plantable tail beneath the runs root. Mirrors the
/// before-*and*-after-the-non-atomic-mutation re-check in
/// [`prepare_run_dir_path_based`].
#[cfg(any(not(target_os = "linux"), test))]
fn create_agent_c8ctl_dir_path_based(
    run_dir: &Path,
    dir: &Path,
    profile: Option<&crate::profile::Profile>,
    plugins_src: Option<&Path>,
) -> Result<()> {
    // The runs root (run_dir's parent) and above are trusted; validate the tail
    // beneath it so a swapped run-dir ancestor cannot redirect the wipe/create.
    let runs_root = run_dir.parent().unwrap_or(run_dir);
    reject_symlink(run_dir)?;
    reject_symlinked_ancestors_below(dir, runs_root)?;
    reject_symlink(dir)?;
    // Wipe any pre-existing `c8ctl` entry before (re)creating it, so a planted
    // child — e.g. a `session.json` symlink left inside an existing regular
    // directory — cannot survive into the agent. Without this the path-based
    // fallback accepts an existing dir and (when there is no profile to
    // overwrite its children) ships whatever was planted there, redirecting the
    // agent's `c8 use profile` back at the operator's session. This mirrors the
    // pinned path's `prepare_child_dir`, which also wipes-and-recreates.
    // `reject_symlink` above guarantees `dir` itself is a real leaf, so we
    // delete it in place rather than following a link out of the run dir;
    // `remove_dir_all` unlinks a nested symlink entry instead of following it.
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(dir).with_context(|| {
            format!("clearing a stale agent c8ctl config dir {}", dir.display())
        })?,
        Ok(_) => std::fs::remove_file(dir)
            .with_context(|| format!("clearing a stale agent c8ctl entry {}", dir.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(anyhow::Error::new(e)
                .context(format!("inspecting the agent c8ctl path {}", dir.display())))
        }
    }
    std::fs::create_dir_all(dir)
        .with_context(|| format!("creating the agent's c8ctl config dir {}", dir.display()))?;
    // Re-validate the whole tail after the non-atomic remove+create: a sibling
    // could have swapped the run dir (or the fresh leaf) for a symlink in the
    // window between the checks above and the create.
    reject_symlink(run_dir)?;
    reject_symlinked_ancestors_below(dir, runs_root)?;
    reject_symlink(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restricting {}", dir.display()))?;
    }
    if let Some(profile) = profile {
        seed_c8ctl_dir(dir, profile)?;
    }
    // Issue #51: link the operator's plugins dir in as `<c8ctl>/plugins` so the
    // agent's `c8` still resolves plugins while its session/profiles stay
    // isolated. `dir` was just reject-symlinked and freshly created/0700 above,
    // so creating the `plugins` entry here lands inside the real run-dir inode;
    // `symlink` fails closed if anything already occupies that name. The link
    // target deliberately escapes the run dir — only the agent's own `c8`
    // traverses it; we never write files through it.
    #[cfg(unix)]
    if let Some(src) = plugins_src {
        let link = dir.join("plugins");
        std::os::unix::fs::symlink(src, &link).with_context(|| {
            format!("linking the operator's plugins dir into {}", link.display())
        })?;
    }
    #[cfg(not(unix))]
    let _ = plugins_src;
    Ok(())
}

/// The two seed files' `(name, pretty-JSON-with-trailing-newline)` pairs for a
/// pinned profile: `session.json` (`activeProfile`) and `profiles.json` (the
/// single profile). `profile` must already be the non-secret identity
/// ([`crate::profile::Profile::connection_identity`]). Shared by the pinned and
/// path-based seeders so both write identical bytes.
fn seed_c8ctl_files(
    profile: &crate::profile::Profile,
) -> std::io::Result<[(&'static str, String); 2]> {
    let session = serde_json::json!({ "activeProfile": profile.name });
    let profiles = serde_json::json!({ "profiles": [profile] });
    let to_bytes = |v: &serde_json::Value| -> std::io::Result<String> {
        Ok(format!("{}\n", serde_json::to_string_pretty(v)?))
    };
    Ok([
        ("session.json", to_bytes(&session)?),
        ("profiles.json", to_bytes(&profiles)?),
    ])
}

/// Write the isolated c8ctl config dir's two seed files via plain path-based
/// I/O (the dir itself is created and restricted by the caller). The
/// path-based fallback's file writer; the Linux path uses pinned no-follow
/// handles instead. `profile` must already be the non-secret identity.
#[cfg(any(not(target_os = "linux"), test))]
pub(crate) fn seed_c8ctl_dir(dir: &Path, profile: &crate::profile::Profile) -> Result<()> {
    for (name, body) in seed_c8ctl_files(profile)? {
        let path = dir.join(name);
        // Create each seed EXCLUSIVELY (`create_new`): a plain `fs::write`
        // truncates whatever already sits at `path`, and `reject_symlink`
        // alone does not catch a HARD link, so a same-UID sibling that plants
        // `session.json` as a hard link to the operator's real session would
        // have that file overwritten by this seed. `O_CREAT | O_EXCL` fails
        // closed on any pre-existing symlink, hard link, or regular file —
        // matching the Linux pinned path's `write_new_child_file`. The dir was
        // just wiped-and-recreated by the caller, so the exclusive create
        // succeeds on the fresh, empty directory.
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::io::AsRawFd;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .with_context(|| format!("creating {}", path.display()))?;
            // `mode(0o600)` is filtered through the process umask, so a
            // restrictive owner-bit umask (e.g. 0o777) would leave the seed
            // `000` and the agent unable to read or update its own isolated
            // c8ctl session. Re-assert the exact mode with `fchmod` on the
            // open fd — immune to umask and re-resolving no path — mirroring
            // the Linux pinned path's `write_new_child_file`.
            if unsafe { libc::fchmod(f.as_raw_fd(), 0o600) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("chmod 0600 {}", path.display()));
            }
            f.write_all(body.as_bytes())
                .with_context(|| format!("writing {}", path.display()))?;
        }
        #[cfg(not(unix))]
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .with_context(|| format!("creating {}", path.display()))?;
            f.write_all(body.as_bytes())
                .with_context(|| format!("writing {}", path.display()))?;
        }
    }
    Ok(())
}

fn truncate(s: &str, max: usize) -> String {
    // Hard cut, no ellipsis — the Node plugin's `.slice(0, 2000)`. JavaScript
    // strings are UTF-16, so the cap counts code units, not scalar values; an
    // astral character (an emoji) is a surrogate pair and costs two. Delegate
    // to the shared UTF-16 cut so this mirrors Node exactly.
    crate::acp::truncate_utf16(s, max)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_precedence_and_predicates() {
        // `Running` is the only non-shutdown state; every other reason stops the
        // slot taking new work.
        assert!(!Shutdown::Running.is_shutdown());
        assert!(Shutdown::Drain.is_shutdown());
        assert!(Shutdown::Cancel.is_shutdown());
        assert!(Shutdown::Fatal.is_shutdown());

        // Only `Cancel`/`Fatal` abort the in-flight job; a graceful `Drain` lets
        // it finish — the whole point of the enum (nanobpm/nano-supervisor#8).
        assert!(!Shutdown::Running.aborts_inflight());
        assert!(!Shutdown::Drain.aborts_inflight());
        assert!(Shutdown::Cancel.aborts_inflight());
        assert!(Shutdown::Fatal.aborts_inflight());
    }

    #[test]
    fn request_shutdown_never_downgrades_a_higher_reason() {
        let (tx, _rx) = watch::channel(Shutdown::Running);

        // Running -> Drain advances.
        assert!(request_shutdown(&tx, Shutdown::Drain));
        assert_eq!(*tx.borrow(), Shutdown::Drain);
        // Drain -> Drain is a no-op (no spurious change).
        assert!(!request_shutdown(&tx, Shutdown::Drain));
        // Drain -> Cancel escalates (force after a graceful stop).
        assert!(request_shutdown(&tx, Shutdown::Cancel));
        assert_eq!(*tx.borrow(), Shutdown::Cancel);
        // Cancel -> Drain must NOT downgrade.
        assert!(!request_shutdown(&tx, Shutdown::Drain));
        assert_eq!(*tx.borrow(), Shutdown::Cancel);
        // Anything -> Fatal always wins.
        assert!(request_shutdown(&tx, Shutdown::Fatal));
        assert_eq!(*tx.borrow(), Shutdown::Fatal);
        // Fatal is never downgraded, even by a later cancel — a slot's fatal
        // flip must not be masked into a clean exit by a concurrent stop.
        assert!(!request_shutdown(&tx, Shutdown::Cancel));
        assert_eq!(*tx.borrow(), Shutdown::Fatal);
    }

    #[test]
    fn process_rand_token_is_stable_hex_and_feeds_the_suffix() {
        // Regression for the cross-worker fallback-branch collision class: the
        // token must be stable within a process (so a retry inside ONE process
        // is driven by the sequence/time, not a re-roll) yet high-entropy hex so
        // SEPARATE workers sharing a PID + clock tick + seq=0 still mint
        // distinct suffixes.
        let a = process_rand_token();
        let b = process_rand_token();
        assert_eq!(a, b, "token must be cached for the life of the process");
        assert_eq!(a.len(), 16, "8 random bytes rendered as hex");
        assert!(
            a.bytes().all(|c| c.is_ascii_hexdigit()),
            "token must be ref-safe hex, got {a:?}"
        );
    }

    fn hire() -> Hire {
        Hire {
            name: "coder".into(),
            rank: "senior".into(),
            command: "true".into(),
            args: vec![],
            model: "m".into(),
            capabilities: vec!["pr-review".into()],
            protocol: Protocol::Pipe,
            sandbox: "none".into(),
            env: Default::default(),
        }
    }

    fn cfg() -> SlotConfig {
        SlotConfig {
            hire: hire(),
            worker_name: "host-nanod-coder-0".into(),
            job_types: vec!["senior".into(), "senior:pr-review".into()],
            recovery_window: Duration::from_secs(300),
            idle_timeout: Duration::from_secs(300),
            poll_timeout: Duration::from_secs(30),
            clone_timeout: Duration::from_secs(120),
            runs_dir: std::env::temp_dir(),
            with_lease: true,
            require_lease: true,
            max_jobs: None,
            propagate_job_panic: false,
            keep_runs: false,
            connection: crate::pin::ConnectionPin {
                profile: Some("merlin".into()),
                base_url: Some("http://merlin:8080".into()),
                rest: Default::default(),
            },
            connection_profile: Some(crate::profile::Profile {
                name: "merlin".into(),
                base_url: Some("http://merlin:8080".into()),
                ..Default::default()
            }),
            hub: None,
            protocol_override: None,
        }
    }

    // Finding (round 6): the `NANO_AGENTIC_PROTOCOL` override is resolved in ONE
    // place, so `run_agent`'s dispatch and the result-nudge caller never disagree
    // about the effective protocol. A recognised override flips the hire protocol
    // both ways; an unrecognised one is ignored. Finding (round 16): the override
    // is a work-time harness selector resolved INDEPENDENTLY of the hub client,
    // so it applies even when no hub is configured (`hub: None`).
    #[tokio::test]
    async fn effective_protocol_honours_the_override() {
        // No override: the hire's configured protocol stands.
        let mut c = cfg();
        c.hire.protocol = Protocol::Pipe;
        assert_eq!(effective_protocol(&c), Protocol::Pipe);
        c.hire.protocol = Protocol::Acp;
        assert_eq!(effective_protocol(&c), Protocol::Acp);

        // Override pipe -> acp (flips a Pipe hire) — with NO hub configured,
        // proving the override is independent of the hub connection.
        let mut c = cfg();
        c.hire.protocol = Protocol::Pipe;
        c.hub = None;
        c.protocol_override = Some("acp".into());
        assert_eq!(effective_protocol(&c), Protocol::Acp);

        // Override acp -> pipe (flips an Acp hire), still hub-less.
        let mut c = cfg();
        c.hire.protocol = Protocol::Acp;
        c.hub = None;
        c.protocol_override = Some("pipe".into());
        assert_eq!(effective_protocol(&c), Protocol::Pipe);

        // Unrecognised / empty override is ignored: the hire protocol stands.
        let mut c = cfg();
        c.hire.protocol = Protocol::Acp;
        c.protocol_override = Some("garbage".into());
        assert_eq!(effective_protocol(&c), Protocol::Acp);
        c.protocol_override = Some(String::new());
        assert_eq!(effective_protocol(&c), Protocol::Acp);
    }

    // Finding (round 18): a hub session is opened/CLAIMed ONLY for ACP jobs. A
    // `Protocol::Pipe` job attaches no transcript or steer in `run_agent`, so
    // CLAIMing it would make a default pipe job appear owned on the hub with no
    // relay flowing — the pipe/PTY relay adapter is deferred scope (#10). The
    // gate keys on the EFFECTIVE protocol, so a `pipe → acp` override opens a
    // session and an `acp → pipe` override does not.
    #[tokio::test]
    async fn hub_session_is_opened_only_for_acp_jobs() {
        fn hub() -> std::sync::Arc<crate::hub::HubClient> {
            let hub_cfg = crate::hub::HubConfig {
                url: "ws://127.0.0.1:1/agentic".into(),
                token: Some("t".into()),
                secret: None,
                credential: None,
                permission: Some("yolo".into()),
                terminal: false,
                attribution: Some("nano".into()),
                buffer_capacity: 8,
                buffer_byte_budget: 0,
            };
            crate::hub::HubClient::spawn(hub_cfg, &[])
        }

        // No hub → never, regardless of protocol.
        let mut c = cfg();
        c.hub = None;
        c.hire.protocol = Protocol::Acp;
        assert!(!should_register_hub_session(&c), "no hub, no session");

        // Hub + Pipe hire → gated OFF (nothing to relay yet).
        let mut c = cfg();
        c.hub = Some(hub());
        c.hire.protocol = Protocol::Pipe;
        assert!(
            !should_register_hub_session(&c),
            "pipe job must not CLAIM a hub session"
        );

        // Hub + ACP hire → ON.
        let mut c = cfg();
        c.hub = Some(hub());
        c.hire.protocol = Protocol::Acp;
        assert!(
            should_register_hub_session(&c),
            "acp job opens a hub session"
        );

        // Override wins: pipe hire forced to acp → ON.
        let mut c = cfg();
        c.hub = Some(hub());
        c.hire.protocol = Protocol::Pipe;
        c.protocol_override = Some("acp".into());
        assert!(
            should_register_hub_session(&c),
            "pipe→acp override opens a session"
        );

        // Override wins the other way: acp hire forced to pipe → OFF.
        let mut c = cfg();
        c.hub = Some(hub());
        c.hire.protocol = Protocol::Acp;
        c.protocol_override = Some("pipe".into());
        assert!(
            !should_register_hub_session(&c),
            "acp→pipe override suppresses the session"
        );
    }

    /// A hermetic, unique `result.json` path for a `build_agent_env` test.
    /// `build_agent_env` now creates `<run dir>/c8ctl` and fails closed, so the
    /// tests must give it a private run dir rather than a shared `/tmp/r.json`
    /// (which would race sibling tests on one `/tmp/c8ctl`). Returns a
    /// `(run_dir, result_file)` guard the test drops/cleans itself.
    fn tmp_run(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nano-slot-env-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn agent_env_has_reserved_and_off_switch() {
        let job = ActivatedJobResult {
            r#type: "senior:pr-review".into(),
            ..Default::default()
        };
        let run = tmp_run("reserved");
        let rf = run.join("result.json");
        let env = build_agent_env(&cfg(), "42", &job, &rf, &run, None).unwrap();
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("NANO_AGENTIC"), Some("off"));
        assert_eq!(get("NANO_JOB_KEY"), Some("42"));
        assert_eq!(
            get("AGENT_RESULT_FILE"),
            Some(rf.to_string_lossy().as_ref())
        );
        assert_eq!(get("AGENT_JOB_TYPE"), Some("senior:pr-review"));
        assert_eq!(get("AGENT_PROFILE"), Some("coder"));
        let _ = std::fs::remove_dir_all(&run);
    }

    #[test]
    fn agent_env_marks_the_agent_run() {
        // #40: every agent is told which run it belongs to so a supervisor/worker
        // it tries to start can refuse to daemonise and a host sweep can find its
        // descendants by cwd.
        let job = ActivatedJobResult::default();
        let run = tmp_run("agent-run");
        let rf = run.join("result.json");
        let env = build_agent_env(&cfg(), "42", &job, &rf, &run, None).unwrap();
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("NANO_AGENT_RUN"), Some("42"));
        assert_eq!(
            get("NANO_AGENT_RUN_DIR"),
            Some(run.to_string_lossy().as_ref())
        );
        let _ = std::fs::remove_dir_all(&run);
    }

    #[test]
    fn agent_env_sets_headless_editor_noops() {
        let job = ActivatedJobResult {
            r#type: "senior:pr-review".into(),
            ..Default::default()
        };
        let run = tmp_run("editor");
        let rf = run.join("result.json");
        let env = build_agent_env(&cfg(), "42", &job, &rf, &run, None).unwrap();
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        // #283: every editor git might spawn points at the `:` no-op so a headless
        // agent's `git commit`/`rebase -i` can never block on an interactive editor.
        for k in ["GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "EDITOR", "VISUAL"] {
            assert_eq!(get(k), Some(":"), "{k} must default to the git no-op");
        }
        let _ = std::fs::remove_dir_all(&run);
    }

    #[test]
    fn hire_env_overrides_editor_noops_but_not_reserved() {
        let mut h = hire();
        h.env.insert("EDITOR".into(), "vim".into());
        h.env.insert("NANO_AGENTIC".into(), "on".into());
        let mut c = cfg();
        c.hire = h;
        let job = ActivatedJobResult {
            r#type: "t".into(),
            ..Default::default()
        };
        let run = tmp_run("override");
        let rf = run.join("result.json");
        let env = build_agent_env(&c, "1", &job, &rf, &run, None).unwrap();
        // `.envs()` is last-wins, so the LAST entry for a key is the effective value.
        let last = |k: &str| {
            env.iter()
                .rev()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.as_str())
        };
        // An explicit hire override of an editor var wins over the no-op default…
        assert_eq!(last("EDITOR"), Some("vim"));
        // …but the editor vars the hire did NOT set keep their no-op default…
        assert_eq!(last("GIT_EDITOR"), Some(":"));
        // …and a reserved var the hire tried to shadow is still forced off.
        assert_eq!(last("NANO_AGENTIC"), Some("off"));
        let _ = std::fs::remove_dir_all(&run);
    }

    #[test]
    fn sensitive_daemon_env_covers_engine_secrets() {
        // The daemon's engine-connection secrets must be in the strip list so a
        // launched agent never inherits them. `build_agent_env` never emits them
        // either (it only adds reserved + hire vars), so the leak can only come
        // from the inherited environment — which the launch sites strip via this
        // list.
        for k in [
            "CAMUNDA_CLIENT_SECRET",
            "ZEEBE_CLIENT_SECRET",
            "CAMUNDA_BASIC_AUTH_PASSWORD",
            // The SDK also accepts the `ZEEBE_*` aliases as an ambient
            // connection source, so basic-auth credentials supplied that way
            // must be stripped too.
            "ZEEBE_BASIC_AUTH_USERNAME",
            "ZEEBE_BASIC_AUTH_PASSWORD",
            // A `*_REST_ADDRESS` connection URL can embed HTTP(S) userinfo
            // (`https://user:secret@host`), so the address itself carries an
            // engine credential and must be stripped from the agent env too.
            "CAMUNDA_REST_ADDRESS",
            "ZEEBE_REST_ADDRESS",
            // `NANO_AGENTIC=off` disables the channel but does not stop a host
            // agent reading an inherited agentic credential, so these must be
            // stripped too.
            "NANO_AGENTIC_TOKEN",
            "NANO_AGENTIC_SECRET",
            "NANO_AGENTIC_CREDENTIAL",
        ] {
            assert!(
                SENSITIVE_DAEMON_ENV.contains(&k),
                "{k} missing from SENSITIVE_DAEMON_ENV"
            );
        }
        let job = ActivatedJobResult::default();
        let run = tmp_run("secrets");
        let env = build_agent_env(&cfg(), "1", &job, &run.join("result.json"), &run, None).unwrap();
        for (k, _) in &env {
            assert!(
                !SENSITIVE_DAEMON_ENV.contains(&k.as_str()),
                "build_agent_env must never emit daemon secret {k}"
            );
        }
        let _ = std::fs::remove_dir_all(&run);
    }

    #[test]
    fn hire_env_cannot_shadow_reserved() {
        let mut c = cfg();
        c.hire.env.insert("NANO_AGENTIC".into(), "on".into());
        let job = ActivatedJobResult::default();
        let run = tmp_run("shadow");
        let env = build_agent_env(&c, "1", &job, &run.join("result.json"), &run, None).unwrap();
        // The reserved value is pushed AFTER the hire env, so it wins for any
        // consumer that reads the last occurrence (as a child process does).
        let last = env
            .iter()
            .rfind(|(k, _)| k == "NANO_AGENTIC")
            .map(|(_, v)| v.as_str());
        assert_eq!(last, Some("off"));
        let _ = std::fs::remove_dir_all(&run);
    }

    /// Issue #41, the env-only gap: a worker pinned to the `CAMUNDA_*`
    /// environment (no c8ctl profile) must STILL hand every agent an isolated
    /// per-run `C8CTL_DATA_DIR`. It is also SEEDED with a synthetic profile
    /// built from the pinned `base_url`: the ACP/pipe launchers strip
    /// `CAMUNDA_REST_ADDRESS`/`ZEEBE_REST_ADDRESS`, so without a seeded profile
    /// the agent's own `c8` would see no engine at all — contradicting the pin's
    /// promise to show the agent exactly the pinned engine.
    #[test]
    fn env_only_pin_seeds_a_synthetic_profile_for_the_agent() {
        let mut c = cfg();
        c.connection = crate::pin::ConnectionPin {
            profile: None,
            base_url: Some("http://env-engine:8080".into()),
            rest: Default::default(),
        };
        c.connection_profile = None;
        let run =
            std::env::temp_dir().join(format!("nano-slot-test-envpin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&run);
        std::fs::create_dir_all(&run).unwrap();
        let rf = run.join("result.json");
        let job = ActivatedJobResult::default();
        let env = build_agent_env(&c, "1", &job, &rf, &run, None).unwrap();
        let dir = env
            .iter()
            .find(|(k, _)| k == "C8CTL_DATA_DIR")
            .map(|(_, v)| v.clone())
            .expect("an env-only pin must still export C8CTL_DATA_DIR");
        assert_eq!(dir, run.join("c8ctl").to_string_lossy());
        let dir = std::path::Path::new(&dir);
        // The dir exists and is owner-only.
        let meta = std::fs::metadata(dir).expect("the isolated dir was created");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        }
        // session.json points at the synthetic pinned profile, and
        // profiles.json carries exactly that engine's address.
        let session: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("session.json")).unwrap())
                .unwrap();
        assert_eq!(session["activeProfile"], serde_json::json!("pinned"));
        let profiles: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("profiles.json")).unwrap())
                .unwrap();
        assert_eq!(profiles["profiles"][0]["name"], serde_json::json!("pinned"));
        assert_eq!(
            profiles["profiles"][0]["baseUrl"],
            serde_json::json!("http://env-engine:8080")
        );
        let _ = std::fs::remove_dir_all(&run);
    }

    /// Issue #41, env-only base_url credential leak: an operator may embed
    /// HTTP(S) userinfo in `CAMUNDA_REST_ADDRESS`. The synthesized seed profile
    /// is a non-secret identity, so that userinfo must be stripped before it
    /// lands in the agent-readable `profiles.json`.
    #[test]
    fn env_only_pin_strips_base_url_userinfo_from_the_seed() {
        let mut c = cfg();
        // Build the userinfo at runtime so no credential-like literal is stored
        // in source.
        let url = format!("http://{}:{}@env-engine:8080", "user", "SECRET");
        c.connection = crate::pin::ConnectionPin {
            profile: None,
            base_url: Some(url),
            rest: Default::default(),
        };
        c.connection_profile = None;
        let run = std::env::temp_dir().join(format!(
            "nano-slot-test-envpin-redact-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&run);
        std::fs::create_dir_all(&run).unwrap();
        let rf = run.join("result.json");
        let job = ActivatedJobResult::default();
        let env = build_agent_env(&c, "1", &job, &rf, &run, None).unwrap();
        let dir = env
            .iter()
            .find(|(k, _)| k == "C8CTL_DATA_DIR")
            .map(|(_, v)| v.clone())
            .expect("an env-only pin must still export C8CTL_DATA_DIR");
        let raw =
            std::fs::read_to_string(std::path::Path::new(&dir).join("profiles.json")).unwrap();
        assert!(
            !raw.contains("SECRET") && !raw.contains("user@"),
            "seeded env-only profiles.json leaked base_url userinfo: {raw}"
        );
        assert!(
            raw.contains("http://env-engine:8080"),
            "seeded env-only profiles.json must keep the engine location: {raw}"
        );
        let _ = std::fs::remove_dir_all(&run);
    }

    /// Issue #41, the planted-session symlink class: the path-based fallback
    /// (non-Linux; on Linux the pinned path handles pre-5.6 kernels internally)
    /// must WIPE an existing `c8ctl` leaf before
    /// recreating it, so a child planted in a pre-existing regular directory
    /// cannot survive into the agent — even when there is no profile to
    /// overwrite it. Without the wipe a planted `session.json` would redirect
    /// the agent's `c8 use profile` back at the operator's session.
    #[test]
    fn path_based_seed_wipes_a_planted_leaf_even_without_a_profile() {
        let run = std::env::temp_dir().join(format!("nano-slot-test-wipe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&run);
        let dir = run.join("c8ctl");
        std::fs::create_dir_all(&dir).unwrap();
        // A stale/planted child from a previous (or hostile) occupant.
        std::fs::write(dir.join("session.json"), "{\"activeProfile\":\"operator\"}").unwrap();
        // No profile: the fallback must still clear the directory.
        create_agent_c8ctl_dir_path_based(&run, &dir, None, None).unwrap();
        assert!(
            !dir.join("session.json").exists(),
            "the path-based fallback must wipe a planted session.json even with no profile"
        );
        assert!(dir.is_dir(), "the c8ctl dir must be recreated");
        let _ = std::fs::remove_dir_all(&run);
    }

    /// Issue #51: the path-based fallback links the operator's plugins dir into
    /// the isolated `c8ctl` dir as `plugins`, so the agent's `c8` still resolves
    /// plugins from the operator's install even though the data root is
    /// relocated for session/profile isolation. The link must point at the
    /// source and resolve to it, while the seeded `session.json`/`profiles.json`
    /// stay REAL files inside the run dir (never links), so `c8 use profile`
    /// writes remain quarantined.
    #[cfg(unix)]
    #[test]
    fn path_based_seed_links_the_operator_plugins_dir() {
        let base =
            std::env::temp_dir().join(format!("nano-slot-test-plugins-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        // The operator's real plugins dir, with a sentinel plugin inside.
        let plugins_src = base.join("default-c8ctl").join("plugins");
        std::fs::create_dir_all(plugins_src.join("nano")).unwrap();
        std::fs::write(plugins_src.join("nano").join("marker"), "PLUGIN").unwrap();
        let run = base.join("run");
        std::fs::create_dir_all(&run).unwrap();
        let dir = run.join("c8ctl");
        let profile = crate::profile::Profile {
            name: "merlin".into(),
            base_url: Some("http://engine:8080".into()),
            ..Default::default()
        };
        create_agent_c8ctl_dir_path_based(&run, &dir, Some(&profile), Some(&plugins_src)).unwrap();

        // `plugins` is a symlink resolving to the operator's plugins dir.
        let link = dir.join("plugins");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "plugins must be a symlink"
        );
        assert_eq!(
            std::fs::read_to_string(link.join("nano").join("marker")).unwrap(),
            "PLUGIN",
            "the plugins link must resolve to the operator's install"
        );
        // Session/profile files stay REAL files, not links — writes to them
        // must never escape the run dir.
        for name in ["session.json", "profiles.json"] {
            assert!(
                std::fs::symlink_metadata(dir.join(name))
                    .unwrap()
                    .file_type()
                    .is_file(),
                "{name} must be a real file, never a link"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Issue #51: with no plugins source (the operator has none to share), the
    /// seed must simply omit the link — never create a dangling `plugins`
    /// entry.
    #[cfg(unix)]
    #[test]
    fn path_based_seed_omits_plugins_link_when_source_absent() {
        let run =
            std::env::temp_dir().join(format!("nano-slot-test-noplugins-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&run);
        let dir = run.join("c8ctl");
        create_agent_c8ctl_dir_path_based(&run, &dir, None, None).unwrap();
        assert!(
            !dir.join("plugins").exists()
                && std::fs::symlink_metadata(dir.join("plugins")).is_err(),
            "no plugins entry must be created when there is no source to share"
        );
        let _ = std::fs::remove_dir_all(&run);
    }

    /// Issue #41, swapped-ancestor defence (review 5422432257): the path-based
    /// fallback's `reject_symlink(dir)` inspects only the final `c8ctl` leaf —
    /// *after* the OS has resolved its ancestors. A same-UID sibling that swaps
    /// the prepared run dir for a symlink to the parent of the operator's real
    /// `c8ctl` config makes `dir` resolve onto that config, and the fallback's
    /// `remove_dir_all(dir)` would then delete it — the exact write this
    /// quarantine prevents. The ancestor check anchored at the trusted runs root
    /// must FAIL CLOSED on the symlinked run dir and leave the operator's config
    /// untouched.
    #[cfg(unix)]
    #[test]
    fn path_based_seed_fails_closed_on_a_symlinked_run_dir_ancestor() {
        let base =
            std::env::temp_dir().join(format!("nano-slot-test-ancestor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let runs_root = base.join("runs");
        std::fs::create_dir_all(&runs_root).unwrap();
        // The operator's real c8ctl config, with a sentinel the seed must not
        // delete. `operator` stands in for the parent the attacker links at.
        let operator = base.join("operator");
        let operator_c8ctl = operator.join("c8ctl");
        std::fs::create_dir_all(&operator_c8ctl).unwrap();
        std::fs::write(operator_c8ctl.join("session.json"), "OPERATOR").unwrap();
        // Attacker swaps the prepared run dir for a symlink to `operator`, so
        // `run_dir/c8ctl` resolves onto the operator's real config dir.
        let run_dir = runs_root.join("job-1");
        std::os::unix::fs::symlink(&operator, &run_dir).unwrap();
        let dir = run_dir.join("c8ctl");
        let err = create_agent_c8ctl_dir_path_based(&run_dir, &dir, None, None)
            .expect_err("a symlinked run-dir ancestor must be refused, not followed");
        assert!(
            err.to_string().contains("symlink"),
            "expected a symlink rejection, got: {err:#}"
        );
        assert_eq!(
            std::fs::read_to_string(operator_c8ctl.join("session.json")).unwrap(),
            "OPERATOR",
            "the operator's real c8ctl config must never be deleted/reseeded"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Issue #46 (review 5428450727), the "prepare-then-reopen" class: the
    /// pinned seeder must write the seed files through the VERY `DirHandle`
    /// `prepare_child_dir` returned — the capability pinned to the freshly
    /// created 0700 `c8ctl` inode — not reopen `c8ctl` by name afterwards. A
    /// same-UID sibling can rename the prepared child aside and substitute a
    /// different ordinary directory in between; a by-name reopen would accept
    /// the substitute and seed IT. This test performs exactly that swap after
    /// preparation and asserts the seed still lands in the prepared inode.
    #[cfg(target_os = "linux")]
    #[test]
    fn pinned_seed_survives_a_child_substituted_after_prepare() {
        use crate::saferoot::DirHandle;
        use std::ffi::OsStr;
        let base =
            std::env::temp_dir().join(format!("nano-slot-test-prep-swap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let run_dir = base.join("run");
        std::fs::create_dir_all(&run_dir).unwrap();
        let root = DirHandle::open_root_nofollow(&run_dir, false).expect("pin the run dir");
        let profile = crate::profile::Profile {
            name: "merlin".into(),
            base_url: Some("http://engine:8080".into()),
            ..Default::default()
        };

        // Recreate the production sequence with the attacker's rename injected
        // between the prepare and the seed: prepare the child, then rename it
        // aside and substitute a DIFFERENT ordinary directory at the `c8ctl`
        // path (no symlink, so a no-follow reopen by name would accept the
        // substitute). Renaming a directory away does NOT invalidate an open
        // handle to it, so seeding through the RETAINED handle must still land
        // in the prepared inode — not in the substitute at the path.
        let prepared = root
            .prepare_child_dir(OsStr::new("c8ctl"), 0o700)
            .expect("prepare the c8ctl child");
        std::fs::rename(run_dir.join("c8ctl"), run_dir.join("c8ctl.attacker-moved")).unwrap();
        std::fs::create_dir_all(run_dir.join("c8ctl")).unwrap();
        std::fs::write(run_dir.join("c8ctl").join("marker"), "SUBSTITUTE").unwrap();
        for (name, bytes) in seed_c8ctl_files(&profile).expect("seed files") {
            prepared
                .write_new_child_file(OsStr::new(name), bytes.as_bytes(), 0o600)
                .expect("seed through the retained handle");
        }
        drop(prepared);

        // The substitute directory (now at the `c8ctl` path) must NOT carry the
        // seed — a by-name reopen would have written into it.
        assert!(
            !run_dir.join("c8ctl").join("session.json").exists(),
            "a substituted child must never receive the seed"
        );
        assert_eq!(
            std::fs::read_to_string(run_dir.join("c8ctl").join("marker")).unwrap(),
            "SUBSTITUTE",
            "the substitute directory is what sits at the c8ctl path now"
        );
        // The seed landed in the PREPARED inode (renamed aside by the
        // "attacker"), proving the write went through the retained capability.
        assert!(
            run_dir
                .join("c8ctl.attacker-moved")
                .join("session.json")
                .is_file(),
            "the seed must land in the prepared inode, wherever the path now points"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Issue #46 (review 5423119368), the "reopen retained run dir by path"
    /// class: the Linux pinned seeder must write *relative to the retained
    /// run-directory capability* (`PreparedRun`'s pinned fd), never by
    /// re-resolving `run_dir` by name. A same-UID sibling can swap the run-dir
    /// path for a DIFFERENT ordinary directory (not a symlink, so a no-follow
    /// path reopen would accept it) between preparation and seeding; threading
    /// the handle makes the swap irrelevant — the seed lands in the exact inode
    /// preparation secured, not the swapped path.
    #[cfg(target_os = "linux")]
    #[test]
    fn pinned_seed_writes_through_the_retained_handle_not_the_path() {
        use crate::safecwd::CwdHandle;
        let base =
            std::env::temp_dir().join(format!("nano-slot-test-pinhandle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        // The real, prepared run dir — pinned by inode, as `execute` retains it.
        let real = base.join("real-run");
        std::fs::create_dir_all(&real).unwrap();
        let handle = CwdHandle::open(&real).expect("pin the real run dir by inode");
        // The attacker-controlled path the seeder is *told* to use: a different
        // ordinary directory (no symlink, so a path reopen's no-follow check
        // would pass and seed the wrong inode).
        let swapped = base.join("swapped-run");
        std::fs::create_dir_all(&swapped).unwrap();
        let profile = crate::profile::Profile {
            name: "merlin".into(),
            base_url: Some("http://engine:8080".into()),
            ..Default::default()
        };
        let dir = create_agent_c8ctl_dir(&swapped, Some(&profile), None, Some(&handle))
            .expect("seed through the pinned handle");
        // The seed landed in the PINNED inode, not the swapped path.
        assert!(
            real.join("c8ctl").join("session.json").is_file(),
            "seed must be written relative to the retained run-dir handle"
        );
        assert!(
            !swapped.join("c8ctl").exists(),
            "seed must NOT be written to the swapped run-dir path"
        );
        assert_eq!(dir, swapped.join("c8ctl"));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Issue #51 (Linux pinned path): the pinned seeder links the operator's
    /// plugins dir in as `<c8ctl>/plugins` through the retained no-follow
    /// handle, so the agent's `c8` resolves plugins from the operator's install
    /// while its session/profiles stay isolated.
    #[cfg(target_os = "linux")]
    #[test]
    fn pinned_seed_links_the_operator_plugins_dir() {
        use crate::saferoot::DirHandle;
        let base =
            std::env::temp_dir().join(format!("nano-slot-test-pinplug-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let plugins_src = base.join("default-c8ctl").join("plugins");
        std::fs::create_dir_all(plugins_src.join("nano")).unwrap();
        std::fs::write(plugins_src.join("nano").join("marker"), "PLUGIN").unwrap();
        let run_dir = base.join("run");
        std::fs::create_dir_all(&run_dir).unwrap();
        let root = DirHandle::open_root_nofollow(&run_dir, false).expect("pin the run dir");
        let profile = crate::profile::Profile {
            name: "merlin".into(),
            base_url: Some("http://engine:8080".into()),
            ..Default::default()
        };
        seed_agent_c8ctl_pinned(&root, Some(&profile), Some(&plugins_src))
            .expect("seed with a plugins link");
        let link = run_dir.join("c8ctl").join("plugins");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "plugins must be a symlink"
        );
        assert_eq!(
            std::fs::read_to_string(link.join("nano").join("marker")).unwrap(),
            "PLUGIN",
            "the plugins link must resolve to the operator's install"
        );
        // A second seed over the same pinned dir re-prepares (wipes) it, so the
        // link is recreated cleanly rather than failing closed on a stale entry.
        seed_agent_c8ctl_pinned(&root, Some(&profile), Some(&plugins_src))
            .expect("re-seeding wipes and recreates the plugins link");
        let _ = std::fs::remove_dir_all(&base);
    }
    /// EXCLUSIVELY (`O_CREAT | O_EXCL`), so a same-UID sibling who plants a
    /// hard link (or any regular file) at the seed path — a case `reject_symlink`
    /// does NOT catch — cannot have the operator's real file silently
    /// overwritten. The seed must FAIL CLOSED, leaving the planted content
    /// untouched.
    #[test]
    fn seed_c8ctl_dir_fails_closed_on_a_preexisting_seed_file() {
        let dir = std::env::temp_dir().join(format!("nano-slot-test-excl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // A planted file (stand-in for a hard link to the operator's session).
        std::fs::write(dir.join("session.json"), "PLANTED").unwrap();
        let profile = crate::profile::Profile {
            name: "merlin".into(),
            base_url: Some("http://engine:8080".into()),
            ..Default::default()
        };
        seed_c8ctl_dir(&dir, &profile)
            .expect_err("an exclusive create must fail closed on a pre-existing seed file");
        assert_eq!(
            std::fs::read_to_string(dir.join("session.json")).unwrap(),
            "PLANTED",
            "the planted file must never be overwritten by the seed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #41, umask defence: `seed_c8ctl_dir`'s `mode(0o600)` is filtered
    /// through the process umask, so under a restrictive owner-bit umask (e.g.
    /// 0o777) the seeds would come out `000` and the agent could not read or
    /// update its own isolated c8ctl session. The `fchmod` on the open fd must
    /// re-assert the exact `0o600` regardless of the inherited umask.
    ///
    /// The umask is **process-global**, so tightening it in-process would race
    /// with parallel tests that create files. Run the seed in a child process
    /// (a re-invocation of this test binary, gated by an env var) so the parent
    /// process's umask — and every sibling test — is never touched.
    #[cfg(unix)]
    #[test]
    fn seed_c8ctl_dir_files_are_0600_even_under_a_restrictive_umask() {
        use std::os::unix::fs::PermissionsExt;
        const CHILD_ENV: &str = "NANO_SLOT_UMASK_SEED_CHILD";
        if std::env::var_os(CHILD_ENV).is_some() {
            // Child: running alone in its own process, so a restrictive umask is
            // safe here. Seed under 0o777 and exit 0 only if both files are 0600.
            let dir = std::env::temp_dir()
                .join(format!("nano-slot-test-umask-child-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let profile = crate::profile::Profile {
                name: "merlin".into(),
                base_url: Some("http://engine:8080".into()),
                ..Default::default()
            };
            unsafe { libc::umask(0o777) };
            seed_c8ctl_dir(&dir, &profile).expect("seeding must succeed under a restrictive umask");
            for name in ["session.json", "profiles.json"] {
                let mode = std::fs::metadata(dir.join(name))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600, "{name} must be exactly 0600, got {mode:o}");
            }
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        // Parent: re-run THIS test in a child process with the guard set, so the
        // child's umask change cannot leak into the parent's parallel tests.
        // `--exact` needs the full module path, or the child matches 0 tests and
        // exits 0 without ever running the seed (a vacuous pass).
        let exe = std::env::current_exe().expect("current test binary");
        let status = std::process::Command::new(exe)
            .arg("slot::tests::seed_c8ctl_dir_files_are_0600_even_under_a_restrictive_umask")
            .arg("--exact")
            .arg("--nocapture")
            .env(CHILD_ENV, "1")
            .status()
            .expect("spawn umask-seed child");
        assert!(status.success(), "the umask-seed child process must pass");
    }

    /// The profiled counterpart: a pinned profile seeds the isolated dir with
    /// exactly that profile, so the agent's own `c8` sees the job's engine.
    #[test]
    fn profiled_pin_seeds_the_agents_c8ctl_dir() {
        let run =
            std::env::temp_dir().join(format!("nano-slot-test-profpin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&run);
        std::fs::create_dir_all(&run).unwrap();
        let rf = run.join("result.json");
        let job = ActivatedJobResult::default();
        let env = build_agent_env(&cfg(), "1", &job, &rf, &run, None).unwrap();
        let dir = env
            .iter()
            .find(|(k, _)| k == "C8CTL_DATA_DIR")
            .map(|(_, v)| v.clone())
            .expect("a profiled pin exports C8CTL_DATA_DIR");
        let session: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(std::path::Path::new(&dir).join("session.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(session["activeProfile"], serde_json::json!("merlin"));
        let _ = std::fs::remove_dir_all(&run);
    }

    /// Issue #41 (review round 10): a named profile may OMIT `baseUrl`, in which
    /// case the worker resolved (and fingerprinted) the engine from the ambient
    /// `CAMUNDA_*`/`ZEEBE_*` env. The `connection_identity` arm would otherwise
    /// seed the agent a profile with NO engine, so its `c8` could not reach the
    /// engine the worker is pinned to. The seed must backfill the pinned
    /// connection URL (redacted) so the agent targets the SAME engine.
    #[test]
    fn profile_without_base_url_seeds_the_pinned_connection_url() {
        let mut c = cfg();
        // The pin's profile object carries no baseUrl…
        c.connection_profile = Some(crate::profile::Profile {
            name: "merlin".into(),
            base_url: None,
            ..Default::default()
        });
        // …but the worker fingerprinted this engine from the env.
        c.connection = crate::pin::ConnectionPin {
            profile: Some("merlin".into()),
            base_url: Some("http://env-engine:8080".into()),
            rest: Default::default(),
        };
        let run =
            std::env::temp_dir().join(format!("nano-slot-test-nobaseurl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&run);
        std::fs::create_dir_all(&run).unwrap();
        let rf = run.join("result.json");
        let job = ActivatedJobResult::default();
        let env = build_agent_env(&c, "1", &job, &rf, &run, None).unwrap();
        let dir = env
            .iter()
            .find(|(k, _)| k == "C8CTL_DATA_DIR")
            .map(|(_, v)| v.clone())
            .expect("a profiled pin exports C8CTL_DATA_DIR");
        let profiles: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(std::path::Path::new(&dir).join("profiles.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(profiles["profiles"][0]["name"], serde_json::json!("merlin"));
        assert_eq!(
            profiles["profiles"][0]["baseUrl"],
            serde_json::json!("http://env-engine:8080"),
            "a baseUrl-less profile must seed the pinned connection URL so the agent sees the engine"
        );
        let _ = std::fs::remove_dir_all(&run);
    }

    /// The round-10 backfill must honour the SAME credential boundary as the
    /// env-only branch: when the pinned connection URL embeds HTTP(S) userinfo,
    /// backfilling a baseUrl-less profile's address must strip it before it
    /// lands in the agent-readable `profiles.json`.
    #[test]
    fn profile_without_base_url_strips_userinfo_when_backfilling() {
        let mut c = cfg();
        c.connection_profile = Some(crate::profile::Profile {
            name: "merlin".into(),
            base_url: None,
            ..Default::default()
        });
        let url = format!("http://{}:{}@env-engine:8080", "user", "SECRET");
        c.connection = crate::pin::ConnectionPin {
            profile: Some("merlin".into()),
            base_url: Some(url),
            rest: Default::default(),
        };
        let run = std::env::temp_dir().join(format!(
            "nano-slot-test-nobaseurl-redact-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&run);
        std::fs::create_dir_all(&run).unwrap();
        let rf = run.join("result.json");
        let job = ActivatedJobResult::default();
        let env = build_agent_env(&c, "1", &job, &rf, &run, None).unwrap();
        let dir = env
            .iter()
            .find(|(k, _)| k == "C8CTL_DATA_DIR")
            .map(|(_, v)| v.clone())
            .expect("a profiled pin exports C8CTL_DATA_DIR");
        let raw =
            std::fs::read_to_string(std::path::Path::new(&dir).join("profiles.json")).unwrap();
        assert!(
            !raw.contains("SECRET") && !raw.contains("user@"),
            "backfilled profiles.json leaked base_url userinfo: {raw}"
        );
        assert!(
            raw.contains("http://env-engine:8080"),
            "backfilled profiles.json must keep the engine location: {raw}"
        );
        let _ = std::fs::remove_dir_all(&run);
    }

    /// c8ctl dir is a CONNECTION IDENTITY only — the agent's own `c8` must reach
    /// the job's engine without ever being handed the operator's long-lived
    /// secrets. A seeded `profiles.json` must therefore carry no credential of
    /// any kind, no matter what the daemon's resolved profile held.
    #[test]
    fn profiled_pin_seeds_no_credentials() {
        let mut c = cfg();
        // A fully-loaded daemon profile: every credential shape populated.
        c.connection_profile = Some(crate::profile::Profile {
            name: "merlin".into(),
            base_url: Some("http://merlin:8080".into()),
            client_id: Some("id".into()),
            client_secret: Some("SECRET".into()),
            username: Some("user".into()),
            password: Some("PASSWORD".into()),
            o_auth_url: Some("http://auth".into()),
            ..Default::default()
        });
        let run =
            std::env::temp_dir().join(format!("nano-slot-test-nosecret-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&run);
        std::fs::create_dir_all(&run).unwrap();
        let rf = run.join("result.json");
        let job = ActivatedJobResult::default();
        let env = build_agent_env(&c, "1", &job, &rf, &run, None).unwrap();
        let dir = env
            .iter()
            .find(|(k, _)| k == "C8CTL_DATA_DIR")
            .map(|(_, v)| v.clone())
            .expect("a profiled pin exports C8CTL_DATA_DIR");
        let raw =
            std::fs::read_to_string(std::path::Path::new(&dir).join("profiles.json")).unwrap();
        for secret in ["SECRET", "PASSWORD"] {
            assert!(
                !raw.contains(secret),
                "seeded profiles.json leaked a credential: {secret} in {raw}"
            );
        }
        let _ = std::fs::remove_dir_all(&run);
    }

    #[test]
    fn redact_url_strips_embedded_credentials() {
        assert_eq!(
            redact_url("https://x-access-token:ghp_secret@github.com/o/r.git"),
            "https://github.com/o/r.git"
        );
        assert_eq!(
            redact_url("https://user:pw@host:8443/path?x=1"),
            "https://host:8443/path?x=1"
        );
        // No credentials / non-URL inputs are returned unchanged.
        assert_eq!(
            redact_url("https://github.com/o/r.git"),
            "https://github.com/o/r.git"
        );
        assert_eq!(
            redact_url("git@github.com:o/r.git"),
            "git@github.com:o/r.git"
        );
        // Non-HTTP(S) schemes carry a *login*, not a secret: `ssh://git@host`
        // uses `git` as the required SSH username, so it must be preserved
        // verbatim — stripping it would corrupt an otherwise-valid remote.
        assert_eq!(
            redact_url("ssh://git@github.com/o/r.git"),
            "ssh://git@github.com/o/r.git"
        );
        assert_eq!(
            redact_url("ssh://user@git.example.com:22/o/r.git"),
            "ssh://user@git.example.com:22/o/r.git"
        );
    }

    #[test]
    fn redact_url_strips_every_occurrence() {
        // A single string carrying two credential-bearing URLs must have BOTH
        // tokens stripped, not just the first (the field could be a prompt or a
        // task value forwarded to a pipe agent). Build the userinfo at runtime so
        // no credential-like literal is stored in source.
        let a = format!("{}:{}", "x-access-token", "tokenA1");
        let b = format!("{}:{}", "x-access-token", "tokenB2");
        let s = format!("clone https://{a}@h1/x.git then https://{b}@h2/y.git done");
        let out = redact_url(&s);
        assert!(!out.contains("tokenA1"), "first credential leaked: {out}");
        assert!(!out.contains("tokenB2"), "second credential leaked: {out}");
        assert!(out.contains("https://h1/x.git"));
        assert!(out.contains("https://h2/y.git"));
    }

    #[test]
    fn pipe_payload_redacts_repository_clone_credentials() {
        let cfg = cfg();
        let job = ActivatedJobResult::default();
        // Build the credential-bearing URL at runtime so no credential-like
        // literal is stored in source (mirrors the provision.rs tests).
        let token = format!("{}-{}", "x-access", "token");
        let secret = format!("pat{}value", 1234);
        let cred_url = format!("https://{token}:{secret}@github.com/o/r.git");
        let env = Envelope {
            prompt: Some("do it".into()),
            repository: None,
            normalized: json!({ "repository": { "url": cred_url } }),
        };
        let payload = build_agent_payload(&cfg, &job, &env).to_string();
        assert!(
            !payload.contains(&secret),
            "clone credential must not reach the agent payload: {payload}"
        );
        assert!(payload.contains("https://github.com/o/r.git"));
    }

    #[test]
    fn nudge_payload_overrides_both_prompt_fields() {
        let payload = json!({
            "prompt": "orig",
            "task": { "schemaVersion": 1, "task": { "prompt": "orig", "allowPr": false } },
            "jobKey": "1",
        });
        let p = nudge_payload(&payload, "emit it");
        assert_eq!(p["prompt"], "emit it");
        assert_eq!(p["task"]["task"]["prompt"], "emit it");
        assert_eq!(p["task"]["task"]["allowPr"], false);
        assert_eq!(p["jobKey"], "1");
        // The original payload is never mutated.
        assert_eq!(payload["prompt"], "orig");
    }

    #[test]
    fn nudge_prompt_echoes_the_prior_output_tail() {
        let p = build_result_nudge_prompt("did the work");
        assert!(p.starts_with("You already completed the task in your previous turn"));
        assert!(p.ends_with("-----\ndid the work"));
        let long = "x".repeat(NUDGE_CONTEXT_CAP_CHARS + 10);
        let p = build_result_nudge_prompt(&long);
        assert!(p.ends_with(&"x".repeat(NUDGE_CONTEXT_CAP_CHARS)));
        assert!(!p.contains(&"x".repeat(NUDGE_CONTEXT_CAP_CHARS + 1)));
    }

    #[test]
    fn nudge_prompt_tail_counts_utf16_units_not_chars() {
        // The Node plugin's `.slice(-24000)` counts UTF-16 code units: an emoji
        // is a surrogate pair (two units), so an astral-heavy tail keeps half as
        // many CHARACTERS as a chars()-based cut would.
        let emoji = "\u{1F600}".repeat(NUDGE_CONTEXT_CAP_CHARS); // 2 units each
        let p = build_result_nudge_prompt(&emoji);
        let kept = NUDGE_CONTEXT_CAP_CHARS / 2; // whole pairs only, never split
        assert!(p.ends_with(&"\u{1F600}".repeat(kept)));
        assert!(!p.contains(&"\u{1F600}".repeat(kept + 1)));
    }

    #[test]
    fn tail_utf16_never_splits_a_surrogate_pair() {
        // An astral character costs two UTF-16 units. When it does not fit whole
        // in the remaining budget it is dropped entirely (JS `slice` would keep a
        // lone surrogate, which a Rust String cannot represent), never split.
        let s = format!("{}\u{1F600}", "a".repeat(10)); // 10 units + 2 units
        let tail = crate::acp::tail_utf16(&s, 1);
        assert_eq!(tail, ""); // the emoji (2 units) does not fit in 1 unit
        let tail = crate::acp::tail_utf16(&s, 2);
        assert_eq!(tail, "\u{1F600}"); // exactly the emoji
        let tail = crate::acp::tail_utf16(&s, 3);
        assert_eq!(tail, "a\u{1F600}"); // one BMP char + the emoji
        let tail = crate::acp::tail_utf16(&s, 12);
        assert_eq!(tail, s); // the whole string fits
    }

    #[test]
    fn stdout_cap_keeps_the_tail_on_a_char_boundary() {
        let (t, cut) = cap_stdout_tail("short".into());
        assert_eq!((t.as_str(), cut), ("short", false));
        let s = format!("é{}", "a".repeat(MAX_CAPTURE_BYTES));
        let (t, cut) = cap_stdout_tail(s);
        assert!(cut);
        assert_eq!(t.len(), MAX_CAPTURE_BYTES);
    }

    #[test]
    fn result_envelope_matches_the_node_shape() {
        let run = RunResult {
            ok: true,
            stdout: "out".into(),
            exit_code: Some(0),
            ..RunResult::default()
        };
        let mut r = Map::new();
        r.insert("status".into(), json!("done"));
        let env = build_result_envelope(&run, "none", Some(&r), None);
        assert_eq!(
            env,
            json!({
                "schemaVersion": 1, "status": "completed", "sandbox": "none", "image": null,
                "output": "out", "truncated": false, "stderrTruncated": false,
                "exitCode": 0, "signal": null, "error": null, "result": { "status": "done" },
            })
        );
        let failed = RunResult {
            timed_out: true,
            error: Some("idle".into()),
            ..RunResult::default()
        };
        assert_eq!(
            build_result_envelope(&failed, "none", None, None)["status"],
            "timedOut"
        );
    }

    #[test]
    fn result_envelope_embeds_the_git_outcome() {
        // Thread parity: a provisioned run's finalize outcome must appear in the
        // canonical `io.nanobpm.agentResult` envelope too, not only the flat
        // `branch`/`commits`/`pushed`/`pullRequest` completion variables —
        // mirroring the Node plugin's `buildResultEnvelope(result, { …, git })`.
        let run = RunResult {
            ok: true,
            stdout: "out".into(),
            exit_code: Some(0),
            ..RunResult::default()
        };
        let git = crate::provision::GitResult {
            branch: Some("nano/agent-work/feat".into()),
            commits: vec!["bbb".into(), "ccc".into()],
            pushed: true,
            pr: None,
            retain: false,
            push_failed: false,
            work_found: true,
            unborn_no_ref: false,
            scan_incomplete: false,
        };
        let env = build_result_envelope(
            &run,
            "none",
            None,
            Some(GitEnvelope {
                git: &git,
                remote: Some("https://github.com/o/r.git".into()),
                base_sha: Some("aaa"),
                head_sha: Some("ccc"),
            }),
        );
        assert_eq!(env["repository"], json!("https://github.com/o/r.git"));
        assert_eq!(env["branch"], json!("nano/agent-work/feat"));
        assert_eq!(env["baseSha"], json!("aaa"));
        assert_eq!(env["headSha"], json!("ccc"));
        assert_eq!(env["commits"], json!(["bbb", "ccc"]));
        assert_eq!(env["pushed"], json!(true));
        // `pr` is unpopulated (PR detection unimplemented), so like Node's
        // `if (git.pr)` the key is omitted rather than emitted as null.
        assert!(env.get("pr").is_none());

        // A run with no git context (unprovisioned / failed) carries NO git
        // fields at all — identical to the host-without-git shape.
        let bare = build_result_envelope(&run, "none", None, None);
        for k in [
            "repository",
            "branch",
            "baseSha",
            "headSha",
            "commits",
            "pushed",
            "pr",
        ] {
            assert!(
                bare.get(k).is_none(),
                "unexpected git field {k} on a git-less envelope"
            );
        }
    }

    #[test]
    fn result_envelope_records_the_canonical_outcome_separately() {
        // Plugin 1.70.1: the canonical ACP outcome is recorded as a DISTINCT
        // `outcome` field, separate from the selected `result` — and preserved
        // even when a file/stdout result shadows it in `result`.
        let mut outcome = Map::new();
        outcome.insert("status".into(), json!("blocked"));
        outcome.insert("summary".into(), json!("need creds"));
        let mut file_result = Map::new();
        file_result.insert("status".into(), json!("done"));
        let run = RunResult {
            ok: true,
            stdout: "out".into(),
            exit_code: Some(0),
            acp_outcome: Some(outcome.clone()),
            ..RunResult::default()
        };
        let env = build_result_envelope(&run, "none", Some(&file_result), None);
        // The selected result is the file result…
        assert_eq!(env["result"], json!({ "status": "done" }));
        // …while the canonical outcome is recorded separately, without the
        // synthesized `question` (that mapping lives only in result vars).
        assert_eq!(
            env["outcome"],
            json!({ "status": "blocked", "summary": "need creds" })
        );
        assert!(env["outcome"].get("question").is_none());

        // No outcome → no `outcome` key at all.
        let plain = RunResult {
            ok: true,
            stdout: "out".into(),
            exit_code: Some(0),
            ..RunResult::default()
        };
        let env = build_result_envelope(&plain, "none", Some(&file_result), None);
        assert!(env.get("outcome").is_none());
    }

    #[test]
    fn acp_prompt_is_redacted_of_clone_credentials() {
        // The ACP first turn delivers the full JSON job payload verbatim as the
        // `session/prompt` text (slot.rs: `run_agent` sends `payload.to_string()`),
        // so a credential-bearing URL in the task prompt must be scrubbed when the
        // payload is BUILT — `build_agent_payload` runs `redact_credential_urls`
        // over every string. Build the userinfo at runtime so no credential-like
        // literal is stored in source.
        let cfg = cfg();
        let job = ActivatedJobResult::default();
        let token = format!("{}-{}", "x-access", "token");
        let secret = format!("pat{}value", 1234);
        let prompt = format!("clone https://{token}:{secret}@github.com/o/r.git and build");
        let env = Envelope {
            prompt: Some(prompt),
            repository: None,
            normalized: json!({}),
        };
        // This is exactly the string the ACP agent receives as its prompt.
        let acp_stdin = build_agent_payload(&cfg, &job, &env).to_string();
        assert!(
            !acp_stdin.contains(&secret),
            "clone credential must not reach the ACP agent prompt: {acp_stdin}"
        );
        assert!(acp_stdin.contains("https://github.com/o/r.git"));
        assert!(acp_stdin.contains("and build"));
    }

    #[test]
    fn reconcile_lost_downgrades_completed_outcome_when_activation_lost() {
        // The core of the lease-loss/completion race fix: even a job whose
        // `exec` future completed (an `Ok`/`Err` outcome) must NOT be settled
        // once the activation-loss watch reads `true`, because `select!` can
        // pick the completed branch in the same tick the refresher fences us out
        // (404/409). Settling then would `complete`/`fail` with a stale lease.
        let completed: Option<Result<()>> = Some(Ok(()));
        assert!(
            reconcile_lost(completed, true).is_none(),
            "a completed outcome must be downgraded to lost when the activation was fenced"
        );
        let failed: Option<Result<()>> = Some(Err(anyhow::anyhow!("boom")));
        assert!(
            reconcile_lost(failed, true).is_none(),
            "a failed outcome must also be downgraded to lost when the activation was fenced"
        );
        // Not lost: the outcome passes through unchanged so a genuine completion
        // still settles.
        assert!(matches!(
            reconcile_lost(Some(Ok::<(), anyhow::Error>(())), false),
            Some(Ok(()))
        ));
        // Already lost via the select's None branch stays lost.
        assert!(reconcile_lost(None::<Result<()>>, false).is_none());
    }

    #[tokio::test]
    async fn job_panic_is_fatal_only_for_a_panic_in_standalone_work_mode() {
        // A per-job task PANIC: fatal in standalone `work` (so the process exits
        // non-zero instead of swallowing the crash and exiting 0), tolerated in
        // the daemon (its explicit "one panicked job fails only that job" policy).
        let panicked = tokio::spawn(async { panic!("boom") }).await;
        assert!(
            job_panic_is_fatal(&panicked, true),
            "work mode: a panic crashes the slot"
        );
        assert!(
            !job_panic_is_fatal(&panicked, false),
            "daemon: a panic is tolerated"
        );

        // A cancellation (drain abort) is never a crash, even in work mode.
        let task = tokio::spawn(async { tokio::time::sleep(Duration::from_secs(60)).await });
        task.abort();
        let cancelled = task.await;
        assert!(
            !job_panic_is_fatal(&cancelled, true),
            "a drain abort is not a crash"
        );

        // A clean completion is never fatal.
        let ok = tokio::spawn(async {}).await;
        assert!(
            !job_panic_is_fatal(&ok, true),
            "a clean completion is not a crash"
        );
    }

    #[tokio::test]
    async fn exec_join_panic_reraised_in_standalone_but_downgraded_in_daemon() {
        use std::panic::{catch_unwind, AssertUnwindSafe};

        // Daemon (`propagate == false`): a panic in the inner `execute` task is
        // downgraded to a failed job (`Err`), never re-raised — the slot carries on.
        let joined: std::result::Result<Result<()>, _> =
            tokio::spawn(async { panic!("exec boom") }).await;
        let downgraded = reconcile_exec_join("job-daemon", joined, false);
        assert!(
            downgraded.is_err(),
            "daemon downgrades an inner-task panic to a failed job"
        );

        // Standalone work (`propagate == true`): the panic is re-raised so the
        // `handle` task crashes and `work` can exit non-zero.
        let joined2: std::result::Result<Result<()>, _> =
            tokio::spawn(async { panic!("exec boom") }).await;
        let crashed = catch_unwind(AssertUnwindSafe(|| {
            reconcile_exec_join("job-work", joined2, true)
        }));
        assert!(
            crashed.is_err(),
            "standalone work re-raises an inner-task panic as a worker crash"
        );

        // A cancellation (drain abort) is never a crash, even in work mode: it is
        // downgraded like any non-panic join failure.
        let task = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok(())
        });
        task.abort();
        let cancelled: std::result::Result<Result<()>, _> = task.await;
        let not_a_crash = catch_unwind(AssertUnwindSafe(|| {
            reconcile_exec_join("job-cancel", cancelled, true)
        }));
        assert!(
            matches!(not_a_crash, Ok(Err(_))),
            "a drain abort is downgraded, not re-raised, even in work mode"
        );

        // A clean completion passes the inner result straight through.
        let clean: std::result::Result<Result<u8>, _> = tokio::spawn(async { Ok(7u8) }).await;
        assert_eq!(reconcile_exec_join("job-ok", clean, true).unwrap(), 7);
    }

    #[test]
    fn sweep_stale_runs_removes_only_aged_dirs() {
        // Unique per-test root under the system temp dir (no tempfile dep here).
        let root = std::env::temp_dir().join(format!(
            "nano-sweep-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        // Resolve any symlinked ancestor of the system temp dir (e.g. macOS's
        // /var -> /private/var) up front: the sweep legitimately refuses a
        // symlinked root/ancestor, so exercise it against the canonical path.
        let root = std::fs::canonicalize(&root).unwrap();

        let aged = root.join("failed-run");
        std::fs::create_dir_all(&aged).unwrap();
        std::fs::write(aged.join("result.json"), b"{}").unwrap();
        let stray = root.join("stray.txt");
        std::fs::write(&stray, b"x").unwrap();

        // max_age = 0 → every existing dir is at/over the threshold and swept,
        // but stray files are left untouched.
        sweep_stale_runs(&root, Duration::ZERO, false);
        assert!(!aged.exists(), "aged-out run dir should be swept");
        assert!(stray.exists(), "stray files must be left alone");

        // A fresh dir with a long retention window is kept.
        let fresh = root.join("in-flight-run");
        std::fs::create_dir_all(&fresh).unwrap();
        sweep_stale_runs(&root, Duration::from_secs(3 * 24 * 60 * 60), false);
        assert!(fresh.exists(), "a fresh run dir must not be swept");

        // A missing runs_dir is a no-op (must not panic).
        sweep_stale_runs(&root.join("does-not-exist"), Duration::ZERO, false);

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn sweep_recurses_into_fresh_worker_namespaces() {
        // A worker namespace (`agent-runs/rust-worker-<pid>`) can have a fresh
        // mtime while holding a STALE run dir — e.g. a crashed worker's leftover
        // that a per-worker sweep rooted at its own namespace could never reach.
        // The sweep must descend one level and reap the stale child while keeping
        // a fresh sibling.
        let root = std::env::temp_dir().join(format!(
            "nano-sweep-ns-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let root = std::fs::canonicalize(&root).unwrap();

        // A fresh namespace (its own mtime is now) holding one stale and one
        // fresh run dir. Backdate the stale child so a positive window selects
        // it alone.
        let ns = root.join("rust-worker-99999");
        let stale_child = ns.join("111");
        let fresh_child = ns.join("222");
        std::fs::create_dir_all(&stale_child).unwrap();
        std::fs::create_dir_all(&fresh_child).unwrap();
        std::fs::write(stale_child.join("result.json"), b"{}").unwrap();
        if !backdate_mtime(&stale_child, Duration::from_secs(10 * 24 * 60 * 60)) {
            // Cannot backdate a dir mtime on this platform: the selective case
            // is untestable here, so just verify the recursion reaches a child
            // at all (a zero window sweeps every aged child of a fresh ns).
            sweep_stale_runs(&root, Duration::ZERO, true);
            assert!(
                !stale_child.exists(),
                "a stale run dir inside a fresh namespace must be swept"
            );
            std::fs::remove_dir_all(&root).ok();
            return;
        }
        // The namespace itself stays fresh (just created), so a positive window
        // must NOT reap it wholesale, but MUST still reach the stale child.
        sweep_stale_runs(&root, Duration::from_secs(3 * 24 * 60 * 60), true);
        assert!(
            !stale_child.exists(),
            "a stale run dir inside a fresh namespace must be swept"
        );
        assert!(
            fresh_child.exists(),
            "a fresh run dir inside a fresh namespace must be kept"
        );

        std::fs::remove_dir_all(&root).ok();
    }

    /// Backdate a directory's mtime by `age` (test-only). Returns false where
    /// the platform cannot set a directory's mtime, so the caller can fall back.
    #[cfg(unix)]
    fn backdate_mtime(path: &Path, age: Duration) -> bool {
        use std::os::unix::ffi::OsStrExt;
        let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap();
        let t = now.saturating_sub(age);
        let ts = libc::timespec {
            tv_sec: t.as_secs() as libc::time_t,
            tv_nsec: t.subsec_nanos() as _,
        };
        // Set both atime and mtime; do not follow symlinks.
        let times = [ts, ts];
        unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                c.as_ptr(),
                times.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            ) == 0
        }
    }

    #[cfg(not(unix))]
    fn backdate_mtime(_path: &Path, _age: Duration) -> bool {
        false
    }

    #[cfg(unix)]
    #[test]
    fn sweep_leaves_a_live_owners_namespace_untouched() {
        // Cross-process liveness: the shared-parent sweep must NOT delete (or
        // descend into) a worker namespace whose owning process is still alive,
        // even under `--reap-age 0`. That namespace's child runs may be in-flight
        // in the other process and are NOT in this process's `active_runs`, so
        // reaping them would destroy a live sibling's workspace.
        let root = std::env::temp_dir().join(format!(
            "nano-sweep-live-ns-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let root = std::fs::canonicalize(&root).unwrap();

        // PID 1 (init/launchd) is always alive and never us: a perfect stand-in
        // for a live sibling worker's namespace.
        let live_ns = root.join("rust-worker-1");
        let child = live_ns.join("some-job");
        std::fs::create_dir_all(&child).unwrap();

        sweep_stale_runs(&root, Duration::ZERO, true);
        assert!(
            child.exists(),
            "a live owner's in-flight run must never be reaped cross-process"
        );
        assert!(
            live_ns.exists(),
            "a live owner's namespace must never be removed"
        );

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn sweep_run_mode_never_descends_into_a_run_dir() {
        // Non-recurse mode: top-level entries ARE runs, so the sweep must never
        // descend into a retained failed run's own subdirs (its repo checkout /
        // scratch), which are not independent runs. A fresh run holding an aged
        // inner dir must keep that inner dir intact.
        let root = std::env::temp_dir().join(format!(
            "nano-sweep-nodescend-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let root = std::fs::canonicalize(&root).unwrap();

        let run = root.join("failed-run");
        let checkout = run.join("checkout");
        std::fs::create_dir_all(&checkout).unwrap();
        std::fs::write(checkout.join("src.rs"), b"keep").unwrap();
        // Age the inner checkout well past the window; the run itself stays fresh.
        backdate_mtime(&checkout, Duration::from_secs(10 * 24 * 60 * 60));

        // A positive window: the fresh run is kept and — crucially — the aged
        // inner dir is NOT reaped, because run mode never descends.
        sweep_stale_runs(&root, Duration::from_secs(3 * 24 * 60 * 60), false);
        assert!(run.exists(), "a fresh run dir must be kept");
        assert!(
            checkout.join("src.rs").exists(),
            "run mode must not descend into a run dir and reap its inner checkout"
        );

        std::fs::remove_dir_all(&root).ok();
    }

    #[cfg(unix)]
    #[test]
    fn sweep_removes_a_dead_workers_empty_namespace() {
        // A crashed worker's namespace whose runs have all been reaped is left
        // empty; the shared-parent sweep removes it so repeated crashes don't
        // leak empty namespaces. (PID 99999 exceeds every platform's pid_max, so
        // it is deterministically dead.)
        let root = std::env::temp_dir().join(format!(
            "nano-sweep-deadns-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let root = std::fs::canonicalize(&root).unwrap();

        let dead_ns = root.join("rust-worker-99999");
        let only_child = dead_ns.join("111");
        std::fs::create_dir_all(&only_child).unwrap();

        // max_age 0 reaps the (inactive) child, leaving the namespace empty, which
        // the sweep then removes.
        sweep_stale_runs(&root, Duration::ZERO, true);
        assert!(
            !dead_ns.exists(),
            "a dead worker's emptied namespace must be removed"
        );

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn sweep_skips_active_run_however_aged() {
        // A long-running agent's dir can age past the retention window without
        // being touched; while it is registered as in-flight the sweep must
        // never reap it, even with max_age = 0.
        let root = std::env::temp_dir().join(format!(
            "nano-active-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        // Resolve any symlinked ancestor of the system temp dir (e.g. macOS's
        // /var -> /private/var) so the sweep's symlinked-ancestor guard does not
        // skip this exercise against an otherwise-honest root.
        let root = std::fs::canonicalize(&root).unwrap();

        let live = root.join("live-run");
        std::fs::create_dir_all(&live).unwrap();
        // Registered as absolute, exactly as `execute` does.
        let live_abs = std::path::absolute(&live).unwrap();
        let _guard = ActiveRunGuard::new(&live_abs);
        assert!(is_active_run(&live_abs));

        sweep_stale_runs(&root, Duration::ZERO, false);
        assert!(
            live.exists(),
            "an in-flight run must not be swept, however aged"
        );

        // Once the guard drops, the same dir becomes eligible again.
        drop(_guard);
        assert!(!is_active_run(&live_abs));
        sweep_stale_runs(&root, Duration::ZERO, false);
        assert!(!live.exists(), "a deregistered aged dir is swept normally");

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn sweep_remove_is_atomic_against_concurrent_registration() {
        // Regression for the check/remove TOCTOU, driven deterministically
        // through the test-only pause hook in `remove_if_inactive`: the sweep
        // is parked AFTER its liveness check has found the run inactive but
        // BEFORE the removal runs, and a retry's `ActiveRunGuard::new` for the
        // same path is attempted exactly in that window.
        //
        // What each implementation does with a registration in that window:
        //   - pre-fix (bare `is_active_run` + unlocked remove): no lock is
        //     held across the window, so the registration lands IMMEDIATELY
        //     and the removal then deletes the newly-registered live run out
        //     from under the retry.
        //   - fixed (mutex held across check+remove): the registration BLOCKS
        //     until the removal finishes, then registers — the delete never
        //     observes a live registration, and the retry's `prepare_run_dir`
        //     recreates the dir.
        //
        // The test asserts the observable split between the two:
        //   1. whether the registration completed while the sweep was parked
        //      (pre-fix: yes; fixed: no, it is blocked on the mutex), and
        //   2. that the live registration is never silently lost: after the
        //     sweep, `active_runs` holds the path and a subsequent sweep skips
        //     it (pre-fix: the guard registered fine but its dir was deleted —
        //     the invariant "registered ⇒ on disk" is violated).
        let root = std::env::temp_dir().join(format!(
            "nano-atomic-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let root = std::fs::canonicalize(&root).unwrap();

        let run = root.join("retry-run");
        std::fs::create_dir_all(&run).unwrap();
        let run_abs = std::path::absolute(&run).unwrap();

        use std::sync::mpsc;
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let hook_path = run_abs.clone();
        *REMOVE_IF_INACTIVE_PAUSE.lock().unwrap() = Some((
            hook_path,
            Box::new(move || {
                // Parked in the check/remove window: tell the main thread, then
                // wait until it has attempted the racing registration.
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            }),
        ));

        let sweep_path = run_abs.clone();
        let sweep = std::thread::spawn(move || {
            remove_if_inactive(&sweep_path, || {
                std::fs::remove_dir_all(&sweep_path).ok();
            })
        });

        // Wait until the sweep is provably parked between check and remove,
        // then attempt the registration a racing retry would make.
        entered_rx.recv().unwrap();
        let reg_path = run_abs.clone();
        let registration = std::thread::spawn(move || ActiveRunGuard::new(&reg_path));

        // Assertion 1: with the mutex held across the window, the registration
        // CANNOT complete while the sweep is parked. Give it a generous beat;
        // a completed registration here means no lock was held (the pre-fix
        // behaviour) — and the parked removal is about to delete a live run.
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            !registration.is_finished(),
            "registration completed inside the sweep's check/remove window: \
             the active-runs mutex is not held across it (pre-fix TOCTOU)"
        );

        // Release the sweep. The registration then unblocks and registers.
        // (No assertion on the sweep's own outcome here: what a hypothetical
        // re-checking implementation returns is not the invariant under test,
        // and joining the registration first keeps every failure a bounded
        // panic rather than a hang.)
        release_tx.send(()).unwrap();
        let guard = registration.join().unwrap();
        sweep.join().unwrap();

        // Assertion 2: the registration survived the sweep — the path is
        // active now, exactly as the retry expects after `ActiveRunGuard::new`
        // returns. The retry's own `prepare_run_dir` recreates the dir; the
        // sweep must then skip it no matter how aged it looks.
        assert!(
            is_active_run(&run_abs),
            "the registration that raced the sweep must not be lost"
        );
        std::fs::create_dir_all(&run).unwrap();
        sweep_stale_runs(&root, Duration::ZERO, false);
        assert!(
            run.exists(),
            "a run registered as active must never be swept, however aged"
        );
        drop(guard);

        // Once the guard drops, the same dir is eligible again.
        assert!(!is_active_run(&run_abs));
        sweep_stale_runs(&root, Duration::ZERO, false);
        assert!(!run.exists(), "a deregistered aged dir is swept normally");

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn sweep_recognises_an_active_run_under_a_parent_relative_root() {
        // Regression for the relative runs-dir mismatch (#36): `execute`
        // registers an in-flight run by its `normalize_run_path` form (absolute
        // AND lexically parent-free, e.g. `/parent/runs/123`), while a daemon
        // `--runs-dir ../runs` reaches the sweep as a path whose
        // `std::path::absolute` form keeps an interior `..`
        // (`/parent/cwd/../runs/123`). Those are different `active_runs` keys
        // for the SAME directory, so a sweep keyed on the un-normalized form
        // would reap a live workspace. The sweep must normalize its lookup key
        // with the same `normalize_run_path`, so the active registration is
        // honoured however the root was spelled.
        let base = std::env::temp_dir().join(format!(
            "nano-relroot-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let cwd_dir = base.join("cwd");
        let runs = base.join("runs");
        std::fs::create_dir_all(&cwd_dir).unwrap();
        std::fs::create_dir_all(&runs).unwrap();
        // Resolve platform symlinks (macOS /var -> /private/var) so the lexical
        // `..` below resolves honestly against the on-disk tree.
        let base = std::fs::canonicalize(&base).unwrap();
        let cwd_dir = std::fs::canonicalize(&cwd_dir).unwrap();
        let runs = std::fs::canonicalize(&runs).unwrap();

        let live = runs.join("live-run");
        std::fs::create_dir_all(&live).unwrap();
        // Register exactly as `execute` does: the normalized, parent-free form
        // (`normalize_run_path` and `resolve_run_path` agree on this valid,
        // parent-free path).
        let live_normalized = crate::safecwd::normalize_run_path(&live).unwrap();
        let _guard = ActiveRunGuard::new(&live_normalized);
        assert!(is_active_run(&live_normalized));

        // Sweep through a PARENT-RELATIVE spelling of the same root
        // (`<base>/cwd/../runs`), the shape a relative `--runs-dir` produces.
        let parent_relative_root = cwd_dir.join("..").join("runs");
        sweep_stale_runs(&parent_relative_root, Duration::ZERO, false);
        assert!(
            live.exists(),
            "an active run must survive a sweep keyed by a parent-relative root spelling"
        );

        drop(_guard);
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn active_run_guard_is_refcounted_across_overlapping_retries() {
        // A job dir is keyed by job key and reused across retries, so an old
        // attempt's guard can still be dropping while the retry has already
        // re-registered the same path. A plain set would let that late drop
        // deregister the live retry; the refcount keeps the path registered
        // until the *last* overlapping guard drops.
        let root = std::env::temp_dir().join(format!(
            "nano-refcount-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let run = std::path::absolute(root.join("shared-run")).unwrap();

        let first = ActiveRunGuard::new(&run);
        let second = ActiveRunGuard::new(&run);
        assert!(is_active_run(&run));

        // The old attempt finishes and drops its guard; the live retry's
        // registration must survive.
        drop(first);
        assert!(
            is_active_run(&run),
            "overlapping registration must keep the path active"
        );

        // Only when the last guard drops is the path deregistered.
        drop(second);
        assert!(
            !is_active_run(&run),
            "path deregistered once the last guard drops"
        );
    }

    fn claim_is_registered(run_dir: &Path) -> bool {
        run_claims()
            .lock()
            .map(|m| m.contains_key(run_dir))
            .unwrap_or(false)
    }

    #[tokio::test]
    async fn run_claim_is_exclusive_per_run_dir() {
        // Two attempts for the SAME run dir (a lease-recovery redelivery) must
        // not own the workspace at once: the second `acquire` blocks until the
        // first claim is released, so no concurrent wipe/mutate of the shared
        // path is possible.
        let run = std::path::absolute(std::env::temp_dir().join(format!(
            "nano-claim-excl-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )))
        .unwrap();

        let first = RunClaim::acquire(&run).await;

        // A second acquire for the same dir cannot complete while the first is held.
        let run2 = run.clone();
        let second = tokio::spawn(async move { RunClaim::acquire(&run2).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !second.is_finished(),
            "a second claim on the same run dir must block while the first is held"
        );

        // Releasing the first lets the second proceed.
        drop(first);
        let second = tokio::time::timeout(Duration::from_secs(5), second)
            .await
            .expect("second claim must unblock once the first is released")
            .expect("claim task must not panic");
        drop(second);

        // Fully released: the map entry is pruned, so the claim table does not
        // grow without bound across distinct keys.
        assert!(
            !claim_is_registered(&run),
            "the claim map entry must be pruned once no attempt holds it"
        );
    }

    #[tokio::test]
    async fn run_claim_does_not_block_other_run_dirs() {
        // A long-held claim on one run dir must never block a claim on a
        // different run dir (the per-path lock is acquired without holding the
        // registry mutex).
        let base = std::env::temp_dir().join(format!(
            "nano-claim-indep-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let a = std::path::absolute(base.join("run-a")).unwrap();
        let b = std::path::absolute(base.join("run-b")).unwrap();

        let held = RunClaim::acquire(&a).await;
        // Acquiring a DIFFERENT dir must succeed promptly despite `a` being held.
        let other = tokio::time::timeout(Duration::from_secs(5), RunClaim::acquire(&b))
            .await
            .expect("a claim on a different run dir must not block");
        drop(other);
        drop(held);
        assert!(!claim_is_registered(&a));
        assert!(!claim_is_registered(&b));
    }

    #[test]
    fn reap_run_dir_removes_tree_and_tolerates_missing() {
        // The pinned reap (Linux) and the path-based fallback must both remove a
        // populated run dir and treat an already-absent dir as success.
        let runs = std::env::temp_dir().join(format!(
            "nano-reap-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&runs).unwrap();
        // Canonicalize away any symlinked temp-dir ancestor (macOS `temp_dir()`
        // is under the platform `/var` → `/private/var` symlink). The no-follow
        // reap legitimately refuses a symlinked ancestor, so an unresolved
        // `/var/...` runs root would be rejected (ENOTDIR) on macOS — mirror the
        // `unique_tmp` helper and the canonical runs root production reaps under.
        let runs = std::fs::canonicalize(&runs).unwrap();
        let run = runs.join("42");
        std::fs::create_dir_all(run.join("nested")).unwrap();
        std::fs::write(run.join("nested").join("result.json"), b"{}").unwrap();

        reap_run_dir(&runs, &run).expect("reap must remove a populated run dir");
        assert!(!run.exists(), "run dir must be gone after reap");

        // A second reap of the now-missing dir is a no-op success.
        reap_run_dir(&runs, &run).expect("reaping a missing dir must succeed");

        std::fs::remove_dir_all(&runs).ok();
    }

    #[cfg(unix)]
    #[test]
    fn sweep_refuses_symlinked_root() {
        // A symlinked `runs_dir` must never be traversed: `read_dir`/
        // `remove_dir_all` would follow the link and delete aged directories in
        // the *real* target, outside the configured workspace. The sweep must
        // refuse the symlinked root and leave the target untouched.
        let uniq = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let base = std::env::temp_dir().join(format!("nano-symlink-sweep-{uniq}"));
        std::fs::create_dir_all(&base).unwrap();

        // The real target holds an aged dir that a followed sweep would delete.
        let real_root = base.join("real-root");
        std::fs::create_dir_all(&real_root).unwrap();
        let aged = real_root.join("aged-run");
        std::fs::create_dir_all(&aged).unwrap();

        // A symlink standing in for a malicious `--runs-dir`.
        let link_root = base.join("link-root");
        std::os::unix::fs::symlink(&real_root, &link_root).unwrap();

        sweep_stale_runs(&link_root, Duration::ZERO, false);
        assert!(
            aged.exists(),
            "sweep of a symlinked root must not follow it and delete the target's contents"
        );

        std::fs::remove_dir_all(&base).ok();
    }

    /// A unique scratch dir under the system temp root (no tempfile dep here).
    #[cfg(unix)]
    fn unique_tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "nano-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        // Canonicalize away any symlinked temp-dir ancestor (macOS `temp_dir()`
        // is commonly under the platform `/var` → `/private/var` symlink). The
        // no-follow prepare/sweep paths legitimately refuse a symlinked
        // component, so an unresolved `/var/...` scratch root would be rejected
        // (or its entries skipped) and the owner-only/symlink tests below would
        // fail on macOS. `saferoot::tests::scratch_root` canonicalizes for the
        // same reason.
        std::fs::canonicalize(&p).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn prepare_run_dir_pinned_creates_owner_only_and_wipes_stale() {
        use std::os::unix::fs::PermissionsExt;
        let runs = unique_tmp("prep-pinned");
        let run = runs.join("42");

        // A stale prior attempt with a leftover file must be wiped.
        std::fs::create_dir_all(&run).unwrap();
        std::fs::write(run.join("stale.json"), b"old").unwrap();

        prepare_run_dir(&runs, &run).unwrap();

        assert!(run.is_dir(), "run dir must exist after prepare");
        assert!(
            !run.join("stale.json").exists(),
            "a stale prior attempt must be wiped"
        );
        let mode = std::fs::metadata(&run).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "job dir must be locked to owner-only 0700");
        let root_mode = std::fs::metadata(&runs).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            root_mode, 0o700,
            "runs root must be locked to owner-only 0700"
        );

        std::fs::remove_dir_all(&runs).ok();
    }

    #[cfg(unix)]
    #[test]
    fn prepare_run_dir_defers_the_wipe_for_a_retained_checkout() {
        // Regression for the retention-vs-settlement finding (HIGH): a run dir
        // RETAINED because its provisioned commits were not pushed carries a
        // RETENTION_MARKER. When the SAME job key is redelivered (a failed /
        // fenced `jobs.complete`), `prepare_run_dir` must NOT wipe that
        // retained checkout — it must set it aside (quarantine) and prepare a
        // fresh run dir, so the only copy of the unpushed work survives.
        let runs = unique_tmp("prep-retained");
        let run = runs.join("42");

        // The prior attempt's retained checkout: a marker plus the only copy of
        // the work (a stand-in file).
        std::fs::create_dir_all(&run).unwrap();
        std::fs::write(run.join(RETENTION_MARKER), b"retained\n").unwrap();
        std::fs::write(run.join("unpushed-work.txt"), b"the only copy").unwrap();

        prepare_run_dir(&runs, &run).unwrap();

        // A fresh run dir is prepared at <key>, and it must NOT contain the
        // retained work (the redelivery starts from a clean slate).
        assert!(run.is_dir(), "a fresh run dir must be prepared");
        assert!(
            !run.join("unpushed-work.txt").exists(),
            "the fresh run dir must not contain the prior attempt's files"
        );
        // The retained checkout must SURVIVE as a quarantine sibling, still
        // holding the only copy of the work and its marker.
        let quarantined: Vec<_> = std::fs::read_dir(&runs)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("42.retained-"))
            .collect();
        assert_eq!(
            quarantined.len(),
            1,
            "the retained checkout must be set aside as exactly one quarantine sibling"
        );
        let qpath = quarantined[0].path();
        assert!(
            qpath.join("unpushed-work.txt").exists(),
            "the quarantined dir must still hold the retained (unpushed) work"
        );
        assert!(
            qpath.join(RETENTION_MARKER).exists(),
            "the quarantined dir must still carry its retention marker"
        );

        std::fs::remove_dir_all(&runs).ok();
    }

    #[cfg(unix)]
    #[test]
    fn quarantine_fails_closed_when_the_marker_lookup_errors() {
        // Regression for the fail-open retention-marker finding (HIGH), unit
        // style: drive `quarantine_retained_run_dir` directly so the assertion
        // isolates the marker DECISION from `prepare_child_dir`'s wipe (which
        // cannot read a searchless dir either, and so would mask the bug).
        // Make the retained run dir readable-but-not-executable (0o444): the
        // no-follow open (O_RDONLY) SUCCEEDS, but stating the marker within it
        // fails with EACCES (no search bit). The fail-open code collapsed that
        // EACCES to "no marker" and returned Ok — telling the caller the dir is
        // UNMARKED and safe to wipe (RED). The fail-closed code propagates the
        // lookup error, so preparation stops without the retained checkout
        // being treated as unmarked (GREEN).
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: root bypasses the directory permission check");
            return;
        }
        let runs = unique_tmp("quar-marker-failclosed");
        let run = runs.join("43");

        std::fs::create_dir_all(&run).unwrap();
        std::fs::write(run.join(RETENTION_MARKER), b"retained\n").unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o444)).unwrap();

        let root = crate::saferoot::DirHandle::open_or_create_root_nofollow(&runs, 0o700).unwrap();
        let result = quarantine_retained_run_dir(&root, std::ffi::OsStr::new("43"));

        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).ok();

        assert!(
            result.is_err(),
            "a marker lookup error (EACCES) must fail closed, not be misread as 'no marker'"
        );
        // The retained checkout must SURVIVE the failed lookup. The
        // TOCTOU-hardened flow renames `43` aside FIRST, so on a fail-closed
        // error the dir is left under its quarantine sibling (never wiped) —
        // find it and confirm the marker is still inside.
        let survivors: Vec<_> = std::fs::read_dir(&runs)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name().to_string_lossy().starts_with("43.retained-")
                    || e.file_name().to_string_lossy() == "43"
            })
            .collect();
        assert_eq!(
            survivors.len(),
            1,
            "the retained checkout must survive (set aside, never wiped) when its marker cannot be read"
        );
        let survivor = survivors[0].path();
        std::fs::set_permissions(&survivor, std::fs::Permissions::from_mode(0o700)).ok();
        assert!(
            survivor.join(RETENTION_MARKER).exists(),
            "the retained checkout must be left intact when its marker cannot be read"
        );

        std::fs::remove_dir_all(&runs).ok();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn write_retention_marker_blocking_writes_the_marker() {
        // The happy path: the marker write (file + directory fsync) is
        // dispatched to the blocking pool, but still lands durably in the pinned
        // run dir so a settlement-failure redelivery sees it and defers the wipe.
        let runs = unique_tmp("marker-blocking-ok");
        let run = runs.join("77");
        let cwd = prepare_run_dir(&runs, &run).unwrap();

        write_retention_marker_blocking(cwd, runs.clone(), run.clone(), "77").await;

        assert!(
            run.join(RETENTION_MARKER).exists(),
            "the retention marker must be written into the run dir off the worker thread"
        );
        // The dir keeps its original name (no fallback quarantine on success).
        assert!(
            run.exists(),
            "a successful marker write must leave the run dir in place"
        );

        std::fs::remove_dir_all(&runs).ok();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn write_retention_marker_blocking_fails_closed_by_quarantining() {
        // Fail-closed invariant preserved after moving off the worker thread:
        // if the marker write fails, the retained dir is still set aside
        // (renamed to a quarantine sibling) so a settlement-failure redelivery
        // cannot wipe the only copy of the unpushed work. Make the run dir
        // read-only (0o444): the pinned `openat(O_CREAT)` for the marker fails
        // EACCES (no write/search bit), driving the fallback quarantine.
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: root bypasses the directory permission check");
            return;
        }
        let runs = unique_tmp("marker-blocking-failclosed");
        let run = runs.join("78");
        let cwd = prepare_run_dir(&runs, &run).unwrap();
        std::fs::write(run.join("only-copy.txt"), b"unpushed work").unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o444)).unwrap();

        write_retention_marker_blocking(cwd, runs.clone(), run.clone(), "78").await;

        // The original `78` path must be gone (renamed aside) so a redelivery's
        // prepare finds no `78` to wipe, and the checkout must survive under its
        // quarantine sibling with its unpushed work intact.
        let quarantined: Vec<_> = std::fs::read_dir(&runs)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("78.retained-"))
            .collect();
        assert_eq!(
            quarantined.len(),
            1,
            "a failed marker write must quarantine the retained dir (fail closed), not drop it"
        );
        assert!(
            !run.exists(),
            "the retained dir must be renamed off the wipable job path when the marker cannot be written"
        );
        let survivor = quarantined[0].path();
        std::fs::set_permissions(&survivor, std::fs::Permissions::from_mode(0o700)).ok();
        assert!(
            survivor.join("only-copy.txt").exists(),
            "the only copy of the unpushed work must survive inside the quarantined dir"
        );

        std::fs::remove_dir_all(&runs).ok();
    }

    #[cfg(unix)]
    #[test]
    fn prepare_run_dir_wipes_a_symlinked_run_dir_leaf() {
        // Guard the fail-closed classification: a SYMLINKED `<name>` is NOT a
        // retained checkout, so the no-follow open refuses it (ELOOP/ENOTDIR)
        // and it must fall through to the caller's normal wipe — the symlink
        // itself is removed and a fresh real run dir is prepared — while the
        // link's TARGET is never touched. This must NOT be misread as a marker
        // lookup error and fail closed.
        let runs = unique_tmp("prep-symlink-leaf");
        let outside = unique_tmp("prep-symlink-target");
        std::fs::write(outside.join("keep.txt"), b"not ours").unwrap();
        let run = runs.join("43");
        std::os::unix::fs::symlink(&outside, &run).unwrap();

        prepare_run_dir(&runs, &run).unwrap();

        assert!(run.is_dir(), "a fresh run dir must be prepared");
        assert!(
            !run.symlink_metadata().unwrap().file_type().is_symlink(),
            "the symlinked leaf must be replaced by a real directory"
        );
        assert!(
            outside.join("keep.txt").exists(),
            "the symlink target must never be touched by the wipe"
        );

        std::fs::remove_dir_all(&runs).ok();
        std::fs::remove_dir_all(&outside).ok();
    }

    #[cfg(unix)]
    #[test]
    fn prepare_run_dir_wipes_an_unmarked_prior_attempt() {
        // The ordinary retry path is unchanged: a prior attempt with NO
        // retention marker is wiped (not quarantined), so a normal retry starts
        // from a clean slate and no quarantine sibling is left behind.
        let runs = unique_tmp("prep-unmarked");
        let run = runs.join("7");

        std::fs::create_dir_all(&run).unwrap();
        std::fs::write(run.join("stale.json"), b"old").unwrap();

        prepare_run_dir(&runs, &run).unwrap();

        assert!(run.is_dir(), "run dir must exist after prepare");
        assert!(
            !run.join("stale.json").exists(),
            "an unmarked prior attempt must be wiped"
        );
        let siblings: Vec<_> = std::fs::read_dir(&runs)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("7.retained-"))
            .collect();
        assert!(
            siblings.is_empty(),
            "an unmarked prior attempt must NOT be quarantined"
        );

        std::fs::remove_dir_all(&runs).ok();
    }

    #[cfg(unix)]
    #[test]
    fn prepare_run_dir_pinned_refuses_symlinked_root() {
        // A symlinked runs root must be refused by the pinned open (ELOOP),
        // surfaced as an error — never silently followed to prepare a job dir
        // in the real target.
        let base = unique_tmp("prep-symlink");
        let real_root = base.join("real-runs");
        std::fs::create_dir_all(&real_root).unwrap();
        let link_root = base.join("link-runs");
        std::os::unix::fs::symlink(&real_root, &link_root).unwrap();

        let run = link_root.join("7");
        let err = prepare_run_dir(&link_root, &run).unwrap_err();
        assert!(
            !real_root.join("7").exists(),
            "a symlinked root must not be followed to create the job dir in the target"
        );
        let _ = err;

        std::fs::remove_dir_all(&base).ok();
    }

    #[cfg(unix)]
    #[test]
    fn prepare_run_dir_pinned_does_not_materialise_root_through_a_symlinked_ancestor() {
        // Regression for the runs-root creation race (#36, review r4181639033):
        // the bootstrap used to no-follow-check the ancestors and then call the
        // path-based `create_dir_all(runs_dir)`. Between that check and the
        // create a same-UID actor could swap a writable ancestor for a symlink,
        // and `create_dir_all` would FOLLOW it — materialising the missing
        // runs-root suffix inside the attacker's target before the no-follow
        // open ever ran. The fix creates each missing component relative to its
        // pinned parent, so a symlinked component is refused, never followed.
        let base = unique_tmp("prep-root-race");
        let outside = base.join("attacker-target");
        std::fs::create_dir_all(&outside).unwrap();

        // A missing runs root whose PARENT is a symlink to the attacker target:
        // `runs_dir` = `<link>/runs`, where `link` -> `outside`. The old code
        // would create `<outside>/runs`; the fix must refuse the symlinked
        // `link` and create nothing outside.
        //
        // NOTE (adversarial-review caveat): this plants the symlink BEFORE the
        // call, so it is NOT red-before — the pre-fix `reject_symlinked_ancestors`
        // pre-check already bails on the static `link` ancestor, so these
        // assertions also pass against the old code. It pins the "refuse a
        // pre-existing symlinked ancestor, create nothing outside" guarantee the
        // fix must preserve, but it does NOT exercise the check→create race
        // window itself. A deterministic red-before race test would require a
        // test-only pause hook inside the pre-fix `create_dir_all`→`open_root`
        // window; the pre-fix `open_root_nofollow` resolves the whole path in one
        // atomic `openat2`, so there is no shared per-component seam to hook and
        // such a test is not feasible here. The race is instead closed by
        // construction: the fix creates each component relative to its pinned
        // parent, so a swapped-in symlink is refused by the no-follow open.
        let link = base.join("link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let runs = link.join("runs");
        let run = runs.join("42");

        let err = prepare_run_dir(&runs, &run).unwrap_err();
        let _ = err;
        assert!(
            !outside.join("runs").exists(),
            "a symlinked ancestor must not be followed to materialise the runs root in the target"
        );
        assert!(
            !run.exists() && !outside.join("runs/42").exists(),
            "no run dir may be created through the symlinked ancestor"
        );

        std::fs::remove_dir_all(&base).ok();
    }

    #[cfg(unix)]
    #[test]
    fn prepare_run_dir_pinned_creates_missing_root_components_owner_only() {
        // The handle-relative bootstrap must still materialise a multi-level
        // MISSING runs root (the common first-run case), locking each created
        // component to 0700 — now without any path-based create.
        use std::os::unix::fs::PermissionsExt;
        let base = unique_tmp("prep-root-missing");
        let runs = base.join("a/b/runs");
        let run = runs.join("7");

        prepare_run_dir(&runs, &run).unwrap();

        assert!(run.is_dir(), "run dir must exist after prepare");
        for dir in [&runs, &run] {
            let mode = std::fs::metadata(dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{} must be owner-only 0700", dir.display());
        }

        std::fs::remove_dir_all(&base).ok();
    }

    #[cfg(unix)]
    #[test]
    fn sweep_pinned_does_not_follow_symlinked_entry_inside_aged_dir() {
        // An aged run dir containing a symlink to an outside directory must be
        // removed WITHOUT following the link: the link is deleted, its target
        // (and the target's contents) survive.
        let base = unique_tmp("sweep-nofollow");
        let runs = base.join("runs");
        std::fs::create_dir_all(&runs).unwrap();

        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("precious.txt"), b"keep me").unwrap();

        let aged = runs.join("aged-run");
        std::fs::create_dir_all(&aged).unwrap();
        std::os::unix::fs::symlink(&outside, aged.join("evil-link")).unwrap();

        sweep_stale_runs(&runs, Duration::ZERO, false);

        assert!(
            !aged.exists(),
            "aged run dir (and its symlink child) must be swept"
        );
        assert!(
            outside.join("precious.txt").exists(),
            "sweep must not follow the inner symlink and delete its target's contents"
        );

        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn git_head_reads_a_real_checkout_head() {
        // The happy path: a real git work tree yields its HEAD sha, so the
        // bounded probe preserves the pre/post "did the agent commit" signal.
        let base = std::env::temp_dir().join(format!("nano-git-head-ok-{}", std::process::id()));
        std::fs::remove_dir_all(&base).ok();
        std::fs::create_dir_all(&base).unwrap();
        // Canonicalize away any symlinked temp-dir ancestor (e.g. macOS
        // `/var`→`/private/var`): the probe now binds the run dir through the
        // no-follow handle, which legitimately refuses a symlinked component —
        // real daemon run dirs are provisioned through that same handle.
        let base = std::fs::canonicalize(&base).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(&base)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        git(&["init", "-q"]);
        git(&[
            "-c",
            "user.email=t@t",
            "-c",
            "user.name=t",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "x",
        ]);
        let head = git_head(&crate::safecwd::CwdHandle::open(&base).unwrap());
        assert!(
            head.as_deref()
                .is_some_and(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())),
            "expected a 40-char hex HEAD, got {head:?}"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn git_head_returns_none_for_a_non_git_dir() {
        // A no-repository run dir is "no commits", never an error.
        let base = std::env::temp_dir().join(format!("nano-git-head-nogit-{}", std::process::id()));
        std::fs::remove_dir_all(&base).ok();
        std::fs::create_dir_all(&base).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();
        assert_eq!(
            git_head(&crate::safecwd::CwdHandle::open(&base).unwrap()),
            None
        );
        std::fs::remove_dir_all(&base).ok();
    }

    #[cfg(unix)]
    #[test]
    fn git_head_refuses_a_symlinked_ancestor() {
        // The #35 class, for the HEAD probe: the probe now binds a pinned
        // handle, so a run dir REACHED THROUGH a symlinked ancestor cannot even
        // be pinned — `CwdHandle::open` refuses the path (fail closed) and the
        // caller reads the safe `None` ("no commits"). Before the fix the probe
        // used `current_dir(dir)`, re-resolved the symlink at spawn, and
        // returned the attacker's sha.
        let base = std::env::temp_dir().join(format!(
            "nano-git-head-symlink-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::remove_dir_all(&base).ok();
        // An attacker-controlled real git repo with a commit.
        let evil = base.join("evil");
        std::fs::create_dir_all(&evil).unwrap();
        let git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        git(&evil, &["init", "-q"]);
        git(
            &evil,
            &[
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "x",
            ],
        );
        // `<base>/link` is a symlink to the attacker repo; the probe target
        // `<base>/link` therefore reaches the attacker repo only through it.
        let link = base.join("link");
        std::os::unix::fs::symlink(&evil, &link).unwrap();
        assert!(
            crate::safecwd::CwdHandle::open(&link).is_err(),
            "a run dir reached through a symlinked ancestor must be refused at pin time"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    #[cfg(unix)]
    #[test]
    fn git_head_stays_in_the_pinned_inode_after_an_ancestor_swap() {
        // The carried-capability guarantee: the probe binds the handle pinned
        // at provisioning, so swapping an ancestor for a symlink to an attacker
        // repo AFTER the pin cannot redirect the probe — it still reads the
        // real checkout's HEAD, never the attacker's.
        let base = std::env::temp_dir().join(format!(
            "nano-git-head-swap-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::remove_dir_all(&base).ok();
        let base = std::fs::canonicalize({
            std::fs::create_dir_all(&base).unwrap();
            &base
        })
        .unwrap();
        let git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        let commit = |dir: &Path, msg: &str| {
            git(dir, &["init", "-q"]);
            git(
                dir,
                &[
                    "-c",
                    "user.email=t@t",
                    "-c",
                    "user.name=t",
                    "commit",
                    "-q",
                    "--allow-empty",
                    "-m",
                    msg,
                ],
            );
        };
        // The real checkout, pinned as at provisioning.
        let ancestor = base.join("ancestor");
        let real = ancestor.join("run");
        std::fs::create_dir_all(&real).unwrap();
        commit(&real, "real");
        let handle = crate::safecwd::CwdHandle::open(&real).unwrap();

        // Attacker swaps the ancestor for a symlink to their own repo.
        let moved = base.join("ancestor-moved");
        std::fs::rename(&ancestor, &moved).unwrap();
        let evil = base.join("evil");
        std::fs::create_dir_all(evil.join("run")).unwrap();
        commit(&evil.join("run"), "evil");
        std::os::unix::fs::symlink(&evil, &ancestor).unwrap();

        // The probe still reads the REAL checkout's HEAD (the pinned inode,
        // now at `moved/run`), not the attacker's the path would resolve to.
        let real_head = {
            let out = std::process::Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(moved.join("run"))
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };
        assert_eq!(
            git_head(&handle).as_deref(),
            Some(real_head.as_str()),
            "the probe must read the pinned inode's HEAD, not the swapped-in attacker repo"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    #[cfg(unix)]
    #[test]
    fn git_head_is_bounded_when_git_hangs() {
        // The class Copilot flagged: an agent-controlled checkout can make
        // `git rev-parse` block indefinitely (here `.git/HEAD` is a FIFO, so
        // git blocks opening it). The probe must return "no commits" within the
        // deadline instead of hanging settlement — and must not leak a child.
        let base = std::env::temp_dir().join(format!("nano-git-head-fifo-{}", std::process::id()));
        std::fs::remove_dir_all(&base).ok();
        let git_dir = base.join(".git");
        std::fs::create_dir_all(&git_dir).unwrap();
        // Canonicalize away any symlinked temp-dir ancestor so the probe reaches
        // `git` (which then wedges on the FIFO) instead of being refused by the
        // no-follow cwd bind before it ever spawns — this test must exercise the
        // deadline, not the symlink refusal.
        let base = std::fs::canonicalize(&base).unwrap();
        // A FIFO never yields data, so git blocks reading HEAD.
        let mk = std::process::Command::new("mkfifo")
            .arg(git_dir.join("HEAD"))
            .output()
            .unwrap();
        assert!(mk.status.success(), "mkfifo failed");

        let started = Instant::now();
        let handle = crate::safecwd::CwdHandle::open(&base).unwrap();
        let head = git_head_timeout(&handle, Duration::from_millis(300));
        let elapsed = started.elapsed();
        assert_eq!(head, None, "a wedged probe must read as no commits");
        assert!(
            elapsed < Duration::from_secs(5),
            "probe must be bounded, took {elapsed:?}"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn git_head_blocking_does_not_starve_the_runtime() {
        // The class Copilot flagged in review 5400515287: run inline, the
        // probe's `try_wait` + `thread::sleep` poll would occupy the single
        // Tokio worker for the whole wedged-probe timeout, starving a
        // concurrent task (the lease refresher's analogue). On the blocking
        // pool the worker stays free, so the concurrent task completes while
        // the probe is still waiting out its (wedged) deadline.
        let base =
            std::env::temp_dir().join(format!("nano-git-head-starve-{}", std::process::id()));
        std::fs::remove_dir_all(&base).ok();
        let git_dir = base.join(".git");
        std::fs::create_dir_all(&git_dir).unwrap();
        // Canonicalize away any symlinked temp-dir ancestor so the probe reaches
        // (and wedges on) git rather than being refused early by the no-follow
        // cwd bind — this test must exercise the blocking-pool dispatch, not the
        // symlink refusal.
        let base = std::fs::canonicalize(&base).unwrap();
        // A FIFO never yields data, so git blocks reading HEAD until the
        // probe's deadline kills it — the probe takes the full timeout.
        let mk = std::process::Command::new("mkfifo")
            .arg(git_dir.join("HEAD"))
            .output()
            .unwrap();
        assert!(mk.status.success(), "mkfifo failed");

        let started = Instant::now();
        let handle = crate::safecwd::CwdHandle::open(&base).unwrap();
        let probe = tokio::spawn(git_head_blocking(handle));
        // Yield so the probe is dispatched to the blocking pool before the
        // concurrent task starts.
        tokio::task::yield_now().await;
        // The lease-refresher analogue: a task that must keep running while the
        // probe waits. On a single worker it can only complete if the probe is
        // NOT holding that worker.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let waited = started.elapsed();
        assert!(
            waited < GIT_HEAD_TIMEOUT,
            "the runtime worker was starved for the whole probe ({waited:?}); the probe must run on the blocking pool"
        );
        // The wedged probe still resolves to "no commits" once its deadline
        // kills the blocked git.
        assert_eq!(probe.await.unwrap(), None);
        std::fs::remove_dir_all(&base).ok();
    }

    /// Shared setup for the `git_worktree_dirty_timeout` regressions: a real
    /// git work tree under a canonicalized temp dir (canonicalized so the
    /// no-follow cwd bind is not refused on a symlinked `/var` ancestor), with
    /// one committed file so `git status` has a HEAD to diff against.
    #[cfg(unix)]
    fn init_dirty_probe_repo(tag: &str) -> std::path::PathBuf {
        let base = std::env::temp_dir().join(format!(
            "nano-git-dirty-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::remove_dir_all(&base).ok();
        std::fs::create_dir_all(&base).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(&base)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        git(&["init", "-q"]);
        std::fs::write(base.join("tracked"), "v1").unwrap();
        git(&["add", "-A"]);
        git(&[
            "-c",
            "user.email=t@t",
            "-c",
            "user.name=t",
            "commit",
            "-q",
            "-m",
            "init",
        ]);
        base
    }

    #[cfg(unix)]
    #[test]
    fn git_worktree_dirty_honours_untracked_despite_config_no() {
        // The class Copilot flagged: `git status --porcelain` honours a local
        // `status.showUntrackedFiles=no`, which would hide untracked work that
        // checkpointing's `git add -A` WOULD capture — reading a dirty tree as
        // clean and letting finalize delete the only durable copy. The probe
        // forces `--untracked-files=all`, so the untracked file is still seen.
        let base = init_dirty_probe_repo("untracked");
        // Suppress untracked reporting in the repo's own config.
        let cfg = std::process::Command::new("git")
            .args(["config", "status.showUntrackedFiles", "no"])
            .current_dir(&base)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(cfg.status.success());
        // Untracked work the checkpoint would capture but the naive status
        // (honouring the config) would omit.
        std::fs::write(base.join("new-work"), "uncommitted").unwrap();
        let handle = crate::safecwd::CwdHandle::open(&base).unwrap();
        assert_eq!(
            git_worktree_dirty_timeout(&handle, Duration::from_secs(5)),
            Some(true),
            "an untracked file must read dirty even with status.showUntrackedFiles=no"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    #[cfg(unix)]
    #[test]
    fn git_worktree_dirty_clean_tree_reads_clean() {
        // The complementary leg: a clean tree is `Some(false)` (proven clean),
        // so a genuinely clean run still deletes its checkpoint and reaps.
        let base = init_dirty_probe_repo("clean");
        let handle = crate::safecwd::CwdHandle::open(&base).unwrap();
        assert_eq!(
            git_worktree_dirty_timeout(&handle, Duration::from_secs(5)),
            Some(false),
            "a clean tree must read Some(false)"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    #[cfg(unix)]
    #[test]
    fn git_worktree_dirty_fails_closed_on_assume_unchanged_edit() {
        // The class Copilot flagged: a tracked file edited AFTER being marked
        // `--assume-unchanged` is hidden from `git status --porcelain`, so the
        // status probe reads clean while the working tree carries unpublished
        // work. Checkpointing builds a FRESH index from HEAD (`git add -A`),
        // which ignores the flag and captures the edit — so a "clean" verdict
        // would let finalize delete both the checkpoint and the checkout. The
        // probe must fail closed to `None` ("unknown", retained not reaped)
        // rather than `Some(false)` whenever an index suppression flag is
        // present.
        let base = init_dirty_probe_repo("assume-unchanged");
        // Flag the committed file, then modify it: `git status` now hides it.
        let flag = std::process::Command::new("git")
            .args(["update-index", "--assume-unchanged", "tracked"])
            .current_dir(&base)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(flag.status.success());
        std::fs::write(base.join("tracked"), "v2-edited-after-flag").unwrap();
        // Sanity: the naive status really does read clean (the bug's premise).
        let naive = std::process::Command::new("git")
            .args(["status", "--porcelain"])
            .current_dir(&base)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(
            naive.stdout.is_empty(),
            "assume-unchanged must hide the edit from plain status"
        );
        let handle = crate::safecwd::CwdHandle::open(&base).unwrap();
        assert_eq!(
            git_worktree_dirty_timeout(&handle, Duration::from_secs(5)),
            None,
            "an assume-unchanged edit must fail closed to None, never read clean"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    #[cfg(unix)]
    #[test]
    fn git_worktree_dirty_fails_closed_on_skip_worktree_edit() {
        // The sibling suppression flag: `--skip-worktree` also hides a
        // working-tree edit from `git status`, so it must fail closed too.
        let base = init_dirty_probe_repo("skip-worktree");
        let flag = std::process::Command::new("git")
            .args(["update-index", "--skip-worktree", "tracked"])
            .current_dir(&base)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(flag.status.success());
        std::fs::write(base.join("tracked"), "v2-edited-after-flag").unwrap();
        let handle = crate::safecwd::CwdHandle::open(&base).unwrap();
        assert_eq!(
            git_worktree_dirty_timeout(&handle, Duration::from_secs(5)),
            None,
            "a skip-worktree edit must fail closed to None, never read clean"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    #[cfg(unix)]
    #[test]
    fn git_worktree_dirty_detects_ignored_dirty_submodule() {
        // `submodule.<name>.ignore=all` (settable in `.git/config` or committed
        // in `.gitmodules`) makes `git status` omit a dirty submodule entirely.
        // Without `--ignore-submodules=none` the probe would read the
        // superproject clean while an initialized submodule carries uncommitted
        // work — the same read-dirty-as-clean class as the untracked and
        // suppression-flag bypasses — letting finalize reap that work's only
        // copy. The probe overrides the ignore setting, so a dirty submodule
        // reads dirty (never `Some(false)`).
        let base = init_dirty_probe_repo("submod-super");
        let sub = init_dirty_probe_repo("submod-inner");
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(&base)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        // Embed the second repo as a submodule (local path needs the file
        // protocol explicitly allowed on modern git), then commit it.
        git(&[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            sub.to_str().unwrap(),
            "inner",
        ]);
        git(&[
            "-c",
            "user.email=t@t",
            "-c",
            "user.name=t",
            "commit",
            "-q",
            "-m",
            "add submodule",
        ]);
        // Tell git to ignore the submodule entirely, then dirty a TRACKED file
        // inside it so only the ignore override can surface the change.
        git(&["config", "submodule.inner.ignore", "all"]);
        std::fs::write(base.join("inner").join("tracked"), "dirty-inside-submodule").unwrap();
        let handle = crate::safecwd::CwdHandle::open(&base).unwrap();
        assert_eq!(
            git_worktree_dirty_timeout(&handle, Duration::from_secs(5)),
            Some(true),
            "an ignored dirty submodule must read dirty, not clean"
        );
        std::fs::remove_dir_all(&base).ok();
        std::fs::remove_dir_all(&sub).ok();
    }

    #[cfg(unix)]
    #[test]
    fn git_worktree_dirty_drains_a_pipe_overflowing_listing() {
        // The class Copilot flagged: stdout was drained only AFTER git exited,
        // so a porcelain listing larger than the pipe capacity made git block
        // writing while the wait loop blocked on exit — a healthy but very
        // dirty checkout always paid the full timeout and was killed (read as
        // `None`). The drainer now runs concurrently, so the probe returns
        // `Some(true)` promptly, well under the deadline.
        let base = init_dirty_probe_repo("overflow");
        // Far more untracked files than the ~64KiB pipe buffer holds in
        // porcelain lines, so git must block on a full pipe if nobody drains.
        for i in 0..8000 {
            std::fs::write(base.join(format!("filler-{i:05}")), "x").unwrap();
        }
        let handle = crate::safecwd::CwdHandle::open(&base).unwrap();
        let started = Instant::now();
        let verdict = git_worktree_dirty_timeout(&handle, Duration::from_secs(10));
        let elapsed = started.elapsed();
        assert_eq!(
            verdict,
            Some(true),
            "a very dirty tree must read dirty, not time out"
        );
        assert!(
            elapsed < Duration::from_secs(10),
            "the probe must drain concurrently, not pay the full timeout ({elapsed:?})"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    #[cfg(unix)]
    #[test]
    fn git_worktree_dirty_clean_tree_streams_a_large_tracked_listing() {
        // The class Copilot flagged on the suppression check: it buffered EVERY
        // tracked filename and had no deadline, so a clean checkout with a large
        // tracked set (an `ls-files` listing far past the ~64KiB pipe capacity)
        // both ballooned daemon memory and could block settlement on a stall.
        // The check now streams the tag bytes (discarding filenames) and shares
        // the caller's deadline, so a clean tree with many tracked files reads
        // `Some(false)` promptly, well under the deadline.
        let base = init_dirty_probe_repo("bigtracked");
        // Commit far more TRACKED files than the pipe buffer holds in
        // `ls-files` lines, so the suppression check must drain concurrently
        // rather than buffer or block.
        for i in 0..8000 {
            std::fs::write(base.join(format!("tracked-{i:05}")), "x").unwrap();
        }
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(&base)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        git(&["add", "-A"]);
        git(&[
            "-c",
            "user.email=t@t",
            "-c",
            "user.name=t",
            "commit",
            "-q",
            "-m",
            "tracked",
        ]);
        let handle = crate::safecwd::CwdHandle::open(&base).unwrap();
        let started = Instant::now();
        let verdict = git_worktree_dirty_timeout(&handle, Duration::from_secs(10));
        let elapsed = started.elapsed();
        assert_eq!(
            verdict,
            Some(false),
            "a clean tree with a large tracked listing must read clean, not time out"
        );
        assert!(
            elapsed < Duration::from_secs(10),
            "the suppression check must stream + share the deadline, not stall ({elapsed:?})"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    #[cfg(unix)]
    #[test]
    fn git_worktree_dirty_clean_tree_streams_long_tracked_filenames() {
        // The per-byte class Copilot flagged on the suppression check: the tag
        // scan read a byte at a time off the UNBUFFERED `ChildStdout`, so every
        // byte of every tracked filename cost a `read(2)` syscall. A clean tree
        // whose `ls-files` listing is dominated by long filenames (many bytes
        // per line) therefore paid a syscall storm that could burn the shared
        // deadline. The scan now reads through a `BufReader`, so a clean tree
        // with long filenames still reads `Some(false)` well under the deadline.
        let base = init_dirty_probe_repo("longnames");
        // Long filenames maximise the bytes the tag scan must consume per line;
        // combined with many files this is the per-byte path under test.
        let long = "a".repeat(180);
        for i in 0..4000 {
            std::fs::write(base.join(format!("{long}-{i:05}")), "x").unwrap();
        }
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(&base)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        git(&["add", "-A"]);
        git(&[
            "-c",
            "user.email=t@t",
            "-c",
            "user.name=t",
            "commit",
            "-q",
            "-m",
            "longnames",
        ]);
        let handle = crate::safecwd::CwdHandle::open(&base).unwrap();
        let started = Instant::now();
        let verdict = git_worktree_dirty_timeout(&handle, Duration::from_secs(10));
        let elapsed = started.elapsed();
        assert_eq!(
            verdict,
            Some(false),
            "a clean tree with long tracked filenames must read clean, not time out"
        );
        assert!(
            elapsed < Duration::from_secs(10),
            "the buffered tag scan must not stall on a long-filename listing ({elapsed:?})"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn detect_commits_recognises_advance_and_first_commit() {
        // An existing HEAD that advanced is a commit.
        assert!(detect_commits(Some("aaa"), Some("bbb"), true));
        // An unchanged HEAD is no commit.
        assert!(!detect_commits(Some("aaa"), Some("aaa"), true));
        // A newly provisioned (HEAD-less) repo that gains its first commit IS a
        // commit — Node's non-empty `gitResult.commits` — so a quiet pipe agent
        // that committed real work is not misread as an empty run and retried.
        assert!(detect_commits(None, Some("aaa"), true));
        // ...but only when the job actually provisioned a repository: a non-repo
        // run dir (no checkout) that somehow reads a HEAD stays "no commits".
        assert!(!detect_commits(None, Some("aaa"), false));
        // No checkout before or after (a plain no-repository run): no commits.
        assert!(!detect_commits(None, None, true));
        assert!(!detect_commits(None, None, false));
        // HEAD disappeared (agent force-reset to nothing): not a new commit.
        assert!(!detect_commits(Some("aaa"), None, true));
    }

    #[test]
    fn retained_or_stranded_result_counts_as_commits() {
        // The HEAD compare says "no commit" (checkout unchanged) and finalize
        // enumerated no pushable commits — but an inconclusive/incomplete scan
        // (`retain`) or stranded work the enumeration cleared (`work_found`) each
        // mean the run dir may hold the ONLY copy of agent work. Either flag alone
        // MUST make the run count as having commits so it is never failed as empty
        // and retried (the retry wipes the job-keyed run dir).
        assert!(retained_result_counts_as_commits(true, false, false, false));
        assert!(retained_result_counts_as_commits(false, true, false, false));
        // A genuinely empty run — no retain, no stranded work, HEAD unmoved — is
        // still correctly "no commits" so the empty detector can fail it.
        assert!(!retained_result_counts_as_commits(
            false, false, false, false
        ));
        // A moved HEAD counts regardless of the finalize flags.
        assert!(retained_result_counts_as_commits(false, false, false, true));
    }

    #[test]
    fn unborn_no_ref_retain_does_not_count_as_commits() {
        // Regression for the unborn-repo bypass: on an empty/unborn base the
        // empty-scan guards set `retain` (fail closed — they cannot PROVE
        // completeness with no anchor), but finalize also PROVED no commit
        // exists anywhere (`unborn_no_ref`). That retain is not evidence of
        // work, so a quiet no-op agent must NOT count as having commits — it
        // would otherwise bypass the empty-result failure contract.
        assert!(!retained_result_counts_as_commits(true, false, true, false));
        // The unborn verdict disregards only `retain`: a moved HEAD (the agent
        // DID commit) still counts.
        assert!(retained_result_counts_as_commits(true, false, true, true));
        // Without the unborn verdict the same retain still counts (the scan was
        // merely inconclusive, so the dir may hold the only copy of work).
        assert!(retained_result_counts_as_commits(true, false, false, false));
    }

    #[test]
    fn provisioned_commits_are_retained_not_reaped() {
        // A provisioned checkout that advanced HEAD whose commits were NOT pushed
        // lives ONLY in the run dir, so a successful run must NOT reap it (that
        // would destroy the sole copy).
        assert!(!may_reap_completed_run(true, true, false, false, true));
        // Once finalize PUSHED those commits they are durable off-box, so the run
        // dir reaps normally.
        assert!(may_reap_completed_run(true, true, true, false, true));
        // A provisioned run that made no commit has nothing durable to lose.
        assert!(may_reap_completed_run(true, false, false, false, true));
        // A non-repository run never holds commits, so it is always reapable.
        assert!(may_reap_completed_run(false, false, false, false, true));
        assert!(may_reap_completed_run(false, true, false, false, true));
    }

    #[test]
    fn dirty_or_unprobed_workspace_is_retained_not_reaped() {
        // Uncommitted edits (or a tree we could not prove clean) live ONLY in the
        // run dir + the soon-GC'd WIP checkpoint: reaping would destroy the local
        // copy. A provisioned run whose tree is not provably clean is retained
        // even when its commits were pushed (nanobpm/nano-supervisor#82).
        assert!(!may_reap_completed_run(true, true, true, false, false));
        // ... and when there were no commits at all (uncommitted-only work).
        assert!(!may_reap_completed_run(true, false, false, false, false));
        // A non-provisioned run has no checkout to be dirty; its caller passes
        // `workspace_clean = true`, so it still reaps.
        assert!(may_reap_completed_run(false, false, false, false, true));
    }

    #[test]
    fn checkpoint_refs_deleted_only_when_work_is_durable() {
        // The WIP/recovery checkpoint refs guard UNPUBLISHED work, so a bare
        // successful settle does NOT license deleting them. Delete only when the
        // run completed AND the work is durable (pushed, or nothing to publish)
        // AND the working tree is clean AND the checkout was not retained.
        // Completed + pushed commits + clean tree -> durable, safe to delete.
        assert!(checkpoint_deletion_durable(true, false, true, true, true));
        // Completed + commits but NOT pushed -> the commits live only in the
        // soon-reaped run dir; PRESERVE the checkpoint.
        assert!(!checkpoint_deletion_durable(true, false, false, true, true));
        // Completed with nothing to publish + clean tree -> no work at risk, safe.
        assert!(checkpoint_deletion_durable(true, false, false, false, true));
        // Retained checkout (stranded work / inconclusive scan) -> PRESERVE even
        // though commits were pushed.
        assert!(!checkpoint_deletion_durable(true, true, true, true, true));
        // Not a successful settle -> never delete.
        assert!(!checkpoint_deletion_durable(
            false, false, true, false, true
        ));
        // Uncommitted edits remain (dirty tree) even though commits were pushed:
        // those edits exist ONLY in the WIP checkpoint, so PRESERVE it.
        assert!(!checkpoint_deletion_durable(true, false, true, true, false));
        // Uncommitted-only work (no commit, dirty tree) -> PRESERVE: `!has_commits`
        // does not prove the tree is clean.
        assert!(!checkpoint_deletion_durable(
            true, false, false, false, false
        ));
    }

    #[cfg(unix)]
    #[test]
    fn retention_marker_is_written_even_when_keep_runs_keeps_the_dir() {
        // Regression for the retention-marker-vs-`--keep-runs` finding (HIGH):
        // the reapability DECISION and its durable marker must run for EVERY
        // completed run — `--keep-runs` gates only the actual reap, NOT the
        // marker. Otherwise a non-reapable run whose dir `--keep-runs` kept is
        // left UNMARKED, and if `jobs.complete` then fails or is fenced the
        // redelivered job key's `prepare_run_dir` wipes the unmarked dir,
        // destroying the only copy of the unpushed work despite both the
        // retention decision and `--keep-runs`.
        //
        // `execute` is not directly drivable in a unit test, so this pins the
        // decision boundary the fix relies on: a non-reapable verdict
        // (`may_reap_completed_run` == false) is reached INDEPENDENTLY of
        // `keep_runs`, and the marker it must write makes a later redelivery's
        // prepare DEFER the wipe (quarantine) instead of destroying the work.
        // The decision is a pure function of (provisioned, has_commits, pushed,
        // retain, workspace_clean) — no `keep_runs` input — so a non-reapable
        // verdict is reached whether or not `--keep-runs` is set.
        assert!(
            !may_reap_completed_run(true, true, false, false, true),
            "an unpushed committing run is non-reapable regardless of --keep-runs"
        );
        // ... and the marker written on that verdict is what a redelivery's
        // prepare honours: a dir carrying it is set aside (quarantined), not
        // wiped, so the retained work survives.
        let runs = unique_tmp("keepruns-marker");
        let run = runs.join("77");
        std::fs::create_dir_all(&run).unwrap();
        std::fs::write(run.join(RETENTION_MARKER), b"retained\n").unwrap();
        std::fs::write(run.join("only-copy.txt"), b"unpushed work").unwrap();
        let root = crate::saferoot::DirHandle::open_or_create_root_nofollow(&runs, 0o700).unwrap();
        quarantine_retained_run_dir(&root, std::ffi::OsStr::new("77"))
            .expect("the marker lookup must not error on a readable dir");
        // The original name is gone (renamed aside) and exactly one quarantine
        // sibling survives, still holding the retained work.
        assert!(
            !run.exists(),
            "the marker-carrying dir must be renamed aside, not left in place to be wiped"
        );
        let quarantine: Vec<_> = std::fs::read_dir(&runs)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("77.retained-"))
            .collect();
        assert_eq!(
            quarantine.len(),
            1,
            "the retained checkout must be set aside as exactly one quarantine sibling"
        );
        assert!(
            quarantine[0].path().join("only-copy.txt").exists(),
            "the retained work must survive redelivery because the marker was written"
        );
        std::fs::remove_dir_all(&runs).ok();
    }

    #[test]
    fn finalize_retain_flag_forces_retention() {
        // `retain` is finalize's stranded-work / incomplete-scan signal. It must
        // force retention INDEPENDENTLY of the HEAD compare: a side-branch or
        // detached commit that is then abandoned leaves the final HEAD unchanged
        // (so `has_commits` reads false) while the only copy of that work sits in
        // the run dir — the HEAD compare alone would reap it.
        assert!(!may_reap_completed_run(true, false, false, true, true));
        assert!(!may_reap_completed_run(true, true, false, true, true));
        // Even a pushed run is retained when finalize flagged an incomplete scan.
        assert!(!may_reap_completed_run(true, true, true, true, true));
    }

    #[cfg(unix)]
    #[test]
    fn canonicalize_existing_base_resolves_platform_symlink_in_base() {
        // A PLATFORM symlink in the existing base (macOS `/var` -> `/private/var`)
        // must be resolved so the no-follow ancestor checks do not reject a
        // legitimate temp root, while a not-yet-created leaf is left unresolved.
        let uniq = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let base = std::env::temp_dir().join(format!("nano-canon-{uniq}"));
        let real = base.join("real-base");
        std::fs::create_dir_all(&real).unwrap();
        let link = base.join("link-base");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        // The not-yet-created worker leaf under a symlinked base resolves the
        // base symlink but keeps the leaf literal (unresolved).
        let requested = link.join("rust-worker-123");
        let resolved = canonicalize_existing_base(&requested).unwrap();
        let want = std::fs::canonicalize(&real)
            .unwrap()
            .join("rust-worker-123");
        assert_eq!(resolved, want);
        // The leaf was NOT created or resolved through a planted link.
        assert!(!resolved.exists());

        // After the checks, the ancestor walk over the canonical path passes
        // (the platform link is gone) and a real leaf can be created.
        reject_symlink(&resolved).unwrap();
        reject_symlinked_ancestors(&resolved).unwrap();

        std::fs::remove_dir_all(&base).ok();
    }

    #[cfg(unix)]
    #[test]
    fn runs_leaf_swapped_to_symlink_after_create_is_rejected_not_followed() {
        // Regression for the run-dir setup in `work::run`: after the worker leaf
        // is created, a same-UID process could swap it for a symlink before first
        // use. The post-create re-validation must REJECT that swapped leaf
        // (no-follow `reject_symlink`), not FOLLOW it to the attacker target as a
        // bare `std::fs::canonicalize` would — which this test also demonstrates.
        let uniq = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let base = std::env::temp_dir().join(format!("nano-leafswap-{uniq}"));
        std::fs::create_dir_all(&base).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();

        // The attacker-chosen target the swapped leaf points at (outside the leaf).
        let outside = base.join("attacker-target");
        std::fs::create_dir_all(&outside).unwrap();

        // The legitimate leaf is created, then swapped for a symlink to `outside`.
        let leaf = base.join("rust-worker-123");
        std::fs::create_dir_all(&leaf).unwrap();
        std::fs::remove_dir(&leaf).unwrap();
        std::os::unix::fs::symlink(&outside, &leaf).unwrap();

        // The fix: no-follow re-validation rejects the swapped leaf.
        assert!(
            reject_symlink(&leaf).is_err(),
            "a leaf swapped to a symlink after create must be rejected no-follow"
        );

        // The bug it replaced: `canonicalize` would FOLLOW the swap to the
        // attacker target, and a subsequent no-follow check on that (real) target
        // would pass — redirecting the run/sweep root outside the workspace.
        let followed = std::fs::canonicalize(&leaf).unwrap();
        assert_eq!(
            followed,
            std::fs::canonicalize(&outside).unwrap(),
            "canonicalize follows the swapped leaf to the attacker target (the bug)"
        );
        assert!(
            reject_symlink(&followed).is_ok(),
            "the followed target is a real dir, so a post-canonicalize check would wrongly pass"
        );

        std::fs::remove_dir_all(&base).ok();
    }

    #[cfg(unix)]
    #[test]
    fn canonicalize_existing_base_rejects_precreated_symlink_leaf() {
        // Regression for the run-dir setup in `work::run`: an attacker who
        // predicts the worker PID can pre-create the `rust-worker-<pid>` leaf as
        // a symlink before the worker starts. Canonicalizing the *whole* path
        // would follow that planted leaf to its target, so the no-follow checks
        // inspect the (real) target and pass — redirecting provisioning/sweeping
        // outside the configured root. `work::run` now canonicalizes only the
        // PARENT and re-appends the leaf unresolved, so the leaf stays literal
        // and `reject_symlink` rejects the planted link.
        let uniq = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let base = std::env::temp_dir().join(format!("nano-leafpre-{uniq}"));
        std::fs::create_dir_all(&base).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();

        // The attacker-chosen target (outside the leaf) the planted link points at.
        let outside = base.join("attacker-target");
        std::fs::create_dir_all(&outside).unwrap();
        // Pre-create the worker leaf as a symlink to that target.
        let requested = base.join("rust-worker-123");
        std::os::unix::fs::symlink(&outside, &requested).unwrap();

        // The fix (as `work::run` applies it): canonicalize only the parent, then
        // re-append the leaf. The leaf is left unresolved (still the planted
        // link), so the no-follow check rejects it.
        let parent = canonicalize_existing_base(requested.parent().unwrap()).unwrap();
        let resolved = parent.join(requested.file_name().unwrap());
        assert_eq!(
            resolved, requested,
            "re-appending the leaf to the canonical parent keeps the planted link literal"
        );
        assert!(
            reject_symlink(&resolved).is_err(),
            "the pre-created symlink leaf must be rejected no-follow"
        );

        // The bug it replaced: canonicalizing the whole path follows the planted
        // leaf to the attacker target, which a no-follow check would then accept.
        let followed = canonicalize_existing_base(&requested).unwrap();
        assert_eq!(
            followed,
            std::fs::canonicalize(&outside).unwrap(),
            "whole-path canonicalize follows the planted leaf to the attacker target (the bug)"
        );
        assert!(
            reject_symlink(&followed).is_ok(),
            "the followed target is a real dir, so the check would wrongly pass"
        );

        std::fs::remove_dir_all(&base).ok();
    }

    #[cfg(unix)]
    #[test]
    fn reject_symlinked_ancestors_below_rejects_user_tail_but_spares_anchor() {
        // Regression for `work::run`: canonicalizing the configurable run-dir
        // parent resolves EVERY existing symlink in it — including a planted
        // ancestor (`--runs-dir /shared/link/runs` with `link` -> an attacker
        // target) — so the no-follow checks then inspect only the canonical
        // target and pass, redirecting the workspace and the stale-run sweep.
        // The fix validates the ORIGINAL path no-follow at/below a trusted
        // anchor BEFORE canonicalizing, so the planted link is rejected, while
        // a PLATFORM symlink in the anchor itself (macOS `/var`) is spared.
        let uniq = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let base = std::env::temp_dir().join(format!("nano-below-{uniq}"));
        std::fs::create_dir_all(&base).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();

        // Trusted anchor (stands in for the state home / temp base).
        let anchor = base.join("anchor");
        std::fs::create_dir_all(&anchor).unwrap();
        // A planted symlink in the operator-controlled tail below the anchor.
        let outside = base.join("attacker-target");
        std::fs::create_dir_all(&outside).unwrap();
        let planted = anchor.join("link");
        std::os::unix::fs::symlink(&outside, &planted).unwrap();
        let requested = planted.join("rust-worker-123");

        // The planted ancestor below the anchor is rejected on the ORIGINAL path.
        assert!(
            reject_symlinked_ancestors_below(&requested, &anchor).is_err(),
            "a planted symlink below the trusted anchor must be rejected no-follow"
        );
        // ...even though canonicalizing it would silently follow to the target.
        assert_eq!(
            std::fs::canonicalize(requested.parent().unwrap()).unwrap(),
            std::fs::canonicalize(&outside).unwrap(),
            "canonicalize follows the planted ancestor (the bypass being prevented)"
        );

        // A clean tail below the anchor passes.
        let clean = anchor.join("real").join("rust-worker-123");
        std::fs::create_dir_all(clean.parent().unwrap()).unwrap();
        assert!(reject_symlinked_ancestors_below(&clean, &anchor).is_ok());

        // A symlink IN the anchor itself is spared (the platform-link case): the
        // walk stops at the anchor and does not inspect the anchor's own type.
        let real_anchor = base.join("real-anchor");
        std::fs::create_dir_all(&real_anchor).unwrap();
        let platform_anchor = base.join("platform-anchor");
        std::os::unix::fs::symlink(&real_anchor, &platform_anchor).unwrap();
        let under = platform_anchor.join("rust-worker-123");
        assert!(
            reject_symlinked_ancestors_below(&under, &platform_anchor).is_ok(),
            "a platform symlink in the trusted anchor must not be rejected"
        );

        std::fs::remove_dir_all(&base).ok();
    }

    // Regression: the OUTER per-job task must be wrapped so that dropping it
    // ABORTS (never detaches) the spawned job. A bare `tokio::JoinHandle` drop
    // detaches its task, so if the slot's own task were aborted (e.g. the
    // daemon's drain grace expired and `drain_within_deadline` aborted this
    // slot's handle) the in-flight job — and its agent still writing under
    // `runs_dir` — would keep running after teardown. `AbortOnDrop` is the guard
    // that prevents that; prove its drop cancels a never-ending task.
    #[cfg(unix)]
    #[tokio::test]
    async fn abort_on_drop_cancels_the_task_rather_than_detaching_it() {
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag2 = flag.clone();
        let guard = AbortOnDrop(tokio::spawn(async move {
            // Run "forever"; only an abort should end this. If it were merely
            // detached it would survive the drop and eventually set the flag.
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            flag2.store(true, std::sync::atomic::Ordering::SeqCst);
        }));
        let handle = guard.0.abort_handle();
        assert!(!handle.is_finished(), "task should still be running");
        drop(guard);
        // Give the runtime a moment to process the abort.
        for _ in 0..100 {
            if handle.is_finished() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            handle.is_finished(),
            "dropping AbortOnDrop must abort the task, not detach it"
        );
        assert!(
            !flag.load(std::sync::atomic::Ordering::SeqCst),
            "the aborted task body must not have run to completion"
        );
    }
}
