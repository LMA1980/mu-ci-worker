use chrono::Utc;
use mu_ci_ipc::{
    encode_log_batch, LogEntry, SccacheMode, SecurityGrantDenied, StageDispatchTask,
    TypedTaskInvocation,
};
use mu_ci_isolation::{
    CgroupEnforcementMode, CgroupLease, IsolationBackend, KernelSandbox,
    SandboxBackendKind as MuBackendKind,
};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tracing::{error, info, warn};

use crate::config::{is_safe_repo_name, WorkerConfig};
use crate::sandbox::WorkerSandboxRunner;
use crate::telemetry_emitter::{
    convert_metrics_to_benchmark_entries, convert_metrics_to_test_entries,
    extract_crate_name_from_invocation, BenchmarkRunEntry, HardwareProfile, OtelSpanEntry,
    StageSpanOutcome, StageTraceSession, TelemetryEmitter, TestCaseRunEntry,
};

/// Canonical execution and validation errors for the worker stage runner.
#[derive(thiserror::Error, Debug)]
pub enum RunnerError {
    #[error("Prohibited shell invocation detected for tool '{tool}': {reason}")]
    ProhibitedShellInvocation { tool: String, reason: String },

    #[error("Tool validation error: {0}")]
    ToolValidation(#[from] mu_ci_tools::ToolValidationError),

    #[error("Tool build error: {0}")]
    ToolBuild(#[from] mu_ci_tools::ToolBuildError),

    #[error("Sandbox isolation error: {0}")]
    Isolation(#[from] mu_ci_isolation::IsolationError),

    #[error("Security grant denied: {0:?}")]
    SecurityGrantDenied(Box<SecurityGrantDenied>),

    #[error("Stage execution error: {0}")]
    Execution(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Strict enforcement forbidding shell wrappers and shell interpreter invocations.
///
/// Sub-task #25: Rejects any invocation in v3 typed mode where `tool_name` or `argv[0]` is a shell interpreter,
/// `sh`, `zsh`, `dash`, `ksh`, `/bin/sh`, `/usr/bin/env` wrapping a shell,
/// or where `argv` contains `-c` for a shell binary.
pub fn validate_no_shell_invocation(tool_name: &str, argv: &[OsString]) -> Result<(), RunnerError> {
    let is_prohibited_shell = |token: &str| -> bool {
        let lower = token.trim().to_ascii_lowercase();
        if mu_ci_tools::is_prohibited_shell_wrapper(&lower) {
            return true;
        }
        let file_name = Path::new(&lower)
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        !file_name.is_empty() && mu_ci_tools::is_prohibited_shell_wrapper(&file_name)
    };

    let tool_trimmed = tool_name.trim();
    if is_prohibited_shell(tool_trimmed) {
        return Err(RunnerError::ProhibitedShellInvocation {
            tool: tool_name.to_string(),
            reason: format!(
                "tool_name '{tool_name}' directly specifies a prohibited shell binary or wrapper"
            ),
        });
    }

    if argv.is_empty() {
        return Ok(());
    }

    let bin_str = argv[0].to_string_lossy().to_string();
    let bin_trimmed = bin_str.trim();

    if is_prohibited_shell(bin_trimmed) {
        return Err(RunnerError::ProhibitedShellInvocation {
            tool: tool_name.to_string(),
            reason: format!("argv[0] '{bin_str}' is a prohibited shell interpreter"),
        });
    }

    let bin_lower = bin_trimmed.to_ascii_lowercase();
    let bin_name = Path::new(&bin_lower)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| bin_lower.clone());

    // Check for /usr/bin/env wrapping a shell
    if bin_name == "env" || bin_lower == "/usr/bin/env" {
        for arg in &argv[1..] {
            let arg_s = arg.to_string_lossy();
            if is_prohibited_shell(&arg_s) {
                return Err(RunnerError::ProhibitedShellInvocation {
                    tool: tool_name.to_string(),
                    reason: format!("/usr/bin/env wraps a prohibited shell binary '{arg_s}'"),
                });
            }
        }
    }

    // Check if argv contains '-c' for a shell binary or interpreter
    let has_dash_c = argv.iter().any(|a| a == "-c");
    let is_shell = is_prohibited_shell(bin_trimmed);

    if has_dash_c && is_shell {
        return Err(RunnerError::ProhibitedShellInvocation {
            tool: tool_name.to_string(),
            reason: format!("shell binary '{bin_str}' invoked with '-c' command string"),
        });
    }

    // Also check for subcommands/arguments that invoke a shell with -c
    for window in argv.windows(2) {
        let first = window[0].to_string_lossy();
        let second = window[1].to_string_lossy();
        if is_prohibited_shell(&first) && second == "-c" {
            return Err(RunnerError::ProhibitedShellInvocation {
                tool: tool_name.to_string(),
                reason: format!("shell '{first}' invoked with '-c' argument"),
            });
        }
    }

    Ok(())
}

/// Validates that an identifier (job_id, stage_id) consists strictly of safe characters
/// and contains no path traversal sequences or directory separators.
pub fn is_safe_identifier(id: &str) -> bool {
    let id = id.trim();
    if id.is_empty()
        || id.contains('/')
        || id.contains('\\')
        || id.contains("..")
        || id.contains('\0')
    {
        return false;
    }
    id.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

/// Sanitizes an input string to be safely used as a single path component.
pub fn sanitize_path_segment(input: &str) -> String {
    let sanitized: String = input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "unknown".to_string()
    } else {
        sanitized
    }
}

/// Validates that `rel_working_dir` is a strictly relative sub-path within `stage_dir`,
/// containing no parent traversals ('..'), root components, or symlink escapes.
pub fn validate_and_resolve_working_dir(
    stage_dir: &Path,
    rel_working_dir: Option<&str>,
) -> Result<PathBuf, String> {
    let rel = match rel_working_dir {
        None => return Ok(stage_dir.to_path_buf()),
        Some(s) => s.trim(),
    };

    if rel.is_empty() || rel == "." || rel == "./" {
        return Ok(stage_dir.to_path_buf());
    }

    if rel.contains('\0') {
        return Err("Invalid working_dir: contains null byte".to_string());
    }

    let rel_path = Path::new(rel);

    // Reject absolute paths
    if rel_path.is_absolute() || rel.starts_with('/') || rel.starts_with('\\') {
        return Err(format!(
            "Invalid working_dir '{}': Absolute paths are forbidden",
            rel
        ));
    }

    // Reject parent traversal (..) and root components
    for comp in rel_path.components() {
        match comp {
            std::path::Component::Normal(_) => {}
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                return Err(format!(
                    "Invalid working_dir '{}': Path traversal ('..') / parent directory is forbidden",
                    rel
                ));
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return Err(format!(
                    "Invalid working_dir '{}': root or prefix components are forbidden",
                    rel
                ));
            }
        }
    }

    let resolved = stage_dir.join(rel_path);

    // Lexical boundary check
    if !resolved.starts_with(stage_dir) {
        return Err(format!(
            "Invalid working_dir '{}': resolved path '{}' escapes stage directory '{}'",
            rel,
            resolved.display(),
            stage_dir.display()
        ));
    }

    // Verify canonical path against symlink escape if both exist
    if stage_dir.exists() && resolved.exists() {
        if let (Ok(real_stage), Ok(real_resolved)) =
            (stage_dir.canonicalize(), resolved.canonicalize())
        {
            if !real_resolved.starts_with(&real_stage) {
                return Err(format!(
                    "Invalid working_dir '{}': canonical path '{}' escapes canonical stage directory '{}'",
                    rel,
                    real_resolved.display(),
                    real_stage.display()
                ));
            }
        }
    }

    Ok(resolved)
}

#[derive(Debug, Clone, Copy)]
struct ExecutionContext {
    start_time: chrono::DateTime<Utc>,
    build_jobs: u32,
}

pub struct StageRunner {
    config: WorkerConfig,
    sandbox_runner: WorkerSandboxRunner,
    telemetry_emitter: TelemetryEmitter,
    #[cfg(test)]
    bypass_task_sandbox_for_unit_test: bool,
}

#[derive(Debug, Clone)]
pub struct StageExecutionResult {
    pub exit_code: i32,
    pub duration_secs: u64,
    #[allow(dead_code)]
    pub pid: u32,
    pub error_message: Option<String>,
    pub security_grant_denied: Option<SecurityGrantDenied>,
    pub traceparent: Option<String>,
    pub child_span: Option<OtelSpanEntry>,
    pub test_case_runs: Vec<TestCaseRunEntry>,
    pub benchmark_runs: Vec<BenchmarkRunEntry>,
}

impl StageExecutionResult {
    fn failed_early(
        session: &StageTraceSession,
        exit_code: i32,
        duration_secs: u64,
        pid: u32,
        error_message: String,
        security_grant_denied: Option<SecurityGrantDenied>,
    ) -> Self {
        let child_span = session.finish_span(exit_code, Some(&error_message));
        Self {
            exit_code,
            duration_secs,
            pid,
            error_message: Some(error_message),
            security_grant_denied,
            traceparent: Some(session.echo_traceparent.clone()),
            child_span: Some(child_span),
            test_case_runs: Vec::new(),
            benchmark_runs: Vec::new(),
        }
    }
}

/// Maps a POSIX signal number to its canonical name for process diagnostics.
#[cfg(unix)]
fn unix_signal_name(sig: i32) -> Option<&'static str> {
    match sig {
        libc::SIGHUP => Some("SIGHUP"),
        libc::SIGINT => Some("SIGINT"),
        libc::SIGQUIT => Some("SIGQUIT"),
        libc::SIGILL => Some("SIGILL"),
        libc::SIGTRAP => Some("SIGTRAP"),
        libc::SIGABRT => Some("SIGABRT"),
        libc::SIGBUS => Some("SIGBUS"),
        libc::SIGFPE => Some("SIGFPE"),
        libc::SIGKILL => Some("SIGKILL"),
        libc::SIGUSR1 => Some("SIGUSR1"),
        libc::SIGSEGV => Some("SIGSEGV"),
        libc::SIGUSR2 => Some("SIGUSR2"),
        libc::SIGPIPE => Some("SIGPIPE"),
        libc::SIGALRM => Some("SIGALRM"),
        libc::SIGTERM => Some("SIGTERM"),
        libc::SIGSYS => Some("SIGSYS"),
        libc::SIGXCPU => Some("SIGXCPU"),
        libc::SIGXFSZ => Some("SIGXFSZ"),
        _ => None,
    }
}

/// Resolves a completed [`std::process::ExitStatus`] into a canonical exit code (`128 + sig`
/// on Unix signal kills) and a diagnostic error message when non-zero.
#[must_use]
pub fn resolve_exit_status(
    tool_name: &str,
    status: std::process::ExitStatus,
) -> (i32, Option<String>) {
    if let Some(code) = status.code() {
        if code == 0 {
            return (0, None);
        }
        return (
            code,
            Some(format!("Tool '{tool_name}' exited with status code {code}")),
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            let code = 128_i32.saturating_add(sig);
            let core_note = if status.core_dumped() {
                " (core dumped)"
            } else {
                ""
            };
            let msg = match unix_signal_name(sig) {
                Some(name) => format!(
                    "Tool '{tool_name}' terminated by signal {sig} ({name}){core_note} (exit code {code})"
                ),
                None => format!(
                    "Tool '{tool_name}' terminated by signal {sig}{core_note} (exit code {code})"
                ),
            };
            return (code, Some(msg));
        }
    }

    (
        -1,
        Some(format!(
            "Tool '{tool_name}' exited with unknown status (no exit code or signal)"
        )),
    )
}

fn current_cancel_reason(
    cancel_rx: &Option<tokio::sync::watch::Receiver<Option<String>>>,
) -> Option<String> {
    cancel_rx.as_ref().and_then(|rx| rx.borrow().clone())
}

async fn wait_for_cancel_signal(
    cancel_rx: &mut Option<tokio::sync::watch::Receiver<Option<String>>>,
) -> String {
    let Some(rx) = cancel_rx.as_mut() else {
        return std::future::pending().await;
    };
    loop {
        if let Some(reason) = rx.borrow().clone() {
            return reason;
        }
        if rx.changed().await.is_err() {
            return std::future::pending().await;
        }
    }
}

/// Terminates the entire child process group (`-pid` on Unix) via `SIGTERM`,
/// escalating to `SIGKILL` after a short grace period, and reaps `child`.
async fn terminate_child_process_group(child: &mut tokio::process::Child, pid: u32) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }

    #[cfg(unix)]
    if let Some(raw_pid) = i32::try_from(pid).ok().filter(|&p| p > 0) {
        unsafe {
            let _ = libc::kill(-raw_pid, libc::SIGTERM);
            let _ = libc::kill(raw_pid, libc::SIGTERM);
        }
        if timeout(Duration::from_millis(200), child.wait())
            .await
            .is_ok()
        {
            // Ensure any background grandchild sharing the process group is terminated.
            unsafe {
                let _ = libc::kill(-raw_pid, libc::SIGKILL);
            }
            return;
        }
        unsafe {
            let _ = libc::kill(-raw_pid, libc::SIGKILL);
            let _ = libc::kill(raw_pid, libc::SIGKILL);
        }
    }

    let _ = child.kill().await;
    let _ = timeout(Duration::from_secs(2), child.wait()).await;
}

/// Drains `out_handle` and `err_handle` after process termination with a bounded timeout,
/// escalating to `SIGKILL` on `-pid` if a grandchild keeps stdio pipes open past `150ms`.
async fn drain_stdio_after_termination(
    out_handle: tokio::task::JoinHandle<Vec<u8>>,
    err_handle: tokio::task::JoinHandle<Vec<u8>>,
    pid: u32,
    drain_timeout: Duration,
) -> (Vec<u8>, Vec<u8>) {
    let out_abort = out_handle.abort_handle();
    let err_abort = err_handle.abort_handle();
    let mut join_fut = std::pin::pin!(async move {
        let (out_res, err_res) = tokio::join!(out_handle, err_handle);
        (out_res.unwrap_or_default(), err_res.unwrap_or_default())
    });

    if pid == 0 {
        return match timeout(drain_timeout, &mut join_fut).await {
            Ok(res) => res,
            Err(_) => {
                out_abort.abort();
                err_abort.abort();
                (Vec::new(), Vec::new())
            }
        };
    }

    tokio::select! {
        res = &mut join_fut => res,
        _ = tokio::time::sleep(Duration::from_millis(150)) => {
            #[cfg(unix)]
            if let Some(raw_pid) = i32::try_from(pid).ok().filter(|&p| p > 0) {
                unsafe {
                    let _ = libc::kill(-raw_pid, libc::SIGKILL);
                    let _ = libc::kill(raw_pid, libc::SIGKILL);
                }
            }
            match timeout(drain_timeout, &mut join_fut).await {
                Ok(res) => res,
                Err(_) => {
                    out_abort.abort();
                    err_abort.abort();
                    (Vec::new(), Vec::new())
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_and_collect_metrics(
    config: &WorkerConfig,
    adapter: &dyn mu_ci_tools::ToolAdapter,
    task: &StageDispatchTask,
    inv: &TypedTaskInvocation,
    stdout_bytes: &[u8],
    stderr_bytes: &[u8],
    exit_code: i32,
    trace_session: &mut StageTraceSession,
    all_test_runs: &mut Vec<TestCaseRunEntry>,
    all_bench_runs: &mut Vec<BenchmarkRunEntry>,
) {
    let parse_start = std::time::Instant::now();
    let parsed = match adapter.parse_metrics(stdout_bytes, stderr_bytes, exit_code) {
        Ok(m) => Ok(m),
        Err(mu_ci_tools::MetricParseError::InvalidUtf8) => {
            let lossy_out = String::from_utf8_lossy(stdout_bytes);
            let lossy_err = String::from_utf8_lossy(stderr_bytes);
            adapter.parse_metrics(lossy_out.as_bytes(), lossy_err.as_bytes(), exit_code)
        }
        Err(e) => Err(e),
    };
    if let Ok(metrics) = parsed {
        let now_ns = Utc::now()
            .timestamp_nanos_opt()
            .unwrap_or(trace_session.start_time_unix_nano);
        let inv_hw = HardwareProfile::detect(config, task, Some(inv));
        let crate_name = extract_crate_name_from_invocation(inv, &task.repo_name);
        all_test_runs.extend(convert_metrics_to_test_entries(
            &metrics,
            task,
            &crate_name,
            &inv.tool_name,
            &config.node_id,
            &inv_hw,
            now_ns,
        ));
        all_bench_runs.extend(convert_metrics_to_benchmark_entries(
            &metrics,
            task,
            &crate_name,
            &config.node_id,
            &inv_hw,
            now_ns,
        ));
    }
    trace_session.record_metric_parse_ns(parse_start.elapsed().as_nanos() as u64);
}

/// Helper creating a ToolRegistry equipped with built-in adapters and extended flag support for worker diagnostics.
fn build_worker_tool_registry() -> mu_ci_tools::ToolRegistry {
    let mut registry = mu_ci_tools::ToolRegistry::with_builtin_adapters();

    struct WorkerCargoFmtAdapter;
    impl mu_ci_tools::ToolAdapter for WorkerCargoFmtAdapter {
        fn name(&self) -> &'static str {
            "cargo-fmt"
        }

        fn validate(
            &self,
            inv: &mu_ci_tools::ToolInvocation,
        ) -> Result<(), mu_ci_tools::ToolValidationError> {
            mu_ci_tools::validate_invocation_base(inv)?;
            let has_version = inv.args.iter().any(|a| a == "--version");
            if has_version {
                for arg in &inv.args {
                    match arg.as_str() {
                        "--all" | "--check" | "--version" => {}
                        _ => return mu_ci_tools::adapters::CargoFmtAdapter.validate(inv),
                    }
                }
                Ok(())
            } else {
                mu_ci_tools::adapters::CargoFmtAdapter.validate(inv)
            }
        }

        fn build_argv(
            &self,
            inv: &mu_ci_tools::ToolInvocation,
        ) -> Result<Vec<OsString>, mu_ci_tools::ToolBuildError> {
            self.validate(inv)?;
            let mut argv = vec![OsString::from("cargo"), OsString::from("fmt")];
            for arg in &inv.args {
                argv.push(OsString::from(arg));
            }
            Ok(argv)
        }

        fn sandbox_profile(
            &self,
            inv: &mu_ci_tools::ToolInvocation,
        ) -> mu_ci_tools::adapter::SandboxProfileRequirement {
            let mut profile = mu_ci_tools::adapters::CargoFmtAdapter.sandbox_profile(inv);
            if inv.args.iter().any(|a| a == "--version") {
                profile.writable_dirs = Vec::new();
            }
            profile
        }

        fn parse_metrics(
            &self,
            stdout: &[u8],
            stderr: &[u8],
            exit_code: i32,
        ) -> Result<mu_ci_tools::adapter::ToolExecutionMetrics, mu_ci_tools::MetricParseError>
        {
            mu_ci_tools::adapters::CargoFmtAdapter.parse_metrics(stdout, stderr, exit_code)
        }
    }

    registry.register(Arc::new(WorkerCargoFmtAdapter));
    registry
}

fn enforce_task_sandbox_from_env() -> bool {
    crate::config::first_non_empty_env(&[
        "MU_CI_WORKER_ENFORCE_TASK_SANDBOX",
        "ACTION_RUNNER_ENFORCE_TASK_SANDBOX",
    ])
    .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
    .unwrap_or(cfg!(target_os = "linux"))
}

fn resolve_executable_in_env(
    program: &str,
    env_overrides: &std::collections::BTreeMap<String, String>,
) -> String {
    if program.contains('/') {
        return program.to_string();
    }
    let path_var = env_overrides
        .get("PATH")
        .cloned()
        .or_else(|| std::env::var("PATH").ok())
        .unwrap_or_default();
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(program);
        if candidate.is_file() {
            return candidate.to_string_lossy().into_owned();
        }
    }
    program.to_string()
}

fn write_launch_request_file(
    base_dir: &Path,
    task_id: &str,
    req: &mu_ci_isolation::SandboxLaunchRequest,
) -> Result<PathBuf, std::io::Error> {
    let safe_id = sanitize_path_segment(task_id);
    let req_path = base_dir.join(format!("launch-{safe_id}-{}.json", std::process::id()));
    let json = serde_json::to_vec(req)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    std::fs::write(&req_path, json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&req_path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(req_path)
}

fn cgroup_enforcement_mode_from_env() -> CgroupEnforcementMode {
    let required = crate::config::first_non_empty_env(&[
        "MU_CI_WORKER_REQUIRE_CGROUP",
        "ACTION_RUNNER_REQUIRE_CGROUP",
    ])
    .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
    .unwrap_or(false);
    if required {
        CgroupEnforcementMode::Required
    } else {
        CgroupEnforcementMode::BestEffortWithRlimitFallback
    }
}

/// Rewrites legacy `/var/lib/action-runner` env-var prefixes (such as `TMPDIR`
/// in existing workflows) to the active canonical worker state root.
fn translate_state_env_value(val: &str, workspace_dir: &Path) -> String {
    const LEGACY_ROOT: &str = "/var/lib/action-runner";
    const CANONICAL_ROOT: &str = "/var/lib/mu-ci-worker";

    let rest = if val == LEGACY_ROOT {
        ""
    } else if let Some(suffix) = val.strip_prefix("/var/lib/action-runner/") {
        suffix
    } else {
        return val.to_string();
    };

    let active_root = workspace_dir
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| *n == "workspace")
        .and_then(|_| workspace_dir.parent())
        .or_else(|| {
            #[cfg(not(miri))]
            {
                let p = Path::new(CANONICAL_ROOT);
                if p.exists() {
                    return Some(p);
                }
            }
            None
        });

    let Some(root) = active_root else {
        return val.to_string();
    };
    if root == Path::new(LEGACY_ROOT) {
        return val.to_string();
    }
    let should_rewrite = root == Path::new(CANONICAL_ROOT) || {
        #[cfg(not(miri))]
        {
            !Path::new(LEGACY_ROOT).exists() && root.exists()
        }
        #[cfg(miri)]
        {
            false
        }
    };
    if !should_rewrite {
        return val.to_string();
    }

    let root_str = root.to_string_lossy();
    let trimmed = root_str.trim_end_matches('/');
    if rest.is_empty() {
        trimmed.to_string()
    } else {
        format!("{trimmed}/{rest}")
    }
}

impl StageRunner {
    pub fn new(config: WorkerConfig) -> Self {
        let sandbox_runner = WorkerSandboxRunner::new(config.node_id.clone(), config.arch.clone())
            .with_workspace_dir(config.workspace_dir.clone());
        let telemetry_emitter = TelemetryEmitter::from_env().with_tls(
            config.tls_ca_path.clone(),
            config.tls_cert_path.clone(),
            config.tls_key_path.clone(),
        );
        Self {
            config,
            sandbox_runner,
            telemetry_emitter,
            #[cfg(test)]
            bypass_task_sandbox_for_unit_test: false,
        }
    }

    pub fn with_sandbox_runner(config: WorkerConfig, sandbox_runner: WorkerSandboxRunner) -> Self {
        let sandbox_runner = if sandbox_runner.workspace_dir.is_none() {
            sandbox_runner.with_workspace_dir(config.workspace_dir.clone())
        } else {
            sandbox_runner
        };
        let telemetry_emitter = TelemetryEmitter::from_env().with_tls(
            config.tls_ca_path.clone(),
            config.tls_cert_path.clone(),
            config.tls_key_path.clone(),
        );
        Self {
            config,
            sandbox_runner,
            telemetry_emitter,
            #[cfg(test)]
            bypass_task_sandbox_for_unit_test: false,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_bypass_task_sandbox_for_unit_test(mut self, bypass: bool) -> Self {
        self.bypass_task_sandbox_for_unit_test = bypass;
        self
    }

    const fn should_bypass_task_sandbox_for_unit_test(&self) -> bool {
        #[cfg(test)]
        {
            self.bypass_task_sandbox_for_unit_test
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    #[must_use]
    pub fn with_telemetry_emitter(mut self, telemetry_emitter: TelemetryEmitter) -> Self {
        self.telemetry_emitter = telemetry_emitter;
        self
    }

    pub async fn run_stage(
        &self,
        task: &StageDispatchTask,
        log_tx: mpsc::Sender<Vec<u8>>,
        started_tx: Option<tokio::sync::oneshot::Sender<u32>>,
    ) -> StageExecutionResult {
        self.run_stage_with_cancel(task, log_tx, started_tx, None)
            .await
    }

    pub async fn run_stage_with_cancel(
        &self,
        task: &StageDispatchTask,
        log_tx: mpsc::Sender<Vec<u8>>,
        started_tx: Option<tokio::sync::oneshot::Sender<u32>>,
        mut cancel_rx: Option<tokio::sync::watch::Receiver<Option<String>>>,
    ) -> StageExecutionResult {
        let start_time = Utc::now();
        let stage_hardware = HardwareProfile::detect(&self.config, task, task.tasks.first());
        let mut trace_session =
            StageTraceSession::from_dispatch_task(task, &self.config.node_id, &stage_hardware);
        let node_thread_limit = self.config.max_threads();
        let build_jobs = crate::config::first_parsed_env::<u32>(&[
            "MU_CI_WORKER_THREADS",
            "ACTION_RUNNER_THREADS",
            "CARGO_BUILD_JOBS",
        ])
        .unwrap_or_else(|| {
            if task.threads > 0 {
                task.threads.min(node_thread_limit)
            } else {
                node_thread_limit
            }
        })
        .min(node_thread_limit)
        .max(1);

        info!(
            job_id = %task.job_id,
            stage = %task.stage_id,
            trace_id = %trace_session.trace_id_hex(),
            span_id = %trace_session.span_id_hex(),
            toolchain = ?task.toolchain,
            threads = build_jobs,
            node_max_threads = node_thread_limit,
            tasks_count = task.tasks.len(),
            "Executing stage on worker node"
        );

        // Validate repo_name against path traversal / invalid format
        if !is_safe_repo_name(&task.repo_name) {
            let err_msg = format!(
                "Stage execution rejected: invalid or unsafe repository name '{}'",
                task.repo_name
            );
            error!("{}", err_msg);
            let res = StageExecutionResult::failed_early(&trace_session, -1, 0, 0, err_msg, None);
            if let Some(span) = &res.child_span {
                let _ = self
                    .telemetry_emitter
                    .emit_stage_bundle(std::slice::from_ref(span), &[], &[], &[])
                    .await;
            }
            return res;
        }

        // Validate job_id and stage_id against path traversal
        if !is_safe_identifier(&task.job_id) || !is_safe_identifier(&task.stage_id) {
            let err_msg = format!(
                "Stage execution rejected: unsafe job_id '{}' or stage_id '{}'",
                task.job_id, task.stage_id
            );
            error!("{}", err_msg);
            let res = StageExecutionResult::failed_early(&trace_session, -1, 0, 0, err_msg, None);
            if let Some(span) = &res.child_span {
                let _ = self
                    .telemetry_emitter
                    .emit_stage_bundle(std::slice::from_ref(span), &[], &[], &[])
                    .await;
            }
            return res;
        }

        // Validate working_dir upfront (before workspace creation)
        if let Some(rel) = task.working_dir.as_deref() {
            let dummy = Path::new("/tmp/stage_check");
            if let Err(err_msg) = validate_and_resolve_working_dir(dummy, Some(rel)) {
                error!("{}", err_msg);
                let res =
                    StageExecutionResult::failed_early(&trace_session, -1, 0, 0, err_msg, None);
                if let Some(span) = &res.child_span {
                    let _ = self
                        .telemetry_emitter
                        .emit_stage_bundle(std::slice::from_ref(span), &[], &[], &[])
                        .await;
                }
                return res;
            }
        }

        if let Some(blocked_inv) = task
            .tasks
            .iter()
            .find(|inv| self.config.is_tool_disabled(&inv.tool_name))
        {
            let err_msg = format!(
                "Stage execution rejected: tool '{}' in task '{}' is disabled on worker '{}' (arch '{}')",
                blocked_inv.tool_name,
                blocked_inv.task_id,
                self.config.node_id,
                self.config.arch
            );
            error!("{}", err_msg);
            let res = StageExecutionResult::failed_early(&trace_session, 126, 0, 0, err_msg, None);
            if let Some(span) = &res.child_span {
                let _ = self
                    .telemetry_emitter
                    .emit_stage_bundle(std::slice::from_ref(span), &[], &[], &[])
                    .await;
            }
            return res;
        }

        if let Some(reason) = current_cancel_reason(&cancel_rx) {
            let err_msg = format!("Stage cancelled: {reason}");
            let res = StageExecutionResult::failed_early(&trace_session, 130, 0, 0, err_msg, None);
            if let Some(span) = &res.child_span {
                let _ = self
                    .telemetry_emitter
                    .emit_stage_bundle(std::slice::from_ref(span), &[], &[], &[])
                    .await;
            }
            return res;
        }

        let setup_start = std::time::Instant::now();
        let stage_dir = self.prepare_stage_workspace(task, &log_tx).await;
        trace_session.record_sandbox_setup_ns(setup_start.elapsed().as_nanos() as u64);

        if let Some(reason) = current_cancel_reason(&cancel_rx) {
            let duration_secs = (Utc::now() - start_time).num_seconds().max(0) as u64;
            return self
                .finalize_stage_failure(
                    &stage_dir,
                    &trace_session,
                    StageSpanOutcome::Cancelled,
                    130,
                    duration_secs,
                    0,
                    format!("Stage cancelled: {reason}"),
                    None,
                    Vec::new(),
                    Vec::new(),
                )
                .await;
        }

        if let Err(err_msg) =
            validate_and_resolve_working_dir(&stage_dir, task.working_dir.as_deref())
        {
            error!("{}", err_msg);
            self.cleanup_stage_workspace(&stage_dir).await;
            let res = StageExecutionResult::failed_early(&trace_session, -1, 0, 0, err_msg, None);
            if let Some(span) = &res.child_span {
                let _ = self
                    .telemetry_emitter
                    .emit_stage_bundle(std::slice::from_ref(span), &[], &[], &[])
                    .await;
            }
            return res;
        }

        let ctx = ExecutionContext {
            start_time,
            build_jobs,
        };

        if task.tasks.is_empty() {
            let err_msg = "StageDispatchTask requires non-empty typed tasks".to_string();
            error!(
                job_id = %task.job_id,
                stage_id = %task.stage_id,
                "{}", err_msg
            );
            self.cleanup_stage_workspace(&stage_dir).await;
            let res = StageExecutionResult::failed_early(&trace_session, -1, 0, 0, err_msg, None);
            if let Some(span) = &res.child_span {
                let _ = self
                    .telemetry_emitter
                    .emit_stage_bundle(std::slice::from_ref(span), &[], &[], &[])
                    .await;
            }
            return res;
        }

        self.run_v3_typed_tasks(
            task,
            &stage_dir,
            log_tx,
            started_tx,
            ctx,
            trace_session,
            &mut cancel_rx,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn finalize_stage_failure(
        &self,
        stage_dir: &Path,
        trace_session: &StageTraceSession,
        outcome: StageSpanOutcome,
        exit_code: i32,
        duration_secs: u64,
        pid: u32,
        error_message: String,
        security_grant_denied: Option<SecurityGrantDenied>,
        all_test_runs: Vec<TestCaseRunEntry>,
        all_bench_runs: Vec<BenchmarkRunEntry>,
    ) -> StageExecutionResult {
        self.cleanup_stage_workspace(stage_dir).await;
        let child_span =
            trace_session.finish_span_with_outcome(exit_code, outcome, Some(&error_message));
        let _ = self
            .telemetry_emitter
            .emit_stage_bundle(
                std::slice::from_ref(&child_span),
                &[],
                &all_test_runs,
                &all_bench_runs,
            )
            .await;
        StageExecutionResult {
            exit_code,
            duration_secs,
            pid,
            error_message: Some(error_message),
            security_grant_denied,
            traceparent: Some(trace_session.echo_traceparent.clone()),
            child_span: Some(child_span),
            test_case_runs: all_test_runs,
            benchmark_runs: all_bench_runs,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_tool_process(
        &self,
        mut cmd: Command,
        mut cgroup_lease: Option<CgroupLease>,
        adapter: &dyn mu_ci_tools::ToolAdapter,
        task: &StageDispatchTask,
        inv: &TypedTaskInvocation,
        argv: &[OsString],
        log_tx: &mpsc::Sender<Vec<u8>>,
        started_tx: &mut Option<tokio::sync::oneshot::Sender<u32>>,
        line_counter: &Arc<AtomicU32>,
        trace_session: &mut StageTraceSession,
        cancel_rx: &mut Option<tokio::sync::watch::Receiver<Option<String>>>,
        all_test_runs: &mut Vec<TestCaseRunEntry>,
        all_bench_runs: &mut Vec<BenchmarkRunEntry>,
    ) -> Result<u32, (u32, i32, StageSpanOutcome, String)> {
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        let tool_exec_start = std::time::Instant::now();
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                if let Some(ref mut lease) = cgroup_lease {
                    let _ = lease.kill_and_cleanup();
                }
                let err_msg = format!(
                    "Failed to spawn tool process '{}' ({:?}): {}",
                    inv.tool_name, argv, e
                );
                error!("{}", err_msg);
                return Err((0, -1, StageSpanOutcome::InfraFailure, err_msg));
            }
        };

        let pid = child.id().unwrap_or(0);
        if pid > 0 {
            if let Some(ref lease) = cgroup_lease {
                let _ = lease.attach_pid(pid);
            }
        }
        if let Some(tx) = started_tx.take() {
            let _ = tx.send(pid);
        }

        let spawn_entry = LogEntry {
            timestamp_us: Utc::now().timestamp_micros(),
            job_id: task.job_id.clone(),
            stage_id: task.stage_id.clone(),
            node_id: self.config.node_id.clone(),
            stream: 1,
            line_no: 0,
            content: format!(
                "[ActionRunner-rs] Direct tool process spawned with PID {} ({:?})",
                pid, argv
            ),
        };
        if let Ok(bytes) = encode_log_batch(&[spawn_entry]) {
            let _ = log_tx.send(bytes).await;
        }

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let out_handle = {
            let log_tx = log_tx.clone();
            let node_id = self.config.node_id.clone();
            let job_id = task.job_id.clone();
            let stage_id = task.stage_id.clone();
            let line_counter = line_counter.clone();

            tokio::spawn(async move {
                match stdout {
                    Some(out) => {
                        pump_stream_with_flush_ticker(
                            out,
                            1,
                            job_id,
                            stage_id,
                            node_id,
                            line_counter,
                            log_tx,
                        )
                        .await
                    }
                    None => Vec::new(),
                }
            })
        };

        let err_handle = {
            let log_tx = log_tx.clone();
            let node_id = self.config.node_id.clone();
            let job_id = task.job_id.clone();
            let stage_id = task.stage_id.clone();
            let line_counter = line_counter.clone();

            tokio::spawn(async move {
                match stderr {
                    Some(err) => {
                        pump_stream_with_flush_ticker(
                            err,
                            2,
                            job_id,
                            stage_id,
                            node_id,
                            line_counter,
                            log_tx,
                        )
                        .await
                    }
                    None => Vec::new(),
                }
            })
        };

        enum ChildWaitOutcome {
            Finished(std::io::Result<std::process::ExitStatus>),
            TimedOut,
            Cancelled(String),
        }

        let wait_outcome = if let Some(reason) = current_cancel_reason(cancel_rx) {
            ChildWaitOutcome::Cancelled(reason)
        } else {
            let timeout_duration = Duration::from_secs(task.timeout_seconds);
            tokio::select! {
                res = child.wait() => {
                    match res {
                        Ok(status) if !status.success() => {
                            if let Some(reason) = current_cancel_reason(cancel_rx) {
                                ChildWaitOutcome::Cancelled(reason)
                            } else {
                                ChildWaitOutcome::Finished(Ok(status))
                            }
                        }
                        other => ChildWaitOutcome::Finished(other),
                    }
                }
                _ = tokio::time::sleep(timeout_duration) => ChildWaitOutcome::TimedOut,
                reason = wait_for_cancel_signal(cancel_rx) => ChildWaitOutcome::Cancelled(reason),
            }
        };

        match wait_outcome {
            ChildWaitOutcome::Finished(Ok(status)) => {
                if let Some(ref mut lease) = cgroup_lease {
                    let _ = lease.kill_and_cleanup();
                }
                let (stdout_bytes, stderr_bytes) = drain_stdio_after_termination(
                    out_handle,
                    err_handle,
                    0,
                    Duration::from_secs(5),
                )
                .await;
                trace_session.record_tool_execution_ns(tool_exec_start.elapsed().as_nanos() as u64);

                let (code, err_msg) = resolve_exit_status(&inv.tool_name, status);
                parse_and_collect_metrics(
                    &self.config,
                    adapter,
                    task,
                    inv,
                    &stdout_bytes,
                    &stderr_bytes,
                    code,
                    trace_session,
                    all_test_runs,
                    all_bench_runs,
                );
                if let Some(msg) = err_msg {
                    let outcome = StageSpanOutcome::classify(code, Some(&msg));
                    return Err((pid, code, outcome, msg));
                }
                Ok(pid)
            }
            ChildWaitOutcome::Finished(Err(e)) => {
                terminate_child_process_group(&mut child, pid).await;
                if let Some(ref mut lease) = cgroup_lease {
                    let _ = lease.kill_and_cleanup();
                }
                let (stdout_bytes, stderr_bytes) = drain_stdio_after_termination(
                    out_handle,
                    err_handle,
                    pid,
                    Duration::from_secs(2),
                )
                .await;
                trace_session.record_tool_execution_ns(tool_exec_start.elapsed().as_nanos() as u64);
                parse_and_collect_metrics(
                    &self.config,
                    adapter,
                    task,
                    inv,
                    &stdout_bytes,
                    &stderr_bytes,
                    -1,
                    trace_session,
                    all_test_runs,
                    all_bench_runs,
                );
                Err((
                    pid,
                    -1,
                    StageSpanOutcome::InfraFailure,
                    format!("I/O wait error: {e}"),
                ))
            }
            ChildWaitOutcome::TimedOut => {
                terminate_child_process_group(&mut child, pid).await;
                if let Some(ref mut lease) = cgroup_lease {
                    let _ = lease.kill_and_cleanup();
                }
                let (stdout_bytes, stderr_bytes) = drain_stdio_after_termination(
                    out_handle,
                    err_handle,
                    pid,
                    Duration::from_secs(2),
                )
                .await;
                trace_session.record_tool_execution_ns(tool_exec_start.elapsed().as_nanos() as u64);
                parse_and_collect_metrics(
                    &self.config,
                    adapter,
                    task,
                    inv,
                    &stdout_bytes,
                    &stderr_bytes,
                    124,
                    trace_session,
                    all_test_runs,
                    all_bench_runs,
                );
                Err((
                    pid,
                    124,
                    StageSpanOutcome::TimedOut,
                    format!(
                        "Tool '{}' timed out after {} seconds",
                        inv.tool_name, task.timeout_seconds
                    ),
                ))
            }
            ChildWaitOutcome::Cancelled(reason) => {
                terminate_child_process_group(&mut child, pid).await;
                if let Some(ref mut lease) = cgroup_lease {
                    let _ = lease.kill_and_cleanup();
                }
                let (stdout_bytes, stderr_bytes) = drain_stdio_after_termination(
                    out_handle,
                    err_handle,
                    pid,
                    Duration::from_secs(2),
                )
                .await;
                trace_session.record_tool_execution_ns(tool_exec_start.elapsed().as_nanos() as u64);
                parse_and_collect_metrics(
                    &self.config,
                    adapter,
                    task,
                    inv,
                    &stdout_bytes,
                    &stderr_bytes,
                    130,
                    trace_session,
                    all_test_runs,
                    all_bench_runs,
                );
                Err((
                    pid,
                    130,
                    StageSpanOutcome::Cancelled,
                    format!("Stage cancelled: {reason}"),
                ))
            }
        }
    }

    /// Sub-tasks #20, #21, #24, #25, #33, #34: Execute typed tasks via `ToolAdapter::build_argv()`
    /// directly inside attenuated `MuIsolation` sandbox without shell wrappers, correlating logs
    /// and metrics into W3C-linked Arrow telemetry batches.
    #[allow(clippy::too_many_arguments)]
    async fn run_v3_typed_tasks(
        &self,
        task: &StageDispatchTask,
        stage_dir: &Path,
        log_tx: mpsc::Sender<Vec<u8>>,
        mut started_tx: Option<tokio::sync::oneshot::Sender<u32>>,
        ctx: ExecutionContext,
        mut trace_session: StageTraceSession,
        cancel_rx: &mut Option<tokio::sync::watch::Receiver<Option<String>>>,
    ) -> StageExecutionResult {
        let start_time = ctx.start_time;
        let build_jobs = ctx.build_jobs;
        let registry = build_worker_tool_registry();
        let line_counter = Arc::new(AtomicU32::new(1));
        let mut last_pid = 0u32;
        let mut all_test_runs: Vec<TestCaseRunEntry> = Vec::new();
        let mut all_bench_runs: Vec<BenchmarkRunEntry> = Vec::new();

        for inv in &task.tasks {
            if let Some(reason) = current_cancel_reason(cancel_rx) {
                let duration_secs = (Utc::now() - start_time).num_seconds().max(0) as u64;
                return self
                    .finalize_stage_failure(
                        stage_dir,
                        &trace_session,
                        StageSpanOutcome::Cancelled,
                        130,
                        duration_secs,
                        last_pid,
                        format!("Stage cancelled: {reason}"),
                        None,
                        all_test_runs,
                        all_bench_runs,
                    )
                    .await;
            }

            let sandbox_step_start = std::time::Instant::now();
            // 1. #25: Shell prohibition check on tool_name and args
            let empty_argv: [OsString; 0] = [];
            if let Err(e) = validate_no_shell_invocation(&inv.tool_name, &empty_argv) {
                error!(
                    task_id = %inv.task_id,
                    tool = %inv.tool_name,
                    "Prohibited shell invocation in typed task tool_name: {}",
                    e
                );
                let duration_secs = (Utc::now() - start_time).num_seconds().max(0) as u64;
                return self
                    .finalize_stage_failure(
                        stage_dir,
                        &trace_session,
                        StageSpanOutcome::InfraFailure,
                        126,
                        duration_secs,
                        0,
                        e.to_string(),
                        None,
                        all_test_runs,
                        all_bench_runs,
                    )
                    .await;
            }

            for arg in &inv.args {
                if mu_ci_tools::is_prohibited_shell_wrapper(arg) {
                    let err = RunnerError::ProhibitedShellInvocation {
                        tool: inv.tool_name.clone(),
                        reason: format!("prohibited shell wrapper or flag in args: '{arg}'"),
                    };
                    error!("{}", err);
                    let duration_secs = (Utc::now() - start_time).num_seconds().max(0) as u64;
                    return self
                        .finalize_stage_failure(
                            stage_dir,
                            &trace_session,
                            StageSpanOutcome::InfraFailure,
                            126,
                            duration_secs,
                            0,
                            err.to_string(),
                            None,
                            all_test_runs,
                            all_bench_runs,
                        )
                        .await;
                }
            }

            // 2. Look up the ToolAdapter in registry
            let adapter = match registry.get(&inv.tool_name) {
                Ok(a) => a,
                Err(e) => {
                    let err_msg = format!("Unknown or unsupported tool '{}': {}", inv.tool_name, e);
                    error!("{}", err_msg);
                    let duration_secs = (Utc::now() - start_time).num_seconds().max(0) as u64;
                    return self
                        .finalize_stage_failure(
                            stage_dir,
                            &trace_session,
                            StageSpanOutcome::InfraFailure,
                            127,
                            duration_secs,
                            0,
                            err_msg,
                            None,
                            all_test_runs,
                            all_bench_runs,
                        )
                        .await;
                }
            };

            // 3. Construct ToolInvocation, validate, and build_argv
            let mut tool_inv = mu_ci_tools::ToolInvocation::new(&inv.tool_name, inv.args.clone());
            if let Some(wd) = &inv.working_dir {
                tool_inv = tool_inv.with_working_dir(PathBuf::from(wd));
            }
            for (k, v) in &inv.env_vars {
                tool_inv = tool_inv.with_env(k, v);
            }

            if let Err(val_err) = adapter.validate(&tool_inv) {
                let err_msg = format!(
                    "Tool validation failed for '{}': {}",
                    inv.tool_name, val_err
                );
                error!("{}", err_msg);
                let duration_secs = (Utc::now() - start_time).num_seconds().max(0) as u64;
                return self
                    .finalize_stage_failure(
                        stage_dir,
                        &trace_session,
                        StageSpanOutcome::InfraFailure,
                        126,
                        duration_secs,
                        0,
                        err_msg,
                        None,
                        all_test_runs,
                        all_bench_runs,
                    )
                    .await;
            }

            let argv = match adapter.build_argv(&tool_inv) {
                Ok(a) => a,
                Err(build_err) => {
                    let err_msg = format!(
                        "Tool build_argv failed for '{}': {}",
                        inv.tool_name, build_err
                    );
                    error!("{}", err_msg);
                    let duration_secs = (Utc::now() - start_time).num_seconds().max(0) as u64;
                    return self
                        .finalize_stage_failure(
                            stage_dir,
                            &trace_session,
                            StageSpanOutcome::InfraFailure,
                            126,
                            duration_secs,
                            0,
                            err_msg,
                            None,
                            all_test_runs,
                            all_bench_runs,
                        )
                        .await;
                }
            };

            // 4. #25: Verify the resulting argv does not invoke a shell
            if let Err(e) = validate_no_shell_invocation(&inv.tool_name, &argv) {
                error!(
                    task_id = %inv.task_id,
                    tool = %inv.tool_name,
                    "Prohibited shell invocation in built argv: {}",
                    e
                );
                let duration_secs = (Utc::now() - start_time).num_seconds().max(0) as u64;
                return self
                    .finalize_stage_failure(
                        stage_dir,
                        &trace_session,
                        StageSpanOutcome::InfraFailure,
                        126,
                        duration_secs,
                        0,
                        e.to_string(),
                        None,
                        all_test_runs,
                        all_bench_runs,
                    )
                    .await;
            }

            // 5. #20 & #21: Attenuate sandbox constraints
            let spec = if inv.sandbox != mu_ci_ipc::SandboxConstraintSpec::default() {
                &inv.sandbox
            } else {
                &task.sandbox_constraints
            };

            let effective = match self.sandbox_runner.evaluate_policy(stage_dir, spec) {
                Ok(eff) => eff,
                Err(err) => {
                    let (denied, msg) = WorkerSandboxRunner::handle_security_violation(task, &err);
                    let duration_secs = (Utc::now() - start_time).num_seconds().max(0) as u64;
                    return self
                        .finalize_stage_failure(
                            stage_dir,
                            &trace_session,
                            StageSpanOutcome::InfraFailure,
                            126,
                            duration_secs,
                            0,
                            msg,
                            Some(denied),
                            all_test_runs,
                            all_bench_runs,
                        )
                        .await;
                }
            };

            let plan = match self.sandbox_runner.build_execution_plan(&effective, &argv) {
                Ok(p) => p,
                Err(err) => {
                    let (denied, msg) = WorkerSandboxRunner::handle_security_violation(task, &err);
                    let duration_secs = (Utc::now() - start_time).num_seconds().max(0) as u64;
                    return self
                        .finalize_stage_failure(
                            stage_dir,
                            &trace_session,
                            StageSpanOutcome::InfraFailure,
                            126,
                            duration_secs,
                            0,
                            msg,
                            Some(denied),
                            all_test_runs,
                            all_bench_runs,
                        )
                        .await;
                }
            };

            let task_wd = match validate_and_resolve_working_dir(
                stage_dir,
                inv.working_dir.as_deref().or(task.working_dir.as_deref()),
            ) {
                Ok(p) => p,
                Err(e) => {
                    error!("{}", e);
                    let duration_secs = (Utc::now() - start_time).num_seconds().max(0) as u64;
                    return self
                        .finalize_stage_failure(
                            stage_dir,
                            &trace_session,
                            StageSpanOutcome::InfraFailure,
                            -1,
                            duration_secs,
                            0,
                            e,
                            None,
                            all_test_runs,
                            all_bench_runs,
                        )
                        .await;
                }
            };

            // 6. Direct execution: prepare std::process::Command via KernelSandbox + CgroupLease
            // Zero shell wrapper (-c)! Child pre_exec handles /proc/set_ai_thread, affinity,
            // namespaces, Landlock, seccomp-BPF, and cgroup attachment.
            let sandbox_tmp_dir = crate::sandbox::provision_sandbox_tmp(stage_dir).ok();

            let mut std_cmd = std::process::Command::new(&argv[0]);
            if argv.len() > 1 {
                std_cmd.args(&argv[1..]);
            }
            std_cmd.current_dir(&task_wd);
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                std_cmd.process_group(0);
            }

            let enforce_sandbox =
                enforce_task_sandbox_from_env() && !self.should_bypass_task_sandbox_for_unit_test();
            let offline_isolated = enforce_sandbox
                && cfg!(target_os = "linux")
                && matches!(plan.backend, MuBackendKind::Kernel)
                && matches!(
                    effective.network_mode,
                    mu_ci_isolation::NetworkEgressMode::Offline
                );
            let launcher_bin = if enforce_sandbox
                && cfg!(target_os = "linux")
                && matches!(plan.backend, MuBackendKind::Kernel)
            {
                mu_ci_isolation::resolve_mu_sandbox_exec_bin()
            } else {
                None
            };

            let mut cmd_for_env = Command::new(&argv[0]);
            self.apply_stage_base_env(&mut cmd_for_env, task, inv, &trace_session, build_jobs);
            if let Some(ref tmp_dir) = sandbox_tmp_dir {
                cmd_for_env.env("TMPDIR", tmp_dir);
            }
            self.apply_toolchain_env(&mut cmd_for_env, task);
            for (k, v) in &task.env_vars {
                let translated = translate_state_env_value(v, &self.config.workspace_dir);
                cmd_for_env.env(k, translated);
            }
            for (k, v) in &inv.env_vars {
                let translated = translate_state_env_value(v, &self.config.workspace_dir);
                cmd_for_env.env(k, translated);
            }
            if offline_isolated
                && inv.tool_name.starts_with("cargo-")
                && inv.tool_name != "cargo-fmt"
            {
                cmd_for_env.env("CARGO_NET_OFFLINE", "true");
            }
            if let Err(sccache_err) =
                self.apply_sccache_env(&mut cmd_for_env, task, inv, offline_isolated)
            {
                error!(
                    job_id = %task.job_id,
                    stage_id = %task.stage_id,
                    task_id = %inv.task_id,
                    "{}", sccache_err
                );
                let duration_secs = (Utc::now() - start_time).num_seconds().max(0) as u64;
                return self
                    .finalize_stage_failure(
                        stage_dir,
                        &trace_session,
                        StageSpanOutcome::InfraFailure,
                        126,
                        duration_secs,
                        0,
                        sccache_err,
                        None,
                        all_test_runs,
                        all_bench_runs,
                    )
                    .await;
            }

            let mut launch_req_file: Option<PathBuf> = None;
            let (cmd, cgroup_lease) = if let Some(bin) = launcher_bin {
                let cgroup_mode = cgroup_enforcement_mode_from_env();
                let lease = if let Some(ref limits) = plan.cgroup_limits {
                    match mu_ci_isolation::CgroupV2Isolator::new().create_sandbox_cgroup(
                        "proc",
                        limits,
                        cgroup_mode,
                    ) {
                        Ok(l) => Some(l),
                        Err(err) => {
                            let (denied, msg) =
                                WorkerSandboxRunner::handle_security_violation(task, &err);
                            let duration_secs =
                                (Utc::now() - start_time).num_seconds().max(0) as u64;
                            return self
                                .finalize_stage_failure(
                                    stage_dir,
                                    &trace_session,
                                    StageSpanOutcome::InfraFailure,
                                    126,
                                    duration_secs,
                                    0,
                                    msg,
                                    Some(denied),
                                    all_test_runs,
                                    all_bench_runs,
                                )
                                .await;
                        }
                    }
                } else {
                    None
                };

                let rlimit_nproc = lease
                    .as_ref()
                    .and_then(|l| l.rlimit_nproc_fallback())
                    .map(|n| n as u32);
                let mut req = match mu_ci_isolation::SandboxLaunchRequest::from_plan(
                    &plan,
                    self.sandbox_runner.proc_ai_thread_path.clone(),
                    None,
                    true,
                    rlimit_nproc,
                ) {
                    Ok(r) => r,
                    Err(err) => {
                        if let Some(mut l) = lease {
                            let _ = l.kill_and_cleanup();
                        }
                        let (denied, msg) =
                            WorkerSandboxRunner::handle_security_violation(task, &err);
                        let duration_secs = (Utc::now() - start_time).num_seconds().max(0) as u64;
                        return self
                            .finalize_stage_failure(
                                stage_dir,
                                &trace_session,
                                StageSpanOutcome::InfraFailure,
                                126,
                                duration_secs,
                                0,
                                msg,
                                Some(denied),
                                all_test_runs,
                                all_bench_runs,
                            )
                            .await;
                    }
                };
                req.working_dir = Some(task_wd.clone());
                for (k, v_opt) in cmd_for_env.as_std().get_envs() {
                    if let Some(v) = v_opt {
                        req.env_overrides.insert(
                            k.to_string_lossy().into_owned(),
                            v.to_string_lossy().into_owned(),
                        );
                    }
                }
                if let Some(first) = req.argv.first_mut() {
                    *first = resolve_executable_in_env(first, &req.env_overrides);
                }

                let req_base = sandbox_tmp_dir.as_deref().unwrap_or(stage_dir);
                let req_path = match write_launch_request_file(req_base, &inv.task_id, &req) {
                    Ok(p) => p,
                    Err(err) => {
                        if let Some(mut l) = lease {
                            let _ = l.kill_and_cleanup();
                        }
                        let duration_secs = (Utc::now() - start_time).num_seconds().max(0) as u64;
                        return self
                            .finalize_stage_failure(
                                stage_dir,
                                &trace_session,
                                StageSpanOutcome::InfraFailure,
                                126,
                                duration_secs,
                                0,
                                format!("failed to write mu-sandbox-exec launch request: {err}"),
                                None,
                                all_test_runs,
                                all_bench_runs,
                            )
                            .await;
                    }
                };
                launch_req_file = Some(req_path.clone());

                let mut exec_std = std::process::Command::new(bin);
                exec_std.arg("--request-file").arg(&req_path);
                #[cfg(unix)]
                {
                    use std::os::unix::process::CommandExt;
                    exec_std.process_group(0);
                }
                (Command::from(exec_std), lease)
            } else {
                let lease = if enforce_sandbox {
                    match plan.backend {
                        MuBackendKind::Kernel => {
                            let cgroup_mode = cgroup_enforcement_mode_from_env();
                            let kernel_sandbox = KernelSandbox::with_proc_ai_thread_path(
                                &self.sandbox_runner.proc_ai_thread_path,
                            );
                            match kernel_sandbox.prepare_std_command(
                                &mut std_cmd,
                                &plan,
                                cgroup_mode,
                            ) {
                                Ok(lease) => lease,
                                Err(err) => {
                                    let (denied, msg) =
                                        WorkerSandboxRunner::handle_security_violation(task, &err);
                                    let duration_secs =
                                        (Utc::now() - start_time).num_seconds().max(0) as u64;
                                    return self
                                        .finalize_stage_failure(
                                            stage_dir,
                                            &trace_session,
                                            StageSpanOutcome::InfraFailure,
                                            126,
                                            duration_secs,
                                            0,
                                            msg,
                                            Some(denied),
                                            all_test_runs,
                                            all_bench_runs,
                                        )
                                        .await;
                                }
                            }
                        }
                        MuBackendKind::Hypervisor => {
                            let hypervisor = mu_ci_isolation::HypervisorSandbox::new();
                            if let Err(err) = hypervisor.validate_host_support(&effective) {
                                let (denied, msg) =
                                    WorkerSandboxRunner::handle_security_violation(task, &err);
                                let duration_secs =
                                    (Utc::now() - start_time).num_seconds().max(0) as u64;
                                return self
                                    .finalize_stage_failure(
                                        stage_dir,
                                        &trace_session,
                                        StageSpanOutcome::InfraFailure,
                                        126,
                                        duration_secs,
                                        0,
                                        msg,
                                        Some(denied),
                                        all_test_runs,
                                        all_bench_runs,
                                    )
                                    .await;
                            }
                            None
                        }
                    }
                } else {
                    None
                };

                let mut cmd = Command::from(std_cmd);
                for (k, v_opt) in cmd_for_env.as_std().get_envs() {
                    if let Some(v) = v_opt {
                        cmd.env(k, v);
                    }
                }
                (cmd, lease)
            };

            trace_session.record_sandbox_setup_ns(sandbox_step_start.elapsed().as_nanos() as u64);

            let exec_res = self
                .execute_tool_process(
                    cmd,
                    cgroup_lease,
                    adapter,
                    task,
                    inv,
                    &argv,
                    &log_tx,
                    &mut started_tx,
                    &line_counter,
                    &mut trace_session,
                    cancel_rx,
                    &mut all_test_runs,
                    &mut all_bench_runs,
                )
                .await;
            if let Some(ref req_path) = launch_req_file {
                let _ = std::fs::remove_file(req_path);
            }
            match exec_res {
                Ok(pid) => {
                    last_pid = pid;
                }
                Err((pid, code, outcome, err_msg)) => {
                    let duration_secs = (Utc::now() - start_time).num_seconds().max(0) as u64;
                    return self
                        .finalize_stage_failure(
                            stage_dir,
                            &trace_session,
                            outcome,
                            code,
                            duration_secs,
                            pid,
                            err_msg,
                            None,
                            all_test_runs,
                            all_bench_runs,
                        )
                        .await;
                }
            }
        }

        let duration_secs = (Utc::now() - start_time).num_seconds().max(0) as u64;

        let exit_entry = LogEntry {
            timestamp_us: Utc::now().timestamp_micros(),
            job_id: task.job_id.clone(),
            stage_id: task.stage_id.clone(),
            node_id: self.config.node_id.clone(),
            stream: 1,
            line_no: line_counter.load(Ordering::Relaxed),
            content: format!(
                "[ActionRunner-rs] All typed tasks completed successfully (elapsed {}s)",
                duration_secs
            ),
        };
        if let Ok(bytes) = encode_log_batch(&[exit_entry]) {
            let _ = log_tx.send(bytes).await;
        }

        self.cleanup_stage_workspace(stage_dir).await;

        let child_span = trace_session.finish_span(0, None);
        let _ = self
            .telemetry_emitter
            .emit_stage_bundle(
                std::slice::from_ref(&child_span),
                &[],
                &all_test_runs,
                &all_bench_runs,
            )
            .await;

        StageExecutionResult {
            exit_code: 0,
            duration_secs,
            pid: last_pid,
            error_message: None,
            security_grant_denied: None,
            traceparent: Some(trace_session.echo_traceparent),
            child_span: Some(child_span),
            test_case_runs: all_test_runs,
            benchmark_runs: all_bench_runs,
        }
    }

    fn apply_stage_base_env(
        &self,
        cmd: &mut Command,
        task: &StageDispatchTask,
        inv: &TypedTaskInvocation,
        trace_session: &StageTraceSession,
        build_jobs: u32,
    ) {
        cmd.env("CI", "true");
        cmd.env("MU_CI", "true");
        cmd.env("ACTION_RUNNER", "true");
        cmd.env("ACTION_RUNNER_NODE_ID", &self.config.node_id);
        cmd.env("JOB_ID", &task.job_id);
        cmd.env("STAGE_ID", &task.stage_id);
        cmd.env("TASK_ID", &inv.task_id);
        cmd.env("TRACEPARENT", trace_session.child_traceparent());
        cmd.env("GITHUB_REPOSITORY", &task.repo_name);
        cmd.env("GITHUB_SHA", &task.commit_sha);
        cmd.env("CARGO_BUILD_JOBS", build_jobs.to_string());
        cmd.env("RUST_TEST_THREADS", build_jobs.to_string());
        cmd.env("RAYON_NUM_THREADS", build_jobs.to_string());
        cmd.env("CMAKE_BUILD_PARALLEL_LEVEL", build_jobs.to_string());
        cmd.env("CARGO_TERM_COLOR", "always");
    }

    fn compute_toolchain_env(
        &self,
        task: &StageDispatchTask,
        base_path: &str,
    ) -> Vec<(&'static str, String)> {
        self.compute_toolchain_env_with(task, base_path, |p| Path::new(p).exists())
    }

    fn compute_toolchain_env_with<F>(
        &self,
        task: &StageDispatchTask,
        base_path: &str,
        mut exists: F,
    ) -> Vec<(&'static str, String)>
    where
        F: FnMut(&str) -> bool,
    {
        let Some(name) = task.toolchain.as_deref() else {
            return Vec::new();
        };
        let Some((family, target_spec)) = parse_toolchain_spec(name, &self.config.arch) else {
            return Vec::new();
        };

        let meta = target_spec.metadata();
        let host_norm = normalize_host_arch(&self.config.arch);
        let is_cross = host_norm != meta.arch_norm;
        let sysroot_dir = format!("/opt/sysroots/{}", meta.gnu_triple);
        let sysroot = if exists(&sysroot_dir) {
            sysroot_dir
        } else {
            "/".to_string()
        };

        match family {
            ToolchainFamily::Llvm24 => {
                self.build_llvm24_toolchain_env(name, meta, is_cross, &sysroot, base_path, exists)
            }
            ToolchainFamily::Gcc17 => {
                self.build_gcc17_toolchain_env(name, meta, is_cross, &sysroot, base_path, exists)
            }
        }
    }

    fn build_llvm24_toolchain_env<F>(
        &self,
        name: &str,
        meta: TargetMetadata,
        is_cross: bool,
        sysroot: &str,
        base_path: &str,
        mut exists: F,
    ) -> Vec<(&'static str, String)>
    where
        F: FnMut(&str) -> bool,
    {
        const LLVM_DIRS: [&str; 5] = [
            "/opt/llvm-24/bin",
            "/opt/llvm-24-spacemit-x100/bin",
            "/opt/llvm-24-spacemit-a100/bin",
            "/home/lma1980/opt/llvm-24/bin",
            "/opt/cross-llvm-24/bin",
        ];
        const GCC_DIRS: [&str; 6] = [
            "/opt/gcc-17/bin",
            "/opt/gcc-17-spacemit-x100/bin",
            "/opt/gcc-17-spacemit-a100/bin",
            "/home/lma1980/opt/gcc-17-spacemit-x100/bin",
            "/home/lma1980/opt/gcc-17/bin",
            "/opt/cross-gcc-17/bin",
        ];

        let mut envs = Vec::new();
        let llvm_bin = LLVM_DIRS
            .iter()
            .copied()
            .find(|d| exists(d))
            .unwrap_or("/opt/cross-llvm-24/bin");
        let gcc_bin = GCC_DIRS.iter().copied().find(|d| exists(d));
        let path_val = if let Some(gcc) = gcc_bin {
            format!("{llvm_bin}:{gcc}:{base_path}")
        } else {
            format!("{llvm_bin}:{base_path}")
        };
        envs.push(("PATH", path_val));

        if is_cross {
            let link_args = format!(
                "-C link-arg=--target={} -C link-arg=--sysroot={} -C link-arg=-fuse-ld=lld",
                meta.gnu_triple, sysroot
            );
            let target_rustflags = if meta.rust_arch_flags.is_empty() {
                link_args
            } else {
                format!("{} {}", meta.rust_arch_flags, link_args)
            };
            let c_flags = format!(
                "--target={} --sysroot={} {}",
                meta.gnu_triple, sysroot, meta.c_arch_flags
            )
            .trim()
            .to_string();

            envs.push((meta.env_target_rustflags, target_rustflags));
            envs.push(("CARGO_BUILD_TARGET", meta.rust_triple.to_string()));
            envs.push((meta.env_target_linker, "clang".to_string()));
            envs.push((meta.env_cc_target, "clang".to_string()));
            envs.push((meta.env_cxx_target, "clang++".to_string()));
            envs.push((meta.env_cflags_target, c_flags.clone()));
            envs.push((meta.env_cxxflags_target, c_flags));
            info!(
                toolchain = name,
                host_arch = %self.config.arch,
                target = meta.rust_triple,
                sysroot = %sysroot,
                "Injected cross-compile LLVM 24 environment"
            );
        } else {
            if !meta.rust_arch_flags.is_empty() {
                envs.push((meta.env_target_rustflags, meta.rust_arch_flags.to_string()));
                envs.push(("RUSTFLAGS", meta.rust_arch_flags.to_string()));
            }
            envs.push(("CC", "clang".to_string()));
            envs.push(("CXX", "clang++".to_string()));
            if !meta.c_arch_flags.is_empty() {
                envs.push(("CFLAGS", meta.c_arch_flags.to_string()));
                envs.push(("CXXFLAGS", meta.c_arch_flags.to_string()));
            }
            info!(
                toolchain = name,
                host_arch = %self.config.arch,
                "Injected native LLVM 24 environment"
            );
        }
        envs
    }

    fn build_gcc17_toolchain_env<F>(
        &self,
        name: &str,
        meta: TargetMetadata,
        is_cross: bool,
        sysroot: &str,
        base_path: &str,
        mut exists: F,
    ) -> Vec<(&'static str, String)>
    where
        F: FnMut(&str) -> bool,
    {
        const GCC_DIRS: [&str; 6] = [
            "/opt/gcc-17/bin",
            "/opt/gcc-17-spacemit-x100/bin",
            "/opt/gcc-17-spacemit-a100/bin",
            "/home/lma1980/opt/gcc-17-spacemit-x100/bin",
            "/home/lma1980/opt/gcc-17/bin",
            "/opt/cross-gcc-17/bin",
        ];

        let mut envs = Vec::new();
        let gcc_bin = GCC_DIRS
            .iter()
            .copied()
            .find(|d| exists(d))
            .unwrap_or("/opt/cross-gcc-17/bin");
        envs.push(("PATH", format!("{gcc_bin}:{base_path}")));

        if is_cross {
            let target_rustflags = if sysroot == "/" {
                meta.rust_arch_flags.to_string()
            } else if meta.rust_arch_flags.is_empty() {
                format!("-C link-arg=--sysroot={sysroot}")
            } else {
                format!("{} -C link-arg=--sysroot={sysroot}", meta.rust_arch_flags)
            };
            if !target_rustflags.is_empty() {
                envs.push((meta.env_target_rustflags, target_rustflags));
            }
            let c_flags = if sysroot == "/" {
                meta.c_arch_flags.to_string()
            } else {
                format!("--sysroot={sysroot} {}", meta.c_arch_flags)
                    .trim()
                    .to_string()
            };
            envs.push(("CARGO_BUILD_TARGET", meta.rust_triple.to_string()));
            envs.push((meta.env_target_linker, meta.gcc_driver.to_string()));
            envs.push((meta.env_cc_target, meta.gcc_driver.to_string()));
            envs.push((meta.env_cxx_target, meta.gxx_driver.to_string()));
            if !c_flags.is_empty() {
                envs.push((meta.env_cflags_target, c_flags.clone()));
                envs.push((meta.env_cxxflags_target, c_flags));
            }
        } else {
            if !meta.rust_arch_flags.is_empty() {
                envs.push((meta.env_target_rustflags, meta.rust_arch_flags.to_string()));
            }
            envs.push(("CC", meta.gcc_driver.to_string()));
            envs.push(("CXX", meta.gxx_driver.to_string()));
            if !meta.c_arch_flags.is_empty() {
                envs.push(("CFLAGS", meta.c_arch_flags.to_string()));
                envs.push(("CXXFLAGS", meta.c_arch_flags.to_string()));
            }
        }
        info!(
            toolchain = name,
            host_arch = %self.config.arch,
            target = meta.rust_triple,
            "Injected GCC 17 environment"
        );
        envs
    }

    fn apply_toolchain_env(&self, cmd: &mut Command, task: &StageDispatchTask) {
        let base_path =
            std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".to_string());
        for (k, v) in self.compute_toolchain_env(task, &base_path) {
            cmd.env(k, v);
        }
    }

    pub fn is_sccache_eligible_tool(tool_name: &str) -> bool {
        matches!(
            tool_name.trim(),
            "cargo-build" | "cargo-check" | "cargo-test" | "cargo-clippy" | "cargo-bench" | "trunk"
        )
    }

    pub fn resolve_effective_sccache_mode(
        task: &StageDispatchTask,
        inv: &TypedTaskInvocation,
    ) -> SccacheMode {
        if inv.sccache_mode != SccacheMode::Try {
            return inv.sccache_mode;
        }
        let no_per_task_overrides = task
            .tasks
            .iter()
            .all(|t| t.sccache_mode == SccacheMode::Try);
        if no_per_task_overrides && task.sccache_mode != SccacheMode::Try {
            return task.sccache_mode;
        }
        inv.sccache_mode
    }

    pub fn compute_sccache_env(
        &self,
        task: &StageDispatchTask,
        inv: &TypedTaskInvocation,
        sccache_bin: Option<&Path>,
        sccache_extra_env: &[(String, String)],
    ) -> Result<Vec<(String, String)>, String> {
        let mode = Self::resolve_effective_sccache_mode(task, inv);
        let build_wrapper_envs = |bin: &Path| -> Vec<(String, String)> {
            let mut envs = vec![
                ("RUSTC_WRAPPER".to_string(), bin.display().to_string()),
                ("CARGO_INCREMENTAL".to_string(), "0".to_string()),
            ];
            if !sccache_extra_env
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("SCCACHE_IDLE_TIMEOUT"))
            {
                envs.push(("SCCACHE_IDLE_TIMEOUT".to_string(), "0".to_string()));
            }
            envs.extend(sccache_extra_env.iter().cloned());
            envs
        };

        match mode {
            SccacheMode::Off => Ok(Vec::new()),
            SccacheMode::Try => {
                if !Self::is_sccache_eligible_tool(&inv.tool_name) {
                    return Ok(Vec::new());
                }
                if let Some(bin) = sccache_bin {
                    Ok(build_wrapper_envs(bin))
                } else {
                    warn!(
                        job_id = %task.job_id,
                        stage_id = %task.stage_id,
                        task_id = %inv.task_id,
                        "sccache mode is 'try' but sccache binary is not available on host; proceeding without sccache"
                    );
                    Ok(Vec::new())
                }
            }
            SccacheMode::Mandatory => {
                let Some(bin) = sccache_bin else {
                    return Err(format!(
                        "Stage '{}' (task '{}') requires sccache: mandatory, but sccache binary is not installed or available on worker '{}'",
                        task.stage_id, inv.task_id, self.config.node_id
                    ));
                };
                if !Self::is_sccache_eligible_tool(&inv.tool_name) {
                    return Ok(Vec::new());
                }
                Ok(build_wrapper_envs(bin))
            }
        }
    }

    fn run_sccache_control_cmd(
        bin: &Path,
        arg: &str,
        sccache_extra_env: &[(String, String)],
        timeout: std::time::Duration,
    ) -> Result<std::process::Output, String> {
        let mut cmd = std::process::Command::new(bin);
        cmd.arg(arg)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if !sccache_extra_env
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("SCCACHE_IDLE_TIMEOUT"))
        {
            cmd.env("SCCACHE_IDLE_TIMEOUT", "0");
        }
        for (k, v) in sccache_extra_env {
            cmd.env(k, v);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to execute '{} {}': {}", bin.display(), arg, e))?;

        let deadline = std::time::Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => {
                    return child.wait_with_output().map_err(|e| {
                        format!(
                            "failed to collect output from '{} {}': {}",
                            bin.display(),
                            arg,
                            e
                        )
                    });
                }
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(format!(
                            "timed out after {}s waiting for '{} {}'",
                            timeout.as_secs(),
                            bin.display(),
                            arg
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "error waiting for '{} {}': {}",
                        bin.display(),
                        arg,
                        e
                    ));
                }
            }
        }
    }

    pub fn ensure_sccache_server_healthy(
        bin: &Path,
        sccache_extra_env: &[(String, String)],
    ) -> Result<(), String> {
        Self::ensure_sccache_server_healthy_with(sccache_extra_env, |arg, timeout| {
            let out = Self::run_sccache_control_cmd(bin, arg, sccache_extra_env, timeout)?;
            Ok((
                out.status.code(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            ))
        })
    }

    pub fn ensure_sccache_server_healthy_with<F>(
        sccache_extra_env: &[(String, String)],
        mut run_control: F,
    ) -> Result<(), String>
    where
        F: FnMut(&str, std::time::Duration) -> Result<(Option<i32>, String, String), String>,
    {
        let timeout = std::time::Duration::from_secs(5);
        let expects_s3_bucket = sccache_extra_env
            .iter()
            .any(|(k, v)| k == "SCCACHE_BUCKET" && !v.trim().is_empty())
            || std::env::var("SCCACHE_BUCKET")
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);

        let first = run_control("--show-stats", timeout);
        match first {
            Ok((Some(0), stdout, _)) => {
                if expects_s3_bucket && stdout.contains("Local disk") {
                    warn!(
                        "sccache server was running in Local disk mode despite SCCACHE_BUCKET configuration; restarting server with S3 environment"
                    );
                    let _ = run_control("--stop-server", std::time::Duration::from_secs(3));
                    let (code, _, stderr) = run_control("--show-stats", timeout)?;
                    if code != Some(0) {
                        return Err(format!(
                            "sccache S3 server restart failed (exit {:?}): {}",
                            code,
                            stderr.trim()
                        ));
                    }
                }
                Ok(())
            }
            Ok(_) => {
                let _ = run_control("--stop-server", std::time::Duration::from_secs(3));
                let (code, stdout, stderr) = run_control("--show-stats", timeout)?;
                if code == Some(0) {
                    Ok(())
                } else {
                    let detail = if stderr.trim().is_empty() {
                        stdout.trim().to_string()
                    } else {
                        stderr.trim().to_string()
                    };
                    Err(format!(
                        "sccache health check failed (exit {:?}): {}",
                        code, detail
                    ))
                }
            }
            Err(e) => Err(e),
        }
    }

    fn apply_sccache_env(
        &self,
        cmd: &mut Command,
        task: &StageDispatchTask,
        inv: &TypedTaskInvocation,
        offline_kernel_sandbox: bool,
    ) -> Result<(), String> {
        let mode = Self::resolve_effective_sccache_mode(task, inv);
        if mode == SccacheMode::Off {
            cmd.env_remove("RUSTC_WRAPPER");
            cmd.env_remove("CARGO_BUILD_RUSTC_WRAPPER");
            return Ok(());
        }

        let sccache_bin = WorkerConfig::detect_sccache_bin();
        let sccache_extra_env = WorkerConfig::load_sccache_env();

        if offline_kernel_sandbox && Self::is_sccache_eligible_tool(&inv.tool_name) {
            let has_uds = sccache_extra_env
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("SCCACHE_SERVER_UDS") && !v.trim().is_empty())
                || std::env::var("SCCACHE_SERVER_UDS")
                    .map(|v| !v.trim().is_empty())
                    .unwrap_or(false);
            if !has_uds {
                if mode == SccacheMode::Mandatory {
                    return Err(format!(
                        "Stage '{}' (task '{}') requires sccache: mandatory, which cannot reach host TCP sccache inside an Offline (CLONE_NEWNET) KernelSandbox",
                        task.stage_id, inv.task_id
                    ));
                }
                info!(
                    job_id = %task.job_id,
                    stage_id = %task.stage_id,
                    task_id = %inv.task_id,
                    "Skipping host TCP sccache wrapper inside Offline (CLONE_NEWNET) KernelSandbox"
                );
                cmd.env_remove("RUSTC_WRAPPER");
                cmd.env_remove("CARGO_BUILD_RUSTC_WRAPPER");
                return Ok(());
            }
        }

        let envs =
            self.compute_sccache_env(task, inv, sccache_bin.as_deref(), &sccache_extra_env)?;
        if envs.is_empty() {
            cmd.env_remove("RUSTC_WRAPPER");
            cmd.env_remove("CARGO_BUILD_RUSTC_WRAPPER");
            return Ok(());
        }

        if let Some(ref bin) = sccache_bin {
            if let Err(health_err) = Self::ensure_sccache_server_healthy(bin, &sccache_extra_env) {
                if mode == SccacheMode::Mandatory {
                    return Err(format!(
                        "Stage '{}' (task '{}') requires sccache: mandatory, but {}",
                        task.stage_id, inv.task_id, health_err
                    ));
                }
                warn!(
                    job_id = %task.job_id,
                    stage_id = %task.stage_id,
                    task_id = %inv.task_id,
                    error = %health_err,
                    "sccache mode is 'try' but sccache health check failed; proceeding without sccache"
                );
                cmd.env_remove("RUSTC_WRAPPER");
                cmd.env_remove("CARGO_BUILD_RUSTC_WRAPPER");
                return Ok(());
            }
        }

        for (k, v) in envs {
            cmd.env(k, v);
        }
        Ok(())
    }

    fn emit_git_log_lines(
        &self,
        task: &StageDispatchTask,
        stream_id: i8,
        bytes: &[u8],
        log_tx: &mpsc::Sender<Vec<u8>>,
    ) {
        let mut batch = Vec::new();
        for chunk in bytes.split(|&b| b == b'\n' || b == b'\r') {
            if chunk.is_empty() {
                continue;
            }
            let line = String::from_utf8_lossy(chunk);
            if line.trim().is_empty() {
                continue;
            }
            batch.push(LogEntry {
                timestamp_us: Utc::now().timestamp_micros(),
                job_id: task.job_id.clone(),
                stage_id: "step-0".to_string(),
                node_id: self.config.node_id.clone(),
                stream: stream_id,
                line_no: 0,
                content: line.into_owned(),
            });
            if batch.len() >= 16 {
                if let Ok(encoded) = encode_log_batch(&batch) {
                    let _ = log_tx.try_send(encoded);
                }
                batch.clear();
            }
        }
        if !batch.is_empty() {
            if let Ok(encoded) = encode_log_batch(&batch) {
                let _ = log_tx.try_send(encoded);
            }
        }
    }

    async fn run_git_captured(
        &self,
        mut cmd: Command,
        task: &StageDispatchTask,
        log_tx: &mpsc::Sender<Vec<u8>>,
    ) -> bool {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        match cmd.output().await {
            Ok(output) => {
                self.emit_git_log_lines(task, 1, &output.stdout, log_tx);
                self.emit_git_log_lines(task, 2, &output.stderr, log_tx);
                output.status.success()
            }
            Err(e) => {
                let entry = LogEntry {
                    timestamp_us: Utc::now().timestamp_micros(),
                    job_id: task.job_id.clone(),
                    stage_id: "step-0".to_string(),
                    node_id: self.config.node_id.clone(),
                    stream: 2,
                    line_no: 0,
                    content: format!("[ActionRunner-rs] Git command spawn error: {e}"),
                };
                if let Ok(encoded) = encode_log_batch(&[entry]) {
                    let _ = log_tx.try_send(encoded);
                }
                false
            }
        }
    }

    /// Pre-fetch locked Cargo dependencies on the host before entering an `Offline` (`CLONE_NEWNET`) sandbox.
    async fn prefetch_locked_cargo_deps(
        &self,
        stage_dir: &Path,
        task: &StageDispatchTask,
        log_tx: &mpsc::Sender<Vec<u8>>,
    ) {
        let needs_cargo_deps = task.tasks.iter().any(|inv| {
            let tool = inv.tool_name.as_str();
            tool.starts_with("cargo-") && tool != "cargo-fmt"
        });
        if !needs_cargo_deps {
            return;
        }
        for root in [stage_dir.to_path_buf(), stage_dir.join("code")] {
            let lock_path = root.join("Cargo.lock");
            let manifest_path = root.join("Cargo.toml");
            if lock_path.is_file() && manifest_path.is_file() {
                let mut fetch_cmd = Command::new("cargo");
                fetch_cmd
                    .args(["fetch", "--locked", "--manifest-path"])
                    .arg(&manifest_path)
                    .env("GIT_TERMINAL_PROMPT", "0")
                    .current_dir(&root);
                if !self.run_git_captured(fetch_cmd, task, log_tx).await {
                    warn!(
                        job_id = %task.job_id,
                        stage_id = %task.stage_id,
                        manifest = %manifest_path.display(),
                        "Pre-sandbox cargo fetch --locked failed; proceeding"
                    );
                }
            }
        }
    }

    async fn prepare_stage_workspace(
        &self,
        task: &StageDispatchTask,
        log_tx: &mpsc::Sender<Vec<u8>>,
    ) -> PathBuf {
        let stage_folder_name = format!(
            "{}_{}",
            sanitize_path_segment(&task.job_id),
            sanitize_path_segment(&task.stage_id)
        );

        let stages_dir = self.config.workspace_dir.join("stages");
        let stage_dir = stages_dir.join(&stage_folder_name);

        let repo_cache = self
            .config
            .workspace_dir
            .join("cache")
            .join(&task.repo_name);

        let emit_git_log = |content: String| {
            let entry = LogEntry {
                timestamp_us: Utc::now().timestamp_micros(),
                job_id: task.job_id.clone(),
                stage_id: "step-0".to_string(),
                node_id: self.config.node_id.clone(),
                stream: 1,
                line_no: 0,
                content,
            };
            if let Ok(bytes) = encode_log_batch(&[entry]) {
                let _ = log_tx.try_send(bytes);
            }
        };

        emit_git_log(format!(
            "[ActionRunner-rs] Synchronizing workspace cache for '{}'...",
            task.repo_name
        ));

        let _ = tokio::fs::create_dir_all(&stages_dir).await;

        // Sync git cache mirror if needed
        self.sync_git_cache(task, &repo_cache, log_tx).await;

        // Btrfs snapshot creation or directory copy
        if self.config.use_btrfs {
            let snap_res = Command::new("btrfs")
                .arg("subvolume")
                .arg("snapshot")
                .arg(&repo_cache)
                .arg(&stage_dir)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;

            if let Ok(s) = snap_res {
                if s.success() {
                    info!(
                        path = %stage_dir.display(),
                        "Created isolated Btrfs subvolume snapshot"
                    );

                    let mut checkout_cmd = Command::new("git");
                    checkout_cmd
                        .arg("checkout")
                        .arg("-f")
                        .arg(&task.commit_sha)
                        .current_dir(&stage_dir);
                    let _ = self.run_git_captured(checkout_cmd, task, log_tx).await;

                    emit_git_log(format!(
                        "[ActionRunner-rs] Checked out target commit '{}' into stage workspace",
                        task.commit_sha
                    ));

                    let mut submod_cmd = Command::new("git");
                    submod_cmd
                        .arg("submodule")
                        .arg("update")
                        .arg("--init")
                        .arg("--recursive")
                        .current_dir(&stage_dir);
                    let _ = self.run_git_captured(submod_cmd, task, log_tx).await;

                    emit_git_log(
                        "[ActionRunner-rs] Git submodules synchronized successfully".to_string(),
                    );
                    self.prefetch_locked_cargo_deps(&stage_dir, task, log_tx)
                        .await;
                    return stage_dir;
                }
            }
        }

        // Fallback: directory clone via git checkout (with retry and local cache fallback on transient DNS failure)
        let _ = tokio::fs::create_dir_all(&stage_dir).await;
        let has_clone_url = !task.clone_url.trim().is_empty();
        let mut cloned = false;
        let max_attempts = if has_clone_url { 3u32 } else { 1u32 };
        for attempt in 1..=max_attempts {
            let mut clone_cmd = Command::new("git");
            clone_cmd
                .arg("clone")
                .arg("--reference")
                .arg(&repo_cache)
                .arg(&task.clone_url)
                .arg(&stage_dir);
            let ok = self.run_git_captured(clone_cmd, task, log_tx).await;
            if ok && stage_dir.join(".git").exists() {
                cloned = true;
                break;
            }
            if attempt < max_attempts {
                let _ = tokio::fs::remove_dir_all(&stage_dir).await;
                let _ = tokio::fs::create_dir_all(&stage_dir).await;
                tokio::time::sleep(Duration::from_secs(u64::from(attempt))).await;
            }
        }
        if !cloned && (repo_cache.join(".git").exists() || repo_cache.join("HEAD").exists()) {
            let mut shared_clone_cmd = Command::new("git");
            shared_clone_cmd
                .arg("clone")
                .arg("--shared")
                .arg(&repo_cache)
                .arg(&stage_dir);
            let _ = self.run_git_captured(shared_clone_cmd, task, log_tx).await;

            let mut fetch_cmd = Command::new("git");
            fetch_cmd
                .arg("fetch")
                .arg(&repo_cache)
                .arg(&task.commit_sha)
                .current_dir(&stage_dir);
            let _ = self.run_git_captured(fetch_cmd, task, log_tx).await;
        }

        let mut checkout_cmd = Command::new("git");
        checkout_cmd
            .arg("checkout")
            .arg("-f")
            .arg(&task.commit_sha)
            .current_dir(&stage_dir);
        let checkout_ok = self.run_git_captured(checkout_cmd, task, log_tx).await;
        if !checkout_ok && (repo_cache.join(".git").exists() || repo_cache.join("HEAD").exists()) {
            let mut fetch_cmd = Command::new("git");
            fetch_cmd
                .arg("fetch")
                .arg(&repo_cache)
                .arg(&task.commit_sha)
                .current_dir(&stage_dir);
            let _ = self.run_git_captured(fetch_cmd, task, log_tx).await;

            let mut fetch_head_cmd = Command::new("git");
            fetch_head_cmd
                .arg("checkout")
                .arg("-f")
                .arg("FETCH_HEAD")
                .current_dir(&stage_dir);
            let _ = self.run_git_captured(fetch_head_cmd, task, log_tx).await;
        }

        emit_git_log(format!(
            "[ActionRunner-rs] Checked out target commit '{}' into stage workspace",
            task.commit_sha
        ));

        let mut submod_cmd = Command::new("git");
        submod_cmd
            .arg("submodule")
            .arg("update")
            .arg("--init")
            .arg("--recursive")
            .current_dir(&stage_dir);
        let _ = self.run_git_captured(submod_cmd, task, log_tx).await;

        emit_git_log("[ActionRunner-rs] Git submodules synchronized successfully".to_string());
        self.prefetch_locked_cargo_deps(&stage_dir, task, log_tx)
            .await;

        stage_dir
    }

    async fn sync_git_cache(
        &self,
        task: &StageDispatchTask,
        repo_cache: &Path,
        log_tx: &mpsc::Sender<Vec<u8>>,
    ) {
        let max_attempts = if task.clone_url.trim().is_empty() {
            1u32
        } else {
            3u32
        };
        if !repo_cache.join(".git").exists() && !repo_cache.join("HEAD").exists() {
            if let Some(parent) = repo_cache.parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            for attempt in 1..=max_attempts {
                let mut clone_cmd = Command::new("git");
                clone_cmd.arg("clone").arg(&task.clone_url).arg(repo_cache);
                let ok = self.run_git_captured(clone_cmd, task, log_tx).await;
                if ok {
                    break;
                }
                if attempt < max_attempts {
                    let _ = tokio::fs::remove_dir_all(repo_cache).await;
                    tokio::time::sleep(Duration::from_secs(u64::from(attempt))).await;
                }
            }
        } else {
            for attempt in 1..=max_attempts {
                let mut fetch_cmd = Command::new("git");
                fetch_cmd
                    .arg("fetch")
                    .arg("origin")
                    .arg(&task.commit_sha)
                    .current_dir(repo_cache);
                let ok = self.run_git_captured(fetch_cmd, task, log_tx).await;
                if ok {
                    break;
                }
                if attempt < max_attempts {
                    tokio::time::sleep(Duration::from_secs(u64::from(attempt))).await;
                }
            }
        }
    }

    async fn cleanup_stage_workspace(&self, stage_dir: &Path) {
        let stages_dir = self.config.workspace_dir.join("stages");
        if !stage_dir.starts_with(&stages_dir) || stage_dir == stages_dir {
            error!(
                "Refusing to clean up stage workspace at '{}': path is outside stages directory '{}'",
                stage_dir.display(),
                stages_dir.display()
            );
            return;
        }

        if self.config.use_btrfs {
            let is_subvol = Command::new("btrfs")
                .arg("subvolume")
                .arg("show")
                .arg(stage_dir)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .is_ok_and(|s| s.success());
            if is_subvol {
                let res = Command::new("btrfs")
                    .arg("subvolume")
                    .arg("delete")
                    .arg(stage_dir)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .await;
                if res.is_ok() && !stage_dir.exists() {
                    return;
                }
            }
        }
        let _ = tokio::fs::remove_dir_all(stage_dir).await;
    }
}

/// Reads byte lines from an async stream (`stdout` = 1, `stderr` = 2) lossily using
/// `read_until(b'\n')` + `String::from_utf8_lossy` and flushes encoded [`LogEntry`] batches
/// over `log_tx` whenever 16 lines accumulate OR a `250ms` interval elapses with a non-empty
/// buffer, preventing multi-minute stalls, invalid-UTF-8 truncation, and out-of-order `stderr`
/// tail dumps on long-running stages (`#49`, `#79`).
async fn pump_stream_with_flush_ticker<R>(
    stream_reader: R,
    stream_id: i8,
    job_id: String,
    stage_id: String,
    node_id: String,
    line_counter: Arc<AtomicU32>,
    log_tx: mpsc::Sender<Vec<u8>>,
) -> Vec<u8>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut collected_bytes = Vec::new();
    let mut reader = BufReader::new(stream_reader);
    let mut line_buf = Vec::new();
    let mut buffer = Vec::new();
    let mut flush_tick = tokio::time::interval(Duration::from_millis(250));
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    flush_tick.tick().await;

    let push_line = |raw_line: &mut Vec<u8>, collected: &mut Vec<u8>, buf: &mut Vec<LogEntry>| {
        collected.extend_from_slice(raw_line);
        let mut end = raw_line.len();
        while end > 0 && (raw_line[end - 1] == b'\n' || raw_line[end - 1] == b'\r') {
            end -= 1;
        }
        let content = String::from_utf8_lossy(&raw_line[..end]).replace('\r', "");
        raw_line.clear();

        let l_num = line_counter.fetch_add(1, Ordering::Relaxed);
        buf.push(LogEntry {
            timestamp_us: Utc::now().timestamp_micros(),
            job_id: job_id.clone(),
            stage_id: stage_id.clone(),
            node_id: node_id.clone(),
            stream: stream_id,
            line_no: l_num,
            content,
        });
    };

    loop {
        tokio::select! {
            res = reader.read_until(b'\n', &mut line_buf) => {
                match res {
                    Ok(0) => {
                        if !line_buf.is_empty() {
                            push_line(&mut line_buf, &mut collected_bytes, &mut buffer);
                        }
                        break;
                    }
                    Ok(_) => {
                        push_line(&mut line_buf, &mut collected_bytes, &mut buffer);
                        if buffer.len() >= 16 {
                            if let Ok(bytes) = encode_log_batch(&buffer) {
                                let _ = log_tx.send(bytes).await;
                            }
                            buffer.clear();
                        }
                    }
                    Err(_) => {
                        if !line_buf.is_empty() {
                            push_line(&mut line_buf, &mut collected_bytes, &mut buffer);
                        }
                        break;
                    }
                }
            }
            _ = flush_tick.tick(), if !buffer.is_empty() => {
                if let Ok(bytes) = encode_log_batch(&buffer) {
                    let _ = log_tx.send(bytes).await;
                }
                buffer.clear();
            }
        }
    }

    if !buffer.is_empty() {
        if let Ok(bytes) = encode_log_batch(&buffer) {
            let _ = log_tx.send(bytes).await;
        }
    }
    collected_bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::IsolationMode;
    use mu_ci_ipc::{SandboxConstraintSpec, TypedTaskInvocation};
    use tempfile::tempdir;

    #[test]
    fn test_is_safe_identifier() {
        assert!(is_safe_identifier("job-123"));
        assert!(is_safe_identifier("stage_build.4"));
        assert!(!is_safe_identifier(""));
        assert!(!is_safe_identifier("../job"));
        assert!(!is_safe_identifier("job/1"));
        assert!(!is_safe_identifier("job\\1"));
        assert!(!is_safe_identifier("job\0id"));
    }

    #[test]
    fn test_sanitize_path_segment() {
        assert_eq!(sanitize_path_segment("job-123_abc"), "job-123_abc");
        assert_eq!(
            sanitize_path_segment("../../etc/passwd"),
            "______etc_passwd"
        );
        assert_eq!(sanitize_path_segment(""), "unknown");
    }

    #[test]
    fn test_validate_and_resolve_working_dir_valid() {
        let base = Path::new("/tmp/workspace/stage");
        assert_eq!(
            validate_and_resolve_working_dir(base, None).unwrap(),
            base.to_path_buf()
        );
        assert_eq!(
            validate_and_resolve_working_dir(base, Some("")).unwrap(),
            base.to_path_buf()
        );
        assert_eq!(
            validate_and_resolve_working_dir(base, Some(".")).unwrap(),
            base.to_path_buf()
        );
        assert_eq!(
            validate_and_resolve_working_dir(base, Some("subdir")).unwrap(),
            base.join("subdir")
        );
        assert_eq!(
            validate_and_resolve_working_dir(base, Some("subdir/nested")).unwrap(),
            base.join("subdir/nested")
        );
    }

    #[test]
    fn test_validate_and_resolve_working_dir_reject_traversal() {
        let base = Path::new("/tmp/workspace/stage");
        assert!(validate_and_resolve_working_dir(base, Some("../outside")).is_err());
        assert!(validate_and_resolve_working_dir(base, Some("/etc/passwd")).is_err());
        assert!(validate_and_resolve_working_dir(base, Some("subdir/../../escape")).is_err());
    }

    #[test]
    fn test_validate_no_shell_invocation_subtask_25() {
        let b_sh = format!("ba{}", "sh");
        let bin_b_sh = format!("/bin/ba{}", "sh");
        // Prohibited tool_names
        assert!(validate_no_shell_invocation(&b_sh, &[]).is_err());
        assert!(validate_no_shell_invocation("sh", &[]).is_err());
        assert!(validate_no_shell_invocation("zsh", &[]).is_err());
        assert!(validate_no_shell_invocation(&bin_b_sh, &[]).is_err());
        assert!(validate_no_shell_invocation("/bin/sh", &[]).is_err());

        // Prohibited argv[0] shell binaries
        let b_argv = vec![
            OsString::from(&b_sh),
            OsString::from("-c"),
            OsString::from("cargo test"),
        ];
        assert!(validate_no_shell_invocation("cargo-test", &b_argv).is_err());

        let bin_sh_argv = vec![
            OsString::from("/bin/sh"),
            OsString::from("-c"),
            OsString::from("cargo build"),
        ];
        assert!(validate_no_shell_invocation("cargo-build", &bin_sh_argv).is_err());

        // Prohibited /usr/bin/env wrapping a shell
        let env_b = vec![OsString::from("/usr/bin/env"), OsString::from(&b_sh)];
        assert!(validate_no_shell_invocation("cargo-test", &env_b).is_err());

        // Allowed typed tool adapter invocations
        let cargo_argv = vec![
            OsString::from("cargo"),
            OsString::from("build"),
            OsString::from("--release"),
        ];
        assert!(validate_no_shell_invocation("cargo-build", &cargo_argv).is_ok());

        let mdformat_argv = vec![
            OsString::from("mdformat"),
            OsString::from("--check"),
            OsString::from("README.md"),
        ];
        assert!(validate_no_shell_invocation("mdformat", &mdformat_argv).is_ok());
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_typed_tool_adapter_execution_subtask_24() {
        let dir = tempdir().unwrap();
        let config = WorkerConfig {
            controller_url: "ws://127.0.0.1:8000/api/cluster/tunnel".into(),
            cluster_token: "test".into(),
            node_id: "worker-node".into(),
            arch: "x86_64".into(),
            tags: vec![],
            max_slots: 1,
            workspace_dir: dir.path().to_path_buf(),
            toolchains: vec![],
            use_btrfs: false,
            isolation_mode: IsolationMode::None,
            rust_semver: None,
            ..WorkerConfig::default()
        };
        let runner = StageRunner::new(config);
        let (tx, _rx) = mpsc::channel(10);

        // Verify cargo-build argv building and validation
        let registry = mu_ci_tools::ToolRegistry::with_builtin_adapters();
        let adapter = registry
            .get("cargo-build")
            .expect("cargo-build adapter must exist");
        let tool_inv = mu_ci_tools::ToolInvocation::new("cargo-build", ["--release"]);
        assert!(adapter.validate(&tool_inv).is_ok());
        let argv = adapter.build_argv(&tool_inv).unwrap();
        assert_eq!(argv[0], "cargo");
        assert_eq!(argv[1], "build");
        assert_eq!(argv[2], "--release");
        assert!(validate_no_shell_invocation("cargo-build", &argv).is_ok());

        // Verify mdformat argv building and validation
        let md_adapter = registry
            .get("mdformat")
            .expect("mdformat adapter must exist");
        let md_inv = mu_ci_tools::ToolInvocation::new("mdformat", ["--check", "README.md"]);
        assert!(md_adapter.validate(&md_inv).is_ok());
        let md_argv = md_adapter.build_argv(&md_inv).unwrap();
        assert_eq!(md_argv[0], "mdformat");
        assert_eq!(md_argv[1], "--check");
        assert_eq!(md_argv[2], "README.md");
        assert!(validate_no_shell_invocation("mdformat", &md_argv).is_ok());

        // Test typed task execution with invalid tool fails cleanly
        let task = StageDispatchTask {
            job_id: "test-job-24".into(),
            stage_id: "test-stage-24".into(),
            stage_name: "test".into(),
            repo_name: "LMA1980/test-repo".into(),
            clone_url: "".into(),
            commit_sha: "head".into(),
            command: "".into(),
            working_dir: None,
            env_vars: vec![],
            timeout_seconds: 5,
            threads: 1,
            toolchain: None,
            exclusive: false,
            max_concurrent_per_node: 1,
            tasks: vec![TypedTaskInvocation {
                task_id: "t1".into(),
                tool_name: "unsupported-tool-xyz".into(),
                args: vec![],
                working_dir: None,
                env_vars: vec![],
                sandbox: SandboxConstraintSpec::default(),
                sccache_mode: Default::default(),
            }],
            sandbox_constraints: SandboxConstraintSpec::default(),
            traceparent: None,
            sccache_mode: Default::default(),
        };

        let res = runner.run_stage(&task, tx, None).await;
        assert_eq!(res.exit_code, 127);
        assert!(res
            .error_message
            .unwrap()
            .contains("Unknown or unsupported tool"));
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_reject_empty_typed_tasks_subtask_28() {
        let dir = tempdir().unwrap();
        let config = WorkerConfig {
            controller_url: "ws://127.0.0.1:8000/api/cluster/tunnel".into(),
            cluster_token: "test".into(),
            node_id: "worker-node".into(),
            arch: "x86_64".into(),
            tags: vec![],
            max_slots: 1,
            workspace_dir: dir.path().to_path_buf(),
            toolchains: vec![],
            use_btrfs: false,
            isolation_mode: IsolationMode::None,
            rust_semver: None,
            ..WorkerConfig::default()
        };
        let runner = StageRunner::new(config);
        let (tx, _rx) = mpsc::channel(10);

        let task = StageDispatchTask {
            job_id: "test-reject-empty-job".into(),
            stage_id: "test-reject-empty-stage".into(),
            stage_name: "test".into(),
            repo_name: "LMA1980/test-repo".into(),
            clone_url: "".into(),
            commit_sha: "head".into(),
            command: "".into(),
            working_dir: None,
            env_vars: vec![],
            timeout_seconds: 5,
            threads: 1,
            toolchain: None,
            exclusive: false,
            max_concurrent_per_node: 1,
            tasks: vec![],
            sandbox_constraints: SandboxConstraintSpec::default(),
            traceparent: None,
            sccache_mode: Default::default(),
        };

        let res = runner.run_stage(&task, tx, None).await;
        assert_eq!(res.exit_code, -1);
        assert_eq!(
            res.error_message.as_deref(),
            Some("StageDispatchTask requires non-empty typed tasks")
        );
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_fail_closed_security_grant_denied_exit_handler_subtask_21() {
        let dir = tempdir().unwrap();
        let ceiling_path = dir.path().join("ceiling.yml");

        // Ceiling restricts max_memlock_kb to 1024 KB
        let ceiling_yaml = r#"
node_id: worker-node
arch: x86_64
allowed_backends: [Kernel]
allowed_read_prefixes: [/]
allowed_write_prefixes: [/tmp]
allowed_exec_prefixes: [/usr/bin]
allowed_egress_cidrs: [0.0.0.0/0]
max_memlock_kb: 1024
max_cpu_cores: 4
max_memory_mb: 8192
max_pids: 512
allow_spacemit_ai_thread: false
"#;
        std::fs::write(&ceiling_path, ceiling_yaml).unwrap();

        let sandbox_runner = WorkerSandboxRunner::with_custom_paths(
            "worker-node".into(),
            "x86_64".into(),
            ceiling_path,
            dir.path().join("set_ai_thread"),
        );

        let config = WorkerConfig {
            controller_url: "ws://127.0.0.1:8000/api/cluster/tunnel".into(),
            cluster_token: "test".into(),
            node_id: "worker-node".into(),
            arch: "x86_64".into(),
            tags: vec![],
            max_slots: 1,
            workspace_dir: dir.path().to_path_buf(),
            toolchains: vec![],
            use_btrfs: false,
            isolation_mode: IsolationMode::None,
            rust_semver: None,
            ..WorkerConfig::default()
        };

        let runner = StageRunner::with_sandbox_runner(config, sandbox_runner);
        let (tx, _rx) = mpsc::channel(10);

        // Stage dispatch requesting 8192 KB memlock (exceeds 1024 KB ceiling)
        let excessive_constraints = SandboxConstraintSpec {
            memlock_limit_kb: 8192,
            ..Default::default()
        };

        let task = StageDispatchTask {
            job_id: "job-sec-violate".into(),
            stage_id: "stage-sec-violate".into(),
            stage_name: "test".into(),
            repo_name: "LMA1980/test-repo".into(),
            clone_url: "".into(),
            commit_sha: "head".into(),
            command: "".into(),
            working_dir: None,
            env_vars: vec![],
            timeout_seconds: 5,
            threads: 1,
            toolchain: None,
            exclusive: false,
            max_concurrent_per_node: 1,
            tasks: vec![TypedTaskInvocation {
                task_id: "sec-task-1".into(),
                tool_name: "cargo-fmt".into(),
                args: vec!["--version".into()],
                working_dir: None,
                env_vars: vec![],
                sandbox: SandboxConstraintSpec::default(),
                sccache_mode: Default::default(),
            }],
            sandbox_constraints: excessive_constraints,
            traceparent: None,
            sccache_mode: Default::default(),
        };

        let res = runner.run_stage(&task, tx, None).await;
        assert_eq!(
            res.exit_code, 126,
            "SecurityGrantDenied must exit with code 126"
        );
        assert!(res.security_grant_denied.is_some());
        let denied = res.security_grant_denied.unwrap();
        assert_eq!(denied.job_id, "job-sec-violate");
        assert_eq!(denied.stage_id, "stage-sec-violate");
        assert_eq!(denied.offending_field, "memlock_limit_kb");
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_run_stage_rejects_path_traversal() {
        let dir = tempdir().unwrap();
        let config = WorkerConfig {
            controller_url: "ws://127.0.0.1:8000/api/cluster/tunnel".into(),
            cluster_token: "test".into(),
            node_id: "worker-node".into(),
            arch: "x86_64".into(),
            tags: vec![],
            max_slots: 1,
            workspace_dir: dir.path().to_path_buf(),
            toolchains: vec![],
            use_btrfs: false,
            isolation_mode: IsolationMode::None,
            rust_semver: None,
            ..WorkerConfig::default()
        };
        let runner = StageRunner::new(config);
        let (tx, _rx) = mpsc::channel(10);

        // Malicious repo_name
        let bad_repo_task = StageDispatchTask {
            job_id: "j1".into(),
            stage_id: "s1".into(),
            stage_name: "test".into(),
            repo_name: "../../etc/passwd".into(),
            clone_url: "".into(),
            commit_sha: "head".into(),
            command: "echo test".into(),
            working_dir: None,
            env_vars: vec![],
            timeout_seconds: 5,
            threads: 1,
            toolchain: None,
            exclusive: false,
            max_concurrent_per_node: 1,
            tasks: vec![],
            sandbox_constraints: SandboxConstraintSpec::default(),
            traceparent: None,
            sccache_mode: Default::default(),
        };
        let res = runner.run_stage(&bad_repo_task, tx.clone(), None).await;
        assert_eq!(res.exit_code, -1);
        assert!(res
            .error_message
            .unwrap()
            .contains("invalid or unsafe repository name"));

        // Malicious working_dir
        let bad_working_dir_task = StageDispatchTask {
            job_id: "j1".into(),
            stage_id: "s1".into(),
            stage_name: "test".into(),
            repo_name: "LMA1980/test-repo".into(),
            clone_url: "".into(),
            commit_sha: "head".into(),
            command: "echo test".into(),
            working_dir: Some("/etc".into()),
            env_vars: vec![],
            timeout_seconds: 5,
            threads: 1,
            toolchain: None,
            exclusive: false,
            max_concurrent_per_node: 1,
            tasks: vec![],
            sandbox_constraints: SandboxConstraintSpec::default(),
            traceparent: None,
            sccache_mode: Default::default(),
        };
        let res2 = runner
            .run_stage(&bad_working_dir_task, tx.clone(), None)
            .await;
        assert_eq!(res2.exit_code, -1);
        assert!(res2
            .error_message
            .unwrap()
            .contains("Absolute paths are forbidden"));
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_stage_runner_w3c_traceparent_and_child_span_subtask_33() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock collector");
        let collector_addr = listener.local_addr().expect("collector local addr");
        let collector_handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept collector");
            let mut frames = Vec::new();
            while let Ok((hdr, payload)) = crate::telemetry_emitter::read_frame(&mut stream).await {
                frames.push((hdr, payload));
            }
            frames
        });

        let dir = tempdir().unwrap();
        let config = WorkerConfig {
            controller_url: "ws://127.0.0.1:8000/api/cluster/tunnel".into(),
            cluster_token: "test".into(),
            node_id: "worker-riscv64".into(),
            arch: "riscv64".into(),
            tags: vec!["k3".into(), "x100".into()],
            max_slots: 1,
            workspace_dir: dir.path().to_path_buf(),
            toolchains: vec![],
            use_btrfs: false,
            isolation_mode: IsolationMode::None,
            rust_semver: None,
            ..WorkerConfig::default()
        };
        let runner = StageRunner::with_sandbox_runner(
            config.clone(),
            WorkerSandboxRunner::with_custom_paths(
                config.node_id.clone(),
                config.arch.clone(),
                dir.path().join("missing-ceiling.yml"),
                dir.path().join("set_ai_thread"),
            )
            .with_allow_default_ceiling(true)
            .with_workspace_dir(config.workspace_dir.clone()),
        )
        .with_bypass_task_sandbox_for_unit_test(true)
        .with_telemetry_emitter(TelemetryEmitter::new(collector_addr.to_string()));
        let (tx, mut rx) = mpsc::channel(32);

        let parent_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let task = StageDispatchTask {
            job_id: "job-trace-33".into(),
            stage_id: "stage-fmt-33".into(),
            stage_name: "fmt".into(),
            repo_name: "LMA1980/mu-ci-worker".into(),
            clone_url: "".into(),
            commit_sha: "deadbeef".into(),
            command: "".into(),
            working_dir: None,
            env_vars: vec![],
            timeout_seconds: 10,
            threads: 1,
            toolchain: None,
            exclusive: false,
            max_concurrent_per_node: 1,
            tasks: vec![TypedTaskInvocation {
                task_id: "fmt-ver".into(),
                tool_name: "cargo-fmt".into(),
                args: vec!["--version".into()],
                working_dir: None,
                env_vars: vec![],
                sandbox: SandboxConstraintSpec::default(),
                sccache_mode: Default::default(),
            }],
            sandbox_constraints: SandboxConstraintSpec::default(),
            traceparent: Some(parent_tp.to_string()),
            sccache_mode: Default::default(),
        };

        let res = runner.run_stage(&task, tx, None).await;
        assert_eq!(res.exit_code, 0, "err={:?}", res.error_message);
        assert_eq!(res.traceparent.as_deref(), Some(parent_tp));
        let span = res.child_span.expect("child span must be produced");
        assert_eq!(span.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(span.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_ne!(span.span_id, "00f067aa0ba902b7");
        assert_eq!(span.status_code, "OK");
        assert_eq!(span.node_id, "worker-riscv64");
        assert!(span.attributes_json.contains("\"cpu_cluster\":\"X100\""));
        assert!(span.attributes_json.contains("\"vlen_bits\":256"));

        let mut streamed_logs = Vec::new();
        while let Ok(batch_bytes) = rx.try_recv() {
            let decoded = mu_ci_ipc::decode_log_batch(&batch_bytes).expect("decode log batch");
            for entry in decoded {
                assert!(!entry.content.contains('\n') && !entry.content.contains('\r'));
                streamed_logs.push(entry);
            }
        }
        assert!(
            streamed_logs.iter().any(|l| l.line_no >= 1),
            "expected tool output lines streamed once over log_tx"
        );

        let collector_frames = collector_handle.await.expect("join collector");
        assert_eq!(collector_frames.len(), 1);
        assert_eq!(
            collector_frames[0].0.msg_type,
            crate::telemetry_emitter::MSG_TYPE_ARROW_OTEL_SPANS
        );
    }

    #[test]
    fn test_cross_compile_factory_vs_native_toolchain_env() {
        let dir = tempdir().unwrap();
        let cross_cfg = WorkerConfig {
            controller_url: "ws://127.0.0.1:8000/api/cluster/tunnel".into(),
            cluster_token: "test".into(),
            node_id: "node-b".into(),
            arch: "x86_64".into(),
            tags: vec![
                "x86_64".into(),
                "cross-compile".into(),
                "riscv64".into(),
                "build".into(),
            ],
            max_slots: 1,
            workspace_dir: dir.path().to_path_buf(),
            toolchains: vec![
                "system".into(),
                "llvm-24".into(),
                "gcc-17-spacemit-x100".into(),
            ],
            use_btrfs: false,
            isolation_mode: IsolationMode::None,
            rust_semver: None,
            ..WorkerConfig::default()
        };
        let cross_runner = StageRunner::new(cross_cfg);

        let mut task = StageDispatchTask {
            job_id: "job-cross-1".into(),
            stage_id: "build-release".into(),
            stage_name: "Build Release".into(),
            repo_name: "LMA1980/k3-core".into(),
            clone_url: "".into(),
            commit_sha: "deadbeef".into(),
            command: "".into(),
            working_dir: None,
            env_vars: vec![],
            timeout_seconds: 10,
            threads: 6,
            toolchain: Some("llvm-24".into()),
            exclusive: false,
            max_concurrent_per_node: 1,
            tasks: vec![],
            sandbox_constraints: SandboxConstraintSpec::default(),
            traceparent: None,
            sccache_mode: Default::default(),
        };

        let cross_envs: std::collections::HashMap<&str, String> = cross_runner
            .compute_toolchain_env(&task, "/usr/bin:/bin")
            .into_iter()
            .collect();
        assert_eq!(
            cross_envs.get("CARGO_BUILD_TARGET").map(String::as_str),
            Some("riscv64gc-unknown-linux-gnu")
        );
        assert_eq!(
            cross_envs
                .get("CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER")
                .map(String::as_str),
            Some("clang")
        );
        let expected_sysroot = if Path::new("/opt/sysroots/riscv64-linux-gnu").exists() {
            "/opt/sysroots/riscv64-linux-gnu"
        } else {
            "/"
        };
        let expected_rustflags = format!(
            "-C target-feature=+v -C target-cpu=spacemit-x100 -C link-arg=--target=riscv64-linux-gnu -C link-arg=--sysroot={expected_sysroot} -C link-arg=-fuse-ld=lld"
        );
        assert_eq!(
            cross_envs
                .get("CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_RUSTFLAGS")
                .map(String::as_str),
            Some(expected_rustflags.as_str())
        );
        // Host RUSTFLAGS must not be set on x86_64 cross-builds so host build.rs/proc-macros compile cleanly
        assert!(!cross_envs.contains_key("RUSTFLAGS"));

        // Verify native riscv64 worker behavior
        let native_cfg = WorkerConfig {
            node_id: "worker-riscv64".into(),
            arch: "riscv64".into(),
            ..cross_runner.config.clone()
        };
        let native_runner = StageRunner::new(native_cfg);
        let native_envs: std::collections::HashMap<&str, String> = native_runner
            .compute_toolchain_env(&task, "/usr/bin:/bin")
            .into_iter()
            .collect();
        assert!(!native_envs.contains_key("CARGO_BUILD_TARGET"));
        assert_eq!(
            native_envs.get("RUSTFLAGS").map(String::as_str),
            Some("-C target-feature=+v -C target-cpu=spacemit-x100")
        );

        // Verify gcc-17-spacemit-x100 cross-compile env
        task.toolchain = Some("gcc-17-spacemit-x100".into());
        let gcc_cross_envs: std::collections::HashMap<&str, String> = cross_runner
            .compute_toolchain_env(&task, "/usr/bin:/bin")
            .into_iter()
            .collect();
        assert_eq!(
            gcc_cross_envs.get("CARGO_BUILD_TARGET").map(String::as_str),
            Some("riscv64gc-unknown-linux-gnu")
        );
        assert_eq!(
            gcc_cross_envs
                .get("CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER")
                .map(String::as_str),
            Some("riscv64-unknown-linux-gnu-gcc")
        );
    }

    #[test]
    fn test_compute_sccache_env_modes_and_tool_exclusions() {
        let dir = tempdir().unwrap();
        let cfg = WorkerConfig {
            controller_url: "ws://127.0.0.1:8000/api/cluster/tunnel".into(),
            cluster_token: "test".into(),
            node_id: "node-a".into(),
            arch: "x86_64".into(),
            tags: vec!["x86_64".into(), "sccache".into()],
            max_slots: 1,
            workspace_dir: dir.path().to_path_buf(),
            toolchains: vec!["system".into()],
            use_btrfs: false,
            isolation_mode: IsolationMode::None,
            rust_semver: None,
            ..WorkerConfig::default()
        };
        let runner = StageRunner::new(cfg);
        let sccache_path = Path::new("/usr/local/bin/sccache");
        let extra = vec![
            ("SCCACHE_BUCKET".to_string(), "sccache".to_string()),
            (
                "SCCACHE_ENDPOINT".to_string(),
                "http://127.0.0.1:3900".to_string(),
            ),
        ];

        // 1. SccacheMode::Try with eligible tool (cargo-clippy) and sccache present -> injects RUSTC_WRAPPER + CARGO_INCREMENTAL=0
        let task_try = StageDispatchTask {
            job_id: "j1".into(),
            stage_id: "s1".into(),
            sccache_mode: SccacheMode::Try,
            ..Default::default()
        };
        let inv_clippy = TypedTaskInvocation {
            task_id: "t-clippy".into(),
            tool_name: "cargo-clippy".into(),
            sccache_mode: SccacheMode::Try,
            ..Default::default()
        };
        let envs = runner
            .compute_sccache_env(&task_try, &inv_clippy, Some(sccache_path), &extra)
            .expect("try with binary should succeed");
        let map: std::collections::HashMap<String, String> = envs.into_iter().collect();
        assert_eq!(
            map.get("RUSTC_WRAPPER").map(String::as_str),
            Some("/usr/local/bin/sccache")
        );
        assert_eq!(map.get("CARGO_INCREMENTAL").map(String::as_str), Some("0"));
        assert_eq!(
            map.get("SCCACHE_IDLE_TIMEOUT").map(String::as_str),
            Some("0")
        );
        assert_eq!(
            map.get("SCCACHE_BUCKET").map(String::as_str),
            Some("sccache")
        );

        // 1b. cargo-check is also eligible for sccache
        assert!(StageRunner::is_sccache_eligible_tool("cargo-check"));

        // 2. SccacheMode::Try when sccache binary is missing -> falls back gracefully (Ok(empty))
        let envs_missing = runner
            .compute_sccache_env(&task_try, &inv_clippy, None, &extra)
            .expect("try without binary must not fail");
        assert!(envs_missing.is_empty());

        // 3. SccacheMode::Mandatory when sccache binary is missing -> fails closed with Err
        let inv_mandatory = TypedTaskInvocation {
            task_id: "t-build".into(),
            tool_name: "cargo-build".into(),
            sccache_mode: SccacheMode::Mandatory,
            ..Default::default()
        };
        let err = runner
            .compute_sccache_env(&task_try, &inv_mandatory, None, &extra)
            .expect_err("mandatory without binary must fail closed");
        assert!(err.contains("requires sccache: mandatory"));

        // 4. SccacheMode::Off -> returns empty even when binary is present
        let inv_off = TypedTaskInvocation {
            task_id: "t-off".into(),
            tool_name: "cargo-build".into(),
            sccache_mode: SccacheMode::Off,
            ..Default::default()
        };
        let envs_off = runner
            .compute_sccache_env(&task_try, &inv_off, Some(sccache_path), &extra)
            .expect("off mode should succeed");
        assert!(envs_off.is_empty());

        // 5. Excluded tools (cargo-miri, cargo-llvm-cov, cargo-fmt) do not get RUSTC_WRAPPER clobbered
        for excluded in ["cargo-miri", "cargo-llvm-cov", "cargo-fmt", "cargo-audit"] {
            let inv_excl = TypedTaskInvocation {
                task_id: "t-excl".into(),
                tool_name: excluded.into(),
                sccache_mode: SccacheMode::Try,
                ..Default::default()
            };
            let envs_excl = runner
                .compute_sccache_env(&task_try, &inv_excl, Some(sccache_path), &extra)
                .expect("excluded tool should succeed");
            assert!(
                envs_excl.is_empty(),
                "Tool {excluded} must not inject RUSTC_WRAPPER"
            );
        }

        // 6. Mixed stage: stage-level sccache_mode is Mandatory (for worker tag routing),
        //    but individual tasks preserve their resolved Try / Off / Mandatory modes.
        let mixed_stage = StageDispatchTask {
            job_id: "j-mixed".into(),
            stage_id: "s-mixed".into(),
            sccache_mode: SccacheMode::Mandatory,
            tasks: vec![inv_clippy.clone(), inv_off.clone(), inv_mandatory.clone()],
            ..Default::default()
        };
        assert_eq!(
            StageRunner::resolve_effective_sccache_mode(&mixed_stage, &mixed_stage.tasks[0]),
            SccacheMode::Try
        );
        assert_eq!(
            StageRunner::resolve_effective_sccache_mode(&mixed_stage, &mixed_stage.tasks[1]),
            SccacheMode::Off
        );
        assert_eq!(
            StageRunner::resolve_effective_sccache_mode(&mixed_stage, &mixed_stage.tasks[2]),
            SccacheMode::Mandatory
        );

        // 7. Offline (CLONE_NEWNET) KernelSandbox bypasses host TCP sccache in Try mode
        //    and fails fast in Mandatory mode.
        let mut cmd_try = tokio::process::Command::new("cargo");
        cmd_try.env("RUSTC_WRAPPER", "/usr/local/bin/sccache");
        runner
            .apply_sccache_env(&mut cmd_try, &task_try, &inv_clippy, true)
            .expect("try mode must skip host TCP sccache cleanly in offline sandbox");
        let err_mand = runner
            .apply_sccache_env(&mut cmd_try, &task_try, &inv_mandatory, true)
            .expect_err("mandatory mode must fail fast in offline sandbox without UDS");
        assert!(err_mand.contains("CLONE_NEWNET"));
    }

    #[test]
    fn test_ensure_sccache_server_healthy_and_local_disk_hijack_recovery() {
        let extra = vec![("SCCACHE_BUCKET".to_string(), "sccache".to_string())];
        let mut daemon_state = "local_disk".to_string();

        // 1. Auto-recover when daemon started in Local disk mode despite SCCACHE_BUCKET
        StageRunner::ensure_sccache_server_healthy_with(&extra, |arg, _| match arg {
            "--stop-server" => {
                if daemon_state != "permanently_broken" {
                    daemon_state = "stopped".to_string();
                }
                Ok((Some(0), String::new(), String::new()))
            }
            "--show-stats" => match daemon_state.as_str() {
                "local_disk" => Ok((
                    Some(0),
                    "Cache location                  Local disk: /tmp/sccache".to_string(),
                    String::new(),
                )),
                "stopped" | "s3" => {
                    daemon_state = "s3".to_string();
                    Ok((
                        Some(0),
                        "Cache location                  S3, bucket: Bucket(name=sccache)"
                            .to_string(),
                        String::new(),
                    ))
                }
                _ => Ok((Some(1), String::new(), "sccache daemon error".to_string())),
            },
            _ => Err("unexpected arg".to_string()),
        })
        .expect("should auto-recover from Local disk hijack to S3");
        assert_eq!(
            daemon_state, "s3",
            "Daemon must have been stopped and restarted in S3 mode"
        );

        // 2. Transiently wedged daemon (healed by --stop-server + retry)
        daemon_state = "wedged".to_string();
        StageRunner::ensure_sccache_server_healthy_with(&extra, |arg, _| match arg {
            "--stop-server" => {
                daemon_state = "stopped".to_string();
                Ok((Some(0), String::new(), String::new()))
            }
            "--show-stats" => match daemon_state.as_str() {
                "stopped" | "s3" => {
                    daemon_state = "s3".to_string();
                    Ok((
                        Some(0),
                        "Cache location                  S3, bucket: Bucket(name=sccache)"
                            .to_string(),
                        String::new(),
                    ))
                }
                _ => Ok((Some(1), String::new(), "wedged socket".to_string())),
            },
            _ => Err("unexpected arg".to_string()),
        })
        .expect("should auto-recover from transiently wedged daemon");
        assert_eq!(daemon_state, "s3");

        // 3. Permanently broken daemon fails health check
        let err = StageRunner::ensure_sccache_server_healthy_with(&extra, |arg, _| match arg {
            "--stop-server" => Ok((Some(0), String::new(), String::new())),
            "--show-stats" => Ok((
                Some(1),
                String::new(),
                "S3 endpoint unreachable".to_string(),
            )),
            _ => Err("unexpected arg".to_string()),
        })
        .expect_err("broken daemon must return Err");
        assert!(err.contains("sccache health check failed"));
        assert!(err.contains("S3 endpoint unreachable"));
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_pump_stream_with_flush_ticker_flushes_sub_batch_lines_before_eof() {
        use mu_ci_ipc::decode_log_batch;
        use tokio::io::AsyncWriteExt;

        let (mut writer, reader) = tokio::io::duplex(4096);
        let (log_tx, mut log_rx) = mpsc::channel::<Vec<u8>>(16);
        let line_counter = Arc::new(AtomicU32::new(1));

        let pump_task = tokio::spawn(pump_stream_with_flush_ticker(
            reader,
            2,
            "job-ticker-test".to_string(),
            "miri-check".to_string(),
            "worker-riscv64".to_string(),
            line_counter,
            log_tx,
        ));

        // Write 3 lines (< 16 batch threshold) and keep the stream open (simulating a long stage).
        writer
            .write_all(b"   Compiling mu-ci-worker v0.1.0\n    Finished `test` profile\n     Running unittests src/lib.rs\n")
            .await
            .expect("write lines");

        // Expect the 250ms ticker to flush the 3 buffered lines well before EOF.
        let batch_bytes = tokio::time::timeout(Duration::from_millis(800), log_rx.recv())
            .await
            .expect("sub-16 line batch must flush within 800ms before EOF")
            .expect("log_tx channel open");
        let decoded = decode_log_batch(&batch_bytes).expect("decode log batch");
        assert_eq!(decoded.len(), 3);
        assert_eq!(decoded[0].stream, 2);
        assert_eq!(decoded[0].line_no, 1);
        assert_eq!(decoded[0].content, "   Compiling mu-ci-worker v0.1.0");
        assert_eq!(decoded[2].line_no, 3);
        assert_eq!(decoded[2].content, "     Running unittests src/lib.rs");

        // Close writer and verify collected bytes match.
        drop(writer);
        let collected = pump_task.await.expect("pump task join");
        assert!(String::from_utf8_lossy(&collected).contains("Running unittests"));
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_pump_stream_with_flush_ticker_handles_non_utf8_lossily_to_eof() {
        use mu_ci_ipc::decode_log_batch;
        use tokio::io::AsyncWriteExt;

        let (mut writer, reader) = tokio::io::duplex(4096);
        let (log_tx, mut log_rx) = mpsc::channel::<Vec<u8>>(16);
        let line_counter = Arc::new(AtomicU32::new(1));

        let pump_task = tokio::spawn(pump_stream_with_flush_ticker(
            reader,
            1,
            "job-utf8-lossy".to_string(),
            "test-check".to_string(),
            "worker-riscv64".to_string(),
            line_counter,
            log_tx,
        ));

        let raw_payload =
            b"line one ok\nline two \xff\xfe invalid utf8\r\nline three after invalid\nfinal partial line";
        writer
            .write_all(raw_payload)
            .await
            .expect("write raw bytes");
        drop(writer);

        let collected = pump_task.await.expect("pump task join");
        assert_eq!(collected, raw_payload);

        let mut entries = Vec::new();
        while let Ok(batch_bytes) = log_rx.try_recv() {
            entries.extend(decode_log_batch(&batch_bytes).expect("decode batch"));
        }
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].content, "line one ok");
        assert_eq!(entries[1].content, "line two \u{FFFD}\u{FFFD} invalid utf8");
        assert_eq!(entries[2].content, "line three after invalid");
        assert_eq!(entries[3].content, "final partial line");
        for entry in &entries {
            assert!(!entry.content.contains('\n') && !entry.content.contains('\r'));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_resolve_exit_status_reports_unix_signals() {
        let mut child_kill = Command::new("/bin/sleep")
            .arg("30")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep for SIGKILL");
        let pid_kill = child_kill.id().expect("child pid") as i32;
        unsafe {
            assert_eq!(libc::kill(pid_kill, libc::SIGKILL), 0);
        }
        let status_kill = child_kill.wait().await.expect("wait SIGKILL");
        let (code_kill, msg_kill) = resolve_exit_status("cargo-miri", status_kill);
        assert_eq!(code_kill, 137);
        let msg_kill = msg_kill.expect("SIGKILL diagnostic");
        assert!(msg_kill.contains("signal 9"));
        assert!(msg_kill.contains("SIGKILL"));
        assert!(msg_kill.contains("137"));

        let mut child_term = Command::new("/bin/sleep")
            .arg("30")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep for SIGTERM");
        let pid_term = child_term.id().expect("child pid") as i32;
        unsafe {
            assert_eq!(libc::kill(pid_term, libc::SIGTERM), 0);
        }
        let status_term = child_term.wait().await.expect("wait SIGTERM");
        let (code_term, msg_term) = resolve_exit_status("cargo-test", status_term);
        assert_eq!(code_term, 143);
        let msg_term = msg_term.expect("SIGTERM diagnostic");
        assert!(msg_term.contains("signal 15"));
        assert!(msg_term.contains("SIGTERM"));
        assert!(msg_term.contains("143"));

        let status_fail = Command::new("/bin/sh")
            .args(["-c", "exit 101"])
            .status()
            .await
            .expect("run exit 101");
        let (code_fail, msg_fail) = resolve_exit_status("cargo-clippy", status_fail);
        assert_eq!(code_fail, 101);
        assert_eq!(
            msg_fail.as_deref(),
            Some("Tool 'cargo-clippy' exited with status code 101")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_timeout_kills_process_group_before_pipe_eof_and_flushes_metrics() {
        use mu_ci_ipc::decode_log_batch;

        let dir = tempdir().unwrap();
        let config = WorkerConfig {
            controller_url: "ws://127.0.0.1:8000/api/cluster/tunnel".into(),
            cluster_token: "test".into(),
            node_id: "worker-riscv64".into(),
            arch: "riscv64".into(),
            tags: vec!["k3".into()],
            max_slots: 1,
            workspace_dir: dir.path().to_path_buf(),
            toolchains: vec!["system".into()],
            use_btrfs: false,
            isolation_mode: IsolationMode::None,
            rust_semver: None,
            ..WorkerConfig::default()
        };
        let runner = StageRunner::new(config);
        let task = StageDispatchTask {
            job_id: "job-timeout-pg".into(),
            stage_id: "miri-check".into(),
            stage_name: "Miri".into(),
            repo_name: "LMA1980/mu-ci-worker".into(),
            clone_url: "".into(),
            commit_sha: "deadbeef".into(),
            command: "".into(),
            working_dir: None,
            env_vars: vec![],
            timeout_seconds: 1,
            threads: 2,
            toolchain: None,
            exclusive: false,
            max_concurrent_per_node: 1,
            tasks: vec![TypedTaskInvocation {
                task_id: "miri-1".into(),
                tool_name: "cargo-miri".into(),
                args: vec!["test".into()],
                working_dir: None,
                env_vars: vec![],
                sandbox: SandboxConstraintSpec::default(),
                sccache_mode: Default::default(),
            }],
            sandbox_constraints: SandboxConstraintSpec::default(),
            traceparent: None,
            sccache_mode: Default::default(),
        };

        use std::io::Read;
        use std::os::fd::AsRawFd;
        let (mut liveness_rx, liveness_tx) = std::os::unix::net::UnixStream::pair().unwrap();
        let tx_fd = liveness_tx.as_raw_fd();
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "sleep 30 & gpid=$!; printf \"GPID=%s\\nrunning 2 tests\\ntest alpha::passes ... ok\\ntest beta::passes ... ok\\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\\n\" \"$gpid\"; sleep 30",
        ]);
        cmd.process_group(0);
        unsafe {
            cmd.pre_exec(move || {
                // Clear FD_CLOEXEC on the write end so both shell and grandchild inherit it;
                // EOF on liveness_rx proves kernel do_exit() even if PID 1 has not reaped zombies.
                let flags = libc::fcntl(tx_fd, libc::F_GETFD);
                if flags >= 0 {
                    libc::fcntl(tx_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                }
                Ok(())
            });
        }

        let adapter = mu_ci_tools::adapters::CargoMiriAdapter;
        let inv = &task.tasks[0];
        let argv = vec![OsString::from("/bin/sh")];
        let (log_tx, mut log_rx) = mpsc::channel(32);
        let mut started_tx = None;
        let line_counter = Arc::new(AtomicU32::new(1));
        let hw = HardwareProfile::detect(&runner.config, &task, Some(inv));
        let mut trace_session =
            StageTraceSession::from_dispatch_task(&task, &runner.config.node_id, &hw);
        let mut cancel_rx = None;
        let mut all_test_runs = Vec::new();
        let mut all_bench_runs = Vec::new();

        let started = std::time::Instant::now();
        let outcome = runner
            .execute_tool_process(
                cmd,
                None,
                &adapter,
                &task,
                inv,
                &argv,
                &log_tx,
                &mut started_tx,
                &line_counter,
                &mut trace_session,
                &mut cancel_rx,
                &mut all_test_runs,
                &mut all_bench_runs,
            )
            .await;
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_secs(5),
            "Timeout must kill grandchild holding stdout open promptly, elapsed: {:?}",
            elapsed
        );
        let (_, code, span_outcome, msg) = outcome.expect_err("command must time out");
        assert_eq!(code, 124);
        assert_eq!(span_outcome, StageSpanOutcome::TimedOut);
        assert!(msg.contains("timed out after 1 seconds"));

        // Verify partial test metrics were flushed on timeout (#75).
        assert_eq!(all_test_runs.len(), 2);
        assert_eq!(all_test_runs[0].test_name, "alpha::passes");
        assert_eq!(all_test_runs[0].status, "ok");
        assert_eq!(all_test_runs[1].test_name, "beta::passes");

        // Verify buffered logs were drained and grandchild PID was terminated (#74, #75).
        let mut logs = Vec::new();
        while let Ok(batch) = log_rx.try_recv() {
            logs.extend(decode_log_batch(&batch).expect("decode batch"));
        }
        let gpid_line = logs
            .iter()
            .find(|l| l.content.starts_with("GPID="))
            .expect("GPID log line captured before timeout");
        let gpid: i32 = gpid_line
            .content
            .trim_start_matches("GPID=")
            .trim()
            .parse()
            .expect("numeric grandchild pid");
        // Drop the parent's copy of the inherited socket so EOF proves all processes in the
        // group (including un-reaped zombies under CLONE_NEWPID) have exited.
        drop(liveness_tx);
        liveness_rx.set_nonblocking(true).unwrap();
        let mut buf = [0u8; 1];
        let mut terminated = false;
        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        while std::time::Instant::now() < deadline {
            match liveness_rx.read(&mut buf) {
                Ok(0) => {
                    terminated = true;
                    break;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => panic!("unexpected liveness_rx read error for grandchild {gpid}: {e}"),
                Ok(_) => {}
            }
        }
        assert!(
            terminated,
            "Grandchild process {gpid} must be terminated when stage times out"
        );
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_prepare_stage_workspace_captures_git_stdio_without_inheriting_fds() {
        use mu_ci_ipc::decode_log_batch;

        let dir = tempdir().unwrap();
        let origin_repo = dir.path().join("origin-repo");
        std::fs::create_dir_all(&origin_repo).unwrap();

        let run_git = |args: &[&str], cwd: &Path| {
            let out = std::process::Command::new("git")
                .args(args)
                .env("GIT_AUTHOR_NAME", "CI")
                .env("GIT_AUTHOR_EMAIL", "ci@example.com")
                .env("GIT_COMMITTER_NAME", "CI")
                .env("GIT_COMMITTER_EMAIL", "ci@example.com")
                .current_dir(cwd)
                .output()
                .expect("run git setup");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            out
        };

        run_git(&["init", "-b", "main"], &origin_repo);
        std::fs::write(origin_repo.join("README.md"), "hello\n").unwrap();
        run_git(&["add", "README.md"], &origin_repo);
        let tree_out = run_git(&["write-tree"], &origin_repo);
        let tree_sha = String::from_utf8_lossy(&tree_out.stdout).trim().to_string();
        let commit_out = run_git(&["commit-tree", &tree_sha, "-m", "initial"], &origin_repo);
        let commit_sha = String::from_utf8_lossy(&commit_out.stdout)
            .trim()
            .to_string();
        run_git(
            &["update-ref", "refs/heads/main", &commit_sha],
            &origin_repo,
        );
        run_git(&["symbolic-ref", "HEAD", "refs/heads/main"], &origin_repo);

        let ws_dir = dir.path().join("workspace");
        let config = WorkerConfig {
            controller_url: "ws://127.0.0.1:8000/api/cluster/tunnel".into(),
            cluster_token: "test".into(),
            node_id: "worker-node".into(),
            arch: "x86_64".into(),
            tags: vec![],
            max_slots: 1,
            workspace_dir: ws_dir,
            toolchains: vec![],
            use_btrfs: false,
            isolation_mode: IsolationMode::None,
            rust_semver: None,
            ..WorkerConfig::default()
        };
        let runner = StageRunner::new(config);
        let task = StageDispatchTask {
            job_id: "job-git-stdio".into(),
            stage_id: "stage-git".into(),
            stage_name: "Git Stdio".into(),
            repo_name: "LMA1980/test-repo".into(),
            clone_url: origin_repo.to_string_lossy().into_owned(),
            commit_sha: commit_sha.clone(),
            command: "".into(),
            working_dir: None,
            env_vars: vec![],
            timeout_seconds: 15,
            threads: 1,
            toolchain: None,
            exclusive: false,
            max_concurrent_per_node: 1,
            tasks: vec![],
            sandbox_constraints: SandboxConstraintSpec::default(),
            traceparent: None,
            sccache_mode: Default::default(),
        };

        let (log_tx, mut log_rx) = mpsc::channel(64);
        let stage_dir = runner.prepare_stage_workspace(&task, &log_tx).await;
        assert!(stage_dir.join("README.md").exists());

        let mut captured_lines = Vec::new();
        while let Ok(batch) = log_rx.try_recv() {
            for entry in decode_log_batch(&batch).expect("decode git log batch") {
                assert!(!entry.content.contains('\n') && !entry.content.contains('\r'));
                captured_lines.push((entry.stream, entry.content));
            }
        }
        assert!(
            captured_lines
                .iter()
                .any(|(stream, line)| *stream == 2 && line.contains("Cloning into")),
            "expected captured git clone stderr line in log_tx, got: {:?}",
            captured_lines
        );
        assert!(
            captured_lines
                .iter()
                .any(|(stream, line)| *stream == 2 && line.contains(&commit_sha[..7])),
            "expected captured git checkout detached HEAD notice in log_tx, got: {:?}",
            captured_lines
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_execute_tool_process_cancellation_kills_group_and_preserves_reason() {
        let dir = tempdir().unwrap();
        let config = WorkerConfig {
            controller_url: "ws://127.0.0.1:8000/api/cluster/tunnel".into(),
            cluster_token: "test".into(),
            node_id: "worker-node".into(),
            arch: "x86_64".into(),
            tags: vec![],
            max_slots: 1,
            workspace_dir: dir.path().to_path_buf(),
            toolchains: vec![],
            use_btrfs: false,
            isolation_mode: IsolationMode::None,
            rust_semver: None,
            ..WorkerConfig::default()
        };
        let runner = StageRunner::new(config);
        let task = StageDispatchTask {
            job_id: "job-cancel-proc".into(),
            stage_id: "test-check".into(),
            stage_name: "Test".into(),
            repo_name: "LMA1980/mu-ci-worker".into(),
            clone_url: "".into(),
            commit_sha: "deadbeef".into(),
            command: "".into(),
            working_dir: None,
            env_vars: vec![],
            timeout_seconds: 30,
            threads: 1,
            toolchain: None,
            exclusive: false,
            max_concurrent_per_node: 1,
            tasks: vec![TypedTaskInvocation {
                task_id: "t1".into(),
                tool_name: "cargo-test".into(),
                args: vec!["--workspace".into()],
                working_dir: None,
                env_vars: vec![],
                sandbox: SandboxConstraintSpec::default(),
                sccache_mode: Default::default(),
            }],
            sandbox_constraints: SandboxConstraintSpec::default(),
            traceparent: None,
            sccache_mode: Default::default(),
        };

        let mut cmd = Command::new("/bin/sleep");
        cmd.arg("30");
        cmd.process_group(0);

        let adapter = mu_ci_tools::adapters::CargoTestAdapter;
        let inv = &task.tasks[0];
        let argv = vec![OsString::from("/bin/sleep"), OsString::from("30")];
        let (log_tx, _log_rx) = mpsc::channel(16);
        let (started_tx_inner, started_rx) = tokio::sync::oneshot::channel();
        let mut started_tx = Some(started_tx_inner);
        let line_counter = Arc::new(AtomicU32::new(1));
        let hw = HardwareProfile::detect(&runner.config, &task, Some(inv));
        let mut trace_session =
            StageTraceSession::from_dispatch_task(&task, &runner.config.node_id, &hw);
        let (cancel_tx, cancel_rx_inner) = tokio::sync::watch::channel::<Option<String>>(None);
        let mut cancel_rx = Some(cancel_rx_inner);
        let mut all_test_runs = Vec::new();
        let mut all_bench_runs = Vec::new();

        tokio::spawn(async move {
            if started_rx.await.is_ok() {
                tokio::time::sleep(Duration::from_millis(80)).await;
                let _ = cancel_tx.send(Some("Superseded by newer push".to_string()));
            }
        });

        let started = std::time::Instant::now();
        let res = runner
            .execute_tool_process(
                cmd,
                None,
                &adapter,
                &task,
                inv,
                &argv,
                &log_tx,
                &mut started_tx,
                &line_counter,
                &mut trace_session,
                &mut cancel_rx,
                &mut all_test_runs,
                &mut all_bench_runs,
            )
            .await;

        assert!(started.elapsed() < Duration::from_secs(5));
        let (_, code, outcome, msg) = res.expect_err("cancelled process must return Err");
        assert_eq!(code, 130);
        assert_eq!(outcome, StageSpanOutcome::Cancelled);
        assert_eq!(msg, "Stage cancelled: Superseded by newer push");
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_run_stage_rejects_cargo_miri_on_arm_worker_without_cloning() {
        let dir = tempdir().unwrap();
        let ws_dir = dir.path().join("workspace-never-created");
        let config = WorkerConfig {
            controller_url: "ws://127.0.0.1:8000/api/cluster/tunnel".into(),
            cluster_token: "test".into(),
            node_id: "worker-aarch64".into(),
            arch: "aarch64".into(),
            tags: vec!["aarch64".into(), "arm64".into()],
            max_slots: 1,
            workspace_dir: ws_dir.clone(),
            toolchains: vec!["system".into()],
            use_btrfs: false,
            isolation_mode: IsolationMode::None,
            rust_semver: None,
            ..WorkerConfig::default()
        };
        let runner = StageRunner::new(config);
        let task = StageDispatchTask {
            job_id: "job-arm-miri-deny".into(),
            stage_id: "miri-check".into(),
            stage_name: "Miri Check".into(),
            repo_name: "LMA1980/mu-ci-worker".into(),
            clone_url: "https://example.invalid/repo.git".into(),
            commit_sha: "deadbeef".into(),
            command: "".into(),
            working_dir: None,
            env_vars: vec![],
            timeout_seconds: 60,
            threads: 2,
            toolchain: None,
            exclusive: false,
            max_concurrent_per_node: 1,
            tasks: vec![TypedTaskInvocation {
                task_id: "miri-task".into(),
                tool_name: "cargo-miri".into(),
                args: vec!["test".into(), "--workspace".into(), "--lib".into()],
                working_dir: None,
                env_vars: vec![],
                sandbox: SandboxConstraintSpec::default(),
                sccache_mode: Default::default(),
            }],
            sandbox_constraints: SandboxConstraintSpec::default(),
            traceparent: None,
            sccache_mode: Default::default(),
        };

        let (log_tx, _log_rx) = mpsc::channel(8);
        let res = runner.run_stage(&task, log_tx, None).await;
        assert_eq!(res.exit_code, 126);
        let msg = res
            .error_message
            .as_deref()
            .expect("rejected stage must include error_message");
        assert!(msg.contains("cargo-miri"), "unexpected message: {msg}");
        assert!(msg.contains("disabled"), "unexpected message: {msg}");
        assert!(
            !ws_dir.exists(),
            "disabled tool must be rejected before workspace creation"
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToolchainFamily {
    Llvm24,
    Gcc17,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetSpec {
    Riscv64Rva23,
    Riscv64SpacemitX100,
    Riscv64SpacemitA100,
    X86_64,
    Aarch64,
}

#[derive(Debug, Clone, Copy)]
struct TargetMetadata {
    arch_norm: &'static str,
    rust_triple: &'static str,
    gnu_triple: &'static str,
    gcc_driver: &'static str,
    gxx_driver: &'static str,
    c_arch_flags: &'static str,
    rust_arch_flags: &'static str,
    env_target_linker: &'static str,
    env_target_rustflags: &'static str,
    env_cc_target: &'static str,
    env_cxx_target: &'static str,
    env_cflags_target: &'static str,
    env_cxxflags_target: &'static str,
}

impl TargetSpec {
    const fn metadata(self) -> TargetMetadata {
        match self {
            Self::Riscv64Rva23 => TargetMetadata {
                arch_norm: "riscv64",
                rust_triple: "riscv64a23-unknown-linux-gnu",
                gnu_triple: "riscv64-linux-gnu",
                gcc_driver: "riscv64-unknown-linux-gnu-gcc",
                gxx_driver: "riscv64-unknown-linux-gnu-g++",
                c_arch_flags: "-march=rva23u64 -mabi=lp64d",
                rust_arch_flags: "-C target-feature=+rva23u64",
                env_target_linker: "CARGO_TARGET_RISCV64A23_UNKNOWN_LINUX_GNU_LINKER",
                env_target_rustflags: "CARGO_TARGET_RISCV64A23_UNKNOWN_LINUX_GNU_RUSTFLAGS",
                env_cc_target: "CC_riscv64a23_unknown_linux_gnu",
                env_cxx_target: "CXX_riscv64a23_unknown_linux_gnu",
                env_cflags_target: "CFLAGS_riscv64a23_unknown_linux_gnu",
                env_cxxflags_target: "CXXFLAGS_riscv64a23_unknown_linux_gnu",
            },
            Self::Riscv64SpacemitX100 => TargetMetadata {
                arch_norm: "riscv64",
                rust_triple: "riscv64gc-unknown-linux-gnu",
                gnu_triple: "riscv64-linux-gnu",
                gcc_driver: "riscv64-unknown-linux-gnu-gcc",
                gxx_driver: "riscv64-unknown-linux-gnu-g++",
                c_arch_flags: "-mcpu=spacemit-x100 -mabi=lp64d",
                rust_arch_flags: "-C target-feature=+v -C target-cpu=spacemit-x100",
                env_target_linker: "CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER",
                env_target_rustflags: "CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_RUSTFLAGS",
                env_cc_target: "CC_riscv64gc_unknown_linux_gnu",
                env_cxx_target: "CXX_riscv64gc_unknown_linux_gnu",
                env_cflags_target: "CFLAGS_riscv64gc_unknown_linux_gnu",
                env_cxxflags_target: "CXXFLAGS_riscv64gc_unknown_linux_gnu",
            },
            Self::Riscv64SpacemitA100 => TargetMetadata {
                arch_norm: "riscv64",
                rust_triple: "riscv64gc-unknown-linux-gnu",
                gnu_triple: "riscv64-linux-gnu",
                gcc_driver: "riscv64-unknown-linux-gnu-gcc",
                gxx_driver: "riscv64-unknown-linux-gnu-g++",
                c_arch_flags: "-mcpu=spacemit-a100 -mabi=lp64d",
                rust_arch_flags: "-C target-feature=+v -C target-cpu=spacemit-a100",
                env_target_linker: "CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER",
                env_target_rustflags: "CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_RUSTFLAGS",
                env_cc_target: "CC_riscv64gc_unknown_linux_gnu",
                env_cxx_target: "CXX_riscv64gc_unknown_linux_gnu",
                env_cflags_target: "CFLAGS_riscv64gc_unknown_linux_gnu",
                env_cxxflags_target: "CXXFLAGS_riscv64gc_unknown_linux_gnu",
            },
            Self::X86_64 => TargetMetadata {
                arch_norm: "x86_64",
                rust_triple: "x86_64-unknown-linux-gnu",
                gnu_triple: "x86_64-linux-gnu",
                gcc_driver: "x86_64-linux-gnu-gcc",
                gxx_driver: "x86_64-linux-gnu-g++",
                c_arch_flags: "-march=x86-64",
                rust_arch_flags: "",
                env_target_linker: "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER",
                env_target_rustflags: "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
                env_cc_target: "CC_x86_64_unknown_linux_gnu",
                env_cxx_target: "CXX_x86_64_unknown_linux_gnu",
                env_cflags_target: "CFLAGS_x86_64_unknown_linux_gnu",
                env_cxxflags_target: "CXXFLAGS_x86_64_unknown_linux_gnu",
            },
            Self::Aarch64 => TargetMetadata {
                arch_norm: "aarch64",
                rust_triple: "aarch64-unknown-linux-gnu",
                gnu_triple: "aarch64-linux-gnu",
                gcc_driver: "aarch64-linux-gnu-gcc",
                gxx_driver: "aarch64-linux-gnu-g++",
                c_arch_flags: "-mcpu=cortex-a72",
                rust_arch_flags: "-C target-cpu=cortex-a72",
                env_target_linker: "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER",
                env_target_rustflags: "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
                env_cc_target: "CC_aarch64_unknown_linux_gnu",
                env_cxx_target: "CXX_aarch64_unknown_linux_gnu",
                env_cflags_target: "CFLAGS_aarch64_unknown_linux_gnu",
                env_cxxflags_target: "CXXFLAGS_aarch64_unknown_linux_gnu",
            },
        }
    }
}

fn normalize_host_arch(arch: &str) -> &'static str {
    match arch.trim().to_ascii_lowercase().as_str() {
        "riscv64" | "riscv64gc" | "riscv64a23" => "riscv64",
        "aarch64" | "arm64" => "aarch64",
        _ => "x86_64",
    }
}

fn native_target_for_host(host_arch: &str) -> TargetSpec {
    match normalize_host_arch(host_arch) {
        "riscv64" => TargetSpec::Riscv64Rva23,
        "aarch64" => TargetSpec::Aarch64,
        _ => TargetSpec::X86_64,
    }
}

fn parse_toolchain_spec(name: &str, host_arch: &str) -> Option<(ToolchainFamily, TargetSpec)> {
    match name {
        "llvm-24" | "llvm-24-spacemit-x100" | "llvm-24-x100" => {
            Some((ToolchainFamily::Llvm24, TargetSpec::Riscv64SpacemitX100))
        }
        "llvm-24-native" => Some((ToolchainFamily::Llvm24, native_target_for_host(host_arch))),
        "llvm-24-rva23" => Some((ToolchainFamily::Llvm24, TargetSpec::Riscv64Rva23)),
        "llvm-24-spacemit-a100" | "llvm-24-a100" => {
            Some((ToolchainFamily::Llvm24, TargetSpec::Riscv64SpacemitA100))
        }
        "llvm-24-x86_64" => Some((ToolchainFamily::Llvm24, TargetSpec::X86_64)),
        "llvm-24-aarch64" => Some((ToolchainFamily::Llvm24, TargetSpec::Aarch64)),
        "gcc-17" | "gcc-17-spacemit-x100" | "gcc-17-x100" => {
            Some((ToolchainFamily::Gcc17, TargetSpec::Riscv64SpacemitX100))
        }
        "gcc-17-native" => Some((ToolchainFamily::Gcc17, native_target_for_host(host_arch))),
        "gcc-17-rva23" => Some((ToolchainFamily::Gcc17, TargetSpec::Riscv64Rva23)),
        "gcc-17-spacemit-a100" | "gcc-17-a100" => {
            Some((ToolchainFamily::Gcc17, TargetSpec::Riscv64SpacemitA100))
        }
        "gcc-17-x86_64" => Some((ToolchainFamily::Gcc17, TargetSpec::X86_64)),
        "gcc-17-aarch64" => Some((ToolchainFamily::Gcc17, TargetSpec::Aarch64)),
        _ => None,
    }
}

#[cfg(test)]
mod multi_arch_toolchain_tests {
    use super::*;
    use crate::config::IsolationMode;
    use std::collections::{HashMap, HashSet};
    use tempfile::tempdir;

    fn make_runner(arch: &str) -> (StageRunner, tempfile::TempDir) {
        let dir = tempdir().unwrap();
        let cfg = WorkerConfig {
            controller_url: "ws://127.0.0.1:8000/api/cluster/tunnel".into(),
            cluster_token: "test".into(),
            node_id: format!("worker-{arch}"),
            arch: arch.into(),
            tags: vec![arch.into()],
            max_slots: 1,
            workspace_dir: dir.path().to_path_buf(),
            toolchains: vec!["system".into()],
            use_btrfs: false,
            isolation_mode: IsolationMode::None,
            rust_semver: None,
            ..WorkerConfig::default()
        };
        (StageRunner::new(cfg), dir)
    }

    fn run_env(
        runner: &StageRunner,
        tc: &str,
        paths: &HashSet<&str>,
    ) -> HashMap<&'static str, String> {
        let task = StageDispatchTask {
            job_id: "job-multi".into(),
            stage_id: "build".into(),
            toolchain: Some(tc.into()),
            ..Default::default()
        };
        runner
            .compute_toolchain_env_with(&task, "/usr/bin:/bin", |p| paths.contains(p))
            .into_iter()
            .collect()
    }

    #[test]
    fn test_cross_compile_all_to_all_targets_with_sysroots() {
        let paths: HashSet<&str> = [
            "/opt/llvm-24/bin",
            "/opt/gcc-17/bin",
            "/opt/sysroots/riscv64-linux-gnu",
            "/opt/sysroots/x86_64-linux-gnu",
            "/opt/sysroots/aarch64-linux-gnu",
        ]
        .into_iter()
        .collect();

        // riscv64 -> x86_64 (LLVM-24) and aarch64 (GCC-17)
        let (riscv_runner, _d1) = make_runner("riscv64");
        let x86_env = run_env(&riscv_runner, "llvm-24-x86_64", &paths);
        assert_eq!(
            x86_env.get("CARGO_BUILD_TARGET").map(String::as_str),
            Some("x86_64-unknown-linux-gnu")
        );
        assert_eq!(
            x86_env
                .get("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER")
                .map(String::as_str),
            Some("clang")
        );
        assert!(x86_env["CFLAGS_x86_64_unknown_linux_gnu"]
            .contains("--sysroot=/opt/sysroots/x86_64-linux-gnu"));
        assert!(!x86_env.contains_key("RUSTFLAGS"));

        let arm_env = run_env(&riscv_runner, "gcc-17-aarch64", &paths);
        assert_eq!(
            arm_env.get("CARGO_BUILD_TARGET").map(String::as_str),
            Some("aarch64-unknown-linux-gnu")
        );
        assert_eq!(
            arm_env
                .get("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER")
                .map(String::as_str),
            Some("aarch64-linux-gnu-gcc")
        );
        assert!(arm_env["CFLAGS_aarch64_unknown_linux_gnu"]
            .contains("--sysroot=/opt/sysroots/aarch64-linux-gnu"));
        assert!(arm_env["CFLAGS_aarch64_unknown_linux_gnu"].contains("-mcpu=cortex-a72"));

        // aarch64 -> riscv64 spacemit-a100 (riscv64gc) & rva23 (riscv64a23)
        let (arm_runner, _d2) = make_runner("aarch64");
        let a100_env = run_env(&arm_runner, "llvm-24-spacemit-a100", &paths);
        assert_eq!(
            a100_env.get("CARGO_BUILD_TARGET").map(String::as_str),
            Some("riscv64gc-unknown-linux-gnu")
        );
        assert!(a100_env["CFLAGS_riscv64gc_unknown_linux_gnu"].contains("-mcpu=spacemit-a100"));
        assert!(
            a100_env["CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_RUSTFLAGS"]
                .contains("--sysroot=/opt/sysroots/riscv64-linux-gnu")
        );

        let rva23_env = run_env(&arm_runner, "gcc-17-rva23", &paths);
        assert_eq!(
            rva23_env.get("CARGO_BUILD_TARGET").map(String::as_str),
            Some("riscv64a23-unknown-linux-gnu")
        );
        assert!(rva23_env["CFLAGS_riscv64a23_unknown_linux_gnu"].contains("-march=rva23u64"));
        assert!(
            rva23_env["CARGO_TARGET_RISCV64A23_UNKNOWN_LINUX_GNU_RUSTFLAGS"]
                .contains("--sysroot=/opt/sysroots/riscv64-linux-gnu")
        );

        // Native x86_64 does not set CARGO_BUILD_TARGET
        let (x86_runner, _d3) = make_runner("x86_64");
        let native_env = run_env(&x86_runner, "gcc-17-native", &paths);
        assert!(!native_env.contains_key("CARGO_BUILD_TARGET"));
        assert_eq!(
            native_env.get("CC").map(String::as_str),
            Some("x86_64-linux-gnu-gcc")
        );
    }

    #[test]
    fn test_cross_compile_sysroot_fallback_to_root() {
        let paths: HashSet<&str> = ["/opt/llvm-24/bin", "/opt/gcc-17/bin"]
            .into_iter()
            .collect();
        let (x86_runner, _d) = make_runner("x86_64");

        let llvm_env = run_env(&x86_runner, "llvm-24-rva23", &paths);
        assert_eq!(
            llvm_env.get("CARGO_BUILD_TARGET").map(String::as_str),
            Some("riscv64a23-unknown-linux-gnu")
        );
        assert!(llvm_env["CFLAGS_riscv64a23_unknown_linux_gnu"].contains("--sysroot=/"));
        assert!(
            llvm_env["CARGO_TARGET_RISCV64A23_UNKNOWN_LINUX_GNU_RUSTFLAGS"]
                .contains("-C link-arg=--sysroot=/")
        );

        let gcc_env = run_env(&x86_runner, "gcc-17-aarch64", &paths);
        assert_eq!(
            gcc_env.get("CARGO_BUILD_TARGET").map(String::as_str),
            Some("aarch64-unknown-linux-gnu")
        );
        assert!(!gcc_env["CFLAGS_aarch64_unknown_linux_gnu"].contains("--sysroot="));
        assert_eq!(
            gcc_env
                .get("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS")
                .map(String::as_str),
            Some("-C target-cpu=cortex-a72")
        );
    }

    #[test]
    fn test_apply_stage_base_env_exports_action_runner_node_id_and_w3c_context() {
        let dir = tempdir().unwrap();
        let cfg = WorkerConfig {
            controller_url: "ws://127.0.0.1:8000/api/cluster/tunnel".into(),
            cluster_token: "test".into(),
            node_id: "worker-riscv64".into(),
            arch: "riscv64".into(),
            tags: vec!["k3".into(), "x100".into()],
            max_slots: 1,
            workspace_dir: dir.path().to_path_buf(),
            toolchains: vec!["system".into()],
            use_btrfs: false,
            isolation_mode: IsolationMode::None,
            rust_semver: None,
            ..WorkerConfig::default()
        };
        let runner = StageRunner::new(cfg);

        let parent_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let inv = TypedTaskInvocation {
            task_id: "task-unit-tests".into(),
            tool_name: "cargo-test".into(),
            args: vec!["--workspace".into()],
            working_dir: None,
            env_vars: vec![],
            sandbox: mu_ci_ipc::SandboxConstraintSpec::default(),
            sccache_mode: Default::default(),
        };
        let task = StageDispatchTask {
            job_id: "job-parent-92".into(),
            stage_id: "stage-test-92".into(),
            stage_name: "Test".into(),
            repo_name: "LMA1980/mu-ci-worker".into(),
            clone_url: "".into(),
            commit_sha: "abc1234def5678".into(),
            command: "".into(),
            working_dir: None,
            env_vars: vec![],
            timeout_seconds: 60,
            threads: 4,
            toolchain: None,
            exclusive: false,
            max_concurrent_per_node: 1,
            tasks: vec![inv.clone()],
            sandbox_constraints: mu_ci_ipc::SandboxConstraintSpec::default(),
            traceparent: Some(parent_tp.to_string()),
            sccache_mode: Default::default(),
        };
        let hw = HardwareProfile::detect(&runner.config, &task, Some(&inv));
        let trace_session =
            StageTraceSession::from_dispatch_task(&task, &runner.config.node_id, &hw);

        let mut cmd = Command::new("cargo");
        runner.apply_stage_base_env(&mut cmd, &task, &inv, &trace_session, 4);

        let envs: std::collections::HashMap<String, String> = cmd
            .as_std()
            .get_envs()
            .filter_map(|(k, v)| {
                Some((
                    k.to_string_lossy().into_owned(),
                    v?.to_string_lossy().into_owned(),
                ))
            })
            .collect();

        assert_eq!(envs.get("CI").map(String::as_str), Some("true"));
        assert_eq!(envs.get("MU_CI").map(String::as_str), Some("true"));
        assert_eq!(envs.get("ACTION_RUNNER").map(String::as_str), Some("true"));
        assert_eq!(
            envs.get("ACTION_RUNNER_NODE_ID").map(String::as_str),
            Some("worker-riscv64")
        );
        assert_eq!(
            envs.get("JOB_ID").map(String::as_str),
            Some("job-parent-92")
        );
        assert_eq!(
            envs.get("STAGE_ID").map(String::as_str),
            Some("stage-test-92")
        );
        assert_eq!(
            envs.get("TASK_ID").map(String::as_str),
            Some("task-unit-tests")
        );
        assert_eq!(
            envs.get("TRACEPARENT").map(String::as_str),
            Some(trace_session.child_traceparent().as_str())
        );
        assert_eq!(
            envs.get("GITHUB_REPOSITORY").map(String::as_str),
            Some("LMA1980/mu-ci-worker")
        );
        assert_eq!(
            envs.get("GITHUB_SHA").map(String::as_str),
            Some("abc1234def5678")
        );
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_stage_runner_prepares_kernel_sandbox_and_cgroup_lease() {
        let dir = tempdir().unwrap();
        let ceiling_path = dir.path().join("ceiling.yml");
        let mut write_prefixes = vec!["/tmp".to_string(), dir.path().display().to_string()];
        let mut exec_prefixes = vec![
            "/bin".to_string(),
            "/usr".to_string(),
            "/opt".to_string(),
            "/lib".to_string(),
            "/lib64".to_string(),
            "/usr/lib".to_string(),
            "/usr/lib64".to_string(),
            dir.path().display().to_string(),
        ];
        if let Ok(cargo_home) = std::env::var("CARGO_HOME") {
            let trimmed = cargo_home.trim();
            if trimmed.starts_with('/') {
                write_prefixes.push(trimmed.to_string());
                exec_prefixes.push(trimmed.to_string());
            }
        }
        if let Ok(rustup_home) = std::env::var("RUSTUP_HOME") {
            let trimmed = rustup_home.trim();
            if trimmed.starts_with('/') {
                exec_prefixes.push(trimmed.to_string());
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let trimmed = home.trim();
            if trimmed.starts_with('/') {
                let hp = std::path::PathBuf::from(trimmed);
                write_prefixes.push(hp.join(".cargo").display().to_string());
                exec_prefixes.push(hp.join(".cargo").display().to_string());
                exec_prefixes.push(hp.join(".rustup").display().to_string());
                exec_prefixes.push(hp.join(".local").display().to_string());
            }
        }
        let ceiling_yaml = format!(
            "node_id: worker-node\narch: x86_64\nallowed_backends: [Kernel]\nallowed_read_prefixes: [/]\nallowed_write_prefixes: [{}]\nallowed_exec_prefixes: [{}]\nallowed_egress_cidrs: []\nmax_memlock_kb: 65536\nmax_cpu_cores: 4\nmax_memory_mb: 8192\nmax_pids: 512\nallow_spacemit_ai_thread: false\n",
            write_prefixes.join(", "),
            exec_prefixes.join(", "),
        );
        std::fs::write(&ceiling_path, ceiling_yaml).unwrap();

        let cfg = WorkerConfig {
            node_id: "worker-node".to_string(),
            arch: "x86_64".to_string(),
            workspace_dir: dir.path().to_path_buf(),
            ..WorkerConfig::default()
        };
        let sandbox_runner = WorkerSandboxRunner::with_custom_paths(
            "worker-node".to_string(),
            "x86_64".to_string(),
            ceiling_path,
            dir.path().join("set_ai_thread"),
        )
        .with_workspace_dir(dir.path().to_path_buf());
        let runner = StageRunner::with_sandbox_runner(cfg, sandbox_runner);

        let (tx, _rx) = mpsc::channel(32);
        let task = StageDispatchTask {
            job_id: "job-ksb".to_string(),
            stage_id: "stage-ksb".to_string(),
            stage_name: "sandbox".to_string(),
            repo_name: "LMA1980/mu-ci-worker".to_string(),
            timeout_seconds: 10,
            threads: 1,
            tasks: vec![TypedTaskInvocation {
                task_id: "fmt-ver".to_string(),
                tool_name: "cargo-fmt".to_string(),
                args: vec!["--version".to_string()],
                working_dir: None,
                env_vars: Vec::new(),
                sandbox: mu_ci_ipc::SandboxConstraintSpec::default(),
                sccache_mode: Default::default(),
            }],
            ..Default::default()
        };

        let res = runner.run_stage(&task, tx, None).await;
        if res.exit_code != 0 && running_inside_confined_sandbox() {
            assert!(
                matches!(res.exit_code, -1 | 126),
                "unexpected exit_code={} err={:?}",
                res.exit_code,
                res.error_message
            );
            let err_msg = res.error_message.as_deref().unwrap_or("");
            assert!(
                err_msg.contains("Failed to spawn tool process")
                    || err_msg.contains("exited with status code 126"),
                "unexpected error inside confined sandbox: {:?}",
                res.error_message
            );
        } else {
            assert_eq!(res.exit_code, 0, "err={:?}", res.error_message);
        }
    }

    #[test]
    fn test_translate_state_env_value_rewrites_legacy_root() {
        let ws = Path::new("/var/lib/mu-ci-worker/workspace");
        assert_eq!(
            translate_state_env_value("/var/lib/action-runner/.cache", ws),
            "/var/lib/mu-ci-worker/.cache"
        );
        assert_eq!(
            translate_state_env_value("/var/lib/action-runner", ws),
            "/var/lib/mu-ci-worker"
        );
        assert_eq!(
            translate_state_env_value("/var/lib/action-runner-other/.cache", ws),
            "/var/lib/action-runner-other/.cache"
        );
        assert_eq!(
            translate_state_env_value("/usr/local/bin", ws),
            "/usr/local/bin"
        );
    }

    fn running_inside_confined_sandbox() -> bool {
        #[cfg(target_os = "linux")]
        {
            if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
                let nnp = status
                    .lines()
                    .find_map(|l| l.strip_prefix("NoNewPrivs:"))
                    .map(|v| v.trim() == "1")
                    .unwrap_or(false);
                let seccomp = status
                    .lines()
                    .find_map(|l| l.strip_prefix("Seccomp:"))
                    .map(|v| v.trim() != "0")
                    .unwrap_or(false);
                return nnp || seccomp;
            }
            false
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
}
