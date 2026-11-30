//! Distributed stage tracing (`OtelSpanEntry`, `OtelLogEntry`) and hardware-tagged
//! granular test/benchmark (`TestCaseRunEntry`, `BenchmarkRunEntry`) Arrow batch emitter
//! for local `MuObserve-collector` (`#30`–`#34`, `M3.048`–`M3.052`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use mu_ci_ipc::{
    BenchmarkRunRecord, LogEntry, StageDispatchTask, TestCaseRunRecord, TypedTaskInvocation,
};
use mu_ci_tools::{ParsedBenchmark, TestCaseStatus, ToolExecutionMetrics};
pub use mu_observable_ipc::TraceContext as W3cTraceContext;
pub use mu_observable_ipc::{
    decode_benchmark_run_batch, decode_log_batch, decode_span_batch, decode_test_run_batch,
    encode_benchmark_run_batch, encode_log_batch, encode_span_batch, encode_test_run_batch,
    read_frame, write_frame, BenchmarkRunEntry, DeterministicSecretRedactor, IpcHeader,
    OtelLogEntry, OtelSpanEntry, SecretRedactor, TestCaseRunEntry, TraceContext,
    FLAG_HIGH_PRIORITY, MSG_TYPE_ARROW_BENCH_RUNS, MSG_TYPE_ARROW_OTEL_LOGS,
    MSG_TYPE_ARROW_OTEL_SPANS, MSG_TYPE_ARROW_TEST_RUNS, MSG_TYPE_WAL_ACK,
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::debug;

use crate::config::WorkerConfig;

static EMITTER_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Default loopback TCP endpoint for the local `MuObserve-collector` native `MUOB` Arrow listener.
pub const DEFAULT_COLLECTOR_MUOB_ADDR: &str = "127.0.0.1:4319";

/// Canonical OpenTelemetry `service_name` emitted by `mu-ci-worker`.
pub const WORKER_SERVICE_NAME: &str = "mu-ci-worker";

/// Outcome classification for a finalized stage trace span.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageSpanOutcome {
    /// Stage exited cleanly with status `0`.
    Succeeded,
    /// User-supplied code, tests, or lints returned a non-zero exit code (e.g., `1`, `101`).
    UserFailure,
    /// Stage execution was cancelled via `StageCancelTask` (e.g., exit code `130`).
    Cancelled,
    /// Stage execution exceeded its timeout budget (`124`).
    TimedOut,
    /// Child process terminated unexpectedly due to an OS signal (`128 + sig`, e.g., `137`).
    SignalTerminated,
    /// Worker, sandbox, validation, or tool-spawn infrastructure failure (`-1`, `126`, `127`).
    InfraFailure,
}

impl StageSpanOutcome {
    /// Classifies a stage outcome from its exit code and optional error message.
    #[must_use]
    pub fn classify(exit_code: i32, error_message: Option<&str>) -> Self {
        if exit_code == 0 {
            return Self::Succeeded;
        }
        let is_cancel_msg = error_message.is_some_and(|msg| {
            msg.trim_start()
                .to_ascii_lowercase()
                .starts_with("stage cancelled")
        });
        if is_cancel_msg {
            return Self::Cancelled;
        }
        if exit_code == 130 {
            let is_raw_sigint =
                error_message.is_some_and(|msg| msg.contains("terminated by signal"));
            return if is_raw_sigint {
                Self::SignalTerminated
            } else {
                Self::Cancelled
            };
        }
        if exit_code == 124 {
            return Self::TimedOut;
        }
        if exit_code < 0 || exit_code == 126 || exit_code == 127 {
            return Self::InfraFailure;
        }
        if exit_code > 128 {
            return Self::SignalTerminated;
        }
        Self::UserFailure
    }

    /// Returns the canonical wire label for the span `outcome` attribute.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::UserFailure => "user_failure",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::SignalTerminated => "signal_terminated",
            Self::InfraFailure => "infra_failure",
        }
    }

    /// Returns `"ERROR"` strictly for worker, sandbox, timeout, signal, or exec failures,
    /// and `"OK"` for normal stage runs (including user lint/test exits and cancellations).
    #[must_use]
    pub const fn span_status_code(self) -> &'static str {
        match self {
            Self::Succeeded | Self::UserFailure | Self::Cancelled => "OK",
            Self::TimedOut | Self::SignalTerminated | Self::InfraFailure => "ERROR",
        }
    }

    /// Returns `true` when this outcome represents a worker/sandbox/exec infrastructure error.
    #[must_use]
    pub const fn is_infra_error(self) -> bool {
        matches!(
            self,
            Self::TimedOut | Self::SignalTerminated | Self::InfraFailure
        )
    }
}

/// Classifies child stage log severity safely without promoting routine `stderr` tool output
/// or negative-test fixtures inside passing test/coverage stages to daemon `WARN` / `ERROR`.
#[must_use]
pub fn classify_stage_log_severity(
    _stage_id: &str,
    stream: i8,
    _line: &str,
) -> (i32, &'static str, &'static str) {
    let stream_label = if stream == 2 { "stderr" } else { "stdout" };
    // Stage stdout/stderr lines belong to the child tool stream (distinguished via
    // `attributes_json.stream`) rather than worker-daemon diagnostics; keeping child
    // output at INFO prevents routine cargo/git progress and negative-test fixture
    // output (e.g., `[k3-worker error]`) from polluting daemon WARN/ERROR telemetry.
    (9, "INFO", stream_label)
}

/// Detected or configured hardware execution profile for a stage or benchmark run.
///
/// Follows `AGENTS.md §6` canonical cluster mapping on SpacemiT K3:
/// - Cluster 0 (`X100`, cores `0–7`, mask `0x00FF`): `VLEN = 256`
/// - Cluster 1 (`A100`, cores `8–15`, mask `0xFF00`): `VLEN = 1024`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareProfile {
    pub arch: String,
    pub cpu_cluster: String,
    pub vlen_bits: u32,
}

impl HardwareProfile {
    /// Resolves the hardware profile for a worker stage execution from [`WorkerConfig`],
    /// [`StageDispatchTask`], and an optional [`TypedTaskInvocation`].
    #[must_use]
    pub fn detect(
        config: &WorkerConfig,
        task: &StageDispatchTask,
        inv: Option<&TypedTaskInvocation>,
    ) -> Self {
        let arch = if config.arch.trim().is_empty() {
            std::env::consts::ARCH.to_string()
        } else {
            config.arch.trim().to_string()
        };

        let is_riscv = arch.starts_with("riscv64");

        // Check environment overrides in task or invocation first
        let env_cluster = inv
            .and_then(|i| {
                find_env(&i.env_vars, "MU_CI_WORKER_CPU_CLUSTER")
                    .or_else(|| find_env(&i.env_vars, "ACTION_RUNNER_CPU_CLUSTER"))
            })
            .or_else(|| {
                find_env(&task.env_vars, "MU_CI_WORKER_CPU_CLUSTER")
                    .or_else(|| find_env(&task.env_vars, "ACTION_RUNNER_CPU_CLUSTER"))
            })
            .or_else(|| {
                crate::config::first_non_empty_env(&[
                    "MU_CI_WORKER_CPU_CLUSTER",
                    "ACTION_RUNNER_CPU_CLUSTER",
                ])
            });

        let env_vlen = inv
            .and_then(|i| {
                find_env(&i.env_vars, "MU_CI_WORKER_VLEN_BITS")
                    .or_else(|| find_env(&i.env_vars, "ACTION_RUNNER_VLEN_BITS"))
            })
            .or_else(|| {
                find_env(&task.env_vars, "MU_CI_WORKER_VLEN_BITS")
                    .or_else(|| find_env(&task.env_vars, "ACTION_RUNNER_VLEN_BITS"))
            })
            .or_else(|| {
                crate::config::first_non_empty_env(&[
                    "MU_CI_WORKER_VLEN_BITS",
                    "ACTION_RUNNER_VLEN_BITS",
                ])
            })
            .and_then(|s| s.trim().parse::<u32>().ok());

        let require_ai_thread = inv
            .map(|i| i.sandbox.require_set_ai_thread)
            .unwrap_or(false)
            || task.sandbox_constraints.require_set_ai_thread;

        let has_a100_tag = config.tags.iter().any(|t| t.eq_ignore_ascii_case("a100"));

        let cpu_cluster = if let Some(cluster) = env_cluster {
            normalize_cluster(&cluster)
        } else if is_riscv {
            if require_ai_thread || has_a100_tag {
                "A100".to_string()
            } else {
                "X100".to_string()
            }
        } else {
            "generic".to_string()
        };

        let vlen_bits = if let Some(v) = env_vlen {
            v
        } else {
            default_vlen_for_cluster(&arch, &cpu_cluster)
        };

        Self {
            arch,
            cpu_cluster,
            vlen_bits,
        }
    }

    /// Merges per-benchmark hardware tags extracted by `ActionRunner-tools` (`CargoBenchAdapter`)
    /// with this stage default hardware profile.
    #[must_use]
    pub fn resolve_for_benchmark(&self, bench: &ParsedBenchmark) -> Self {
        let arch = bench
            .arch
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| self.arch.clone());

        let cpu_cluster = bench
            .cpu_cluster
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_cluster)
            .unwrap_or_else(|| self.cpu_cluster.clone());

        let vlen_bits = bench.vlen_bits.unwrap_or_else(|| {
            if cpu_cluster == self.cpu_cluster && arch == self.arch && self.vlen_bits > 0 {
                self.vlen_bits
            } else {
                default_vlen_for_cluster(&arch, &cpu_cluster)
            }
        });

        Self {
            arch,
            cpu_cluster,
            vlen_bits,
        }
    }
}

fn find_env(vars: &[(String, String)], key: &str) -> Option<String> {
    vars.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.clone())
}

fn normalize_cluster(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("a100") {
        "A100".to_string()
    } else if trimmed.eq_ignore_ascii_case("x100") {
        "X100".to_string()
    } else if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("generic") {
        "generic".to_string()
    } else {
        trimmed.to_string()
    }
}

fn default_vlen_for_cluster(arch: &str, cpu_cluster: &str) -> u32 {
    if cpu_cluster.eq_ignore_ascii_case("A100") {
        1024
    } else if cpu_cluster.eq_ignore_ascii_case("X100") || arch.starts_with("riscv64") {
        256
    } else {
        0
    }
}

/// Active W3C trace and OpenTelemetry child span session for a single worker stage execution.
#[derive(Debug, Clone)]
pub struct StageTraceSession {
    pub parent_ctx: Option<TraceContext>,
    pub child_ctx: TraceContext,
    pub echo_traceparent: String,
    pub job_id: String,
    pub stage_id: String,
    pub repo_name: String,
    pub commit_sha: String,
    pub node_id: String,
    pub hardware: HardwareProfile,
    pub start_time_unix_nano: i64,
    pub sandbox_setup_ns: u64,
    pub tool_execution_ns: u64,
    pub metric_parse_ns: u64,
}

impl StageTraceSession {
    /// Creates a new [`StageTraceSession`] from a [`StageDispatchTask`], parsing its W3C
    /// `traceparent` if present and deriving a linked child [`TraceContext`].
    #[must_use]
    pub fn from_dispatch_task(
        task: &StageDispatchTask,
        node_id: &str,
        hardware: &HardwareProfile,
    ) -> Self {
        let now_ns = Utc::now()
            .timestamp_nanos_opt()
            .unwrap_or(1_700_000_000_000_000_000);
        let step_seed = hash_identifier(&task.job_id)
            ^ hash_identifier(&task.stage_id).rotate_left(13)
            ^ (now_ns as u64);

        let (parent_ctx, child_ctx, echo_traceparent) = match task.traceparent.as_deref() {
            Some(raw) => match TraceContext::parse_traceparent(raw) {
                Ok(parent) => {
                    let child = parent.next_deterministic_child(step_seed);
                    (Some(parent), child, raw.trim().to_string())
                }
                Err(_) => {
                    let root = TraceContext::from_seed(
                        hash_identifier(&task.job_id),
                        hash_identifier(&task.commit_sha),
                        step_seed,
                        true,
                    );
                    let tp = root.to_traceparent();
                    (None, root, tp)
                }
            },
            None => {
                let root = TraceContext::from_seed(
                    hash_identifier(&task.job_id),
                    hash_identifier(&task.stage_id),
                    step_seed,
                    true,
                );
                let tp = root.to_traceparent();
                (None, root, tp)
            }
        };

        Self {
            parent_ctx,
            child_ctx,
            echo_traceparent,
            job_id: task.job_id.clone(),
            stage_id: task.stage_id.clone(),
            repo_name: task.repo_name.clone(),
            commit_sha: task.commit_sha.clone(),
            node_id: node_id.to_string(),
            hardware: hardware.clone(),
            start_time_unix_nano: now_ns,
            sandbox_setup_ns: 0,
            tool_execution_ns: 0,
            metric_parse_ns: 0,
        }
    }

    /// Returns the 32-character lowercase hex W3C `trace_id`.
    #[must_use]
    pub fn trace_id_hex(&self) -> String {
        self.child_ctx.trace_id_hex()
    }

    /// Returns the 16-character lowercase hex child `span_id`.
    #[must_use]
    pub fn span_id_hex(&self) -> String {
        self.child_ctx.span_id_hex()
    }

    /// Returns the 16-character lowercase hex parent `span_id`, if linked to an upstream parent trace.
    #[must_use]
    pub fn parent_span_id_hex(&self) -> Option<String> {
        self.parent_ctx.as_ref().map(TraceContext::span_id_hex)
    }

    /// Returns the canonical W3C `traceparent` string for this child span.
    #[must_use]
    pub fn child_traceparent(&self) -> String {
        self.child_ctx.to_traceparent()
    }

    /// Records the duration spent in sandbox policy evaluation and workspace preparation.
    pub fn record_sandbox_setup_ns(&mut self, elapsed_ns: u64) {
        self.sandbox_setup_ns = self.sandbox_setup_ns.saturating_add(elapsed_ns);
    }

    /// Records the duration spent executing typed tool adapters.
    pub fn record_tool_execution_ns(&mut self, elapsed_ns: u64) {
        self.tool_execution_ns = self.tool_execution_ns.saturating_add(elapsed_ns);
    }

    /// Records the duration spent parsing `ToolExecutionMetrics`.
    pub fn record_metric_parse_ns(&mut self, elapsed_ns: u64) {
        self.metric_parse_ns = self.metric_parse_ns.saturating_add(elapsed_ns);
    }

    /// Finalizes and returns the [`OtelSpanEntry`] covering sandbox setup, tool execution, and metric parsing.
    #[must_use]
    pub fn finish_span(&self, exit_code: i32, error_message: Option<&str>) -> OtelSpanEntry {
        let outcome = StageSpanOutcome::classify(exit_code, error_message);
        self.finish_span_with_outcome(exit_code, outcome, error_message)
    }

    /// Finalizes and returns the [`OtelSpanEntry`] using an explicit [`StageSpanOutcome`]
    /// classification so user test/lint failures and cancellations keep `"OK"` span status
    /// while worker/sandbox/exec failures record `"ERROR"`.
    #[must_use]
    pub fn finish_span_with_outcome(
        &self,
        exit_code: i32,
        outcome: StageSpanOutcome,
        error_message: Option<&str>,
    ) -> OtelSpanEntry {
        let now_ns = Utc::now()
            .timestamp_nanos_opt()
            .unwrap_or(self.start_time_unix_nano);
        let end_time_unix_nano = now_ns.max(self.start_time_unix_nano);
        let measured_ns =
            u64::try_from(end_time_unix_nano - self.start_time_unix_nano).unwrap_or(0);
        let phase_sum_ns = self
            .sandbox_setup_ns
            .saturating_add(self.tool_execution_ns)
            .saturating_add(self.metric_parse_ns);
        let duration_ns = measured_ns.max(phase_sum_ns);

        let status_code = outcome.span_status_code().to_string();
        let status_message = if outcome.is_infra_error() {
            error_message.map(ToString::to_string)
        } else {
            None
        };

        let mut attrs_map = serde_json::Map::new();
        attrs_map.insert("job_id".into(), serde_json::json!(self.job_id));
        attrs_map.insert("stage_id".into(), serde_json::json!(self.stage_id));
        attrs_map.insert("repo_name".into(), serde_json::json!(self.repo_name));
        attrs_map.insert("commit_sha".into(), serde_json::json!(self.commit_sha));
        attrs_map.insert("exit_code".into(), serde_json::json!(exit_code));
        attrs_map.insert("outcome".into(), serde_json::json!(outcome.as_str()));
        attrs_map.insert(
            "infra_error".into(),
            serde_json::json!(outcome.is_infra_error()),
        );
        if let Some(msg) = error_message {
            attrs_map.insert("outcome_message".into(), serde_json::json!(msg));
        }
        attrs_map.insert("arch".into(), serde_json::json!(self.hardware.arch));
        attrs_map.insert(
            "cpu_cluster".into(),
            serde_json::json!(self.hardware.cpu_cluster),
        );
        attrs_map.insert(
            "vlen_bits".into(),
            serde_json::json!(self.hardware.vlen_bits),
        );
        attrs_map.insert(
            "sandbox_setup_ns".into(),
            serde_json::json!(self.sandbox_setup_ns),
        );
        attrs_map.insert(
            "tool_execution_ns".into(),
            serde_json::json!(self.tool_execution_ns),
        );
        attrs_map.insert(
            "metric_parse_ns".into(),
            serde_json::json!(self.metric_parse_ns),
        );
        let attrs = serde_json::Value::Object(attrs_map);

        let redactor = DeterministicSecretRedactor::new();
        let mut span = OtelSpanEntry {
            trace_id: self.trace_id_hex(),
            span_id: self.span_id_hex(),
            parent_span_id: self.parent_span_id_hex(),
            service_name: WORKER_SERVICE_NAME.to_string(),
            node_id: self.node_id.clone(),
            span_name: format!("ci.stage.{}", self.stage_id),
            span_kind: "INTERNAL".to_string(),
            start_time_unix_nano: self.start_time_unix_nano,
            end_time_unix_nano: self
                .start_time_unix_nano
                .saturating_add(i64::try_from(duration_ns).unwrap_or(0)),
            duration_ns,
            status_code,
            status_message,
            attributes_json: attrs.to_string(),
        };
        span.redact_in_place(&redactor);
        span
    }

    /// Converts worker [`LogEntry`] records into structured [`OtelLogEntry`] records correlated
    /// with this stage's `trace_id` and `span_id`, splitting any multi-line `content` into
    /// single-line [`OtelLogEntry`] records with deterministic `line_no` and `stream` metadata.
    #[must_use]
    pub fn correlate_logs(&self, entries: &[LogEntry]) -> Vec<OtelLogEntry> {
        let redactor = DeterministicSecretRedactor::new();
        let trace_id = self.trace_id_hex();
        let span_id = self.span_id_hex();
        let mut out = Vec::with_capacity(entries.len());
        let mut next_line_no = 1u32;

        for e in entries {
            let split_lines: Vec<&str> = if e.content.is_empty() {
                vec![""]
            } else {
                e.content.lines().collect()
            };
            let start_line_no = if e.line_no > 0 {
                e.line_no.max(next_line_no)
            } else if split_lines.len() > 1 {
                next_line_no.max(1)
            } else {
                0
            };

            for (idx, line) in split_lines.into_iter().enumerate() {
                let (severity_number, severity_text, stream_label) =
                    classify_stage_log_severity(&self.stage_id, e.stream, line);
                let line_no = if start_line_no == 0 {
                    0
                } else {
                    let current = start_line_no.saturating_add(u32::try_from(idx).unwrap_or(0));
                    next_line_no = current.saturating_add(1);
                    current
                };
                let attrs = serde_json::json!({
                    "stream": stream_label,
                    "line_no": line_no,
                });
                let mut log = OtelLogEntry {
                    timestamp_unix_nano: e.timestamp_us.saturating_mul(1_000),
                    trace_id: trace_id.clone(),
                    span_id: span_id.clone(),
                    severity_number,
                    severity_text: severity_text.to_string(),
                    service_name: WORKER_SERVICE_NAME.to_string(),
                    node_id: e.node_id.clone(),
                    body: line.to_string(),
                    attributes_json: attrs.to_string(),
                    job_id: Some(e.job_id.clone()),
                    stage_id: Some(e.stage_id.clone()),
                };
                log.redact_in_place(&redactor);
                out.push(log);
            }
        }

        out
    }
}

/// Maps `ToolExecutionMetrics::test_cases` from `ActionRunner-tools` into hardware-tagged
/// [`TestCaseRunEntry`] records for `MuObserve-collector`.
#[must_use]
pub fn convert_metrics_to_test_entries(
    metrics: &ToolExecutionMetrics,
    task: &StageDispatchTask,
    crate_name: &str,
    test_binary: &str,
    node_id: &str,
    hardware: &HardwareProfile,
    timestamp_unix_nano: i64,
) -> Vec<TestCaseRunEntry> {
    let repo_key = normalize_repo_key(&task.repo_name);
    let branch_key = resolve_branch_key(task);
    let resolved_crate = if crate_name.trim().is_empty() {
        default_crate_from_repo(&task.repo_name)
    } else {
        crate_name.trim().to_string()
    };
    let resolved_binary = if test_binary.trim().is_empty() {
        resolved_crate.clone()
    } else {
        test_binary.trim().to_string()
    };

    metrics
        .test_cases
        .iter()
        .map(|tc| {
            let status = match tc.status {
                TestCaseStatus::Passed => "ok",
                TestCaseStatus::Failed => "failed",
                TestCaseStatus::Ignored => "ignored",
            };

            TestCaseRunEntry {
                job_id: task.job_id.clone(),
                repo_key: repo_key.clone(),
                branch_key: branch_key.clone(),
                commit_sha: task.commit_sha.clone(),
                crate_name: resolved_crate.clone(),
                test_binary: resolved_binary.clone(),
                test_name: tc.test_name.clone(),
                status: status.to_string(),
                duration_ms: tc.duration_ms.map(|d| d as f64).unwrap_or(0.0),
                failure_summary: tc.failure_snippet.clone(),
                timestamp_unix_nano,
                node_id: node_id.to_string(),
                arch: hardware.arch.clone(),
            }
        })
        .collect()
}

/// Maps `ToolExecutionMetrics::benchmarks` from `ActionRunner-tools` into hardware-tagged
/// [`BenchmarkRunEntry`] records (`arch`, `cpu_cluster` `X100`/`A100`/`generic`, `vlen_bits` `256`/`1024`)
/// for `MuObserve-collector`.
#[must_use]
pub fn convert_metrics_to_benchmark_entries(
    metrics: &ToolExecutionMetrics,
    task: &StageDispatchTask,
    crate_name: &str,
    node_id: &str,
    default_hardware: &HardwareProfile,
    timestamp_unix_nano: i64,
) -> Vec<BenchmarkRunEntry> {
    let repo_key = normalize_repo_key(&task.repo_name);
    let branch_key = resolve_branch_key(task);
    let resolved_crate = if crate_name.trim().is_empty() {
        default_crate_from_repo(&task.repo_name)
    } else {
        crate_name.trim().to_string()
    };

    metrics
        .benchmarks
        .iter()
        .map(|b| {
            let hw = default_hardware.resolve_for_benchmark(b);
            let variance = b.variance_ns.max(0.0);
            BenchmarkRunEntry {
                job_id: task.job_id.clone(),
                repo_key: repo_key.clone(),
                branch_key: branch_key.clone(),
                commit_sha: task.commit_sha.clone(),
                crate_name: resolved_crate.clone(),
                bench_name: b.bench_name.clone(),
                ns_per_iter: b.ns_per_iter,
                std_dev_ns: variance,
                mad_ns: variance,
                p50_ns: b.ns_per_iter,
                p95_ns: b.ns_per_iter + variance,
                p99_ns: b.ns_per_iter + (2.0 * variance),
                throughput_value: b.throughput_mb_s,
                throughput_unit: b.throughput_mb_s.map(|_| "MB/s".to_string()),
                arch: hw.arch,
                cpu_cluster: hw.cpu_cluster,
                vlen_bits: hw.vlen_bits,
                timestamp_unix_nano,
                node_id: node_id.to_string(),
            }
        })
        .collect()
}

/// Converts [`TestCaseRunEntry`] records into `ActionRunner-ipc` [`TestCaseRunRecord`] items.
#[must_use]
pub fn to_ipc_test_records(entries: &[TestCaseRunEntry], stage_id: &str) -> Vec<TestCaseRunRecord> {
    entries
        .iter()
        .map(|e| TestCaseRunRecord {
            timestamp_us: e.timestamp_unix_nano / 1_000,
            job_id: e.job_id.clone(),
            stage_id: stage_id.to_string(),
            repo_key: e.repo_key.clone(),
            branch_key: e.branch_key.clone(),
            commit_sha: e.commit_sha.clone(),
            crate_name: e.crate_name.clone(),
            test_binary: e.test_binary.clone(),
            test_name: e.test_name.clone(),
            status: e.status.clone(),
            duration_ms: Some(e.duration_ms.max(0.0).round() as u64),
            failure_summary: e.failure_summary.clone(),
        })
        .collect()
}

/// Converts [`BenchmarkRunEntry`] records into `ActionRunner-ipc` [`BenchmarkRunRecord`] items.
#[must_use]
pub fn to_ipc_benchmark_records(
    entries: &[BenchmarkRunEntry],
    stage_id: &str,
) -> Vec<BenchmarkRunRecord> {
    entries
        .iter()
        .map(|e| BenchmarkRunRecord {
            timestamp_us: e.timestamp_unix_nano / 1_000,
            job_id: e.job_id.clone(),
            stage_id: stage_id.to_string(),
            repo_key: e.repo_key.clone(),
            branch_key: e.branch_key.clone(),
            commit_sha: e.commit_sha.clone(),
            crate_name: e.crate_name.clone(),
            bench_name: e.bench_name.clone(),
            ns_per_iter: e.ns_per_iter,
            variance_ns: e.mad_ns,
            throughput_mb_s: e.throughput_value,
            arch: e.arch.clone(),
            cpu_cluster: e.cpu_cluster.clone(),
            vlen_bits: e.vlen_bits,
        })
        .collect()
}

/// Extracts the target crate name from a [`TypedTaskInvocation`] (`-p <crate>` or `--package <crate>`),
/// falling back to the repository's crate name.
#[must_use]
pub fn extract_crate_name_from_invocation(inv: &TypedTaskInvocation, repo_name: &str) -> String {
    let mut iter = inv.args.iter();
    while let Some(arg) = iter.next() {
        if arg == "-p" || arg == "--package" {
            if let Some(pkg) = iter.next() {
                let trimmed = pkg.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
        } else if let Some(pkg) = arg.strip_prefix("--package=") {
            let trimmed = pkg.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    default_crate_from_repo(repo_name)
}

fn normalize_repo_key(repo_name: &str) -> String {
    repo_name.trim().to_ascii_lowercase()
}

fn default_crate_from_repo(repo_name: &str) -> String {
    repo_name
        .split('/')
        .nth(1)
        .unwrap_or(repo_name)
        .trim()
        .to_ascii_lowercase()
}

fn resolve_branch_key(task: &StageDispatchTask) -> String {
    for key in ["GITHUB_REF_NAME", "GIT_BRANCH", "BRANCH_NAME", "CI_BRANCH"] {
        if let Some(val) = find_env(&task.env_vars, key) {
            let trimmed = val.trim().trim_start_matches("refs/heads/");
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "main".to_string()
}

fn hash_identifier(input: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in input.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    if h == 0 {
        0x9e37_79b9_7f4a_7c15
    } else {
        h
    }
}

/// Ambient parent CI stage execution context detected from child subprocess environment
/// variables exported by [`crate::stage_runner::StageRunner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentCiContext {
    pub job_id: String,
    pub stage_id: String,
    pub task_id: Option<String>,
    pub node_id: Option<String>,
    pub repo_name: Option<String>,
    pub commit_sha: Option<String>,
    pub trace_id: Option<String>,
    pub stage_span_id: Option<String>,
}

impl ParentCiContext {
    /// Detects parent CI context from process environment variables when running inside an
    /// `ActionRunner` child stage (`ACTION_RUNNER == "true"` with non-empty `JOB_ID` and
    /// `STAGE_ID`).
    #[must_use]
    pub fn from_env() -> Option<Self> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Detects parent CI context using a custom environment lookup closure.
    #[must_use]
    pub fn from_lookup<F>(get_env: F) -> Option<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let is_action_runner = non_empty_lookup(&get_env, "ACTION_RUNNER")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if !is_action_runner {
            return None;
        }

        let job_id = non_empty_lookup(&get_env, "JOB_ID")?;
        let stage_id = non_empty_lookup(&get_env, "STAGE_ID")?;
        let task_id = non_empty_lookup(&get_env, "TASK_ID");
        let node_id = non_empty_lookup(&get_env, "ACTION_RUNNER_NODE_ID");
        let repo_name = non_empty_lookup(&get_env, "GITHUB_REPOSITORY");
        let commit_sha = non_empty_lookup(&get_env, "GITHUB_SHA");

        let (trace_id, stage_span_id) = match non_empty_lookup(&get_env, "TRACEPARENT")
            .and_then(|raw| TraceContext::parse_traceparent(&raw).ok())
        {
            Some(ctx) => (Some(ctx.trace_id_hex()), Some(ctx.span_id_hex())),
            None => (None, None),
        };

        Some(Self {
            job_id,
            stage_id,
            task_id,
            node_id,
            repo_name,
            commit_sha,
            trace_id,
            stage_span_id,
        })
    }

    /// Enriches child-emitted spans with parent W3C trace linkage, host node attribution,
    /// and `ci_stage_child` execution-context metadata while preserving internal child
    /// parent-child edges and simulated fixture attributes.
    #[must_use]
    pub fn enrich_spans(&self, spans: &[OtelSpanEntry]) -> Vec<OtelSpanEntry> {
        let redactor = DeterministicSecretRedactor::new();
        spans
            .iter()
            .cloned()
            .map(|mut span| {
                if let Some(ref parent_trace_id) = self.trace_id {
                    span.trace_id = parent_trace_id.clone();
                }
                if span.parent_span_id.is_none() {
                    if let Some(ref parent_stage_span_id) = self.stage_span_id {
                        span.parent_span_id = Some(parent_stage_span_id.clone());
                    }
                }

                let mut attrs = parse_attributes_object(&span.attributes_json);
                if let Some(ref host_node_id) = self.node_id {
                    if !span.node_id.is_empty() && span.node_id != *host_node_id {
                        attrs
                            .entry("fixture_node_id".to_string())
                            .or_insert_with(|| serde_json::json!(span.node_id));
                    }
                    span.node_id = host_node_id.clone();
                }

                if let Some(child_job) = non_empty_attr(&attrs, "job_id") {
                    if child_job != self.job_id {
                        attrs
                            .entry("fixture_job_id".to_string())
                            .or_insert_with(|| serde_json::json!(child_job));
                    }
                }
                attrs.insert("job_id".to_string(), serde_json::json!(self.job_id));

                if let Some(child_stage) = non_empty_attr(&attrs, "stage_id") {
                    if child_stage != self.stage_id {
                        attrs
                            .entry("fixture_stage_id".to_string())
                            .or_insert_with(|| serde_json::json!(child_stage));
                    }
                }
                attrs.insert("stage_id".to_string(), serde_json::json!(self.stage_id));

                if let Some(ref parent_repo) = self.repo_name {
                    if let Some(child_repo) = non_empty_attr(&attrs, "repo_name") {
                        if child_repo != *parent_repo {
                            attrs
                                .entry("fixture_repo_name".to_string())
                                .or_insert_with(|| serde_json::json!(child_repo));
                        }
                    }
                    attrs.insert("repo_name".to_string(), serde_json::json!(parent_repo));
                }

                self.insert_execution_context_attrs(&mut attrs);
                span.attributes_json = serde_json::Value::Object(attrs).to_string();
                span.redact_in_place(&redactor);
                span
            })
            .collect()
    }

    /// Enriches child-emitted log records with parent CI job/stage/trace association,
    /// host node attribution, and `ci_stage_child` execution-context metadata.
    #[must_use]
    pub fn enrich_logs(&self, logs: &[OtelLogEntry]) -> Vec<OtelLogEntry> {
        let redactor = DeterministicSecretRedactor::new();
        logs.iter()
            .cloned()
            .map(|mut log| {
                if let Some(ref parent_trace_id) = self.trace_id {
                    log.trace_id = parent_trace_id.clone();
                }

                let mut attrs = parse_attributes_object(&log.attributes_json);
                if let Some(ref host_node_id) = self.node_id {
                    if !log.node_id.is_empty() && log.node_id != *host_node_id {
                        attrs
                            .entry("fixture_node_id".to_string())
                            .or_insert_with(|| serde_json::json!(log.node_id));
                    }
                    log.node_id = host_node_id.clone();
                }

                let child_job = log
                    .job_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .or_else(|| non_empty_attr(&attrs, "job_id"));
                if let Some(child_job) = child_job {
                    if child_job != self.job_id {
                        attrs
                            .entry("fixture_job_id".to_string())
                            .or_insert_with(|| serde_json::json!(child_job));
                    }
                }
                log.job_id = Some(self.job_id.clone());
                if attrs.contains_key("job_id") {
                    attrs.insert("job_id".to_string(), serde_json::json!(self.job_id));
                }

                let child_stage = log
                    .stage_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .or_else(|| non_empty_attr(&attrs, "stage_id"));
                if let Some(child_stage) = child_stage {
                    if child_stage != self.stage_id {
                        attrs
                            .entry("fixture_stage_id".to_string())
                            .or_insert_with(|| serde_json::json!(child_stage));
                    }
                }
                log.stage_id = Some(self.stage_id.clone());
                if attrs.contains_key("stage_id") {
                    attrs.insert("stage_id".to_string(), serde_json::json!(self.stage_id));
                }

                if let Some(ref parent_repo) = self.repo_name {
                    if let Some(child_repo) = non_empty_attr(&attrs, "repo_name") {
                        if child_repo != *parent_repo {
                            attrs
                                .entry("fixture_repo_name".to_string())
                                .or_insert_with(|| serde_json::json!(child_repo));
                        }
                        attrs.insert("repo_name".to_string(), serde_json::json!(parent_repo));
                    }
                }

                self.insert_execution_context_attrs(&mut attrs);
                log.attributes_json = serde_json::Value::Object(attrs).to_string();
                log.redact_in_place(&redactor);
                log
            })
            .collect()
    }

    /// Associates child-emitted [`TestCaseRunEntry`] records with the parent CI job,
    /// repository, commit SHA, and host `node_id`.
    #[must_use]
    pub fn enrich_test_runs(&self, test_runs: &[TestCaseRunEntry]) -> Vec<TestCaseRunEntry> {
        let parent_repo_key = self.repo_name.as_deref().map(normalize_repo_key);
        test_runs
            .iter()
            .cloned()
            .map(|mut entry| {
                if let Some(ref host_node_id) = self.node_id {
                    entry.node_id = host_node_id.clone();
                }
                entry.job_id = self.job_id.clone();
                if let Some(ref repo_key) = parent_repo_key {
                    entry.repo_key = repo_key.clone();
                }
                if let Some(ref commit_sha) = self.commit_sha {
                    entry.commit_sha = commit_sha.clone();
                }
                entry
            })
            .collect()
    }

    /// Associates child-emitted [`BenchmarkRunEntry`] records with the parent CI job,
    /// repository, commit SHA, and host `node_id`.
    #[must_use]
    pub fn enrich_benchmark_runs(
        &self,
        bench_runs: &[BenchmarkRunEntry],
    ) -> Vec<BenchmarkRunEntry> {
        let parent_repo_key = self.repo_name.as_deref().map(normalize_repo_key);
        bench_runs
            .iter()
            .cloned()
            .map(|mut entry| {
                if let Some(ref host_node_id) = self.node_id {
                    entry.node_id = host_node_id.clone();
                }
                entry.job_id = self.job_id.clone();
                if let Some(ref repo_key) = parent_repo_key {
                    entry.repo_key = repo_key.clone();
                }
                if let Some(ref commit_sha) = self.commit_sha {
                    entry.commit_sha = commit_sha.clone();
                }
                entry
            })
            .collect()
    }

    fn insert_execution_context_attrs(
        &self,
        attrs: &mut serde_json::Map<String, serde_json::Value>,
    ) {
        attrs.insert(
            "execution_context".to_string(),
            serde_json::json!("ci_stage_child"),
        );
        attrs.insert("parent_job_id".to_string(), serde_json::json!(self.job_id));
        attrs.insert(
            "parent_stage_id".to_string(),
            serde_json::json!(self.stage_id),
        );
        if let Some(ref task_id) = self.task_id {
            attrs.insert("parent_task_id".to_string(), serde_json::json!(task_id));
        }
        if let Some(ref repo_name) = self.repo_name {
            attrs.insert("parent_repo_name".to_string(), serde_json::json!(repo_name));
        }
        if let Some(ref commit_sha) = self.commit_sha {
            attrs.insert(
                "parent_commit_sha".to_string(),
                serde_json::json!(commit_sha),
            );
        }
        if let Some(ref trace_id) = self.trace_id {
            attrs.insert("parent_trace_id".to_string(), serde_json::json!(trace_id));
        }
        if let Some(ref stage_span_id) = self.stage_span_id {
            attrs.insert(
                "parent_stage_span_id".to_string(),
                serde_json::json!(stage_span_id),
            );
        }
    }
}

fn non_empty_lookup<F>(get_env: &F, key: &str) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    get_env(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_attributes_object(raw: &str) -> serde_json::Map<String, serde_json::Value> {
    if raw.trim().is_empty() {
        return serde_json::Map::new();
    }
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(serde_json::Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    }
}

fn non_empty_attr(attrs: &serde_json::Map<String, serde_json::Value>, key: &str) -> Option<String> {
    attrs
        .get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn maybe_enrich<'a, T: Clone>(
    items: &'a [T],
    ctx: Option<&ParentCiContext>,
    enrich: impl FnOnce(&ParentCiContext, &[T]) -> Vec<T>,
) -> std::borrow::Cow<'a, [T]> {
    match ctx {
        Some(c) => std::borrow::Cow::Owned(enrich(c, items)),
        None => std::borrow::Cow::Borrowed(items),
    }
}

/// Asynchronous client emitting `MUOB`-framed Apache Arrow telemetry batches to the local
/// `MuObserve-collector` daemon (plaintext TCP / `http://127.0.0.1:4318` or `https://` mTLS).
#[derive(Debug, Clone)]
pub struct TelemetryEmitter {
    collector_addr: String,
    connect_timeout: Duration,
    parent_context: Option<ParentCiContext>,
    tls_ca_path: Option<PathBuf>,
    tls_cert_path: Option<PathBuf>,
    tls_key_path: Option<PathBuf>,
}

impl Default for TelemetryEmitter {
    fn default() -> Self {
        Self::from_env()
    }
}

impl TelemetryEmitter {
    /// Creates a new [`TelemetryEmitter`] targeting `collector_addr` (e.g. `"127.0.0.1:4319"`).
    #[must_use]
    pub fn new(collector_addr: impl Into<String>) -> Self {
        Self {
            collector_addr: collector_addr.into(),
            connect_timeout: Duration::from_millis(250),
            parent_context: None,
            tls_ca_path: None,
            tls_cert_path: None,
            tls_key_path: None,
        }
    }

    /// Creates a [`TelemetryEmitter`] resolved from `MUOBSERVE_COLLECTOR_ADDR` or
    /// [`DEFAULT_COLLECTOR_MUOB_ADDR`], automatically wiring [`ParentCiContext::from_env()`]
    /// and optional mTLS certificate paths when running inside a child CI stage.
    #[must_use]
    pub fn from_env() -> Self {
        let addr = std::env::var("MUOBSERVE_COLLECTOR_ADDR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_COLLECTOR_MUOB_ADDR.to_string());
        let get_env = |k: &str| std::env::var(k).ok();
        let is_file = |p: &Path| p.is_file();
        let tls_ca_path = WorkerConfig::resolve_tls_path_with(
            &[
                "MUOBSERVE_TLS_CA",
                "MU_CI_WORKER_TLS_CA",
                "ACTION_RUNNER_TLS_CA",
            ],
            &[
                "/etc/muobserve-collector/tls/ca.crt",
                "/etc/mu-ci-worker/tls/ca.crt",
                "/etc/action-runner/tls/ca.crt",
            ],
            &get_env,
            &is_file,
        );
        let tls_cert_path = WorkerConfig::resolve_tls_path_with(
            &[
                "MUOBSERVE_TLS_CERT",
                "MU_CI_WORKER_TLS_CERT",
                "ACTION_RUNNER_TLS_CERT",
            ],
            &[
                "/etc/muobserve-collector/tls/client.crt",
                "/etc/mu-ci-worker/tls/client.crt",
                "/etc/mu-ci-worker/tls/worker.crt",
                "/etc/action-runner/tls/client.crt",
            ],
            &get_env,
            &is_file,
        );
        let tls_key_path = WorkerConfig::resolve_tls_path_with(
            &[
                "MUOBSERVE_TLS_KEY",
                "MU_CI_WORKER_TLS_KEY",
                "ACTION_RUNNER_TLS_KEY",
            ],
            &[
                "/etc/muobserve-collector/tls/client.key",
                "/etc/mu-ci-worker/tls/client.key",
                "/etc/mu-ci-worker/tls/worker.key",
                "/etc/action-runner/tls/client.key",
            ],
            &get_env,
            &is_file,
        );
        Self::new(addr)
            .with_parent_context(ParentCiContext::from_env())
            .with_tls(tls_ca_path, tls_cert_path, tls_key_path)
    }

    /// Configures TLS CA and optional client identity paths for `https://` / `tls://` mTLS emission.
    #[must_use]
    pub fn with_tls(
        mut self,
        tls_ca_path: Option<PathBuf>,
        tls_cert_path: Option<PathBuf>,
        tls_key_path: Option<PathBuf>,
    ) -> Self {
        self.tls_ca_path = tls_ca_path;
        self.tls_cert_path = tls_cert_path;
        self.tls_key_path = tls_key_path;
        self
    }

    /// Attaches or clears an explicit [`ParentCiContext`] for telemetry attribution.
    #[must_use]
    pub fn with_parent_context(mut self, parent_context: Option<ParentCiContext>) -> Self {
        self.parent_context = parent_context;
        self
    }

    /// Returns the attached [`ParentCiContext`], if any.
    #[must_use]
    pub fn parent_context(&self) -> Option<&ParentCiContext> {
        self.parent_context.as_ref()
    }

    /// Overrides the connection/write timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout_duration: Duration) -> Self {
        self.connect_timeout = timeout_duration;
        self
    }

    /// Returns the configured collector endpoint address.
    #[must_use]
    pub fn collector_addr(&self) -> &str {
        &self.collector_addr
    }

    /// Streams a batch of [`OtelSpanEntry`] records as a `MUOB`-framed Arrow IPC message.
    pub async fn emit_spans(&self, spans: &[OtelSpanEntry]) -> Result<u64, String> {
        if spans.is_empty() {
            return Ok(0);
        }
        let enriched = maybe_enrich(
            spans,
            self.parent_context.as_ref(),
            ParentCiContext::enrich_spans,
        );
        let payload = encode_span_batch(enriched.as_ref()).map_err(|e| e.to_string())?;
        self.send_muob_frames(&[(MSG_TYPE_ARROW_OTEL_SPANS, 0, payload)])
            .await
    }

    /// Streams a batch of [`OtelLogEntry`] records as a `MUOB`-framed Arrow IPC message.
    pub async fn emit_logs(&self, logs: &[OtelLogEntry]) -> Result<u64, String> {
        if logs.is_empty() {
            return Ok(0);
        }
        let enriched = maybe_enrich(
            logs,
            self.parent_context.as_ref(),
            ParentCiContext::enrich_logs,
        );
        let high_prio = enriched.iter().any(|l| l.severity_number >= 13);
        let flags = if high_prio { FLAG_HIGH_PRIORITY } else { 0 };
        let payload = encode_log_batch(enriched.as_ref()).map_err(|e| e.to_string())?;
        self.send_muob_frames(&[(MSG_TYPE_ARROW_OTEL_LOGS, flags, payload)])
            .await
    }

    /// Streams a batch of [`TestCaseRunEntry`] records as a `MUOB`-framed Arrow IPC message.
    pub async fn emit_test_runs(&self, test_runs: &[TestCaseRunEntry]) -> Result<u64, String> {
        if test_runs.is_empty() {
            return Ok(0);
        }
        let enriched = maybe_enrich(
            test_runs,
            self.parent_context.as_ref(),
            ParentCiContext::enrich_test_runs,
        );
        let payload = encode_test_run_batch(enriched.as_ref()).map_err(|e| e.to_string())?;
        self.send_muob_frames(&[(MSG_TYPE_ARROW_TEST_RUNS, 0, payload)])
            .await
    }

    /// Streams a batch of [`BenchmarkRunEntry`] records as a `MUOB`-framed Arrow IPC message.
    pub async fn emit_benchmark_runs(
        &self,
        bench_runs: &[BenchmarkRunEntry],
    ) -> Result<u64, String> {
        if bench_runs.is_empty() {
            return Ok(0);
        }
        let enriched = maybe_enrich(
            bench_runs,
            self.parent_context.as_ref(),
            ParentCiContext::enrich_benchmark_runs,
        );
        let payload = encode_benchmark_run_batch(enriched.as_ref()).map_err(|e| e.to_string())?;
        self.send_muob_frames(&[(MSG_TYPE_ARROW_BENCH_RUNS, 0, payload)])
            .await
    }

    /// Streams all collected stage telemetry (`spans`, `logs`, `test_runs`, `bench_runs`) over a
    /// single `MUOB` connection to the local `MuObserve-collector`.
    ///
    /// Gracefully logs at `debug` level if the local collector is unreachable so worker CI stages
    /// never fail when running standalone.
    pub async fn emit_stage_bundle(
        &self,
        spans: &[OtelSpanEntry],
        logs: &[OtelLogEntry],
        test_runs: &[TestCaseRunEntry],
        bench_runs: &[BenchmarkRunEntry],
    ) -> Result<u64, String> {
        let mut frames = Vec::new();
        let ctx = self.parent_context.as_ref();
        if !spans.is_empty() {
            let enriched = maybe_enrich(spans, ctx, ParentCiContext::enrich_spans);
            let payload = encode_span_batch(enriched.as_ref()).map_err(|e| e.to_string())?;
            frames.push((MSG_TYPE_ARROW_OTEL_SPANS, 0u32, payload));
        }
        if !logs.is_empty() {
            let enriched = maybe_enrich(logs, ctx, ParentCiContext::enrich_logs);
            let high_prio = enriched.iter().any(|l| l.severity_number >= 13);
            let flags = if high_prio { FLAG_HIGH_PRIORITY } else { 0 };
            let payload = encode_log_batch(enriched.as_ref()).map_err(|e| e.to_string())?;
            frames.push((MSG_TYPE_ARROW_OTEL_LOGS, flags, payload));
        }
        if !test_runs.is_empty() {
            let enriched = maybe_enrich(test_runs, ctx, ParentCiContext::enrich_test_runs);
            let payload = encode_test_run_batch(enriched.as_ref()).map_err(|e| e.to_string())?;
            frames.push((MSG_TYPE_ARROW_TEST_RUNS, 0u32, payload));
        }
        if !bench_runs.is_empty() {
            let enriched = maybe_enrich(bench_runs, ctx, ParentCiContext::enrich_benchmark_runs);
            let payload =
                encode_benchmark_run_batch(enriched.as_ref()).map_err(|e| e.to_string())?;
            frames.push((MSG_TYPE_ARROW_BENCH_RUNS, 0u32, payload));
        }

        if frames.is_empty() {
            return Ok(0);
        }

        match self.send_muob_frames(&frames).await {
            Ok(sent) => Ok(sent),
            Err(e) => {
                debug!(
                    collector = %self.collector_addr,
                    error = %e,
                    "Local MuObserve-collector unreachable; continuing gracefully"
                );
                Err(e)
            }
        }
    }

    async fn write_muob_frames_over_stream<S>(
        &self,
        stream: &mut S,
        frames: &[(u16, u32, Vec<u8>)],
    ) -> Result<u64, String>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mut sent_count = 0u64;
        for (msg_type, flags, payload) in frames {
            let seq = EMITTER_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let len = u32::try_from(payload.len()).map_err(|_| "Frame payload exceeds u32::MAX")?;
            let header = IpcHeader::new(*msg_type, len, *flags, seq);

            timeout(self.connect_timeout, write_frame(stream, &header, payload))
                .await
                .map_err(|_| "Write timeout to MuObserve-collector".to_string())?
                .map_err(|e| format!("Write error to MuObserve-collector: {e}"))?;

            // Read optional WalBatchAck if collector sends one back immediately
            let _ = timeout(Duration::from_millis(50), read_frame(stream)).await;
            sent_count += 1;
        }
        Ok(sent_count)
    }

    async fn send_muob_frames(&self, frames: &[(u16, u32, Vec<u8>)]) -> Result<u64, String> {
        let raw = self.collector_addr.trim();
        let lower = raw.to_ascii_lowercase();
        let is_tls = lower.starts_with("https://")
            || lower.starts_with("tls://")
            || lower.starts_with("muob+tls://");

        let stripped = if let Some(rest) = raw.strip_prefix("https://") {
            rest
        } else if let Some(rest) = raw.strip_prefix("HTTPS://") {
            rest
        } else if let Some(rest) = raw.strip_prefix("tls://") {
            rest
        } else if let Some(rest) = raw.strip_prefix("muob+tls://") {
            rest
        } else if let Some(rest) = raw.strip_prefix("http://") {
            rest
        } else if let Some(rest) = raw.strip_prefix("tcp://") {
            rest
        } else {
            raw
        };
        let authority = stripped.split('/').next().unwrap_or(stripped).trim();
        if authority.is_empty() {
            return Err(format!(
                "Invalid collector address '{}'",
                self.collector_addr
            ));
        }

        let mut tcp_stream = timeout(self.connect_timeout, TcpStream::connect(authority))
            .await
            .map_err(|_| format!("Connect timeout to MuObserve-collector at {authority}"))?
            .map_err(|e| format!("Failed to connect to MuObserve-collector at {authority}: {e}"))?;

        if is_tls {
            let host = if let Some(rest) = authority.strip_prefix('[') {
                rest.split(']').next().unwrap_or(authority).to_string()
            } else {
                authority
                    .rsplit_once(':')
                    .map(|(h, _)| h)
                    .unwrap_or(authority)
                    .to_string()
            };
            let server_name = rustls_pki_types::ServerName::try_from(host.clone())
                .map_err(|_| format!("Invalid TLS server name '{host}'"))?
                .to_owned();
            let tls_cfg = crate::config::build_rustls_client_config(
                self.tls_ca_path.as_deref(),
                self.tls_cert_path.as_deref(),
                self.tls_key_path.as_deref(),
                self.tls_cert_path.is_some() || self.tls_key_path.is_some(),
            )?;
            let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
            let mut tls_stream = timeout(
                self.connect_timeout,
                connector.connect(server_name, tcp_stream),
            )
            .await
            .map_err(|_| format!("TLS handshake timeout to MuObserve-collector at {authority}"))?
            .map_err(|e| {
                format!("TLS handshake failed to MuObserve-collector at {authority}: {e}")
            })?;
            return self
                .write_muob_frames_over_stream(&mut tls_stream, frames)
                .await;
        }

        self.write_muob_frames_over_stream(&mut tcp_stream, frames)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::IsolationMode;
    use mu_ci_ipc::SandboxConstraintSpec;
    use mu_ci_tools::ParsedTestCase;
    use std::path::PathBuf;
    use tokio::net::TcpListener;

    fn sample_worker_config(arch: &str, tags: &[&str]) -> WorkerConfig {
        WorkerConfig {
            controller_url: "ws://127.0.0.1:8000/api/cluster/tunnel".to_string(),
            cluster_token: "token".to_string(),
            node_id: "worker-riscv64".to_string(),
            arch: arch.to_string(),
            tags: tags.iter().map(|s| (*s).to_string()).collect(),
            max_slots: 1,
            workspace_dir: PathBuf::from("/tmp/ar-test"),
            toolchains: vec!["system".to_string()],
            use_btrfs: false,
            isolation_mode: IsolationMode::None,
            rust_semver: None,
            ..WorkerConfig::default()
        }
    }

    fn sample_dispatch_task(
        traceparent: Option<&str>,
        require_ai_thread: bool,
    ) -> StageDispatchTask {
        StageDispatchTask {
            job_id: "job-wave3-33".to_string(),
            stage_id: "stage-test-rvv".to_string(),
            stage_name: "RVV Kernel Test & Bench".to_string(),
            repo_name: "LMA1980/k3-kernels-rvv".to_string(),
            clone_url: "https://github.com/LMA1980/k3-kernels-rvv.git".to_string(),
            commit_sha: "0123456789abcdef0123456789abcdef01234567".to_string(),
            command: String::new(),
            working_dir: None,
            env_vars: vec![("GITHUB_REF_NAME".to_string(), "feat/rvv-opt".to_string())],
            timeout_seconds: 60,
            threads: 6,
            toolchain: None,
            exclusive: true,
            max_concurrent_per_node: 1,
            tasks: vec![],
            sandbox_constraints: SandboxConstraintSpec {
                require_set_ai_thread: require_ai_thread,
                ..SandboxConstraintSpec::default()
            },
            traceparent: traceparent.map(ToString::to_string),
            sccache_mode: Default::default(),
        }
    }

    #[test]
    fn test_child_span_parent_linkage_and_log_correlation() {
        let parent_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let cfg = sample_worker_config("riscv64", &["riscv64", "k3", "rvv"]);
        let task = sample_dispatch_task(Some(parent_tp), false);
        let hw = HardwareProfile::detect(&cfg, &task, None);
        assert_eq!(hw.arch, "riscv64");
        assert_eq!(hw.cpu_cluster, "X100");
        assert_eq!(hw.vlen_bits, 256);

        let mut session = StageTraceSession::from_dispatch_task(&task, &cfg.node_id, &hw);
        assert_eq!(session.trace_id_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(
            session.parent_span_id_hex().as_deref(),
            Some("00f067aa0ba902b7")
        );
        assert_ne!(session.span_id_hex(), "00f067aa0ba902b7");
        assert_eq!(session.echo_traceparent, parent_tp);

        session.record_sandbox_setup_ns(1_500_000);
        session.record_tool_execution_ns(25_000_000);
        session.record_metric_parse_ns(500_000);

        let span = session.finish_span(0, None);
        assert_eq!(span.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(span.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_eq!(span.span_id, session.span_id_hex());
        assert_eq!(span.service_name, "mu-ci-worker");
        assert_eq!(span.status_code, "OK");
        assert!(span.duration_ns >= 27_000_000);
        assert!(span.attributes_json.contains("\"cpu_cluster\":\"X100\""));
        assert!(span.attributes_json.contains("\"vlen_bits\":256"));

        let raw_logs = vec![
            LogEntry {
                timestamp_us: 1_700_000_000_000_000,
                job_id: task.job_id.clone(),
                stage_id: task.stage_id.clone(),
                node_id: cfg.node_id.clone(),
                stream: 1,
                line_no: 1,
                content: "running 2 tests with token=ghp_superSecret123456789".to_string(),
            },
            LogEntry {
                timestamp_us: 1_700_000_000_001_000,
                job_id: task.job_id.clone(),
                stage_id: task.stage_id.clone(),
                node_id: cfg.node_id.clone(),
                stream: 2,
                line_no: 2,
                content: "warning: benchmark variance high".to_string(),
            },
        ];

        let correlated_logs = session.correlate_logs(&raw_logs);
        assert_eq!(correlated_logs.len(), 2);
        for log in &correlated_logs {
            assert_eq!(log.trace_id, span.trace_id);
            assert_eq!(log.span_id, span.span_id);
            assert_eq!(log.service_name, "mu-ci-worker");
            assert_eq!(log.job_id.as_deref(), Some("job-wave3-33"));
            assert_eq!(log.stage_id.as_deref(), Some("stage-test-rvv"));
        }
        assert!(correlated_logs[0].body.contains("[REDACTED:MUOBSERVE]"));
        assert_eq!(correlated_logs[0].severity_number, 9);
        assert_eq!(correlated_logs[0].severity_text, "INFO");
        assert_eq!(correlated_logs[1].severity_number, 9);
        assert_eq!(correlated_logs[1].severity_text, "INFO");
        let stderr_attrs: serde_json::Value =
            serde_json::from_str(&correlated_logs[1].attributes_json).unwrap();
        assert_eq!(stderr_attrs["stream"].as_str(), Some("stderr"));
    }

    #[test]
    fn test_correlate_logs_classifies_routine_stderr_and_negative_test_fixtures_as_info() {
        let cfg = sample_worker_config("riscv64", &["riscv64", "k3"]);
        let mut task = sample_dispatch_task(
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            false,
        );
        task.stage_id = "coverage-check".to_string();
        let hw = HardwareProfile::detect(&cfg, &task, None);
        let session = StageTraceSession::from_dispatch_task(&task, &cfg.node_id, &hw);

        let entries = vec![
            LogEntry {
                timestamp_us: 1_700_000_000_000_000,
                job_id: task.job_id.clone(),
                stage_id: task.stage_id.clone(),
                node_id: cfg.node_id.clone(),
                stream: 2,
                line_no: 1,
                content: "   Compiling mu-ci-worker v0.2.0\n     Running unittests src/lib.rs\nCloning into '/tmp/stage'...".to_string(),
            },
            LogEntry {
                timestamp_us: 1_700_000_000_001_000,
                job_id: task.job_id.clone(),
                stage_id: task.stage_id.clone(),
                node_id: cfg.node_id.clone(),
                stream: 2,
                line_no: 4,
                content: "[k3-worker error] simulated negative test fixture failure".to_string(),
            },
        ];

        let correlated = session.correlate_logs(&entries);
        assert_eq!(correlated.len(), 4);
        for log in &correlated {
            assert_eq!(log.service_name, "mu-ci-worker");
            assert_eq!(log.severity_number, 9);
            assert_eq!(log.severity_text, "INFO");
            let attrs: serde_json::Value =
                serde_json::from_str(&log.attributes_json).expect("valid json");
            assert_eq!(attrs["stream"].as_str(), Some("stderr"));
        }
        assert!(correlated[3].body.contains("[k3-worker error]"));
    }

    #[test]
    fn test_finish_span_distinguishes_infra_failures_from_user_exits_and_cancellations() {
        let cfg = sample_worker_config("x86_64", &["x86_64"]);
        let task = sample_dispatch_task(None, false);
        let hw = HardwareProfile::detect(&cfg, &task, None);
        let session = StageTraceSession::from_dispatch_task(&task, &cfg.node_id, &hw);

        // 1. User test/lint failure (exit 101, 1) -> span status OK with outcome attributes
        for user_code in [1, 101] {
            let msg = format!("Tool 'cargo-clippy' exited with status code {user_code}");
            let span = session.finish_span(user_code, Some(&msg));
            assert_eq!(span.service_name, "mu-ci-worker");
            assert_eq!(span.status_code, "OK");
            assert_eq!(span.status_message, None);
            let attrs: serde_json::Value =
                serde_json::from_str(&span.attributes_json).expect("valid attrs");
            assert_eq!(attrs["exit_code"].as_i64(), Some(i64::from(user_code)));
            assert_eq!(attrs["outcome"].as_str(), Some("user_failure"));
            assert_eq!(attrs["infra_error"].as_bool(), Some(false));
            assert_eq!(attrs["outcome_message"].as_str(), Some(msg.as_str()));
        }

        // 2. Stage cancellation (exit 130) -> span status OK with cancelled outcome
        let cancel_msg = "Stage cancelled: superseded by newer push";
        let cancel_span = session.finish_span(130, Some(cancel_msg));
        assert_eq!(cancel_span.service_name, "mu-ci-worker");
        assert_eq!(cancel_span.status_code, "OK");
        assert_eq!(cancel_span.status_message, None);
        let cancel_attrs: serde_json::Value =
            serde_json::from_str(&cancel_span.attributes_json).expect("valid attrs");
        assert_eq!(cancel_attrs["exit_code"].as_i64(), Some(130));
        assert_eq!(cancel_attrs["outcome"].as_str(), Some("cancelled"));
        assert_eq!(cancel_attrs["infra_error"].as_bool(), Some(false));
        assert_eq!(cancel_attrs["outcome_message"].as_str(), Some(cancel_msg));

        // 3. Infra / sandbox / timeout / signal kills -> span status ERROR
        for (code, expected_outcome, msg) in [
            (-1, "infra_failure", "Failed to spawn tool process"),
            (126, "infra_failure", "Security grant denied"),
            (127, "infra_failure", "Unknown or unsupported tool"),
            (
                124,
                "timed_out",
                "Tool 'cargo-miri' timed out after 1800 seconds",
            ),
            (
                137,
                "signal_terminated",
                "Tool 'cargo-miri' terminated by signal 9 (SIGKILL) (exit code 137)",
            ),
        ] {
            let err_span = session.finish_span(code, Some(msg));
            assert_eq!(err_span.service_name, "mu-ci-worker");
            assert_eq!(err_span.status_code, "ERROR");
            assert_eq!(err_span.status_message.as_deref(), Some(msg));
            let err_attrs: serde_json::Value =
                serde_json::from_str(&err_span.attributes_json).expect("valid attrs");
            assert_eq!(err_attrs["exit_code"].as_i64(), Some(i64::from(code)));
            assert_eq!(err_attrs["outcome"].as_str(), Some(expected_outcome));
            assert_eq!(err_attrs["infra_error"].as_bool(), Some(true));
        }
    }

    #[test]
    fn test_correlate_logs_splits_multiline_content_into_single_line_records() {
        let cfg = sample_worker_config("riscv64", &["riscv64", "k3"]);
        let task = sample_dispatch_task(
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            false,
        );
        let hw = HardwareProfile::detect(&cfg, &task, None);
        let session = StageTraceSession::from_dispatch_task(&task, &cfg.node_id, &hw);

        let raw_logs = vec![
            LogEntry {
                timestamp_us: 1_700_000_000_000_000,
                job_id: task.job_id.clone(),
                stage_id: task.stage_id.clone(),
                node_id: cfg.node_id.clone(),
                stream: 1,
                line_no: 1,
                content: "first stdout line\nsecond stdout line\r\nthird stdout line\n".to_string(),
            },
            LogEntry {
                timestamp_us: 1_700_000_000_001_000,
                job_id: task.job_id.clone(),
                stage_id: task.stage_id.clone(),
                node_id: cfg.node_id.clone(),
                stream: 2,
                line_no: 2,
                content: "stderr warning line 1\nstderr warning line 2".to_string(),
            },
        ];

        let correlated = session.correlate_logs(&raw_logs);
        assert_eq!(correlated.len(), 5);

        assert_eq!(correlated[0].body, "first stdout line");
        assert_eq!(correlated[1].body, "second stdout line");
        assert_eq!(correlated[2].body, "third stdout line");
        assert_eq!(correlated[3].body, "stderr warning line 1");
        assert_eq!(correlated[4].body, "stderr warning line 2");

        for (idx, log) in correlated.iter().enumerate() {
            assert!(!log.body.contains('\n') && !log.body.contains('\r'));
            let attrs: serde_json::Value =
                serde_json::from_str(&log.attributes_json).expect("valid attributes_json");
            let expected_line_no = u64::try_from(idx + 1).unwrap();
            assert_eq!(attrs["line_no"].as_u64(), Some(expected_line_no));
            let expected_stream = if idx < 3 { "stdout" } else { "stderr" };
            assert_eq!(attrs["stream"].as_str(), Some(expected_stream));
        }
    }

    #[test]
    fn test_hardware_profile_tagging_x100_vs_a100_and_metrics_conversion() {
        let cfg_x100 = sample_worker_config("riscv64", &["riscv64", "x100"]);
        let task_x100 = sample_dispatch_task(None, false);
        let hw_x100 = HardwareProfile::detect(&cfg_x100, &task_x100, None);
        assert_eq!(hw_x100.cpu_cluster, "X100");
        assert_eq!(hw_x100.vlen_bits, 256);

        let cfg_a100 = sample_worker_config("riscv64", &["riscv64", "k3", "ime"]);
        let task_a100 = sample_dispatch_task(None, true);
        let hw_a100 = HardwareProfile::detect(&cfg_a100, &task_a100, None);
        assert_eq!(hw_a100.cpu_cluster, "A100");
        assert_eq!(hw_a100.vlen_bits, 1024);

        let metrics = ToolExecutionMetrics {
            duration_ms: 150,
            exit_code: 0,
            tests_passed: Some(1),
            tests_failed: Some(1),
            tests_ignored: Some(0),
            warnings_count: Some(0),
            coverage_pct: None,
            bench_ns_per_iter: Some(41_200.0),
            bench_mb_per_sec: Some(812.0),
            artifacts: vec![],
            test_cases: vec![
                ParsedTestCase {
                    test_name: "gemm::tests::test_vmadot_a100".to_string(),
                    status: TestCaseStatus::Passed,
                    duration_ms: Some(14),
                    failure_snippet: None,
                },
                ParsedTestCase {
                    test_name: "gemm::tests::test_bounds".to_string(),
                    status: TestCaseStatus::Failed,
                    duration_ms: Some(3),
                    failure_snippet: Some("index out of bounds".to_string()),
                },
            ],
            benchmarks: vec![
                ParsedBenchmark {
                    bench_name: "gemm_q8_0_a100".to_string(),
                    ns_per_iter: 41_200.0,
                    variance_ns: 180.0,
                    throughput_mb_s: Some(812.0),
                    arch: None,
                    cpu_cluster: None,
                    vlen_bits: None,
                },
                ParsedBenchmark {
                    bench_name: "gemm_q8_0_x100_override".to_string(),
                    ns_per_iter: 118_500.0,
                    variance_ns: 420.0,
                    throughput_mb_s: None,
                    arch: Some("riscv64".to_string()),
                    cpu_cluster: Some("X100".to_string()),
                    vlen_bits: Some(256),
                },
            ],
            ..ToolExecutionMetrics::default()
        };

        let ts_ns = 1_700_000_050_000_000_000;
        let test_entries = convert_metrics_to_test_entries(
            &metrics,
            &task_a100,
            "k3-kernels-rvv",
            "cargo-test",
            "worker-riscv64",
            &hw_a100,
            ts_ns,
        );
        assert_eq!(test_entries.len(), 2);
        assert_eq!(test_entries[0].repo_key, "lma1980/k3-kernels-rvv");
        assert_eq!(test_entries[0].branch_key, "feat/rvv-opt");
        assert_eq!(test_entries[0].status, "ok");
        assert_eq!(test_entries[1].status, "failed");
        assert_eq!(
            test_entries[1].failure_summary.as_deref(),
            Some("index out of bounds")
        );

        let bench_entries = convert_metrics_to_benchmark_entries(
            &metrics,
            &task_a100,
            "k3-kernels-rvv",
            "worker-riscv64",
            &hw_a100,
            ts_ns,
        );
        assert_eq!(bench_entries.len(), 2);
        assert_eq!(bench_entries[0].cpu_cluster, "A100");
        assert_eq!(bench_entries[0].vlen_bits, 1024);
        assert_eq!(bench_entries[0].throughput_unit.as_deref(), Some("MB/s"));
        assert_eq!(bench_entries[1].cpu_cluster, "X100");
        assert_eq!(bench_entries[1].vlen_bits, 256);
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_telemetry_emitter_streams_muob_batches_to_mock_collector() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("local addr");

        let server_handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut received = Vec::new();
            while let Ok((hdr, payload)) = read_frame(&mut stream).await {
                received.push((hdr, payload));
            }
            received
        });

        let cfg = sample_worker_config("riscv64", &["riscv64", "k3"]);
        let task = sample_dispatch_task(
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            true,
        );
        let hw = HardwareProfile::detect(&cfg, &task, None);
        let session = StageTraceSession::from_dispatch_task(&task, &cfg.node_id, &hw);
        let span = session.finish_span(0, None);
        let logs = session.correlate_logs(&[LogEntry {
            timestamp_us: 1_700_000_000_000_000,
            job_id: task.job_id.clone(),
            stage_id: task.stage_id.clone(),
            node_id: cfg.node_id.clone(),
            stream: 1,
            line_no: 1,
            content: "testgemm ... ok".to_string(),
        }]);

        let metrics = ToolExecutionMetrics {
            test_cases: vec![ParsedTestCase {
                test_name: "testgemm".to_string(),
                status: TestCaseStatus::Passed,
                duration_ms: Some(5),
                failure_snippet: None,
            }],
            benchmarks: vec![ParsedBenchmark {
                bench_name: "bench_vmadot".to_string(),
                ns_per_iter: 40_000.0,
                variance_ns: 100.0,
                throughput_mb_s: Some(1024.0),
                arch: None,
                cpu_cluster: None,
                vlen_bits: None,
            }],
            ..ToolExecutionMetrics::default()
        };
        let test_runs = convert_metrics_to_test_entries(
            &metrics,
            &task,
            "k3-kernels-rvv",
            "cargo-test",
            &cfg.node_id,
            &hw,
            1_700_000_000_000_000_000,
        );
        let bench_runs = convert_metrics_to_benchmark_entries(
            &metrics,
            &task,
            "k3-kernels-rvv",
            &cfg.node_id,
            &hw,
            1_700_000_000_000_000_000,
        );

        let emitter = TelemetryEmitter::new(addr.to_string());
        let count = emitter
            .emit_stage_bundle(std::slice::from_ref(&span), &logs, &test_runs, &bench_runs)
            .await
            .expect("emit bundle");
        assert_eq!(count, 4);

        let frames = server_handle.await.expect("join server");
        assert_eq!(frames.len(), 4);
        assert_eq!(frames[0].0.msg_type, MSG_TYPE_ARROW_OTEL_SPANS);
        assert_eq!(frames[1].0.msg_type, MSG_TYPE_ARROW_OTEL_LOGS);
        assert_eq!(frames[2].0.msg_type, MSG_TYPE_ARROW_TEST_RUNS);
        assert_eq!(frames[3].0.msg_type, MSG_TYPE_ARROW_BENCH_RUNS);

        let decoded_spans = decode_span_batch(&frames[0].1).expect("decode spans");
        assert_eq!(decoded_spans, vec![span]);

        let decoded_logs = decode_log_batch(&frames[1].1).expect("decode logs");
        assert_eq!(decoded_logs, logs);

        let decoded_tests = decode_test_run_batch(&frames[2].1).expect("decode tests");
        assert_eq!(decoded_tests, test_runs);

        let decoded_benches = decode_benchmark_run_batch(&frames[3].1).expect("decode benches");
        assert_eq!(decoded_benches, bench_runs);
    }

    static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct ScopedEnvGuard {
        saved: Vec<(&'static str, Option<String>)>,
    }

    impl ScopedEnvGuard {
        fn set(pairs: &[(&'static str, Option<&str>)]) -> Self {
            let mut saved = Vec::with_capacity(pairs.len());
            for (k, v) in pairs {
                saved.push((*k, std::env::var(k).ok()));
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
            Self { saved }
        }
    }

    impl Drop for ScopedEnvGuard {
        fn drop(&mut self) {
            for (k, prev) in self.saved.drain(..).rev() {
                match prev {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    #[test]
    fn test_parent_ci_context_from_env_activation_and_parsing() {
        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

        // Missing ACTION_RUNNER -> None
        {
            let _guard = ScopedEnvGuard::set(&[
                ("ACTION_RUNNER", None),
                ("JOB_ID", Some("job-1")),
                ("STAGE_ID", Some("stage-1")),
            ]);
            assert!(ParentCiContext::from_env().is_none());
        }

        // ACTION_RUNNER != "true" or empty JOB_ID / STAGE_ID -> None
        {
            let _guard = ScopedEnvGuard::set(&[
                ("ACTION_RUNNER", Some("false")),
                ("JOB_ID", Some("job-1")),
                ("STAGE_ID", Some("stage-1")),
            ]);
            assert!(ParentCiContext::from_env().is_none());
        }
        {
            let _guard = ScopedEnvGuard::set(&[
                ("ACTION_RUNNER", Some("true")),
                ("JOB_ID", Some("   ")),
                ("STAGE_ID", Some("stage-1")),
            ]);
            assert!(ParentCiContext::from_env().is_none());
        }
        {
            let _guard = ScopedEnvGuard::set(&[
                ("ACTION_RUNNER", Some("true")),
                ("JOB_ID", Some("job-1")),
                ("STAGE_ID", None),
            ]);
            assert!(ParentCiContext::from_env().is_none());
        }

        // Active parent CI context with valid TRACEPARENT
        let parent_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        {
            let _guard = ScopedEnvGuard::set(&[
                ("ACTION_RUNNER", Some("true")),
                ("ACTION_RUNNER_NODE_ID", Some("node-a")),
                ("JOB_ID", Some("job-parent-100")),
                ("STAGE_ID", Some("test-check")),
                ("TASK_ID", Some("test-task")),
                ("TRACEPARENT", Some(parent_tp)),
                ("GITHUB_REPOSITORY", Some("LMA1980/mu-ci-worker")),
                ("GITHUB_SHA", Some("deadbeefcafebabe")),
            ]);
            let ctx = ParentCiContext::from_env().expect("parent CI context must be detected");
            assert_eq!(ctx.job_id, "job-parent-100");
            assert_eq!(ctx.stage_id, "test-check");
            assert_eq!(ctx.task_id.as_deref(), Some("test-task"));
            assert_eq!(ctx.node_id.as_deref(), Some("node-a"));
            assert_eq!(ctx.repo_name.as_deref(), Some("LMA1980/mu-ci-worker"));
            assert_eq!(ctx.commit_sha.as_deref(), Some("deadbeefcafebabe"));
            assert_eq!(
                ctx.trace_id.as_deref(),
                Some("4bf92f3577b34da6a3ce929d0e0e4736")
            );
            assert_eq!(ctx.stage_span_id.as_deref(), Some("00f067aa0ba902b7"));
        }
    }

    #[test]
    fn test_parent_ci_context_enriches_spans_logs_tests_and_benchmarks() {
        let parent = ParentCiContext {
            job_id: "job-parent-92".to_string(),
            stage_id: "test-check".to_string(),
            task_id: Some("test-task".to_string()),
            node_id: Some("node-a".to_string()),
            repo_name: Some("LMA1980/mu-ci-worker".to_string()),
            commit_sha: Some("1111222233334444".to_string()),
            trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736".to_string()),
            stage_span_id: Some("00f067aa0ba902b7".to_string()),
        };

        let root_child_span = OtelSpanEntry {
            trace_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            span_id: "1111111111111111".to_string(),
            parent_span_id: None,
            service_name: "mu-ci-worker".to_string(),
            node_id: "test-node-m3".to_string(),
            span_name: "ci.stage.s1".to_string(),
            span_kind: "INTERNAL".to_string(),
            start_time_unix_nano: 1_700_000_000_000_000_000,
            end_time_unix_nano: 1_700_000_000_100_000_000,
            duration_ns: 100_000_000,
            status_code: "OK".to_string(),
            status_message: None,
            attributes_json: serde_json::json!({
                "job_id": "j1",
                "stage_id": "s1",
                "repo_name": "owner/test-repo",
                "exit_code": 0
            })
            .to_string(),
        };
        let nested_child_span = OtelSpanEntry {
            trace_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            span_id: "2222222222222222".to_string(),
            parent_span_id: Some("1111111111111111".to_string()),
            service_name: "mu-ci-worker".to_string(),
            node_id: "node-a".to_string(),
            span_name: "ci.tool.cargo-test".to_string(),
            span_kind: "INTERNAL".to_string(),
            start_time_unix_nano: 1_700_000_000_010_000_000,
            end_time_unix_nano: 1_700_000_000_090_000_000,
            duration_ns: 80_000_000,
            status_code: "OK".to_string(),
            status_message: None,
            attributes_json: serde_json::json!({
                "job_id": "j1",
                "stage_id": "s1",
                "repo_name": "owner/test-repo",
            })
            .to_string(),
        };

        let enriched_spans = parent.enrich_spans(&[root_child_span, nested_child_span]);
        assert_eq!(enriched_spans.len(), 2);

        // Root child span links under parent stage span; internal child span keeps its parent edge
        assert_eq!(
            enriched_spans[0].trace_id,
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert_eq!(
            enriched_spans[0].parent_span_id.as_deref(),
            Some("00f067aa0ba902b7")
        );
        assert_eq!(enriched_spans[0].node_id, "node-a");

        assert_eq!(
            enriched_spans[1].trace_id,
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert_eq!(
            enriched_spans[1].parent_span_id.as_deref(),
            Some("1111111111111111")
        );
        assert_eq!(enriched_spans[1].node_id, "node-a");

        let root_attrs: serde_json::Value =
            serde_json::from_str(&enriched_spans[0].attributes_json).expect("valid span attrs");
        assert_eq!(
            root_attrs["execution_context"].as_str(),
            Some("ci_stage_child")
        );
        assert_eq!(root_attrs["parent_job_id"].as_str(), Some("job-parent-92"));
        assert_eq!(root_attrs["parent_stage_id"].as_str(), Some("test-check"));
        assert_eq!(root_attrs["parent_task_id"].as_str(), Some("test-task"));
        assert_eq!(
            root_attrs["parent_repo_name"].as_str(),
            Some("LMA1980/mu-ci-worker")
        );
        assert_eq!(
            root_attrs["parent_commit_sha"].as_str(),
            Some("1111222233334444")
        );
        assert_eq!(
            root_attrs["parent_trace_id"].as_str(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736")
        );
        assert_eq!(
            root_attrs["parent_stage_span_id"].as_str(),
            Some("00f067aa0ba902b7")
        );
        assert_eq!(root_attrs["fixture_node_id"].as_str(), Some("test-node-m3"));
        assert_eq!(root_attrs["fixture_job_id"].as_str(), Some("j1"));
        assert_eq!(root_attrs["fixture_stage_id"].as_str(), Some("s1"));
        assert_eq!(
            root_attrs["fixture_repo_name"].as_str(),
            Some("owner/test-repo")
        );

        let nested_attrs: serde_json::Value =
            serde_json::from_str(&enriched_spans[1].attributes_json).expect("valid nested attrs");
        assert!(
            nested_attrs.get("fixture_node_id").is_none(),
            "matching host node_id should not emit fixture_node_id"
        );

        // Log enrichment
        let child_log = OtelLogEntry {
            timestamp_unix_nano: 1_700_000_000_020_000_000,
            trace_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            span_id: "1111111111111111".to_string(),
            severity_number: 9,
            severity_text: "INFO".to_string(),
            service_name: "mu-ci-worker".to_string(),
            node_id: "worker-n100-test".to_string(),
            body: "fixture log output".to_string(),
            attributes_json: serde_json::json!({
                "stream": "stderr",
                "line_no": 1,
                "repo_name": "owner/test-repo"
            })
            .to_string(),
            job_id: Some("j1".to_string()),
            stage_id: Some("s1".to_string()),
        };
        let enriched_logs = parent.enrich_logs(&[child_log]);
        assert_eq!(enriched_logs.len(), 1);
        assert_eq!(
            enriched_logs[0].trace_id,
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert_eq!(enriched_logs[0].span_id, "1111111111111111");
        assert_eq!(enriched_logs[0].node_id, "node-a");
        assert_eq!(enriched_logs[0].job_id.as_deref(), Some("job-parent-92"));
        assert_eq!(enriched_logs[0].stage_id.as_deref(), Some("test-check"));
        let log_attrs: serde_json::Value =
            serde_json::from_str(&enriched_logs[0].attributes_json).expect("valid log attrs");
        assert_eq!(
            log_attrs["execution_context"].as_str(),
            Some("ci_stage_child")
        );
        assert_eq!(
            log_attrs["fixture_node_id"].as_str(),
            Some("worker-n100-test")
        );
        assert_eq!(log_attrs["fixture_job_id"].as_str(), Some("j1"));
        assert_eq!(log_attrs["fixture_stage_id"].as_str(), Some("s1"));
        assert_eq!(
            log_attrs["fixture_repo_name"].as_str(),
            Some("owner/test-repo")
        );
        assert_eq!(log_attrs["parent_job_id"].as_str(), Some("job-parent-92"));
        assert_eq!(log_attrs["parent_stage_id"].as_str(), Some("test-check"));

        // Test & Benchmark batch attribution
        let test_entry = TestCaseRunEntry {
            job_id: "j1".to_string(),
            repo_key: "owner/test-repo".to_string(),
            branch_key: "main".to_string(),
            commit_sha: "fixture-sha".to_string(),
            crate_name: "test-repo".to_string(),
            test_binary: "cargo-test".to_string(),
            test_name: "tests::simulated_failure".to_string(),
            status: "failed".to_string(),
            duration_ms: 12.0,
            failure_summary: Some("simulated".to_string()),
            timestamp_unix_nano: 1_700_000_000_000_000_000,
            node_id: "test-worker".to_string(),
            arch: "riscv64".to_string(),
        };
        let enriched_tests = parent.enrich_test_runs(&[test_entry]);
        assert_eq!(enriched_tests[0].job_id, "job-parent-92");
        assert_eq!(enriched_tests[0].repo_key, "lma1980/mu-ci-worker");
        assert_eq!(enriched_tests[0].commit_sha, "1111222233334444");
        assert_eq!(enriched_tests[0].node_id, "node-a");

        let bench_entry = BenchmarkRunEntry {
            job_id: "j1".to_string(),
            repo_key: "owner/test-repo".to_string(),
            branch_key: "main".to_string(),
            commit_sha: "fixture-sha".to_string(),
            crate_name: "test-repo".to_string(),
            bench_name: "bench_fixture".to_string(),
            ns_per_iter: 100.0,
            std_dev_ns: 2.0,
            mad_ns: 2.0,
            p50_ns: 100.0,
            p95_ns: 102.0,
            p99_ns: 104.0,
            throughput_value: None,
            throughput_unit: None,
            arch: "riscv64".to_string(),
            cpu_cluster: "X100".to_string(),
            vlen_bits: 256,
            timestamp_unix_nano: 1_700_000_000_000_000_000,
            node_id: "bench-node-worker".to_string(),
        };
        let enriched_benches = parent.enrich_benchmark_runs(&[bench_entry]);
        assert_eq!(enriched_benches[0].job_id, "job-parent-92");
        assert_eq!(enriched_benches[0].repo_key, "lma1980/mu-ci-worker");
        assert_eq!(enriched_benches[0].commit_sha, "1111222233334444");
        assert_eq!(enriched_benches[0].node_id, "node-a");
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_telemetry_emitter_from_env_vs_new_mock_collector_integration() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("local addr").to_string();

        let server_handle = tokio::spawn(async move {
            let mut batches = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut received = Vec::new();
                while let Ok((hdr, payload)) = read_frame(&mut stream).await {
                    received.push((hdr, payload));
                }
                batches.push(received);
            }
            batches
        });

        let raw_span = OtelSpanEntry {
            trace_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            span_id: "3333333333333333".to_string(),
            parent_span_id: None,
            service_name: "mu-ci-worker".to_string(),
            node_id: "test-worker".to_string(),
            span_name: "ci.stage.s1".to_string(),
            span_kind: "INTERNAL".to_string(),
            start_time_unix_nano: 1_700_000_000_000_000_000,
            end_time_unix_nano: 1_700_000_000_050_000_000,
            duration_ns: 50_000_000,
            status_code: "OK".to_string(),
            status_message: None,
            attributes_json: serde_json::json!({
                "job_id": "j1",
                "stage_id": "s1",
                "repo_name": "owner/test-repo"
            })
            .to_string(),
        };
        let raw_log = OtelLogEntry {
            timestamp_unix_nano: 1_700_000_000_010_000_000,
            trace_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            span_id: "3333333333333333".to_string(),
            severity_number: 9,
            severity_text: "INFO".to_string(),
            service_name: "mu-ci-worker".to_string(),
            node_id: "test-worker".to_string(),
            body: "child stage log".to_string(),
            attributes_json: serde_json::json!({"stream": "stdout", "line_no": 1}).to_string(),
            job_id: Some("j1".to_string()),
            stage_id: Some("s1".to_string()),
        };
        let raw_test = TestCaseRunEntry {
            job_id: "j1".to_string(),
            repo_key: "owner/test-repo".to_string(),
            branch_key: "main".to_string(),
            commit_sha: "fixture-sha".to_string(),
            crate_name: "test-repo".to_string(),
            test_binary: "cargo-test".to_string(),
            test_name: "test_child".to_string(),
            status: "ok".to_string(),
            duration_ms: 1.0,
            failure_summary: None,
            timestamp_unix_nano: 1_700_000_000_000_000_000,
            node_id: "test-worker".to_string(),
            arch: "x86_64".to_string(),
        };
        let raw_bench = BenchmarkRunEntry {
            job_id: "j1".to_string(),
            repo_key: "owner/test-repo".to_string(),
            branch_key: "main".to_string(),
            commit_sha: "fixture-sha".to_string(),
            crate_name: "test-repo".to_string(),
            bench_name: "bench_child".to_string(),
            ns_per_iter: 25.0,
            std_dev_ns: 1.0,
            mad_ns: 1.0,
            p50_ns: 25.0,
            p95_ns: 26.0,
            p99_ns: 27.0,
            throughput_value: None,
            throughput_unit: None,
            arch: "x86_64".to_string(),
            cpu_cluster: "generic".to_string(),
            vlen_bits: 0,
            timestamp_unix_nano: 1_700_000_000_000_000_000,
            node_id: "bench-node-worker".to_string(),
        };

        let (env_emitter, direct_emitter) = {
            let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
            let _guard = ScopedEnvGuard::set(&[
                ("MUOBSERVE_COLLECTOR_ADDR", Some(&addr)),
                ("ACTION_RUNNER", Some("true")),
                ("ACTION_RUNNER_NODE_ID", Some("worker-riscv64")),
                ("JOB_ID", Some("job-ci-92")),
                ("STAGE_ID", Some("test-check")),
                ("TASK_ID", Some("test-task")),
                (
                    "TRACEPARENT",
                    Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
                ),
                ("GITHUB_REPOSITORY", Some("LMA1980/mu-ci-worker")),
                ("GITHUB_SHA", Some("feedface12345678")),
            ]);
            (TelemetryEmitter::from_env(), TelemetryEmitter::new(&addr))
        };

        assert!(env_emitter.parent_context().is_some());
        assert!(direct_emitter.parent_context().is_none());

        // 1. TelemetryEmitter::from_env() enriches all 4 batch types
        let sent_env = env_emitter
            .emit_stage_bundle(
                std::slice::from_ref(&raw_span),
                std::slice::from_ref(&raw_log),
                std::slice::from_ref(&raw_test),
                std::slice::from_ref(&raw_bench),
            )
            .await
            .expect("emit env bundle");
        assert_eq!(sent_env, 4);

        // 2. TelemetryEmitter::new(addr) preserves raw standalone behavior even under same env
        let sent_direct = direct_emitter
            .emit_stage_bundle(
                std::slice::from_ref(&raw_span),
                std::slice::from_ref(&raw_log),
                std::slice::from_ref(&raw_test),
                std::slice::from_ref(&raw_bench),
            )
            .await
            .expect("emit direct bundle");
        assert_eq!(sent_direct, 4);

        let batches = server_handle.await.expect("join mock collector");
        assert_eq!(batches.len(), 2);

        // Validate enriched batch (from_env)
        let env_spans = decode_span_batch(&batches[0][0].1).expect("decode env spans");
        assert_eq!(env_spans[0].trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(
            env_spans[0].parent_span_id.as_deref(),
            Some("00f067aa0ba902b7")
        );
        assert_eq!(env_spans[0].node_id, "worker-riscv64");
        let env_span_attrs: serde_json::Value =
            serde_json::from_str(&env_spans[0].attributes_json).unwrap();
        assert_eq!(
            env_span_attrs["execution_context"].as_str(),
            Some("ci_stage_child")
        );
        assert_eq!(
            env_span_attrs["fixture_node_id"].as_str(),
            Some("test-worker")
        );
        assert_eq!(
            env_span_attrs["fixture_repo_name"].as_str(),
            Some("owner/test-repo")
        );

        let env_logs = decode_log_batch(&batches[0][1].1).expect("decode env logs");
        assert_eq!(env_logs[0].node_id, "worker-riscv64");
        assert_eq!(env_logs[0].job_id.as_deref(), Some("job-ci-92"));
        assert_eq!(env_logs[0].stage_id.as_deref(), Some("test-check"));

        let env_tests = decode_test_run_batch(&batches[0][2].1).expect("decode env tests");
        assert_eq!(env_tests[0].job_id, "job-ci-92");
        assert_eq!(env_tests[0].repo_key, "lma1980/mu-ci-worker");
        assert_eq!(env_tests[0].commit_sha, "feedface12345678");
        assert_eq!(env_tests[0].node_id, "worker-riscv64");

        let env_benches = decode_benchmark_run_batch(&batches[0][3].1).expect("decode env benches");
        assert_eq!(env_benches[0].job_id, "job-ci-92");
        assert_eq!(env_benches[0].repo_key, "lma1980/mu-ci-worker");
        assert_eq!(env_benches[0].commit_sha, "feedface12345678");
        assert_eq!(env_benches[0].node_id, "worker-riscv64");

        // Validate standalone batch (new)
        let direct_spans = decode_span_batch(&batches[1][0].1).expect("decode direct spans");
        assert_eq!(direct_spans, vec![raw_span]);
        let direct_logs = decode_log_batch(&batches[1][1].1).expect("decode direct logs");
        assert_eq!(direct_logs, vec![raw_log]);
        let direct_tests = decode_test_run_batch(&batches[1][2].1).expect("decode direct tests");
        assert_eq!(direct_tests, vec![raw_test]);
        let direct_benches =
            decode_benchmark_run_batch(&batches[1][3].1).expect("decode direct benches");
        assert_eq!(direct_benches, vec![raw_bench]);
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_telemetry_emitter_https_mtls_and_local_http_preserved() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        use rustls::server::WebPkiClientVerifier;
        use rustls_pki_types::{CertificateDer, PrivateKeyDer};
        use tokio_rustls::TlsAcceptor;

        let dir = tempfile::tempdir().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

        let srv_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let srv_cert = CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .signed_by(&srv_key, &ca_issuer)
            .unwrap();

        let cli_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cli_cert = CertificateParams::new(vec!["worker-1.example.internal".to_string()])
            .unwrap()
            .signed_by(&cli_key, &ca_issuer)
            .unwrap();

        let ca_path = dir.path().join("ca.crt");
        let cert_path = dir.path().join("client.crt");
        let key_path = dir.path().join("client.key");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        std::fs::write(&cert_path, cli_cert.pem()).unwrap();
        std::fs::write(&key_path, cli_key.serialize_pem()).unwrap();

        let mut root_store = rustls::RootCertStore::empty();
        root_store
            .add(CertificateDer::from(ca_cert.der().to_vec()))
            .unwrap();
        let verifier = WebPkiClientVerifier::builder(Arc::new(root_store))
            .build()
            .unwrap();
        let srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(srv_cert.der().to_vec())],
            PrivateKeyDer::try_from(srv_key.serialize_der()).unwrap(),
        )
        .unwrap();

        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_port = listener.local_addr().unwrap().port();

        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let (hdr, payload) = read_frame(&mut tls).await.unwrap();
            (hdr.msg_type, payload.len())
        });

        let emitter = TelemetryEmitter::new(format!("https://localhost:{tls_port}"))
            .with_timeout(Duration::from_secs(3))
            .with_tls(Some(ca_path), Some(cert_path), Some(key_path));

        let span = OtelSpanEntry {
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".into(),
            span_id: "00f067aa0ba902b7".into(),
            parent_span_id: None,
            service_name: "mu-ci-worker".into(),
            node_id: "worker-test".into(),
            span_name: "stage.mtls".into(),
            span_kind: "INTERNAL".into(),
            start_time_unix_nano: 1,
            end_time_unix_nano: 2,
            duration_ns: 1,
            status_code: "OK".into(),
            status_message: None,
            attributes_json: "{}".into(),
        };
        let sent = emitter
            .emit_spans(std::slice::from_ref(&span))
            .await
            .unwrap();
        assert_eq!(sent, 1);
        let (msg_type, len) = srv_task.await.unwrap();
        assert_eq!(msg_type, MSG_TYPE_ARROW_OTEL_SPANS);
        assert!(len > 0);

        // Plaintext http://127.0.0.1:<port> transport remains preserved
        let plain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plain_addr = plain_listener.local_addr().unwrap();
        let plain_task = tokio::spawn(async move {
            let (mut tcp, _) = plain_listener.accept().await.unwrap();
            let (hdr, _) = read_frame(&mut tcp).await.unwrap();
            hdr.msg_type
        });
        let plain_emitter = TelemetryEmitter::new(format!("http://{plain_addr}"))
            .with_timeout(Duration::from_secs(2));
        assert_eq!(plain_emitter.emit_spans(&[span]).await.unwrap(), 1);
        assert_eq!(plain_task.await.unwrap(), MSG_TYPE_ARROW_OTEL_SPANS);
    }
}
