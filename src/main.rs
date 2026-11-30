pub mod concurrency;
pub mod config;
pub mod sandbox;
pub mod stage_runner;
pub mod telemetry_emitter;
pub mod worker;

use std::path::{Path, PathBuf};

use config::WorkerConfig;
use mu_ci_isolation::{apply_daemon_self_sandbox, DaemonSandboxSpec};
use tracing::{error, info};
use worker::WorkerAgent;

const DEFAULT_DAEMON_MEMLOCK_KB: u64 = 65_536;

fn push_unique_abs_path(paths: &mut Vec<PathBuf>, candidate: PathBuf) {
    if candidate.is_absolute() && !paths.iter().any(|p| p == &candidate) {
        paths.push(candidate);
    }
}

fn push_state_subdirs(
    read_paths: &mut Vec<PathBuf>,
    write_paths: &mut Vec<PathBuf>,
    exec_paths: &mut Vec<PathBuf>,
    state_root: &Path,
) {
    push_unique_abs_path(read_paths, state_root.to_path_buf());
    for sub in [".cargo", ".rustup", ".local", ".cache"] {
        push_unique_abs_path(read_paths, state_root.join(sub));
    }
    for sub in [".cargo", ".cache"] {
        push_unique_abs_path(write_paths, state_root.join(sub));
    }
    push_unique_abs_path(exec_paths, state_root.join(".cargo/bin"));
    push_unique_abs_path(exec_paths, state_root.join(".rustup"));
    push_unique_abs_path(exec_paths, state_root.join(".local/bin"));
}

/// Build the startup [`DaemonSandboxSpec`] for `mu-ci-worker`.
pub fn build_worker_daemon_sandbox_spec(
    config: &WorkerConfig,
    enforce_landlock: bool,
) -> DaemonSandboxSpec {
    let memlock_limit_kb = match sandbox::current_hard_memlock_kb() {
        Some(hard_kb) => DEFAULT_DAEMON_MEMLOCK_KB.min(hard_kb).max(1),
        None => DEFAULT_DAEMON_MEMLOCK_KB,
    };

    let mut read_paths = [
        "/usr", "/bin", "/lib", "/lib64", "/etc", "/opt", "/proc", "/sys", "/dev", "/run", "/tmp",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect::<Vec<_>>();
    push_unique_abs_path(&mut read_paths, std::env::temp_dir());
    push_unique_abs_path(&mut read_paths, config.workspace_dir.clone());

    let mut write_paths = vec![
        PathBuf::from("/tmp"),
        PathBuf::from("/sys/fs/cgroup"),
        PathBuf::from("/proc/set_ai_thread"),
        PathBuf::from("/dev/null"),
    ];
    push_unique_abs_path(&mut write_paths, std::env::temp_dir());
    push_unique_abs_path(&mut write_paths, config.workspace_dir.clone());

    let mut exec_paths = vec![
        PathBuf::from("/usr/bin"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/bin"),
        PathBuf::from("/opt"),
        PathBuf::from("/lib"),
        PathBuf::from("/lib64"),
        PathBuf::from("/usr/lib"),
        PathBuf::from("/usr/lib64"),
        PathBuf::from("/usr/libexec"),
    ];
    push_unique_abs_path(&mut exec_paths, config.workspace_dir.clone());

    for root in ["/var/lib/mu-ci-worker", "/var/lib/action-runner"] {
        push_state_subdirs(
            &mut read_paths,
            &mut write_paths,
            &mut exec_paths,
            Path::new(root),
        );
    }
    if config.workspace_dir.file_name().and_then(|n| n.to_str()) == Some("workspace") {
        if let Some(parent) = config.workspace_dir.parent() {
            push_state_subdirs(&mut read_paths, &mut write_paths, &mut exec_paths, parent);
        }
    }

    for p in [
        &config.tls_ca_path,
        &config.tls_cert_path,
        &config.tls_key_path,
    ]
    .into_iter()
    .flatten()
    {
        if let Some(parent) = p.parent() {
            push_unique_abs_path(&mut read_paths, parent.to_path_buf());
        }
    }

    for env_key in ["HOME", "CARGO_HOME", "RUSTUP_HOME"] {
        if let Ok(val) = std::env::var(env_key) {
            let p = PathBuf::from(val.trim());
            if p.is_absolute() {
                push_unique_abs_path(&mut read_paths, p.clone());
                if env_key == "HOME" {
                    push_state_subdirs(&mut read_paths, &mut write_paths, &mut exec_paths, &p);
                } else if env_key == "CARGO_HOME" {
                    push_unique_abs_path(&mut write_paths, p.clone());
                    push_unique_abs_path(&mut exec_paths, p.join("bin"));
                } else {
                    push_unique_abs_path(&mut exec_paths, p);
                }
            }
        }
    }

    let require_selinux = std::env::var("MU_CI_WORKER_REQUIRE_SELINUX")
        .ok()
        .map(|v| v.trim().eq_ignore_ascii_case("true") || v.trim() == "1")
        .unwrap_or(false);
    let require_apparmor = std::env::var("MU_CI_WORKER_REQUIRE_APPARMOR")
        .ok()
        .map(|v| v.trim().eq_ignore_ascii_case("true") || v.trim() == "1")
        .unwrap_or(false);

    DaemonSandboxSpec {
        service_name: "mu-ci-worker".to_string(),
        memlock_limit_kb,
        enforce_landlock,
        set_no_new_privs: true,
        require_selinux,
        require_apparmor,
        read_paths,
        write_paths,
        exec_paths,
        bind_tcp_ports: Vec::new(),
        connect_tcp_ports: Vec::new(),
        scope_abstract_unix: false,
        scope_signal: false,
    }
}

fn enforce_landlock_from_env() -> bool {
    std::env::var("MU_CI_WORKER_ENFORCE_LANDLOCK")
        .or_else(|_| std::env::var("ACTION_RUNNER_ENFORCE_LANDLOCK"))
        .ok()
        .map(|v| {
            let t = v.trim();
            t.eq_ignore_ascii_case("true") || t == "1"
        })
        .unwrap_or(cfg!(target_os = "linux"))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "mu_ci_worker=info,action_runner=info".into()),
        )
        .init();

    let config = WorkerConfig::load();
    let enforce_landlock = enforce_landlock_from_env();
    let sandbox_spec = build_worker_daemon_sandbox_spec(&config, enforce_landlock);
    let sandbox_report = match apply_daemon_self_sandbox(&sandbox_spec) {
        Ok(report) => report,
        Err(err) => {
            error!(error = %err, "Failed to apply mu-ci-worker daemon startup self-sandbox; aborting fail-closed");
            return Err(err.into());
        }
    };
    info!(
        service = %sandbox_report.service_name,
        memlock_bytes = sandbox_report.memlock_bytes,
        no_new_privs = sandbox_report.no_new_privs,
        landlock_enforced = sandbox_report.landlock.as_ref().map(|l| l.enforced),
        landlock_status = ?sandbox_report.landlock.as_ref().map(|l| l.status.as_str()),
        landlock_abi = ?sandbox_report.landlock.as_ref().and_then(|l| l.effective_abi),
        selinux_enforcing = sandbox_report.mac_posture.selinux_enforcing,
        apparmor_active = sandbox_report.mac_posture.apparmor_active,
        "Applied mu-ci-worker daemon startup self-sandbox"
    );

    let agent = WorkerAgent::new(config);
    agent.run_forever().await;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_worker_daemon_sandbox_spec_defaults_and_bounds() {
        let cfg = WorkerConfig {
            workspace_dir: PathBuf::from("/var/lib/mu-ci-worker/workspace"),
            ..WorkerConfig::default()
        };
        let spec = build_worker_daemon_sandbox_spec(&cfg, true);
        assert_eq!(spec.service_name, "mu-ci-worker");
        assert!(spec.set_no_new_privs);
        assert!(spec.enforce_landlock);
        assert!(spec.memlock_limit_kb > 0 && spec.memlock_limit_kb <= DEFAULT_DAEMON_MEMLOCK_KB);
        assert!(spec
            .write_paths
            .contains(&PathBuf::from("/var/lib/mu-ci-worker/workspace")));
        assert!(spec.write_paths.contains(&PathBuf::from("/sys/fs/cgroup")));
        assert!(spec
            .exec_paths
            .contains(&PathBuf::from("/var/lib/mu-ci-worker/workspace")));
        assert!(spec.exec_paths.contains(&PathBuf::from("/usr/lib")));
        assert!(
            !spec
                .write_paths
                .iter()
                .any(|p| p.components().any(|c| c.as_os_str() == ".ssh")),
            "Daemon write_paths must never grant write access to .ssh"
        );
    }
}
