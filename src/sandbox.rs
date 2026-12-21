//! Worker sandbox integration with `MuIsolation`.
//!
//! Sub-tasks #20 & #21: 3-layer privilege attenuation, Landlock LSM/namespaces plan building,
//! bounded `RLIMIT_MEMLOCK` ceiling, conditional SpacemiT K3 `/proc/set_ai_thread` registration,
//! and fail-closed `SecurityGrantDenied` exit handling.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use mu_ci_ipc::{
    NetworkEgressMode as IpcNetworkEgressMode, SandboxBackendKind as IpcBackendKind,
    SandboxConstraintSpec, SecurityGrantDenied, StageDispatchTask,
};
use mu_ci_isolation::prelude::*;
use mu_ci_isolation::{
    normalize_clean_path, resolve_canonical_or_ancestor, DesiredProfileConfig, DesiredSecurityFile,
    EffectiveSandboxPolicy, HostCeilingConfig, IsolationBackend, IsolationError, KernelSandbox,
    NetworkEgressMode as MuNetworkEgressMode, SandboxBackendKind as MuBackendKind,
    SandboxExecutionPlan, TaskSandboxConfig, MAX_K3_MEMLOCK_KB,
};
use tracing::error;

const LEGACY_STATE_ROOT: &str = "/var/lib/action-runner";
const CANONICAL_STATE_ROOT: &str = "/var/lib/mu-ci-worker";

/// Name of the workspace-local private temporary directory (`0700`) provisioned inside `stage_dir`
/// so build scripts and proc-macros do not require execute permissions on host `/tmp`.
pub const SANDBOX_TMP_DIR_NAME: &str = ".sandbox_tmp";

/// Provision `<stage_dir>/.sandbox_tmp` with strict owner-only `0700` permissions on Unix.
pub fn provision_sandbox_tmp(stage_dir: &Path) -> Result<PathBuf, std::io::Error> {
    let dir = stage_dir.join(SANDBOX_TMP_DIR_NAME);
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

const RUNTIME_READ_PATHS: &[&str] = &[
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/include",
    "/etc/ld.so.cache",
    "/etc/alternatives",
    "/etc/gitconfig",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/passwd",
    "/etc/group",
    "/dev",
    "/proc",
    "/sys/devices/system/cpu",
];

// Dynamically-linked Linux ELF binaries require AccessFs::Execute on the dynamic linker (`ld-linux*.so*`)
// and shared library / compiler helper directories (`/usr/libexec` for gcc `collect2`/`cc1`) under Landlock.
const RUNTIME_LOADER_EXEC_PATHS: &[&str] =
    &["/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/libexec"];

/// Returns the calling process's current hard `RLIMIT_MEMLOCK` ceiling in KiB on Linux, if bounded.
#[must_use]
pub fn current_hard_memlock_kb() -> Option<u64> {
    #[cfg(all(target_os = "linux", not(miri)))]
    {
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `getrlimit` writes to a valid stack-allocated `libc::rlimit`.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut rlim) };
        if rc == 0 && rlim.rlim_max != libc::RLIM_INFINITY && rlim.rlim_max > 0 {
            #[allow(clippy::unnecessary_cast)]
            let max_bytes = rlim.rlim_max as u64;
            return Some((max_bytes / 1024).max(1));
        }
        None
    }
    #[cfg(not(all(target_os = "linux", not(miri))))]
    {
        None
    }
}

/// Construct a safe default operator host ceiling ONLY for tests or explicit `MU_CI_WORKER_ALLOW_DEFAULT_CEILING=true` overrides.
pub fn default_host_ceiling(node_id: &str, arch: &str) -> HostCeilingConfig {
    let mut allowed_write_prefixes = vec![
        PathBuf::from("/tmp"),
        PathBuf::from(CANONICAL_STATE_ROOT),
        PathBuf::from(LEGACY_STATE_ROOT),
        std::env::temp_dir(),
    ];
    let mut allowed_exec_prefixes = vec![
        PathBuf::from("/bin"),
        PathBuf::from("/usr/bin"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/opt"),
        PathBuf::from("/lib"),
        PathBuf::from("/lib64"),
        PathBuf::from("/usr/lib"),
        PathBuf::from("/usr/lib64"),
        PathBuf::from("/usr/libexec"),
        PathBuf::from(CANONICAL_STATE_ROOT),
        PathBuf::from(LEGACY_STATE_ROOT),
        std::env::temp_dir(),
    ];
    if let Ok(home) = std::env::var("HOME") {
        let home_path = PathBuf::from(home.trim());
        if home_path.is_absolute() {
            push_unique_clean(&mut allowed_write_prefixes, home_path.join(".cargo"));
            push_unique_clean(&mut allowed_write_prefixes, home_path.join(".cache"));
            push_unique_clean(&mut allowed_exec_prefixes, home_path.join(".cargo"));
            push_unique_clean(&mut allowed_exec_prefixes, home_path.join(".rustup"));
            push_unique_clean(&mut allowed_exec_prefixes, home_path.join(".local"));
        }
    }
    if let Ok(cargo_home) = std::env::var("CARGO_HOME") {
        let p = PathBuf::from(cargo_home.trim());
        if p.is_absolute() {
            push_unique_clean(&mut allowed_write_prefixes, p.clone());
            push_unique_clean(&mut allowed_exec_prefixes, p);
        }
    }
    if let Ok(rustup_home) = std::env::var("RUSTUP_HOME") {
        let p = PathBuf::from(rustup_home.trim());
        if p.is_absolute() {
            push_unique_clean(&mut allowed_exec_prefixes, p);
        }
    }

    HostCeilingConfig {
        node_id: node_id.to_string(),
        arch: arch.to_string(),
        allowed_backends: vec![MuBackendKind::Kernel, MuBackendKind::Hypervisor],
        allowed_read_prefixes: vec![PathBuf::from("/")],
        allowed_write_prefixes,
        allowed_exec_prefixes,
        allowed_egress_cidrs: vec!["0.0.0.0/0".to_string()],
        max_memlock_kb: MAX_K3_MEMLOCK_KB,
        max_cpu_cores: 16,
        max_memory_mb: 32768,
        max_pids: 32768,
        allow_spacemit_ai_thread: true,
        allowed_selinux_contexts: Vec::new(),
        require_selinux: false,
        require_apparmor: false,
        allowed_bind_tcp_ports: Vec::new(),
        allowed_connect_tcp_ports: Vec::new(),
    }
}

/// Construct a default repository desired security profile from host ceiling when `.actionrunner/security.yml` is absent.
/// OS hard `RLIMIT_MEMLOCK` clamping happens monotonically after `resolve_effective_policy`.
pub fn default_security_file_from_ceiling(ceiling: &HostCeilingConfig) -> DesiredSecurityFile {
    let memlock_kb = ceiling.max_memlock_kb.min(MAX_K3_MEMLOCK_KB).min(65_536);

    let mut profiles = BTreeMap::new();
    profiles.insert(
        "default".to_string(),
        DesiredProfileConfig {
            backend: ceiling
                .allowed_backends
                .first()
                .copied()
                .unwrap_or(MuBackendKind::Kernel),
            read_paths: ceiling.allowed_read_prefixes.clone(),
            write_paths: ceiling.allowed_write_prefixes.clone(),
            exec_paths: ceiling.allowed_exec_prefixes.clone(),
            network_egress_cidrs: ceiling.allowed_egress_cidrs.clone(),
            memlock_limit_kb: memlock_kb.max(1),
            max_pids: ceiling.max_pids,
            max_memory_mb: Some(ceiling.max_memory_mb),
            cpu_affinity_mask: None,
            require_set_ai_thread: false,
            bind_tcp_ports: Vec::new(),
            connect_tcp_ports: Vec::new(),
            selinux_exec_context: None,
        },
    );
    DesiredSecurityFile {
        default_profile: "default".to_string(),
        profiles,
    }
}

fn is_ssh_path(path: &Path) -> bool {
    path.components().any(|c| c.as_os_str() == ".ssh")
}

fn path_matches_prefixes(path: &Path, prefixes: &[PathBuf]) -> bool {
    let Some(clean) = normalize_clean_path(path) else {
        return false;
    };
    let resolved = resolve_canonical_or_ancestor(&clean).unwrap_or(clean);
    prefixes.iter().any(|prefix| {
        let Some(clean_p) = normalize_clean_path(prefix) else {
            return false;
        };
        let resolved_p = resolve_canonical_or_ancestor(&clean_p).unwrap_or(clean_p);
        resolved.starts_with(&resolved_p)
    })
}

fn active_state_root(workspace_dir: Option<&Path>, stage_dir: &Path) -> Option<PathBuf> {
    if let Some(ws) = workspace_dir {
        if ws.file_name().and_then(|n| n.to_str()) == Some("workspace") {
            if let Some(parent) = ws.parent() {
                if parent.is_absolute() {
                    return Some(parent.to_path_buf());
                }
            }
        }
        if ws.is_absolute() {
            return Some(ws.to_path_buf());
        }
    }
    if stage_dir.starts_with(CANONICAL_STATE_ROOT) {
        return Some(PathBuf::from(CANONICAL_STATE_ROOT));
    }
    if stage_dir.starts_with(LEGACY_STATE_ROOT) {
        return Some(PathBuf::from(LEGACY_STATE_ROOT));
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_absolute() {
                return Some(p);
            }
        }
    }
    None
}

fn translate_state_path(
    path: &Path,
    active_state: Option<&Path>,
    allowed_prefixes: &[PathBuf],
) -> PathBuf {
    if let Some(state) = active_state {
        for known_root in [LEGACY_STATE_ROOT, CANONICAL_STATE_ROOT] {
            if let Ok(rel) = path.strip_prefix(known_root) {
                if Path::new(known_root) != state {
                    let preferred = state.join(rel);
                    if path_matches_prefixes(&preferred, allowed_prefixes) {
                        return preferred;
                    }
                }
            }
        }
    }

    if path_matches_prefixes(path, allowed_prefixes) {
        return path.to_path_buf();
    }

    let mut candidates = Vec::new();
    for known_root in [LEGACY_STATE_ROOT, CANONICAL_STATE_ROOT] {
        if let Ok(rel) = path.strip_prefix(known_root) {
            if let Some(state) = active_state {
                candidates.push(state.join(rel));
            }
            let alt = if known_root == LEGACY_STATE_ROOT {
                Path::new(CANONICAL_STATE_ROOT)
            } else {
                Path::new(LEGACY_STATE_ROOT)
            };
            candidates.push(alt.join(rel));
        }
    }

    for cand in candidates {
        if path_matches_prefixes(&cand, allowed_prefixes) {
            return cand;
        }
    }
    path.to_path_buf()
}

fn resolve_relative_stage_path(raw: &str, stage_dir: &Path) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        Some(p.to_path_buf())
    } else {
        if p.components().any(|c| matches!(c, Component::ParentDir)) {
            return None;
        }
        normalize_clean_path(&stage_dir.join(p))
    }
}

fn resolve_exec_spec_entry(raw: &str, stage_dir: &Path) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('/') {
        return Some(PathBuf::from(trimmed));
    }
    if trimmed.contains('/') {
        return resolve_relative_stage_path(trimmed, stage_dir);
    }
    // Bare binary name (e.g. "cargo", "git"): resolve on PATH if present.
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(trimmed);
        if candidate.is_file() {
            return normalize_clean_path(&candidate).or(Some(candidate));
        }
    }
    None
}

fn is_broad_state_root(path: &Path, active_state: Option<&Path>) -> bool {
    let clean = normalize_clean_path(path).unwrap_or_else(|| path.to_path_buf());
    if clean == Path::new(LEGACY_STATE_ROOT) || clean == Path::new(CANONICAL_STATE_ROOT) {
        return true;
    }
    if let Some(state) = active_state {
        if let Some(clean_state) = normalize_clean_path(state) {
            if clean == clean_state {
                return true;
            }
        }
    }
    false
}

fn push_unique_clean(vec: &mut Vec<PathBuf>, path: PathBuf) {
    let clean = normalize_clean_path(&path).unwrap_or(path);
    if !vec.iter().any(|existing| existing == &clean) {
        vec.push(clean);
    }
}

/// Convert an IPC wire `SandboxConstraintSpec` to a `MuIsolation` `TaskSandboxConfig`.
pub fn constraint_spec_to_task_config(spec: &SandboxConstraintSpec) -> TaskSandboxConfig {
    let backend = match spec.backend {
        IpcBackendKind::Kernel => Some(MuBackendKind::Kernel),
        IpcBackendKind::Hypervisor => Some(MuBackendKind::Hypervisor),
    };

    let network_mode = match &spec.network_mode {
        IpcNetworkEgressMode::Offline => MuNetworkEgressMode::Offline,
        IpcNetworkEgressMode::RestrictedCidrs(cidrs) => {
            MuNetworkEgressMode::RestrictedCidrs(cidrs.clone())
        }
    };

    TaskSandboxConfig {
        backend,
        read_paths: spec.read_paths.iter().map(PathBuf::from).collect(),
        write_paths: spec.write_paths.iter().map(PathBuf::from).collect(),
        exec_paths: spec.exec_paths.iter().map(PathBuf::from).collect(),
        network_mode,
        memlock_limit_kb: if spec.memlock_limit_kb > 0 {
            Some(spec.memlock_limit_kb)
        } else {
            None
        },
        max_pids: if spec.max_pids > 0 {
            Some(spec.max_pids)
        } else {
            None
        },
        max_memory_mb: None,
        cpu_affinity_mask: None,
        require_set_ai_thread: if spec.require_set_ai_thread {
            Some(true)
        } else {
            None
        },
        deny_all_writes: false,
        bind_tcp_ports: Vec::new(),
        connect_tcp_ports: Vec::new(),
        selinux_exec_context: None,
        strict_write_paths: None,
    }
}

/// Worker sandbox runner handling policy loading, attenuation, and plan construction.
#[derive(Debug, Clone)]
pub struct WorkerSandboxRunner {
    pub node_id: String,
    pub arch: String,
    pub ceiling_path: PathBuf,
    pub proc_ai_thread_path: PathBuf,
    pub allow_default_ceiling: bool,
    pub workspace_dir: Option<PathBuf>,
}

/// Resolve the Layer 1 host ceiling path using the precedence:
/// `MU_CI_ISOLATION_CEILING_PATH` -> `MU_ISOLATION_CEILING_PATH` ->
/// `mu_ci_disk` (if present on disk) -> `mu_disk` (if present on disk) -> `mu_ci_disk`.
#[must_use]
pub fn resolve_ceiling_path_from(
    mu_ci_env: Option<&str>,
    mu_env: Option<&str>,
    mu_ci_disk: &Path,
    mu_disk: &Path,
) -> PathBuf {
    if let Some(p) = mu_ci_env.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(p);
    }
    if let Some(p) = mu_env.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(p);
    }
    if mu_ci_disk.is_file() {
        return mu_ci_disk.to_path_buf();
    }
    if mu_disk.is_file() {
        return mu_disk.to_path_buf();
    }
    mu_ci_disk.to_path_buf()
}

impl WorkerSandboxRunner {
    /// Construct a new sandbox runner with standard system paths.
    pub fn new(node_id: String, arch: String) -> Self {
        Self::new_with_env(node_id, arch, |k| std::env::var(k).ok())
    }

    /// Construct a new sandbox runner using a custom environment lookup closure.
    pub fn new_with_env<F>(node_id: String, arch: String, get_env: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let mu_ci_env = get_env("MU_CI_ISOLATION_CEILING_PATH");
        let mu_env = get_env("MU_ISOLATION_CEILING_PATH");
        let ceiling_path = resolve_ceiling_path_from(
            mu_ci_env.as_deref(),
            mu_env.as_deref(),
            Path::new("/etc/mu-ci-isolation/ceiling.yml"),
            Path::new("/etc/mu-isolation/ceiling.yml"),
        );

        let allow_default_ceiling = get_env("MU_CI_WORKER_ALLOW_DEFAULT_CEILING")
            .or_else(|| get_env("ACTION_RUNNER_ALLOW_DEFAULT_CEILING"))
            .map(|v| {
                let t = v.trim();
                t.eq_ignore_ascii_case("true") || t == "1"
            })
            .unwrap_or(false);

        Self {
            node_id,
            arch,
            ceiling_path,
            proc_ai_thread_path: PathBuf::from(mu_ci_isolation::DEFAULT_SET_AI_THREAD_PATH),
            allow_default_ceiling,
            workspace_dir: None,
        }
    }

    /// Construct a sandbox runner with custom paths for tests or edge deployment.
    pub fn with_custom_paths(
        node_id: String,
        arch: String,
        ceiling_path: PathBuf,
        proc_ai_thread_path: PathBuf,
    ) -> Self {
        Self {
            node_id,
            arch,
            ceiling_path,
            proc_ai_thread_path,
            allow_default_ceiling: false,
            workspace_dir: None,
        }
    }

    /// Explicitly permit falling back to `default_host_ceiling` when no `ceiling.yml` exists
    /// (intended for tests or explicit `MU_CI_WORKER_ALLOW_DEFAULT_CEILING=true` overrides).
    #[must_use]
    pub fn with_allow_default_ceiling(mut self, allow: bool) -> Self {
        self.allow_default_ceiling = allow;
        self
    }

    /// Attach the worker's configured workspace directory for `$HOME` / state path translation.
    #[must_use]
    pub fn with_workspace_dir(mut self, workspace_dir: PathBuf) -> Self {
        self.workspace_dir = Some(workspace_dir);
        self
    }

    /// Load the host operator ceiling from disk, failing closed unless `allow_default_ceiling` is enabled.
    pub fn load_host_ceiling(&self) -> Result<HostCeilingConfig, IsolationError> {
        if self.ceiling_path.is_file() {
            HostCeilingConfig::from_path(&self.ceiling_path)
        } else if self.allow_default_ceiling {
            Ok(default_host_ceiling(&self.node_id, &self.arch))
        } else {
            Err(IsolationError::InvalidHostCeiling {
                field: "ceiling_path".to_string(),
                reason: format!(
                    "Host ceiling file '{}' does not exist or is unreadable; failing closed (set MU_CI_WORKER_ALLOW_DEFAULT_CEILING=true only in tests/explicit override)",
                    self.ceiling_path.display()
                ),
            })
        }
    }

    /// Load the repository desired security profiles from `.muci/security.yml` (falling back to legacy `.actionrunner/security.yml`).
    pub fn load_desired_security(
        &self,
        stage_dir: &Path,
        ceiling: &HostCeilingConfig,
    ) -> Result<DesiredSecurityFile, IsolationError> {
        let muci_sec_path = stage_dir.join(".muci/security.yml");
        let legacy_sec_path = stage_dir.join(".actionrunner/security.yml");
        let sec_path = if muci_sec_path.is_file() {
            Some(muci_sec_path)
        } else if legacy_sec_path.is_file() {
            Some(legacy_sec_path)
        } else {
            None
        };
        if let Some(path) = sec_path {
            DesiredSecurityFile::from_path(&path)
        } else {
            Ok(default_security_file_from_ceiling(ceiling))
        }
    }

    /// Resolve and attenuate the 3-layer security policy:
    /// HostCeiling $\cap$ DesiredSecurityFile $\cap$ TaskConstraints.
    pub fn evaluate_policy(
        &self,
        stage_dir: &Path,
        spec: &SandboxConstraintSpec,
    ) -> Result<EffectiveSandboxPolicy, IsolationError> {
        let ceiling = self.load_host_ceiling()?;
        let desired_file = self.load_desired_security(stage_dir, &ceiling)?;
        let active_state = active_state_root(self.workspace_dir.as_deref(), stage_dir);

        let profile_name = if spec.profile_name.trim().is_empty() {
            &desired_file.default_profile
        } else {
            &spec.profile_name
        };

        let raw_profile = desired_file.profiles.get(profile_name).ok_or_else(|| {
            IsolationError::UnknownSecurityProfile {
                profile_name: profile_name.to_string(),
            }
        })?;

        let mut desired_profile = raw_profile.clone();
        desired_profile.read_paths = desired_profile
            .read_paths
            .iter()
            .map(|p| {
                translate_state_path(p, active_state.as_deref(), &ceiling.allowed_read_prefixes)
            })
            .collect();

        let mut scoped_profile_writes = Vec::new();
        for p in &desired_profile.write_paths {
            let translated =
                translate_state_path(p, active_state.as_deref(), &ceiling.allowed_write_prefixes);
            if is_ssh_path(&translated) {
                continue;
            }
            if is_broad_state_root(&translated, active_state.as_deref()) {
                push_unique_clean(&mut scoped_profile_writes, stage_dir.to_path_buf());
                if let Some(ref state) = active_state {
                    for sub in [".cargo", ".cache", "workspace/target_shared", "tmp"] {
                        let candidate = state.join(sub);
                        if path_matches_prefixes(&candidate, &ceiling.allowed_write_prefixes) {
                            push_unique_clean(&mut scoped_profile_writes, candidate);
                        }
                    }
                }
                if let Ok(td) = std::env::var("CARGO_TARGET_DIR") {
                    let p = PathBuf::from(td.trim());
                    if p.is_absolute()
                        && !is_ssh_path(&p)
                        && !is_broad_state_root(&p, active_state.as_deref())
                        && path_matches_prefixes(&p, &ceiling.allowed_write_prefixes)
                    {
                        push_unique_clean(&mut scoped_profile_writes, p);
                    }
                }
            } else {
                push_unique_clean(&mut scoped_profile_writes, translated);
            }
        }
        desired_profile.write_paths = scoped_profile_writes;

        desired_profile.exec_paths = desired_profile
            .exec_paths
            .iter()
            .map(|p| {
                translate_state_path(p, active_state.as_deref(), &ceiling.allowed_exec_prefixes)
            })
            .collect();

        let mut task_config = constraint_spec_to_task_config(spec);

        task_config.read_paths = spec
            .read_paths
            .iter()
            .filter_map(|raw| resolve_relative_stage_path(raw, stage_dir))
            .map(|p| translate_state_path(&p, active_state.as_deref(), &desired_profile.read_paths))
            .filter(|p| !is_ssh_path(p))
            .collect();
        if !task_config.read_paths.is_empty()
            && task_config
                .read_paths
                .iter()
                .all(|p| path_matches_prefixes(p, &desired_profile.read_paths))
        {
            for p in &desired_profile.read_paths {
                if !is_ssh_path(p) {
                    push_unique_clean(&mut task_config.read_paths, p.clone());
                }
            }
        }

        task_config.write_paths = spec
            .write_paths
            .iter()
            .filter_map(|raw| resolve_relative_stage_path(raw, stage_dir))
            .map(|p| {
                translate_state_path(&p, active_state.as_deref(), &desired_profile.write_paths)
            })
            .filter(|p| !is_ssh_path(p))
            .collect();

        if !task_config.write_paths.is_empty() {
            let mut extra_writes = Vec::new();
            for candidate in [Some(stage_dir.to_path_buf()), Some(std::env::temp_dir())]
                .into_iter()
                .flatten()
                .chain(active_state.iter().flat_map(|s| {
                    [
                        s.join(".cargo"),
                        s.join(".cache"),
                        s.join("workspace/target_shared"),
                        s.join("tmp"),
                    ]
                    .into_iter()
                }))
                .chain(
                    std::env::var("CARGO_TARGET_DIR")
                        .ok()
                        .map(|v| PathBuf::from(v.trim()))
                        .filter(|p| p.is_absolute()),
                )
            {
                if !is_ssh_path(&candidate)
                    && path_matches_prefixes(&candidate, &desired_profile.write_paths)
                    && path_matches_prefixes(&candidate, &ceiling.allowed_write_prefixes)
                {
                    extra_writes.push(candidate);
                }
            }
            // Only augment when every explicit task write path is already valid inside profile
            if task_config
                .write_paths
                .iter()
                .all(|p| path_matches_prefixes(p, &desired_profile.write_paths))
            {
                for extra in extra_writes {
                    push_unique_clean(&mut task_config.write_paths, extra);
                }
            }
        }

        let mut resolved_execs = Vec::new();
        for raw in &spec.exec_paths {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let is_bare_name = !trimmed.starts_with('/') && !trimmed.contains('/');
            if let Some(p) = resolve_exec_spec_entry(trimmed, stage_dir) {
                let translated =
                    translate_state_path(&p, active_state.as_deref(), &desired_profile.exec_paths);
                if is_bare_name && !path_matches_prefixes(&translated, &desired_profile.exec_paths)
                {
                    continue;
                }
                push_unique_clean(&mut resolved_execs, translated);
            }
        }
        if !resolved_execs.is_empty()
            && resolved_execs
                .iter()
                .all(|p| path_matches_prefixes(p, &desired_profile.exec_paths))
        {
            for p in &desired_profile.exec_paths {
                push_unique_clean(&mut resolved_execs, p.clone());
            }
        }
        task_config.exec_paths = resolved_execs;

        let mut effective = resolve_effective_policy(&ceiling, &desired_profile, &task_config)?;

        // Monotonically clamp effective memlock_limit_kb to the process's actual hard RLIMIT_MEMLOCK
        // so pre_exec setrlimit never fails with EPERM when a profile requests more than OS hard rlimit.
        if let Some(hard_kb) = current_hard_memlock_kb() {
            effective.memlock_limit_kb = effective.memlock_limit_kb.min(hard_kb).max(1);
        }

        // Augment read_paths with minimal OS runtime read paths and active toolchain dirs within ceiling
        let mut runtime_reads: Vec<PathBuf> =
            RUNTIME_READ_PATHS.iter().map(PathBuf::from).collect();
        runtime_reads.push(stage_dir.to_path_buf());
        if let Some(ref state) = active_state {
            for sub in [".cargo", ".rustup", ".local", ".gitconfig"] {
                runtime_reads.push(state.join(sub));
            }
        }
        for env_key in ["CARGO_HOME", "RUSTUP_HOME"] {
            if let Ok(val) = std::env::var(env_key) {
                let p = PathBuf::from(val.trim());
                if p.is_absolute() {
                    runtime_reads.push(p);
                }
            }
        }
        for candidate in runtime_reads {
            if path_matches_prefixes(&candidate, &ceiling.allowed_read_prefixes) {
                push_unique_clean(&mut effective.read_paths, candidate);
            }
        }

        // Ensure stage_dir and Cargo shared target dirs are executable (cargo test binaries / build.rs) when within ceiling
        if path_matches_prefixes(stage_dir, &ceiling.allowed_exec_prefixes) {
            push_unique_clean(&mut effective.exec_paths, stage_dir.to_path_buf());
        }
        if !effective.exec_paths.is_empty() {
            let mut target_execs = Vec::new();
            if let Some(ref state) = active_state {
                target_execs.push(state.join("workspace/target_shared"));
            }
            if let Ok(td) = std::env::var("CARGO_TARGET_DIR") {
                let p = PathBuf::from(td.trim());
                if p.is_absolute() {
                    target_execs.push(p);
                }
            }
            for target_dir in target_execs {
                if path_matches_prefixes(&target_dir, &ceiling.allowed_exec_prefixes) {
                    push_unique_clean(&mut effective.exec_paths, target_dir);
                }
            }
        }

        // Augment exec_paths with OS ELF dynamic linker / shared library dirs when binary execution
        // is already permitted and those directories are readable under the host ceiling.
        if !effective.exec_paths.is_empty() {
            let allows_sys_bins = desired_profile.exec_paths.iter().any(|p| {
                p == Path::new("/usr/bin") || p == Path::new("/bin") || p == Path::new("/usr")
            });
            for loader_dir in RUNTIME_LOADER_EXEC_PATHS {
                let candidate = PathBuf::from(loader_dir);
                if path_matches_prefixes(&candidate, &ceiling.allowed_exec_prefixes)
                    || (allows_sys_bins
                        && path_matches_prefixes(&candidate, &ceiling.allowed_read_prefixes))
                {
                    push_unique_clean(&mut effective.exec_paths, candidate);
                }
            }
        }

        // Final safeguard: never retain broad state roots or `.ssh` in stage write_paths
        effective
            .write_paths
            .retain(|p| !is_ssh_path(p) && !is_broad_state_root(p, active_state.as_deref()));
        if effective.write_paths.is_empty() && !task_config.deny_all_writes {
            if path_matches_prefixes(stage_dir, &ceiling.allowed_write_prefixes) {
                push_unique_clean(&mut effective.write_paths, stage_dir.to_path_buf());
            }
            let tmp = std::env::temp_dir();
            if path_matches_prefixes(&tmp, &ceiling.allowed_write_prefixes) {
                push_unique_clean(&mut effective.write_paths, tmp);
            }
        }
        if !task_config.deny_all_writes {
            push_unique_clean(&mut effective.write_paths, PathBuf::from("/dev/null"));
            let sandbox_tmp = stage_dir.join(SANDBOX_TMP_DIR_NAME);
            if path_matches_prefixes(&sandbox_tmp, &ceiling.allowed_write_prefixes) {
                push_unique_clean(&mut effective.write_paths, sandbox_tmp.clone());
                if !effective.exec_paths.is_empty()
                    && (path_matches_prefixes(&sandbox_tmp, &ceiling.allowed_exec_prefixes)
                        || path_matches_prefixes(stage_dir, &ceiling.allowed_write_prefixes))
                {
                    push_unique_clean(&mut effective.exec_paths, sandbox_tmp);
                }
            }
        }

        Ok(effective)
    }

    /// Lower an effective policy into a concrete `SandboxExecutionPlan`.
    pub fn build_execution_plan(
        &self,
        effective: &EffectiveSandboxPolicy,
        argv: &[OsString],
    ) -> Result<SandboxExecutionPlan, IsolationError> {
        match effective.backend {
            MuBackendKind::Kernel => {
                let sandbox = KernelSandbox::with_proc_ai_thread_path(&self.proc_ai_thread_path);
                sandbox.build_execution_plan(effective, argv)
            }
            MuBackendKind::Hypervisor => {
                let sandbox = HypervisorSandbox::new();
                sandbox.build_execution_plan(effective, argv)
            }
        }
    }

    /// Fail-closed audit handler translating `IsolationError` into a `SecurityGrantDenied` report.
    pub fn handle_security_violation(
        task: &StageDispatchTask,
        err: &IsolationError,
    ) -> (SecurityGrantDenied, String) {
        let (layer, field, requested, allowed) = match err {
            IsolationError::SecurityGrantDenied {
                violated_layer,
                offending_field,
                requested_value,
                ceiling_value,
            } => (
                violated_layer.clone(),
                offending_field.clone(),
                requested_value.clone(),
                ceiling_value.clone(),
            ),
            IsolationError::HardwareConstraintViolation { field, reason } => (
                "HardwareConstraint".to_string(),
                field.clone(),
                reason.clone(),
                format!("Bounded ceiling (max {MAX_K3_MEMLOCK_KB} KB)"),
            ),
            IsolationError::UnknownSecurityProfile { profile_name } => (
                "DesiredProfile".to_string(),
                "profile_name".to_string(),
                profile_name.clone(),
                "Defined profiles in .muci/security.yml or .actionrunner/security.yml".to_string(),
            ),
            other => (
                "SandboxPolicy".to_string(),
                "general".to_string(),
                other.to_string(),
                "Permitted policy".to_string(),
            ),
        };

        error!(
            event = "security_grant_denied",
            job_id = %task.job_id,
            stage_id = %task.stage_id,
            violated_layer = %layer,
            offending_field = %field,
            requested_value = %requested,
            ceiling_value = %allowed,
            "SecurityGrantDenied: stage aborted fail-closed"
        );

        let denied = SecurityGrantDenied {
            job_id: task.job_id.clone(),
            stage_id: task.stage_id.clone(),
            violated_layer: layer,
            offending_field: field,
            requested_value: requested,
            ceiling_value: allowed,
        };

        let message = format!(
            "SecurityGrantDenied: violated {} on field '{}': requested '{}', allowed '{}'",
            denied.violated_layer,
            denied.offending_field,
            denied.requested_value,
            denied.ceiling_value
        );

        (denied, message)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use tempfile::tempdir;

    fn make_test_dispatch_task(spec: SandboxConstraintSpec) -> StageDispatchTask {
        StageDispatchTask {
            job_id: "test-job-sec".to_string(),
            stage_id: "test-stage-sec".to_string(),
            stage_name: "test-stage".to_string(),
            repo_name: "LMA1980/test-repo".to_string(),
            clone_url: "https://github.com/LMA1980/test-repo.git".to_string(),
            commit_sha: "0123456789abcdef0123456789abcdef01234567".to_string(),
            command: "echo test".to_string(),
            working_dir: None,
            env_vars: Vec::new(),
            timeout_seconds: 60,
            threads: 2,
            toolchain: None,
            exclusive: false,
            max_concurrent_per_node: 1,
            tasks: Vec::new(),
            sandbox_constraints: spec,
            traceparent: None,
            sccache_mode: Default::default(),
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_attenuation_safe_defaults() {
        let dir = tempdir().unwrap();
        let runner = WorkerSandboxRunner::with_custom_paths(
            "worker-node".to_string(),
            "x86_64".to_string(),
            dir.path().join("missing-ceiling.yml"),
            dir.path().join("set_ai_thread"),
        )
        .with_allow_default_ceiling(true);
        let stage_dir = tempdir().unwrap();

        let spec = SandboxConstraintSpec {
            profile_name: "default".to_string(),
            backend: IpcBackendKind::Kernel,
            read_paths: vec!["/tmp".to_string()],
            write_paths: vec!["/tmp".to_string()],
            exec_paths: vec!["/usr/bin".to_string()],
            network_mode: IpcNetworkEgressMode::Offline,
            memlock_limit_kb: 1024,
            max_pids: 128,
            require_set_ai_thread: false,
        };

        let effective = runner
            .evaluate_policy(stage_dir.path(), &spec)
            .expect("Safe policy attenuation should succeed");

        assert_eq!(effective.backend, MuBackendKind::Kernel);
        assert_eq!(effective.memlock_limit_kb, 1024);
        assert_eq!(effective.max_pids, 128);
    }

    #[test]
    fn test_load_host_ceiling_fails_closed_without_override() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("missing-ceiling.yml");

        let strict_runner = WorkerSandboxRunner::with_custom_paths(
            "worker-node".to_string(),
            "x86_64".to_string(),
            missing.clone(),
            dir.path().join("set_ai_thread"),
        );
        let err = strict_runner
            .load_host_ceiling()
            .expect_err("Missing ceiling.yml must fail closed by default");
        assert!(err.to_string().contains("ceiling"));

        let mut env_map: std::collections::HashMap<&str, String> = Default::default();
        env_map.insert(
            "MU_CI_ISOLATION_CEILING_PATH",
            missing.to_string_lossy().to_string(),
        );
        env_map.insert("MU_CI_WORKER_ALLOW_DEFAULT_CEILING", "true".to_string());
        let override_runner = WorkerSandboxRunner::new_with_env(
            "worker-node".to_string(),
            "x86_64".to_string(),
            |k| env_map.get(k).cloned(),
        );
        assert!(override_runner.load_host_ceiling().is_ok());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_relative_paths_state_translation_runtime_reads_and_ssh_exclusion() {
        let dir = tempdir().unwrap();
        let ceiling_path = dir.path().join("ceiling.yml");
        let state_root = dir.path().join("state");
        let workspace_dir = state_root.join("workspace");
        let stage_dir = workspace_dir.join("jobs/job-1/stage-1");
        std::fs::create_dir_all(stage_dir.join(".muci")).unwrap();
        std::fs::create_dir_all(state_root.join(".cargo/bin")).unwrap();
        std::fs::create_dir_all(state_root.join(".cache")).unwrap();
        std::fs::create_dir_all(state_root.join(".ssh")).unwrap();

        let ceiling_yaml = format!(
            r#"
node_id: worker-node
arch: x86_64
allowed_backends: [Kernel]
allowed_read_prefixes: [/bin, /lib, /lib64, /usr, /etc, /dev, /proc, /sys/devices/system/cpu, {}]
allowed_write_prefixes: [/tmp, {}]
allowed_exec_prefixes: [/bin, /usr/bin, /usr/local/bin, {}]
allowed_egress_cidrs: []
max_memlock_kb: 65536
max_cpu_cores: 4
max_memory_mb: 8192
max_pids: 512
allow_spacemit_ai_thread: false
"#,
            state_root.display(),
            state_root.display(),
            state_root.display(),
        );
        std::fs::write(&ceiling_path, ceiling_yaml).unwrap();

        let security_yaml = r#"
default_profile: default_ci
profiles:
  default_ci:
    backend: Kernel
    read_paths:
      - /usr
      - /bin
      - /lib
      - /var/lib/action-runner/.cargo
      - /var/lib/action-runner
    write_paths:
      - /var/lib/action-runner
      - /tmp
    exec_paths:
      - /usr/bin
      - /bin
      - /var/lib/action-runner/.cargo/bin
    network_egress_cidrs: []
    memlock_limit_kb: 65536
    max_pids: 256
"#;
        std::fs::write(stage_dir.join(".muci/security.yml"), security_yaml).unwrap();

        let runner = WorkerSandboxRunner::with_custom_paths(
            "worker-node".to_string(),
            "x86_64".to_string(),
            ceiling_path,
            dir.path().join("set_ai_thread"),
        )
        .with_workspace_dir(workspace_dir);

        let spec = SandboxConstraintSpec {
            profile_name: String::new(),
            backend: IpcBackendKind::Kernel,
            read_paths: vec![".".to_string(), "/var/lib/action-runner/.cargo".to_string()],
            write_paths: vec![
                "target".to_string(),
                "dist".to_string(),
                "/var/lib/action-runner/.ssh".to_string(),
            ],
            exec_paths: vec!["cargo".to_string(), "/usr/bin".to_string()],
            network_mode: IpcNetworkEgressMode::Offline,
            memlock_limit_kb: 1024,
            max_pids: 128,
            require_set_ai_thread: false,
        };

        let effective = runner
            .evaluate_policy(&stage_dir, &spec)
            .expect("Relative paths and state translation must succeed");
        assert!(effective.read_paths.contains(&stage_dir));
        assert!(effective
            .read_paths
            .contains(&PathBuf::from("/etc/ld.so.cache")));
        assert!(effective.read_paths.contains(&PathBuf::from("/proc")));
        assert!(effective
            .read_paths
            .contains(&PathBuf::from("/sys/devices/system/cpu")));
        assert!(effective.write_paths.contains(&stage_dir));
        assert!(effective.write_paths.contains(&stage_dir.join("target")));
        assert!(effective.write_paths.contains(&stage_dir.join("dist")));
        assert!(effective.write_paths.contains(&state_root.join(".cargo")));
        assert!(effective.write_paths.contains(&state_root.join(".cache")));
        assert!(
            !effective
                .write_paths
                .iter()
                .any(|p| p.components().any(|c| c.as_os_str() == ".ssh")),
            ".ssh must never be in write_paths: {:?}",
            effective.write_paths
        );
        assert!(
            !effective.write_paths.contains(&state_root),
            "Broad state_root must not be in write_paths: {:?}",
            effective.write_paths
        );
    }

    #[test]
    fn test_fail_closed_memlock_exceeding_ceiling() {
        let dir = tempdir().unwrap();
        let ceiling_path = dir.path().join("ceiling.yml");

        // Write strict ceiling with max 16 MiB memlock
        let ceiling_yaml = r#"
node_id: worker-node
arch: x86_64
allowed_backends: [Kernel]
allowed_read_prefixes: [/]
allowed_write_prefixes: [/tmp]
allowed_exec_prefixes: [/usr/bin]
allowed_egress_cidrs: [0.0.0.0/0]
max_memlock_kb: 16384
max_cpu_cores: 4
max_memory_mb: 8192
max_pids: 512
allow_spacemit_ai_thread: false
"#;
        std::fs::write(&ceiling_path, ceiling_yaml).unwrap();

        let runner = WorkerSandboxRunner::with_custom_paths(
            "worker-node".to_string(),
            "x86_64".to_string(),
            ceiling_path,
            dir.path().join("set_ai_thread"),
        );

        let stage_dir = tempdir().unwrap();

        // Request 32 MiB memlock (exceeds 16 MiB ceiling)
        let spec = SandboxConstraintSpec {
            profile_name: "default".to_string(),
            backend: IpcBackendKind::Kernel,
            read_paths: vec!["/tmp".to_string()],
            write_paths: vec!["/tmp".to_string()],
            exec_paths: vec!["/usr/bin".to_string()],
            network_mode: IpcNetworkEgressMode::Offline,
            memlock_limit_kb: 32768,
            max_pids: 128,
            require_set_ai_thread: false,
        };

        let res = runner.evaluate_policy(stage_dir.path(), &spec);
        assert!(res.is_err(), "Exceeding memlock ceiling must fail closed");

        let err = res.unwrap_err();
        let task = make_test_dispatch_task(spec);
        let (denied, msg) = WorkerSandboxRunner::handle_security_violation(&task, &err);

        assert_eq!(denied.offending_field, "memlock_limit_kb");
        assert!(msg.contains("SecurityGrantDenied"));
    }

    #[test]
    fn test_fail_closed_unauthorized_write_path() {
        let dir = tempdir().unwrap();
        let ceiling_path = dir.path().join("ceiling.yml");

        // Ceiling only permits writes in /tmp
        let ceiling_yaml = r#"
node_id: worker-node
arch: x86_64
allowed_backends: [Kernel]
allowed_read_prefixes: [/]
allowed_write_prefixes: [/tmp]
allowed_exec_prefixes: [/usr/bin]
allowed_egress_cidrs: [0.0.0.0/0]
max_memlock_kb: 65536
max_cpu_cores: 4
max_memory_mb: 8192
max_pids: 512
allow_spacemit_ai_thread: false
"#;
        std::fs::write(&ceiling_path, ceiling_yaml).unwrap();

        let runner = WorkerSandboxRunner::with_custom_paths(
            "worker-node".to_string(),
            "x86_64".to_string(),
            ceiling_path,
            dir.path().join("set_ai_thread"),
        );

        let stage_dir = tempdir().unwrap();

        // Request write in /etc
        let spec = SandboxConstraintSpec {
            profile_name: "default".to_string(),
            backend: IpcBackendKind::Kernel,
            read_paths: vec!["/tmp".to_string()],
            write_paths: vec!["/etc".to_string()],
            exec_paths: vec!["/usr/bin".to_string()],
            network_mode: IpcNetworkEgressMode::Offline,
            memlock_limit_kb: 1024,
            max_pids: 128,
            require_set_ai_thread: false,
        };

        let res = runner.evaluate_policy(stage_dir.path(), &spec);
        assert!(res.is_err(), "Write to /etc must fail closed");

        let err = res.unwrap_err();
        let task = make_test_dispatch_task(spec);
        let (denied, _) = WorkerSandboxRunner::handle_security_violation(&task, &err);

        assert_eq!(denied.offending_field, "write_paths");
    }

    #[test]
    fn test_kernel_plan_preserves_k3_ai_thread_registration_for_child_pre_exec() {
        let dir = tempdir().unwrap();
        let proc_path = dir.path().join("set_ai_thread");

        let runner = WorkerSandboxRunner::with_custom_paths(
            "worker-riscv64".to_string(),
            "riscv64".to_string(),
            dir.path().join("ceiling.yml"),
            proc_path,
        );

        let policy = default_host_ceiling("worker-riscv64", "riscv64");
        let effective = EffectiveSandboxPolicy {
            node_id: policy.node_id,
            arch: policy.arch,
            backend: MuBackendKind::Kernel,
            read_paths: vec![PathBuf::from("/")],
            write_paths: vec![PathBuf::from("/tmp")],
            exec_paths: vec![PathBuf::from("/usr/bin")],
            network_mode: MuNetworkEgressMode::Offline,
            memlock_limit_kb: 1024,
            max_pids: 128,
            max_memory_mb: 1024,
            max_cpu_cores: 4,
            cpu_affinity_mask: Some(0xFF00),
            require_set_ai_thread: true,
            bind_tcp_ports: Vec::new(),
            connect_tcp_ports: Vec::new(),
            selinux_exec_context: None,
            strict_write_paths: false,
        };

        let plan = runner
            .build_execution_plan(&effective, &[OsString::from("/bin/true")])
            .expect("build_execution_plan must succeed");
        assert!(plan.require_set_ai_thread);
        assert_eq!(plan.cpu_affinity_mask, Some(0xFF00));
    }

    #[test]
    fn test_default_host_ceiling_includes_canonical_and_legacy_roots() {
        let ceiling = default_host_ceiling("worker-node", "x86_64");
        assert!(ceiling
            .allowed_write_prefixes
            .contains(&PathBuf::from("/var/lib/mu-ci-worker")));
        assert!(ceiling
            .allowed_write_prefixes
            .contains(&PathBuf::from("/var/lib/action-runner")));
        assert!(ceiling
            .allowed_exec_prefixes
            .contains(&PathBuf::from("/var/lib/mu-ci-worker")));
        assert!(ceiling
            .allowed_exec_prefixes
            .contains(&PathBuf::from("/var/lib/action-runner")));
    }

    #[test]
    fn test_resolve_ceiling_path_precedence_and_runner_new() {
        let dir = tempdir().unwrap();
        let mu_ci_disk = dir.path().join("etc/mu-ci-isolation/ceiling.yml");
        let mu_disk = dir.path().join("etc/mu-isolation/ceiling.yml");
        std::fs::create_dir_all(mu_ci_disk.parent().unwrap()).unwrap();
        std::fs::create_dir_all(mu_disk.parent().unwrap()).unwrap();

        // Neither disk file nor env exists -> defaults to mu_ci_disk
        assert_eq!(
            resolve_ceiling_path_from(None, None, &mu_ci_disk, &mu_disk),
            mu_ci_disk
        );

        // Only legacy mu_disk exists -> selects mu_disk
        std::fs::write(&mu_disk, "node_id: legacy\n").unwrap();
        assert_eq!(
            resolve_ceiling_path_from(None, None, &mu_ci_disk, &mu_disk),
            mu_disk
        );

        // Both disk files exist -> mu_ci_disk wins
        std::fs::write(&mu_ci_disk, "node_id: canonical\n").unwrap();
        assert_eq!(
            resolve_ceiling_path_from(None, None, &mu_ci_disk, &mu_disk),
            mu_ci_disk
        );

        // MU_ISOLATION_CEILING_PATH beats disk files
        assert_eq!(
            resolve_ceiling_path_from(None, Some("/custom/mu/ceiling.yml"), &mu_ci_disk, &mu_disk),
            PathBuf::from("/custom/mu/ceiling.yml")
        );

        // MU_CI_ISOLATION_CEILING_PATH beats MU_ISOLATION_CEILING_PATH and disk files
        assert_eq!(
            resolve_ceiling_path_from(
                Some("/custom/mu-ci/ceiling.yml"),
                Some("/custom/mu/ceiling.yml"),
                &mu_ci_disk,
                &mu_disk
            ),
            PathBuf::from("/custom/mu-ci/ceiling.yml")
        );

        // Verify WorkerSandboxRunner::new_with_env env var precedence without mutating global env
        let mut env_map: std::collections::HashMap<&str, String> = Default::default();
        env_map.insert(
            "MU_ISOLATION_CEILING_PATH",
            "/tmp/legacy-ceiling.yml".to_string(),
        );
        let r_legacy =
            WorkerSandboxRunner::new_with_env("worker-node".into(), "x86_64".into(), |k| {
                env_map.get(k).cloned()
            });
        assert_eq!(
            r_legacy.ceiling_path,
            PathBuf::from("/tmp/legacy-ceiling.yml")
        );

        env_map.insert(
            "MU_CI_ISOLATION_CEILING_PATH",
            "/tmp/canonical-ceiling.yml".to_string(),
        );
        let r_canonical =
            WorkerSandboxRunner::new_with_env("worker-node".into(), "x86_64".into(), |k| {
                env_map.get(k).cloned()
            });
        assert_eq!(
            r_canonical.ceiling_path,
            PathBuf::from("/tmp/canonical-ceiling.yml")
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_evaluate_policy_adds_runtime_loader_exec_paths_and_clamps_memlock() {
        let dir = tempdir().unwrap();
        let ceiling_path = dir.path().join("ceiling.yml");
        let ceiling_yaml = format!(
            r#"
node_id: worker-node
arch: x86_64
allowed_backends: [Kernel]
allowed_read_prefixes: [/]
allowed_write_prefixes: [/tmp, {}]
allowed_exec_prefixes: [/bin, /usr/bin, /usr/local/bin]
allowed_egress_cidrs: []
max_memlock_kb: 8388608
max_cpu_cores: 4
max_memory_mb: 8192
max_pids: 256
allow_spacemit_ai_thread: false
"#,
            dir.path().display(),
        );
        std::fs::write(&ceiling_path, ceiling_yaml).unwrap();

        let runner = WorkerSandboxRunner::with_custom_paths(
            "worker-node".into(),
            "x86_64".into(),
            ceiling_path,
            dir.path().join("set_ai_thread"),
        );

        let tool_spec = SandboxConstraintSpec {
            memlock_limit_kb: 65_536,
            ..SandboxConstraintSpec::default()
        };
        let effective = runner.evaluate_policy(dir.path(), &tool_spec).expect(
            "policy evaluation should accept 65536 KiB tool default and clamp after resolution",
        );

        assert!(effective.exec_paths.contains(&PathBuf::from("/usr/lib")));
        assert!(effective.exec_paths.contains(&PathBuf::from("/lib64")));
        assert!(effective
            .exec_paths
            .contains(&PathBuf::from("/usr/libexec")));
        assert!(effective.write_paths.contains(&PathBuf::from("/dev/null")));
        assert!(effective
            .read_paths
            .contains(&PathBuf::from("/etc/gitconfig")));
        assert!(effective
            .read_paths
            .contains(&PathBuf::from("/usr/include")));
        if let Some(hard_kb) = current_hard_memlock_kb() {
            assert!(effective.memlock_limit_kb <= hard_kb);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_evaluate_policy_preserves_profile_read_paths_and_gitconfig_for_dot_spec() {
        let dir = tempdir().unwrap();
        let ceiling_path = dir.path().join("ceiling.yml");
        let state_root = dir.path().join("state");
        let workspace_dir = state_root.join("workspace");
        let stage_dir = workspace_dir.join("stages/job-1_clippy");
        std::fs::create_dir_all(stage_dir.join(".muci")).unwrap();
        std::fs::create_dir_all(state_root.join(".cargo/bin")).unwrap();
        std::fs::write(state_root.join(".gitconfig"), "[safe]\n\tdirectory = *\n").unwrap();

        let ceiling_yaml = format!(
            r#"
node_id: worker-node
arch: x86_64
allowed_backends: [Kernel]
allowed_read_prefixes: [/usr, /bin, /lib, /lib64, /etc, /dev, /proc, /sys/devices/system/cpu, {}]
allowed_write_prefixes: [/tmp, {}]
allowed_exec_prefixes: [/bin, /usr/bin, /usr/local/bin, {}]
allowed_egress_cidrs: []
max_memlock_kb: 65536
max_cpu_cores: 4
max_memory_mb: 8192
max_pids: 256
allow_spacemit_ai_thread: false
"#,
            state_root.display(),
            state_root.display(),
            state_root.display(),
        );
        std::fs::write(&ceiling_path, ceiling_yaml).unwrap();

        let security_yaml = r#"
default_profile: default_ci
profiles:
  default_ci:
    backend: Kernel
    read_paths:
      - /usr
      - /bin
      - /lib
      - /etc/ssl
      - /var/lib/action-runner
    write_paths:
      - /var/lib/action-runner
      - /tmp
    exec_paths:
      - /usr/bin
      - /bin
      - /var/lib/action-runner/.cargo/bin
    network_egress_cidrs: []
    memlock_limit_kb: 65536
    max_pids: 256
"#;
        std::fs::write(stage_dir.join(".muci/security.yml"), security_yaml).unwrap();

        let runner = WorkerSandboxRunner::with_custom_paths(
            "worker-node".into(),
            "x86_64".into(),
            ceiling_path,
            dir.path().join("set_ai_thread"),
        )
        .with_workspace_dir(workspace_dir);

        let dot_spec = SandboxConstraintSpec {
            profile_name: "default_ci".into(),
            backend: IpcBackendKind::Kernel,
            read_paths: vec![".".into()],
            write_paths: vec!["target".into()],
            exec_paths: vec!["cargo".into()],
            network_mode: IpcNetworkEgressMode::Offline,
            memlock_limit_kb: 65536,
            max_pids: 256,
            require_set_ai_thread: false,
        };

        let effective = runner
            .evaluate_policy(&stage_dir, &dot_spec)
            .expect("dot read_paths spec must preserve desired_profile.read_paths");
        assert!(effective.read_paths.contains(&PathBuf::from("/usr")));
        assert!(effective.read_paths.contains(&PathBuf::from("/etc/ssl")));
        assert!(effective
            .read_paths
            .contains(&PathBuf::from("/usr/include")));
        assert!(effective
            .read_paths
            .contains(&state_root.join(".gitconfig")));

        let unauthorized_spec = SandboxConstraintSpec {
            read_paths: vec!["/root".into()],
            ..dot_spec
        };
        let err = runner
            .evaluate_policy(&stage_dir, &unauthorized_spec)
            .expect_err("unauthorized read_path must still fail closed");
        assert!(matches!(err, IsolationError::SecurityGrantDenied { .. }));
    }

    #[test]
    fn test_provision_sandbox_tmp_sets_0700_and_grants_write_exec() {
        let dir = tempfile::tempdir().unwrap();
        let stage_dir = dir.path().join("stage");
        let tmp_dir = provision_sandbox_tmp(&stage_dir).expect("provision .sandbox_tmp");
        assert_eq!(tmp_dir, stage_dir.join(".sandbox_tmp"));
        assert!(tmp_dir.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&tmp_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }

        // Grant ceiling covering temp dir
        let ceiling_path = dir.path().join("ceiling.yml");
        let ceiling_yaml = format!(
            "node_id: worker-node\narch: x86_64\nallowed_backends:\n  - Kernel\nallowed_read_prefixes:\n  - /\nallowed_write_prefixes:\n  - {}\nallowed_exec_prefixes:\n  - /usr/bin\n  - {}\nallowed_egress_cidrs:\n  - 192.0.2.0/24\nmax_memlock_kb: 65536\nmax_cpu_cores: 4\nmax_memory_mb: 4096\nmax_pids: 256\n",
            dir.path().display(),
            dir.path().display(),
        );
        std::fs::write(&ceiling_path, ceiling_yaml).unwrap();
        let runner = WorkerSandboxRunner::with_custom_paths(
            "worker-node".into(),
            "x86_64".into(),
            ceiling_path,
            dir.path().join("set_ai_thread"),
        );
        let spec = SandboxConstraintSpec {
            profile_name: "default".into(),
            backend: IpcBackendKind::Kernel,
            read_paths: vec![],
            write_paths: vec![],
            exec_paths: vec![],
            network_mode: IpcNetworkEgressMode::Offline,
            memlock_limit_kb: 65536,
            max_pids: 256,
            require_set_ai_thread: false,
        };
        let eff = runner.evaluate_policy(&stage_dir, &spec).unwrap();
        assert!(eff.write_paths.contains(&tmp_dir));
        assert!(eff.exec_paths.contains(&tmp_dir));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_translate_state_path_prefers_active_state_over_wildcard_ceiling() {
        let dir = tempdir().unwrap();
        let ceiling_path = dir.path().join("ceiling.yml");
        let state_root = dir.path().join("state");
        assert_ne!(state_root, Path::new(LEGACY_STATE_ROOT));
        assert_ne!(state_root, Path::new(CANONICAL_STATE_ROOT));

        let workspace_dir = state_root.join("workspace");
        let stage_dir = workspace_dir.join("jobs/job-1/stage-1");
        std::fs::create_dir_all(stage_dir.join(".muci")).unwrap();
        std::fs::create_dir_all(state_root.join(".rustup")).unwrap();
        std::fs::create_dir_all(state_root.join(".cargo/bin")).unwrap();

        let ceiling_yaml = format!(
            r#"
node_id: worker-node
arch: x86_64
allowed_backends: [Kernel]
allowed_read_prefixes: [/]
allowed_write_prefixes: [/tmp, {}]
allowed_exec_prefixes: [/bin, /usr/bin, /usr/local/bin, /var/lib/action-runner, {}]
allowed_egress_cidrs: []
max_memlock_kb: 65536
max_cpu_cores: 4
max_memory_mb: 8192
max_pids: 256
allow_spacemit_ai_thread: false
"#,
            state_root.display(),
            state_root.display(),
        );
        std::fs::write(&ceiling_path, ceiling_yaml).unwrap();

        let security_yaml = r#"
default_profile: default_ci
profiles:
  default_ci:
    backend: Kernel
    read_paths:
      - /usr
      - /bin
      - /lib
      - /var/lib/action-runner
      - /var/lib/action-runner/.rustup
      - /var/lib/action-runner/.cargo/bin
    write_paths:
      - /var/lib/action-runner
      - /tmp
    exec_paths:
      - /usr/bin
      - /bin
      - /var/lib/action-runner/.rustup
      - /var/lib/action-runner/.cargo/bin
    network_egress_cidrs: []
    memlock_limit_kb: 65536
    max_pids: 256
"#;
        std::fs::write(stage_dir.join(".muci/security.yml"), security_yaml).unwrap();

        let runner = WorkerSandboxRunner::with_custom_paths(
            "worker-node".into(),
            "x86_64".into(),
            ceiling_path,
            dir.path().join("set_ai_thread"),
        )
        .with_workspace_dir(workspace_dir);

        let spec = SandboxConstraintSpec {
            profile_name: "default_ci".into(),
            backend: IpcBackendKind::Kernel,
            read_paths: vec![".".into()],
            write_paths: vec!["target".into()],
            exec_paths: vec!["/usr/bin".into()],
            network_mode: IpcNetworkEgressMode::Offline,
            memlock_limit_kb: 65536,
            max_pids: 256,
            require_set_ai_thread: false,
        };

        let effective = runner
            .evaluate_policy(&stage_dir, &spec)
            .expect("legacy state paths must translate even with '/' in allowed_read_prefixes");

        assert!(effective.read_paths.contains(&state_root));
        assert!(effective.read_paths.contains(&state_root.join(".rustup")));
        assert!(effective
            .read_paths
            .contains(&state_root.join(".cargo/bin")));
        assert!(effective.exec_paths.contains(&state_root.join(".rustup")));
        assert!(effective
            .exec_paths
            .contains(&state_root.join(".cargo/bin")));

        for legacy in [
            Path::new("/var/lib/action-runner"),
            Path::new("/var/lib/action-runner/.rustup"),
            Path::new("/var/lib/action-runner/.cargo/bin"),
        ] {
            assert_eq!(
                translate_state_path(legacy, Some(state_root.as_path()), &[PathBuf::from("/")],),
                state_root.join(legacy.strip_prefix("/var/lib/action-runner").unwrap())
            );
            assert!(
                !effective.exec_paths.iter().any(|p| p == legacy),
                "untranslated legacy exec path remained: {legacy:?} in {:?}",
                effective.exec_paths
            );
        }
        // Only assert legacy root is absent from read_paths when the host runner does not itself
        // live under /var/lib/action-runner (evaluate_policy appends active $CARGO_HOME/$RUSTUP_HOME).
        if std::env::var("RUSTUP_HOME")
            .ok()
            .as_deref()
            .is_none_or(|v| !v.starts_with("/var/lib/action-runner"))
        {
            for legacy in [
                Path::new("/var/lib/action-runner"),
                Path::new("/var/lib/action-runner/.rustup"),
                Path::new("/var/lib/action-runner/.cargo/bin"),
            ] {
                assert!(
                    !effective.read_paths.iter().any(|p| p == legacy),
                    "untranslated legacy read path remained: {legacy:?} in {:?}",
                    effective.read_paths
                );
            }
        }
    }
}
