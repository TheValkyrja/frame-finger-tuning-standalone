use serde::{Deserialize, Serialize};

pub const CALIBRATION_PROJECTS: &[&str] =
    &["WhitefoxQAQ/frame-finger-tuning", crate::manifest::PROJECT];
pub const CALIBRATION_FILES: &[&str] = &[
    "preferences.txt",
    "language.txt",
    "dynamic-baselines.txt",
    "thumb-space.txt",
    "thumb-calibration.txt",
    "finger-separation.txt",
    "smoothing.txt",
];
pub const VALIDATED_SETTINGS: &[&str] = &["reference.bin", "curl-mode.txt"];

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TaskAction {
    Install,
    Upgrade,
    Enable,
    Disable,
    Repair,
    Rollback,
    Uninstall,
    Resume,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TaskPhase {
    Init,
    Verified,
    BackedUp,
    Switched,
    RestartingSteamvr,
    Verifying,
    Committed,
    RollingBack,
    RolledBack,
    RestoreFailed,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Running,
    Succeeded,
    Failed,
    RolledBack,
    RestoreFailed,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskStep {
    pub name: String,
    pub code: i32,
    pub elapsed_ms: u64,
    pub reason: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskRecord {
    pub schema_ver: u32,
    pub task_id: String,
    pub action: TaskAction,
    pub phase: TaskPhase,
    pub status: TaskStatus,
    pub created_unix_ms: u64,
    pub updated_unix_ms: u64,
    pub source_bundle_id: String,
    pub previous_bundle_id: Option<String>,
    pub backup_dir: String,
    pub preserve_disabled: bool,
    pub allow_stream_interrupt: bool,
    pub error_code: Option<String>,
    pub steps: Vec<TaskStep>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GenerationState {
    pub current: String,
    pub previous: Option<String>,
    pub first_install: bool,
}
