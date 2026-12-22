use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("Blocked by safety guard: {0}")]
    SafetyBlocked(String),

    #[error("Path is outside allowed cleanup directories: {0}")]
    OutsideAllowlist(String),

    #[error("Item not found in the current scan. Please re-scan and try again.")]
    UnknownItemId,

    #[error("Item changed on disk since the last scan or preview ({0}). Re-scan before deleting.")]
    ItemChanged(String),

    #[error("Please run a preview before confirming deletion.")]
    PreviewRequired,

    #[error("Item was not part of the approved preview. Please preview again.")]
    PreviewMismatch,

    #[error("Refused to delete folder containing git-tracked files: {0}")]
    GitTrackedFiles(String),

    #[error("Refused to follow symbolic link: {0}")]
    SymlinkRefused(String),

    #[error("Refused to cross filesystem mount boundary: {0}")]
    MountBoundary(String),

    #[error("Process protection refused to signal PID {pid}: {reason}")]
    ProcessProtected { pid: i32, reason: String },

    #[error("Process PID {pid} changed or exited since it was listed (start time mismatch).")]
    ProcessIdentityChanged { pid: i32 },

    #[error("External tool '{tool}' is not installed on this system.")]
    ToolMissing { tool: String },

    #[error("Command '{tool}' timed out after {secs}s.")]
    CommandTimeout { tool: String, secs: u64 },

    #[error("Permission denied accessing: {0}")]
    PermissionDenied(String),

    #[error("Database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Network error: {0}")]
    Network(String),

    #[error("{0}")]
    InvalidInput(String),

    #[error("Internal state error: {0}")]
    Internal(String),
}

impl AppError {
    pub fn from_lock<T>(_: std::sync::PoisonError<T>) -> Self {
        Self::Internal("Internal lock was interrupted; please retry.".to_string())
    }
}

pub type AppResult<T> = Result<T, AppError>;
