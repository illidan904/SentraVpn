// ============================================================================
// Sentra Connect - Cross-Platform Process Helpers (Silent Windows Execution)
// ============================================================================

#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x08000000;

/// Extension trait that suppresses Windows console window popups (`CREATE_NO_WINDOW`)
/// on both `std::process::Command` and `tokio::process::Command`.
/// On non-Windows platforms this is a zero-cost no-op.
pub trait NoWindowCommandExt {
    fn hide_console_window(&mut self) -> &mut Self;
}

impl NoWindowCommandExt for std::process::Command {
    fn hide_console_window(&mut self) -> &mut Self {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            self.creation_flags(CREATE_NO_WINDOW);
        }
        self
    }
}

impl NoWindowCommandExt for tokio::process::Command {
    fn hide_console_window(&mut self) -> &mut Self {
        #[cfg(windows)]
        {
            self.creation_flags(CREATE_NO_WINDOW);
        }
        self
    }
}
