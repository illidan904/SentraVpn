; Sentra Connect — NSIS In-Place Upgrade Hooks (Tauri v2)
;
; Ensures smooth currentUser in-place upgrades without locking sidecar binaries
; and preserves user settings/cache under %APPDATA% and %LOCALAPPDATA%.

!macro NSIS_HOOK_PREINSTALL
  DetailPrint "Stopping running SentraVPN sidecar processes before in-place upgrade..."
  nsExec::ExecToLog 'taskkill /F /T /IM "sing-box.exe"'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /T /IM "sing-box-x86_64-pc-windows-msvc.exe"'
  Pop $0
  Sleep 300
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  DetailPrint "Stopping running SentraVPN sidecar processes..."
  nsExec::ExecToLog 'taskkill /F /T /IM "sing-box.exe"'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /T /IM "sing-box-x86_64-pc-windows-msvc.exe"'
  Pop $0
  Sleep 200
!macroend
