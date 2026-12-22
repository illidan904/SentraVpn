; Sentra Connect — NSIS In-Place Upgrade & Legacy Duplicate Cleanup Hooks (Tauri v2)
;
; Goals:
; 1. Stop running Sentra Connect / sing-box sidecar processes cleanly before
;    replacing binaries in place (avoiding file-lock errors).
; 2. Detect and silently remove legacy duplicate per-machine (HKLM / WOW6432Node)
;    NSIS or MSI installations — plus any legacy per-user (HKCU) MSI entry —
;    so Windows Installed Apps and Start Menu keep a single Sentra Connect entry.
; 3. NEVER delete user settings, profiles, or WebView2 state in %APPDATA% or
;    %LOCALAPPDATA%, and NEVER uninstall an existing HKCU NSIS installation
;    (letting Tauri's currentUser NSIS installer upgrade it cleanly in place).

!include "LogicLib.nsh"

!macro SENTRA_STOP_PROCESSES
  nsExec::ExecToLog 'taskkill /F /T /IM "sing-box.exe"'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /T /IM "sing-box-x86_64-pc-windows-msvc.exe"'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /T /IM "Sentra Connect.exe"'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /T /IM "sentra-connect.exe"'
  Pop $0
!macroend

; Scans an HKLM Uninstall registry key (64-bit or WOW6432Node) for legacy
; per-machine NSIS or MSI entries matching Sentra Connect / SentraVPN and
; removes them silently without passing /DELETEAPPDATA (preserving user data).
!macro SENTRA_CLEANUP_HKLM_LEGACY UNINSTALL_PATH
  StrCpy $R0 0
  StrCpy $R6 0
  ${Do}
    ${If} $R6 >= 4096
      ${ExitDo}
    ${EndIf}
    IntOp $R6 $R6 + 1

    ClearErrors
    EnumRegKey $R1 HKLM "${UNINSTALL_PATH}" $R0
    ${If} ${Errors}
    ${OrIf} $R1 == ""
      ${ExitDo}
    ${EndIf}

    ClearErrors
    ReadRegStr $R2 HKLM "${UNINSTALL_PATH}\$R1" "DisplayName"
    ${If} $R2 == "Sentra Connect"
    ${OrIf} $R2 == "SentraVPN"
    ${OrIf} $R2 == "Sentra VPN"
    ${OrIf} $R1 == "Sentra Connect"
    ${OrIf} $R1 == "com.sentra.connect"
      ClearErrors
      StrCpy $R3 0
      ReadRegDWORD $R3 HKLM "${UNINSTALL_PATH}\$R1" "WindowsInstaller"
      ${IfNot} ${Errors}
      ${AndIf} $R3 == 1
        StrCpy $0 $R1 1
        ${If} $0 == "{"
          DetailPrint "Removing legacy per-machine MSI installation ($R1)..."
          ClearErrors
          ExecShellWait "runas" "$SYSDIR\msiexec.exe" "/x $R1 /qn /norestart" SW_HIDE
        ${EndIf}
      ${Else}
        ClearErrors
        ReadRegStr $R4 HKLM "${UNINSTALL_PATH}\$R1" "UninstallString"
        ${If} $R4 != ""
          ; Extract executable path cleanly from quoted or unquoted UninstallString
          StrCpy $R5 $R4 1
          ${If} $R5 == '"'
            StrCpy $R4 $R4 "" 1
            StrCpy $0 0
            ${Do}
              StrCpy $1 $R4 1 $0
              ${If} $1 == ""
              ${OrIf} $1 == '"'
                ${ExitDo}
              ${EndIf}
              IntOp $0 $0 + 1
            ${Loop}
            StrCpy $R5 $R4 $0
          ${Else}
            StrCpy $R5 $R4
          ${EndIf}

          ${If} $R5 != ""
          ${AndIf} ${FileExists} "$R5"
            DetailPrint "Removing legacy per-machine NSIS installation ($R5)..."
            ; Pass /S only so user data in %APPDATA% / %LOCALAPPDATA% is preserved
            ClearErrors
            ExecShellWait "runas" "$R5" "/S" SW_HIDE
          ${EndIf}
        ${EndIf}
      ${EndIf}

      ; Check if key was actually removed; only keep same index if removed,
      ; otherwise advance to avoid looping if UAC was declined.
      ClearErrors
      ReadRegStr $R2 HKLM "${UNINSTALL_PATH}\$R1" "DisplayName"
      ReadRegStr $R4 HKLM "${UNINSTALL_PATH}\$R1" "UninstallString"
      ${If} $R2 != ""
      ${OrIf} $R4 != ""
        IntOp $R0 $R0 + 1
      ${EndIf}
    ${Else}
      IntOp $R0 $R0 + 1
    ${EndIf}
  ${Loop}
!macroend

; Scans HKCU Uninstall strictly for legacy per-user MSI entries (WindowsInstaller == 1).
; Existing HKCU NSIS entries are intentionally left untouched so NSIS upgrades them in place.
!macro SENTRA_CLEANUP_HKCU_LEGACY_MSI
  StrCpy $R0 0
  StrCpy $R6 0
  ${Do}
    ${If} $R6 >= 4096
      ${ExitDo}
    ${EndIf}
    IntOp $R6 $R6 + 1

    ClearErrors
    EnumRegKey $R1 HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall" $R0
    ${If} ${Errors}
    ${OrIf} $R1 == ""
      ${ExitDo}
    ${EndIf}

    ClearErrors
    StrCpy $R3 0
    ReadRegDWORD $R3 HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\$R1" "WindowsInstaller"
    ${IfNot} ${Errors}
    ${AndIf} $R3 == 1
      ReadRegStr $R2 HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\$R1" "DisplayName"
      ${If} $R2 == "Sentra Connect"
      ${OrIf} $R2 == "SentraVPN"
      ${OrIf} $R2 == "Sentra VPN"
        StrCpy $0 $R1 1
        ${If} $0 == "{"
          DetailPrint "Removing legacy per-user MSI installation ($R1)..."
          ClearErrors
          ExecWait '"$SYSDIR\msiexec.exe" /x $R1 /qn /norestart'
        ${EndIf}
      ${EndIf}

      ClearErrors
      ReadRegStr $R2 HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\$R1" "DisplayName"
      ${If} $R2 != ""
        IntOp $R0 $R0 + 1
      ${EndIf}
    ${Else}
      IntOp $R0 $R0 + 1
    ${EndIf}
  ${Loop}
!macroend

!macro NSIS_HOOK_PREINSTALL
  Push $0
  Push $1
  Push $R0
  Push $R1
  Push $R2
  Push $R3
  Push $R4
  Push $R5
  Push $R6

  DetailPrint "Stopping running Sentra Connect and sing-box processes before in-place upgrade..."
  !insertmacro SENTRA_STOP_PROCESSES
  Sleep 300

  DetailPrint "Checking for legacy per-machine or MSI SentraVPN installations..."
  !insertmacro SENTRA_CLEANUP_HKLM_LEGACY "Software\Microsoft\Windows\CurrentVersion\Uninstall"
  !insertmacro SENTRA_CLEANUP_HKLM_LEGACY "Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
  !insertmacro SENTRA_CLEANUP_HKCU_LEGACY_MSI

  Pop $R6
  Pop $R5
  Pop $R4
  Pop $R3
  Pop $R2
  Pop $R1
  Pop $R0
  Pop $1
  Pop $0
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  Push $0
  DetailPrint "Stopping running Sentra Connect and sing-box processes..."
  !insertmacro SENTRA_STOP_PROCESSES
  Sleep 200
  Pop $0
!macroend
