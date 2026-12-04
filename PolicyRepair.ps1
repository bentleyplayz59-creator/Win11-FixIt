#requires -Version 5.1
<#
    PolicyRepair.ps1
    ------------------------------------------------------------
    Workplace lockdown "Repair" tool.

    Re-applies the standard restriction set to this machine:
      - Disable Task Manager
      - Disable Command Prompt
      - Disable / remove Microsoft Store
      - Disable "Change Password" (user cannot change their own password)
      - Restore the rest of the previously-enabled lockdown policies:
          HideFastUserSwitching, printer add/delete lock, taskbar lock,
          taskbar notifications off, Force Start Menu Logoff,
          Windows Update access disabled, DisallowRun (u1404.exe / u1405.exe),
          RestrictCpl (Microsoft.Sound), Software Restriction Policy path rule

    This only edits the local registry (HKLM / current user hive). It does
    not touch Active Directory or any domain GPO - if this machine pulls
    GPOs from a domain controller, a later `gpupdate /force` can overwrite
    these again unless the same settings are also set at the domain level.

    Run as: built into an elevated EXE (see build.yml). The EXE's manifest
    requires Administrator, so Windows will show the UAC prompt automatically.
#>

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# ---------------------------------------------------------------------------
# Self-elevation guard (in case this .ps1 is run directly instead of the EXE)
# ---------------------------------------------------------------------------
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)) {
    Start-Process -FilePath "powershell.exe" `
        -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`"" `
        -Verb RunAs
    exit
}

# ---------------------------------------------------------------------------
# Policy set to (re)apply. Edit paths/values here if your org's GPO template
# differs - these are the standard Microsoft registry locations for each
# policy, but some environments mirror them under HKCU as well as HKLM.
# ---------------------------------------------------------------------------
$PolicyActions = @(
    @{ Name="Disable Task Manager";        Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Prop="DisableTaskMgr";            Value=1; Type="DWord" }
    @{ Name="Disable Change Password";     Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Prop="DisableChangePassword";     Value=1; Type="DWord" }
    @{ Name="Hide Fast User Switching";    Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Prop="HideFastUserSwitching";     Value=1; Type="DWord" }
    @{ Name="Disable Windows Update Access"; Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Prop="DisableWindowsUpdateAccess"; Value=1; Type="DWord" }

    @{ Name="Disable CMD";                 Path="HKLM:\SOFTWARE\Policies\Microsoft\Windows\System"; Prop="DisableCMD"; Value=2; Type="DWord" }

    @{ Name="Remove Windows Store (machine)"; Path="HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore"; Prop="RemoveWindowsStore"; Value=1; Type="DWord" }
    @{ Name="Disable Store Apps";             Path="HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore"; Prop="DisableStoreApps";    Value=1; Type="DWord" }
    @{ Name="No Windows Store (user)";        Path="HKCU:\SOFTWARE\Policies\Microsoft\WindowsStore"; Prop="NoWindowsStore";      Value=1; Type="DWord" }

    @{ Name="Lock Taskbar";                Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"; Prop="LockTaskbar";            Value=1; Type="DWord" }
    @{ Name="No Add Printer";              Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"; Prop="NoAddPrinter";            Value=1; Type="DWord" }
    @{ Name="No Delete Printer";           Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"; Prop="NoDeletePrinter";         Value=1; Type="DWord" }
    @{ Name="Taskbar No Notification";     Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"; Prop="TaskbarNoNotification";   Value=1; Type="DWord" }
    @{ Name="Force Start Menu Logoff";     Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"; Prop="ForceStartMenuLogoff";    Value=1; Type="DWord" }
    @{ Name="Restrict CPL (enable list)";  Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"; Prop="RestrictCpl";             Value=1; Type="DWord" }
    @{ Name="Disallow Run (enable list)";  Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"; Prop="DisallowRun";             Value=1; Type="DWord" }
)

# Multi-value lists (blocked Control Panel applet, blocked programs)
$DisallowCplList = @{ Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowCpl";  Entries = @{ "1" = "Microsoft.Sound" } }
$DisallowRunList = @{ Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowRun";  Entries = @{ "1" = "u1404.exe"; "2" = "u1405.exe" } }

# Software Restriction Policy path rule (blocks the Psiphon install path).
# EDIT $SrpBlockedPath below to match the exact path you originally blocked.
$SrpBlockedPath = "C:\Users\*\AppData\Local\Psiphon3\*"
$SrpRule = @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers\0\Paths\0"; ItemData = $SrpBlockedPath; SaferFlags = 0 }

function Set-PolicyValue {
    param($Path, $Prop, $Value, $Type)
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Prop -Value $Value -PropertyType $Type -Force | Out-Null
}

function Invoke-Repair {
    param([System.Windows.Forms.TextBox]$Log)

    $Log.AppendText("Starting repair - re-applying lockdown policies...`r`n")

    foreach ($p in $PolicyActions) {
        try {
            Set-PolicyValue -Path $p.Path -Prop $p.Prop -Value $p.Value -Type $p.Type
            $Log.AppendText("  [OK]   $($p.Name)`r`n")
        } catch {
            $Log.AppendText("  [FAIL] $($p.Name): $($_.Exception.Message)`r`n")
        }
    }

    # Disallow CPL list
    try {
        if (-not (Test-Path $DisallowCplList.Path)) { New-Item -Path $DisallowCplList.Path -Force | Out-Null }
        foreach ($k in $DisallowCplList.Entries.Keys) {
            New-ItemProperty -Path $DisallowCplList.Path -Name $k -Value $DisallowCplList.Entries[$k] -PropertyType String -Force | Out-Null
        }
        $Log.AppendText("  [OK]   Restrict CPL list (Microsoft.Sound)`r`n")
    } catch { $Log.AppendText("  [FAIL] Restrict CPL list: $($_.Exception.Message)`r`n") }

    # Disallow Run list
    try {
        if (-not (Test-Path $DisallowRunList.Path)) { New-Item -Path $DisallowRunList.Path -Force | Out-Null }
        foreach ($k in $DisallowRunList.Entries.Keys) {
            New-ItemProperty -Path $DisallowRunList.Path -Name $k -Value $DisallowRunList.Entries[$k] -PropertyType String -Force | Out-Null
        }
        $Log.AppendText("  [OK]   Disallow Run list (u1404.exe, u1405.exe)`r`n")
    } catch { $Log.AppendText("  [FAIL] Disallow Run list: $($_.Exception.Message)`r`n") }

    # Software Restriction Policy path rule
    try {
        if (-not (Test-Path $SrpRule.Path)) { New-Item -Path $SrpRule.Path -Force | Out-Null }
        New-ItemProperty -Path $SrpRule.Path -Name "ItemData" -Value $SrpRule.ItemData -PropertyType String -Force | Out-Null
        New-ItemProperty -Path $SrpRule.Path -Name "SaferFlags" -Value $SrpRule.SaferFlags -PropertyType DWord -Force | Out-Null
        New-ItemProperty -Path $SrpRule.Path -Name "Description" -Value "Blocked path" -PropertyType String -Force | Out-Null
        $Log.AppendText("  [OK]   SRP path rule ($SrpBlockedPath)`r`n")
    } catch { $Log.AppendText("  [FAIL] SRP path rule: $($_.Exception.Message)`r`n") }

    $Log.AppendText("`r`nRefreshing policy + restarting Explorer...`r`n")
    try { gpupdate /force /target:computer 2>&1 | Out-Null } catch {}
    try {
        Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        Start-Process explorer.exe
    } catch { $Log.AppendText("  [FAIL] Explorer restart: $($_.Exception.Message)`r`n") }

    $Log.AppendText("`r`nRepair complete. Restarting computer in 15 seconds...`r`n")
}

# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------
$form = New-Object System.Windows.Forms.Form
$form.Text = "Win11 Policy Repair Tool"
$form.Size = New-Object System.Drawing.Size(560, 420)
$form.StartPosition = "CenterScreen"
$form.FormBorderStyle = "FixedDialog"
$form.MaximizeBox = $false

$label = New-Object System.Windows.Forms.Label
$label.Text = "This will reapply the workplace lockdown policies (Task Manager, CMD, Store, and password change all disabled, plus the remaining printer/taskbar/update/run restrictions) and restart the computer."
$label.AutoSize = $false
$label.Size = New-Object System.Drawing.Size(520, 55)
$label.Location = New-Object System.Drawing.Point(10, 10)
$form.Controls.Add($label)

$logBox = New-Object System.Windows.Forms.TextBox
$logBox.Multiline = $true
$logBox.ScrollBars = "Vertical"
$logBox.ReadOnly = $true
$logBox.Font = New-Object System.Drawing.Font("Consolas", 9)
$logBox.Size = New-Object System.Drawing.Size(520, 240)
$logBox.Location = New-Object System.Drawing.Point(10, 75)
$form.Controls.Add($logBox)

$repairButton = New-Object System.Windows.Forms.Button
$repairButton.Text = "Repair"
$repairButton.Size = New-Object System.Drawing.Size(150, 40)
$repairButton.Location = New-Object System.Drawing.Point(10, 330)
$repairButton.Font = New-Object System.Drawing.Font("Segoe UI", 10, [System.Drawing.FontStyle]::Bold)
$form.Controls.Add($repairButton)

$closeButton = New-Object System.Windows.Forms.Button
$closeButton.Text = "Close"
$closeButton.Size = New-Object System.Drawing.Size(100, 40)
$closeButton.Location = New-Object System.Drawing.Point(430, 330)
$form.Controls.Add($closeButton)
$closeButton.Add_Click({ $form.Close() })

$repairButton.Add_Click({
    $repairButton.Enabled = $false
    $confirm = [System.Windows.Forms.MessageBox]::Show(
        "This will apply the lockdown policies and restart this computer. Continue?",
        "Confirm Repair", "YesNo", "Warning")
    if ($confirm -eq "Yes") {
        Invoke-Repair -Log $logBox
        Start-Sleep -Seconds 15
        Restart-Computer -Force
    } else {
        $logBox.AppendText("Repair cancelled.`r`n")
        $repairButton.Enabled = $true
    }
})

[void]$form.ShowDialog()
