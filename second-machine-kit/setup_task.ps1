<#
Register the daily WeChat export as a Windows Scheduled Task on THIS machine.

Runs daily at a chosen time, as the current user, "interactive only"
(no stored password, not elevated). It only reads local databases with
already-verified keys; it does not scan process memory.

Example:
  .\setup_task.ps1 `
    -Config "C:\Users\<you>\WeChatDailyExport\config-cipher\config.json" `
    -Base   "C:\Users\<you>\WeChatDailyExport" `
    -Time   "23:00"
#>
param(
  [Parameter(Mandatory = $true)][string]$Config,
  [Parameter(Mandatory = $true)][string]$Base,
  [string]$Time = "23:00",
  [string]$TaskName = "RionWeChatDailyExport",
  [string]$Python = ""
)
$ErrorActionPreference = "Stop"

if (-not $Python) {
  $Python = (Get-Command python -ErrorAction SilentlyContinue).Source
  if (-not $Python) { throw "Python not found on PATH; pass -Python 'C:\Path\to\python.exe'" }
}
$script = Join-Path $PSScriptRoot "daily_export.py"
foreach ($p in @($Python, $script, $Config)) {
  if (-not (Test-Path -LiteralPath $p)) { throw "Not found: $p" }
}

# Confirm the chosen Python has the SQLCipher driver before scheduling.
& $Python -c "import sqlcipher3" 2>$null
if ($LASTEXITCODE -ne 0) { throw "This Python lacks sqlcipher3; install it first (pip install sqlcipher3 zstandard)." }

$argline = '"{0}" --config "{1}" --base "{2}"' -f $script, $Config, $Base
$action  = New-ScheduledTaskAction -Execute $Python -Argument $argline
$trigger = New-ScheduledTaskTrigger -Daily -At $Time
$set     = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries `
             -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 1) `
             -MultipleInstances IgnoreNew
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
  -Settings $set -Principal $principal -Force | Out-Null

$info = Get-ScheduledTaskInfo -TaskName $TaskName
Write-Host ("Registered '{0}': daily {1}, next run {2}" -f $TaskName, $Time, $info.NextRunTime)
Write-Host "Run once now to test:  Start-ScheduledTask -TaskName $TaskName"
