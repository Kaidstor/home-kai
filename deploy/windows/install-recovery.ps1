#Requires -RunAsAdministrator
param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$SHA256)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$name = 'HomeKai-RouteRecovery'
$dir = Join-Path $env:ProgramFiles 'HomeKai'
$exe = Join-Path $dir 'kai-agent.exe'
if ((Get-FileHash $Source).Hash -ne $SHA256) { throw 'Unexpected binary hash' }
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Copy-Item -LiteralPath $Source -Destination $exe -Force
if ((Get-FileHash $exe).Hash -ne $SHA256) { throw 'Installed binary hash mismatch' }
$action = New-ScheduledTaskAction -Execute $exe -Argument 'recover' -WorkingDirectory $dir
$boot = New-ScheduledTaskTrigger -AtStartup
$periodic = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes 2)
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $name -Action $action -Trigger @($boot,$periodic) -Settings $settings -User SYSTEM -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName $name
