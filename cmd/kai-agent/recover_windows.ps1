$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$service = 'WireGuardTunnel$home-kai'
$wg = "$env:ProgramFiles\WireGuard\wg.exe"
if ((Get-Service -Name $service).Status -ne 'Running') {
    Write-Output 'inactive'
    exit 0
}
$endpoints = @(& $wg show home-kai endpoints)
if ($LASTEXITCODE -ne 0 -or $endpoints.Count -ne 1 -or $endpoints[0] -notmatch '\s(\d+\.\d+\.\d+\.\d+):\d+$') {
    throw 'Expected a single IPv4 home-kai endpoint'
}
$hub = [ipaddress]::Parse($Matches[1]).IPAddressToString
$prefix = "$hub/32"
function Test-Tunnel {
    $probe = New-Object System.Net.NetworkInformation.Ping
    try {
        foreach ($attempt in 1..2) {
            try {
                if ($probe.Send('100.87.0.1',1200).Status -eq 'Success') { return $true }
            } catch [System.Net.NetworkInformation.PingException] {}
            Start-Sleep -Milliseconds 500
        }
        return $false
    } finally { $probe.Dispose() }
}
$healthy = Test-Tunnel
if ($healthy -and !$checkOnly) { Write-Output 'healthy'; exit 0 }
$physical = @(Get-NetAdapter -Physical | Where-Object Status -eq Up | Select-Object -ExpandProperty ifIndex)
$best = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore |
    Where-Object { $_.ifIndex -in $physical -and $_.NextHop -ne '0.0.0.0' } |
    Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
if (!$best) { throw 'No physical default gateway' }
$routes = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object DestinationPrefix -eq $prefix)
$current = @($routes | Where-Object { $_.ifIndex -eq $best.ifIndex -and $_.NextHop -eq $best.NextHop })
if ($checkOnly) {
    Write-Output "healthy=$healthy hub=$hub interface=$($best.ifIndex) gateway=$($best.NextHop) routes=$($routes.Count) matching=$($current.Count)"
    if (!$healthy) { exit 1 }
    exit 0
}
if (Test-Tunnel) { Write-Output 'healthy'; exit 0 }
if ($routes.Count -gt 1) { throw 'Ambiguous hub routes' }
$old = $null
if ($routes.Count) {
    $old = @{ DestinationPrefix=$prefix; InterfaceIndex=$routes[0].ifIndex; NextHop=$routes[0].NextHop; PolicyStore='ActiveStore' }
    Remove-NetRoute @old -Confirm:$false
}
$params = @{ DestinationPrefix=$prefix; InterfaceIndex=$best.ifIndex; NextHop=$best.NextHop; PolicyStore='ActiveStore' }
$added = $false
try {
    New-NetRoute @params -RouteMetric 1 | Out-Null
    $added = $true
    if (!(Test-Tunnel)) { throw 'Tunnel unavailable after route refresh' }
    Write-Output 'recovered_route'
} catch {
    if ($added) { Remove-NetRoute @params -Confirm:$false -ErrorAction Continue }
    if ($old) { New-NetRoute @old -RouteMetric $routes[0].RouteMetric | Out-Null }
    throw
}
