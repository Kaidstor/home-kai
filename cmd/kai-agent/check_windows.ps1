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
$active = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object DestinationPrefix -eq $prefix)
$saved = @()
try {
    $saved = @(Get-NetRoute -DestinationPrefix $prefix -PolicyStore PersistentStore)
} catch {
    if ($_.FullyQualifiedErrorId -notlike 'CmdletizationQuery_NotFound_DestinationPrefix,*') { throw }
}
Write-Output "healthy=$healthy hub=$hub active=$($active.Count) persistent=$($saved.Count)"
if ($saved.Count) {
    if ($saved.Count -ne 1 -or $active.Count -ne 1) { throw 'Missing or ambiguous active route for persistent hub route' }
    $route = $saved[0]
    if ($route.ifIndex -ne $active[0].ifIndex -or $route.NextHop -ne $active[0].NextHop) {
        throw 'Active and persistent hub paths differ'
    }
    $gateway = Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -DestinationPrefix '0.0.0.0/0' |
        Where-Object { $_.ifIndex -eq $route.ifIndex -and $_.NextHop -eq $route.NextHop }
    if (!$gateway) { throw 'Persistent hub route does not match an active gateway' }
    Write-Output "interface=$($route.ifIndex) gateway=$($route.NextHop)"
}
if (!$healthy) { throw 'Tunnel probe failed' }
