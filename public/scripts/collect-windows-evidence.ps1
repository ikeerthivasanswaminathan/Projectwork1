<#
.SYNOPSIS
  Read-only Windows live evidence collector for ForensiFuse.
.DESCRIPTION
  Collects running processes (with SHA-256 executable hashes), active TCP connections,
  and recent Sysmon Operational events (when available) from the local Windows host.
  Outputs a single UTF-8 JSONL file ready to upload into ForensiFuse.

  Does NOT modify system state, registry, or processes, and makes NO network calls.
  Run PowerShell as Administrator for full executable paths, process owners, and Sysmon logs.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\collect-windows-evidence.ps1 -CaseId CASE-001 -MaxEvents 200
#>
[CmdletBinding()]
param(
  [string]$CaseId = "LIVE-$(Get-Date -Format 'yyyyMMdd-HHmm')",
  [string]$OutputPath = ".\forensifuse-live-$($env:COMPUTERNAME)-$(Get-Date -Format 'yyyyMMdd-HHmmss').jsonl",
  [int]$MaxEvents = 200,
  [switch]$SkipHashes
)

$ErrorActionPreference = 'SilentlyContinue'
$hostId = $env:COMPUTERNAME
$lines = New-Object System.Collections.Generic.List[string]
$hashCache = @{}
$procMap = @{}
$recCounter = 0

function New-RecordJson {
  param(
    [string]$RecordId,
    [string]$SourceChannel,
    [string]$SourceReference,
    [AllowNull()][string]$ActorGuid,
    [AllowNull()][string]$ImagePath,
    [AllowNull()][string]$ContentHash,
    [AllowNull()][string]$HashAlgo,
    [AllowNull()][string]$InstanceKey,
    [string]$ObjectRole,
    [string]$Facet,
    [int]$Polarity,
    [double]$Strength,
    [AllowNull()][string]$Timestamp,
    [AllowNull()][string]$Owner,
    [string]$EventKind
  )

  $obj = [ordered]@{
    record_id          = $RecordId
    case_id            = $CaseId
    host_id            = $hostId
    source_channel     = $SourceChannel
    source_reference   = $SourceReference
    actor_process_guid = if ($ActorGuid) { $ActorGuid } else { $null }
    image_path         = if ($ImagePath) { $ImagePath } else { $null }
    content_hash       = if ($ContentHash) { $ContentHash } else { $null }
    hash_algorithm     = if ($HashAlgo) { $HashAlgo } else { $null }
    instance_key       = if ($InstanceKey) { $InstanceKey } else { $null }
    object_role        = $ObjectRole
    facet              = $Facet
    polarity           = $Polarity
    strength           = $Strength
    timestamp          = if ($Timestamp) { $Timestamp } else { $null }
    timezone           = if ($Timestamp) { 'UTC' } else { $null }
    owner              = if ($Owner) { $Owner } else { $null }
    event_kind         = $EventKind
  }
  return ($obj | ConvertTo-Json -Compress -Depth 4)
}

function Get-CachedSha256 {
  param([string]$FilePath)
  if ($SkipHashes -or [string]::IsNullOrWhiteSpace($FilePath)) { return $null }
  if ($hashCache.ContainsKey($FilePath)) { return $hashCache[$FilePath] }
  if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
    $hashCache[$FilePath] = $null
    return $null
  }
  try {
    $h = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
    $hashCache[$FilePath] = $h
    return $h
  } catch {
    $hashCache[$FilePath] = $null
    return $null
  }
}

Write-Host "[ForensiFuse Collector] Host: $hostId | Case: $CaseId" -ForegroundColor Cyan

# 1. Running processes (via Win32_Process for ExecutablePath & CreationDate)
$procCount = 0
$cimProcs = Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue
if ($cimProcs) {
  foreach ($p in $cimProcs) {
    $recCounter++
    $procCount++
    $procId = [int]$p.ProcessId
    $image = if ($p.ExecutablePath) { [string]$p.ExecutablePath } else { [string]$p.Name }
    $created = if ($p.CreationDate) { $p.CreationDate.ToUniversalTime().ToString('o') } else { (Get-Date).ToUniversalTime().ToString('o') }
    $instKey = "pid-$procId-$created"
    $hash = Get-CachedSha256 -FilePath $p.ExecutablePath
    $owner = $null
    try {
      $ow = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop
      if ($ow.User) {
        $owner = if ($ow.Domain) { "$($ow.Domain)\$($ow.User)" } else { "$($ow.User)" }
      }
    } catch { }

    $procMap[$procId] = @{ Image = $image; Instance = $instKey; Hash = $hash; Owner = $owner }

    $lines.Add((New-RecordJson `
      -RecordId "live-proc-$recCounter" `
      -SourceChannel 'memory' `
      -SourceReference "win32_process:$procId" `
      -ActorGuid $instKey `
      -ImagePath $image `
      -ContentHash $hash `
      -HashAlgo $(if ($hash) { 'sha256' } else { $null }) `
      -InstanceKey $instKey `
      -ObjectRole 'process' `
      -Facet 'IOC' `
      -Polarity 0 `
      -Strength 0 `
      -Timestamp $created `
      -Owner $owner `
      -EventKind 'process_list'))
  }
}
Write-Host "  Collected $procCount process records." -ForegroundColor Gray

# 2. Active TCP network connections
$netCount = 0
$conns = Get-NetTCPConnection -State Established, Listen -ErrorAction SilentlyContinue
if ($conns) {
  foreach ($c in $conns) {
    $recCounter++
    $netCount++
    $ownPid = [int]$c.OwningProcess
    $meta = $procMap[$ownPid]
    $nowUtc = (Get-Date).ToUniversalTime().ToString('o')
    $lines.Add((New-RecordJson `
      -RecordId "live-net-$recCounter" `
      -SourceChannel 'memory' `
      -SourceReference "tcp:$($c.RemoteAddress):$($c.RemotePort)($($c.State))" `
      -ActorGuid $(if ($meta) { $meta.Instance } else { "pid-$ownPid" }) `
      -ImagePath $(if ($meta) { $meta.Image } else { $null }) `
      -ContentHash $(if ($meta) { $meta.Hash } else { $null }) `
      -HashAlgo $(if ($meta -and $meta.Hash) { 'sha256' } else { $null }) `
      -InstanceKey $(if ($meta) { $meta.Instance } else { "pid-$ownPid" }) `
      -ObjectRole 'network_socket' `
      -Facet 'NET' `
      -Polarity 0 `
      -Strength 0 `
      -Timestamp $nowUtc `
      -Owner $(if ($meta) { $meta.Owner } else { $null }) `
      -EventKind 'network_connect'))
  }
}
Write-Host "  Collected $netCount TCP connection records." -ForegroundColor Gray

# 3. Recent Sysmon Operational events (optional; requires Sysmon + permissions)
$sysmonCount = 0
$sysEvents = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents $MaxEvents -ErrorAction SilentlyContinue
if ($sysEvents) {
  foreach ($ev in $sysEvents) {
    $recCounter++
    $sysmonCount++
    [xml]$xml = $ev.ToXml()
    $dataMap = @{}
    foreach ($d in $xml.Event.EventData.Data) {
      if ($d.Name) { $dataMap[$d.Name] = [string]$d.'#text' }
    }
    $guid = if ($dataMap['ProcessGuid']) { $dataMap['ProcessGuid'] } elseif ($dataMap['SourceProcessGuid']) { $dataMap['SourceProcessGuid'] } else { $null }
    $image = if ($dataMap['Image']) { $dataMap['Image'] } elseif ($dataMap['SourceImage']) { $dataMap['SourceImage'] } else { $null }
    $user = $dataMap['User']
    $utc = if ($ev.TimeCreated) { $ev.TimeCreated.ToUniversalTime().ToString('o') } else { $null }
    $hash = $null
    $algo = $null
    if ($dataMap['Hashes']) {
      $pairs = $dataMap['Hashes'].Split(',')
      foreach ($pair in $pairs) {
        $kv = $pair.Split('=')
        if ($kv.Length -eq 2) {
          $k = $kv[0].Trim().ToLower()
          $v = $kv[1].Trim().ToLower()
          if ($k -eq 'sha256') { $algo = 'sha256'; $hash = $v; break }
          if (-not $hash) { $algo = $k; $hash = $v }
        }
      }
    }
    $eid = [int]$ev.Id
    $facet = if ($eid -eq 3) { 'NET' } elseif ($eid -eq 11 -or $eid -eq 15) { 'DROP' } elseif ($eid -eq 8 -or $eid -eq 10) { 'MEM' } else { 'IOC' }
    $role = if ($eid -eq 3) { 'network_socket' } elseif ($eid -eq 11 -or $eid -eq 15) { 'file' } elseif ($eid -eq 8 -or $eid -eq 10) { 'memory_region' } else { 'process' }

    $lines.Add((New-RecordJson `
      -RecordId "live-sysmon-$recCounter" `
      -SourceChannel 'sysmon' `
      -SourceReference "EventID-$eid#$($ev.RecordId)" `
      -ActorGuid $guid `
      -ImagePath $image `
      -ContentHash $hash `
      -HashAlgo $algo `
      -InstanceKey $guid `
      -ObjectRole $role `
      -Facet $facet `
      -Polarity 0 `
      -Strength 0 `
      -Timestamp $utc `
      -Owner $user `
      -EventKind "sysmon_eid_$eid"))
  }
  Write-Host "  Collected $sysmonCount Sysmon event records." -ForegroundColor Gray
} else {
  Write-Host "  Sysmon log unavailable or access denied (skipping; run as Admin if Sysmon is installed)." -ForegroundColor Yellow
}

# Write UTF-8 (no BOM) JSONL
$resolvedPath = [System.IO.Path]::GetFullPath((Join-Path (Get-Location).Path $OutputPath))
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllLines($resolvedPath, $lines, $utf8NoBom)

Write-Host ""
Write-Host "[Done] Wrote $($lines.Count) records to: $resolvedPath" -ForegroundColor Green
Write-Host "Upload this file into ForensiFuse -> Evidence Ingestion -> Standard Schema Upload." -ForegroundColor Cyan
