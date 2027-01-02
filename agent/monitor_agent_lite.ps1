# 服务器监控 Agent · Windows 低配版（纯 PowerShell 3.0+，无需 Python）
#
# 适用：Windows 7 SP1（WMF 3.0+ 与 KB3140245）、Windows Server 2008 R2 / 2012 / 2012 R2 / 2016 / 2019 / 2022 / 2025、
# Windows 10 / 11 等不方便安装 Python 3.6+ 的设备。仅支持主动推送（push）模式。
#
# 采集范围：系统信息、CPU、内存/页面文件、逻辑磁盘、网络累计流量、TCP 已建立连接、开机时长、
# 进程数、内存占用前 10 进程、设备类型（笔记本/台式机/服务器）。不采集服务、容器、端口、应用与数据库发现。
# 不调用 Add-Type / C# 编译器；优先使用 CIM，失败时回退 WMI；强制启用 TLS 1.2。

[CmdletBinding()]
param(
  [ValidateSet("enroll","run","once","status","uninstall-service")][string]$Action = "status",
  [string]$Config = "",
  [string]$Server = "",
  [string]$Token = "",
  [int]$Interval = 300,
  [string]$ServerAlt = "",
  [string]$Proxy = "",
  [switch]$Insecure,
  [switch]$NoService,
  [switch]$Push
)

$ErrorActionPreference = "Stop"
$SCRIPT:AGENT_VERSION = "2.52.8-lite"
$SCRIPT:MIN_INTERVAL = 60
$SCRIPT:MAX_INTERVAL = 3600
$SCRIPT:MAX_SPOOL = 50
$SCRIPT:TASK_NAME = "MonitorAgent"
$SCRIPT:SCRIPT_PATH = if ($PSCommandPath) { $PSCommandPath } else { $MyInvocation.MyCommand.Path }

# 启用 TLS 1.2（3072），兼容老旧 Windows（Win7 / 2008 R2 / 2012 R2 / 2016 / 未更新 Win10）
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 } catch { }

function Get-DefaultBaseDir {
  if ($env:ProgramData) { return (Join-Path $env:ProgramData "MonitorAgent") }
  return "C:\ProgramData\MonitorAgent"
}

function Get-ConfigPath {
  if ($Config) { return $Config }
  if ($env:MONITOR_AGENT_CONFIG) { return $env:MONITOR_AGENT_CONFIG }
  return (Join-Path (Get-DefaultBaseDir) "agent.json")
}

function Get-StateDir($cfg) {
  if ($cfg -and $cfg.ContainsKey("state_dir") -and $cfg["state_dir"]) { return [string]$cfg["state_dir"] }
  return (Join-Path (Get-DefaultBaseDir) "state")
}

function Get-NowEpoch {
  $epoch = New-Object DateTime 1970, 1, 1, 0, 0, 0, ([DateTimeKind]::Utc)
  return [int64][Math]::Floor(([DateTime]::UtcNow - $epoch).TotalSeconds)
}

function Clip-Int([int]$v, [int]$lo, [int]$hi) {
  if ($v -lt $lo) { return $lo }
  if ($v -gt $hi) { return $hi }
  return $v
}

function Format-HumanBytes([double]$n) {
  $val = [double]$n
  if ($val -lt 0) { $val = 0 }
  foreach ($unit in @("B", "K", "M", "G", "T")) {
    if ($val -lt 1024 -or $unit -eq "T") {
      return ("{0:0}{1}" -f [Math]::Round($val, 0), $unit)
    }
    $val = $val / 1024.0
  }
  return ("{0:0}T" -f [Math]::Round($val, 0))
}

function Format-Uptime([int64]$sec) {
  if ($sec -le 0) { return "" }
  $d = [int][Math]::Floor($sec / 86400)
  $rem = $sec % 86400
  $h = [int][Math]::Floor($rem / 3600)
  $m = [int][Math]::Floor(($rem % 3600) / 60)
  if ($d -gt 0) { return ("$d 天 $h 小时") }
  if ($h -gt 0) { return ("$h 小时 $m 分钟") }
  if ($m -lt 1) { $m = 1 }
  return ("$m 分钟")
}

function ConvertTo-AgentHash($obj) {
  if ($null -eq $obj) { return $null }
  if ($obj -is [System.Collections.IDictionary]) {
    $h = @{}
    foreach ($k in $obj.Keys) { $h[[string]$k] = ConvertTo-AgentHash $obj[$k] }
    return $h
  }
  if ($obj -is [System.Collections.IEnumerable] -and -not ($obj -is [string])) {
    $arr = New-Object System.Collections.ArrayList
    foreach ($x in $obj) { [void]$arr.Add((ConvertTo-AgentHash $x)) }
    return ,([object[]]$arr.ToArray())
  }
  if ($obj -is [System.Management.Automation.PSObject] -and $obj.PSObject.Properties.Count -gt 0 -and -not ($obj -is [string]) -and -not ($obj -is [ValueType])) {
    $h = @{}
    foreach ($p in $obj.PSObject.Properties) { $h[[string]$p.Name] = ConvertTo-AgentHash $p.Value }
    return $h
  }
  return $obj
}

function Write-Utf8NoBom([string]$path, [string]$text) {
  $dir = Split-Path -Parent $path
  if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
  $enc = New-Object System.Text.UTF8Encoding($false)
  [System.IO.File]::WriteAllText($path, $text, $enc)
}

function Read-Utf8Text([string]$path) {
  return [System.IO.File]::ReadAllText($path, [System.Text.Encoding]::UTF8)
}

function Load-AgentConfig([string]$path) {
  if (-not (Test-Path $path)) {
    Write-Host ("错误：找不到配置文件 {0}，请先执行 enroll" -f $path)
    exit 1
  }
  $raw = Read-Utf8Text $path
  $obj = $raw | ConvertFrom-Json
  return (ConvertTo-AgentHash $obj)
}

function Save-AgentConfig([string]$path, [hashtable]$cfg) {
  $copy = @{}
  foreach ($k in $cfg.Keys) {
    if ($k -eq "_path") { continue }
    $copy[$k] = $cfg[$k]
  }
  $json = $copy | ConvertTo-Json -Depth 6
  Write-Utf8NoBom $path $json
}

function Clean-Urls($values, [int]$limit = 5) {
  $out = New-Object System.Collections.ArrayList
  if ($null -eq $values) { return [object[]]@() }
  foreach ($v in @($values)) {
    if ($null -eq $v) { continue }
    foreach ($part in ([string]$v -split ",")) {
      $u = $part.Trim().TrimEnd("/")
      if ($u -and ($u -match "^https?://[A-Za-z0-9._:\[\]-]+") -and -not $out.Contains($u)) {
        [void]$out.Add($u)
        if ($out.Count -ge $limit) { return [object[]]$out.ToArray() }
      }
    }
  }
  return [object[]]$out.ToArray()
}

function Get-ServerCandidates([hashtable]$cfg) {
  $raw = New-Object System.Collections.ArrayList
  if ($cfg.ContainsKey("_active_url") -and $cfg["_active_url"]) { [void]$raw.Add($cfg["_active_url"]) }
  if ($cfg.ContainsKey("server_url") -and $cfg["server_url"]) { [void]$raw.Add($cfg["server_url"]) }
  if ($cfg.ContainsKey("local_server_urls") -and $cfg["local_server_urls"]) {
    foreach ($u in @($cfg["local_server_urls"])) { [void]$raw.Add($u) }
  }
  if ($cfg.ContainsKey("server_urls") -and $cfg["server_urls"]) {
    foreach ($u in @($cfg["server_urls"])) { [void]$raw.Add($u) }
  }
  return (Clean-Urls $raw 7)
}

function Test-Reached([int]$code) {
  return ($code -ne 0 -and $code -ne 502 -and $code -ne 503 -and $code -ne 504)
}

function ConvertFrom-JsonSafe([string]$raw) {
  try {
    if (-not $raw) { return @{} }
    return (ConvertTo-AgentHash ($raw | ConvertFrom-Json))
  } catch {
    $snip = if ($raw -and $raw.Length -gt 300) { $raw.Substring(0, 300) } else { [string]$raw }
    return @{ error = $snip }
  }
}

function Invoke-AgentJson([string]$url, [hashtable]$payload, [hashtable]$headers = @{}, [int]$timeoutMs = 30000, [bool]$useInsecure = $false, [string]$proxyUrl = "") {
  $json = $payload | ConvertTo-Json -Depth 6 -Compress
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
  $oldCb = $null
  $cbChanged = $false
  try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
  } catch { }
  $req = [System.Net.HttpWebRequest]::Create($url)
  $req.Method = "POST"
  $req.ContentType = "application/json; charset=utf-8"
  $req.Accept = "application/json"
  $req.UserAgent = "monitor-agent-lite/" + $SCRIPT:AGENT_VERSION
  $req.Timeout = $timeoutMs
  $req.ReadWriteTimeout = $timeoutMs
  $req.ContentLength = $bytes.Length
  foreach ($hk in $headers.Keys) {
    $req.Headers.Add([string]$hk, [string]$headers[$hk])
  }
  if ($proxyUrl -eq "direct") {
    $req.Proxy = New-Object System.Net.WebProxy
  } elseif ($proxyUrl) {
    $req.Proxy = New-Object System.Net.WebProxy($proxyUrl)
  }
  if ($useInsecure) {
    try {
      $oldCb = [Net.ServicePointManager]::ServerCertificateValidationCallback
      [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
      $cbChanged = $true
    } catch { }
    try {
      $req.ServerCertificateValidationCallback = { $true }
    } catch { }
  }
  try {
    $s = $req.GetRequestStream()
    try { $s.Write($bytes, 0, $bytes.Length) } finally { $s.Close() }
    $resp = $req.GetResponse()
    try {
      $rs = $resp.GetResponseStream()
      $sr = New-Object System.IO.StreamReader($rs, [System.Text.Encoding]::UTF8)
      try { $body = $sr.ReadToEnd() } finally { $sr.Close(); $rs.Close() }
      return @{ code = [int]$resp.StatusCode; body = $body }
    } finally { $resp.Close() }
  } catch [System.Net.WebException] {
    $ex = $_.Exception
    if ($ex.Response) {
      $resp = $ex.Response
      try {
        $code = [int]$resp.StatusCode
        $rs = $resp.GetResponseStream()
        $sr = New-Object System.IO.StreamReader($rs, [System.Text.Encoding]::UTF8)
        try { $body = $sr.ReadToEnd() } finally { $sr.Close(); $rs.Close() }
        return @{ code = $code; body = $body }
      } finally { $resp.Close() }
    }
    return @{ code = 0; body = [string]$ex.Message }
  } catch {
    return @{ code = 0; body = [string]$_.Exception.Message }
  } finally {
    if ($cbChanged) {
      try { [Net.ServicePointManager]::ServerCertificateValidationCallback = $oldCb } catch { }
    }
  }
}

function Invoke-PlatformPost([hashtable]$cfg, [string]$path, [hashtable]$payload, [int]$timeoutMs = 30000) {
  $hdr = @{ Authorization = ("Bearer {0}.{1}" -f $cfg["agent_id"], $cfg["secret"]) }
  $useInsecure = [bool]($cfg.ContainsKey("insecure") -and $cfg["insecure"])
  $proxyUrl = if ($cfg.ContainsKey("proxy")) { [string]$cfg["proxy"] } else { "" }
  $res = @{ code = 0; body = "no server" }
  foreach ($base in (Get-ServerCandidates $cfg)) {
    $res = Invoke-AgentJson ($base + $path) $payload $hdr $timeoutMs $useInsecure $proxyUrl
    if (Test-Reached ([int]$res.code)) {
      $active = if ($cfg.ContainsKey("_active_url")) { [string]$cfg["_active_url"] } else { "" }
      if ($active -ne $base) {
        if ($active) { Write-Host ("上报地址切换为 {0}" -f $base) }
        $cfg["_active_url"] = $base
        if ($cfg.ContainsKey("_path") -and $cfg["_path"]) {
          try { Save-AgentConfig $cfg["_path"] $cfg } catch { }
        }
      }
      return $res
    }
  }
  return $res
}

function Get-WinObj([string]$className, [string]$filter = "") {
  if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) {
    try {
      $rows = if ($filter) { Get-CimInstance -ClassName $className -Filter $filter -ErrorAction Stop } else { Get-CimInstance -ClassName $className -ErrorAction Stop }
      return ,([object[]]@($rows | Where-Object { $null -ne $_ }))
    } catch { }
  }
  if (Get-Command Get-WmiObject -ErrorAction SilentlyContinue) {
    try {
      $rows = if ($filter) { Get-WmiObject -Class $className -Filter $filter -ErrorAction Stop } else { Get-WmiObject -Class $className -ErrorAction Stop }
      return ,([object[]]@($rows | Where-Object { $null -ne $_ }))
    } catch { }
  }
  return ,([object[]]@())
}

function Get-PrimaryIp {
  try {
    $ifaces = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()
    $fallback = ""
    foreach ($ni in $ifaces) {
      if ($ni.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
      $t = $ni.NetworkInterfaceType.ToString()
      if ($t -match "Loopback|Tunnel") { continue }
      $props = $ni.GetIPProperties()
      $hasGw = $false
      foreach ($gw in $props.GatewayAddresses) {
        if ($gw.Address -and $gw.Address.ToString() -ne "0.0.0.0") { $hasGw = $true; break }
      }
      foreach ($ua in $props.UnicastAddresses) {
        if ($ua.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
          $ip = $ua.Address.ToString()
          if ($ip.StartsWith("127.") -or $ip.StartsWith("169.254.")) { continue }
          if ($hasGw) { return $ip }
          if (-not $fallback) { $fallback = $ip }
        }
      }
    }
    return $fallback
  } catch {
    return ""
  }
}

function Get-NetStats {
  $rx = [int64]0
  $tx = [int64]0
  $names = New-Object System.Collections.ArrayList
  try {
    $ifaces = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()
    foreach ($ni in $ifaces) {
      if ($ni.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
      $t = $ni.NetworkInterfaceType.ToString()
      if ($t -match "Loopback|Tunnel") { continue }
      try {
        $st = $ni.GetIPStatistics()
        $rx += [int64]$st.BytesReceived
        $tx += [int64]$st.BytesSent
        if ($names.Count -lt 20) { [void]$names.Add([string]$ni.Name) }
      } catch {
        try {
          $st = $ni.GetIPv4Statistics()
          $rx += [int64]$st.BytesReceived
          $tx += [int64]$st.BytesSent
          if ($names.Count -lt 20) { [void]$names.Add([string]$ni.Name) }
        } catch { }
      }
    }
  } catch { }
  if ($rx -eq 0 -and $tx -eq 0) {
    try {
      $lines = & netstat -e 2>$null
      foreach ($line in $lines) {
        $p = ($line.Trim() -split "\s+")
        if ($p.Count -ge 3 -and $p[0].ToLower() -eq "bytes") {
          $rx = [int64]$p[1]
          $tx = [int64]$p[2]
          if ($names.Count -eq 0) { [void]$names.Add("*") }
          break
        }
      }
    } catch { }
  }
  return @{ rx = $rx; tx = $tx; ifaces = [object[]]$names.ToArray() }
}

function Get-TcpEstCount {
  try {
    $conns = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpConnections()
    $n = 0
    foreach ($c in $conns) {
      if ($c.State -eq [System.Net.NetworkInformation.TcpState]::Established) { $n++ }
    }
    return $n
  } catch {
    return 0
  }
}

function Get-AgentDisks {
  $list = New-Object System.Collections.ArrayList
  $rows = Get-WinObj "Win32_LogicalDisk" "DriveType=3"
  foreach ($d in $rows) {
    $sz = [double]$d.Size
    if ($sz -le 0) { continue }
    $free = [double]$d.FreeSpace
    $used = $sz - $free
    if ($used -lt 0) { $used = 0 }
    $p = [int][Math]::Round(($used * 100.0) / $sz, 0)
    $mnt = ([string]$d.DeviceID).Trim()
    if (-not $mnt) { continue }
    [void]$list.Add(@{
      mount = $mnt
      size = (Format-HumanBytes $sz)
      used = (Format-HumanBytes $used)
      pct = ("$p%")
    })
  }
  if ($list.Count -gt 1) {
    $sorted = New-Object System.Collections.ArrayList
    foreach ($item in ($list | Sort-Object { if ($_.mount -ieq "C:") { "0" } else { "1_" + $_.mount } })) {
      [void]$sorted.Add($item)
    }
    $list = $sorted
  }
  if ($list.Count -gt 24) { return [object[]]($list.GetRange(0, 24).ToArray()) }
  return [object[]]$list.ToArray()
}

function Get-AgentCpuPct {
  try {
    $perf = Get-WinObj "Win32_PerfFormattedData_PerfOS_Processor" "Name='_Total'"
    if ($perf -and $perf.Count -gt 0 -and $null -ne $perf[0].PercentProcessorTime) {
      $v = [double]$perf[0].PercentProcessorTime
      if ($v -lt 0) { $v = 0 }
      if ($v -gt 100) { $v = 100 }
      return [Math]::Round($v, 1)
    }
  } catch { }
  try {
    $procs = Get-WinObj "Win32_Processor"
    if ($procs -and $procs.Count -gt 0) {
      $sum = 0.0; $cnt = 0
      foreach ($p in $procs) {
        if ($null -ne $p.LoadPercentage) { $sum += [double]$p.LoadPercentage; $cnt++ }
      }
      if ($cnt -gt 0) {
        $v = $sum / $cnt
        if ($v -lt 0) { $v = 0 }
        if ($v -gt 100) { $v = 100 }
        return [Math]::Round($v, 1)
      }
    }
  } catch { }
  return 0.0
}

function Get-AgentTopProcs([double]$memTotalMb) {
  $list = New-Object System.Collections.ArrayList
  if ($memTotalMb -le 0) { $memTotalMb = 1 }
  try {
    $all = Get-Process -ErrorAction SilentlyContinue | Sort-Object WorkingSet64 -Descending | Select-Object -First 10
    foreach ($p in @($all)) {
      if ($null -eq $p) { continue }
      $mb = ([double]$p.WorkingSet64) / 1048576.0
      $mp = ($mb * 100.0) / $memTotalMb
      if ($mp -gt 100) { $mp = 100 }
      [void]$list.Add(@{
        pid = [string]$p.Id
        name = ([string]$p.ProcessName + ".exe")
        cpu = "0.0"
        mem = ("{0:0.0}" -f $mp)
      })
    }
  } catch { }
  return [object[]]$list.ToArray()
}

function Get-AgentIdentity {
  $hn = $env:COMPUTERNAME
  if (-not $hn) { try { $hn = [Net.Dns]::GetHostName() } catch { $hn = "windows" } }
  $osCaption = "Windows"
  $osVer = ""
  $osList = Get-WinObj "Win32_OperatingSystem"
  if ($osList -and $osList.Count -gt 0) {
    $o = $osList[0]
    if ($o.Caption) { $osCaption = ([string]$o.Caption).Trim() }
    if ($o.Version) { $osVer = ([string]$o.Version).Trim() }
  }
  $fullOs = if ($osVer -and $osCaption -notlike "*$osVer*") { "$osCaption $osVer" } else { $osCaption }
  if ($fullOs.Length -gt 80) { $fullOs = $fullOs.Substring(0, 80) }
  $arch = if ($env:PROCESSOR_ARCHITECTURE) { [string]$env:PROCESSOR_ARCHITECTURE } else { "" }
  if ($arch.Length -gt 20) { $arch = $arch.Substring(0, 20) }
  if ($osVer.Length -gt 80) { $osVer = $osVer.Substring(0, 80) }
  return @{
    hostname = $hn
    os = $fullOs
    arch = $arch
    kernel = $osVer
    version = $SCRIPT:AGENT_VERSION
  }
}

function Get-AgentSnapshot([hashtable]$cfg) {
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $id = Get-AgentIdentity
  $iv = if ($cfg -and $cfg.ContainsKey("interval") -and $cfg["interval"]) { [int]$cfg["interval"] } else { 300 }
  $memTotal = 0; $memFree = 0; $memUsed = 0; $swapTotal = 0; $swapUsed = 0
  $uptimeSec = [int64]0
  $deviceType = "server"

  $osList = Get-WinObj "Win32_OperatingSystem"
  if ($osList -and $osList.Count -gt 0) {
    $o = $osList[0]
    if ($o.TotalVisibleMemorySize) {
      $memTotal = [int][Math]::Floor(([double]$o.TotalVisibleMemorySize) / 1024.0)
      $memFree = [int][Math]::Floor(([double]$o.FreePhysicalMemory) / 1024.0)
      $memUsed = $memTotal - $memFree
      if ($memUsed -lt 0) { $memUsed = 0 }
    }
    if ($o.TotalVirtualMemorySize -and $o.TotalVisibleMemorySize) {
      $tPage = [int][Math]::Floor(([double]$o.TotalVirtualMemorySize - [double]$o.TotalVisibleMemorySize) / 1024.0)
      $fPage = [int][Math]::Floor(([double]$o.FreeVirtualMemory - [double]$o.FreePhysicalMemory) / 1024.0)
      if ($tPage -gt 0) {
        $swapTotal = $tPage
        $swapUsed = $tPage - $fPage
        if ($swapUsed -lt 0) { $swapUsed = 0 }
        if ($swapUsed -gt $swapTotal) { $swapUsed = $swapTotal }
      }
    }
    if ($o.LastBootUpTime) {
      try {
        if ($o.LastBootUpTime -is [datetime]) {
          $boot = $o.LastBootUpTime.ToUniversalTime()
        } else {
          $boot = [System.Management.ManagementDateTimeConverter]::ToDateTime([string]$o.LastBootUpTime).ToUniversalTime()
        }
        $uptimeSec = [int64][Math]::Floor(([DateTime]::UtcNow - $boot).TotalSeconds)
        if ($uptimeSec -lt 0) { $uptimeSec = 0 }
      } catch { }
    }
    if ($o.ProductType -eq 1) {
      $batt = Get-WinObj "Win32_Battery"
      $deviceType = if ($batt -and $batt.Count -gt 0) { "laptop" } else { "desktop" }
    }
  }

  $memPct = if ($memTotal -gt 0) { [Math]::Round(($memUsed * 100.0) / $memTotal, 1) } else { 0.0 }
  $swapPct = if ($swapTotal -gt 0) { [Math]::Round(($swapUsed * 100.0) / $swapTotal, 1) } else { 0.0 }
  $disks = [object[]]@(Get-AgentDisks)
  $net = Get-NetStats
  $procCount = 0
  try { $procCount = @(Get-Process -ErrorAction SilentlyContinue).Count } catch { }
  $topProcs = [object[]]@(Get-AgentTopProcs $memTotal)
  $cpus = 1
  try { if ([Environment]::ProcessorCount -gt 0) { $cpus = [int][Environment]::ProcessorCount } } catch { }

  $snap = @{
    kind = "agent"
    os = $id.os
    hostname = $id.hostname
    kernel = $id.kernel
    arch = $id.arch
    ip = (Get-PrimaryIp)
    agent = @{
      version = $SCRIPT:AGENT_VERSION
      mode = "push"
      interval = $iv
      edition = "lite"
    }
    load1 = 0.0
    load5 = 0.0
    load15 = 0.0
    cpus = $cpus
    cpu_pct = (Get-AgentCpuPct)
    uptime_sec = $uptimeSec
    uptime = (Format-Uptime $uptimeSec)
    mem_total = $memTotal
    mem_used = $memUsed
    mem_free = $memFree
    mem_pct = $memPct
    swap_total = $swapTotal
    swap_used = $swapUsed
    swap_pct = $swapPct
    disks = $disks
    net_rx_bytes = [int64]$net.rx
    net_tx_bytes = [int64]$net.tx
    net_ifaces = [object[]]@($net.ifaces)
    tcp_est = (Get-TcpEstCount)
    procs = $procCount
    top_procs = $topProcs
    users = [object[]]@()
    services = [object[]]@()
    failed_services = [object[]]@()
    ssh = "unknown"
    ports = [object[]]@()
    containers = [object[]]@()
    apps = [object[]]@()
    databases = [object[]]@()
    sqlite = [object[]]@()
    watch = [object[]]@()
    reboot_pending = $false
    stopped_auto = [object[]]@()
    device_type = $deviceType
  }
  if ($disks.Count -gt 0) {
    $snap["disk_total"] = $disks[0].size
    $snap["disk_used"] = $disks[0].used
    $snap["disk_pct"] = $disks[0].pct
  } else {
    $snap["disk_pct"] = "?"
  }
  $sw.Stop()
  $snap["collect_ms"] = [int]$sw.ElapsedMilliseconds
  return $snap
}

function Write-LastState([hashtable]$cfg, [bool]$ok, [string]$message) {
  $dir = Get-StateDir $cfg
  try {
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $obj = @{ ts = (Get-NowEpoch); ok = $ok; message = $message }
    Write-Utf8NoBom (Join-Path $dir "last.json") ($obj | ConvertTo-Json -Compress)
  } catch { }
}

function Save-Spool([hashtable]$cfg, [hashtable]$payload) {
  $dir = Join-Path (Get-StateDir $cfg) "spool"
  try {
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $files = @(Get-ChildItem -Path $dir -Filter "*.json" -ErrorAction SilentlyContinue | Sort-Object Name)
    while ($files.Count -ge $SCRIPT:MAX_SPOOL) {
      Remove-Item -Force -Path $files[0].FullName -ErrorAction SilentlyContinue
      $files = @($files | Select-Object -Skip 1)
    }
    $aid = [string]$cfg["agent_id"]
    $short = if ($aid.Length -ge 6) { $aid.Substring(0, 6) } else { $aid }
    $name = Join-Path $dir ("{0}-{1}.json" -f $payload["ts"], $short)
    Write-Utf8NoBom $name ($payload | ConvertTo-Json -Depth 6 -Compress)
  } catch { }
}

function Flush-Spool([hashtable]$cfg, [int]$limit = 3) {
  $dir = Join-Path (Get-StateDir $cfg) "spool"
  if (-not (Test-Path $dir)) { return 0 }
  $files = @(Get-ChildItem -Path $dir -Filter "*.json" -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -First $limit)
  $sent = 0
  foreach ($f in $files) {
    try {
      $payload = ConvertTo-AgentHash ((Read-Utf8Text $f.FullName) | ConvertFrom-Json)
    } catch {
      Remove-Item -Force -Path $f.FullName -ErrorAction SilentlyContinue
      continue
    }
    $res = Invoke-PlatformPost $cfg "/api/agent/report" $payload
    $code = [int]$res.code
    if ($code -eq 200) {
      $sent++
      Remove-Item -Force -Path $f.FullName -ErrorAction SilentlyContinue
    } elseif ($code -eq 401 -or $code -eq 403 -or $code -eq 410) {
      $body = ConvertFrom-JsonSafe $res.body
      $em = if ($body.ContainsKey("error")) { $body["error"] } else { $code }
      Write-Host ("上报被拒绝：{0}" -f $em)
      return $sent
    } else {
      break
    }
  }
  return $sent
}

function Apply-ServerConfig([hashtable]$cfg, [hashtable]$body) {
  if ($null -eq $body) { return $false }
  $changed = $false
  if ($body.ContainsKey("interval") -and $null -ne $body["interval"]) {
    try {
      $iv = [int]$body["interval"]
      if ($iv -ge $SCRIPT:MIN_INTERVAL -and $iv -le $SCRIPT:MAX_INTERVAL -and $iv -ne [int]$cfg["interval"]) {
        $cfg["interval"] = $iv
        $changed = $true
      }
    } catch { }
  }
  if ($body.ContainsKey("server_urls") -and $null -ne $body["server_urls"]) {
    $primary = ([string]$cfg["server_url"]).TrimEnd("/")
    $alts = New-Object System.Collections.ArrayList
    foreach ($u in (Clean-Urls $body["server_urls"] 5)) {
      if ($u -ne $primary) { [void]$alts.Add($u) }
    }
    $curStr = if ($cfg.ContainsKey("server_urls") -and $cfg["server_urls"]) { (@($cfg["server_urls"]) -join ",") } else { "" }
    $newStr = ($alts.ToArray() -join ",")
    if ($curStr -ne $newStr) {
      $cfg["server_urls"] = [object[]]$alts.ToArray()
      $changed = $true
    }
  }
  if ($changed -and $cfg.ContainsKey("_path") -and $cfg["_path"]) {
    try { Save-AgentConfig $cfg["_path"] $cfg } catch { }
  }
  return $changed
}

function Build-ReportPayload([hashtable]$cfg, [hashtable]$data) {
  return @{
    agent_id = [string]$cfg["agent_id"]
    ts = (Get-NowEpoch)
    version = $SCRIPT:AGENT_VERSION
    hostname = [string]$data["hostname"]
    os = [string]$data["os"]
    arch = [string]$data["arch"]
    kernel = [string]$data["kernel"]
    data = $data
    logs = [object[]]@()
  }
}

function Install-LiteTask([string]$cfgPath) {
  $scriptPath = $SCRIPT:SCRIPT_PATH
  $tr = 'powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $scriptPath + '" -Action run -Config "' + $cfgPath + '"'
  $trEsc = $tr.Replace('"', '\"')
  & schtasks /Create /TN $SCRIPT:TASK_NAME /TR $trEsc /SC ONSTART /RU SYSTEM /RL HIGHEST /F 2>&1 | Out-Null
  if ($LASTEXITCODE -ne 0) {
    return @{ ok = $false; msg = "创建计划任务失败（请确认以管理员身份运行）" }
  }
  & schtasks /Run /TN $SCRIPT:TASK_NAME 2>&1 | Out-Null
  return @{ ok = $true; msg = ("已创建计划任务 {0}（开机启动，SYSTEM 账号）" -f $SCRIPT:TASK_NAME) }
}

function Uninstall-LiteTask {
  $oldPref = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    & schtasks /End /TN $SCRIPT:TASK_NAME 2>$null | Out-Null
    & schtasks /Delete /TN $SCRIPT:TASK_NAME /F 2>$null | Out-Null
  } finally {
    $ErrorActionPreference = $oldPref
  }
  Write-Host ("已停止并删除计划任务 {0}" -f $SCRIPT:TASK_NAME)
}

function Invoke-Enroll {
  $srv = ([string]$Server).Trim().TrimEnd("/")
  if ($srv -notmatch "^https?://") { Write-Host "错误：-Server 需要完整地址，如 https://monitor.example.com"; exit 1 }
  if ($Token -notmatch "^agt_[A-Za-z0-9_-]{20,80}$") { Write-Host "错误：-Token 格式不正确，请从控制台“监控 Agent”页复制完整命令"; exit 1 }
  $id = Get-AgentIdentity
  $payload = @{
    token = $Token
    mode = "push"
    pull_port = 9100
    hostname = $id.hostname
    os = $id.os
    arch = $id.arch
    kernel = $id.kernel
    version = $SCRIPT:AGENT_VERSION
  }
  $alts = New-Object System.Collections.ArrayList
  foreach ($u in (Clean-Urls ($ServerAlt -split ",") 5)) {
    if ($u -ne $srv) { [void]$alts.Add($u) }
  }
  $cands = New-Object System.Collections.ArrayList
  [void]$cands.Add($srv)
  foreach ($u in $alts) { [void]$cands.Add($u) }

  $res = @{ code = 0; body = "no server" }
  $reachedBase = ""
  foreach ($base in $cands) {
    $res = Invoke-AgentJson ($base + "/api/agent/enroll") $payload @{} 30000 ([bool]$Insecure) $Proxy
    if (Test-Reached ([int]$res.code)) { $reachedBase = $base; break }
  }
  $body = ConvertFrom-JsonSafe $res.body
  if ([int]$res.code -ne 200) {
    $em = if ($body.ContainsKey("error")) { $body["error"] } else { $res.body }
    Write-Host ("错误：接入失败（{0}）：{1}" -f $res.code, $em)
    exit 1
  }
  $cfgPath = Get-ConfigPath
  $srvIv = if ($body.ContainsKey("interval") -and $body["interval"]) { [int]$body["interval"] } else { 300 }
  $iv = if ($Interval -gt 0 -and $PSBoundParameters.ContainsKey("Interval")) { $Interval } else { $srvIv }
  $iv = Clip-Int $iv $SCRIPT:MIN_INTERVAL $SCRIPT:MAX_INTERVAL
  $cfg = @{
    server_url = $srv
    agent_id = [string]$body["agent_id"]
    secret = [string]$body["secret"]
    server_id = if ($body.ContainsKey("server_id")) { [string]$body["server_id"] } else { "" }
    mode = "push"
    edition = "lite"
    interval = $iv
    insecure = [bool]$Insecure
    state_dir = (Join-Path (Split-Path -Parent $cfgPath) "state")
  }
  $srvAlts = New-Object System.Collections.ArrayList
  if ($body.ContainsKey("server_urls") -and $body["server_urls"]) {
    foreach ($u in (Clean-Urls $body["server_urls"] 5)) {
      if ($u -ne $srv) { [void]$srvAlts.Add($u) }
    }
  }
  $localAlts = New-Object System.Collections.ArrayList
  foreach ($u in $alts) {
    if (-not $srvAlts.Contains($u)) { [void]$localAlts.Add($u) }
  }
  if ($localAlts.Count -gt 0) { $cfg["local_server_urls"] = [object[]]$localAlts.ToArray() }
  if ($srvAlts.Count -gt 0) { $cfg["server_urls"] = [object[]]$srvAlts.ToArray() }
  if ($reachedBase -and $reachedBase -ne $srv) { $cfg["_active_url"] = $reachedBase }
  if ($Proxy) { $cfg["proxy"] = $Proxy }
  Save-AgentConfig $cfgPath $cfg

  Write-Host "接入成功（低配版 Windows Agent）："
  Write-Host ("  监控对象   {0}（{1}）" -f $body["name"], $cfg["server_id"])
  Write-Host ("  配置文件   {0}" -f $cfgPath)
  Write-Host ("  上报方式   主动推送，每 {0} 秒" -f $iv)
  if ($NoService) {
    Write-Host "未安装开机计划任务（-NoService）。"
    exit 0
  }
  $tr = Install-LiteTask $cfgPath
  if ($tr.ok) {
    Write-Host ("  开机服务   {0}" -f $tr.msg)
    exit 0
  } else {
    Write-Host ("  开机服务未安装：{0}" -f $tr.msg)
    exit 1
  }
}

function Invoke-Run {
  $cfgPath = Get-ConfigPath
  $cfg = Load-AgentConfig $cfgPath
  $cfg["_path"] = $cfgPath
  $ivRaw = 300
  if ($cfg.ContainsKey("interval") -and $cfg["interval"]) { $ivRaw = [int]$cfg["interval"] }
  $iv = Clip-Int $ivRaw $SCRIPT:MIN_INTERVAL $SCRIPT:MAX_INTERVAL
  Write-Host ("监控 Agent（低配版）{0} 已启动：每 {1} 秒上报；平台 {2}" -f $SCRIPT:AGENT_VERSION, $iv, $cfg["server_url"])
  $fails = 0
  while ($true) {
    $t0 = Get-NowEpoch
    try {
      $cfg = Load-AgentConfig $cfgPath
      $cfg["_path"] = $cfgPath
      [void](Flush-Spool $cfg 3)
      $data = Get-AgentSnapshot $cfg
      $payload = Build-ReportPayload $cfg $data
      $res = Invoke-PlatformPost $cfg "/api/agent/report" $payload
      $code = [int]$res.code
      $body = ConvertFrom-JsonSafe $res.body
      if ($code -eq 200) {
        $fails = 0
        Write-LastState $cfg $true "上报成功"
        [void](Apply-ServerConfig $cfg $body)
        if ($cfg.ContainsKey("interval")) { $iv = Clip-Int ([int]$cfg["interval"]) $SCRIPT:MIN_INTERVAL $SCRIPT:MAX_INTERVAL }
      } elseif ($code -eq 401 -or $code -eq 403 -or $code -eq 410) {
        $em = if ($body.ContainsKey("error")) { [string]$body["error"] } else { [string]$code }
        Write-LastState $cfg $false $em
        Write-Host ("上报被拒绝：{0}" -f $em)
      } else {
        $fails++
        $em = if ($body.ContainsKey("error") -and $body["error"]) { [string]$body["error"] } else { "网络不可达($code)" }
        Write-LastState $cfg $false $em
        Save-Spool $cfg $payload
        Write-Host ("上报失败（第 {0} 次）：{1}，已本地暂存" -f $fails, $em)
      }
    } catch {
      Write-Host ("采集或上报出错：{0}" -f $_.Exception.Message)
    }
    $elapsed = (Get-NowEpoch) - $t0
    $wait = $iv - $elapsed
    if ($wait -lt 5) { $wait = 5 }
    Start-Sleep -Seconds $wait
  }
}

function Invoke-Once {
  $cfg = @{}
  $cfgPath = Get-ConfigPath
  if ($Push) {
    $cfg = Load-AgentConfig $cfgPath
    $cfg["_path"] = $cfgPath
  } elseif (Test-Path $cfgPath) {
    try { $cfg = Load-AgentConfig $cfgPath; $cfg["_path"] = $cfgPath } catch { $cfg = @{} }
  }
  $data = Get-AgentSnapshot $cfg
  if (-not $Push) {
    Write-Output ($data | ConvertTo-Json -Depth 6)
    exit 0
  }
  $payload = Build-ReportPayload $cfg $data
  $res = Invoke-PlatformPost $cfg "/api/agent/report" $payload
  $code = [int]$res.code
  $body = ConvertFrom-JsonSafe $res.body
  if ($code -eq 200) {
    Write-LastState $cfg $true "上报成功"
    [void](Apply-ServerConfig $cfg $body)
    Write-Host ("上报成功（版本 {0}，存储={1}）" -f $SCRIPT:AGENT_VERSION, $body["stored"])
    exit 0
  } else {
    $em = if ($body.ContainsKey("error")) { [string]$body["error"] } else { [string]$res.body }
    Write-LastState $cfg $false $em
    Write-Host ("错误：上报失败（{0}）：{1}" -f $code, $em)
    exit 1
  }
}

function Invoke-Status {
  $cfgPath = Get-ConfigPath
  $cfg = Load-AgentConfig $cfgPath
  $stateDir = Get-StateDir $cfg
  $spoolDir = Join-Path $stateDir "spool"
  $spoolCount = if (Test-Path $spoolDir) { @(Get-ChildItem -Path $spoolDir -Filter "*.json" -ErrorAction SilentlyContinue).Count } else { 0 }
  $lastFile = Join-Path $stateDir "last.json"
  $lastMsg = "无上报记录"
  if (Test-Path $lastFile) {
    try {
      $last = ConvertTo-AgentHash ((Read-Utf8Text $lastFile) | ConvertFrom-Json)
      $st = if ($last["ok"]) { "成功" } else { "失败" }
      $lastMsg = ("{0}（{1}）" -f $st, $last["message"])
    } catch { }
  }
  Write-Host ("Agent 版本：{0}（纯 PowerShell 低配版）" -f $SCRIPT:AGENT_VERSION)
  Write-Host ("配置文件  ：{0}" -f $cfgPath)
  Write-Host ("平台地址  ：{0}" -f $cfg["server_url"])
  Write-Host ("上报周期  ：{0} 秒" -f $cfg["interval"])
  Write-Host ("最近上报  ：{0}" -f $lastMsg)
  Write-Host ("待补发条数：{0}" -f $spoolCount)
  exit 0
}

switch ($Action) {
  "enroll" { Invoke-Enroll }
  "run" { Invoke-Run }
  "once" { Invoke-Once }
  "status" { Invoke-Status }
  "uninstall-service" { Uninstall-LiteTask; exit 0 }
}
