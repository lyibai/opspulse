# 服务器监控 Agent · Windows 安装脚本
#
# 在管理员 PowerShell 中运行：
#   [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
#   $s='https://监控平台地址'; $t='接入令牌'
#   iwr "$s/agent/install.ps1" -UseBasicParsing -OutFile "$env:TEMP\monitor-agent-install.ps1"
#   powershell -ExecutionPolicy Bypass -File "$env:TEMP\monitor-agent-install.ps1" -Server $s -Token $t
#
# 参数：
#   -Server      监控平台地址，如 https://monitor.example.com
#   -Token       控制台“监控 Agent”页生成的接入令牌
#   -Mode        push（默认，主动上报）或 pull（平台来取，监听 9100）
#   -Interval    上报周期秒，默认 300
#   -PullPort    拉取模式端口，默认 9100
#   -Insecure    不校验平台 HTTPS 证书（自签证书时临时使用）
#   -ServerAlt   备用上报地址（逗号分隔），主地址不通时自动改用，如内网平台 + 公网入口
#   -Proxy       通过 HTTP 代理访问平台，如 http://proxy:3128；direct = 不走代理
#   -NoService   只注册，不创建开机计划任务
#   -Python      指定 python.exe 路径
#   -Uninstall   停止并删除 Agent（-Purge 一并删除配置）
#
# 文件以 UTF-8 BOM 保存：Windows PowerShell 5.1 没有 BOM 时按系统编码（中文系统为 GBK）读取，中文会乱码并导致语法错误。
# 需要 Python 3.6 及以上（安装时勾选 Add Python to PATH）。脚本只使用 PowerShell 自带命令，
# 不记录令牌；密钥保存在 C:\ProgramData\MonitorAgent\agent.json（仅 SYSTEM / 管理员可读）。

[CmdletBinding()]
param(
  [string]$Server = "",
  [string]$Token = "",
  [ValidateSet("push", "pull")][string]$Mode = "push",
  [int]$Interval = 0,
  [int]$PullPort = 9100,
  [switch]$Insecure,
  [string]$ServerAlt = "",
  [string]$Proxy = "",
  [switch]$NoService,
  [string]$Python = "",
  [switch]$Uninstall,
  [switch]$Purge
)

$ErrorActionPreference = "Stop"
$ProgramDir = Join-Path $env:ProgramData "MonitorAgent"
$ConfigPath = Join-Path $ProgramDir "agent.json"
$StateDir = Join-Path $ProgramDir "state"
$AgentPath = Join-Path $ProgramDir "monitor_agent.py"

function Say($msg) { Write-Host $msg }
function Fail($msg) { Write-Host ("错误：" + $msg) -ForegroundColor Red; exit 1 }

function Test-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Find-Python {
  if ($Python) {
    if (-not (Test-Path $Python)) { Fail "指定的 Python 不存在：$Python" }
    return $Python
  }
  foreach ($name in @("python", "python3", "py")) {
    $cmd = Get-Command $name -ErrorAction SilentlyContinue
    if ($cmd) {
      try {
        $ver = & $cmd.Source -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
        if ($ver -and [version]$ver -ge [version]"3.6") { return $cmd.Source }
      } catch { }
    }
  }
  return ""
}

if (-not (Test-Admin)) { Fail "请以管理员身份打开 PowerShell 后重试" }

if ($Uninstall) {
  $ErrorActionPreference = "Continue"   # 5.1 中原生命令写 stderr 且 2>$null 时，Stop 会直接中断卸载
  $py = Find-Python
  if ((Test-Path $AgentPath) -and $py) {
    & $py $AgentPath uninstall-service 2>$null | Out-Null
  }
  schtasks /End /TN "MonitorAgent" 2>$null | Out-Null
  schtasks /Delete /TN "MonitorAgent" /F 2>$null | Out-Null
  if ($Purge) {
    Remove-Item -Recurse -Force $ProgramDir -ErrorAction SilentlyContinue
    Say "已卸载监控 Agent，并删除配置与本地暂存。"
  } else {
    Remove-Item -Force $AgentPath -ErrorAction SilentlyContinue
    Say "已卸载监控 Agent，配置 $ConfigPath 保留（重新安装可复用）。彻底删除请加 -Purge。"
  }
  exit 0
}

if (-not $Server) { Fail "请用 -Server 指定监控平台地址，如 https://monitor.example.com" }
if ($Server -notmatch "^https?://") { Fail "-Server 需要以 http:// 或 https:// 开头" }
if (-not $Token) { Fail "请用 -Token 指定接入令牌（在控制台“监控 Agent”页生成）" }
$Server = $Server.TrimEnd("/")

$py = Find-Python
if (-not $py) {
  Fail "没有找到 Python 3.6 及以上。请从 https://www.python.org/downloads/windows/ 安装（勾选 Add Python to PATH），或用 -Python 指定 python.exe 路径"
}
$pyver = & $py -c "import platform; print(platform.python_version())"
Say "使用 Python：$py（$pyver）"

New-Item -ItemType Directory -Force -Path $ProgramDir | Out-Null
New-Item -ItemType Directory -Force -Path $StateDir | Out-Null

$bases = @($Server) + @($ServerAlt -split "," | ForEach-Object { $_.Trim().TrimEnd("/") } | Where-Object { $_ -match "^https?://" })
$iwrProxy = @{}
if ($Proxy -and $Proxy -ne "direct") { $iwrProxy = @{ Proxy = $Proxy } }
$TmpAgentPath = "$AgentPath.tmp"
$old = [Net.ServicePointManager]::SecurityProtocol
$oldProxy = [Net.WebRequest]::DefaultWebProxy
try {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  if ($Proxy -eq "direct") {
    [Net.WebRequest]::DefaultWebProxy = New-Object System.Net.WebProxy
  }
  if ($Insecure) {
    if (-not ("TrustAllCerts" -as [type])) {
      Add-Type @"
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class TrustAllCerts : ICertificatePolicy {
  public bool CheckValidationResult(ServicePoint sp, X509Certificate cert, WebRequest req, int problem) { return true; }
}
"@
    }
    [Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCerts
  }
  $got = $false; $lastErr = ""
  foreach ($b in $bases) {                    # 主地址不通时依次尝试备用地址
    $url = "$b/agent/monitor_agent.py"
    Say "下载 Agent：$url"
    try {
      Invoke-WebRequest -Uri $url -UseBasicParsing -OutFile $TmpAgentPath -TimeoutSec 60 @iwrProxy
      $got = $true; break
    } catch {
      $lastErr = $_.Exception.Message
      Say "  $b 不可用，尝试下一个地址"
    }
  }
  if (-not $got) { throw $lastErr }
} catch {
  Remove-Item -Force $TmpAgentPath -ErrorAction SilentlyContinue
  Fail ("下载失败：" + $_.Exception.Message + "。请检查平台地址、代理、防火墙或证书；离线安装请把 monitor_agent.py 拷到 " + $AgentPath)
} finally {
  [Net.ServicePointManager]::SecurityProtocol = $old
  [Net.WebRequest]::DefaultWebProxy = $oldProxy
}

if ((Get-Item $TmpAgentPath).Length -lt 5000) { Remove-Item -Force $TmpAgentPath -ErrorAction SilentlyContinue; Fail "下载的文件不完整，请重试" }
& $py -m py_compile $TmpAgentPath
if ($LASTEXITCODE -ne 0) { Remove-Item -Force $TmpAgentPath -ErrorAction SilentlyContinue; Fail "Agent 程序无法运行，请确认 Python 版本为 3.6 及以上" }
Move-Item -Force $TmpAgentPath $AgentPath

$agentArgs = @($AgentPath, "--config", $ConfigPath, "enroll", "--server", $Server, "--token", $Token,
          "--mode", $Mode, "--pull-port", "$PullPort")
if ($Interval -gt 0) { $agentArgs += @("--interval", "$Interval") }
if ($Insecure) { $agentArgs += "--insecure" }
if ($ServerAlt) { $agentArgs += @("--server-alt", $ServerAlt) }
if ($Proxy) { $agentArgs += @("--proxy", $Proxy) }
if ($NoService) { $agentArgs += "--no-service" }

Say "注册到监控平台…"
& $py @agentArgs
if ($LASTEXITCODE -ne 0) {
  Fail ("接入失败。请检查：1) 令牌是否过期 / 吊销 / 用完；2) 本机能否访问 " + $Server + "；3) 系统时间是否准确")
}

# 程序目录只允许 SYSTEM 与管理员读取（配置里有 Agent 密钥）
try {
  icacls $ProgramDir /inheritance:r /grant "*S-1-5-18:(OI)(CI)F" /grant "*S-1-5-32-544:(OI)(CI)F" | Out-Null
} catch { }

Say ""
Say "完成。常用命令（管理员 PowerShell）："
Say ("  & `"$py`" `"$AgentPath`" --config `"$ConfigPath`" status")
Say ("  & `"$py`" `"$AgentPath`" --config `"$ConfigPath`" once --push")
Say ("  & `"$py`" `"$AgentPath`" --config `"$ConfigPath`" discover")
if ($Mode -eq "pull") {
  Say ""
  Say "拉取模式：Agent 在 $PullPort 端口提供只读接口，请在 Windows 防火墙放行监控平台的来源地址。"
}
Say "计划任务名：MonitorAgent（开机启动，SYSTEM 账号）；可用 taskschd.msc 查看。"
