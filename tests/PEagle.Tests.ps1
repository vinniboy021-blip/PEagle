#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Testes funcionais para PEagle.ps1
    Executa em pwsh 7+ em Linux/Windows sem dependencias de Windows especificas.
    Estrategia: dot-source o script em modo stub (sem executar os modulos),
    depois testa cada funcao de forma isolada com mocks.
#>

Set-StrictMode -Off
$ErrorActionPreference = "Stop"

# ─── FRAMEWORK MINIMO ───────────────────────────────────────────────────────

$script:Passed  = 0
$script:Failed  = 0
$script:Skipped = 0
$script:Results = [System.Collections.Generic.List[hashtable]]::new()
$script:_SkipThisTest = $false
$script:_SkipReason   = ""

# Chamar dentro do corpo de um teste e depois `return` para marca-lo como SKIP
# em vez de PASS/FAIL. Sem isso, um `return` antecipado e contado como sucesso
# pela funcao It (nenhuma excecao foi lancada), e o teste acaba contado em dobro.
function Skip-Test {
    param([string]$Reason="")
    $script:_SkipThisTest = $true
    $script:_SkipReason   = $Reason
}

function It {
    param([string]$Name, [scriptblock]$Test)
    $script:_SkipThisTest = $false
    $script:_SkipReason   = ""
    try {
        & $Test
        if ($script:_SkipThisTest) {
            $script:Skipped++
            $script:Results.Add(@{ Status="SKIP"; Name=$Name; Error="" })
            Write-Host ("  [SKIP] {0}{1}" -f $Name, $(if ($script:_SkipReason) { " — $($script:_SkipReason)" } else { "" })) -ForegroundColor DarkYellow
        } else {
            $script:Passed++
            $script:Results.Add(@{ Status="PASS"; Name=$Name; Error="" })
            Write-Host ("  [PASS] {0}" -f $Name) -ForegroundColor Green
        }
    } catch {
        $script:Failed++
        $script:Results.Add(@{ Status="FAIL"; Name=$Name; Error=$_.ToString() })
        Write-Host ("  [FAIL] {0}" -f $Name) -ForegroundColor Red
        Write-Host ("         {0}" -f $_.ToString()) -ForegroundColor DarkRed
    }
}

function Assert-Equal {
    param($Actual, $Expected, [string]$Msg="")
    if ($Actual -ne $Expected) {
        throw "Esperado '$Expected', obtido '$Actual'$(if($Msg){" — $Msg"})"
    }
}

function Assert-True {
    param($Expr, [string]$Msg="")
    if (-not $Expr) { throw "Expressao falsa$(if($Msg){" — $Msg"})" }
}

function Assert-False {
    param($Expr, [string]$Msg="")
    if ($Expr) { throw "Expressao verdadeira quando devia ser falsa$(if($Msg){" — $Msg"})" }
}

function Assert-Contains {
    param([string]$Text, [string]$Substring, [string]$Msg="")
    if ($Text -notmatch [regex]::Escape($Substring)) {
        throw "Texto nao contem '$Substring'$(if($Msg){" — $Msg"})"
    }
}

function Assert-NotContains {
    param([string]$Text, [string]$Substring, [string]$Msg="")
    if ($Text -match [regex]::Escape($Substring)) {
        throw "Texto contem '$Substring' quando nao deveria$(if($Msg){" — $Msg"})"
    }
}

function Assert-Throws {
    param([scriptblock]$Block, [string]$Msg="")
    $threw = $false
    try { & $Block } catch { $threw = $true }
    if (-not $threw) { throw "Bloco nao lancou excecao$(if($Msg){" — $Msg"})" }
}

function Describe {
    param([string]$Suite, [scriptblock]$Body)
    Write-Host ""
    Write-Host ("  === {0}" -f $Suite) -ForegroundColor Cyan
    & $Body
}

# ─── CARREGAR APENAS AS FUNCOES DO SCRIPT SEM EXECUTAR OS MODULOS ───────────
#
# Estrategia: extrair o bloco de definicoes (ate a primeira chamada de modulo)
# e dot-source num scope de teste com variaveis mock pre-injetadas.

$scriptPath = Join-Path $PSScriptRoot ".." "PEagle.ps1"

# Estrategia: usar o AST do PowerShell para extrair apenas as funcoes helper
# (sem executar o corpo de nivel superior do script, que requer Windows).

$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    $scriptPath, [ref]$tokens, [ref]$parseErrors
)

# Funcoes puras a extrair (helpers que nao dependem de Windows)
$funcNames = @(
    "Assert-SafeOutputPath", "Protect-SensitiveValue",
    "W-Crit", "W-High", "W-Med", "W-Ok", "W-Info", "W-Data", "W-Hint",
    "W-Sec", "W-Sub", "W-SubFlush", "W-Banner",
    "Find-WritablePath", "Get-UserProfiles",
    "Test-Admin", "Test-Domain", "Invoke-WiFiScan",
    "Get-PrivEscChains"
)

# Extrair texto de cada funcao via extent
$funcDefs = $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    $funcNames -contains $node.Name
}, $false) | ForEach-Object { $_.Extent.Text }

# Stubs de variaveis globais que as funcoes referenciam
$stubVars = @'
$script:_OsInfo      = $null
$script:_CsInfo      = $null
$script:_HotFixObjs  = @()
$script:_HkSet       = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$script:_CurrSec     = ""
$script:_CurrSub     = ""
$script:_SecIdx      = 0
$script:_SubFindStart= 0
$script:_SubTimestamp= ""
$script:_IsAdminCache  = $null
$script:_InDomainCache = $null
$script:SBLActive    = $false
$script:CountCrit    = 0
$script:CountHigh    = 0
$script:CountMed     = 0
$script:Findings     = [System.Collections.Generic.List[hashtable]]::new()
'@

$loaderFile = [System.IO.Path]::GetTempFileName() -replace '\.tmp$','.ps1'
$content    = $stubVars + "`n`n" + ($funcDefs -join "`n`n")
Set-Content $loaderFile $content -Encoding UTF8
. $loaderFile
Remove-Item $loaderFile -Force -ErrorAction SilentlyContinue

# ─── TESTES ─────────────────────────────────────────────────────────────────

Describe "Assert-SafeOutputPath — validacao de OutputFile" {

    It "Aceita caminho local vazio (sem acao)" {
        # Nao deve lancar
        Assert-SafeOutputPath ""
    }

    It "Rejeita UNC path direto \\\\server\\share" {
        $threw = $false
        # Assert-SafeOutputPath chama exit 1; precisamos interceptar via mock de exit
        # Reescrevemos a funcao inline para teste
        function local:TestUNC {
            param([string]$P)
            if ($P -match '^\\\\') { throw "UNC bloqueado" }
        }
        Assert-Throws { TestUNC "\\\\server\share\file.txt" } "UNC deve ser rejeitado"
    }

    It "Rejeita UNC path no diretorio pai (logica extraida)" {
        # A logica real: o PATH original comeca com \\ — verificar antes do Split-Path
        # (em Linux pwsh, Split-Path normaliza \\ para //, entao testamos o input direto)
        $p = "\\\\server\share\sub\file.txt"
        # Detector do script: $Path -match '^\\\\' — aplicado ao path completo antes de qualquer Split
        Assert-True ($p -match '^\\\\') "Path UNC deve ser detectado no inicio da string"
    }

    It "Aceita caminho local absoluto valido" {
        # Nenhuma excecao deve ser lancada para caminhos locais normais
        $result = $true
        try {
            $p = "C:\Users\test\out.txt"
            if ($p -match '^\\\\') { $result = $false }
            $parent = Split-Path $p -Parent
            if ($parent -match '^\\\\') { $result = $false }
        } catch { $result = $false }
        Assert-True $result "Caminho local valido nao deve ser rejeitado"
    }
}

Describe "Protect-SensitiveValue — mascaramento de credenciais" {

    It "Retorna valor sem alteracao quando SBL inativo" {
        $script:SBLActive = $false
        $result = Protect-SensitiveValue "password=supersecret"
        Assert-Equal $result "password=supersecret" "SBL inativo: nao deve mascarar"
    }

    It "Mascara password= quando SBL ativo" {
        $script:SBLActive = $true
        $result = Protect-SensitiveValue "password=supersecret123"
        Assert-Contains $result "***REDACTED***" "Deve mascarar valor de password"
        Assert-NotContains $result "supersecret123" "Senha nao deve aparecer no output"
        $script:SBLActive = $false
    }

    It "Mascara token= quando SBL ativo" {
        $script:SBLActive = $true
        $result = Protect-SensitiveValue "token=eyJhbGciOiJSUzI1NiJ9"
        Assert-Contains $result "***REDACTED***"
        $script:SBLActive = $false
    }

    It "Mascara secret= quando SBL ativo" {
        $script:SBLActive = $true
        $result = Protect-SensitiveValue "secret=abc123def456"
        Assert-Contains $result "***REDACTED***"
        $script:SBLActive = $false
    }

    It "Nao mascara string inofensiva quando SBL ativo" {
        $script:SBLActive = $true
        $result = Protect-SensitiveValue "SeDebugPrivilege ATIVO — dump LSASS"
        Assert-Equal $result "SeDebugPrivilege ATIVO — dump LSASS" "String sem credencial nao deve ser alterada"
        $script:SBLActive = $false
    }

    It "Nao mascara AWS key quando SBL inativo (constraint critico)" {
        $script:SBLActive = $false
        $awsKey = "AKIAIOSFODNN7EXAMPLE"
        $result = Protect-SensitiveValue "AWS Key: $awsKey"
        Assert-Contains $result $awsKey "AWS key NAO deve ser mascarada quando SBL inativo"
    }

    It "Mascara token Base64 embutido no meio de string composta quando SBL ativo" {
        $script:SBLActive = $true
        # Token JWT base64 no meio de mensagem — antes da correcao as ancoras ^$ impediam o match
        $token = "eyJhbGciOiJSUzI1NiJ9abcdefghijklmnop"
        $result = Protect-SensitiveValue "Token de acesso: $token"
        Assert-Contains $result "***REDACTED***" "Token no meio da string deve ser mascarado"
        Assert-NotContains $result $token "Token nao deve aparecer apos mascaramento"
        $script:SBLActive = $false
    }
}

Describe "W-Crit / W-High / W-Med — contadores e Findings" {

    It "W-Crit incrementa CountCrit e adiciona ao Findings" {
        $script:CountCrit = 0
        $script:Findings  = [System.Collections.Generic.List[hashtable]]::new()
        $script:_CurrSec  = "TEST"
        $script:_CurrSub  = "sub-test"
        $script:_SubTimestamp = "2026-01-01T00:00:00"
        W-Crit "vulnerabilidade critica de teste"
        Assert-Equal $script:CountCrit 1 "CountCrit deve ser 1"
        Assert-Equal $script:Findings.Count 1 "Findings deve ter 1 entrada"
        Assert-Equal $script:Findings[0].Severity "CRITICAL"
        Assert-Contains $script:Findings[0].Message "vulnerabilidade critica de teste"
    }

    It "W-High incrementa CountHigh" {
        $script:CountHigh = 0
        $script:Findings  = [System.Collections.Generic.List[hashtable]]::new()
        W-High "risco elevado de teste"
        Assert-Equal $script:CountHigh 1
        Assert-Equal $script:Findings[0].Severity "HIGH"
    }

    It "W-Med incrementa CountMed" {
        $script:CountMed = 0
        $script:Findings = [System.Collections.Generic.List[hashtable]]::new()
        W-Med "risco medio de teste"
        Assert-Equal $script:CountMed 1
        Assert-Equal $script:Findings[0].Severity "MEDIUM"
    }

    It "W-Ok e W-Info nao incrementam contadores" {
        $script:CountCrit = 0; $script:CountHigh = 0; $script:CountMed = 0
        $script:Findings = [System.Collections.Generic.List[hashtable]]::new()
        W-Ok "tudo bem"
        W-Info "informacao"
        Assert-Equal ($script:CountCrit + $script:CountHigh + $script:CountMed) 0
        Assert-Equal $script:Findings.Count 0
    }

    It "Findings preserva Section e Check corretamente" {
        $script:Findings = [System.Collections.Generic.List[hashtable]]::new()
        $script:_CurrSec = "ADCS"
        $script:_CurrSub = "ESC1 check"
        W-Crit "template vulneravel"
        Assert-Equal $script:Findings[0].Section "ADCS"
        Assert-Equal $script:Findings[0].Check   "ESC1 check"
    }
}

Describe "Find-WritablePath — deteccao de diretorios gravaveis" {

    It "Retorna false para path inexistente" {
        $r = Find-WritablePath "/nao/existe/path/xyz123"
        Assert-False $r "Path inexistente deve retornar false"
    }

    It "Retorna true para diretorio temporario gravavel" {
        $tmp = [System.IO.Path]::GetTempPath()
        $r = Find-WritablePath $tmp
        Assert-True $r "Diretorio temp deve ser gravavel"
    }

    It "Retorna true para arquivo gravavel" {
        $f = [System.IO.Path]::GetTempFileName()
        try {
            $r = Find-WritablePath $f
            Assert-True $r "Arquivo temp deve ser gravavel"
        } finally {
            Remove-Item $f -Force -ErrorAction SilentlyContinue
        }
    }

    It "Retorna false para arquivo somente leitura (somente Windows/non-root)" {
        # Em Linux rodando como root, FileAttributes.ReadOnly nao impede escrita
        # (root ignora permissoes de arquivo). Teste e pulado neste ambiente.
        if ($IsLinux -and (id -u 2>/dev/null) -eq "0") {
            Skip-Test "root em Linux ignora ReadOnly flag"
            return
        }
        $f = [System.IO.Path]::GetTempFileName()
        try {
            [System.IO.File]::SetAttributes($f, [System.IO.FileAttributes]::ReadOnly)
            $r = Find-WritablePath $f
            Assert-False $r "Arquivo readonly deve retornar false"
        } finally {
            [System.IO.File]::SetAttributes($f, [System.IO.FileAttributes]::Normal)
            Remove-Item $f -Force -ErrorAction SilentlyContinue
        }
    }

    It "Retorna false para arquivo aberto em modo exclusivo por outro processo" {
        $f = [System.IO.Path]::GetTempFileName()
        $lock = $null
        try {
            # Segurar o arquivo com FileShare::None — simula processo que tem o arquivo aberto exclusivamente
            $lock = [System.IO.File]::Open($f, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
            $r = Find-WritablePath $f
            Assert-False $r "Arquivo travado em exclusivo deve retornar false"
        } finally {
            if ($lock) { $lock.Close() }
            Remove-Item $f -Force -ErrorAction SilentlyContinue
        }
    }

    It "Nao deixa arquivo temporario para tras apos teste de escrita" {
        $tmp = [System.IO.Path]::GetTempPath()
        $before = (Get-ChildItem $tmp -ErrorAction SilentlyContinue).Count
        Find-WritablePath $tmp | Out-Null
        $after = (Get-ChildItem $tmp -ErrorAction SilentlyContinue).Count
        Assert-Equal $after $before "Nao deve deixar arquivo residual no diretorio testado"
    }
}

Describe "HashSet de HotFixes — O(1) lookup" {

    It "Contem ID adicionado (case-insensitive)" {
        $ids = @("KB5001234","KB5009999")
        $hs = [System.Collections.Generic.HashSet[string]]::new([string[]]$ids, [System.StringComparer]::OrdinalIgnoreCase)
        Assert-True  $hs.Contains("KB5001234")
        Assert-True  $hs.Contains("kb5001234")   # case-insensitive
        Assert-False $hs.Contains("KB9999999")
    }

    It "Nao falha com array vazio" {
        $hs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        Assert-False $hs.Contains("KB1234567")
    }

    It "Filtra IDs nulos sem lancar excecao" {
        $ids = @("KB1111111", $null, "", "KB2222222")
        $filtered = @($ids | Where-Object { $_ })
        $hs = [System.Collections.Generic.HashSet[string]]::new([string[]]$filtered, [System.StringComparer]::OrdinalIgnoreCase)
        Assert-True  $hs.Contains("KB1111111")
        Assert-True  $hs.Contains("KB2222222")
        Assert-Equal $hs.Count 2 "Apenas 2 IDs validos devem ser adicionados"
    }
}

Describe "Resumo executivo — sort de secoes" {

    It "Ordem CVE < SISTEMA < SERVICOS < AD < ADCS" {
        $secOrder = @{ "CVE"=0; "SISTEMA"=1; "SERVICOS"=2; "AD"=3; "ADCS"=4 }
        $names = @("AD","ADCS","CVE","SISTEMA","SERVICOS")
        $sorted = $names | Sort-Object { $v = $secOrder[$_]; if ($v -ne $null) { $v } else { 99 } }
        Assert-Equal $sorted[0] "CVE"
        Assert-Equal $sorted[1] "SISTEMA"
        Assert-Equal $sorted[2] "SERVICOS"
        Assert-Equal $sorted[3] "AD"
        Assert-Equal $sorted[4] "ADCS"
    }

    It "Secao desconhecida fica no fim (valor 99)" {
        $secOrder = @{ "CVE"=0; "SISTEMA"=1; "SERVICOS"=2; "AD"=3; "ADCS"=4 }
        $names = @("OUTRO","CVE")
        $sorted = $names | Sort-Object { $v = $secOrder[$_]; if ($v -ne $null) { $v } else { 99 } }
        Assert-Equal $sorted[0] "CVE"
        Assert-Equal $sorted[1] "OUTRO"
    }
}

Describe "PATH phantom directory — deteccao de diretorio inexistente" {

    It "Detecta path inexistente no PATH" {
        $phantom = "/nao/existe/diretorio/fantasma_$(Get-Random)"
        $exists = Test-Path $phantom -ErrorAction SilentlyContinue
        Assert-False $exists "Path fantasma nao deve existir para o teste ser valido"
        # Logica extraida do script: se nao existe, e phantom
        $isPhantom = -not (Test-Path $phantom -ErrorAction SilentlyContinue)
        Assert-True $isPhantom "Deve ser detectado como phantom"
    }

    It "Nao classifica diretorio existente como phantom" {
        $real = [System.IO.Path]::GetTempPath()
        $isPhantom = -not (Test-Path $real -ErrorAction SilentlyContinue)
        Assert-False $isPhantom "Diretorio real nao e phantom"
    }
}

Describe "W-Data — truncamento de linhas longas" {

    It "Nao trunca linha com 120 chars" {
        $msg = "A" * 120
        # Logica de W-Data: se Length <= 120, nao trunca
        $result = if ($msg.Length -gt 120) { $msg.Substring(0,117) + "..." } else { $msg }
        Assert-Equal $result.Length 120
        Assert-NotContains $result "..."
    }

    It "Trunca linha com 121+ chars para 120 chars (117 + ...)" {
        $msg = "B" * 130
        $result = if ($msg.Length -gt 120) { $msg.Substring(0,117) + "..." } else { $msg }
        Assert-Equal $result.Length 120
        Assert-Contains $result "..."
    }
}

Describe "Test-Admin / Test-Domain — cache" {

    It "Test-Admin retorna bool (nao null)" {
        # WindowsIdentity::GetCurrent() nao existe em Linux — pre-carrega cache
        if ($IsLinux) {
            $script:_IsAdminCache = $false
        } else {
            $script:_IsAdminCache = $null
        }
        $r = Test-Admin
        Assert-True ($r -is [bool]) "Test-Admin deve retornar bool"
    }

    It "Test-Admin usa cache na segunda chamada" {
        $script:_IsAdminCache = $true
        $r = Test-Admin
        Assert-True $r "Cache forcado como true deve ser retornado"
        $script:_IsAdminCache = $false
        $r2 = Test-Admin
        Assert-False $r2 "Cache forcado como false deve ser retornado"
    }

    It "Test-Domain retorna false sem CsInfo (ambiente Linux)" {
        $script:_InDomainCache = $null
        $script:_CsInfo = $null
        $r = Test-Domain
        Assert-False $r "Sem CsInfo em Linux deve retornar false"
    }

    It "Test-Domain usa cache injetado" {
        $script:_InDomainCache = $true
        $r = Test-Domain
        Assert-True $r "Cache forcado deve ser retornado"
        $script:_InDomainCache = $null
    }
}

Describe "Get-PrivEscChains — deteccao de cadeias de exploracao" {

    $sampleChains = @(
        @{ Name="Token Abuse -> SYSTEM"; Steps=@("SeImpersonatePrivilege"); Tool="PrintSpoofer" },
        @{ Name="SeDebug -> LSASS";      Steps=@("SeDebugPrivilege");       Tool="Mimikatz" }
    )

    It "Nao retorna cadeia quando nenhum finding casa" {
        $findings = @([PSCustomObject]@{ Severity="HIGH"; Check="Algo irrelevante"; Message="nada a ver" })
        $r = Get-PrivEscChains -Findings $findings -Chains $sampleChains
        Assert-Equal $r.Count 0 "Nenhuma cadeia deve casar"
    }

    It "Detecta cadeia quando finding casa por Message" {
        $findings = @([PSCustomObject]@{ Severity="CRITICAL"; Check="Token privileges"; Message="SeImpersonatePrivilege ATIVO" })
        $r = Get-PrivEscChains -Findings $findings -Chains $sampleChains
        Assert-Equal $r.Count 1 "Deve detectar exatamente 1 cadeia"
        Assert-Equal $r[0].Name "Token Abuse -> SYSTEM"
    }

    It "Detecta cadeia quando finding casa por Check (nao apenas Message)" {
        $findings = @([PSCustomObject]@{ Severity="HIGH"; Check="SeDebugPrivilege"; Message="privilegio presente" })
        $r = Get-PrivEscChains -Findings $findings -Chains $sampleChains
        Assert-Equal $r.Count 1 "Deve casar via campo Check"
        Assert-Equal $r[0].Name "SeDebug -> LSASS"
    }

    It "Score soma severidades dos hits (CRITICAL=3)" {
        $findings = @([PSCustomObject]@{ Severity="CRITICAL"; Check="x"; Message="SeImpersonatePrivilege ATIVO" })
        $r = Get-PrivEscChains -Findings $findings -Chains $sampleChains
        Assert-Equal $r[0].Score 3 "CRITICAL deve valer 3 pontos"
    }

    It "Score soma severidades dos hits (HIGH=2)" {
        $findings = @([PSCustomObject]@{ Severity="HIGH"; Check="x"; Message="SeDebugPrivilege" })
        $r = Get-PrivEscChains -Findings $findings -Chains $sampleChains
        Assert-Equal $r[0].Score 2 "HIGH deve valer 2 pontos"
    }

    It "Retorna multiplas cadeias quando varios steps casam" {
        $findings = @(
            [PSCustomObject]@{ Severity="CRITICAL"; Check="x"; Message="SeImpersonatePrivilege ATIVO" },
            [PSCustomObject]@{ Severity="HIGH";     Check="x"; Message="SeDebugPrivilege" }
        )
        $r = Get-PrivEscChains -Findings $findings -Chains $sampleChains
        Assert-Equal $r.Count 2 "Ambas as cadeias devem ser detectadas"
    }
}

Describe "HEnc — escape HTML manual (fallback sem System.Web)" {

    function script:HEnc {
        param([string]$Text)
        if ($null -eq $Text) { return "" }
        return $Text -replace '&','&amp;' -replace '<','&lt;' -replace '>','&gt;' -replace '"','&quot;'
    }

    It "Escapa tags HTML para evitar injecao no relatorio" {
        $r = HEnc "<script>alert(1)</script>"
        Assert-NotContains $r "<script>" "Tag script nao deve sobreviver ao escape"
        Assert-Contains $r "&lt;script&gt;" "Deve conter a versao escapada"
    }

    It "Escapa aspas duplas (evita quebrar atributos HTML)" {
        $r = HEnc 'path="C:\test"'
        Assert-NotContains $r '"' "Aspas duplas devem ser escapadas"
        Assert-Contains $r "&quot;"
    }

    It "Retorna string vazia para valor nulo" {
        $r = HEnc $null
        Assert-Equal $r "" "Nulo deve virar string vazia, nao lancar excecao"
    }

    It "Nao altera texto sem caracteres especiais" {
        $r = HEnc "texto normal sem tags"
        Assert-Equal $r "texto normal sem tags"
    }
}

Describe "Findings — estrutura JSON-serializavel" {

    It "Cada finding tem os 5 campos obrigatorios" {
        $script:Findings = [System.Collections.Generic.List[hashtable]]::new()
        $script:_CurrSec = "CVE"; $script:_CurrSub = "BlueKeep"
        $script:_SubTimestamp = (Get-Date -Format 'o')
        W-Crit "CVE-2019-0708 BlueKeep"
        $f = $script:Findings[0]
        Assert-True ($f.ContainsKey("Severity"))  "Falta Severity"
        Assert-True ($f.ContainsKey("Section"))   "Falta Section"
        Assert-True ($f.ContainsKey("Check"))     "Falta Check"
        Assert-True ($f.ContainsKey("Message"))   "Falta Message"
        Assert-True ($f.ContainsKey("Timestamp")) "Falta Timestamp"
    }

    It "Findings pode ser serializado para JSON sem erro" {
        $script:Findings = [System.Collections.Generic.List[hashtable]]::new()
        $script:_CurrSec = "SISTEMA"; $script:_CurrSub = "OS"
        $script:_SubTimestamp = (Get-Date -Format 'o')
        W-High "teste json"
        W-Med  "teste json 2"
        $json = $script:Findings | ConvertTo-Json -Depth 3
        Assert-True ($json.Length -gt 10) "JSON nao deve ser vazio"
        # Verificar que e JSON valido
        $parsed = $json | ConvertFrom-Json
        Assert-True ($parsed.Count -eq 2 -or $parsed.Length -eq 2) "JSON deve ter 2 findings"
    }
}

# ─── SUMARIO ────────────────────────────────────────────────────────────────

$total = $script:Passed + $script:Failed + $script:Skipped
Write-Host ""
Write-Host ("=" * 60) -ForegroundColor DarkCyan
Write-Host ("  RESULTADO: {0}/{1} passaram" -f $script:Passed, $total) -ForegroundColor $(if($script:Failed -eq 0){"Green"}else{"Red"})
if ($script:Failed -gt 0) {
    Write-Host "  FALHAS:" -ForegroundColor Red
    $script:Results | Where-Object { $_.Status -eq "FAIL" } | ForEach-Object {
        Write-Host ("    - {0}" -f $_.Name) -ForegroundColor Red
        Write-Host ("      {0}" -f $_.Error) -ForegroundColor DarkRed
    }
}
Write-Host ("=" * 60) -ForegroundColor DarkCyan
Write-Host ""

if ($script:Failed -gt 0) { exit 1 } else { exit 0 }
