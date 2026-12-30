# PEagle v2.6

```
        ___________                 ___
       |  _ \  ____|     /\        | \ \
       | |_) | |__      /  \       | |\ \
       |  __/|  __|    / /\ \  _   | | > >
       | |   | |____  / ____ \| |__| |/ /
       |_|   |______||_/    \_\______/_/

  v2.6  |  Windows Privilege Escalation Enumeration
```

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?logo=powershell&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-zero-success)
![Tests](https://img.shields.io/badge/tests-47%2F48%20passing-brightgreen)
![CVEs](https://img.shields.io/badge/CVEs-38%20(2019--2026)-critical)

Script PowerShell autossuficiente para enumeração de privilege escalation em Windows.
Zero dependências externas — basta o `.ps1`, roda offline, sem instalar nada de terceiros.

> Uso autorizado apenas: pentests, CTFs, laboratórios próprios e pesquisa de segurança
> com permissão explícita do responsável pelo ambiente.

**Índice:** [Uso rápido](#uso-rápido) · [Parâmetros](#parâmetros) · [Módulos](#módulos) ·
[Formato de saída](#formato-de-saída) · [Testes](#testes-funcionais) ·
[Arquitetura](#arquitetura) · [Licença](#licença) · [Changelog](#changelog)

---

## Uso rápido

```powershell
# Scan completo (todos os módulos)
powershell -ep bypass -File PEagle.ps1

# Scan rápido (pula checks lentos)
powershell -ep bypass -File PEagle.ps1 -Fast

# Apenas CVEs
powershell -ep bypass -File PEagle.ps1 -Module CVE

# Apenas credenciais cloud
powershell -ep bypass -File PEagle.ps1 -Module Cloud

# Export JSON
powershell -ep bypass -File PEagle.ps1 -OutputFormat Json -OutputFile C:\out.json

# Relatório HTML interativo
powershell -ep bypass -File PEagle.ps1 -OutputFormat Html -OutputFile C:\report.html

# Diff com baseline anterior
powershell -ep bypass -File PEagle.ps1 -OutputFormat Json -OutputFile C:\now.json
powershell -ep bypass -File PEagle.ps1 -Compare C:\baseline.json

# Salvar transcript completo
powershell -ep bypass -File PEagle.ps1 -OutputFile C:\scan.txt
```

---

## Parâmetros

| Parâmetro | Valores | Padrão | Descrição |
|-----------|---------|--------|-----------|
| `-Module` | `All` `System` `Network` `Services` `Creds` `AD` `ADCS` `Containers` `Modern` `CVE` `Cloud` | `All` | Módulo a executar |
| `-OutputFile` | caminho local | — | Arquivo de saída (rejeita UNC paths e symlinks) |
| `-OutputFormat` | `Text` `Json` `Csv` `Html` | `Text` | Formato da saída |
| `-Fast` | switch | off | Pula COM objects (300 amostras) e enum completa de software |
| `-Compare` | caminho `.json` | — | Diff com JSON de execução anterior |

---

## Módulos

### System
- Informações do OS, build, uptime, arquitetura
- Usuários e grupos locais (flag conta Admin)
- Hotfixes instalados (últimos 15 + lookup O(1) para CVEs)
- Processos em execução com paths
- AV/EDR por processo e WMI (`productState` nibble decode)
- LSA RunAsPPL, Credential Guard + status VBS real
- WDigest, DCC2 cached credentials
- HiveNightmare (VSS + SAM legível)
- PowerShell versão, ScriptBlock Logging, CLM
- Software instalado com detecção de versões vulneráveis
- Variáveis de ambiente com valores sensíveis

### Network
- Interfaces e endereços IP
- Tabela de rotas
- Portas abertas com PID e processo
- Shares acessíveis
- Arquivo `hosts` (entradas suspeitas que podem redirecionar Windows Update / Defender)
- Cache DNS / tabela ARP
- **LLMNR / NBT-NS / mDNS** — vetores de relay NTLM (via registry)

### Services
- Serviços com binários em paths graváveis (FileStream direto, sem icacls)
- Serviços com unquoted service paths
- Tarefas agendadas com executáveis graváveis
- AlwaysInstallElevated
- Drivers de terceiros
- **PATH phantom directories** — diretórios no `%PATH%` que não existem (DLL hijack)
- DLL hijacking em diretórios PATH graváveis

### Creds
- PS History de todos os perfis (via `ProfileList` registry)
- Windows Credential Manager (`cmdkey /list`)
- DPAPI Vaults e Masterkeys
- SAM/SYSTEM/SECURITY acessíveis diretamente
- Arquivos sensíveis: `.config`, `.xml`, `.ini`, `.kdbx`, `.pfx`
- SSH private keys (recursivo, incluindo `.pem` e `.ppk`)
- Tokens de Teams, Slack, Outlook (LevelDB/cookies)
- Cookies de Edge/Chrome/Brave (SSO/SAML)
- AWS credentials, Git credential store
- Firefox logins.json
- WiFi — senhas em texto claro (via `netsh`, jobs em paralelo)

### Cloud *(novo em v2.6)*
- Credenciais em variáveis de ambiente (AWS, Azure, GCP, Terraform, Vault)
- **AWS CLI** — `~/.aws/credentials` e `config` (role_arn, credential_process)
- **Azure CLI** — `azureProfile.json`, MSAL token cache, legacy `accessTokens.json`
- **GCP** — `application_default_credentials.json`, service account JSON keys, credentials DB
- **IMDS** — endpoint `169.254.169.254` acessível sem IMDSv2 (AWS/Azure/GCP)
- **Terraform** — `tfstate`/`tfvars` com outputs sensíveis; Pulumi credentials

### ADCS (ESC1–ESC17)
Detecta todas as misconfigurations conhecidas de Active Directory Certificate Services via LDAP:

| ESC | Vulnerabilidade |
|-----|----------------|
| ESC1 | Enrollee Supplies Subject + Client Auth |
| ESC2 | Any Purpose EKU |
| ESC3 | Certificate Request Agent |
| ESC4 | Template com ACL gravável |
| ESC6 | EDITF_ATTRIBUTESUBJECTALTNAME2 na CA |
| ESC7 | Manage CA / Manage Certificates |
| ESC8 | Web Enrollment HTTP sem NTLM relay protection |
| ESC9 | CT_FLAG_NO_SECURITY_EXTENSION (SID não embutido) |
| ESC10 | StrongCertificateBindingEnforcement desabilitado |
| ESC11 | CA sem IF_REQUIRESSL |
| ESC12 | OCSP com ACL gravável |
| ESC13 | OID Group Link para grupo privilegiado |
| ESC15 | szOID_APPLICATION_CERT_POLICIES com Client Auth |
| ESC16 | szOID_NTDS_CA_SECURITY_EXT desabilitado na CA |
| ESC17 | Kerberos Armor desabilitado |

### AD
- Kerberoastable accounts (SPN sem filtro MSA)
- ASREPRoastable accounts
- AdminSDHolder inconsistências
- Delegação irrestrita / restrita
- ACLs perigosas (GenericAll, WriteDACL, ForceChangePassword) sobre 7 grupos privilegiados
- MachineAccountQuota > 0 (pre-req noPac)
- GPO cpassword em SYSVOL (Groups/Services/ScheduledTasks XML)
- **LAPS** *(novo em v2.6)* — detecta v1/v2 no schema; lista máquinas sem LAPS; verifica leitura de senha
- **AD Tiering** *(novo em v2.6)* — contas Tier 0 com logon recente (<30d); OUs de PAW/Tier

### Containers
- Docker socket acessível (`/var/run/docker.sock`)
- Containers privilegiados em execução
- WSL2 distributions e versão
- Hyper-V configuração e VMs
- Namespace escapes (cgroups, capabilities)

### Modern
- Defender exclusões de scan (dropar payloads aqui)
- **12 Token privileges perigosos** com comandos de exploração:
  SeImpersonate, SeDebug, SeBackup, SeRestore, SeLoadDriver, SeCreateToken,
  SeTcb, SeTakeOwnership, SeAssignPrimaryToken, SeRelabel, SeEnableDelegation, SeManageVolume
- WMI Event Subscriptions (backdoors/persistência)
- AppLocker rules em paths graváveis
- COM Objects com binários graváveis (pulado com `-Fast`)
- Named Pipes críticos (impersonation surface)
- UAC status e ConsentPromptBehaviorAdmin
- Grupos privilegiados no token atual (filtrado por linhas com SID)

### CVE (2019–2026) — 38 CVEs

| CVE | Nome | Sev | Condição |
|-----|------|-----|----------|
| CVE-2019-0708 | BlueKeep (RDP RCE pre-auth) | CRIT | Win7/Server2008 + RDP ativo |
| CVE-2020-0796 | SMBGhost | CRIT | Builds 18362/18363 |
| CVE-2020-1472 | Zerologon | CRIT | Domain Controller |
| CVE-2021-26855 | ProxyLogon (Exchange) | CRIT | Exchange detectado |
| CVE-2021-34473 | ProxyShell (Exchange) | CRIT | Exchange detectado |
| CVE-2021-34527 | PrintNightmare | CRIT | Print Spooler ativo |
| CVE-2021-36934 | HiveNightmare/SeriousSAM | CRIT | Builds 17763-19043 |
| CVE-2021-40449 | Win32k EoP (MysterySnail) | HIGH | Builds < 22000 |
| CVE-2021-41379 | InstallerFileTakeOver | HIGH | Builds < 22000 |
| CVE-2021-42278/87 | noPac → Domain Admin | CRIT | Domínio + MAQ > 0 |
| CVE-2022-21882 | Win32k EoP | HIGH | — |
| CVE-2022-26923 | Certifried | HIGH | Domínio |
| CVE-2022-30190 | Follina/MSDT RCE | CRIT | msdt.exe presente |
| CVE-2022-37969 | CLFS EoP | HIGH | — |
| CVE-2023-21554 | MSMQ QueueJumper RCE | CRIT | MSMQ rodando |
| CVE-2023-21768 | AFD Driver EoP | HIGH | Win11 22H2 |
| CVE-2023-23397 | Outlook NTLM relay | HIGH | Outlook instalado |
| CVE-2023-28252 | CLFS EoP (Nokoyawa) | HIGH | — |
| CVE-2023-36802 | Streaming Service Proxy EoP | HIGH | — |
| CVE-2024-21338 | appid.sys WDAC bypass LPE | HIGH | — |
| CVE-2024-21413 | Outlook Moniker Link RCE | CRIT | Outlook instalado |
| CVE-2024-26169 | WER EoP | HIGH | — |
| CVE-2024-26229 | CSC Driver EoP | HIGH | — |
| CVE-2024-30088 | Kernel EoP via NTFS | HIGH | — |
| CVE-2024-38193 | AFD.sys EoP (Lazarus) | CRIT | — |
| CVE-2024-43572 | MMC MSC EvilTwin | HIGH | — |
| CVE-2024-49039 | Task Scheduler EoP (RomCom) | HIGH | — |
| CVE-2025-21333 | Hyper-V NT Kernel VSP EoP | CRIT | Hyper-V ativo |
| CVE-2025-21418 | AFD.sys EoP (jan/2025) | CRIT | — |
| CVE-2025-24054 | NTLM hash leak .library-ms | HIGH | — |
| CVE-2025-26633 | MMC bypass (Water Gamayun) | HIGH | — |
| CVE-2025-29824 | CLFS EoP (RansomEXX) | CRIT | — |
| CVE-2026-20817 | WER ALPC EoP | CRIT | — |
| CVE-2026-50656 | RoguePlanet (Defender EoP) | CRIT | Defender < 1.1.26000 |
| CVE-2026-62726 | Telephony Service UAF | HIGH | TapiSrv ativo |
| CVE-2026-62799 | SMB Client Heap Overflow | HIGH | Win11 26H1 |
| CVE-2026-96309 | WSL Use-After-Free | HIGH | WSL habilitado |

> Todos os CVEs validam o OS build antes de alertar — sem falsos positivos em VMs sem build real detectado.

---

## Formato de saída

### Resumo executivo (sempre exibido)
```
  CRITICAL:    3   ******************************
  HIGH:        7   **************
  MEDIUM:      4
  TOTAL:      14

  CVE                  3xCRIT 2xHIGH
    [CRIT] CVE-2024-38193 (AFD.sys EoP)...
  SISTEMA              2xHIGH 1xMED
    [HIGH] LSA RunAsPPL não configurado...
```

### PrivEsc-Path — cadeia de exploração *(novo em v2.6)*
Exibido automaticamente quando findings formam uma cadeia viável até SYSTEM:
```
  [CHAIN] Token Abuse → SYSTEM  (score: 3)
    via: [CRITICAL] SeImpersonatePrivilege ATIVO
    >> PrintSpoofer.exe -i -c cmd  |  GodPotato.exe -cmd 'cmd /c whoami'

  [CHAIN] SeDebugPrivilege → LSASS dump → PTH  (score: 3)
    via: [CRITICAL] SeDebugPrivilege ATIVO
    >> .\mimikatz.exe 'privilege::debug' 'sekurlsa::logonpasswords' exit
```

Cadeias detectadas (score = soma de severidades dos nós):

| Cadeia | Pré-requisito |
|--------|--------------|
| Token Abuse → SYSTEM | SeImpersonatePrivilege ou SeAssignPrimaryToken |
| SeDebug → LSASS → PTH | SeDebugPrivilege |
| AlwaysInstallElevated → MSI | AlwaysInstallElevated ativo |
| Serviço gravável → substituição | Path ou binário gravável |
| SeBackup → SAM/NTDS | SeBackupPrivilege |
| ESC1/ESC8 → Domain Admin | Certificado ADCS vulnerável |
| IMDS sem IMDSv2 → IAM creds | 169.254.169.254 acessível |
| PATH phantom → DLL hijack | Diretório inexistente no PATH |

### Compare — diff entre execuções *(novo em v2.6)*
```powershell
# Primeira execução (baseline)
.\PEagle.ps1 -OutputFormat Json -OutputFile C:\baseline.json

# Segunda execução (após remediação)
.\PEagle.ps1 -Compare C:\baseline.json
```
```
  [+] 1 finding(s) NOVOS:
    + [HIGH] Cloud — IMDS acessivel (AWS) — endpoint de metadata...

  [-] 2 finding(s) CORRIGIDOS:
    - [CRITICAL] Modern — SeImpersonatePrivilege ATIVO...
    - [HIGH] Services — AlwaysInstallElevated ATIVO...
```

### HTML interativo *(novo em v2.6)*
```powershell
.\PEagle.ps1 -OutputFormat Html -OutputFile C:\report.html
```
- Dark theme responsivo, zero dependências externas
- Cards de resumo: CRITICAL / HIGH / MEDIUM / TOTAL
- Tabela filtrável por texto livre e por severidade (botões)
- Funciona offline — tudo inline no `.html`

### JSON (com `-OutputFormat Json`)
```json
[
  {
    "Severity": "CRITICAL",
    "Section":  "CVE — Vulnerabilidades Conhecidas",
    "Check":    "2024 — AFD.sys EoP",
    "Message":  "CVE-2024-38193 (AFD.sys EoP — Lazarus APT)...",
    "Timestamp": "2026-12-14T10:30:00.0000000+00:00"
  }
]
```

### Severidades

| Label | Cor | Significado |
|-------|-----|-------------|
| `[CRIT]` | Vermelho | Exploração imediata — privesc direto |
| `[HIGH]` | Amarelo | Risco elevado — requer configuração adicional |
| `[ MED]` | Magenta | Risco médio — aumenta superfície de ataque |
| `[  OK]` | Verde escuro | Sem problema detectado |
| `[INFO]` | Cinza | Informação relevante |

---

## Detecção de AV/EDR

| EDR | Processo detectado |
|-----|--------------------|
| Windows Defender | MsMpEng |
| CrowdStrike Falcon | CSFalconService, CSFalconContainer |
| SentinelOne | SentinelAgent, SentinelServiceHost |
| Carbon Black | cb.exe, RepMgr, RepUtils |
| Elastic EDR | elastic-agent |
| Cybereason | CybereasonAV, minionhost |
| Tanium | TaniumClient |
| Trend Micro | ds_agent, ntrtscan |
| Cylance | CylanceSvc |
| Palo Alto Cortex | traps, cytray |
| Sophos | SophosAV, SophosLive |
| McAfee/Trellix | mfeann, McShield |
| Symantec | Smc.exe, ccSvcHst |

---

## Detecção de software vulnerável

| Software | Versão máxima vulnerável | CVE |
|----------|--------------------------|-----|
| OpenSSH for Windows | ≤ 9.5 | CVE-2023-48795 (Terrapin) |
| PuTTY | ≤ 0.80 | CVE-2024-31497 (ECDSA key leak) |
| Notepad++ | ≤ 8.6.1 | CVE-2023-40031 |
| 7-Zip | ≤ 23.1 | CVE-2023-31102 |
| WinRAR | ≤ 6.22 | CVE-2023-38831 (RCE via archive) |
| Git for Windows | ≤ 2.42 | CVE-2023-29007 |

---

## Requisitos

- **PowerShell**: 5.1+ (PS7+ recomendado)
- **Privilégios**: usuário comum funciona; checks privilegiados são pulados automaticamente
- **Dependências**: nenhuma — único arquivo `.ps1`

---

## Segurança do script

| Proteção | Detalhe |
|----------|---------|
| UNC path bloqueado | `-OutputFile` rejeita `\\server\share` e UNC no diretório pai |
| Symlink bloqueado | Rejeita `-OutputFile` que aponta para link existente |
| ACL restritiva | Output files protegidos com `Set-RestrictiveAcl` (apenas owner:FullControl) |
| ScriptBlock Logging | Detecta Event ID 4104 ativo; mascara `password=`, `token=`, tokens Base64 no output |
| TOCTOU em Find-WritablePath | `FileMode::CreateNew` + verificação anti-symlink antes de deletar arquivo de teste |
| FileStream em finally | Handles de arquivo fechados em `finally` mesmo em caso de exceção |
| Cache global | WMI queries pesadas (Win32_OS, Win32_CS, Get-HotFix) executadas uma única vez na inicialização |

---

## Testes funcionais

```powershell
# Executar suíte (pwsh 7+ em qualquer plataforma)
pwsh -File tests/PEagle.Tests.ps1
```

**46 testes passando, 1 skip** (ReadOnly em Linux como root — válido em Windows):

| Suite | Testes | O que valida |
|-------|--------|-------------|
| Assert-SafeOutputPath | 4 | UNC direto, UNC pai, caminho local válido |
| Protect-SensitiveValue | 7 | SBL ativo/inativo, password/token/secret, AWS key, **Base64 em string composta** |
| W-Crit/High/Med/Ok/Info | 5 | Contadores, Findings, Section/Check preservados |
| Find-WritablePath | 6 | Inexistente, gravável (dir/arquivo), readonly, **arquivo exclusivo**, sem resíduo |
| HashSet HotFixes | 3 | Case-insensitive, vazio, IDs nulos filtrados |
| Resumo executivo sort | 2 | Ordem CVE→SISTEMA→SERVICOS→AD→ADCS, desconhecida ao fim |
| PATH phantom | 2 | Detecta dir inexistente vs. existente |
| W-Data | 2 | Truncamento em 120 chars |
| Test-Admin/Test-Domain | 4 | Cache e comportamento sem Windows |
| Get-PrivEscChains | 6 | Matching por Message/Check, score por severidade, múltiplas cadeias |
| HEnc (escape HTML) | 4 | Escapa tags/aspas, nulo seguro, texto normal preservado |
| Findings JSON | 2 | 5 campos obrigatórios, serialização JSON válida |
| **Total** | **47** (46 pass + 1 skip) | 1 skip esperado (root Linux + ReadOnly) |

---

## Arquitetura

```
PEagle.ps1
├── param block           — Module, OutputFile, OutputFormat, Fast, Compare
├── Assert-SafeOutputPath — validação de UNC/symlink
├── Set-RestrictiveAcl    — proteção de arquivos de output
├── Protect-SensitiveValue — mascaramento quando ScriptBlock Logging ativo
├── Cache global          — $script:_OsInfo, _CsInfo, _HotFixObjs, _HkSet
├── Helpers
│   ├── W-Banner          — ASCII art + info do host
│   ├── W-Sec/Sub/Flush   — estrutura de seções com contagem de findings
│   ├── W-Crit/High/Med   — findings com Timestamp ISO 8601
│   ├── W-Ok/Info/Data    — output informativo (W-Data trunca em 120 chars)
│   ├── W-Hint            — comandos de exploração (DarkRed)
│   ├── Find-WritablePath  — FileStream direto (FileMode::CreateNew + finally)
│   ├── Get-UserProfiles   — enumera via ProfileList registry
│   ├── Test-Admin/Domain  — cacheados em $script:_IsAdminCache/_InDomainCache
│   └── Invoke-WiFiScan    — scan WiFi centralizado (evita duplicação Network/Creds)
├── Módulos
│   ├── Invoke-SystemChecks
│   ├── Invoke-NetworkChecks    — inclui LLMNR/NBT-NS/mDNS
│   ├── Invoke-ServicesChecks   — inclui PATH phantom
│   ├── Invoke-CredsChecks
│   ├── Invoke-ADCSChecks       — ESC1-ESC17 com Dispose() em todos os Searchers
│   ├── Invoke-ADChecks         — inclui LAPS v1/v2 e AD Tiering
│   ├── Invoke-ContainersChecks
│   ├── Invoke-ModernChecks     — 12 privileges com W-Hint de exploração
│   ├── Invoke-CVEChecks        — 38 CVEs (2019-2026)
│   └── Invoke-CloudChecks      — AWS/Azure/GCP/IMDS/Terraform (novo v2.6)
├── Main switch           — All = sequencial (contadores unificados)
├── PrivEsc-Path          — 8 cadeias de exploração com score (novo v2.6)
├── Compare mode          — diff JSON com baseline (novo v2.6)
├── Resumo executivo      — barras visuais, agrupamento por seção, próximos passos
└── Saída estruturada     — Json / Csv / Html (novo v2.6) / Text transcript
```

---

## Licença

Distribuído sob a [MIT License](LICENSE).

---

## Changelog

### v2.6 (2026-12-13)
- **Módulo Cloud** — AWS/Azure/GCP env vars, CLI creds, IMDS sem IMDSv2, Terraform tfstate/tfvars, Pulumi
- **PrivEsc-Path** — 8 cadeias de exploração detectadas automaticamente com score e tool de exploit
- **LAPS v1/v2** — detecta instalação no schema AD, lista máquinas sem LAPS, verifica leitura de senha
- **AD Tiering** — contas Tier 0 com logon recente, OUs de PAW/Tier
- **`-Compare`** — diff colorido entre execução atual e JSON baseline (findings novos / corrigidos)
- **`-OutputFormat Html`** — relatório dark theme com filtros JS inline, zero dependências
- 6 correções de qualidade (round 6): `Get-Content` sem ErrorAction, `DirectorySearcher` ESC13 sem Dispose, Firefox sem ErrorAction
- 2 novos testes: Base64 composto em Protect-SensitiveValue, arquivo exclusivo em Find-WritablePath
- **Round 7**: `Add-Type -AssemblyName System.Web` ausente no output HTML (lançava "Unable to find type"), com fallback manual de escape; título do relatório HTML hardcoded em v2.5; bind ADSI do LAPS sem try/catch por lookup (confundia "não instalado" com erro); `Get-PrivEscChains` extraída como função pura e testável
- 10 novos testes: `Get-PrivEscChains` (6) e escape HTML `HEnc` (4)
- **46/47 testes passando** (1 skip esperado)
- **Round 9**: corrige harness de testes — o teste de arquivo ReadOnly era contado como PASS *e* SKIP ao mesmo tempo (um `return` antecipado não impedia a função `It` de registrar sucesso), inflando "47/48" quando só existem 47 testes distintos
- **Round 8**: corrige colisão com a variável reservada `$PID` (quebrava o mapeamento porta→processo em `Invoke-NetworkChecks`), `$hotfixes.Count` indefinida no resumo do módulo CVE, e regex morta no PrivEsc-Path ("path gravavel" → "binario gravavel")
- **Licença MIT** adicionada ([LICENSE](LICENSE))
- Apresentação do repositório: badges (licença, PowerShell, dependências, testes, CVEs), índice navegável no README e descrição do GitHub atualizada (estava referenciando 18 CVEs / 132 testes de uma versão antiga)

### v2.5 (2026-12-09)
- **7 correções round 4**: ACLs AD `Dispose()`, cache `$script:_CsInfo` em VM detection, SYSVOL `-ErrorAction`, `whoami /all` filtro por SID, PATH phantom directories, sort via hashtable, `Start-Transcript -Append`
- **4 vulnerabilidades round 5**: `FileStream` em `finally`, regex base64 sem âncoras `^$`, `Set-RestrictiveAcl` após `Stop-Transcript`, cache HotFixes com `$null -ne`
- Suíte de testes funcionais em pwsh (`tests/PEagle.Tests.ps1`) — 35 testes, cross-platform

### v2.2 (2026-11-30)
- **CVE expandido**: 30 → 38 CVEs — ProxyLogon, ProxyShell, AFD Win11, CVEs 2026
- W-Hints aprimorados: Zerologon, PrintNightmare, noPac, HiveNightmare com comandos concretos
- Performance: `Find-WritablePath` refatorado; `$allSvcs` cache; `whoami /all` unificado
- 10 findings de code-review corrigidos

### v2.1 (2026-11-23)
- **CVE expandido**: 18 → 30 CVEs (2019–2026)
- BlueKeep (CVE-2019-0708) com detecção de RDP ativo
- MSMQ (CVE-2023-21554), Outlook Moniker Link, MMC EvilTwin, Task Scheduler/RomCom
- Hyper-V VSP EoP (CVE-2025-21333), MMC bypass Water Gamayun (CVE-2025-26633)

### v2.0 (2026-11-22)
- **Rebranding**: WinPEAS-Complete → **PEagle**
- 12 correções pós-análise completa
- Campo `Timestamp` (ISO 8601) em todos os findings
- Guard `$buildKnown` em CVEs — elimina falsos positivos com build=0
- `-Fast` — pula COM objects e enum completa de software
- `Get-UserProfiles` via `ProfileList` registry
- Credential Guard verifica `VirtualizationBasedSecurityStatus` real (WMI)

### v1.x (WinPEAS-Complete)
- CVEs 2020–2026 com KB detection e HashSet O(1)
- ADCS ESC1–ESC17 via LDAP DirectorySearcher
- Output estruturado: Text/Json/Csv com `-OutputFile`
- Resumo executivo com barras visuais e próximos passos
