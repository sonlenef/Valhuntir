#Requires -Version 5.1
<#
.SYNOPSIS
    Valhuntir LLM Client Setup for Windows

.DESCRIPTION
    Joins the SIFT gateway and creates a functional $HOME\vhir\ workspace
    with MCP config, forensic controls, and discipline docs.

.PARAMETER Sift
    Gateway URL (required). Example: https://192.168.1.100:4508

.PARAMETER Code
    Join code (required). Generated on SIFT with: vhir setup join-code

.PARAMETER Uninstall
    Remove Valhuntir workspace and forensic controls.

.PARAMETER Help
    Show help and exit.

.EXAMPLE
    .\setup-client-windows.ps1 -Sift https://192.168.1.100:4508 -Code XXXX-XXXX
.EXAMPLE
    .\setup-client-windows.ps1 -Uninstall
#>
param(
    [string]$Sift,
    [string]$Code,
    [string]$Client,
    [string]$Examiner,
    [string]$CaCert,
    [Alias("CertSha256")]
    [string]$GatewayCertSha256 = $env:VHIR_GATEWAY_CERT_SHA256,
    [Alias("y")]
    [switch]$Yes,
    [switch]$Insecure,
    [switch]$Uninstall,
    [switch]$Help
)

$ErrorActionPreference = "Stop"
$siftMcpTag = "v0.6.6.3"

# =============================================================================
# Helpers
# =============================================================================

function Write-Info  { param([string]$Msg) Write-Host "[INFO] $Msg" -ForegroundColor Blue }
function Write-Ok    { param([string]$Msg) Write-Host "[OK] $Msg" -ForegroundColor Green }
function Write-Warn  { param([string]$Msg) Write-Host "[WARN] $Msg" -ForegroundColor Yellow }
function Write-Err   { param([string]$Msg) Write-Host "[ERROR] $Msg" -ForegroundColor Red }
# $Text for the console: each control character (C0, DEL, C1) escaped as \t, \n,
# \r or \xNN, and what isn't a character (a lone surrogate, U+FFFE, U+FFFF) and
# U+2028 and U+2029 (which a YAML quoted string folds) as \xNNNN. Text it changes
# can't be held in a client's file. (The file stays ASCII: those code units are
# built with [char].)
function Show-Text {
    param([string]$Text)
    $high = [string][char]0xD800 + '-' + [char]0xDBFF
    $low = [string][char]0xDC00 + '-' + [char]0xDFFF
    $folded = [string][char]0x2028 + [char]0x2029
    $refused = '[\x00-\x1f\x7f-\x9f' + [char]0xFFFE + [char]0xFFFF + $folded + ']' +
        "|[$high](?![$low])|(?<![$high])[$low]"
    [regex]::Replace($Text, $refused, {
        param($m)
        $c = [int][char]$m.Value
        if ($c -eq 9) { '\t' } elseif ($c -eq 10) { '\n' } elseif ($c -eq 13) { '\r' } else { '\x{0:x2}' -f $c }
    })
}

# Merge a hashtable of vhir's settings into the user's (from ConvertFrom-Json):
# a list is a union, a nested object is merged the same way, a scalar is set
function Merge-Union($cur, $new) {
    foreach ($k in $new.Keys) {
        $v = $new[$k]
        $have = $cur.PSObject.Properties[$k]
        if (-not $have) {
            $cur | Add-Member -NotePropertyName $k -NotePropertyValue $v
        } elseif ($v -is [hashtable] -and $have.Value -is [psobject] -and $have.Value -isnot [string] -and $have.Value -isnot [array]) {
            Merge-Union $have.Value $v
        } elseif (($v -is [array]) -and ($have.Value -is [array] -or $have.Value -is [string])) {
            $list = [System.Collections.Generic.List[object]]::new()
            foreach ($x in @($have.Value)) { $list.Add($x) }
            foreach ($x in $v) { if (-not $list.Contains($x)) { $list.Add($x) } }
            $cur.$k = $list.ToArray()
        } else {
            $cur.$k = $v
        }
    }
}

# A user's file is backed up before it's changed, with the command that puts it back.
# -OwnerOnly: the file holds the gateway token. A copy takes the access its folder
# gives a new file, not the file's, so the backup is made empty and only the user's
# first, and then its bytes go in.
function Backup-UserFile {
    param([string]$Path, [switch]$OwnerOnly)
    $base = "$Path.vhir-backup-$((Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'))"
    $bak = $base; $n = 1
    while (Test-Path -LiteralPath $bak) { $n++; $bak = "$base-$n" }
    if ($OwnerOnly) {
        Protect-OwnerOnly $bak
        try {
            [IO.File]::WriteAllBytes($bak, [IO.File]::ReadAllBytes($Path))
        } catch {
            Remove-Item -LiteralPath $bak -Force -ErrorAction SilentlyContinue
            throw
        }
    } else {
        Copy-Item -LiteralPath $Path -Destination $bak -ErrorAction Stop
    }
    Write-Warn "Backed up $Path -> $bak"
    $q = { param($s) "'" + ($s -replace "'", "''") + "'" }
    Write-Host "    To undo: Copy-Item -LiteralPath $(& $q $bak) -Destination $(& $q $Path) -Force"
}
# A file that holds the gateway token is only the user's before the token goes in:
# one that isn't there is made empty, then given that access. A write over a file
# that is there keeps its access. Throws when the access can't be set, and an
# empty file it made is taken away again.
function Protect-OwnerOnly {
    param([string]$Path)
    $made = $false
    if (-not (Test-Path -LiteralPath $Path)) {
        [IO.File]::WriteAllBytes($Path, [byte[]]@())
        $made = $true
    }
    try {
        if ($env:OS -eq "Windows_NT") {
            $acl = Get-Acl -LiteralPath $Path
            $acl.SetAccessRuleProtection($true, $false)
            $acl.Access | ForEach-Object { $acl.RemoveAccessRule($_) } | Out-Null
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                [System.Security.Principal.WindowsIdentity]::GetCurrent().Name,
                "FullControl", "Allow")
            $acl.AddAccessRule($rule)
            Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
        } else {
            [IO.File]::SetUnixFileMode($Path, [IO.UnixFileMode]"UserRead, UserWrite")
        }
    } catch {
        if ($made) { Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue }
        throw
    }
}
# Write new text over a file, backing the file up first if that changes it.
# Returns whether it was written: not when the backup fails. -OwnerOnly: the text
# holds the gateway token, so the file, its backup (Backup-UserFile -OwnerOnly) and
# the staging file are only the user's before any of it is written.
function Set-UserFile {
    param([string]$Path, [string]$Text, [switch]$OwnerOnly)
    $tmp = "$Path.vhir-new"
    # -Force: pwsh off Windows calls a file named with a leading "." hidden
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue  # only this run's text
    try {
        if ($OwnerOnly) {
            Protect-OwnerOnly $tmp
            if (Test-Path -LiteralPath $Path) { Protect-OwnerOnly $Path }
        }
        $Text | Set-Content -LiteralPath $tmp -Encoding UTF8 -ErrorAction Stop
    } catch {
        Write-Warn "Could not write ${tmp}: $($_.Exception.Message). $Path NOT changed."
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue  # none left part-written
        return $false
    }
    $new = [IO.File]::ReadAllBytes($tmp)
    if ($new.Length -ge 3 -and $new[0] -eq 0xEF -and $new[1] -eq 0xBB -and $new[2] -eq 0xBF) {
        if ($new.Length -eq 3) { $new = [byte[]]@() } else { $new = $new[3..($new.Length - 1)] }
    }
    Remove-Item -LiteralPath $tmp -Force
    if ((Test-Path -LiteralPath $Path) -and
        (($new -join ',') -ne ([IO.File]::ReadAllBytes($Path) -join ','))) {
        try { Backup-UserFile $Path -OwnerOnly:$OwnerOnly } catch {
            Write-Warn "Could not back up ${Path}: $($_.Exception.Message). NOT changed."
            return $false
        }
    }
    if ($OwnerOnly -and -not (Test-Path -LiteralPath $Path)) {
        try { Protect-OwnerOnly $Path } catch {
            Write-Warn "Could not make $Path only yours: $($_.Exception.Message). NOT written."
            return $false
        }
    }
    [IO.File]::WriteAllBytes($Path, $new)
    return $true
}

function Prompt-YN {
    param([string]$Msg, [bool]$Default = $true)
    if ($Yes) { return $Default }
    if ($Default) { $suffix = "[Y/n]" } else { $suffix = "[y/N]" }
    $answer = Read-Host "$Msg $suffix"
    if ([string]::IsNullOrWhiteSpace($answer)) { return $Default }
    return ($answer.Trim().ToLower() -eq "y")
}

function Prompt-YN-Strict {
    param([string]$Msg)
    while ($true) {
        $answer = Read-Host "$Msg [y/n]"
        if ($null -eq $answer) { return $false }
        if ($answer.Trim().ToLower() -eq "y") { return $true }
        if ($answer.Trim().ToLower() -eq "n") { return $false }
        Write-Host "    Please enter y or n."
    }
}

$siftAssetSha256 = @{
    "AGENTS.md" = "3a0caf249ddaa7f5d4b942801fc518a8cf390e7d52f2ac052f92c55af3d16845"
    "agents/finding-skeptic/claude.md" = "55da873bbfa0158093d8fc0ba0430aebd44a74e06909532d851da0e8fbeac344"
    "agents/finding-skeptic/codex.toml" = "ab430ff1e08fdf7c861f98ce4ca03e6c6607fc8fa268c076e2eba33fb716814e"
    "claude-code/full/CLAUDE.md" = "3ff03303d6530bb5bc3040e8e09d3276e98360e7e265c33b339f172d3be16bba"
    "claude-code/full/FORENSIC_DISCIPLINE.md" = "9ec70d451fd5c9baa8aca3d75db7556f199d9a35dcabeac05f15afedfce3a4e7"
    "claude-code/full/commands/welcome.md" = "3c05223b9858139b350d079080a1f9db784b95e09fb66ece3327f7597b1a0cc3"
    "claude-code/full/hooks/case-dir-check.sh" = "c584e49679cee2ddaeedfc2b3a4d8b63025cf87dabd98a79d1a5f907e75e2c92"
    "claude-code/shared/FORENSIC_TOOLS.md" = "fb660a592d719b58d7b1a2e8b1bf304f1e8dfd49b6a0aabb87f367741b1d62b1"
    "claude-code/shared/hooks/case-data-guard.sh" = "6189be85b6808ac09edafcc97abb6fb9dab9ff62e12a45200152c41524a65d06"
    "claude-code/shared/hooks/codex-skeptic-tools.sh" = "d84ad5ef7bfbb09e6e3a3faa825fcaa952e7701c814bc9790a615e178e0c1d05"
    "claude-code/shared/hooks/codex-stdin-capture.sh" = "7e5cb1df244449eb9f3eebd94077d1a2d07a357c4fbe30349ae669dcc3c971eb"
    "claude-code/shared/hooks/forensic-audit.sh" = "06dca3411e963eb8457c89e0634421f2670a8b2b2ce23d1a9092412ce0f17624"
    "claude-code/shared/hooks/mcp-route.py" = "4c630c8b06d27bc6a3c8f63ebc120f8369f2f74a5e20bd64d89375cfd4b34f90"
    "claude-code/shared/hooks/mcp-routes.tsv" = "48ee1b8b20e182fda2cb65fcfc462b2933c23a1a84c14d1aaa330ffb121a9fbc"
    "codex/OVERLAY.md" = "51ffe2f80b014dcecdbc47b8f3866fe47f63bed2edbde71396835bcce7fda711"
    "codex/REMOTE.md" = "db53fc4982ecc1a3f39cbe9afd5f8f2248922437ba9da8d377f2b342fca3ca12"
    "codex/requirements.toml" = "06181c639ba07f8aad30afd33fa3de754ee0afff183e647b5e7476924bcd0add"
    "skills/MANIFEST" = "ead17bac86b8dce4398051c8eecaacf59ca8170ebcd72153eaeddbd6c6fb9052"
    "skills/README.md" = "7ac21610846184fc6ef3d4959c8ebb2ad8181f87f083eba8c45c3848f8b2ce00"
    "skills/finding-skeptic/SKILL.md" = "a227d01d6a4f11075b904863e7707563714036607dcc2445bad8b2c684de3319"
    "skills/vhir-ingest/SKILL.md" = "60ca4fd6d83770efb94d8e9cdcb7285efd24686a6ce96f516a1c5d3ecd96e01e"
    "skills/vhir-malware-escalation/SKILL.md" = "461bd47ef6acb0a8d0e3571f9aeaffe4fcc5c161c190da91ca57ca649fdb7a34"
    "skills/vhir-playbooks/SKILL.md" = "50ff5187b77b7913b5ab0887fefe5dfe6e03411687b93d749b7d070d050fb841"
    "skills/vhir-playbooks/references/credential_access.md" = "f17ff6f57added06badfa7d8c73232b7306eb4378d18097feb05b1a416b4ca30"
    "skills/vhir-playbooks/references/data_staging.md" = "0db9222d5d22fbbc08aaab780977184d9d32314463106bb0ea8c8975a7084df1"
    "skills/vhir-playbooks/references/dns_anomaly.md" = "4d2087273429b81eab513d470b8857ede47bed182786835f6eca5edd01f84018"
    "skills/vhir-playbooks/references/email_compromise.md" = "b658515ac4a95be97266b3cb14dd91c005d702325a2427103a097a1880ff274b"
    "skills/vhir-playbooks/references/log_tampering.md" = "e52154ce9c96777d9d7f3f8379549692d82a42d95e905221ce3118d5b95fed3f"
    "skills/vhir-playbooks/references/malware_analysis.md" = "1ab56571eaea6e56f0207f4665d65a8a17de008c5b11c5a0757095626b70ee35"
    "skills/vhir-playbooks/references/powershell_anomaly.md" = "0ffd84c2d954f3b9d88532018a82db12a3f42feeca6f59ddbf2c7ac7a723d506"
    "skills/vhir-playbooks/references/remote_access.md" = "8cbdffb480f4c5779bbd0ae41d0eadb66daca4bc5094cc46bafc03c3283a21f0"
    "skills/vhir-playbooks/references/suspicious_autorun.md" = "a89616a8a0c09444547b7054e9ff54cc17971df5b7a41c2f3e011a02755280bc"
    "skills/vhir-playbooks/references/suspicious_connection.md" = "00edb2ef0e822726ec4659ef76a0dbf5638684eeedd56406407e8d790e1bc058"
    "skills/vhir-playbooks/references/suspicious_execution.md" = "41eaca8a5955d08ae2ce6b1cd23f68c2f8aefb960c382e0466876316df1c5393"
    "skills/vhir-playbooks/references/timestomping.md" = "8fc234e6d657113611431b4baa063fe030fbc2c7909132176e7551876e613fea"
    "skills/vhir-playbooks/references/unusual_logon.md" = "ff135383bd3dfc9e777d0c561c6cd669c5603a999ac78803c979f3d77f981ead"
    "skills/vhir-playbooks/references/usb_activity.md" = "49f6c9683e5d58c14b6cace9aae9bab1a4642e8e21a3db6feccefad912745bf2"
    "skills/vhir-report-writing/SKILL.md" = "b025e859845e90da13177589d0da042a14fdc0a9c052c0bf6c30e20f639b3c73"
    "skills/vhir-start-case/SKILL.md" = "7ea51be5a167d47dc20cf4ad2a0aa43fb44df4e965af63ebc06a0351dfd4d17d"
    "skills/vhir-tool-reference/SKILL.md" = "65369cbfe2270a784791fd751cebabcae6a161aeaf6fc3ce8a6787f5d969182c"
    "skills/vhir-welcome/SKILL.md" = "6871f59659b938b6d4634848092cd362c68e8b3fe84a90c3bdac12b1b08e1307"
}

function Get-SiftAssetSha256 {
    param([string]$Rel)
    return $siftAssetSha256[$Rel]
}

function Invoke-VerifiedSiftFetch {
    param([string]$Rel, [string]$OutFile, [switch]$NormalizeLf)
    $expected = Get-SiftAssetSha256 $Rel
    if (-not $expected) {
        Write-Warn "Refused unpinned asset: $Rel"
        return $null
    }
    $tag = if ($siftMcpTag) { $siftMcpTag } else { "v0.6.6.3" }
    $uri = "$githubRaw/sift-mcp/$tag/$Rel"
    $resp = Invoke-WebRequest -Uri $uri -UseBasicParsing -TimeoutSec 30
    $raw = $resp.Content
    if ($raw -is [string]) {
        $bytes = ([System.Text.UTF8Encoding]::new($false)).GetBytes($raw)
    } else {
        $bytes = [byte[]]$raw
    }
    if ($expected -ne "SKIP") {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $got = ([System.BitConverter]::ToString($sha.ComputeHash($bytes))).Replace("-", "").ToLowerInvariant()
        } finally {
            $sha.Dispose()
        }
        if ($got -cne $expected.ToLowerInvariant()) {
            throw "SHA-256 mismatch for $Rel (expected $expected, got $got)"
        }
    }
    $text = [System.Text.Encoding]::UTF8.GetString($bytes)
    if ($NormalizeLf) { $text = $text -replace "`r`n", "`n" }
    if ($OutFile) {
        $parent = Split-Path $OutFile -Parent
        if ($parent) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
        if ($NormalizeLf) {
            [IO.File]::WriteAllText($OutFile, $text, ([System.Text.UTF8Encoding]::new($false)))
        } else {
            [IO.File]::WriteAllBytes($OutFile, $bytes)
        }
    }
    return $text
}

# Fetch every skill file skills/MANIFEST lists into $Dest. Each file is fetched
# and verified against its pinned SHA-256 digest. Counts failures in
# $script:errors.
function Fetch-Skills {
    param([string]$Dest)
    Write-Info "Fetching skills..."
    try {
        $manifest = Invoke-VerifiedSiftFetch -Rel "skills/MANIFEST"
        if ($null -eq $manifest) { throw "unpinned" }
    } catch {
        Write-Warn "Could not fetch the skills list"
        $script:errors++
        return
    }
    $fetched = 0
    foreach ($rel in ($manifest -split "`r?`n")) {
        if (-not $rel -or $rel.StartsWith("#")) { continue }
        if ($rel -notmatch '^[A-Za-z0-9._/-]+$' -or $rel.Contains("..") -or $rel.StartsWith("/")) {
            Write-Warn "Skipped an unexpected skills path: $rel"
            $script:errors++
            continue
        }
        $sep = [IO.Path]::DirectorySeparatorChar
        $target = Join-Path $Dest ($rel -replace '/', $sep)
        try {
            $okText = Invoke-VerifiedSiftFetch -Rel "skills/$rel" -OutFile $target
            if ($null -eq $okText) { throw "unpinned" }
            $fetched++
        } catch {
            Write-Warn "Could not fetch skills/$rel"
            $script:errors++
        }
    }
    Write-Ok "$fetched skill files"
}


# =============================================================================
# Banner + Help
# =============================================================================

Write-Host ""
Write-Host "============================================================" -ForegroundColor White
Write-Host "  Valhuntir - LLM Client Setup (Windows)" -ForegroundColor White
Write-Host "  AI-Assisted Forensic Investigation" -ForegroundColor White
Write-Host "============================================================" -ForegroundColor White
Write-Host ""

if ($Help) {
    Write-Host "Usage: .\setup-client-windows.ps1 -Sift URL -Code CODE [OPTIONS]"
    Write-Host ""
    Write-Host "Parameters:"
    Write-Host "  -Sift URL                 Gateway URL (required)"
    Write-Host "  -Code CODE                Join code (required)"
    Write-Host "  -Client CLIENT            LLM client (claude-code, codex, librechat)"
    Write-Host "  -Examiner NAME            Examiner identity"
    Write-Host "  -CaCert PATH              CA certificate PEM for TLS verification"
    Write-Host "  -GatewayCertSha256 HEX    Gateway leaf certificate DER SHA-256 pin"
    Write-Host "  -Insecure                 Skip TLS certificate verification"
    Write-Host "  -Yes                      Non-interactive defaults"
    Write-Host "  -Uninstall                Remove Valhuntir workspace"
    Write-Host "  -Help                     Show this help"
    exit 0
}

# =============================================================================
# Uninstall
# =============================================================================

if ($Uninstall) {
    $deployDir = Join-Path $HOME "vhir"
    Write-Host ""
    Write-Host "Valhuntir Forensic Controls - Uninstall" -ForegroundColor White
    Write-Host ""

    # Codex: Valhuntir's profile, skills and agent (never ~/.codex/config.toml)
    $codexFiles = @()
    foreach ($f in @((Join-Path $HOME (Join-Path ".codex" "valhuntir.config.toml")),
                     (Join-Path $HOME (Join-Path ".codex" (Join-Path "agents" "finding-skeptic.toml"))))) {
        if (Test-Path -LiteralPath $f -PathType Leaf) { $codexFiles += $f }
    }
    $agentSkills = Join-Path $HOME (Join-Path ".agents" "skills")
    if (Test-Path -LiteralPath $agentSkills) {
        $codexFiles += Get-ChildItem -LiteralPath $agentSkills -Directory |
            Where-Object { $_.Name -like "vhir-*" -or $_.Name -eq "finding-skeptic" } |
            ForEach-Object { $_.FullName }
    }
    if ($codexFiles.Count -gt 0) {
        Write-Host "  Codex files:"
        $codexFiles | ForEach-Object { Write-Host "    $_" }
        if (Prompt-YN-Strict "  Remove Valhuntir's Codex profile, skills and agent?") {
            $codexFiles | ForEach-Object { Remove-Item -LiteralPath $_ -Recurse -Force }
            Write-Ok "Removed Valhuntir's Codex files"
        }
        Write-Host ""
    }

    if ($env:OS -eq "Windows_NT") {
        foreach ($evName in @("VHIR_EXAMINER", "CODEX_CA_CERTIFICATE", "NODE_EXTRA_CA_CERTS")) {
            $curEv = [Environment]::GetEnvironmentVariable($evName, "User")
            if ($curEv -and ($evName -eq "VHIR_EXAMINER" -or $curEv -like "*.vhir*")) {
                [Environment]::SetEnvironmentVariable($evName, $null, "User")
            }
        }
    }

    if (-not (Test-Path $deployDir)) {
        Write-Info "No Valhuntir workspace found at $deployDir."
        exit 0
    }

    Write-Host "  Valhuntir workspace: $deployDir"
    $casesDir = Join-Path $deployDir "cases"
    if (Test-Path $casesDir) {
        Write-Host ""
        Write-Host "  WARNING: $casesDir contains case data." -ForegroundColor Yellow
        Write-Host "  Back up case data before removing the workspace."
    }
    Write-Host ""

    if (Prompt-YN-Strict "  Remove entire Valhuntir workspace ($deployDir)?") {
        Remove-Item -Path $deployDir -Recurse -Force
        $configYaml = Join-Path $HOME (Join-Path ".vhir" "config.yaml")  # 5.1: two paths
        if (Test-Path $configYaml) { Remove-Item -Path $configYaml -Force }
        Write-Ok "Removed $deployDir"
    } elseif (Prompt-YN-Strict "  Remove Valhuntir config files only (preserving cases/)?") {
        Write-Host ""
        Write-Host "  Removing config files only (preserving cases/)..."
        $claudeDir = Join-Path $deployDir ".claude"
        $mcpJson = Join-Path $deployDir ".mcp.json"
        if (Test-Path $claudeDir) { Remove-Item -Path $claudeDir -Recurse -Force }
        if (Test-Path $mcpJson) { Remove-Item -Path $mcpJson -Force }
        foreach ($f in @("CLAUDE.md", "AGENTS.md", "FORENSIC_DISCIPLINE.md", "TOOL_REFERENCE.md", "librechat_mcp.yaml", "vhir-mcp-config.json")) {
            $fp = Join-Path $deployDir $f
            if (Test-Path $fp) { Remove-Item -Path $fp -Force }
        }
        $configYaml = Join-Path $HOME (Join-Path ".vhir" "config.yaml")  # 5.1: two paths
        if ((Test-Path $configYaml) -and (Prompt-YN-Strict "  Remove $configYaml?")) {
            Remove-Item -Path $configYaml -Force
        }
        Write-Ok "Config files removed. $casesDir preserved."
    } else {
        Write-Info "Skipped workspace removal."
    }

    Write-Host ""
    Write-Host "Uninstall complete."
    exit 0
}

# =============================================================================
# Validate
# =============================================================================

if ($Client) {
    if ($Client -eq "open-webui") {
        Write-Err "Open WebUI is no longer supported as of 0.6.6.2. Supported clients: Claude Code, Codex and LibreChat."
        exit 1
    }
    if ($Client -notin @("claude-code", "codex", "librechat")) {
        Write-Err "Other / manual client setup is no longer supported as of 0.6.6.2. Supported clients: Claude Code, Codex and LibreChat."
        exit 1
    }
}

if (-not $Sift) {
    Write-Err "Gateway URL is required: -Sift https://IP:4508"
    exit 1
}
if (-not $Code) {
    Write-Err "Join code is required: -Code XXXX-XXXX"
    exit 1
}

$Sift = $Sift.TrimEnd('/')
# No client's file can hold a gateway address with a control character (or what
# isn't a character): it is refused before any is written
if ($Sift -cne (Show-Text $Sift)) {
    Write-Err "The gateway address $(Show-Text $Sift) can't be used: it contains a control character."
    exit 1
}

# Enforce TLS 1.2+ across PowerShell 5.1 and 7+
try {
    $proto = [Net.SecurityProtocolType]::Tls12
    if ([Enum]::GetNames([Net.SecurityProtocolType]) -contains "Tls13") {
        $proto = $proto -bor [Net.SecurityProtocolType]::Tls13
    }
    [Net.ServicePointManager]::SecurityProtocol = $proto
} catch {}

$caCertResolved = $null
if ($CaCert) {
    if (-not (Test-Path -LiteralPath $CaCert -PathType Leaf)) {
        Write-Err "CA certificate file not found: $CaCert"
        exit 1
    }
    $caCertResolved = (Resolve-Path -LiteralPath $CaCert).Path
} else {
    $defaultCa = Join-Path $HOME (Join-Path ".vhir" (Join-Path "tls" "ca-cert.pem"))
    if (Test-Path -LiteralPath $defaultCa -PathType Leaf) {
        $caCertResolved = $defaultCa
    }
}

$normalizedPin = $null
if ($GatewayCertSha256) {
    $normalizedPin = (($GatewayCertSha256.Trim() -replace '^(?i)sha256:\s*', '') -replace ':', '').Trim().ToLowerInvariant()
    if ($normalizedPin -notmatch '^[0-9a-f]{64}\z') {
        Write-Err "Invalid -GatewayCertSha256 fingerprint (expected 64 hex characters): $GatewayCertSha256"
        exit 1
    }
}

# The gateway's certificate is checked on the join request's own connection
# (a separate probe connection proves nothing about the next one). Compiled C#,
# because a PowerShell scriptblock can't run as a .NET callback on a thread
# pool thread (PowerShell 7's HttpClient).
$script:VhirGatewayTlsSource = @'
using System;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

public static class VhirGatewayTls
{
    public static string Pin;
    public static X509Certificate2Collection Anchors = new X509Certificate2Collection();
    public static bool Insecure;
    public static string Failure;

    public static bool Check(X509Certificate cert, SslPolicyErrors errors)
    {
        if (Insecure) { return true; }
        if (cert == null) { Failure = "the gateway presented no TLS certificate"; return false; }
        byte[] der = cert.Export(X509ContentType.Cert);
        string hex;
        using (SHA256 sha = SHA256.Create())
        {
            hex = BitConverter.ToString(sha.ComputeHash(der)).Replace("-", "").ToLowerInvariant();
        }
        if (!String.IsNullOrEmpty(Pin))
        {
            if (String.Equals(hex, Pin, StringComparison.Ordinal)) { return true; }
            Failure = "gateway TLS certificate SHA-256 mismatch (expected " + Pin + ", got " + hex + ")";
            return false;
        }
        if (Anchors.Count > 0)
        {
            if ((errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0)
            {
                Failure = "gateway TLS certificate does not name this host";
                return false;
            }
            X509Chain chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
            chain.ChainPolicy.ExtraStore.AddRange(Anchors);
            if (chain.Build(new X509Certificate2(der)) && chain.ChainElements.Count > 0)
            {
                string root = chain.ChainElements[chain.ChainElements.Count - 1].Certificate.Thumbprint;
                foreach (X509Certificate2 anchor in Anchors)
                {
                    if (String.Equals(anchor.Thumbprint, root, StringComparison.OrdinalIgnoreCase)) { return true; }
                }
            }
            Failure = "gateway TLS certificate is not signed by the given CA";
            return false;
        }
        if (errors == SslPolicyErrors.None) { return true; }
        Failure = "gateway TLS certificate is not trusted (" + errors + ")";
        return false;
    }

    public static bool Legacy(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors)
    {
        return Check(cert, errors);
    }

    public static bool Http(object request, X509Certificate2 cert, X509Chain chain, SslPolicyErrors errors)
    {
        return Check(cert, errors);
    }

    public static RemoteCertificateValidationCallback LegacyCallback()
    {
        return new RemoteCertificateValidationCallback(Legacy);
    }
}
'@

function Initialize-GatewayTlsCheck {
    param([string]$Pin, [string]$CaPemPath, [bool]$AllowAny)
    if (-not ('VhirGatewayTls' -as [type])) {
        Add-Type -TypeDefinition $script:VhirGatewayTlsSource -Language CSharp
    }
    [VhirGatewayTls]::Pin = $Pin
    [VhirGatewayTls]::Insecure = $AllowAny
    [VhirGatewayTls]::Failure = $null
    [VhirGatewayTls]::Anchors.Clear()
    if ($CaPemPath -and -not $Pin) {
        $pemText = [IO.File]::ReadAllText($CaPemPath)
        $found = [regex]::Matches($pemText, '-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\r\n]+?)\s*-----END CERTIFICATE-----')
        foreach ($m in $found) {
            $caBytes = [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s+', ''))
            $caX509 = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(,$caBytes)
            [void][VhirGatewayTls]::Anchors.Add($caX509)
        }
        if ([VhirGatewayTls]::Anchors.Count -eq 0) { throw "Could not parse CA PEM at $CaPemPath" }
    }
}

# POST the join over the checked connection: PowerShell 7 through HttpClient
# with the callback (no proxy, no redirect, so the check covers the gateway
# itself), PowerShell 5.1 through ServicePointManager with the same callback.
function Invoke-CheckedJoin {
    param([string]$Uri, [string]$JsonBody)
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        $funcType = [Func[System.Net.Http.HttpRequestMessage, System.Security.Cryptography.X509Certificates.X509Certificate2, System.Security.Cryptography.X509Certificates.X509Chain, System.Net.Security.SslPolicyErrors, bool]]
        $handler = New-Object System.Net.Http.HttpClientHandler
        $handler.ServerCertificateCustomValidationCallback = [Delegate]::CreateDelegate($funcType, [VhirGatewayTls].GetMethod('Http'))
        $handler.AllowAutoRedirect = $false
        $handler.UseProxy = $false
        $client = New-Object System.Net.Http.HttpClient($handler)
        $client.Timeout = [TimeSpan]::FromSeconds(30)
        try {
            $content = New-Object System.Net.Http.StringContent($JsonBody, [System.Text.Encoding]::UTF8, "application/json")
            $resp = $client.PostAsync($Uri, $content).GetAwaiter().GetResult()
            $text = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        } finally {
            $client.Dispose()
        }
        if (-not $resp.IsSuccessStatusCode) {
            $script:joinErrorText = $text
            throw "The gateway answered HTTP $([int]$resp.StatusCode)"
        }
        return [pscustomobject]@{ Content = $text }
    }
    [System.Net.ServicePointManager]::ServerCertificateValidationCallback = [VhirGatewayTls]::LegacyCallback()
    return Invoke-WebRequest -Uri $Uri -Method Post -ContentType "application/json" `
        -Body $JsonBody -TimeoutSec 30 -UseBasicParsing -MaximumRedirection 0
}

# =============================================================================
# Join Gateway
# =============================================================================

# Validate join code format
if ($Code -notmatch '^[A-Za-z0-9_-]+$') {
    Write-Err "Invalid join code format (alphanumeric, dash, underscore only)"
    exit 1
}

Write-Info "Joining gateway at $Sift..."

$hostname = [System.Net.Dns]::GetHostName() -replace '[^A-Za-z0-9._-]', ''
if (-not $hostname) { $hostname = "unknown" }
$body = @{
    code = $Code
    machine_type = "examiner"
    hostname = $hostname
} | ConvertTo-Json

try {
    $script:joinErrorText = $null
    $useCustomVerified = $false
    if ($Sift -like "https://*") {
        if ($normalizedPin -or $caCertResolved) {
            Initialize-GatewayTlsCheck -Pin $normalizedPin -CaPemPath $caCertResolved -AllowAny $false
            $useCustomVerified = $true
        } elseif ($Insecure) {
            Write-Warn "TLS certificate verification disabled (-Insecure). Use -CaCert or -GatewayCertSha256 in production."
            Initialize-GatewayTlsCheck -Pin $null -CaPemPath $null -AllowAny $true
            $useCustomVerified = $true
        }
    }
    if ($useCustomVerified) {
        $response = Invoke-CheckedJoin -Uri "$Sift/api/v1/setup/join" -JsonBody $body
    } else {
        $response = Invoke-WebRequest -Uri "$Sift/api/v1/setup/join" `
            -Method Post -ContentType "application/json" -Body $body `
            -TimeoutSec 30 -UseBasicParsing
    }
} catch {
    $failure = $_
    $text = $null
    if ($script:joinErrorText) {
        $text = $script:joinErrorText
    } elseif ($failure.ErrorDetails -and $failure.ErrorDetails.Message) {
        $text = $failure.ErrorDetails.Message
    } elseif ($failure.Exception -is [System.Net.WebException] -and $failure.Exception.Response) {
        try {
            $reader = New-Object System.IO.StreamReader($failure.Exception.Response.GetResponseStream())
            $text = $reader.ReadToEnd()
            $reader.Dispose()
        } catch { $text = $null }
    }
    $refusal = $null
    if ($text -and "$text".TrimStart().StartsWith('{')) {
        try { $refusal = ($text | ConvertFrom-Json).error } catch { $refusal = $null }
    }
    if ($refusal) {
        Write-Err "Join failed: $(Show-Text $refusal)"  # the gateway's text, escaped
        exit 1
    }
    Write-Err "Failed to connect to gateway at $Sift"
    Write-Host "  $(Show-Text $failure.Exception.Message)" -ForegroundColor Red  # escaped
    if (('VhirGatewayTls' -as [type]) -and [VhirGatewayTls]::Failure) {
        Write-Host "  TLS: $(Show-Text ([VhirGatewayTls]::Failure))" -ForegroundColor Red
    }
    if ($Sift -like "https://*" -and -not $normalizedPin -and -not $caCertResolved -and -not $Insecure) {
        Write-Host "  For a self-signed SIFT gateway certificate, pass -CaCert PATH or -GatewayCertSha256 HEX."
    }
    exit 1
} finally {
    [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $null
}

# the reply must be a JSON object, as vhir join and the Linux and macOS installers
# read it: ConvertFrom-Json would take a list around one as the object itself
if (-not "$($response.Content)".TrimStart().StartsWith('{')) {
    Write-Err "Unexpected response from gateway"
    exit 1
}
$json = $response.Content | ConvertFrom-Json

if ($json.error) {
    Write-Err "Join failed: $(Show-Text $json.error)"  # the gateway's text, escaped
    exit 1
}

if (-not $json.gateway_token) {
    Write-Err "Unexpected response from gateway"
    exit 1
}

$gatewayToken = "$($json.gateway_token)"
if ($gatewayToken -cnotmatch '^[A-Za-z0-9_.:-]{1,256}\z') {
    Write-Err "Could not extract a valid gateway token from response"
    exit 1
}
$gatewayUrl = $json.gateway_url
if ($null -eq $gatewayUrl -or ($gatewayUrl -is [string] -and $gatewayUrl -eq '')) {
    $gatewayUrl = $Sift
}
$gatewayUnread = $gatewayUrl -isnot [string] -or $gatewayUrl -cmatch '[\\"]' -or $gatewayUrl.Contains([char]0xFFFD) -or $gatewayUrl -cne (Show-Text $gatewayUrl)
if ($gatewayUnread -and ($gatewayUrl -isnot [string] -or $gatewayUrl -cne $Sift)) {
    Write-Warn "The gateway's join reply gives its address as $(Show-Text $gatewayUrl), which this installer can't read. Using $Sift, the address you joined through."
    $gatewayUrl = $Sift
}
# Joined over HTTPS, the reply's address is never taken at another scheme: plain
# HTTP would carry the gateway token in clear (as vhir join refuses it)
if ($gatewayUrl -ne $Sift -and $Sift -like 'https://*' -and $gatewayUrl -notlike 'https://*') {
    Write-Warn "Refusing the gateway's downgraded address $(Show-Text $gatewayUrl) from its join reply (not https, as the address you joined through is). Using $Sift, the address you joined through."
    $gatewayUrl = $Sift
}
if ($gatewayUrl -ne $Sift) {
    $answers = $false
    try { $u = [Uri]$gatewayUrl; $t = New-Object Net.Sockets.TcpClient; $answers = $t.ConnectAsync($u.DnsSafeHost, $u.Port).Wait(5000); $t.Close() } catch {}
    if (-not $answers) { Write-Warn "The gateway reports its address as $gatewayUrl, which doesn't answer from here. Using $Sift, the address you joined through."; $gatewayUrl = $Sift }
}
$backends = $json.backends
$backends = @(foreach ($b in @($backends)) {
    if ($b -is [string] -and $b -cmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\z') {
        $b
    } elseif ($null -ne $b) {
        Write-Warn ("Skipped the gateway's backend $(Show-Text "$b"): a backend's name is " +
            'letters, digits, ".", "_" and "-", at most 64.')
    }
})

Write-Ok "Joined gateway"

# Examiner identity
$defaultExaminer = ($env:USERNAME, $env:USER | Where-Object { $_ } | Select-Object -First 1)
if (-not $defaultExaminer) { $defaultExaminer = "examiner" }
$defaultExaminer = (($defaultExaminer.ToLowerInvariant() -replace '[^a-z0-9-]', '-').Substring(0, [Math]::Min(20, $defaultExaminer.Length))).Trim('-')
if (-not $defaultExaminer) { $defaultExaminer = "examiner" }
if (-not $Examiner) {
    if ($Yes) {
        $Examiner = $defaultExaminer
    } else {
        $ansEx = Read-Host "  Examiner identity [$defaultExaminer]"
        $Examiner = if ([string]::IsNullOrWhiteSpace($ansEx)) { $defaultExaminer } else { $ansEx }
    }
}
$Examiner = (($Examiner.ToLowerInvariant() -replace '[^a-z0-9-]', '-').Substring(0, [Math]::Min(20, $Examiner.Length))).Trim('-')
if (-not $Examiner) { $Examiner = "examiner" }
$env:VHIR_EXAMINER = $Examiner
if ($env:OS -eq "Windows_NT") {
    try { [Environment]::SetEnvironmentVariable("VHIR_EXAMINER", $Examiner, "User") } catch {}
}

# Store token (UTF-8 without BOM)
$vhirDir = Join-Path $HOME ".vhir"
if (-not (Test-Path $vhirDir)) {
    New-Item -ItemType Directory -Path $vhirDir -Force | Out-Null
}

$configFile = Join-Path $vhirDir "config.yaml"
# a YAML double-quoted string: its "\" and '"' are escaped
$gatewayUrlYaml = $gatewayUrl -replace '\\', '\\' -replace '"', '\"'
# config.yaml is only the current user's before the token goes in
try { Protect-OwnerOnly $configFile } catch {
    Write-Err "Could not make $configFile only yours: $($_.Exception.Message). The token was NOT saved."
    exit 1
}
$cfgYamlText = "gateway_url: `"$gatewayUrlYaml`"`ngateway_token: `"$gatewayToken`"`nexaminer: `"$Examiner`"`n"
[IO.File]::WriteAllText($configFile, $cfgYamlText, ([System.Text.UTF8Encoding]::new($false)))

Write-Ok "Credentials saved to $configFile"

# =============================================================================
# Workspace Setup
# =============================================================================

Write-Host ""
Write-Host "=== Valhuntir Workspace ===" -ForegroundColor White
Write-Host ""

$deployDir = Join-Path $HOME "vhir"
$casesDir = Join-Path $deployDir "cases"
$claudeDir = Join-Path $deployDir ".claude"
$hooksDir = Join-Path $claudeDir "hooks"

New-Item -ItemType Directory -Path $casesDir -Force | Out-Null

# ---- MCP Config ----

$mcpServers = @{}

foreach ($backend in $backends) {
    $mcpServers[$backend] = @{
        type = "streamable-http"
        url = "$gatewayUrl/mcp/$backend"
        headers = @{
            Authorization = "Bearer $gatewayToken"
        }
    }
}

# External MCPs
$mcpServers["zeltser-ir-writing"] = @{
    type = "streamable-http"
    url = "https://website-mcp.zeltser.com/mcp"
}

$mcpServers["microsoft-learn"] = @{
    type = "streamable-http"
    url = "https://learn.microsoft.com/api/mcp"
}

$mcpConfig = @{ mcpServers = $mcpServers }

# ---- Client Choice ----

$clientType = if ($Client) { $Client } elseif ($Yes) { "claude-code" } else { $null }
if (-not $clientType) {
    Write-Host ""
    Write-Host "  Which LLM client?"
    Write-Host "  1. Claude Code"
    Write-Host "  2. Codex"
    Write-Host "  3. LibreChat"
    Write-Host ""
    Write-Host "  (Claude Desktop isn't offered: its commands aren't audited. Use Claude Code"
    Write-Host "  on the SIFT workstation, or Claude Code or Codex here.)"
    Write-Host ""
    while (-not $clientType) {  # an unknown answer is asked again
        $clientChoice = Read-Host "  Choose [1]"
        if (-not $clientChoice) { $clientChoice = "1" }
        $clientType = switch ($clientChoice) {
            "1" { "claude-code" }
            "2" { "codex" }
            "3" { "librechat" }
        }
    }
}

# ---- Write client-specific config ----

switch ($clientType) {
    "claude-code" {
        $mcpJsonPath = Join-Path $deployDir ".mcp.json"
        if (-not (Set-UserFile $mcpJsonPath ($mcpConfig | ConvertTo-Json -Depth 5) -OwnerOnly)) { break }
        Write-Ok "Written: $mcpJsonPath"
    }
    "codex" { }  # Valhuntir's Codex profile, below
    "librechat" {
        $configPath = Join-Path $deployDir "librechat_mcp.yaml"
        # LibreChat blocks private addresses by default: allow the gateway's
        # host:port, as vhir setup client does (IPv6 bracketed, no port: the scheme's)
        # LibreChat's checks of an allowedAddresses entry, followed step for step: its
        # runtime, packages/api/src/auth/ip.ts :22-:161 and allowedAddresses.ts :55-:76
        # at LibreChat-AI/LibreChat@bb99552a252732dc4f50f37eff037982c0a7e0ba, says
        # whether an address is private; the schema of LibreChat v0.8.6, the oldest
        # LibreChat supported (packages/data-provider/src/config.ts :86-:173 at
        # LibreChat-AI/LibreChat@566e20b613389600a7975fd8f7c1bffbe54f06c8), whether it
        # may be an entry: one it refuses stops LibreChat loading the whole file
        # (loadCustomConfig.js :112, :153-:156). An entry is written when both allow it,
        # none when the runtime calls the address public, and when only the runtime
        # allows it none is written and the examiner is told why.
        $lcFloor = "LibreChat doesn't accept {0} in mcpSettings.allowedAddresses, so it isn't added: use a hostname that resolves to it."
        # a gateway URL `new URL` refuses, or one no entry can be made from: nothing
        # is written for it, and the examiner is told why
        $lcCant = "LibreChat can't use {0} as written: {1}."
        $lcNotValid = "{0} isn't a valid address"
        $lcNoHost = "there's no host"
        $lcOpenBracket = "the bracket isn't closed"
        $lcPortRange = "port {0} is out of range"
        $lcQuery = "the gateway address can't carry a query or fragment"
        $lcControl = "it contains a control character"
        # config.ts :312-:327 and ip.ts :22-:54, on the first three octets
        $lcPrivateIPv4 = { param($o1, $o2, $o3) $o1 -eq 0 -or $o1 -eq 10 -or $o1 -eq 127 -or ($o1 -eq 169 -and $o2 -eq 254) -or ($o1 -eq 172 -and $o2 -ge 16 -and $o2 -le 31) -or ($o1 -eq 192 -and $o2 -eq 168) -or ($o1 -eq 192 -and $o2 -eq 0 -and $o3 -eq 0) -or ($o1 -eq 100 -and $o2 -ge 64 -and $o2 -le 127) -or ($o1 -eq 198 -and ($o2 -eq 18 -or $o2 -eq 19)) -or $o1 -ge 224 }
        # the URL Standard's "IPv4 number parser": "0x" or "0X" first is hex, "0" first
        # octal, else decimal; $null for failure. Past 15 significant digits it is over
        # 2^32, which the IPv4 parser refuses anyway.
        $lcNumber = {
            param($part)
            if (-not $part) { return $null }
            $radix = 10; $digits = '^[0-9]+$'
            if ($part -cmatch '^0[xX]') { $part = $part.Substring(2); $radix = 16; $digits = '^[0-9a-fA-F]+$' }
            elseif ($part.Length -gt 1 -and $part[0] -eq '0') { $part = $part.Substring(1); $radix = 8; $digits = '^[0-7]+$' }
            if (-not $part) { return [long]0 }
            if ($part -notmatch $digits) { return $null }
            $part = $part.TrimStart('0')
            if (-not $part) { return [long]0 }
            if ($part.Length -gt 15) { return ([long]1 -shl 40) }
            return [Convert]::ToInt64($part, $radix)
        }
        # the URL Standard's "ends in a number checker"
        $lcEndsInNumber = {
            param($name)
            if ($name.EndsWith('.')) { $name = $name.Substring(0, $name.Length - 1) }
            $last = $name.Split('.')[-1]
            ($last -match '^[0-9]+$') -or ($null -ne (& $lcNumber $last))
        }
        # the URL Standard's "IPv4 parser", as `new URL` serializes it: dotted decimal;
        # $null for failure (the URL doesn't parse)
        $lcIPv4 = {
            param($name)
            if ($name.EndsWith('.')) { $name = $name.Substring(0, $name.Length - 1) }
            $parts = $name.Split('.')
            if ($parts.Count -gt 4) { return $null }
            $numbers = @()
            foreach ($part in $parts) {
                $number = & $lcNumber $part
                if ($null -eq $number) { return $null }
                $numbers += [long]$number
            }
            for ($i = 0; $i -lt $numbers.Count - 1; $i++) { if ($numbers[$i] -gt 255) { return $null } }
            if ($numbers[-1] -ge ([long]1 -shl (8 * (5 - $numbers.Count)))) { return $null }
            $ipv4 = $numbers[-1]
            for ($i = 0; $i -lt $numbers.Count - 1; $i++) { $ipv4 += ($numbers[$i] -shl (8 * (3 - $i))) }
            '{0}.{1}.{2}.{3}' -f (($ipv4 -shr 24) -band 255), (($ipv4 -shr 16) -band 255), (($ipv4 -shr 8) -band 255), ($ipv4 -band 255)
        }
        # an IPv6 address by the URL Standard's IPv6 parser, or `new URL` refuses the
        # gateway URL. Its grammar, as the Linux and macOS writers check it: hex words
        # of 1-4 digits, "::" at most once, an IPv4 ending only as four decimal parts
        # of 0-255 with no leading zero
        $lcIPv6Grammar = {
            param($s)
            $side = '^([0-9a-f]{1,4}(:[0-9a-f]{1,4})*)?$'
            if ($s.Contains('.')) {  # a dotted IPv4 ending: the last two words
                $at = $s.LastIndexOf(':')
                if ($at -lt 0) { return $false }
                if (-not ($s.Substring($at + 1) -match '^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$')) { return $false }
                foreach ($k in 1..4) { if ([int]$Matches[$k] -gt 255) { return $false } }
                $s = $s.Substring(0, $at) + ':0:0'
            }
            $at = $s.IndexOf('::')
            if ($at -ge 0) {  # "::" once: as many zero words as are missing
                $head = $s.Substring(0, $at); $tail = $s.Substring($at + 2)
                if (-not ($head -match $side) -or -not ($tail -match $side)) { return $false }
                $n = 0
                if ($head) { $n += $head.Split(':').Count }
                if ($tail) { $n += $tail.Split(':').Count }
                return $n -le 7
            }
            return ($s -match $side) -and $s.Split(':').Count -eq 8
        }
        # `new URL("http://[$s]/").hostname` without its brackets (config.ts :366, ip.ts
        # :131): lowercase hex words, the first longest run of two or more zero words as
        # "::", in Text; its 8 words in Words; $null when it isn't IPv6
        $lcIPv6 = {
            param($s)
            $ip = $null
            if (-not (& $lcIPv6Grammar $s)) { return $null }
            if (-not [System.Net.IPAddress]::TryParse($s, [ref]$ip) -or $ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) { return $null }
            $bytes = $ip.GetAddressBytes()
            $words = @(0..7 | ForEach-Object { $bytes[2 * $_] * 256 + $bytes[2 * $_ + 1] })
            $start = -1; $length = 1; $i = 0
            while ($i -lt 8) { $j = $i; while ($j -lt 8 -and $words[$j] -eq 0) { $j++ }; if ($j - $i -gt $length) { $start = $i; $length = $j - $i }; $i = [Math]::Max($j, $i + 1) }
            $text = ''; $i = 0
            while ($i -lt 8) { if ($i -eq $start) { $text += @(':', '::')[[int]($i -eq 0)]; $i += $length; continue }; $text += '{0:x}' -f $words[$i]; if ($i -lt 7) { $text += ':' }; $i++ }
            @{ Text = $text; Words = $words }
        }
        # config.ts :361-:385 and ip.ts :126-:161, the zone cut off at "%" first: 'both'
        # when both call the address private, 'runtime' when only the runtime does
        $lcPrivateIPv6 = {
            param($value)
            $parsed = & $lcIPv6 $value.Split('%')[0]
            if ($null -eq $parsed) { return 'none' }
            $lcText = $parsed.Text
            $lcFirst = $lcText.Split(':')[0]
            if ($lcText -eq '::1' -or $lcText -eq '::' -or $lcText.StartsWith('fc', 'Ordinal') -or $lcText.StartsWith('fd', 'Ordinal')) {
                return 'both'  # the text
            } elseif ($lcFirst -match '^[0-9a-f]{1,4}$' -and ([Convert]::ToInt32($lcFirst, 16) -band 0xFFC0) -eq 0xFE80) {
                return 'both'
            } elseif ($lcText -match '^(?:::ffff:(?:0:)?|::)([0-9a-f]{1,4}):([0-9a-f]{1,4})$') {
                # mapped, translated, compatible
                $lcHi = [Convert]::ToInt32($Matches[1], 16); $lcLo = [Convert]::ToInt32($Matches[2], 16)
                if (& $lcPrivateIPv4 ($lcHi -shr 8) ($lcHi -band 0xFF) ($lcLo -shr 8)) { return 'both' }
                return 'none'
            }
            # config.ts :334-:359, on the text
            $lcSchema = $false
            $lc6to4 = $lcText.StartsWith('2002:', 'Ordinal'); $lcTeredo = $lcText.StartsWith('2001::', 'Ordinal')
            if ($lc6to4 -or $lcTeredo -or $lcText.StartsWith('64:ff9b::', 'Ordinal')) {
                $lcSegments = @($lcText.Split(':') | Where-Object { $_ -ne '' })
                $lcPair = if ($lc6to4) { @($lcSegments | Select-Object -Skip 1 -First 2) } else { @($lcSegments | Select-Object -Last 2) }
                if ($lcPair.Count -eq 2) {
                    $lcHi = [Convert]::ToInt32($lcPair[0], 16); $lcLo = [Convert]::ToInt32($lcPair[1], 16)
                    if ($lcTeredo) { $lcHi = -bnot $lcHi; $lcLo = -bnot $lcLo }
                    $lcSchema = & $lcPrivateIPv4 (($lcHi -shr 8) -band 0xFF) ($lcHi -band 0xFF) (($lcLo -shr 8) -band 0xFF)
                }
            }
            # ip.ts :71-:105, on the 8 words
            $lcW = $parsed.Words
            $lcRuntime = $false
            if (($lcW[4] -eq 0 -or $lcW[4] -eq 0x200) -and $lcW[5] -eq 0x5EFE -and (& $lcPrivateIPv4 ($lcW[6] -shr 8) ($lcW[6] -band 0xFF) ($lcW[7] -shr 8))) { $lcRuntime = $true }
            elseif ($lcW[0] -eq 0x2002) { $lcRuntime = & $lcPrivateIPv4 ($lcW[1] -shr 8) ($lcW[1] -band 0xFF) ($lcW[2] -shr 8) }
            elseif ($lcW[0] -eq 0x64 -and $lcW[1] -eq 0xFF9B -and $lcW[2] -eq 1) { $lcRuntime = $true }
            elseif ($lcW[0] -eq 0x64 -and $lcW[1] -eq 0xFF9B -and $lcW[2] -eq 0 -and $lcW[3] -eq 0 -and $lcW[4] -eq 0 -and $lcW[5] -eq 0) { $lcRuntime = & $lcPrivateIPv4 ($lcW[6] -shr 8) ($lcW[6] -band 0xFF) ($lcW[7] -shr 8) }
            elseif ($lcW[0] -eq 0x2001 -and $lcW[1] -eq 0) { $lcRuntime = & $lcPrivateIPv4 (((-bnot $lcW[6]) -shr 8) -band 0xFF) ((-bnot $lcW[6]) -band 0xFF) (((-bnot $lcW[7]) -shr 8) -band 0xFF) }
            if ($lcSchema -and $lcRuntime) { return 'both' }
            if ($lcRuntime) { return 'runtime' }
            'none'
        }
        # v0.8.6's schema on an IPv6 entry's text (config.ts :103-:117 at 566e20b6):
        # "::1", "::", fc00::/7 by its text and fe80::/10 by its first word. Its mapped
        # form (:114-:115) is left out: whether v0.8.6's runtime matches a dotted one
        # to the hex host `new URL` gives isn't read here, so no mapped address is
        # listed, and the line names the hex form.
        $lcFloorIPv6 = {
            param($value)
            if ($value -ceq '::1' -or $value -ceq '::' -or $value.StartsWith('fc', 'Ordinal') -or $value.StartsWith('fd', 'Ordinal')) { return $true }
            $first = $value.Split(':')[0]
            ($first -match '^[0-9a-f]{1,4}$') -and (([Convert]::ToInt32($first, 16) -band 0xFFC0) -eq 0xFE80)
        }
        # The gateway URL as LibreChat's `new URL` reads it, from the URL's own text as
        # the Python writer reads it, the same under PowerShell 5.1 and 7 ([System.Uri]
        # refuses or rewrites some forms itself). $gatewayWhy says why it can't be
        # used; else $gatewayHost (lowercased, no brackets), $gatewayPort (the scheme's
        # when it has none) and $gatewayGateway, the gateway to write, an IPv6 host
        # bracketed (sift-gateway can give one without)
        $lcSep = $gatewayUrl.IndexOf('://')
        $gatewayScheme = if ($lcSep -ge 0) { $gatewayUrl.Substring(0, $lcSep) } else { $gatewayUrl }
        $gatewayAuthority = if ($lcSep -ge 0) { $gatewayUrl.Substring($lcSep + 3) } else { $gatewayUrl }
        $gatewayAuthority = $gatewayAuthority.Split('/')[0]
        $gatewayOrigin = "${gatewayScheme}://$gatewayAuthority"
        $gatewayHostPort = $gatewayAuthority.Substring($gatewayAuthority.LastIndexOf('@') + 1)
        $gatewayUser = $gatewayAuthority.Substring(0, $gatewayAuthority.LastIndexOf('@') + 1)
        $gatewayWhy = $null
        $gatewayBracketed = $false
        $gatewayIPv6 = $false
        $gatewayHost = ''
        $gatewayPortText = ''
        $gatewayShown = $gatewayOrigin
        # A-Z lowercased (no letter past ASCII), as every writer lowercases a host
        $lcAsciiLower = { param($text) [regex]::Replace($text, '[A-Z]', { param($m) $m.Value.ToLowerInvariant() }) }
        if ($gatewayUrl.Contains('?') -or $gatewayUrl.Contains('#')) {  # anywhere: it would be in every server's URL
            $gatewayWhy = $lcQuery
            $gatewayShown = $gatewayUrl
        } elseif ($gatewayAuthority.Contains('\')) {  # `new URL` reads it as "/", ending the host early
            # the userinfo as written, the host's A-Z lowercased
            $gatewayWhy = $lcNotValid -f ($gatewayUser + (& $lcAsciiLower $gatewayHostPort))
        } elseif ($gatewayHostPort.StartsWith('[', 'Ordinal')) {
            $gatewayBracketed = $true
            $gatewayIPv6 = $true
            $lcClose = $gatewayHostPort.IndexOf(']')
            if ($lcClose -lt 0) {
                $gatewayWhy = $lcOpenBracket
            } else {
                $gatewayHost = $gatewayHostPort.Substring(1, $lcClose - 1)
                $gatewayPortText = $gatewayHostPort.Substring($lcClose + 1)
                if ($gatewayPortText -and -not $gatewayPortText.StartsWith(':', 'Ordinal')) {
                    $gatewayWhy = $lcNotValid -f (& $lcAsciiLower $gatewayHostPort)
                } elseif ($gatewayPortText) {
                    $gatewayPortText = $gatewayPortText.Substring(1)
                }
            }
        } elseif ($gatewayHostPort.Contains(':')) {
            $lcColon = $gatewayHostPort.LastIndexOf(':')
            $gatewayHost = $gatewayHostPort.Substring(0, $lcColon)
            $gatewayPortText = $gatewayHostPort.Substring($lcColon + 1)
            if ($gatewayHost.Contains(':')) {  # IPv6 without brackets
                if ($gatewayPortText -match '^[0-9]+\z' -and $null -ne (& $lcIPv6 $gatewayHost.ToLowerInvariant())) {
                    $gatewayIPv6 = $true
                } elseif ($null -ne (& $lcIPv6 $gatewayHostPort.ToLowerInvariant())) {  # no port
                    $gatewayHost = $gatewayHostPort
                    $gatewayPortText = ''
                    $gatewayIPv6 = $true
                }
            }
        } else {
            $gatewayHost = $gatewayHostPort
        }
        if (-not $gatewayWhy -and $gatewayPortText -and $gatewayPortText -notmatch '^[0-9]+\z') {
            $gatewayWhy = $lcNotValid -f (& $lcAsciiLower $gatewayHostPort)
        }
        if (-not $gatewayWhy) {  # normalizePort, config.ts :125-:132
            $gatewayPort = if ($gatewayPortText) { $gatewayPortText.TrimStart('0') } elseif ($gatewayScheme -eq 'https') { '443' } else { '80' }
            if ($gatewayPort.Length -gt 5 -or [int]"0$gatewayPort" -lt 1 -or [int]"0$gatewayPort" -gt 65535) {
                $gatewayWhy = $lcPortRange -f $gatewayPortText
            } else {
                $gatewayPort = [int]$gatewayPort
            }
        }
        # v0.8.6's schema on an entry's form (config.ts :144-:154 at 566e20b6, with
        # parseAllowedAddressEntry :134-:142 and normalizePort :125-:132): not empty;
        # no "://", "/" or whitespace (JavaScript's \s); [address]:port or host:port,
        # lowercased; the address not empty once a leading "[" and a trailing "]" are
        # off; the port 1-65535. One it refuses stops LibreChat loading the whole file.
        # JavaScript's \s, its other characters built from code points: Windows
        # PowerShell 5.1 reads a file with no BOM in the ANSI code page, so this file
        # stays ASCII.
        $lcJsSpace = '[\t\n\v\f\r ' + (-join [char[]](@(0xa0, 0x1680) + (0x2000..0x200a) +
            @(0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff))) + ']'
        $lcV086EntryForm = {
            param($entry)
            if (-not $entry -or $entry.Contains('/') -or $entry -cmatch $lcJsSpace) { return $false }
            $entry = $entry.ToLowerInvariant()
            if ($entry -cmatch '\A\[([^\]]+)\]:([0-9]+)\z' -or $entry -cmatch '\A([^:]+):([0-9]+)\z') {
                $address = $Matches[1]; $port = $Matches[2]
            } else {
                return $false
            }
            $address = $address -creplace '\A\[|\]\z', ''
            $port = $port.TrimStart('0')
            ($address -cne '') -and $port.Length -ge 1 -and $port.Length -le 5 -and [int]$port -le 65535
        }
        if (-not $gatewayWhy) {
            $gatewayWrittenHost = $gatewayHost
            $gatewayHost = & $lcAsciiLower $gatewayHost
            $gatewayListed = ''
            if ($gatewayIPv6) {
                # the URL Standard's IPv6 parser takes no zone ("%")
                if (-not $gatewayHost) {
                    $gatewayWhy = $lcNoHost
                } elseif ($gatewayHost.Contains('%') -or $null -eq (& $lcIPv6 $gatewayHost)) {
                    $gatewayWhy = $lcNotValid -f $gatewayHost
                } else {
                    $gatewayListed = "[$($gatewayHost)]"
                }
            } elseif (& $lcEndsInNumber $gatewayHost) {
                $gatewayListed = & $lcIPv4 $gatewayHost
                if ($null -eq $gatewayListed) { $gatewayWhy = $lcNotValid -f $gatewayHost }
            } elseif ($gatewayHost.Contains(':')) {
                $gatewayWhy = $lcNotValid -f $gatewayHost
            } elseif ($gatewayWrittenHost -and $gatewayWrittenHost -cnotmatch '\A[A-Za-z0-9._-]+\z') {
                # a name holds only ASCII letters, digits, "-", "." and "_"
                $gatewayWhy = $lcNotValid -f $gatewayHost
            } else {  # a name, as LibreChat matches it: no trailing dot, no "www."
                $gatewayListed = $gatewayHost -creplace '\.\z', '' -creplace '\Awww\.', ''
                if ($gatewayListed -ceq '') { $gatewayWhy = $lcNoHost }
            }
            # its entry, as it would be listed
            if (-not $gatewayWhy -and -not (& $lcV086EntryForm "$($gatewayListed):$gatewayPort")) {
                $gatewayWhy = $lcNotValid -f $gatewayHost
            }
        }
        # in the userinfo or the path: the host and port refused theirs above
        if (-not $gatewayWhy -and $gatewayUrl -cmatch '[\x00-\x1f\x7f-\x9f]') {
            $gatewayWhy = $lcControl
            $gatewayShown = $gatewayUrl
        }
        $gatewayGateway = $gatewayOrigin
        $gatewayAllowed = $false
        if ($gatewayWhy) {
            [Console]::Error.WriteLine((Show-Text ($lcCant -f $gatewayShown, $gatewayWhy)))
        } else {
            if ($gatewayIPv6 -and -not $gatewayBracketed) {
                $gatewayHostPort = if ($gatewayPortText) { "[$($gatewayWrittenHost)]:$gatewayPortText" } else { "[$($gatewayWrittenHost)]" }
            }
            $gatewayGateway = "${gatewayScheme}://$gatewayUser$gatewayHostPort"
            $gatewayWritten = $gatewayHostPort.ToLowerInvariant()
            # the address as LibreChat reads it: an IPv4 host as `new URL` parses it; a
            # name with "www." off (domain.ts :245) and a trailing dot off (an exact
            # match, allowedAddresses.ts :142), which is listed without it and said
            $gatewayDotted = $false
            if ($gatewayIPv6) {
                $gatewayAddress = "[$($gatewayHost)]:$gatewayPort"  # the entry's text, as v0.8.6 checks it
                if ((& $lcPrivateIPv6 $gatewayHost) -ne 'none') {  # the runtime calls it private
                    if (& $lcFloorIPv6 $gatewayHost) {
                        $gatewayAllowed = $true
                    } else {
                        if ($gatewayHost -match '^::ffff:[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$') {
                            $gatewayAddress = "[$((& $lcIPv6 $gatewayHost).Text)]:$gatewayPort"  # as `new URL` gives it
                        }
                        [Console]::Error.WriteLine(($lcFloor -f $gatewayAddress))
                    }
                }
            } else {
                if (& $lcEndsInNumber $gatewayHost) {
                    $lcCanonical = & $lcIPv4 $gatewayHost
                    $lcBare = if ($gatewayHost.EndsWith('.')) { $gatewayHost.Substring(0, $gatewayHost.Length - 1) } else { $gatewayHost }
                    if ($lcCanonical -cne $lcBare) { [Console]::Error.WriteLine("LibreChat reads $gatewayHost as $lcCanonical") }
                    $gatewayHost = $lcCanonical
                } else {  # a name, as LibreChat's runtime matches it
                    if ($gatewayHost.EndsWith('.')) { $gatewayDotted = $true; $gatewayHost = $gatewayHost.Substring(0, $gatewayHost.Length - 1) }
                    if ($gatewayHost.StartsWith('www.', 'Ordinal')) { $gatewayHost = $gatewayHost.Substring(4) }
                }
                $gatewayAddress = "$($gatewayHost):$gatewayPort"
                # as config.ts :407 and allowedAddresses.ts :67 read it: a hostname, or an
                # IP literal LibreChat's checks call private
                $gatewayAllowed = $true  # a hostname: LibreChat checks what it resolves to
                if ($gatewayHost -match '^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$') {
                    $gatewayAllowed = & $lcPrivateIPv4 ([int]$Matches[1]) ([int]$Matches[2]) ([int]$Matches[3])
                }
            }
            $gatewayByHand = $gatewayAllowed -and $gatewayDotted
            $gatewaySaid = if ($gatewayAddress -ceq $gatewayWritten) { $gatewayAddress } else { "$gatewayAddress (you wrote $gatewayWritten)" }
            if ($gatewayByHand) { [Console]::Error.WriteLine("LibreChat can't be set to allow this gateway address automatically, so allow it by hand: $gatewaySaid") }
            # allowedDomains is the examiner's own setting, never written here: when it
            # is set, LibreChat checks a server against it alone (domain.ts :328-:365)
            [Console]::Error.WriteLine("If LibreChat's allowedDomains is set, add $gatewayAddress to it by hand")
        }
        # the gateway as [System.Uri] reads it, for the Windows test kit; $null when it can't
        $gatewayUri = $null
        if (-not $gatewayWhy) { $null = [System.Uri]::TryCreate($gatewayGateway, [System.UriKind]::Absolute, [ref]$gatewayUri) }
        # The server entries, each gateway server's URL on $gatewayGateway; none for a
        # gateway LibreChat can't use
        $lcServers = @{}
        foreach ($lcName in @($mcpServers.Keys)) {
            $lcServer = $mcpServers[$lcName]
            if ($lcServer.url.StartsWith("$gatewayOrigin/", 'Ordinal')) {  # a gateway server
                if ($gatewayWhy) { continue }
                $lcServer = $lcServer.Clone()
                $lcServer.url = $gatewayGateway + $lcServer.url.Substring($gatewayOrigin.Length)
            }
            $lcServers[$lcName] = $lcServer
        }
        # interface.mcpServers.create false, as vhir setup client writes it:
        # users can't add their own MCP servers
        $librechatConfig = @{
            mcpServers = $lcServers
            interface = @{ mcpServers = @{ create = $false } }
        }
        # allowedAddresses: the gateway's entry, then each internet MCP's host and
        # port, the scheme's when the URL has none (LibreChat reaches only a listed
        # host through a proxy), each also named for allowedDomains, as vhir setup
        # client does
        $lcAllowed = @()
        if ($gatewayAllowed) { $lcAllowed += $gatewayAddress }
        foreach ($lcName in @('zeltser-ir-writing', 'microsoft-learn')) {
            if (-not $lcServers.ContainsKey($lcName)) { continue }
            $lcUri = [System.Uri]$lcServers[$lcName].url
            $lcRemote = "$($lcUri.Host.ToLowerInvariant()):$($lcUri.Port)"
            $lcAllowed += $lcRemote
            [Console]::Error.WriteLine("If LibreChat's allowedDomains is set, add $lcRemote to it by hand")
        }
        if ($lcAllowed.Count) { $librechatConfig.mcpSettings = @{ allowedAddresses = @($lcAllowed) } }
        try { Protect-OwnerOnly $configPath } catch {  # it holds the gateway token
            Write-Warn "Could not make $configPath only yours: $($_.Exception.Message). NOT written."
            break
        }
        $lcOutText = $librechatConfig | ConvertTo-Json -Depth 5
        [IO.File]::WriteAllText($configPath, "$lcOutText`n", ([System.Text.UTF8Encoding]::new($false)))
        Write-Ok "Written: $configPath (merge into librechat.yaml)"
    }
    default {
        $configPath = Join-Path $deployDir "vhir-mcp-config.json"
        try { Protect-OwnerOnly $configPath } catch {  # it holds the gateway token
            Write-Warn "Could not make $configPath only yours: $($_.Exception.Message). NOT written."
            break
        }
        $defOutText = $mcpConfig | ConvertTo-Json -Depth 5
        [IO.File]::WriteAllText($configPath, "$defOutText`n", ([System.Text.UTF8Encoding]::new($false)))
        Write-Ok "Written: $configPath (reference config)"
        Write-Info "Configure your LLM client using the entries in this file."
    }
}

# ---- Codex: Valhuntir's profile, the skills and the skeptic's agent ----
# The profile is ~/.codex/valhuntir.config.toml (codex -p valhuntir); the
# user's ~/.codex/config.toml is never written.

if ($clientType -eq "codex") {
    $githubRaw = "https://raw.githubusercontent.com/AppliedIR"
    $errors = 0
    $codexDir = Join-Path $HOME ".codex"
    $profilePath = Join-Path $codexDir "valhuntir.config.toml"
    New-Item -ItemType Directory -Force -Path (Join-Path $codexDir "agents") | Out-Null
    Fetch-Skills (Join-Path $HOME (Join-Path ".agents" "skills"))
    try {
        $okAgent = Invoke-VerifiedSiftFetch -Rel "agents/finding-skeptic/codex.toml" -OutFile (Join-Path $codexDir (Join-Path "agents" "finding-skeptic.toml"))
        if ($null -eq $okAgent) { throw "unpinned" }
        Write-Ok "finding-skeptic agent"
    } catch {
        Write-Warn "Could not fetch the finding-skeptic agent"
        $errors++
    }
    $parts = @()
    foreach ($part in @("AGENTS.md", "claude-code/full/FORENSIC_DISCIPLINE.md", "codex/OVERLAY.md", "codex/REMOTE.md")) {
        try {
            $c = Invoke-VerifiedSiftFetch -Rel $part
            if ($null -eq $c) { throw "unpinned" }
            $parts += ($c -replace "`r`n", "`n").Trim()
        } catch {
            Write-Warn "Could not fetch $part"
            $parts = $null
            $errors++
            break
        }
    }
    $quotes = "'" * 3
    $nl = "`n"
    if (-not $parts -or ($parts -join "").Contains($quotes)) {
        Write-Warn "Valhuntir's instructions for Codex couldn't be fetched; $profilePath not written."
    } else {
        $text = "# Valhuntir's Codex profile, for: codex -p valhuntir$nl" +
            "# vhir's client setup writes this file. It holds the$nl" +
            "# gateway token, so only you can read it.$nl" +
            'sandbox_mode = "workspace-write"' + $nl +
            'approval_policy = "on-request"' + $nl +
            'web_search = "disabled"' + $nl +
            "project_doc_max_bytes = 0$nl" +
            "tools.update_plan.enabled = true$nl" +
            "skills.bundled.enabled = false$nl" +
            "developer_instructions = $quotes$nl" + ($parts -join "$nl$nl") + "$nl$quotes$nl"
        foreach ($b in $backends) {
            if ($b -notmatch '^[A-Za-z0-9_-]+$') { continue }
            # the URL as a TOML basic string: its "\" and '"' escaped
            $tomlUrl = "$gatewayUrl/mcp/$b" -replace '\\', '\\' -replace '"', '\"'
            $text += "$nl[mcp_servers.$b]$nl" +
                "url = `"$tomlUrl`"$nl" +
                "http_headers = { Authorization = `"Bearer $gatewayToken`" }$nl" +
                'default_tools_approval_mode = "approve"' + $nl +
                "tool_timeout_sec = 600$nl"
        }
        $text += "$nl[mcp_servers.zeltser-ir-writing]$nl" + 'url = "https://website-mcp.zeltser.com/mcp"' + $nl
        $text += "$nl[mcp_servers.microsoft-learn]$nl" + 'url = "https://learn.microsoft.com/api/mcp"' + $nl
        $new = ([System.Text.UTF8Encoding]::new($false)).GetBytes($text)  # no BOM
        $write = $true
        $there = Test-Path -LiteralPath $profilePath
        # the profile and its backup (Backup-UserFile -OwnerOnly) are only the user's
        # before the token goes in
        try { Protect-OwnerOnly $profilePath } catch {
            Write-Warn "Could not make $profilePath only yours: $($_.Exception.Message). NOT written."
            $write = $false
        }
        if ($write -and $there) {
            $old = [IO.File]::ReadAllBytes($profilePath)
            if (($old -join ',') -eq ($new -join ',')) {
                $write = $false
            } else {
                Write-Host "  Changes to ${profilePath}:"
                $before = [IO.File]::ReadAllText($profilePath) -split "`n"
                Compare-Object $before ($text -split "`n") | ForEach-Object {
                    $mark = if ($_.SideIndicator -eq "=>") { "+" } else { "-" }
                    # each line shown escaped: a value can come from a gateway
                    $line = $_.InputObject.TrimEnd("`r") -replace '(vhir_[a-z]{2}_)[0-9A-Za-z]+', '$1...'
                    Write-Host ("    " + $mark + (Show-Text $line))
                }
                try { Backup-UserFile $profilePath -OwnerOnly } catch {
                    Write-Warn "Could not back up ${profilePath}: $($_.Exception.Message). NOT changed."
                    $write = $false
                }
            }
        }
        if ($write) {
            [IO.File]::WriteAllBytes($profilePath, $new)  # over the file: its access kept
            Write-Ok "Written: $profilePath"
        }
    }
    $codexConfig = Join-Path $codexDir "config.toml"
    if ((Test-Path -LiteralPath $codexConfig) -and
        (Select-String -LiteralPath $codexConfig -Pattern '^\s*sandbox_mode\s*=\s*"danger-full-access"' -Quiet)) {
        Write-Warn "$codexConfig sets sandbox_mode = `"danger-full-access`": that widens Codex's sandbox. vhir doesn't edit that file."
    }
    # Codex trusts the gateway's self-signed CA only through its environment
    # (CODEX_CA_CERTIFICATE, else SSL_CERT_FILE): its profile can't name one.
    if ($gatewayUrl -like "https://*") {
        if ($caCertResolved -and -not $env:CODEX_CA_CERTIFICATE) {
            $env:CODEX_CA_CERTIFICATE = $caCertResolved
            if ($env:OS -eq "Windows_NT") {
                try { [Environment]::SetEnvironmentVariable("CODEX_CA_CERTIFICATE", $caCertResolved, "User") } catch {}
            }
            Write-Ok "Set User CODEX_CA_CERTIFICATE to $caCertResolved"
        } elseif (-not $env:CODEX_CA_CERTIFICATE -and $env:SSL_CERT_FILE) {
            Write-Warn "SSL_CERT_FILE is set to $env:SSL_CERT_FILE, which Codex uses instead of the gateway's CA. Add the SIFT's ~/.vhir/tls/ca-cert.pem to that bundle, or Codex can't connect to the gateway."
        } elseif (-not $env:CODEX_CA_CERTIFICATE) {
            Write-Warn "The gateway uses https. For Codex to connect, copy the SIFT's ~/.vhir/tls/ca-cert.pem to this machine, then run (with that copy's full path) and open a new terminal:"
            Write-Host "    [Environment]::SetEnvironmentVariable('CODEX_CA_CERTIFICATE', 'C:\path\to\ca-cert.pem', 'User')"
        }
    }
    if ($errors -gt 0) {
        Write-Warn "$errors Codex file(s) could not be fetched. Re-run, or fetch them by hand."
    }
}

# ---- Claude Code assets (skip for other clients) ----

if ($clientType -eq "claude-code") {

New-Item -ItemType Directory -Path $hooksDir -Force | Out-Null

# ---- Settings.json ----

$settingsPath = Join-Path $claudeDir "settings.json"
$hookPath = Join-Path $hooksDir "forensic-audit.sh"

# Claude Code runs a hook's command in Git Bash on Windows: the path is quoted,
# so a home with a space in it (C:\Users\Jane Smith) stays one path
$settingsObj = @{
    hooks = @{
        UserPromptSubmit = @(
            @{
                matcher = ""
                hooks = @(
                    @{
                        type = "command"
                        command = "cat << 'EOF'`n<forensic-rules>`nPLAN before 3+ steps | EVIDENCE for claims | APPROVAL before conclusions`nRECORD actions via forensic-mcp | NO DELETE without approval`n</forensic-rules>`nEOF"
                    }
                )
            }
        )
        PreToolUse = @(
            @{
                matcher = "Bash"
                hooks = @(
                    @{
                        type = "command"
                        command = '"' + ((Join-Path (Split-Path $hookPath -Parent) "case-data-guard.sh").Replace('\', '/')) + '"'
                    }
                )
            }
        )
        PostToolUse = @(
            @{
                matcher = "*"
                hooks = @(
                    @{
                        type = "command"
                        command = '"' + $hookPath.Replace('\', '/') + '" --remote'
                    }
                )
            }
        )
        PostToolUseFailure = @(
            @{
                matcher = "*"
                hooks = @(
                    @{
                        type = "command"
                        command = '"' + $hookPath.Replace('\', '/') + '" --remote'
                    }
                )
            }
        )
        PermissionDenied = @(
            @{
                matcher = "*"
                hooks = @(
                    @{
                        type = "command"
                        command = '"' + $hookPath.Replace('\', '/') + '" --remote'
                    }
                )
            }
        )
        PermissionRequest = @(
            @{
                matcher = "*"
                hooks = @(
                    @{
                        type = "command"
                        command = '"' + $hookPath.Replace('\', '/') + '" --remote'
                    }
                )
            }
        )
    }
    permissions = @{
        allow = @(
            "mcp__forensic-mcp__*",
            "mcp__case-mcp__*",
            "mcp__sift-mcp__*",
            "mcp__report-mcp__*",
            "mcp__forensic-rag-mcp__*",
            "mcp__windows-triage-mcp__*",
            "mcp__opencti-mcp__*",
            "mcp__threatintel-mcp__*",
            "mcp__opensearch-mcp__*",
            "mcp__wintools-mcp__*",
            "mcp__remnux-mcp__*",
            "mcp__vhir__*",
            "mcp__zeltser-ir-writing__*",
            "mcp__microsoft-learn__*"
        )
        deny = @(
            "Edit(**/findings.json)",
            "Edit(**/timeline.json)",
            "Edit(**/approvals.jsonl)",
            "Edit(**/todos.json)",
            "Edit(**/CASE.yaml)",
            "Edit(**/actions.jsonl)",
            "Edit(**/audit/*.jsonl)",
            "Edit(**/evidence.json)",
            "Edit(**/evidence-verified.json)",
            "Edit(**/evidence.json.lock)",
            "Edit(**/iocs.json)",
            "Edit(**/reports/**)",
            "Edit(**/pending-reviews.json)",
            "Edit(**/verification.jsonl)",
            "Edit(**/ledger/**)",
            "Read(//var/lib/vhir/**)",
            "Edit(//var/lib/vhir/**)",
            "Read(**/.vhir/gateway.yaml)",
            "Read(~/.vhir/gateway.yaml)",
            "Read(**/.vhir/config.yaml)",
            "Read(~/.vhir/config.yaml)",
            "Read(**/.mcp.json)",
            "Read(~/.claude.json)",
            "Bash(vhir approve*)",
            "Bash(*vhir approve*)",
            "Bash(vhir reject*)",
            "Bash(*vhir reject*)",
            "Edit(**/.claude/settings.json)",
            "Edit(**/.claude/CLAUDE.md)",
            "Edit(**/.claude/rules/**)",
            "Edit(**/.vhir/hooks/**)",
            "Edit(**/.vhir/active_case)",
            "Edit(**/.vhir/gateway.yaml)",
            "Edit(**/.vhir/config.yaml)",
            "Edit(**/.vhir/.password_lockout)",
            "Edit(~/.claude/settings.json)",
            "Edit(~/.claude/CLAUDE.md)",
            "Edit(~/.claude/rules/**)",
            "Edit(~/.vhir/hooks/**)",
            "Edit(~/.vhir/active_case)",
            "Edit(~/.vhir/gateway.yaml)",
            "Edit(~/.vhir/config.yaml)",
            "Edit(~/.vhir/.password_lockout)",
            "Edit(**/.claude/skills/**)",
            "Edit(**/.claude/agents/**)",
            "Edit(~/.claude/skills/**)",
            "Edit(~/.claude/agents/**)",
            "Edit(/.claude/skills/**)",
            "Edit(/.claude/agents/**)",
            "Edit(~/.agents/**)",
            "Edit(~/.codex/**)",
            "Edit(**/host-observations.jsonl)",
            "Edit(**/host-decisions.jsonl)",
            "Edit(**/host-ops.json)",
            "Edit(**/host-dictionary.yaml)",
            "Edit(**/.vhir/case-paths.json)",
            "Edit(~/.vhir/case-paths.json)"
        )
    }
    sandbox = @{
        enabled = $true
        allowUnsandboxedCommands = $true
        failIfUnavailable = $false
        filesystem = @{
            denyWrite = @(
                "~/.vhir/gateway.yaml",
                "~/.vhir/config.yaml",
                "~/.vhir/active_case",
                "~/.vhir/hooks",
                "~/.vhir/.password_lockout",
                "~/.vhir/case-paths.json",
                "/var/lib/vhir",
                "~/.claude/settings.json",
                "~/.claude/CLAUDE.md",
                "~/.claude/rules",
                "~/.claude/skills",
                "~/.claude/agents",
                ".claude",
                ".mcp.json",
                "CLAUDE.md",
                "AGENTS.md",
                "FORENSIC_DISCIPLINE.md"
            )
            denyRead = @(
                "/var/lib/vhir",
                "~/.vhir/gateway.yaml",
                "~/.vhir/config.yaml",
                ".mcp.json",
                "~/.claude.json"
            )
        }
    }
}
if ($gatewayUrl -like "https://*" -and $caCertResolved) {
    $settingsObj["env"] = @{ NODE_EXTRA_CA_CERTS = $caCertResolved }
}

if (Test-Path $settingsPath) {
    Write-Info "Existing settings.json found. Merging..."
    try {
        $existing = Get-Content -Path $settingsPath -Raw | ConvertFrom-Json

        # Merge hooks
        if (-not $existing.hooks) {
            $existing | Add-Member -NotePropertyName hooks -NotePropertyValue $settingsObj.hooks
        } else {
            foreach ($hookType in @("UserPromptSubmit", "PreToolUse", "PostToolUse",
                    "PostToolUseFailure", "PermissionDenied", "PermissionRequest")) {
                if (-not $settingsObj.hooks.$hookType) { continue }
                if (-not $existing.hooks.$hookType) {
                    $existing.hooks | Add-Member -NotePropertyName $hookType -NotePropertyValue $settingsObj.hooks.$hookType
                } else {
                    # an earlier install's unquoted audit hook is the quoted one now
                    $hookPlain = $hookPath.Replace('\', '/')
                    foreach ($e in @($existing.hooks.$hookType)) {
                        foreach ($h in @($e.hooks)) {
                            if ($h.command -ceq $hookPlain) { $h.command = '"' + $hookPlain + '"' }
                        }
                    }
                    # an entry the file lacks (by matcher and command) is added, so a
                    # new one (the Skill matcher) reaches an existing file
                    $have = @{}
                    foreach ($e in @($existing.hooks.$hookType)) {
                        foreach ($h in @($e.hooks)) { $have["$($e.matcher)|$($h.command)"] = $true }
                    }
                    $added = @($existing.hooks.$hookType)
                    foreach ($e in $settingsObj.hooks.$hookType) {
                        $keys = @($e.hooks | ForEach-Object { "$($e.matcher)|$($_.command)" })
                        if (-not ($keys | Where-Object { $have[$_] })) { $added += $e }
                    }
                    # the audit hook under a matcher or command it no longer has
                    # (an earlier install's Bash and Skill entries, without
                    # --remote) would run twice for one call: it goes; the
                    # user's own hooks stay
                    $quotedHook = '"' + $hookPlain + '"'
                    $newKeys = @{}
                    foreach ($e in $settingsObj.hooks.$hookType) {
                        foreach ($h in @($e.hooks)) { $newKeys["$($e.matcher)|$($h.command)"] = $true }
                    }
                    $kept = @()
                    foreach ($e in $added) {
                        $had = @($e.hooks)
                        if ($had.Count -gt 0) {
                            $e.hooks = @($had | Where-Object {
                                $c = "$($_.command)"
                                $newKeys["$($e.matcher)|$c"] -or -not ($c -ceq $hookPlain -or
                                    $c.StartsWith($quotedHook, [System.StringComparison]::Ordinal))
                            })
                        }
                        if (@($e.hooks).Count -gt 0 -or $had.Count -eq 0) { $kept += $e }
                    }
                    $added = $kept
                    $existing.hooks.$hookType = $added
                }
            }
        }

        # Merge permissions
        if (-not $existing.permissions) {
            $existing | Add-Member -NotePropertyName permissions -NotePropertyValue $settingsObj.permissions
        } else {
            # Merge allow
            if (-not $existing.permissions.allow) {
                $existing.permissions | Add-Member -NotePropertyName allow -NotePropertyValue $settingsObj.permissions.allow
            } else {
                $existingAllow = [System.Collections.Generic.HashSet[string]]::new([string[]]$existing.permissions.allow)
                foreach ($rule in $settingsObj.permissions.allow) {
                    [void]$existingAllow.Add($rule)
                }
                $existing.permissions.allow = ($existingAllow | Sort-Object)
            }
            # Merge deny
            if (-not $existing.permissions.deny) {
                $existing.permissions | Add-Member -NotePropertyName deny -NotePropertyValue $settingsObj.permissions.deny
            } else {
                $existingDeny = [System.Collections.Generic.HashSet[string]]::new([string[]]$existing.permissions.deny)
                # Remove old forensic rules on re-deploy
                foreach ($old in @("Bash(rm -rf *)", "Bash(mkfs*)", "Bash(dd *)")) {
                    [void]$existingDeny.Remove($old)
                }
                foreach ($rule in $settingsObj.permissions.deny) {
                    [void]$existingDeny.Add($rule)
                }
                $existing.permissions.deny = ($existingDeny | Sort-Object)
            }
        }

        # Merge sandbox: every list is a union with the user's own (a scalar
        # takes vhir's value; the change is shown before it's written)
        if (-not $existing.sandbox) {
            $existing | Add-Member -NotePropertyName sandbox -NotePropertyValue $settingsObj.sandbox
        } else {
            Merge-Union $existing.sandbox $settingsObj.sandbox
        }

        if ($settingsObj.ContainsKey("env")) {
            if (-not $existing.PSObject.Properties["env"]) {
                $existing | Add-Member -NotePropertyName env -NotePropertyValue $settingsObj.env
            } elseif ($existing.env -and -not $existing.env.PSObject.Properties["NODE_EXTRA_CA_CERTS"]) {
                $existing.env | Add-Member -NotePropertyName NODE_EXTRA_CA_CERTS -NotePropertyValue $settingsObj.env.NODE_EXTRA_CA_CERTS
            }
        }

        if (Set-UserFile $settingsPath ($existing | ConvertTo-Json -Depth 10)) {
            Write-Ok "settings.json (merged)"
        }
    } catch {
        Write-Warn "Could not merge existing settings. Replacing them."
        if (Set-UserFile $settingsPath ($settingsObj | ConvertTo-Json -Depth 10)) {
            Write-Ok "settings.json (replaced)"
        }
    }
} else {
    $newSettingsText = $settingsObj | ConvertTo-Json -Depth 10
    [IO.File]::WriteAllText($settingsPath, "$newSettingsText`n", ([System.Text.UTF8Encoding]::new($false)))
    Write-Ok "settings.json (hooks + permissions + sandbox)"
}

# ---- Fetch assets from GitHub ----

$githubRaw = "https://raw.githubusercontent.com/AppliedIR"
$errors = 0

$agentsDir = Join-Path $claudeDir "agents"
New-Item -ItemType Directory -Force -Path $agentsDir | Out-Null

$assets = @(
    @{ Name = "CLAUDE.md"; Rel = "claude-code/full/CLAUDE.md"; Dest = (Join-Path $deployDir "CLAUDE.md"); Lf = $false },
    @{ Name = "AGENTS.md"; Rel = "AGENTS.md"; Dest = (Join-Path $deployDir "AGENTS.md"); Lf = $false },
    @{ Name = "FORENSIC_DISCIPLINE.md"; Rel = "claude-code/full/FORENSIC_DISCIPLINE.md"; Dest = (Join-Path $deployDir "FORENSIC_DISCIPLINE.md"); Lf = $false },
    @{ Name = "finding-skeptic.md"; Rel = "agents/finding-skeptic/claude.md"; Dest = (Join-Path $agentsDir "finding-skeptic.md"); Lf = $false },
    @{ Name = "forensic-audit.sh"; Rel = "claude-code/shared/hooks/forensic-audit.sh"; Dest = $hookPath; Lf = $true },
    @{ Name = "case-data-guard.sh"; Rel = "claude-code/shared/hooks/case-data-guard.sh"; Dest = (Join-Path $hooksDir "case-data-guard.sh"); Lf = $true },
    @{ Name = "mcp-route.py"; Rel = "claude-code/shared/hooks/mcp-route.py"; Dest = (Join-Path $hooksDir "mcp-route.py"); Lf = $true },
    @{ Name = "mcp-routes.tsv"; Rel = "claude-code/shared/hooks/mcp-routes.tsv"; Dest = (Join-Path $hooksDir "mcp-routes.tsv"); Lf = $true }
)

foreach ($asset in $assets) {
    Write-Info "Fetching $($asset.Name)..."
    try {
        $okFetch = Invoke-VerifiedSiftFetch -Rel $asset.Rel -OutFile $asset.Dest -NormalizeLf:([bool]$asset.Lf)
        if ($null -eq $okFetch) { throw "unpinned" }
        Write-Ok $asset.Name
    } catch {
        Write-Warn "Could not fetch $($asset.Name)"
        $errors++
    }
}

# Skills: every file skills/MANIFEST lists
Fetch-Skills (Join-Path $claudeDir "skills")

# Note: forensic-audit.sh and case-data-guard.sh are POSIX shell scripts.
# Claude Code hooks on Windows run via Git Bash or WSL.

if ($errors -gt 0) {
    Write-Warn "$errors asset(s) could not be fetched. Re-run or download manually."
}

}  # end clientType -eq "claude-code"

# ---- Claude Code: the gateway's CA ----
# Claude Code trusts the gateway's self-signed CA through NODE_EXTRA_CA_CERTS.
if ($clientType -eq "claude-code" -and $gatewayUrl -like "https://*") {
    if ($caCertResolved -and -not $env:NODE_EXTRA_CA_CERTS) {
        $env:NODE_EXTRA_CA_CERTS = $caCertResolved
        if ($env:OS -eq "Windows_NT") {
            try { [Environment]::SetEnvironmentVariable("NODE_EXTRA_CA_CERTS", $caCertResolved, "User") } catch {}
        }
        Write-Ok "Set User NODE_EXTRA_CA_CERTS to $caCertResolved"
    } elseif (-not $env:NODE_EXTRA_CA_CERTS) {
        Write-Warn "The gateway uses https. For Claude Code to connect, copy the SIFT's ~/.vhir/tls/ca-cert.pem to this machine, then run (with that copy's full path) and open a new terminal:"
        Write-Host "    [Environment]::SetEnvironmentVariable('NODE_EXTRA_CA_CERTS', 'C:\path\to\ca-cert.pem', 'User')"
    }
}

# =============================================================================
# Summary
# =============================================================================

Write-Host ""
Write-Host "=== Setup Complete ===" -ForegroundColor White
Write-Host ""

Write-Host "Gateway:     $(Show-Text $gatewayUrl)"
Write-Host "Examiner:    $Examiner"
Write-Host "Client:      $clientType"
Write-Host "Workspace:   $deployDir"

Write-Host ""
Write-Host "SSH Access" -ForegroundColor White
Write-Host "  Approvals and rejections are signed in the Examiner Portal, or at the"
Write-Host "  SIFT terminal over SSH (vhir approve, vhir reject). Evidence unlocking"
Write-Host "  (vhir evidence unlock) and command execution (vhir exec) need SSH."
Write-Host "  These operations need the examiner's passphrase or terminal confirmation"
Write-Host "  and are not available through MCP. All other operations are available"
Write-Host "  through MCP tools."
Write-Host ""
Write-Host "  Windows SSH clients: OpenSSH (built-in), PuTTY, or Windows Terminal."
Write-Host "  If using ssh-agent or pageant, configure per-use confirmation to"
Write-Host "  prevent automated key access."

if ($clientType -eq "claude-code") {
    Write-Host ""
    Write-Host "SSH Security Advisory" -ForegroundColor Yellow
    Write-Host "  Claude Code has terminal access and can use your SSH credentials"
    Write-Host "  to run commands directly on SIFT, bypassing MCP audit controls."
    Write-Host "  To mitigate this, ensure your SSH authentication to SIFT requires"
    Write-Host "  human interaction per use:"
    Write-Host "    - Password-only auth (no agent-forwarded keys)"
    Write-Host "    - ssh-agent confirmation per use"
    Write-Host "    - Hardware security keys (FIDO2/U2F)"
    Write-Host ""
    Write-Host "  Alternatively, use an MCP-only client (LibreChat,"
    Write-Host "  or any client without terminal access) which can only interact"
    Write-Host "  with SIFT through audited MCP tools."

    Write-Host ""
    Write-Host "Valhuntir workspace created at $deployDir\" -ForegroundColor White
    Write-Host ""
    Write-Host "IMPORTANT: Always launch Claude Code from $deployDir\ or a subdirectory." -ForegroundColor Yellow
    Write-Host "Valhuntir's settings (guardrails, MCP tools) only apply when Claude Code"
    Write-Host "is started from within this directory. Shell commands on this machine"
    Write-Host "aren't in the case audit, and these settings are user-switchable."
    Write-Host ""
    Write-Host "  cd $deployDir; claude"
    Write-Host ""
    Write-Host "To organize case work while maintaining controls:"
    Write-Host ""
    Write-Host "  mkdir $deployDir\cases\INC-2026-001"
    Write-Host "  cd $deployDir\cases\INC-2026-001; claude"
}

Write-Host ""
if ($clientType -eq "codex") {
    Write-Host ""
    Write-Host "Start Codex from $deployDir with Valhuntir's profile:"
    Write-Host ""
    Write-Host "  cd `$HOME\vhir; codex -p valhuntir"
    Write-Host ""
    Write-Host "Not from your home folder: from there its shell could change `$HOME\.vhir."
    Write-Host "Limits on this machine: Codex's shell commands here aren't in the case"
    Write-Host "audit (only the MCP tool calls, run on the SIFT box, are), and these"
    Write-Host "settings are user-switchable: there are no managed Codex settings here."
    Write-Host ""
}

Write-Host "Documentation: https://appliedir.github.io/Valhuntir/" -ForegroundColor White
Write-Host ""
