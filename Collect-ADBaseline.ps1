#Requires -Version 5.1
<#
.SYNOPSIS
    Collect-ADBaseline.ps1 - Authorized AD VAPT / Red Team baseline collection.

.DESCRIPTION
    Collects configuration and posture metadata from a Windows workstation (typically the
    client-provided domain-joined laptop) for the initial information-collection phase of an
    authorized Active Directory VAPT / Red Team engagement. Every collected artifact is
    written to an evidence directory and indexed in a manifest that includes Collection ID,
    Category, Information, Timestamp, Source, Method, Filename, SHA256, Sensitivity and
    Remarks (checklist section 22). A coverage report maps every checklist item to evidence.

    COLLECTION BOUNDARIES (enforced by design - this script must never be modified to bypass them):
      * No LSASS memory access, no credential dumping, no SAM/SECURITY/SYSTEM hive export (no "reg save").
      * No certificate/PFX/private-key export - certificate METADATA only.
      * No browser history, cookies, saved passwords or personal browsing data.
      * No cloud access tokens, refresh tokens, or application secrets.
      * No exploitation of identified weaknesses - indicator/configuration collection only.

.USAGE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Collect-ADBaseline.ps1 `
        -ClientName "Acme Corp" -EngagementRef "SOW-2026-001" -Assessor "A. Analyst"

    Useful switches:
      -Sections 01,03,07,19             # collect only the listed sections
      -EventLogDays 7                   # window for .evtx log exports (default 3)
      -AdSampleSize 25                  # sample size for AD object enumerations (default 25)
      -IncludeOnlineUpdateCheck         # OPT-IN: contacts Microsoft Update to list pending patches
      -IncludeBrowserProfileMetadata    # OPT-IN: enumerates installed browser extensions from profiles

.OUTPUT
    <OutputRoot>\AD_Baseline_<host>_<timestamp>\
        engagement.json               # engagement + host context (edit/supplement as needed)
        collection_manifest.csv       # section-22 evidence ledger (CollectionID/SHA256/...)
        collection_manifest.json
        checklist_coverage.csv        # every checklist item -> evidence IDs + status
        collection_summary.txt        # counts, access-denied list, manifest hash
        boundaries_statement.txt      # collection-boundary attestation
        evidence\*.txt|*.csv|*.html|*.xml|*.evtx
        collection_transcript.log
#>

[CmdletBinding()]
param(
    [string]$ClientName = '',
    [string]$EngagementRef = '',
    [string]$Assessor = '',
    [string]$OutputRoot = '',
    [string[]]$Sections = @(),
    [ValidateRange(1, 30)][int]$EventLogDays = 3,
    [ValidateRange(1, 1000)][int]$AdSampleSize = 25,
    [switch]$IncludeOnlineUpdateCheck,
    [switch]$IncludeBrowserProfileMetadata
)

# ================================================================== setup ====

$Script:ScriptVersion = '1.0.0'
$Script:StartTime = Get-Date

if (-not $Sections -or $Sections.Count -eq 0) {
    $Sections = @('01','02','03','04','05','06','07','08','09','10','11','12','13','14','15','16','17','18','19','20','21')
}
$Sections = @($Sections | ForEach-Object { ([string]$_).PadLeft(2, '0') })

$Script:Stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
if (-not $OutputRoot) {
    $OutputRoot = Join-Path (Get-Location).Path ('AD_Baseline_{0}_{1}' -f $env:COMPUTERNAME, $Script:Stamp)
}
try { $OutputRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot) } catch { $OutputRoot = Join-Path (Get-Location).Path $OutputRoot }
if (Test-Path -LiteralPath $OutputRoot) {
    $existing = @(Get-ChildItem -LiteralPath $OutputRoot -Force -ErrorAction SilentlyContinue)
    if ($existing.Count -gt 0) {
        throw ("OutputRoot '{0}' already exists and is not empty. Evidence integrity requires a fresh directory - choose a new -OutputRoot (or omit it for an auto-named folder)." -f $OutputRoot)
    }
}
$Script:RunDir      = $OutputRoot
$Script:EvidenceDir = Join-Path $Script:RunDir 'evidence'
New-Item -ItemType Directory -Path $Script:EvidenceDir -Force | Out-Null

# native tools emit non-ASCII output in the console code page; UTF-8 keeps names intact on non-English systems
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

# expose params through script scope so helper scriptblocks can always see them
$Script:EventLogDays  = $EventLogDays
$Script:AdSampleSize  = $AdSampleSize
$Script:AdQueryLimit  = 1000

# core bookkeeping uses PowerShell-native types only, so the script keeps running (and records each
# blocked capture as evidence) when the host enforces PowerShell Constrained Language Mode
$Script:LanguageMode = [string]$ExecutionContext.SessionState.LanguageMode
$Script:IsAdmin = $false
$Script:IsAdminNote = ''
try {
    $wid = [Security.Principal.WindowsIdentity]::GetCurrent()
    $wpr = New-Object Security.Principal.WindowsPrincipal($wid)
    $Script:IsAdmin = [bool]$wpr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch {
    $Script:IsAdminNote = 'undetermined (' + $_.Exception.Message + ')'
}

$cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
$Script:IsDomainJoined = [bool]($cs -and $cs.PartOfDomain)
$Script:DomainFqdn = ''
if ($Script:IsDomainJoined) {
    if ($env:USERDNSDOMAIN) { $Script:DomainFqdn = $env:USERDNSDOMAIN } else { $Script:DomainFqdn = [string]$cs.Domain }
}
$os0 = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$Script:OsCaption = if ($os0) { [string]$os0.Caption } else { '' }

# NetBIOS domain name (USERDNSDOMAIN carries the DNS name; the NetBIOS name comes from the workstation service config)
$Script:DomainNetBios = ''
try {
    $ncw = @(& $Script:ExePath['net.exe'] config workstation 2>&1 | Out-String)
    $nb = [regex]::Match($ncw, '(?im)^\s*Workstation domain\s*:?\s+(\S+)\s*$')
    if ($nb.Success) { $Script:DomainNetBios = $nb.Groups[1].Value }
} catch { }
if (-not $Script:DomainNetBios -and $env:USERDOMAIN -and ($env:USERDOMAIN -ne $env:COMPUTERNAME)) { $Script:DomainNetBios = $env:USERDOMAIN }

$Script:Manifest = @()
$Script:Counters = @{ Success = 0; Partial = 0; Empty = 0; AccessDenied = 0; Error = 0; NotPresent = 0 }

# native tools are pinned to %SystemRoot%\System32 first: a modified PATH (e.g. Git-Bash /usr/bin)
# can otherwise shadow $Script:ExePath['whoami.exe'] / net.exe with Unix variants and break the captures
$Script:Sys32 = Join-Path $env:SystemRoot 'System32'
$Script:ExePath = @{}
foreach ($t in @(
        'whoami.exe','net.exe','nltest.exe','reg.exe','sc.exe','gpresult.exe','auditpol.exe','wevtutil.exe',
        'secedit.exe','dsregcmd.exe','klist.exe','schtasks.exe','driverquery.exe','icacls.exe','manage-bde.exe',
        'tzutil.exe','w32tm.exe','route.exe','arp.exe','netstat.exe','ipconfig.exe','systeminfo.exe','netsh.exe',
        'rasdial.exe','dfsutil.exe','repadmin.exe','cscript.exe','wecutil.exe'
    )) {
    $p = Join-Path $Script:Sys32 $t
    $Script:ExePath[$t] = $(if (Test-Path -LiteralPath $p) { $p } else { $t })
}

$Script:UacFlags = @{
    0x00000002 = 'ACCOUNTDISABLE'
    0x00000010 = 'LOCKOUT'
    0x00000020 = 'PASSWD_NOTREQD'
    0x00000080 = 'ENCRYPTED_TEXT_PASSWORD_ALLOWED'
    0x00000100 = 'TEMP_DUPLICATE_ACCOUNT'
    0x00000200 = 'NORMAL_ACCOUNT'
    0x00000800 = 'INTERDOMAIN_TRUST_ACCOUNT'
    0x00001000 = 'WORKSTATION_TRUST_ACCOUNT'
    0x00002000 = 'SERVER_TRUST_ACCOUNT (DC)'
    0x00010000 = 'DONT_EXPIRE_PASSWORD'
    0x00020000 = 'MNS_LOGON_ACCOUNT'
    0x00040000 = 'SMARTCARD_REQUIRED'
    0x00080000 = 'TRUSTED_FOR_DELEGATION (classic unconstrained delegation)'
    0x00100000 = 'NOT_DELEGATED'
    0x00200000 = 'USE_DES_KEY_ONLY'
    0x00400000 = 'DONT_REQ_PREAUTH (AS-REP roastable)'
    0x00800000 = 'PASSWORD_EXPIRED'
    0x01000000 = 'TRUSTED_TO_AUTH_FOR_DELEGATION (protocol transition / RBCD-eligible)'
    0x04000000 = 'PARTIAL_SECRETS_ACCOUNT (RODC)'
}

# Functional-level decode tables follow the documented .NET enums (DomainMode / ForestMode):
# the domain table has extra values for Windows 2000 mixed/native and 2003 interim; the forest table starts at 0=2000.
$Script:FunctionalLevelMapDomain = @{
    0 = 'Windows 2000 (mixed)'; 1 = 'Windows 2000 (native)'; 2 = 'Windows Server 2003 (interim)'
    3 = 'Windows Server 2003'; 4 = 'Windows Server 2008'; 5 = 'Windows Server 2008 R2'
    6 = 'Windows Server 2012'; 7 = 'Windows Server 2012 R2'; 8 = 'Windows Server 2016'; 10 = 'Windows Server 2025'
}
$Script:FunctionalLevelMapForest = @{
    0 = 'Windows 2000'; 1 = 'Windows Server 2003 (interim)'; 2 = 'Windows Server 2003'
    3 = 'Windows Server 2008'; 4 = 'Windows Server 2008 R2'; 5 = 'Windows Server 2012'
    6 = 'Windows Server 2012 R2'; 7 = 'Windows Server 2016'; 10 = 'Windows Server 2025'
}

# ============================================================== utilities ====

function Test-SectionEnabled {
    param([string]$Section)
    return ($Sections -contains $Section)
}

function Join-Remark {
    # concatenates the non-empty remark fragments with ' | '
    param([string]$Base, [string]$Addition)
    $parts = @($Base, $Addition) | Where-Object { $_ -and $_.Trim() }
    return ($parts -join ' | ')
}

function ConvertTo-EvidenceLine {
    <# Renders one pipeline item for an evidence file. Native-command stderr arrives as an
       ErrorRecord wrapping a RemoteException (clean message line); cmdlet errors are prefixed
       with their command name so the file stays readable without the PowerShell error block. #>
    param($Item)
    if ($Item -is [System.Management.Automation.ErrorRecord]) {
        if ($Item.Exception -is [System.Management.Automation.RemoteException]) { return [string]$Item.Exception.Message }
        $activity = ''
        try { $activity = [string]$Item.CategoryInfo.Activity } catch { }
        if ($activity) { return ('[ERROR] {0}: {1}' -f $activity, $Item.Exception.Message) }
        return ('[ERROR] ' + $Item.Exception.Message)
    }
    return $Item
}

function Get-NativeText {
    # runs a native command and returns stdout+stderr as clean text (no PowerShell error decoration)
    param([Parameter(Mandatory = $true)][scriptblock]$Command)
    $items = @(& $Command 2>&1)
    return ((@($items | ForEach-Object { ConvertTo-EvidenceLine $_ })) -join "`r`n")
}

function Test-KnownDefaultDirAce {
    <# True when a weak-trustee ACE matches a standard out-of-box Windows ACL pattern, so the
       indicator output can separate default ACLs from genuine misconfigurations. #>
    param([string]$Path, [string]$Trustee, [string]$Rights)
    $p = $Path.TrimEnd('\').ToLowerInvariant()
    $r = ($Rights -replace '\s', '')
    if ($p -eq 'c:' -and $Trustee -match '(?i)Authenticated Users$' -and $r -eq 'AppendData') { return $true }
    if ($p -eq 'c:\programdata' -and $Trustee -match '(?i)\\Users$' -and $r -in @('Write', 'AppendData', 'CreateDirectories,AppendData')) { return $true }
    if ($p -eq 'c:\windows\temp' -and $Trustee -match '(?i)\\Users$' -and $r -eq 'CreateFiles,AppendData,ExecuteFile,Synchronize') { return $true }
    return $false
}

function Get-RegAllValues {
    # returns "name = value" lines for one registry key (byte[] rendered as hex)
    param([string]$RegPath)
    if (-not (Test-Path -LiteralPath $RegPath)) { return @("[absent] $RegPath") }
    $item = Get-ItemProperty -LiteralPath $RegPath -ErrorAction SilentlyContinue
    if (-not $item) { return @("[unreadable] $RegPath") }
    $out = @()
    foreach ($p in ($item.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })) {
        if ($p.Value -is [byte[]]) { $v = (@($p.Value) | ForEach-Object { $_.ToString('X2') }) -join '' }
        elseif ($p.Value -is [array]) { $v = (@($p.Value) -join '; ') }
        else { $v = $p.Value }
        $out += ("{0} = {1}" -f $p.Name, $v)
    }
    if ($out.Count -eq 0) { $out += "[no values] $RegPath" }
    return $out
}

function Test-TcpPort {
    param([string]$ComputerName, [int]$Port, [int]$TimeoutMs = 3000)
    $client = $null
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $iar = $client.BeginConnect($ComputerName, $Port, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne($TimeoutMs) -and $client.Connected) { return 'Open' }
        return 'Closed/Filtered'
    } catch { return ('Error: ' + $_.Exception.Message) }
    finally { if ($client) { try { $client.Close() } catch { } } }
}

function Convert-FileTime {
    # renders an AD FILETIME (Int64 or 8-byte array) as local date/time; 0 and the AD "never" value are labelled
    param($Value)
    if ($null -eq $Value) { return '(not set)' }
    $long = $null
    if ($Value -is [byte[]]) {
        if ($Value.Length -ne 8) { return ('[binary value, {0} bytes]' -f $Value.Length) }
        $long = [BitConverter]::ToInt64($Value, 0)
    }
    else { try { $long = [long]$Value } catch { return ([string]$Value) } }
    if ($long -le 0) { return ('{0} (never)' -f $long) }
    if ($long -ge 3155378976000000000) { return ('{0} (never - 0x7FFFFFFFFFFFFFFF)' -f $long) }
    try { return ([DateTime]::FromFileTime($long)).ToString('yyyy-MM-dd HH:mm:ss') } catch { return ([string]$long) }
}

function Convert-AdDuration {
    # AD duration attributes are negative FILETIME ticks; render as a readable TimeSpan
    param($Value)
    if ($null -eq $Value) { return '(not set)' }
    $ticks = $null
    if ($Value -is [byte[]]) {
        if ($Value.Length -ne 8) { return '[binary value]' }
        $ticks = [BitConverter]::ToInt64($Value, 0)
    }
    else { try { $ticks = [long]$Value } catch { return ([string]$Value) } }
    if ($ticks -eq 0) { return '0 (not set / never)' }
    $abs = $ticks; if ($abs -lt 0) { $abs = -$abs }
    try { return ('{0} ticks ({1})' -f $ticks, [TimeSpan]::FromTicks($abs).ToString('d\.hh\:mm\:ss')) } catch { return ([string]$ticks) }
}

function Convert-UacToString {
    param([int]$Uac)
    $names = @()
    foreach ($kv in $Script:UacFlags.GetEnumerator()) {
        if (($Uac -band $kv.Key) -eq $kv.Key) { $names += $kv.Value }
    }
    return ('0x{0:X} [{1}]' -f $Uac, ($names -join ', '))
}

function Convert-LogonHours {
    param($Value)
    if ($null -eq $Value) { return 'Not set (no restriction)' }
    try {
        $bytes = [byte[]]$Value
        if ($bytes.Count -eq 42) {
            $allOn = $true
            foreach ($b in $bytes) { if ($b -ne 0xFF) { $allOn = $false; break } }
            if ($allOn) { return 'All hours permitted (no restriction)' }
            return ('RESTRICTED - raw hex: ' + ((@($bytes) | ForEach-Object { $_.ToString('X2') }) -join ''))
        }
        return ('Unexpected length: ' + $bytes.Count)
    } catch { return ('Unavailable: ' + $_.Exception.Message) }
}

function Invoke-LdapFind {
    <# Runs one LDAP query via ADSI DirectorySearcher using the current logon session and
       materializes the results as rows (one PSCustomObject per match).
       - Multi-valued attributes are joined with '; '.
       - Attributes listed in -BinaryProperties are passed through unconverted (e.g. logonHours).
       - Failures are returned as a row carrying LDAP_ERROR so they are captured as evidence.
       - -MaxResults bounds very large result sets (a LDAP_ERROR row records truncation). #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Filter,
        [string[]]$Properties = @('distinguishedName'),
        [string]$SearchBase = '',
        [string]$Server = '',
        [int]$SizeLimit = 0,
        [int]$MaxResults = 20000,
        [string[]]$BinaryProperties = @()
    )
    $results = @()
    if (-not $Script:IsDomainJoined) {
        $results += [PSCustomObject]@{ LDAP_ERROR = '[NOT DOMAIN JOINED] - LDAP query skipped' }
        return $results
    }
    $searcher = $null
    $entry = $null
    $found = $null
    try {
        $path = if ($Server -and $SearchBase) { "LDAP://$Server/$SearchBase" }
                elseif ($Server) { "LDAP://$Server" }
                elseif ($SearchBase) { "LDAP://$SearchBase" }
                else { 'LDAP://' }
        $entry = New-Object System.DirectoryServices.DirectoryEntry($path)
        $searcher = New-Object System.DirectoryServices.DirectorySearcher($entry)
        $searcher.Filter = $Filter
        $searcher.PageSize = 500
        $searcher.ServerTimeLimit = [TimeSpan]::FromSeconds(120)
        if ($SizeLimit -gt 0) { $searcher.SizeLimit = $SizeLimit }
        foreach ($req in $Properties) { [void]$searcher.PropertiesToLoad.Add($req.ToLowerInvariant()) }
        $found = $searcher.FindAll()
        foreach ($r in $found) {
            if (@($results).Count -ge $MaxResults) {
                $results += [PSCustomObject]@{ LDAP_ERROR = ('[TRUNCATED] result set limited to {0} objects' -f $MaxResults) }
                break
            }
            $o = [ordered]@{}
            foreach ($req in $Properties) {
                $p = $req.ToLowerInvariant()
                if ($r.Properties.Contains($p)) {
                    $vals = @()
                    foreach ($v in $r.Properties[$p]) {
                        if ($v -is [byte[]]) {
                            if ($BinaryProperties -contains $req) { $vals += ,$v } else { $vals += ('[binary value, {0} bytes]' -f $v.Length) }
                        } else { $vals += $v }
                    }
                    if ($vals.Count -eq 1) { $o[$req] = $vals[0] } else { $o[$req] = ($vals -join '; ') }
                } else { $o[$req] = $null }
            }
            $results += [PSCustomObject]$o
        }
    }
    catch {
        $msg = $_.Exception.Message
        if ($_.Exception.InnerException) { $msg += ' | ' + $_.Exception.InnerException.Message }
        $results += [PSCustomObject]@{ LDAP_ERROR = $msg }
    }
    finally {
        if ($found) { $found.Dispose() }
        if ($searcher) { $searcher.Dispose() }
        if ($entry) { $entry.Dispose() }
    }
    return $results
}

function Test-LdapRowError {
    # true when a row returned by Invoke-LdapFind is an error/truncation marker
    param($Row)
    return ($null -ne $Row -and (@($Row.PSObject.Properties.Name) -contains 'LDAP_ERROR'))
}

function Get-NestedGroupMembership {
    <# Walks memberOf recursively from a starting object (default: the current user) so that
       nested group memberships become visible (logon tokens only contain security groups, and
       distribution groups / deep nesting are often missed). Bounded to 2000 groups. #>
    param([string]$Filter = '')
    $rows = @()
    if (-not $Script:IsDomainJoined) {
        return @([PSCustomObject]@{ Depth = ''; Group = '[NOT DOMAIN JOINED]'; Type = ''; AdminCount = ''; DistinguishedName = '' })
    }
    if (-not $Filter) { $Filter = ('(&(objectCategory=person)(sAMAccountName={0}))' -f $env:USERNAME) }
    $start = @(Invoke-LdapFind -Filter $Filter -Properties @('distinguishedName', 'sAMAccountName'))
    foreach ($r in $start) {
        if (Test-LdapRowError $r) {
            return @([PSCustomObject]@{ Depth = ''; Group = ('LDAP error: ' + $r.LDAP_ERROR); Type = ''; AdminCount = ''; DistinguishedName = '' })
        }
    }
    $queue = @()
    $depth = @{}
    foreach ($r in $start) {
        if ($r.distinguishedName) { $queue += [string]$r.distinguishedName; $depth[[string]$r.distinguishedName] = 0 }
    }
    $seen = @{}
    $index = 0
    while ($index -lt $queue.Count -and $seen.Count -lt 2000) {
        $dn = [string]$queue[$index]
        $index++
        if ($seen.ContainsKey($dn)) { continue }
        $seen[$dn] = $true
        $d = [int]$depth[$dn]
        $res = @(Invoke-LdapFind -SearchBase $dn -Filter '(objectClass=*)' -Properties @('sAMAccountName', 'memberOf', 'groupType', 'adminCount') -SizeLimit 1)
        foreach ($r in $res) {
            if (Test-LdapRowError $r) {
                if ($d -gt 0) { $rows += [PSCustomObject]@{ Depth = $d; Group = $dn; Type = ('unreadable: ' + $r.LDAP_ERROR); AdminCount = ''; DistinguishedName = $dn } }
                continue
            }
            if ($d -gt 0) {
                $gt = 0; try { $gt = [int]$r.groupType } catch { }
                $scope = if ($gt -band 0x2) { 'Global' } elseif ($gt -band 0x4) { 'DomainLocal' } elseif ($gt -band 0x8) { 'Universal' } else { '' }
                $kind = if ($gt -band 0x200) { 'Security' } else { 'Distribution' }
                $rows += [PSCustomObject]@{ Depth = $d; Group = $r.sAMAccountName; Type = ('{0} {1}' -f $scope, $kind); AdminCount = $r.adminCount; DistinguishedName = $dn }
            }
            if ($r.memberOf) {
                foreach ($parent in @(([string]$r.memberOf) -split '; ')) {
                    if ($parent -and -not $depth.ContainsKey($parent)) { $depth[$parent] = $d + 1; $queue += $parent }
                }
            }
        }
    }
    return $rows
}

function Get-RootDse {
    try {
        if (-not $Script:IsDomainJoined) { return @('[NOT DOMAIN JOINED] - rootDSE query skipped') }
        $d = [ADSI]'LDAP://RootDSE'
        $props = @('currentTime','dnsHostName','serverName','defaultNamingContext','rootDomainNamingContext',
                   'configurationNamingContext','schemaNamingContext','domainFunctionality','forestFunctionality',
                   'domainControllerFunctionality','highestCommittedUSN','isSynchronized','supportedLDAPVersion',
                   'supportedCapabilities','supportedSASLMechanisms','supportedControl','supportedExtension','supportedPolicy')
        $out = @()
        $flValue = $null; $ffValue = $null
        foreach ($p in $props) {
            try {
                $col = $d.Properties[$p]
                if ($col -and $col.Count -gt 0) {
                    $vals = @(); foreach ($v in $col) { $vals += $v }
                    if ($p -eq 'domainFunctionality') { $flValue = $vals[0] }
                    if ($p -eq 'forestFunctionality') { $ffValue = $vals[0] }
                    $out += (('{0} : {1}' -f $p, ($vals -join ', ')))
                } else { $out += (('{0} : (not returned)' -f $p)) }
            } catch { $out += (('{0} : (unavailable)' -f $p)) }
        }
        if ($null -ne $flValue) {
            $out += ('')
            $out += ('Domain functional level decode : ' + $flValue)
            foreach ($kv in $Script:FunctionalLevelMapDomain.GetEnumerator()) {
                if ([int]$flValue -eq $kv.Key) { $out += (('  {0} => {1}' -f $kv.Key, $kv.Value)) }
            }
        }
        if ($null -ne $ffValue) {
            $out += ('Forest functional level decode : ' + $ffValue)
            foreach ($kv in $Script:FunctionalLevelMapForest.GetEnumerator()) {
                if ([int]$ffValue -eq $kv.Key) { $out += (('  {0} => {1}' -f $kv.Key, $kv.Value)) }
            }
        }
        return $out
    } catch { return @("RootDSE query failed: $($_.Exception.Message)") }
}

function Test-LdapServerSigning {
    <# Probes whether the DC accepts an LDAP connection whose SASL bind is NOT signed/sealed.
       Uses the current logon session (AuthType Negotiate) with Signing/Sealing explicitly OFF.
         ACCEPTED  => the DC does not enforce LDAP signing on port 389 (cross-check DC policy).
         REJECTED => signing (or channel binding) is enforced, or the DC was unreachable; the
                     LDAP exception text distinguishes the cases.
       Metadata only: no credentials are supplied and nothing is modified. #>
    param([string]$Server)
    if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - LDAP signing probe skipped' }
    if (-not $Server) { $Server = $Script:DomainFqdn }
    $out = @()
    $out += ('LDAP signing-requirement probe against {0} (current logon session; SASL Negotiate with signing/sealing requested OFF)' -f $Server)
    $conn = $null
    try {
        Add-Type -AssemblyName System.DirectoryServices.Protocols -ErrorAction Stop
        $identifier = New-Object System.DirectoryServices.Protocols.LdapDirectoryIdentifier($Server, 389)
        $conn = New-Object System.DirectoryServices.Protocols.LdapConnection($identifier)
        $conn.AuthType = [System.DirectoryServices.Protocols.AuthType]::Negotiate
        $conn.SessionOptions.ProtocolVersion = 3
        $conn.SessionOptions.Signing = $false
        $conn.SessionOptions.Sealing = $false
        $conn.Timeout = [TimeSpan]::FromSeconds(10)
        $conn.Bind()
        $out += '  Unsigned negotiate bind : ACCEPTED'
        $out += '  => this DC accepted an unsigned/unsealed LDAP bind on port 389 (LDAP signing not enforced, subject to the notes below).'
    } catch {
        $msg = $_.Exception.Message
        $ex = $_.Exception
        while ($ex.InnerException) { $ex = $ex.InnerException; $msg += ' | ' + $ex.Message }
        $out += '  Unsigned negotiate bind : REJECTED'
        $out += ('  => ' + $msg)
    } finally { if ($conn) { $conn.Dispose() } }
    $out += ''
    $out += 'Interpretation notes:'
    $out += '  - ACCEPTED: DC policy "Domain controller: LDAP server signing requirements" is most likely "None" on this DC (weaker posture).'
    $out += '  - REJECTED with "strong auth required" / signing-sealing-required text: signing is enforced on this DC.'
    $out += '  - REJECTED with a timeout/unavailable error: the probe was inconclusive (DC unreachable or an auth issue).'
    $out += '  - Channel-binding enforcement (LdapEnforceChannelBinding) applies to NTLM/Simple binds over LDAPS and is not determined by this probe;'
    $out += '    confirm both policies during the authorized DC-side review.'
    return $out
}

function Get-ConfigNamingContext {
    # configurationNamingContext of the current forest (empty string when unavailable)
    try {
        if (-not $Script:IsDomainJoined) { return '' }
        return [string](([ADSI]'LDAP://RootDSE').Properties['configurationNamingContext'][0])
    } catch { return '' }
}

function Get-DefaultNamingContext {
    # defaultNamingContext of the current domain (empty string when unavailable)
    try {
        if (-not $Script:IsDomainJoined) { return '' }
        return [string](([ADSI]'LDAP://RootDSE').Properties['defaultNamingContext'][0])
    } catch { return '' }
}

function Get-FirstDomainControllerName {
    try {
        if (-not $Script:IsDomainJoined) { return '' }
        $dcs = @([System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain().DomainControllers)
        if ($dcs.Count -gt 0) { return [string]$dcs[0].Name }
    } catch { }
    return ''
}

function Get-DomainForestInfo {
    try {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - domain/forest enumeration skipped' }
        $out = @()
        $out += '== COMPUTER DOMAIN (net config workstation) =='
        try { $out += (Get-NativeText { & $Script:ExePath['net.exe'] config workstation }) } catch { }
        $out += ''
        $domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
        $out += ('Domain (DNS/AD) name   : {0}' -f $domain.Name)
        $out += ('Domain NetBIOS name    : {0}' -f $(if ($Script:DomainNetBios) { $Script:DomainNetBios } else { '(not determined - see 02.I crossRef nETBIOSName)' }))
        try { $out += ('Domain mode            : {0}' -f $domain.DomainMode) } catch { $out += ('Domain mode            : (not resolvable by this .NET build - see rootDSE domainFunctionality) ' + $_.Exception.Message) }
        try { $out += ('PDC emulator           : {0}' -f $domain.PdcRoleOwner.Name) } catch { $out += 'PDC emulator           : (unavailable)' }
        try { $out += ('RID master             : {0}' -f $domain.RidRoleOwner.Name) } catch { $out += 'RID master             : (unavailable)' }
        try { $out += ('Infrastructure master  : {0}' -f $domain.InfrastructureRoleOwner.Name) } catch { $out += 'Infrastructure master  : (unavailable)' }
        $out += ''
        $out += '== DOMAIN CONTROLLERS (visible to this computer) =='
        try {
            $dcs = @($domain.DomainControllers)
            $out += ('Count: {0}' -f $dcs.Count)
            foreach ($dc in $dcs) {
                try {
                    $gc = 'n/a'
                    try { if ($dc.IsGlobalCatalog()) { $gc = 'yes' } else { $gc = 'no' } } catch { }
                    $osv = ''
                    try { $osv = [string]$dc.OSVersion } catch { }
                    $out += ('  {0}   IP={1}   Site={2}   OS={3}   GC={4}' -f $dc.Name, $dc.IPAddress, $dc.SiteName, $osv, $gc)
                } catch { $out += ('  ' + [string]$dc.Name) }
            }
        } catch { $out += ('  (enumeration failed: ' + $_.Exception.Message + ')') }
        $out += ''
        $forest = $null
        try { $forest = $domain.Forest } catch { $out += ('  (forest unavailable: ' + $_.Exception.Message + ')') }
        if ($forest) {
            $out += '== GLOBAL CATALOG SERVERS =='
            try {
                $gcs = @($forest.GlobalCatalogs)
                $out += ('Count: {0}' -f $gcs.Count)
                foreach ($gc in $gcs) { try { $out += ('  ' + $gc.Name) } catch { $out += '  (unresolvable GC entry)' } }
            } catch { $out += ('  (enumeration failed: ' + $_.Exception.Message + ')') }
            $out += ''
            $out += '== FOREST =='
            try { $out += ('Forest name            : {0}' -f $forest.Name) } catch { }
            try { $out += ('Forest mode            : {0}' -f $forest.ForestMode) } catch { $out += 'Forest mode            : (not resolvable by this .NET build - see rootDSE forestFunctionality)' }
            try { $out += ('Schema master          : {0}' -f $forest.SchemaRoleOwner.Name) } catch { $out += 'Schema master          : (unavailable)' }
            try { $out += ('Domain naming master   : {0}' -f $forest.NamingRoleOwner.Name) } catch { $out += 'Domain naming master   : (unavailable)' }
            try {
                $names = @()
                foreach ($fd in $forest.Domains) { try { $names += $fd.Name } catch { } }
                $out += ('Domains in forest      : {0}' -f ($names -join ', '))
            } catch { $out += 'Domains in forest      : (unavailable)' }
            $out += ''
            $out += '== SITES =='
            try { foreach ($site in $forest.Sites) { $out += ('  ' + $site.Name) } } catch { $out += ('  (enumeration failed: ' + $_.Exception.Message + ')') }
            $out += ''
            $out += '== FOREST TRUSTS =='
            try {
                $ft = @($forest.GetAllTrustRelationships())
                if ($ft.Count -eq 0) { $out += '  (no forest-level trust relationships returned)' }
                foreach ($t in $ft) { $out += ('  {0} -> {1}   Direction={2}   Type={3}' -f $t.SourceName, $t.TargetName, $t.TrustDirection, $t.TrustType) }
            } catch { $out += ('  (enumeration failed: ' + $_.Exception.Message + ')') }
        }
        $out += ''
        $out += '== DOMAIN TRUSTS =='
        try {
            $dt = @($domain.GetAllTrustRelationships())
            if ($dt.Count -eq 0) { $out += '  (no domain-level trust relationships returned)' }
            foreach ($t in $dt) { $out += ('  {0} -> {1}   Direction={2}   Type={3}' -f $t.SourceName, $t.TargetName, $t.TrustDirection, $t.TrustType) }
        } catch { $out += ('  (enumeration failed: ' + $_.Exception.Message + ')') }
        $out += ''
        $out += '== nltest (independent verification) =='
        try { $out += (Get-NativeText { & $Script:ExePath['nltest.exe'] /domain_trusts /all_trusts }) } catch { }
        $out += ''
        try { $out += (Get-NativeText { & $Script:ExePath['nltest.exe'] /dclist:$Script:DomainFqdn }) } catch { }
        return $out
    } catch { return ('Domain/forest enumeration failed: ' + $_.Exception.Message) }
}

function Get-AadJoinSummary {
    # key identity facts from dsregcmd /status (join state, tenant, device id; PRT state appears only as YES/NO)
    $out = @()
    try {
        $raw = @(Get-NativeText { & $Script:ExePath['dsregcmd.exe'] /status })
        $keys = @('AzureAdJoined', 'EnterpriseJoined', 'DomainJoined', 'TenantName', 'TenantId', 'DeviceId',
                  'WamDefaultSet', 'AzureAdPrt', 'NgcSet', 'WorkplaceDeviceId', 'WorkplaceTenantId', 'WorkplaceTenantName')
        $out += '== dsregcmd /status key facts =='
        foreach ($line in $raw) {
            $m = [regex]::Match([string]$line, '^\s*([A-Za-z0-9]+)\s*:\s*(.*)$')
            if ($m.Success -and ($keys -contains $m.Groups[1].Value)) {
                $out += ('{0,-20}: {1}' -f $m.Groups[1].Value, $m.Groups[2].Value.Trim())
            }
        }
        $out += ''
        $out += '== full dsregcmd output =='
        $out += ($raw -join "`r`n")
        return $out
    } catch { $out += ('dsregcmd failed: ' + $_.Exception.Message); return $out }
}

function Get-ServiceExePath {
    # extracts the executable path from a service PathName / task action (quoted, single token,
    # or unquoted with spaces where the longest existing prefix is taken)
    param([string]$PathName)
    if (-not $PathName) { return '' }
    $p = [Environment]::ExpandEnvironmentVariables($PathName.Trim())
    if ($p -match '^"([^"]+)"') { return $Matches[1] }
    if ($p -notmatch ' ') { return ($p -split '\s+/')[0] }
    $tokens = @($p -split ' ')
    for ($i = $tokens.Count; $i -ge 1; $i--) {
        $cand = ($tokens[0..($i - 1)] -join ' ')
        if (Test-Path -LiteralPath $cand -ErrorAction SilentlyContinue) { return $cand }
    }
    if ($p -match '(?i)^([a-z]:\\.*?\.exe)') { return $Matches[1] }
    return $tokens[0]
}

function Find-WeakDirAccess {
    <# Reports write-capable ACEs granted to weak trustees (Users / Domain Users / Everyone /
       Authenticated Users / INTERACTIVE) on a file-system path.
         [FLAGGED]         weak-trustee write ACE that is not an out-of-box Windows pattern
         [default-pattern] only standard Windows default ACEs matched (listed for completeness)
         [ok]              ACL read; no weak-trustee write ACEs
         [unreadable]      ACL could not be read in this session - NEVER treated as ok #>
    param([string]$Path)
    try {
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        $rules = @($acl.Access)
        if ($rules.Count -eq 0) { return @('[unreadable] {0} : no access rules visible (elevation required)' -f $Path) }
        $weak = @(); $defaults = @()
        foreach ($rule in $rules) {
            if ($rule.AccessControlType -ne 'Allow') { continue }
            $trustee = [string]$rule.IdentityReference
            if ($trustee -notmatch '(?i)(^|\\)(Users|Domain Users|Everyone|Authenticated Users|INTERACTIVE)$') { continue }
            $rights = [string]$rule.FileSystemRights
            if ($rights -notmatch 'Write|Modify|FullControl|AppendData|CreateFiles|CreateDirectories|DeleteSubdirectoriesAndFiles') { continue }
            $line = ('    {0} -> {1}{2}' -f $trustee, $rights, $(if ($rule.IsInherited) { ' (inherited)' } else { ' (explicit)' }))
            if (Test-KnownDefaultDirAce -Path $Path -Trustee $trustee -Rights $rights) { $defaults += $line } else { $weak += $line }
        }
        $head = '[ok]'
        if ($defaults.Count -gt 0) { $head = '[default-pattern]' }
        if ($weak.Count -gt 0) { $head = '[FLAGGED]' }
        $out = @(('{0} {1}' -f $head, $Path))
        if ($defaults.Count -gt 0) { $out += '    (standard Windows default ACEs - listed for completeness)'; $out += $defaults }
        $out += $weak
        if ($weak.Count -eq 0 -and $defaults.Count -eq 0) { $out += ('    ({0} ACE(s); no write ACEs for weak trustees)' -f $rules.Count) }
        return $out
    } catch { return @('[unreadable] {0} : {1}' -f $Path, $_.Exception.Message) }
}

function Find-WeakRegistryAccess {
    <# Same weak-trustee write-ACE review for registry keys. An ACL that exposes unusually few
       ACEs in this session is reported as [limited-read], never as ok.
       NOTE: -Path is deliberate - Get-Acl -LiteralPath mis-resolves registry PSDrive paths on PS 5.1;
       none of the probed key paths contain wildcard metacharacters. #>
    param([string]$Path)
    try {
        $acl = Get-Acl -Path $Path -ErrorAction Stop
        $rules = @($acl.Access)
        if ($rules.Count -eq 0) { return @('[unreadable] {0} : no access rules visible (elevation required)' -f $Path) }
        $weak = @()
        foreach ($rule in $rules) {
            if ($rule.AccessControlType -ne 'Allow') { continue }
            $trustee = [string]$rule.IdentityReference
            if ($trustee -notmatch '(?i)(^|\\)(Users|Domain Users|Everyone|Authenticated Users|INTERACTIVE)$') { continue }
            $rights = [string]$rule.RegistryRights
            if ($rights -match 'WriteKey|FullControl|ChangePermissions|TakeOwnership|Delete|SetValue|CreateSubKey') {
                $weak += ('    {0} -> {1}' -f $trustee, $rights)
            }
        }
        $trustees = @(@($rules | ForEach-Object { [string]$_.IdentityReference }) | Select-Object -Unique)
        if ($weak.Count -gt 0) {
            $out = @(('[FLAGGED] {0}' -f $Path)) + $weak
        } elseif ($rules.Count -lt 2) {
            $out = @(('[limited-read] {0}' -f $Path), ('    only {0} ACE(s) visible in this session (trustees: {1}) - verify with an elevated rerun' -f $rules.Count, ($trustees -join ', ')))
        } else {
            $out = @(('[ok] {0}' -f $Path), ('    {0} ACE(s); no write ACEs for weak trustees; trustees: {1}' -f $rules.Count, ($trustees -join ', ')))
        }
        return $out
    } catch { return @('[unreadable] {0} : {1}' -f $Path, $_.Exception.Message) }
}

function Get-CertSummaryRow {
    param($Cert, [string]$StoreName)
    $eku = ''
    try { $eku = (@($Cert.EnhancedKeyUsageList) | ForEach-Object { if ($_.FriendlyName) { $_.FriendlyName } else { $_.ObjectId } }) -join ', ' } catch { $eku = '' }
    $dns = ''
    try { $dns = (@($Cert.DnsNameList) | ForEach-Object { $_.Unicode }) -join ', ' } catch { $dns = '' }
    [PSCustomObject]@{
        Store         = $StoreName
        Subject       = $Cert.Subject
        Issuer        = $Cert.Issuer
        NotBefore     = $Cert.NotBefore.ToString('yyyy-MM-dd')
        NotAfter      = $Cert.NotAfter.ToString('yyyy-MM-dd')
        Thumbprint    = $Cert.Thumbprint
        HasPrivateKey = $Cert.HasPrivateKey
        EKU           = $eku
        DnsNames      = $dns
        SelfSigned    = ($Cert.Subject -eq $Cert.Issuer)
    }
}

function Add-ManifestRow {
    # manifest row for an artifact the script wrote itself (engagement record, section-22 outputs)
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string]$Information,
        [Parameter(Mandatory = $true)][string]$Method,
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string]$Category = 'Evidence Management',
        [string]$Sensitivity = 'Internal',
        [string[]]$ChecklistItems = @(),
        [string]$Remarks = '',
        [string]$Status = 'Success',
        [string]$Source = 'Local workstation'
    )
    $hash = ''
    if (Test-Path -LiteralPath $FilePath) { try { $hash = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash } catch { $hash = 'HASH-FAILED' } }
    $fileName = Split-Path $FilePath -Leaf
    $rel = $fileName
    if ($FilePath -like "$Script:RunDir*") { $rel = $FilePath.Substring($Script:RunDir.Length).TrimStart('\') }
    $row = [PSCustomObject][ordered]@{
        CollectionID         = $Id
        Category             = $Category
        Information          = $Information
        CollectionTimestamp  = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Source               = $Source
        CollectionMethod     = $Method
        EvidenceFilename     = $fileName
        EvidenceRelativePath = $rel
        SHA256               = $hash
        Sensitivity          = $Sensitivity
        ChecklistItems       = ($ChecklistItems -join '; ')
        Status               = $Status
        Remarks              = $Remarks
    }
    $Script:Manifest += $row
    if ($Script:Counters.ContainsKey($Status)) { $Script:Counters[$Status] = [int]$Script:Counters[$Status] + 1 }
    Write-Host ("[{0}] {1}  {2}" -f $Status.ToUpper().PadRight(12), $Id, $Information)
}

function Invoke-Capture {
    <# Runs one collection command, writes its output as an evidence file, computes its SHA256
       and adds the section-22 manifest row.

       Status meanings:
         Success       data captured, no error records
         Partial       data captured, but at least one error record occurred (e.g. a sub-command was denied)
         Empty         the command completed and returned nothing (for inventory filters "none found" is a valid result)
         AccessDenied  nothing usable captured because administrator rights are required
         Error         nothing usable captured for another reason (see the evidence file)

       Text captures render strings (and format objects) as-is. Csv captures export objects to a
       real CSV, or pass through CSV text that a command already emits. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string]$Information,
        [Parameter(Mandatory = $true)][string]$Method,
        [Parameter(Mandatory = $true)][scriptblock]$Script,
        [string]$Category = 'General',
        [string]$Sensitivity = 'Internal',
        [string[]]$ChecklistItems = @(),
        [string]$Remarks = '',
        [string]$Source = 'Local workstation',
        [ValidateSet('Text', 'Csv')][string]$Format = 'Text',
        [string]$ProducedFile = '',
        [switch]$NoAccessScan
    )

    $timestamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $slug = ($Information -replace '[^A-Za-z0-9]+', '_').Trim('_')
    if ($slug.Length -gt 55) { $slug = $slug.Substring(0, 55) }
    $base = Join-Path $Script:EvidenceDir ("{0}_{1}" -f $Id, $slug)
    $denyPattern = '(?i)access (is )?denied|administrator privilege is required|requires? (an )?(elevated|administrator)|elevated privileges|run as administrator|required privilege is not held by the client'
    $clmPattern = '(?i)constrained language|only core types are allowed in this language mode'

    $status = 'Success'
    $remarks = $Remarks
    $firstError = ''
    $errs = @()
    $dataWritten = $false
    $isProduced = [bool]$ProducedFile

    if ($isProduced) {
        # the command is expected to create the file itself (gpresult /h, secedit /export)
        $cmdOut = @()
        try { $cmdOut = @(& $Script 2>&1) } catch { $cmdOut = @($_.Exception.Message) }
        $errs = @($cmdOut | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
        if ($errs.Count -gt 0) { $firstError = [string]$errs[0].Exception.Message }
        $clean = @($cmdOut | ForEach-Object { ConvertTo-EvidenceLine $_ })
        if (Test-Path -LiteralPath $ProducedFile) {
            $filePath = $ProducedFile
            $dataWritten = $true
        }
        else {
            $status = 'Error'
            $filePath = $ProducedFile + '.failed.txt'
            $body = @('[COLLECTION ERROR] The command did not create its expected output file.', ('Expected file: ' + $ProducedFile), ('Method: ' + $Method), '', 'Command output:')
            if ($clean.Count -gt 0) { $body += $clean } else { $body += '(no output)' }
            if (-not $Script:IsAdmin) { $body += ''; $body += 'NOTE: the session is not elevated and this command normally requires administrator rights.' }
            Set-Content -LiteralPath $filePath -Value $body -Encoding UTF8
        }
    }
    else {
        $filePath = "$base.txt"
        try {
            $output = @(& $Script 2>&1)
            $errs = @($output | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
            if ($errs.Count -gt 0) { $firstError = [string]$errs[0].Exception.Message }
            $clean = @($output | ForEach-Object { ConvertTo-EvidenceLine $_ })
            $dataItems = @($output | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] })
            $hasData = ($dataItems.Count -gt 0)
            $rows = @($dataItems | Where-Object { $_ -isnot [string] })
            if ($hasData -and $Format -eq 'Csv' -and $rows.Count -gt 0) {
                $filePath = "$base.csv"
                $rows | Export-Csv -Path $filePath -NoTypeInformation -Encoding UTF8
                $dataWritten = $true
            }
            elseif ($hasData -and $Format -eq 'Csv') {
                # the command already emits CSV text (e.g. schtasks /fo csv)
                $filePath = "$base.csv"
                Set-Content -LiteralPath $filePath -Value $clean -Encoding UTF8
                $dataWritten = $true
            }
            else {
                Set-Content -LiteralPath $filePath -Value ($clean | Out-String -Width 500) -Encoding UTF8
                $dataWritten = $hasData
            }
        }
        catch {
            $status = 'Error'
            $dataWritten = $false
            Set-Content -LiteralPath $filePath -Value @('[COLLECTION ERROR]', ('Method: ' + $Method), ('ErrorId: ' + $_.FullyQualifiedErrorId), $_.Exception.Message) -Encoding UTF8
        }
    }

    if ($status -eq 'Success') {
        if (-not $dataWritten -and $errs.Count -gt 0) { $status = 'Error' }
        elseif (-not $dataWritten) {
            $status = 'Empty'
            $remarks = Join-Remark $remarks 'Command completed but returned no objects. For inventory or keyword-filter captures this normally means "none found".'
            Set-Content -LiteralPath $filePath -Value @('[NO DATA RETURNED]', ('Method: ' + $Method), '', 'The collection command completed without returning any objects.', 'For inventory or keyword-filter captures this normally means "none found".') -Encoding UTF8
        }
        elseif ($errs.Count -gt 0) { $status = 'Partial' }
    }
    if ($errs.Count -gt 0) { $remarks = Join-Remark $remarks ('{0} error record(s); first: {1}' -f $errs.Count, $firstError) }

    if (Test-Path -LiteralPath $filePath) {
        $content = [string](Get-Content -LiteralPath $filePath -Raw -ErrorAction SilentlyContinue)
        if ($content -match $clmPattern) { $remarks = Join-Remark $remarks 'Blocked by PowerShell Constrained Language Mode on this host (finding for checklist 11.25).' }
        # elevation heuristic: a failed capture whose own output reports a permission denial is an
        # AccessDenied item; a capture that merely contains one is Partial (rerun elevated)
        if (-not $NoAccessScan -and $content -match $denyPattern) {
            if ($status -eq 'Success') { $status = 'Partial' }
            if ($status -in @('Partial', 'Empty')) { $remarks = Join-Remark $remarks 'Part of this capture was denied in this session; rerun elevated (if authorized) for full coverage.' }
            elseif ($status -eq 'Error') { $status = 'AccessDenied'; $remarks = Join-Remark $remarks 'Requires an elevated session; rerun elevated if authorized.' }
        }
    }
    if ($isProduced -and -not $dataWritten -and $status -eq 'Error' -and -not $Script:IsAdmin) {
        $status = 'AccessDenied'
        $remarks = Join-Remark $remarks 'Produced-file command failed unelevated; rerun elevated if authorized.'
    }

    $hash = ''
    if (Test-Path -LiteralPath $filePath) { try { $hash = (Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash } catch { $hash = 'HASH-FAILED' } }
    $fileName = Split-Path $filePath -Leaf
    $rel = if ($filePath -like "$Script:EvidenceDir*") { 'evidence\' + $fileName } else { $fileName }

    $row = [PSCustomObject][ordered]@{
        CollectionID         = $Id
        Category             = $Category
        Information          = $Information
        CollectionTimestamp  = $timestamp
        Source               = $Source
        CollectionMethod     = $Method
        EvidenceFilename     = $fileName
        EvidenceRelativePath = $rel
        SHA256               = $hash
        Sensitivity          = $Sensitivity
        ChecklistItems       = ($ChecklistItems -join '; ')
        Status               = $status
        Remarks              = $remarks
    }
    $Script:Manifest += $row
    if ($Script:Counters.ContainsKey($status)) { $Script:Counters[$status] = [int]$Script:Counters[$status] + 1 }
    Write-Host ("[{0}] {1}  {2}" -f $status.ToUpper().PadRight(12), $Id, $Information)
}

function Search-GpReport {
    # searches the 06.A gpresult super-verbose report (and the legacy HTML report, when the OS produced one)
    param([string]$Pattern)
    $hits = @()
    $files = @(
        (Join-Path $Script:EvidenceDir '06.A_gpresult_super_verbose_report_z.txt'),
        (Join-Path $Script:EvidenceDir '06.A_gpresult_report.html')
    )
    foreach ($f in $files) {
        if (Test-Path -LiteralPath $f) {
            try {
                $hits += @(Select-String -LiteralPath $f -Pattern $Pattern -AllMatches -ErrorAction SilentlyContinue |
                    ForEach-Object { ([string]$_.Line).Trim() } | Where-Object { $_ } | Select-Object -First 12)
            } catch { }
        }
    }
    return $hits
}

function Export-EventLogBounded {
    <# Exports one event channel to .evtx for the approved window.
         Success / AccessDenied / NotPresent (channel not registered) / Empty (channel disabled) / Error
       NOTE: unelevated sessions cannot read channel metadata for protected channels (Get-WinEvent
       -ListLog returns nothing) and wevtutil reports "Access is denied" even for channels that may
       not exist, so AccessDenied items are confirmed on the elevated rerun. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$LogName,
        [Parameter(Mandatory = $true)][string]$Id,
        [string[]]$ChecklistItems = @(),
        [string]$Sensitivity = 'Internal'
    )
    $safe = ($LogName -replace '[^A-Za-z0-9]+', '_').Trim('_')
    $dest = Join-Path $Script:EvidenceDir ("{0}_{1}_{2}d.evtx" -f $Id, $safe, $Script:EventLogDays)
    $info = ("Export of event log '{0}' (last {1} day(s), .evtx)" -f $LogName, $Script:EventLogDays)
    $query = ('*[System[TimeCreated[timediff(@SystemTime) <= {0}]]]' -f ([int]($Script:EventLogDays * 86400000)))
    $method = ('wevtutil epl <channel> /q:"{0}"' -f $query)

    $raw = @(& $Script:ExePath['wevtutil.exe'] epl "$LogName" "$dest" "/q:$query" 2>&1)
    $lines = @($raw | ForEach-Object { ConvertTo-EvidenceLine $_ } | Where-Object { $_ -and ([string]$_).Trim() })
    $errText = ($lines -join ' ')
    $exported = (Test-Path -LiteralPath $dest) -and ((Get-Item -LiteralPath $dest).Length -gt 0)
    $log = Get-WinEvent -ListLog $LogName -ErrorAction SilentlyContinue   # advisory only (null unelevated for protected channels)

    if ($exported) {
        $remarks = ''
        if ($log -and -not $log.IsEnabled) { $remarks = 'Channel is disabled; the export contains only records written before it was disabled.' }
        Add-ManifestRow -Id $Id -Information $info -Method $method -FilePath $dest -Status 'Success' -Sensitivity $Sensitivity -ChecklistItems $ChecklistItems -Category 'Event Logs & Audit' -Remarks $remarks
        return
    }

    # nothing exported: remove a possible zero-byte artifact, then classify
    if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue }
    if ($errText -match '(?i)channel could not be found') { $status = 'NotPresent'; $remarks = 'Channel is not registered on this system.' }
    elseif ($errText -match '(?i)access (is )?denied') { $status = 'AccessDenied'; $remarks = 'Requires an elevated session to export this channel; presence is confirmed on the elevated rerun.' }
    elseif ($log -and -not $log.IsEnabled) { $status = 'Empty'; $remarks = 'Channel exists but is disabled; no records to export.' }
    else { $status = 'Error'; $remarks = 'Export failed; see the evidence file.' }
    $txt = Join-Path $Script:EvidenceDir ("{0}_{1}_{2}.txt" -f $Id, $safe, $status.ToLowerInvariant())
    $body = @(("Export of event log '{0}' did not produce a file." -f $LogName), ('Status: ' + $status), ('Method: ' + $method), '', 'Command output:')
    if ($lines.Count -gt 0) { $body += $lines } else { $body += '(no output)' }
    Set-Content -LiteralPath $txt -Value $body -Encoding UTF8
    Add-ManifestRow -Id $Id -Information $info -Method $method -FilePath $txt -Status $status -Sensitivity $Sensitivity -ChecklistItems $ChecklistItems -Category 'Event Logs & Audit' -Remarks $remarks
}

# ======================================================== checklist ledger ====

$Script:Checklist = [ordered]@{
    '01' = @{ Title = 'System & Hardware Information'; Items = @(
        '01.01|Computer hostname','01.02|Computer manufacturer and model','01.03|Serial number / asset ID',
        '01.04|BIOS/UEFI version','01.05|BIOS release date','01.06|Processor details',
        '01.07|Number of CPU cores and threads','01.08|Installed RAM','01.09|Disk information',
        '01.10|Disk partitions and volumes','01.11|Disk encryption status (BitLocker)','01.12|Operating system name',
        '01.13|Windows edition','01.14|Windows version','01.15|OS build number','01.16|Installation date',
        '01.17|System architecture (x64/x86)','01.18|System uptime','01.19|Current date and time','01.20|Time zone',
        '01.21|Windows activation status'
    ) }
    '02' = @{ Title = 'Domain & Active Directory Information'; Items = @(
        '02.01|Domain name','02.02|Domain NetBIOS name','02.03|Computer domain membership status',
        '02.04|Computer distinguished name (DN)','02.05|Computer''s domain OU','02.06|Domain controller hostname',
        '02.07|Domain controller IP address','02.08|Domain controller FQDN','02.09|Domain functional level (if accessible)',
        '02.10|Forest name','02.11|Forest functional level (if accessible)','02.12|Current domain user',
        '02.13|Current user UPN','02.14|Current user''s domain SID','02.15|Computer account name',
        '02.16|Computer account SID','02.17|Domain trust relationships (authorized visibility)',
        '02.18|Available domain controllers','02.19|Global Catalog servers','02.20|LDAP and LDAPS availability',
        '02.21|Kerberos configuration','02.22|Domain authentication configuration','02.23|Domain password policy',
        '02.24|Fine-Grained Password Policies (FGPP)','02.25|Account lockout policy',
        '02.26|Password complexity requirements','02.27|Password expiration policy'
    ) }
    '03' = @{ Title = 'Current User & Account Information'; Items = @(
        '03.01|Username','03.02|Display name','03.03|User domain','03.04|User SID','03.05|User UPN',
        '03.06|User account status','03.07|Account expiration information','03.08|Password last-set timestamp (if available)',
        '03.09|Last logon information','03.10|User group memberships','03.11|Nested group memberships',
        '03.12|Local group memberships','03.13|Administrative privileges','03.14|User privilege assignments',
        '03.15|User profile directory','03.16|User account control settings','03.17|Logon hours restrictions',
        '03.18|Account delegation settings (if accessible)'
    ) }
    '04' = @{ Title = 'Network Configuration'; Items = @(
        '04.01|All network adapters','04.02|Adapter descriptions','04.03|MAC addresses','04.04|IPv4 addresses',
        '04.05|IPv6 addresses','04.06|Subnet masks','04.07|Default gateways','04.08|DNS server addresses',
        '04.09|DHCP configuration','04.10|DHCP server address','04.11|DNS suffix','04.12|Connection-specific DNS suffix',
        '04.13|Routing table','04.14|ARP cache','04.15|Active network connections','04.16|Listening ports',
        '04.17|Proxy configuration','04.18|VPN configuration metadata','04.19|Wi-Fi adapter information',
        '04.20|Connected Wi-Fi SSID','04.21|Network profile (Public/Private/Domain)','04.22|Windows Firewall profiles',
        '04.23|Network interface metrics','04.24|Network segmentation information visible to the workstation'
    ) }
    '05' = @{ Title = 'DNS & Domain Infrastructure'; Items = @(
        '05.01|Configured DNS servers','05.02|Domain DNS suffix','05.03|Domain controller DNS records',
        '05.04|SRV records','05.05|LDAP service records','05.06|Kerberos service records','05.07|Global Catalog records',
        '05.08|DNS resolution configuration','05.09|DNS search suffixes','05.10|Available domain namespaces',
        '05.11|DNS forwarding information, if authorized and accessible'
    ) }
    '06' = @{ Title = 'Group Policy Information'; Items = @(
        '06.01|Applied Group Policies','06.02|GPO names','06.03|GPO GUIDs','06.04|GPO application order',
        '06.05|Computer configuration policies','06.06|User configuration policies','06.07|Security policies',
        '06.08|Windows Defender policies','06.09|Windows Firewall policies','06.10|Password policies',
        '06.11|Account lockout policies','06.12|Audit policies','06.13|User Rights Assignment',
        '06.14|Restricted Groups configuration','06.15|Local Administrators configuration',
        '06.16|Software restriction policies','06.17|AppLocker policies',
        '06.18|Windows Defender Application Control policies','06.19|PowerShell execution policies',
        '06.20|Windows Update policies','06.21|Credential Guard policies','06.22|LAPS configuration indicators',
        '06.23|Drive mapping policies','06.24|Logon scripts','06.25|Startup scripts','06.26|Folder redirection policies'
    ) }
    '07' = @{ Title = 'Local Users & Groups'; Items = @(
        '07.01|Local user accounts','07.02|Local group accounts','07.03|Local Administrators group members',
        '07.04|Remote Desktop Users group members','07.05|Remote Management Users group members',
        '07.06|Backup Operators membership','07.07|Account status','07.08|Guest account status',
        '07.09|Default administrator account status','07.10|Local account password policy',
        '07.11|Local account security configuration'
    ) }
    '08' = @{ Title = 'Running Processes & Services'; Items = @(
        '08.01|Running processes','08.02|Process names','08.03|Process IDs','08.04|Process executable paths',
        '08.05|Process owners','08.06|Process privilege levels','08.07|Windows services','08.08|Service names',
        '08.09|Service descriptions','08.10|Service executable paths','08.11|Service startup types',
        '08.12|Service running status','08.13|Service account identities','08.14|Service dependencies',
        '08.15|Third-party background services','08.16|Security software processes','08.17|Endpoint monitoring agents'
    ) }
    '09' = @{ Title = 'Scheduled Tasks & Startup Mechanisms'; Items = @(
        '09.01|Scheduled task names','09.02|Task descriptions','09.03|Task execution triggers','09.04|Task execution paths',
        '09.05|Task execution identities','09.06|Task privileges','09.07|Task last-run timestamps',
        '09.08|Task next-run timestamps','09.09|Startup applications','09.10|Startup folders',
        '09.11|Startup registry configuration','09.12|Approved logon scripts','09.13|Approved startup scripts'
    ) }
    '10' = @{ Title = 'Installed Software & Applications'; Items = @(
        '10.01|Installed applications','10.02|Application names','10.03|Application versions','10.04|Application publishers',
        '10.05|Installation directories','10.06|Installation dates','10.07|32-bit applications','10.08|64-bit applications',
        '10.09|Security tools','10.10|Antivirus software','10.11|EDR software','10.12|VPN clients',
        '10.13|Remote administration software','10.14|Remote desktop applications','10.15|Browsers and versions',
        '10.16|Java versions','10.17|Python versions','10.18|.NET versions','10.19|PowerShell versions',
        '10.20|Development tools','10.21|Database clients','10.22|SSH clients','10.23|Network diagnostic tools'
    ) }
    '11' = @{ Title = 'Endpoint Security Configuration'; Items = @(
        '11.01|Microsoft Defender status','11.02|Antivirus protection status','11.03|Real-time protection status',
        '11.04|Cloud-delivered protection status','11.05|Tamper Protection status','11.06|EDR status',
        '11.07|Attack Surface Reduction (ASR) rules','11.08|Controlled Folder Access status','11.09|Windows Firewall status',
        '11.10|Firewall inbound rules','11.11|Firewall outbound rules','11.12|Windows SmartScreen status',
        '11.13|Credential Guard status','11.14|Device Guard status','11.15|Secure Boot status','11.16|TPM status',
        '11.17|BitLocker status','11.18|Windows Hello configuration','11.19|LSA protection status',
        '11.20|LSASS protection configuration','11.21|Remote Credential Guard configuration',
        '11.22|AppLocker configuration','11.23|WDAC configuration','11.24|PowerShell logging configuration',
        '11.25|PowerShell Constrained Language Mode','11.26|Windows Defender exclusions',
        '11.27|Endpoint management agent information'
    ) }
    '12' = @{ Title = 'Authentication & Credential Security Configuration (metadata only)'; Items = @(
        '12.01|Kerberos authentication configuration','12.02|NTLM availability','12.03|NTLM restriction policies',
        '12.04|NTLM auditing configuration','12.05|Kerberos encryption type configuration',
        '12.06|Kerberos ticket lifetime policies','12.07|Credential Guard status',
        '12.08|Cached interactive logon configuration','12.09|Windows authentication providers',
        '12.10|Credential provider configuration','12.11|Windows Hello for Business configuration',
        '12.12|MFA configuration indicators','12.13|Smart card authentication configuration',
        '12.14|LDAP signing policy','12.15|LDAP channel binding policy','12.16|SMB signing configuration',
        '12.17|SMB encryption configuration','12.18|Remote Desktop authentication configuration',
        '12.19|Restricted Admin mode configuration'
    ) }
    '13' = @{ Title = 'SMB & File Sharing'; Items = @(
        '13.01|SMB client configuration','13.02|SMB server configuration','13.03|SMB protocol versions',
        '13.04|SMB signing status','13.05|SMB encryption status','13.06|Active SMB connections',
        '13.07|Mapped network drives','13.08|Network share mappings','13.09|Accessible shares',
        '13.10|Share permissions (authorized inspection)','13.11|NTFS permissions (authorized inspection)',
        '13.12|Offline Files configuration','13.13|DFS namespace mappings','13.14|Network file server names'
    ) }
    '14' = @{ Title = 'Remote Access & Management'; Items = @(
        '14.01|RDP configuration','14.02|RDP enabled/disabled status','14.03|RDP Network Level Authentication',
        '14.04|WinRM configuration','14.05|PowerShell Remoting configuration','14.06|SSH configuration',
        '14.07|Remote Assistance configuration','14.08|Remote management software',
        '14.09|VPN client configuration metadata','14.10|Remote access policies','14.11|Remote access firewall rules'
    ) }
    '15' = @{ Title = 'Certificates & PKI (metadata only - no private keys)'; Items = @(
        '15.01|Local machine certificate stores','15.02|Current user certificate stores','15.03|Certificate authorities',
        '15.04|Trusted root certificates','15.05|Intermediate certificates','15.06|Personal certificates',
        '15.07|Certificate expiration dates','15.08|Certificate purposes / EKUs',
        '15.09|Certificate templates referenced by the endpoint','15.10|Smart card certificates',
        '15.11|Client authentication certificates','15.12|Auto-enrollment configuration',
        '15.13|Certificate revocation configuration','15.14|Enterprise CA information visible to the workstation'
    ) }
    '16' = @{ Title = 'Windows Event Logs & Audit Configuration'; Items = @(
        '16.01|Security event log','16.02|System event log','16.03|Application event log',
        '16.04|PowerShell Operational log','16.05|Windows Defender Operational log','16.06|Group Policy Operational log',
        '16.07|Task Scheduler Operational log','16.08|Terminal Services logs','16.09|Windows Firewall logs',
        '16.10|DNS Client logs','16.11|WLAN AutoConfig logs','16.12|Device Guard logs','16.13|Code Integrity logs',
        '16.14|AppLocker logs','16.15|Sysmon logs, if installed','16.16|EDR telemetry availability',
        '16.17|Audit policy configuration','16.18|Log retention settings','16.19|Log size configuration',
        '16.20|Log forwarding configuration','16.21|Centralized SIEM integration information'
    ) }
    '17' = @{ Title = 'Browser & Internet Security (no history/cookies/passwords)'; Items = @(
        '17.01|Installed browser names','17.02|Browser versions','17.03|Browser security policies',
        '17.04|Browser extension inventory','17.05|Browser proxy settings','17.06|Certificate configuration',
        '17.07|Download restrictions','17.08|Browser update policies','17.09|Enterprise browser management policies',
        '17.10|Password manager deployment indicators','17.11|Browser isolation configuration'
    ) }
    '18' = @{ Title = 'Patch Management & Vulnerability Assessment'; Items = @(
        '18.01|Installed Windows updates','18.02|Latest cumulative update','18.03|Security patch level',
        '18.04|Missing security updates','18.05|Pending updates','18.06|Windows Update configuration',
        '18.07|Vulnerable installed applications','18.08|Unsupported software','18.09|End-of-life components',
        '18.10|Vulnerable drivers','18.11|Third-party software patch status',
        '18.12|Known CVEs affecting installed software','18.13|Windows security baseline compliance'
    ) }
    '19' = @{ Title = 'AD Enumeration - availability & authorized visibility'; Items = @(
        '19.01|Domain users','19.02|Domain groups','19.03|Nested group relationships','19.04|Domain computers',
        '19.05|Domain controllers','19.06|Organizational Units','19.07|Group Policy Objects','19.08|Domain trusts',
        '19.09|Forest trusts','19.10|Service accounts','19.11|Managed Service Accounts',
        '19.12|Group Managed Service Accounts','19.13|Privileged groups','19.14|Delegation configuration',
        '19.15|Kerberos service principal names (SPNs)','19.16|Domain password policies','19.17|Fine-Grained Password Policies',
        '19.18|Domain functional level','19.19|Forest functional level','19.20|LDAP configuration',
        '19.21|Domain replication configuration (authorized visibility)','19.22|AD CS infrastructure',
        '19.23|LAPS deployment','19.24|Windows Defender for Identity deployment indicators',
        '19.25|Microsoft Entra ID integration indicators','19.26|Hybrid identity configuration',
        '19.27|AD security monitoring configuration'
    ) }
    '20' = @{ Title = 'Privilege & Attack Surface Assessment (indicators only)'; Items = @(
        '20.01|Current user privileges','20.02|Local administrator privileges','20.03|Service account privileges',
        '20.04|Dangerous user rights assignments','20.05|Unquoted service path indicators',
        '20.06|Writable service directory indicators','20.07|Weak service permissions',
        '20.08|Insecure scheduled task permissions','20.09|Writable application directories',
        '20.10|Excessive local privileges','20.11|UAC configuration','20.12|AlwaysInstallElevated policy status',
        '20.13|DLL search-order configuration indicators','20.14|Insecure registry permissions',
        '20.15|Sensitive configuration file exposure','20.16|Insecure Windows service configurations',
        '20.17|Exposed administrative interfaces','20.18|Excessive remote access permissions',
        '20.19|Credential protection weaknesses'
    ) }
    '21' = @{ Title = 'Cloud & Hybrid Infrastructure'; Items = @(
        '21.01|Microsoft Entra ID join status','21.02|Hybrid join status','21.03|Entra Connect deployment indicators',
        '21.04|Intune enrollment status','21.05|Device management status','21.06|Conditional Access policy indicators',
        '21.07|Azure VPN configuration metadata','21.08|Cloud identity integration',
        '21.09|Microsoft Defender for Endpoint integration','21.10|Cloud authentication configuration',
        '21.11|Enterprise application integration indicators','21.12|Device compliance status'
    ) }
    '22' = @{ Title = 'Evidence & Collection Management (generated artifacts)'; Items = @(
        '22.01|Collection manifest (ID, category, info, timestamp, source, method, filename, SHA256, sensitivity, remarks)',
        '22.02|Checklist coverage report',
        '22.03|Collection summary & integrity (manifest hash, transcript)',
        '22.04|Collection boundary attestation'
    ) }
}

# ====================================================== section functions ====

function Invoke-Section01 {
    if (-not (Test-SectionEnabled '01')) { return }
    Write-Host ''
    Write-Host '=== SECTION 01: System & Hardware ==='

    Invoke-Capture -Id '01.A' -Category 'System' -Information 'System hardware/OS inventory (CIM)' `
        -Method 'Get-CimInstance: Win32_ComputerSystem/BIOS/OperatingSystem/Processor/PhysicalMemory' `
        -ChecklistItems @('01.01','01.02','01.03','01.04','01.05','01.06','01.07','01.08','01.12','01.13','01.14','01.15','01.16','01.17') `
        -Script {
        $c = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
        $b = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
        $o = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
        $out = @()
        $out += ('== ComputerSystem =='); $out += @($c | Format-List Hostname, Manufacturer, Model, NumberOfProcessors, NumberOfLogicalProcessors, TotalPhysicalMemory, Domain, PartOfDomain, PrimaryOwnerName | Out-String)
        $out += ('== BIOS =='); $out += @($b | Format-List Manufacturer, Name, SMBIOSBIOSVersion, ReleaseDate, SerialNumber, SMBIOSAssetTag, Version | Out-String)
        $out += ('== OperatingSystem =='); $out += @($o | Format-List Caption, Version, BuildNumber, OSArchitecture, InstallDate, LastBootUpTime, RegisteredUser, SerialNumber | Out-String)
        $out += ('== Processor(s) =='); $out += @(Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Format-List Name, Manufacturer, Caption, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed, ProcessorId, SocketDesignation | Out-String)
        $out += ('== Physical memory modules =='); $out += @(Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue | Format-List BankLabel, DeviceLocator, Capacity, Speed, Manufacturer, PartNumber | Out-String)
        $out
    }

    Invoke-Capture -Id '01.B' -Category 'System' -Information 'systeminfo output (OS build, uptime, hotfixes, network cards)' `
        -Method 'systeminfo.exe' -ChecklistItems @('01.01','01.12','01.13','01.14','01.15','01.16','01.17','01.18') `
        -Script { & $Script:ExePath['systeminfo.exe'] }

    Invoke-Capture -Id '01.C' -Category 'System' -Information 'Date/time, time zone and time sync' `
        -Method 'Get-Date / Get-TimeZone / tzutil / w32tm' -ChecklistItems @('01.19','01.20') `
        -Script {
        $out = @()
        $out += ('Local time (ISO)   : ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff K'))
        $out += ('UTC time (ISO)     : ' + ([DateTime]::UtcNow).ToString('yyyy-MM-dd HH:mm:ss.fff'))
        $out += ('Unix epoch         : ' + [int][double]([DateTime]::UtcNow - [DateTime]'1970-01-01').TotalSeconds)
        $out += ('Time zone          : ' + (Get-TimeZone | Out-String).Trim())
        try { $out += ('tzutil /g          : ' + (& $Script:ExePath['tzutil.exe'] /g 2>&1)) } catch { }
        try { $out += ('w32tm /query /status:'); $out += @(& $Script:ExePath['w32tm.exe'] /query /status 2>&1) } catch { }
        try { $out += ('w32tm /query /source: ' + (& $Script:ExePath['w32tm.exe'] /query /source 2>&1)) } catch { }
        $out
    }

    Invoke-Capture -Id '01.D' -Category 'System' -Information 'Disks, partitions and volumes' `
        -Method 'Win32_DiskDrive / Get-Partition / Get-Volume / Win32_LogicalDisk' `
        -ChecklistItems @('01.09','01.10') -Script {
        $out = @()
        $out += ('== Physical disks (Win32_DiskDrive) ==')
        $out += @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue | Format-List DeviceID, Model, Size, InterfaceType, MediaType, SerialNumber, Partitions | Out-String)
        try { $out += ('== Get-Disk =='); $out += @(Get-Disk -ErrorAction SilentlyContinue | Format-Table Number, FriendlyName, BusType, HealthStatus, OperationalStatus, PartitionStyle, Size -AutoSize | Out-String -Width 200) } catch { $out += ('(Get-Disk unavailable)') }
        try { $out += ('== Partitions =='); $out += @(Get-Partition -ErrorAction SilentlyContinue | Format-Table DiskNumber, PartitionNumber, DriveLetter, Size, Type, IsBoot, IsSystem -AutoSize | Out-String -Width 200) } catch { $out += ('(Get-Partition unavailable)') }
        $out += ('== Volumes (Get-Volume) ==')
        try { $out += @(Get-Volume -ErrorAction SilentlyContinue | Format-Table DriveLetter, FileSystemLabel, FileSystem, DriveType, HealthStatus, SizeRemaining, Size -AutoSize | Out-String -Width 200) } catch { }
        $out += ('== Logical disks (Win32_LogicalDisk) ==')
        $out += @(Get-CimInstance Win32_LogicalDisk -ErrorAction SilentlyContinue | Format-Table DeviceID, VolumeName, FileSystem, DriveType, @{n = 'SizeGB'; e = { if ($_.Size) { [math]::Round($_.Size / 1GB, 2) } } }, @{n = 'FreeGB'; e = { if ($_.FreeSpace) { [math]::Round($_.FreeSpace / 1GB, 2) } } } -AutoSize | Out-String -Width 200)
        $out
    }

    Invoke-Capture -Id '01.E' -Category 'System' -Information 'BitLocker disk encryption status' `
        -Method 'Get-BitLockerVolume / manage-bde -status (requires elevation)' `
        -ChecklistItems @('01.11') -Script {
        $out = @()
        try {
            $blv = Get-BitLockerVolume -ErrorAction Stop
            $out += @($blv | Format-List MountPoint, VolumeStatus, ProtectionStatus, LockStatus, EncryptionPercentage, VolumeType, KeyProtector | Out-String)
        } catch { $out += (('Get-BitLockerVolume failed: {0}' -f $_.Exception.Message)) }
        try { $out += ('== manage-bde -status =='); $out += @(& $Script:ExePath['manage-bde.exe'] -status 2>&1) } catch { }
        if ($out.Count -le 2 -and -not $Script:IsAdmin) { $out += ('NOTE: BitLocker status typically requires an elevated session; rerun elevated if authorized.') }
        $out
    }

    Invoke-Capture -Id '01.F' -Category 'System' -Information 'Windows activation status' `
        -Method 'SoftwareLicensingProduct CIM / slmgr /xpr' -ChecklistItems @('01.21') -Script {
        $out = @()
        try {
            $lic = Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL" -ErrorAction SilentlyContinue |
                Select-Object Description, LicenseStatus, LicenseStatusReason, ApplicationID
            $statusMap = @{ 0 = 'Unlicensed'; 1 = 'Licensed'; 2 = 'OOB Grace'; 3 = 'OOT Grace'; 4 = 'Non-Genuine Grace'; 5 = 'Notification'; 6 = 'Extended Grace' }
            foreach ($l in $lic) {
                $out += (('{0}  ->  {1}' -f $l.Description, $statusMap[[int]$l.LicenseStatus]))
            }
            if ($lic.Count -eq 0) { $out += ('No activated license objects found via SoftwareLicensingProduct.') }
        } catch { $out += ('SoftwareLicensingProduct failed: ' + $_.Exception.Message) }
        try { $out += (''); $out += ('== slmgr /xpr =='); $out += @(& $Script:ExePath['cscript.exe'] //nologo "$env:windir\System32\slmgr.vbs" /xpr 2>&1) } catch { }
        $out
    }
}

function Invoke-Section02 {
    if (-not (Test-SectionEnabled '02')) { return }
    Write-Host ''
    Write-Host '=== SECTION 02: Domain & AD ==='

    Invoke-Capture -Id '02.A' -Category 'Domain & AD' -Information 'Domain, forest, DCs, GCs, sites and trusts (.NET ADSI + nltest)' `
        -Method 'System.DirectoryServices.ActiveDirectory / nltest' `
        -ChecklistItems @('02.01','02.02','02.03','02.09','02.10','02.11','02.17','02.18','02.19','19.05','19.08','19.09','19.18','19.19') `
        -Script { Get-DomainForestInfo }

    Invoke-Capture -Id '02.B' -Category 'Domain & AD' -Information 'Domain controller discovery (nltest dsgetdc/dclist + DNS resolve)' `
        -Method 'nltest /dsgetdc, /dclist / Resolve-DnsName' -ChecklistItems @('02.06','02.07','02.08','02.18') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - DC discovery skipped' }
        $out = @()
        $out += ('== nltest /dsgetdc:{0} ==' -f $Script:DomainFqdn)
        try { $out += (Get-NativeText { & $Script:ExePath['nltest.exe'] ('/dsgetdc:' + $Script:DomainFqdn) }) } catch { }
        $out += ''
        $out += ('== nltest /dclist:{0} ==' -f $Script:DomainFqdn)
        try { $out += (Get-NativeText { & $Script:ExePath['nltest.exe'] ('/dclist:' + $Script:DomainFqdn) }) } catch { }
        $out += ''
        $out += '== DNS A records for the domain name (DC candidates) =='
        try {
            $out += ((Resolve-DnsName $Script:DomainFqdn -Type A -ErrorAction SilentlyContinue | Format-Table Name, Type, TTL, IPAddress -AutoSize | Out-String -Width 200).TrimEnd())
        } catch { $out += ('DNS resolve failed: ' + $_.Exception.Message) }
        $out
    }

    Invoke-Capture -Id '02.C' -Category 'Domain & AD' -Information 'Computer DN, OU, account name and SID' `
        -Method 'NTAccount translate + LDAP self query' -ChecklistItems @('02.03','02.04','02.05','02.15','02.16') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - computer account lookup skipped' }
        $out = @()
        $out += 'IsDomainJoined  : True'
        $out += ('Domain (FQDN)   : ' + $Script:DomainFqdn)
        $compAccount = "$env:USERDOMAIN\$env:COMPUTERNAME" + '$'
        try {
            $sid = ([Security.Principal.NTAccount]$compAccount).Translate([Security.Principal.SecurityIdentifier]).Value
            $out += ('Computer account : ' + $compAccount)
            $out += ('Computer SID     : ' + $sid)
        } catch { $out += ('Computer SID translation failed: ' + $_.Exception.Message) }
        $out += ''
        $out += '== LDAP computer object (self) =='
        $rows = Invoke-LdapFind -Filter ('(&(objectClass=computer)(sAMAccountName={0}$))' -f $env:COMPUTERNAME) `
            -Properties @('sAMAccountName', 'distinguishedName', 'operatingSystem', 'operatingSystemVersion', 'userAccountControl', 'memberOf', 'lastLogonTimestamp', 'whenCreated', 'msDS-SupportedEncryptionTypes', 'description')
        foreach ($r in $rows) {
            if (Test-LdapRowError $r) { $out += ('LDAP error: ' + $r.LDAP_ERROR); continue }
            $out += ('sAMAccountName             : ' + $r.sAMAccountName)
            $out += ('distinguishedName          : ' + $r.distinguishedName)
            $ou = ''
            if ($r.distinguishedName) { $parts = @(([string]$r.distinguishedName) -split ','); if ($parts.Count -gt 1) { $ou = ($parts | Select-Object -Skip 1) -join ',' } }
            $out += ('OU (parent of DN)          : ' + $ou)
            $out += ('operatingSystem            : ' + $r.operatingSystem + ' ' + $r.operatingSystemVersion)
            $uac = 0; try { $uac = [int]$r.userAccountControl } catch { }
            $out += ('userAccountControl         : ' + (Convert-UacToString $uac))
            $out += ('memberOf                    : ' + $r.memberOf)
            $out += ('lastLogonTimestamp         : ' + (Convert-FileTime $r.lastLogonTimestamp))
            $out += ('whenCreated                : ' + $r.whenCreated)
            $out += ('msDS-SupportedEncryptionTypes : ' + $r.'msDS-SupportedEncryptionTypes' + '  (bitmask: 1=DES-CBC-CRC, 2=DES-CBC-MD5, 4=RC4-HMAC, 8=AES128-CTS-HMAC-SHA1-96, 16=AES256-CTS-HMAC-SHA1-96)')
            $out += ('description                : ' + $r.description)
        }
        $out
    }

    Invoke-Capture -Id '02.D' -Category 'Domain & AD' -Information 'TCP port availability against the domain controller (LDAP/LDAPS/Kerberos/GC/SMB/WinRM)' `
        -Method 'TcpClient probes (389,636,88,464,445,135,3268,3269,53,5985,5986)' `
        -ChecklistItems @('02.20','02.21','02.22','20.17') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - port availability skipped' }
        $dcName = Get-FirstDomainControllerName
        if (-not $dcName) { $dcName = $Script:DomainFqdn }
        $targets = @()
        try {
            $targets = @(Resolve-DnsName $dcName -Type A -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress } | ForEach-Object { [string]$_.IPAddress } | Select-Object -Unique)
        } catch { }
        if ($targets.Count -eq 0) { $targets = @($dcName) }
        $out = @()
        $out += ('DC name   : ' + $dcName)
        $out += ('DC IPs    : ' + ($targets -join ', '))
        $ports = @(389, 636, 88, 464, 445, 135, 3268, 3269, 53, 5985, 5986)
        foreach ($t in $targets) {
            $out += ''
            $out += ('Ports against {0}:' -f $t)
            foreach ($p in $ports) { $out += ('  {0,5} : {1}' -f $p, (Test-TcpPort -ComputerName $t -Port $p)) }
        }
        $out
    }

    Invoke-Capture -Id '02.E' -Category 'Domain & AD' -Information 'Domain password / lockout policy (net accounts + LDAP domain object)' `
        -Method 'net accounts /domain + LDAP (objectClass=domainDNS)' `
        -ChecklistItems @('02.23','02.25','02.26','02.27','19.16') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - domain policy skipped' }
        $out = @()
        $out += '== net accounts /domain =='
        try { $out += (Get-NativeText { & $Script:ExePath['net.exe'] accounts /domain }) } catch { }
        $out += ''
        $out += '== LDAP domain object policy attributes =='
        $rows = Invoke-LdapFind -Filter '(objectClass=domainDNS)' `
            -Properties @('distinguishedName','maxPwdAge','minPwdAge','minPwdLength','pwdHistoryLength','pwdProperties','lockoutDuration','lockoutObservationWindow','lockoutThreshold')
        foreach ($r in $rows) {
            if (Test-LdapRowError $r) { $out += ('LDAP error: ' + $r.LDAP_ERROR); continue }
            $out += ('distinguishedName           : ' + $r.distinguishedName)
            $out += ('maxPwdAge (password age)    : ' + (Convert-AdDuration $r.maxPwdAge))
            $out += ('minPwdAge (minimum age)     : ' + (Convert-AdDuration $r.minPwdAge))
            $out += ('minPwdLength                : ' + $r.minPwdLength)
            $out += ('pwdHistoryLength            : ' + $r.pwdHistoryLength)
            $pp = 0; try { $pp = [int]$r.pwdProperties } catch { }
            $out += ('pwdProperties               : {0}  (bit0 complexity-required = {1})' -f $r.pwdProperties, ($pp -band 0x1))
            $out += ('lockoutDuration             : ' + (Convert-AdDuration $r.lockoutDuration))
            $out += ('lockoutObservationWindow    : ' + (Convert-AdDuration $r.lockoutObservationWindow))
            $out += ('lockoutThreshold            : ' + $r.lockoutThreshold)
        }
        $out
    }

    Invoke-Capture -Id '02.F' -Category 'Domain & AD' -Information 'Kerberos configuration (domain policy + local registry)' `
        -Method 'LDAP domain attrs + HKLM Kerberos registry' -ChecklistItems @('02.21','02.22','12.01','12.05','12.06') -Script {
        $out = @()
        if ($Script:IsDomainJoined) {
            $out += '== LDAP Kerberos policy attributes (domain object) =='
            $rows = Invoke-LdapFind -Filter '(objectClass=domainDNS)' `
                -Properties @('distinguishedName','maxTicketAge','maxRenewAge','maxServiceTicketAge','maxClockSkew')
            foreach ($r in $rows) {
                if (Test-LdapRowError $r) { $out += ('LDAP error: ' + $r.LDAP_ERROR); continue }
                $out += ('distinguishedName        : ' + $r.distinguishedName)
                $out += ('maxTicketAge (hours)     : ' + $r.maxTicketAge + '   (user TGT lifetime)')
                $out += ('maxServiceTicketAge (min): ' + $r.maxServiceTicketAge + '   (service ticket lifetime)')
                $out += ('maxRenewAge (days)       : ' + $r.maxRenewAge)
                $out += ('maxClockSkew (mins)      : ' + $r.maxClockSkew)
            }
        } else { $out += '[NOT DOMAIN JOINED] - Kerberos domain policy skipped' }
        $out += ''
        $out += '== Local Kerberos registry parameters =='
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters'
        $out += ''
        $out += '== Local Kerberos policy (supported encryption types etc.) =='
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters'
        $out
    }

    Invoke-Capture -Id '02.G' -Category 'Domain & AD' -Information 'Fine-Grained Password Policies (Password Settings Container)' `
        -Method 'LDAP (objectClass=msDS-PasswordSettings)' -ChecklistItems @('02.24','19.17') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - FGPP skipped' }
        $out = @()
        $nc = Get-DefaultNamingContext
        if (-not $nc) { return 'Could not determine defaultNamingContext (see 02.H rootDSE evidence)' }
        $base = 'CN=Password Settings Container,CN=System,' + $nc
        $rows = Invoke-LdapFind -SearchBase $base -Filter '(objectClass=msDS-PasswordSettings)' `
            -Properties @('cn','msDS-PasswordSettingsPrecedence','msDS-PSOAppliesTo','msDS-MinimumPasswordLength','msDS-PasswordComplexityEnabled','msDS-PasswordHistoryLength','msDS-MaximumPasswordAge','msDS-MinimumPasswordAge','msDS-LockoutThreshold','msDS-LockoutObservationWindow','msDS-LockoutDuration')
        if (@($rows).Count -eq 0) { $out += '(no Fine-Grained Password Settings objects returned / not visible)' }
        foreach ($r in $rows) {
            if (Test-LdapRowError $r) { $out += ('LDAP error: ' + $r.LDAP_ERROR); continue }
            $out += ('PSO                        : ' + $r.cn + '   (precedence ' + $r.'msDS-PasswordSettingsPrecedence' + ')')
            $out += ('  applies to                : ' + $r.'msDS-PSOAppliesTo')
            $out += ('  minimum password length   : ' + $r.'msDS-MinimumPasswordLength' + '   complexity: ' + $r.'msDS-PasswordComplexityEnabled' + '   history: ' + $r.'msDS-PasswordHistoryLength')
            $out += ('  maximum password age      : ' + (Convert-AdDuration $r.'msDS-MaximumPasswordAge'))
            $out += ('  minimum password age      : ' + (Convert-AdDuration $r.'msDS-MinimumPasswordAge'))
            $out += ('  lockout threshold/window/duration : ' + $r.'msDS-LockoutThreshold' + ' / ' + (Convert-AdDuration $r.'msDS-LockoutObservationWindow') + ' / ' + (Convert-AdDuration $r.'msDS-LockoutDuration'))
            $out += '---'
        }
        $out
    }

    Invoke-Capture -Id '02.H' -Category 'Domain & AD' -Information 'rootDSE attributes (functional levels, capabilities, contexts)' `
        -Method '[ADSI] LDAP://RootDSE' -ChecklistItems @('02.09','02.10','02.11','19.18','19.19','19.20') `
        -Script { Get-RootDse }

    Invoke-Capture -Id '02.I' -Category 'Domain & AD' -Information 'Domain NetBIOS names and namespaces (Partitions/crossRef objects) + workstation domain config' `
        -Method 'LDAP CN=Partitions (objectClass=crossRef) + net config workstation' `
        -ChecklistItems @('02.02','02.17','05.10','19.09') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - skipped' }
        $out = @()
        $out += '== net config workstation =='
        try { $out += (Get-NativeText { & $Script:ExePath['net.exe'] config workstation }) } catch { }
        $out += ''
        $cnf = Get-ConfigNamingContext
        if (-not $cnf) { $out += 'configurationNamingContext unavailable (see 02.H rootDSE evidence)'; return $out }
        $rows = Invoke-LdapFind -SearchBase ('CN=Partitions,' + $cnf) -Filter '(objectClass=crossRef)' `
            -Properties @('cn','nETBIOSName','dnsRoot','nCName','trustType','trustAttributes','msDS-TrustParent','enabled','systemFlags')
        $out += ('== crossRef objects (domains, application partitions, external trust namespaces): {0} ==' -f @($rows).Count)
        foreach ($r in $rows) {
            if (Test-LdapRowError $r) { $out += ('LDAP error: ' + $r.LDAP_ERROR); continue }
            $out += ''
            $out += ('  cn               : ' + $r.cn)
            $out += ('  nETBIOSName      : ' + $r.nETBIOSName)
            $out += ('  dnsRoot          : ' + $r.dnsRoot)
            $out += ('  nCName           : ' + $r.nCName)
            $ta = 0; try { $ta = [int]$r.trustAttributes } catch { }
            $flags = @()
            if ($ta -band 0x1) { $flags += 'NON_TRANSITIVE' }
            if ($ta -band 0x4) { $flags += 'QUARANTINED_DOMAIN' }
            if ($ta -band 0x8) { $flags += 'FOREST_TRANSITIVE' }
            if ($ta -band 0x10) { $flags += 'CROSS_ORGANIZATION' }
            if ($ta -band 0x20) { $flags += 'WITHIN_FOREST' }
            if ($ta -band 0x40) { $flags += 'TREAT_AS_EXTERNAL' }
            if ($ta -band 0x80) { $flags += 'USES_RC4_ENCRYPTION' }
            if ($ta -band 0x100) { $flags += 'USES_AES_ENCRYPTION' }
            $out += ('  trustType        : {0}  (1=downlevel/NT4, 2=uplevel/AD, 3=MIT Kerberos, 4=DCE)' -f $r.trustType)
            $out += ('  trustAttributes  : {0} [{1}]' -f $ta, ($flags -join ', '))
            $out += ('  msDS-TrustParent : ' + $r.'msDS-TrustParent')
        }
        $out
    }
}

function Invoke-Section03 {
    if (-not (Test-SectionEnabled '03')) { return }
    Write-Host ''
    Write-Host '=== SECTION 03: Current user ==='

    Invoke-Capture -Id '03.A' -Category 'User' -Information 'whoami /all (user, groups, privileges, logon)' `
        -Method 'whoami.exe /all' -ChecklistItems @('03.01','03.03','03.04','03.10','03.11','03.13','03.14','20.01','02.12','02.14') `
        -Script { Get-NativeText { & $Script:ExePath['whoami.exe'] /all } }

    Invoke-Capture -Id '03.B' -Category 'User' -Information 'whoami detailed outputs (UPN, FQDN, user, groups, claims)' `
        -Method 'whoami.exe /upn /fqdn /user /groups /claims' -ChecklistItems @('03.05','03.10','03.11','02.13') -Script {
        $out = @()
        foreach ($a in @('/upn', '/fqdn', '/user', '/groups', '/claims')) {
            $out += ('== whoami {0} ==' -f $a)
            try { $out += (Get-NativeText { & $Script:ExePath['whoami.exe'] $a }) } catch { }
            $out += ''
        }
        $out
    }

    Invoke-Capture -Id '03.C' -Category 'User' -Information 'Current user account attributes (LDAP self query)' `
        -Method 'LDAP self query' -ChecklistItems @('03.02','03.05','03.06','03.07','03.08','03.09','03.10','03.16','03.17','03.18','02.13','02.14') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - user LDAP self query skipped' }
        $out = @()
        $rows = Invoke-LdapFind -Filter ('(&(objectCategory=person)(sAMAccountName={0}))' -f $env:USERNAME) `
            -Properties @('distinguishedName','displayName','sAMAccountName','userPrincipalName','userAccountControl','accountExpires','pwdLastSet','lastLogonTimestamp','lastLogon','logonHours','msDS-AllowedToDelegateTo','adminCount','memberOf') `
            -BinaryProperties @('logonHours')
        foreach ($r in $rows) {
            if (Test-LdapRowError $r) { $out += ('LDAP error: ' + $r.LDAP_ERROR); continue }
            $out += ('distinguishedName      : ' + $r.distinguishedName)
            $out += ('displayName            : ' + $r.displayName)
            $out += ('sAMAccountName         : ' + $r.sAMAccountName)
            $out += ('userPrincipalName      : ' + $r.userPrincipalName)
            $uac = 0; try { $uac = [int]$r.userAccountControl } catch { }
            $out += ('userAccountControl     : ' + (Convert-UacToString $uac))
            $out += ('accountExpires         : ' + (Convert-FileTime $r.accountExpires))
            $out += ('pwdLastSet             : ' + (Convert-FileTime $r.pwdLastSet))
            $out += ('lastLogonTimestamp     : ' + (Convert-FileTime $r.lastLogonTimestamp) + '   (replicated; up to ~14 days stale)')
            $out += ('lastLogon (this DC)    : ' + (Convert-FileTime $r.lastLogon))
            $out += ('logonHours             : ' + (Convert-LogonHours $r.logonHours))
            $out += ('msDS-AllowedToDelegateTo (constrained delegation): ' + $r.'msDS-AllowedToDelegateTo')
            $out += ('adminCount             : ' + $r.adminCount + '   (1 = in a protected privileged group lineage)')
            $out += 'memberOf (direct)      :'
            foreach ($g in @(([string]$r.memberOf) -split '; ')) { if ($g) { $out += ('    ' + $g) } }
        }
        $out
    }

    Invoke-Capture -Id '03.D' -Category 'User' -Information 'Local group memberships of the current user' `
        -Method 'Get-LocalGroup + Get-LocalGroupMember' -ChecklistItems @('03.12') -Script {
        $out = @()
        $me = "$env:USERDOMAIN\$env:USERNAME"
        foreach ($g in (Get-LocalGroup -ErrorAction SilentlyContinue)) {
            try {
                $members = @(Get-LocalGroupMember -Group $g.Name -ErrorAction Stop)
                $mine = @($members | Where-Object { ([string]$_.Name) -like ('*' + $env:USERNAME) -or ([string]$_.Name) -eq $me })
                if ($mine.Count -gt 0) {
                    $out += ('Group: ' + $g.Name)
                    foreach ($m in $mine) { $out += ('  {0}  ({1})' -f $m.Name, $m.PrincipalSource) }
                }
            } catch { }
        }
        if ($out.Count -eq 0) { $out += '(no local group membership found for the current user, or enumeration unavailable)' }
        $out
    }

    Invoke-Capture -Id '03.E' -Category 'User' -Information 'User profile directory and profile objects' `
        -Method 'env vars + Win32_UserProfile' -ChecklistItems @('03.15') -Script {
        $out = @()
        $out += ('USERPROFILE : ' + $env:USERPROFILE)
        $out += ('HOMEDRIVE   : ' + $env:HOMEDRIVE)
        $out += ('HOMEPATH    : ' + $env:HOMEPATH)
        $out += ''
        $out += ((Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Format-Table LocalPath, Loaded, Default, RoamingConfigured, Status, Special -AutoSize | Out-String -Width 200).TrimEnd())
        $out
    }

    Invoke-Capture -Id '03.F' -Category 'User' -Information 'Domain group memberships incl. nesting (recursive memberOf walk)' `
        -Method 'LDAP recursive memberOf walk (current user)' -Format 'Csv' -Sensitivity 'Confidential' `
        -ChecklistItems @('03.10','03.11','19.03') `
        -Remarks 'Depth 1 = direct membership; higher depth = reached through nesting. Distribution groups are included although they never appear in a logon token.' `
        -Script { Get-NestedGroupMembership }
}

function Invoke-Section04 {
    if (-not (Test-SectionEnabled '04')) { return }
    Write-Host ''
    Write-Host '=== SECTION 04: Network ==='

    Invoke-Capture -Id '04.A' -Category 'Network' -Information 'Adapters, IP addressing, DNS servers, gateways (NetTCPIP)' `
        -Method 'Get-NetAdapter / Get-NetIPAddress / Get-NetIPConfiguration / Get-NetIPInterface' `
        -ChecklistItems @('04.01','04.02','04.03','04.04','04.05','04.06','04.07','04.08','04.09','04.11','04.12','04.23') -Script {
        $out = @()
        $out += ('== Get-NetAdapter ==')
        $out += @(Get-NetAdapter -ErrorAction SilentlyContinue | Format-Table Name, InterfaceDescription, ifIndex, Status, MacAddress, LinkSpeed -AutoSize | Out-String -Width 200)
        $out += ('== Get-NetIPAddress ==')
        $out += @(Get-NetIPAddress -ErrorAction SilentlyContinue | Format-Table InterfaceAlias, IPAddress, PrefixLength, AddressFamily, PrefixOrigin, SuffixOrigin, SkipAsSource -AutoSize | Out-String -Width 200)
        $out += ('== Get-NetIPConfiguration ==')
        $out += @(Get-NetIPConfiguration -ErrorAction SilentlyContinue | Format-List InterfaceAlias, InterfaceDescription, NetAdapter, IPv4Address, IPv6Address, IPv4DefaultGateway, IPv6DefaultGateway, DNSServer | Out-String)
        $out += ('== Get-NetIPInterface (metrics) ==')
        $out += @(Get-NetIPInterface -ErrorAction SilentlyContinue | Format-Table ifIndex, InterfaceAlias, AddressFamily, InterfaceMetric, Dhcp, ConnectionState -AutoSize | Out-String -Width 200)
        $out
    }

    Invoke-Capture -Id '04.B' -Category 'Network' -Information 'ipconfig /all (DHCP servers, DNS suffixes, adapters)' `
        -Method 'ipconfig.exe /all' -ChecklistItems @('04.01','04.02','04.03','04.04','04.05','04.06','04.07','04.08','04.09','04.10','04.11','04.12') `
        -Script { & $Script:ExePath['ipconfig.exe'] /all }

    Invoke-Capture -Id '04.C' -Category 'Network' -Information 'Routing table' `
        -Method 'route print / Get-NetRoute' -ChecklistItems @('04.13','04.24') -Script {
        $out = @()
        $out += ('== route print ==')
        try { $out += @(& $Script:ExePath['route.exe'] print 2>&1) } catch { }
        $out += ('')
        $out += ('== Get-NetRoute ==')
        $out += @(Get-NetRoute -ErrorAction SilentlyContinue | Format-Table DestinationPrefix, NextHop, RouteMetric, ifMetric, InterfaceAlias, Protocol -AutoSize | Out-String -Width 200)
        $out
    }

    Invoke-Capture -Id '04.D' -Category 'Network' -Information 'ARP cache / neighbor table' `
        -Method 'arp -a / Get-NetNeighbor' -ChecklistItems @('04.14') -Script {
        $out = @()
        $out += ('== arp -a ==')
        try { $out += @(& $Script:ExePath['arp.exe'] -a 2>&1) } catch { }
        $out += ('')
        $out += ('== Get-NetNeighbor ==')
        $out += @(Get-NetNeighbor -ErrorAction SilentlyContinue | Format-Table ifIndex, IPAddress, LinkLayerAddress, State, InterfaceAlias -AutoSize | Out-String -Width 200)
        $out
    }

    Invoke-Capture -Id '04.E' -Category 'Network' -Information 'Active network connections and listening ports' `
        -Method 'netstat -ano / Get-NetTCPConnection / Get-NetUDPEndpoint' -ChecklistItems @('04.15','04.16') -Script {
        $out = @()
        $out += ('== netstat -ano ==')
        try { $out += @(& $Script:ExePath['netstat.exe'] -ano 2>&1) } catch { }
        $out += ('')
        $out += ('== Get-NetTCPConnection (Listen) ==')
        $out += @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Format-Table LocalAddress, LocalPort, OwningProcess -AutoSize | Out-String -Width 200)
        $out += ('== Get-NetTCPConnection (Established) ==')
        $out += @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Format-Table LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess -AutoSize | Out-String -Width 200)
        $out += ('== Get-NetUDPEndpoint ==')
        $out += @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Format-Table LocalAddress, LocalPort, OwningProcess -AutoSize | Out-String -Width 200)
        $out
    }

    Invoke-Capture -Id '04.F' -Category 'Network' -Information 'Proxy configuration (WinHTTP + per-user Internet Settings)' `
        -Method 'netsh winhttp show proxy / registry Internet Settings' -ChecklistItems @('04.17','17.05') -Script {
        $out = @()
        $out += ('== netsh winhttp show proxy ==')
        try { $out += @(& $Script:ExePath['netsh.exe'] winhttp show proxy 2>&1) } catch { }
        $out += ('')
        $out += ('== HKCU Internet Settings ==')
        $out += Get-RegAllValues 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        $out += ('')
        $out += ('== HKLM Internet Settings ==')
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings'
        $out
    }

    Invoke-Capture -Id '04.G' -Category 'Network' -Information 'VPN configuration metadata' `
        -Method 'Get-VpnConnection / rasdial / rasphone.pbk presence' -ChecklistItems @('04.18','14.09','21.07') -Script {
        $out = @()
        try {
            $vpns = Get-VpnConnection -ErrorAction Stop -AllUserConnection
            $out += ('== Get-VpnConnection (all-user) ==')
            $out += @($vpns | Format-List Name, ServerAddress, TunnelType, SplitTunneling, EncryptionLevel, AuthenticationMethod, DialUpMethod, DnsSuffix | Out-String)
        } catch { $out += ('Get-VpnConnection (all-user) failed: ' + $_.Exception.Message) }
        try {
            $uvpns = Get-VpnConnection -ErrorAction Stop
            $out += ('== Get-VpnConnection (current user) ==')
            $out += @($uvpns | Format-List Name, ServerAddress, TunnelType, SplitTunneling, EncryptionLevel | Out-String)
        } catch { $out += ('Get-VpnConnection (user) failed: ' + $_.Exception.Message) }
        try { $out += ('== rasdial (active connections) =='); $out += @(& $Script:ExePath['rasdial.exe'] 2>&1) } catch { }
        $pbkUser = Join-Path $env:APPDATA 'Microsoft\Network\Connections\PBK\rasphone.pbk'
        $pbkAll = "$env:ProgramData\Microsoft\Network\Connections\PBK\rasphone.pbk"
        $out += ('User rasphone.pbk exists   : ' + (Test-Path $pbkUser))
        $out += ('All-user rasphone.pbk exists: ' + (Test-Path $pbkAll))
        $out
    }

    Invoke-Capture -Id '04.H' -Category 'Network' -Information 'Wi-Fi adapter, connected SSID and profile names (metadata only)' `
        -Method 'netsh wlan show interfaces/profiles/drivers' -ChecklistItems @('04.19','04.20') -Script {
        $out = @()
        try { $out += ('== netsh wlan show interfaces =='); $out += @(& $Script:ExePath['netsh.exe'] wlan show interfaces 2>&1) } catch { }
        $out += ('')
        try { $out += ('== netsh wlan show profiles =='); $out += @(& $Script:ExePath['netsh.exe'] wlan show profiles 2>&1) } catch { }
        $out += ('')
        try { $out += ('== netsh wlan show drivers =='); $out += @(& $Script:ExePath['netsh.exe'] wlan show drivers 2>&1) } catch { }
        $out += ('')
        $out += ('NOTE: only adapter/SSID/profile-name metadata is collected; no Wi-Fi keys or passwords.')
        $out
    }

    Invoke-Capture -Id '04.I' -Category 'Network' -Information 'Network connection profiles (Public/Private/Domain)' `
        -Method 'Get-NetConnectionProfile' -ChecklistItems @('04.21') -Script {
        Get-NetConnectionProfile -ErrorAction SilentlyContinue | Format-Table Name, InterfaceAlias, InterfaceIndex, NetworkCategory, IPv4Connectivity, IPv6Connectivity -AutoSize
    }

    Invoke-Capture -Id '04.J' -Category 'Network' -Information 'Windows Firewall profiles (status, defaults, logging config)' `
        -Method 'Get-NetFirewallProfile' -ChecklistItems @('04.22','11.09','16.09','06.09') -Script {
        Get-NetFirewallProfile -ErrorAction SilentlyContinue | Format-List Name, Enabled, DefaultInboundAction, DefaultOutboundAction, AllowLocalFirewallRules, AllowLocalIPsecRules, NotifyOnListen, AllowInboundRules, AllowOutboundRules, LogFileName, LogMaxSizeKilobytes, LogAllowed, LogBlocked, LogIgnored
    }
}

function Invoke-Section05 {
    if (-not (Test-SectionEnabled '05')) { return }
    Write-Host ''
    Write-Host '=== SECTION 05: DNS & domain infrastructure ==='

    Invoke-Capture -Id '05.A' -Category 'DNS' -Information 'DNS client configuration (servers, suffixes, NRPT)' `
        -Method 'Get-DnsClientServerAddress / Get-DnsClientGlobalSetting / Get-DnsClientNrptPolicy' `
        -ChecklistItems @('05.01','05.02','05.08','05.09') -Script {
        $out = @()
        $out += ('== Get-DnsClientServerAddress ==')
        $out += @(Get-DnsClientServerAddress -ErrorAction SilentlyContinue | Format-Table InterfaceAlias, InterfaceIndex, AddressFamily, ServerAddresses -AutoSize | Out-String -Width 200)
        $out += ('== Get-DnsClientGlobalSetting ==')
        $out += @(Get-DnsClientGlobalSetting -ErrorAction SilentlyContinue | Format-List SuffixSearchList, UseDevolution, DevolutionLevel | Out-String)
        $out += ('== Get-DnsClientNrptPolicy (split-DNS indicators) ==')
        try { $out += @(Get-DnsClientNrptPolicy -ErrorAction Stop | Format-List Namespace, NamespaceType, DnsServers | Out-String) } catch { $out += ('(no NRPT policy or cmdlet unavailable)') }
        $out
    }

    Invoke-Capture -Id '05.B' -Category 'DNS' -Information 'AD service records via DNS (SRV) and domain records' `
        -Method 'Resolve-DnsName -Type SRV' -ChecklistItems @('05.03','05.04','05.05','05.06','05.07','05.10') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - AD DNS records skipped' }
        $out = @()
        $queries = @(
            @{ n = 'Domain A records'; t = 'A'; q = $Script:DomainFqdn },
            @{ n = 'LDAP SRV (dc._msdcs)'; t = 'SRV'; q = "_ldap._tcp.dc._msdcs.$Script:DomainFqdn" },
            @{ n = 'LDAP SRV (domain)'; t = 'SRV'; q = "_ldap._tcp.$Script:DomainFqdn" },
            @{ n = 'Kerberos SRV'; t = 'SRV'; q = "_kerberos._tcp.$Script:DomainFqdn" },
            @{ n = 'Kerberos UDP (kpasswd) SRV'; t = 'SRV'; q = "_kpasswd._tcp.$Script:DomainFqdn" },
            @{ n = 'Global Catalog SRV'; t = 'SRV'; q = "_gc._tcp.$Script:DomainFqdn" },
            @{ n = 'PDC LDAP SRV'; t = 'SRV'; q = "_ldap._tcp.pdc._msdcs.$Script:DomainFqdn" },
            @{ n = 'Domain GUID LDAP SRV'; t = 'SRV'; q = "_ldap._tcp.$((Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).Domain.ToUpper())" }
        )
        foreach ($qd in $queries) {
            $out += (('== {0} :: {1} (type {2}) ==' -f $qd.n, $qd.q, $qd.t))
            try {
                $res = @(Resolve-DnsName -Name $qd.q -Type $qd.t -ErrorAction Stop)
                $out += @($res | Format-Table Name, Type, NameTarget, Priority, Weight, Port, TTL, IPAddress -AutoSize | Out-String -Width 250)
            } catch { $out += ('  query failed: ' + $_.Exception.Message) }
            $out += ('')
        }
        $out += ('NOTE: presence of these records also demonstrates available domain namespaces visible to the workstation.')
        $out
    }

    Invoke-Capture -Id '05.C' -Category 'DNS' -Information 'DNS forwarding information (requires DC-side DNS console access)' `
        -Method 'deferred - DC-side authorized review' -ChecklistItems @('05.11') -Script {
        $out = @()
        $out += ('DNS forwarder/conditional-forwarder configuration is server-side (DNS console on the DC).')
        $out += ('Not collectible from the workstation; deferred to the authorized DC-side review phase.')
        if ($Script:IsDomainJoined) {
            $out += ('Domain DNS servers currently used by this client:')
            $out += @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Format-Table InterfaceAlias, ServerAddresses -AutoSize | Out-String -Width 200)
        }
        $out
    }
}

function Invoke-Section06 {
    if (-not (Test-SectionEnabled '06')) { return }
    Write-Host ''
    Write-Host '=== SECTION 06: Group Policy ==='

    # gpresult /h (HTML report) was removed from recent Windows builds; /z (super-verbose) is the most
    # detailed output every build supports and carries the same applied-setting detail. The legacy HTML
    # report is additionally saved when the OS still provides it.
    Invoke-Capture -Id '06.A' -Category 'Group Policy' -Information 'gpresult super-verbose report (all applied GPO settings, /z)' `
        -Method 'gpresult /z (computer-side settings require elevation)' `
        -Sensitivity 'Confidential' -ChecklistItems @('06.01','06.02','06.03','06.04','06.05','06.06','06.07','06.13','06.14','06.15','06.24','06.25','06.26') `
        -Remarks 'Super-verbose RSoP output: every applied setting with GPO name, precedence order and WINING GPO column. User-scope settings only in non-elevated sessions; rerun elevated for computer scope.' `
        -Script {
        $out = @()
        $out += '== gpresult /z (user scope) =='
        try { $out += (Get-NativeText { & $Script:ExePath['gpresult.exe'] /z }) } catch { $out += ('gpresult /z failed: ' + $_.Exception.Message) }
        $out += ''
        $out += '== gpresult /z /scope computer (requires elevation) =='
        try { $out += (Get-NativeText { & $Script:ExePath['gpresult.exe'] /z /scope computer }) } catch { $out += ('gpresult /z /scope computer failed: ' + $_.Exception.Message) }
        $out
    }

    # legacy HTML report (bonus artifact on builds that still support gpresult /h)
    $htmlPath = Join-Path $Script:EvidenceDir '06.A_gpresult_report.html'
    $htmlOut = @()
    try { $htmlOut = @(& $Script:ExePath['gpresult.exe'] /h "$htmlPath" /f 2>&1) } catch { $htmlOut = @($_.Exception.Message) }
    if (Test-Path -LiteralPath $htmlPath) {
        Add-ManifestRow -Id '06.A2' -Information 'gpresult HTML report (legacy output, when supported by this Windows build)' `
            -Method 'gpresult /h' -FilePath $htmlPath -Sensitivity 'Confidential' -Category 'Group Policy' `
            -ChecklistItems @('06.05','06.06') -Remarks 'HTML rendering of the same RSoP data as 06.A.'
    }
    else {
        if (Test-Path -LiteralPath $htmlPath) { Remove-Item -LiteralPath $htmlPath -Force -ErrorAction SilentlyContinue }
        $msg = (@($htmlOut | ForEach-Object { ConvertTo-EvidenceLine $_ }) -join ' ')
        if ($msg -match '(?i)invalid (argument|option)') { $note = 'gpresult /h (HTML report) is not supported on this Windows build; the /z super-verbose report (06.A) carries the same information.' }
        elseif ($msg -match '(?i)access (is )?denied|permission|administrator') { $note = 'gpresult /h requires an elevated session on this host; rerun elevated if authorized.' }
        else { $note = 'gpresult /h produced no file on this host: ' + $msg }
        $skipPath = Join-Path $Script:EvidenceDir '06.A2_gpresult_html_report_not_available.txt'
        Set-Content -LiteralPath $skipPath -Value @('gpresult HTML report not produced.', $note) -Encoding UTF8
        Add-ManifestRow -Id '06.A2' -Information 'gpresult HTML report (legacy output, when supported by this Windows build)' `
            -Method 'gpresult /h' -FilePath $skipPath -Sensitivity 'Confidential' -Category 'Group Policy' `
            -ChecklistItems @('06.05','06.06') -Status $(if ($msg -match '(?i)invalid (argument|option)') { 'NotPresent' } else { 'AccessDenied' }) -Remarks $note
    }

    Invoke-Capture -Id '06.B' -Category 'Group Policy' -Information 'gpresult summary (text)' `
        -Method 'gpresult /r /scope user /scope computer' -ChecklistItems @('06.01','06.02','06.04','06.23') `
        -Script {
        $out = @()
        try { $out += ('== scope user =='); $out += @(& $Script:ExePath['gpresult.exe'] /r /scope user 2>&1) } catch { }
        try { $out += ('== scope computer =='); $out += @(& $Script:ExePath['gpresult.exe'] /r /scope computer 2>&1) } catch { }
        $out
    }

    $secInf = Join-Path $Script:EvidenceDir '06.C_secedit_export.inf'
    Invoke-Capture -Id '06.C' -Category 'Group Policy' -Information 'Local security policy export (secedit: user rights, restricted groups, policies)' `
        -Method 'secedit /export /cfg (requires elevation)' -ProducedFile $secInf -Sensitivity 'Confidential' `
        -ChecklistItems @('06.07','06.10','06.11','06.13','06.14','06.15','20.04') `
        -Remarks 'Contains user rights assignment and restricted groups; treat as Confidential.' `
        -Script {
        & $Script:ExePath['secedit.exe'] /export /cfg "$secInf"
        if (Test-Path $secInf) { "secedit export generated: $secInf" }
    }

    # unelevated-accessible view of the same policy areas: effective user rights of the current token,
    # GPO-applied security policy registry state, and the local Administrators membership the GPO enforces
    Invoke-Capture -Id '06.C2' -Category 'Group Policy' -Information 'User Rights Assignment / Restricted Groups - unelevated view (effective rights + policy registry)' `
        -Method 'whoami /priv + Group Policy security registry state + local group membership' `
        -Sensitivity 'Confidential' -ChecklistItems @('06.13','06.14','06.15','20.04') `
        -Remarks 'Unelevated companion to 06.C: effective rights of THIS token only (not the full machine-wide assignment table, which needs the elevated secedit export).' `
        -Script {
        $out = @()
        $out += '== Effective user rights in the current token (whoami /priv) =='
        try { $out += (Get-NativeText { & $Script:ExePath['whoami.exe'] /priv }) } catch { }
        $out += ''
        $out += '  Reference - dangerous assignments worth checking in the elevated secedit export (06.C):'
        $out += '    SeDebugPrivilege, SeTcbPrivilege, SeBackupPrivilege, SeRestorePrivilege, SeTakeOwnershipPrivilege, SeLoadDriverPrivilege,'
        $out += '    SeImpersonatePrivilege, SeAssignPrimaryTokenPrivilege, SeCreateTokenPrivilege, SeEnableDelegationPrivilege, SeRemoteInteractiveLogonRight, SeDenyNetworkLogonRight'
        $out += ''
        $out += '== Security policy state as applied by Group Policy (HKLM\SECURITY\Policy, readable subset) =='
        $out += Get-RegAllValues 'HKLM:\SECURITY\Policy'
        $out += ''
        $out += '== Group Policy security/options registry state (GPO-applied values) =='
        foreach ($k in @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization', 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System')) {
            $out += Get-RegAllValues $k
        }
        $out += ''
        $out += '== Restricted Groups effect - local Administrators membership (Get-LocalGroupMember) =='
        try {
            $admins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop)
            foreach ($a in $admins) { $out += ('  {0}  ({1}, {2})' -f $a.Name, $a.PrincipalSource, $a.ObjectClass) }
        } catch { $out += ('  (enumeration failed: ' + $_.Exception.Message + ')') }
        $out += ''
        $out += '== Restricted Groups effect - other privileged local groups =='
        foreach ($g in @('Remote Desktop Users', 'Remote Management Users', 'Backup Operators')) {
            try {
                $members = @(Get-LocalGroupMember -Group $g -ErrorAction Stop)
                $out += ('  {0}: {1}' -f $g, $(if ($members.Count -gt 0) { (@($members | ForEach-Object { $_.Name }) -join ', ') } else { '(empty)' }))
            } catch { $out += ('  {0}: (not present or not readable)' -f $g) }
        }
        $out
    }

    Invoke-Capture -Id '06.D' -Category 'Group Policy' -Information 'AppLocker effective policy (XML)' `
        -Method 'Get-AppLockerPolicy -Effective -Xml' -ChecklistItems @('06.17','11.22') -Script {
        try { Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop }
        catch { 'AppLocker effective policy unavailable: ' + $_.Exception.Message }
    }

    Invoke-Capture -Id '06.E' -Category 'Group Policy' -Information 'WDAC / Code Integrity policy state' `
        -Method 'Citool -lp / registry CI policy' -ChecklistItems @('06.18','11.23') -Script {
        $out = @()
        $citool = Get-Command Citool.exe -ErrorAction SilentlyContinue
        if ($citool) {
            try { $out += ('== Citool -lp =='); $out += @(& Citool.exe -lp 2>&1) } catch { $out += ('Citool failed: ' + $_.Exception.Message) }
        } else { $out += ('Citool.exe not present on this OS (WDAC state via registry below).') }
        $out += ('')
        $out += ('== HKLM CI policy registry ==')
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy'
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config'
        $out
    }

    Invoke-Capture -Id '06.F' -Category 'Group Policy' -Information 'PowerShell execution policy (effective per scope)' `
        -Method 'Get-ExecutionPolicy -List' -ChecklistItems @('06.19') -Script {
        Get-ExecutionPolicy -List | Format-Table Scope, ExecutionPolicy -AutoSize
    }

    Invoke-Capture -Id '06.G' -Category 'Group Policy' -Information 'Defender preference/policy (incl. exclusions)' `
        -Method 'Get-MpPreference' -ChecklistItems @('06.08','11.26') -Script {
        try { Get-MpPreference -ErrorAction Stop | Format-List ExclusionPath, ExclusionExtension, ExclusionProcess, ExclusionIpAddress, DisableRealtimeMonitoring, DisableBehaviorMonitoring, DisableIOAVProtection, EnableNetworkProtection, PUAProtection, MAPSReporting, SubmitSamplesConsent }
        catch { 'Get-MpPreference unavailable: ' + $_.Exception.Message }
    }

    Invoke-Capture -Id '06.M' -Category 'Group Policy' -Information 'Software restriction policies (Safer registry tree)' `
        -Method 'reg query Safer CodeIdentifiers' -ChecklistItems @('06.16') -Script {
        $out = @()
        foreach ($hive in @('HKLM\SOFTWARE\Policies\Microsoft\Windows\Safer', 'HKCU\SOFTWARE\Policies\Microsoft\Windows\Safer')) {
            $out += ('== reg query ' + $hive + ' /s ==')
            $out += @(& $Script:ExePath['reg.exe'] query $hive /s 2>&1)
            $out += ('')
        }
        $out
    }

    Invoke-Capture -Id '06.I' -Category 'Group Policy' -Information 'Windows Update policy registry tree' `
        -Method 'reg query WindowsUpdate policy keys' -ChecklistItems @('06.20','18.06') -Script {
        $out = @()
        foreach ($hive in @('HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU', 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update')) {
            $out += ('== reg query ' + $hive + ' /s ==')
            $out += @(& $Script:ExePath['reg.exe'] query $hive /s 2>&1)
            $out += ('')
        }
        $out
    }

    Invoke-Capture -Id '06.J' -Category 'Group Policy' -Information 'Credential Guard / VBS policy state (DeviceGuard CIM + Lsa registry)' `
        -Method 'Win32_DeviceGuard / Lsa registry' -ChecklistItems @('06.21','11.13','11.14','12.07') -Script {
        $out = @()
        try {
            $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
            $statusText = @{ 0 = 'Off'; 1 = 'Enabled (not running)'; 2 = 'Enabled and running' }
            foreach ($d in $dg) {
                $out += ('VirtualizationBasedSecurityStatus : ' + $d.VirtualizationBasedSecurityStatus + ' (' + $statusText[[int]$d.VirtualizationBasedSecurityStatus] + ')')
                $svcRunning = @()
                foreach ($s in @($d.SecurityServicesRunning)) {
                    if ($s -eq 1) { $svcRunning += '1=Credential Guard' }
                    elseif ($s -eq 2) { $svcRunning += '2=HVCI (Memory Integrity)' }
                    else { $svcRunning += ([string]$s) }
                }
                $out += ('SecurityServicesRunning            : ' + ($svcRunning -join ', '))
                $out += ('SecurityServicesConfigured         : ' + ((@($d.SecurityServicesConfigured) -join ', ')))
                $out += ('RequiredSecurityProperties         : ' + ((@($d.RequiredSecurityProperties) -join ', ')))
            }
        } catch { $out += ('Win32_DeviceGuard unavailable: ' + $_.Exception.Message) }
        $out += ('')
        $out += ('== Lsa registry (LsaCfgFlags etc.) ==')
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $out
    }

    Invoke-Capture -Id '06.K' -Category 'Group Policy' -Information 'LAPS configuration indicators (registry + GPO report scan)' `
        -Method 'registry + gpresult scan' -ChecklistItems @('06.22') -Script {
        $out = @()
        $out += ('== New LAPS (Windows LAPS) registry ==')
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS'
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config'
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS'
        $out += ('')
        $out += ('== Legacy AdmPwd (old LAPS) indicators ==')
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Microsoft\AdmPwd'
        $out += ('== Group Policy client-side extensions matching AdmPwd/LAPS (registered CSEs) ==')
        $cseFound = $false
        $gpeRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions'
        if (Test-Path -LiteralPath $gpeRoot) {
            foreach ($k in @(Get-ChildItem -LiteralPath $gpeRoot -ErrorAction SilentlyContinue)) {
                $dll = ''
                try { $dll = [string](Get-ItemProperty -LiteralPath $k.PSPath -Name DllName -ErrorAction SilentlyContinue).DllName } catch { }
                if ($dll -match '(?i)admpwd|laps') { $cseFound = $true; $out += ('  {0} : {1}' -f $k.PSChildName, $dll) }
            }
        }
        if (-not $cseFound) { $out += ('  (no AdmPwd/LAPS client-side extension registered)') }
        $out += ('')
        $out += ('== GPO report scan for LAPS strings ==')
        $hits = Search-GpReport -Pattern 'LAPS|AdmPwd'
        if ($hits.Count -gt 0) { $out += $hits } else { $out += ('(no LAPS/AdmPwd strings found in gpresult HTML report)') }
        $out
    }

    Invoke-Capture -Id '06.L' -Category 'Group Policy' -Information 'Drive mappings, logon/startup scripts and folder redirection' `
        -Method 'net use / GP script registry / User Shell Folders' -ChecklistItems @('06.23','06.24','06.25','06.26','13.07','13.08') -Script {
        $out = @()
        $out += ('== net use (mapped drives) ==')
        try { $out += @(& $Script:ExePath['net.exe'] use 2>&1) } catch { }
        $out += ('')
        $out += ('== Group Policy script registry (machine + user) ==')
        foreach ($hive in @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts')) {
            $out += ('reg query ' + $hive + ' /s:')
            $out += @(& $Script:ExePath['reg.exe'] query $hive /s 2>&1)
            $out += ('')
        }
        $out += ('== Folder redirection (User Shell Folders) ==')
        $out += Get-RegAllValues 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
        $out += ('')
        $out += ('== gpresult HTML scan for scripts/drives ==')
        $hits = Search-GpReport -Pattern 'Logon Script|Startup Script|Drive Map|Map Network Drive|Folder Redirection'
        if ($hits.Count -gt 0) { $out += $hits } else { $out += ('(no script/drive/redirection strings found in gpresult HTML report)') }
        $out
    }
}

function Invoke-Section07 {
    if (-not (Test-SectionEnabled '07')) { return }
    Write-Host ''
    Write-Host '=== SECTION 07: Local users & groups ==='

    Invoke-Capture -Id '07.A' -Category 'Local Users & Groups' -Information 'Local user accounts (status, expiry, flags)' `
        -Method 'Get-LocalUser' -ChecklistItems @('07.01','07.07') -Script {
        Get-LocalUser -ErrorAction SilentlyContinue |
            Select-Object Name, Enabled, Description, PasswordExpires, PasswordChangeableDate, PasswordRequired, PasswordLastSet, UserMayChangePassword, AccountExpires, LastLogon, SID, PrincipalSource |
            Format-Table -AutoSize | Out-String -Width 300
    }

    Invoke-Capture -Id '07.B' -Category 'Local Users & Groups' -Information 'Local groups and key group members' `
        -Method 'Get-LocalGroup / Get-LocalGroupMember' -ChecklistItems @('07.02','07.03','07.04','07.05','07.06') -Script {
        $out = @()
        $out += ('== All local groups ==')
        $out += @(Get-LocalGroup -ErrorAction SilentlyContinue | Format-Table Name, SID, Description -AutoSize | Out-String -Width 250)
        foreach ($g in @('Administrators', 'Remote Desktop Users', 'Remote Management Users', 'Backup Operators', 'Users', 'Power Users', 'IIS_IUSRS')) {
            $out += (('== Members of {0} ==' -f $g))
            try {
                $m = Get-LocalGroupMember -Group $g -ErrorAction Stop
                if ($m) { $out += @($m | Format-Table Name, PrincipalSource, ObjectClass -AutoSize | Out-String -Width 250) } else { $out += ('  (empty)') }
            } catch { $out += ('  (group not present or enumeration failed: ' + $_.Exception.Message + ')') }
        }
        $out
    }

    Invoke-Capture -Id '07.C' -Category 'Local Users & Groups' -Information 'Built-in Administrator/Guest account status (SID-identified)' `
        -Method 'Get-LocalUser SID -500/-501 + net user' -ChecklistItems @('07.08','07.09') -Script {
        $out = @()
        $out += ('== Built-in accounts identified by RID (renamed accounts included) ==')
        foreach ($u in (Get-LocalUser -ErrorAction SilentlyContinue)) {
            $sidStr = [string]$u.SID.Value
            if ($sidStr -match '-500$') { $out += (('RID 500 (built-in Administrator equivalent): {0}  Enabled={1}  PasswordNeverExpires flag via net user below' -f $u.Name, $u.Enabled)) }
            if ($sidStr -match '-501$') { $out += (('RID 501 (built-in Guest equivalent): {0}  Enabled={1}' -f $u.Name, $u.Enabled)) }
        }
        $out += ('')
        foreach ($acct in @('Administrator', 'Guest')) {
            $out += (('== net user {0} ==' -f $acct))
            try { $out += @(& $Script:ExePath['net.exe'] user $acct 2>&1) } catch { }
            $out += ('')
        }
        $out
    }

    Invoke-Capture -Id '07.D' -Category 'Local Users & Groups' -Information 'Local machine password policy' `
        -Method 'net accounts (local)' -ChecklistItems @('07.10') -Script { & $Script:ExePath['net.exe'] accounts 2>&1 }

    Invoke-Capture -Id '07.E' -Category 'Local Users & Groups' -Information 'Local account security configuration' `
        -Method 'registry Lsa + machine account settings' -ChecklistItems @('07.11') -Script {
        $out = @()
        $out += ('== Lsa registry values ==')
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $out += ('')
        $out += ('== LocalAccountTokenFilterPolicy (remote-UAC filtering) ==')
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        $out += ('')
        $out += ('NOTE: blank-password limitation is included in the Lsa values above (LimitBlankPasswordUse).')
        $out
    }
}

function Invoke-Section08 {
    if (-not (Test-SectionEnabled '08')) { return }
    Write-Host ''
    Write-Host '=== SECTION 08: Processes & services ==='

    Invoke-Capture -Id '08.A' -Category 'Processes & Services' -Information 'Running processes (name, PID, path, company)' `
        -Method 'Win32_Process' -Format 'Csv' -ChecklistItems @('08.01','08.02','08.03','08.04') -Script {
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
            Select-Object Name, ProcessId, ParentProcessId, ExecutablePath, Company, Description, CreationDate, SessionId, CommandLine |
            Sort-Object Name
    }

    Invoke-Capture -Id '08.B' -Category 'Processes & Services' -Information 'Process owners' `
        -Method 'Win32_Process GetOwner' -Format 'Csv' -ChecklistItems @('08.05') -Script {
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object {
            $owner = $null
            try { $owner = $_ | Invoke-CimMethod -MethodName GetOwner -ErrorAction SilentlyContinue } catch { }
            $dom = if ($owner -and $owner.Domain) { $owner.Domain } else { '' }
            $usr = if ($owner -and $owner.User) { $owner.User } else { '(n/a)' }
            [PSCustomObject]@{ ProcessId = $_.ProcessId; Name = $_.Name; Owner = ("$dom\$usr") }
        }
    }

    Invoke-Capture -Id '08.C' -Category 'Processes & Services' -Information 'Process privilege levels (current user privileges; per-process integrity needs elevation)' `
        -Method 'Get-Process -IncludeUserName (admin) + whoami /priv' -ChecklistItems @('08.06','03.14') -Script {
        $out = @()
        try {
            $out += ('== Get-Process -IncludeUserName (requires elevation) ==')
            $out += @(Get-Process -IncludeUserName -ErrorAction Stop | Format-Table Id, ProcessName, UserName -AutoSize | Out-String -Width 200)
        } catch { $out += ('(Get-Process -IncludeUserName requires an elevated session; captured privilege data below covers the current context)') }
        $out += ('== whoami /priv ==')
        try { $out += @(& $Script:ExePath['whoami.exe'] /priv 2>&1) } catch { }
        $out
    }

    Invoke-Capture -Id '08.D' -Category 'Processes & Services' -Information 'Windows services (names, paths, startup, accounts, dependencies)' `
        -Method 'Win32_Service + Get-Service dependencies' -Format 'Csv' -ChecklistItems @('08.07','08.08','08.09','08.10','08.11','08.12','08.13','08.14') -Script {
        $svcCim = Get-CimInstance Win32_Service -ErrorAction SilentlyContinue
        $svcObj = @{}
        foreach ($s in (Get-Service -ErrorAction SilentlyContinue)) {
            $svcObj[$s.Name] = (($s.ServicesDependedOn | ForEach-Object { $_.Name }) -join ', ')
        }
        foreach ($s in $svcCim) {
            [PSCustomObject]@{
                Name        = $s.Name
                DisplayName = $s.DisplayName
                State       = $s.State
                StartMode   = $s.StartMode
                StartName   = $s.StartName
                ProcessId   = $s.ProcessId
                PathName    = $s.PathName
                Description = $s.Description
                RequiredServices = if ($svcObj.ContainsKey($s.Name)) { $svcObj[$s.Name] } else { '' }
            }
        }
    }

    Invoke-Capture -Id '08.E' -Category 'Processes & Services' -Information 'Third-party (non-Windows-directory) services' `
        -Method 'filter Win32_Service by executable path' -Format 'Csv' -ChecklistItems @('08.15') -Script {
        Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object {
            $_.PathName -and ($_.PathName -notmatch '(?i)^"?c:\\windows\\') -and ($_.PathName -notmatch '(?i)\\Windows\\')
        } | Select-Object Name, DisplayName, State, StartMode, StartName, PathName
    }

    Invoke-Capture -Id '08.F' -Category 'Processes & Services' -Information 'Security software / EDR process & service indicators' `
        -Method 'heuristic match over processes/services' -ChecklistItems @('08.16','08.17','10.10','10.11','11.06') -Script {
        $pattern = '(?i)crowdstrike|sentinel|carbon ?black|cylance|tanium|cynet|sophos|trend|mcafee|trellix|norton|symantec|sepclient|kaspersky|eset|bitdefender|avast|avg|panda|f-secure|checkpoint|cortex|zscaler|netskope|forcepoint|defender|mssense|windefend|qradar|splunk|sysmon|nxlog|winlogbeat|filebeat|wazuh|velociraptor|edr|siem'
        $out = @()
        $out += ('== Matching processes ==')
        $out += @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $pattern } |
            Format-Table Id, ProcessName, Path -AutoSize | Out-String -Width 300)
        $out += ('== Matching services ==')
        $out += @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { ($_.Name -match $pattern) -or ($_.DisplayName -match $pattern) } |
            Format-Table Name, DisplayName, State, StartMode, StartName -AutoSize | Out-String -Width 300)
        $out
    }
}

function Invoke-Section09 {
    if (-not (Test-SectionEnabled '09')) { return }
    Write-Host ''
    Write-Host '=== SECTION 09: Scheduled tasks & startup ==='

    Invoke-Capture -Id '09.A' -Category 'Startup' -Information 'Scheduled tasks (actions, triggers, identities, run history)' `
        -Method 'Get-ScheduledTask + Get-ScheduledTaskInfo' -Format 'Csv' -ChecklistItems @('09.01','09.02','09.03','09.04','09.05','09.06','09.07','09.08') -Script {
        Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
            $t = $_
            $info = $null
            try { $info = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue } catch { }
            $triggers = (($t.Triggers | ForEach-Object { $_.CimClass.CimClassName }) -join ', ')
            if (@($t.Actions).Count -eq 0) {
                [PSCustomObject]@{ TaskPath = $t.TaskPath; TaskName = $t.TaskName; State = $t.State; Author = $t.Author; Description = $t.Description; ActionExecute = '(none)'; ActionArguments = ''; ActionWorkDir = ''; Triggers = $triggers; UserId = $t.Principal.UserId; LogonType = $t.Principal.LogonType; RunLevel = $t.Principal.RunLevel; LastRunTime = $info.LastRunTime; NextRunTime = $info.NextRunTime; LastTaskResult = $info.LastTaskResult }
            }
            foreach ($a in $t.Actions) {
                [PSCustomObject]@{
                    TaskPath = $t.TaskPath; TaskName = $t.TaskName; State = $t.State; Author = $t.Author; Description = $t.Description
                    ActionExecute = $a.Execute; ActionArguments = $a.Arguments; ActionWorkDir = $a.WorkingDirectory
                    Triggers = $triggers; UserId = $t.Principal.UserId; LogonType = $t.Principal.LogonType; RunLevel = $t.Principal.RunLevel
                    LastRunTime = $info.LastRunTime; NextRunTime = $info.NextRunTime; LastTaskResult = $info.LastTaskResult
                }
            }
        }
    }

    Invoke-Capture -Id '09.B' -Category 'Startup' -Information 'schtasks verbose export (run-as users, last/next run)' `
        -Method 'schtasks /query /v /fo csv' -Format 'Csv' -ChecklistItems @('09.05','09.06','09.07','09.08') -Script {
        & $Script:ExePath['schtasks.exe'] /query /v /fo csv
    }

    Invoke-Capture -Id '09.C' -Category 'Startup' -Information 'Startup applications and Run/RunOnce registry configuration' `
        -Method 'Win32_StartupCommand + Run keys' -ChecklistItems @('09.09','09.11') -Script {
        $out = @()
        $out += ('== Win32_StartupCommand ==')
        $out += @(Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue | Format-Table Name, Command, Location, User -AutoSize | Out-String -Width 300)
        $out += ('== Run / RunOnce registry keys ==')
        foreach ($hive in @(
            'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
            'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
        )) {
            $out += ('reg query ' + $hive + ':')
            $out += @(& $Script:ExePath['reg.exe'] query $hive 2>&1)
            $out += ('')
        }
        $out
    }

    Invoke-Capture -Id '09.D' -Category 'Startup' -Information 'Startup folders contents' `
        -Method 'directory listing' -ChecklistItems @('09.10') -Script {
        $out = @()
        $folders = @(
            (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'),
            (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup')
        )
        foreach ($f in $folders) {
            $out += ('== ' + $f + ' ==')
            if (Test-Path $f) {
                $out += @(Get-ChildItem $f -Force -ErrorAction SilentlyContinue | Format-Table Name, LastWriteTime, Length -AutoSize | Out-String -Width 200)
            } else { $out += ('  (absent)') }
        }
        $out
    }

    Invoke-Capture -Id '09.E' -Category 'Startup' -Information 'Approved logon/startup scripts (gpresult cross-check)' `
        -Method 'gpresult HTML scan + GP script registry' -ChecklistItems @('09.12','09.13') -Script {
        $out = @()
        $hits = Search-GpReport -Pattern 'Logon Script|LogonScript|Startup Script|StartupScript|GPO.*Script|Scripts'
        if ($hits.Count -gt 0) { $out += ('== gpresult HTML script entries =='); $out += $hits } else { $out += ('(no script entries found in gpresult HTML report - may be absent or report generated without elevation)') }
        $out += ('')
        $out += ('== Group Policy script registration registry ==')
        foreach ($hive in @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts')) {
            $out += @(& $Script:ExePath['reg.exe'] query $hive /s 2>&1)
            $out += ('')
        }
        $out
    }
}

function Invoke-Section10 {
    if (-not (Test-SectionEnabled '10')) { return }
    Write-Host ''
    Write-Host '=== SECTION 10: Installed software ==='

    Invoke-Capture -Id '10.A' -Category 'Software' -Information 'Installed applications (uninstall registry: 64-bit, 32-bit, per-user)' `
        -Method 'registry Uninstall keys' -Format 'Csv' -ChecklistItems @('10.01','10.02','10.03','10.04','10.05','10.06','10.07','10.08') -Script {
        $rows = @()
        foreach ($p in @(
                'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
            )) {
            $rows += Get-ItemProperty -Path $p -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object {
                $hive = 'HKLM 64-bit'
                if ($_.PSPath -match 'WOW6432Node') { $hive = 'HKLM 32-bit' }
                if ($_.PSPath -match 'HKEY_CURRENT_USER') { $hive = 'HKCU (per-user)' }
                [PSCustomObject]@{
                    DisplayName = $_.DisplayName; DisplayVersion = $_.DisplayVersion; Publisher = $_.Publisher
                    InstallLocation = $_.InstallLocation; InstallDate = $_.InstallDate
                    EstimatedSizeKB = $_.EstimatedSize; UninstallString = $_.UninstallString; Hive = $hive
                }
            }
        }
        $rows | Sort-Object DisplayName
    }

    Invoke-Capture -Id '10.B' -Category 'Software' -Information 'Browsers and versions' `
        -Method 'exe file versions + App Paths registry' -ChecklistItems @('10.15','17.01','17.02') -Script {
        $out = @()
        $candidates = @(
            @{ n = 'Chrome'; p = "$env:ProgramFiles\Google\Chrome\Application\chrome.exe" },
            @{ n = 'Chrome (x86)'; p = "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe" },
            @{ n = 'Edge'; p = "$env:ProgramFiles (x86)\Microsoft\Edge\Application\msedge.exe" },
            @{ n = 'Firefox'; p = "$env:ProgramFiles\Mozilla Firefox\firefox.exe" },
            @{ n = 'Firefox (x86)'; p = "${env:ProgramFiles(x86)}\Mozilla Firefox\firefox.exe" },
            @{ n = 'Brave'; p = "$env:ProgramFiles\BraveSoftware\Brave-Browser\Application\brave.exe" },
            @{ n = 'Opera'; p = "$env:APPDATA\Opera Software\Opera Stable\opera.exe" }
        )
        foreach ($c in $candidates) {
            if ($c.p -and (Test-Path $c.p)) {
                $v = (Get-Item $c.p).VersionInfo.ProductVersion
                $out += (('{0} : {1}  ({2})' -f $c.n, $v, $c.p))
            }
        }
        $out += ('')
        $out += ('== App Paths registry (browser entries) ==')
        foreach ($b in @('chrome.exe', 'msedge.exe', 'firefox.exe', 'iexplore.exe')) {
            $out += @(& $Script:ExePath['reg.exe'] query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$b" 2>&1)
        }
        $out
    }

    Invoke-Capture -Id '10.C' -Category 'Software' -Information 'Runtimes: Java, Python, .NET, PowerShell versions' `
        -Method 'registry + CLI versions' -ChecklistItems @('10.16','10.17','10.18','10.19') -Script {
        $out = @()
        $out += ('== Java ==')
        foreach ($h in @('HKLM\SOFTWARE\JavaSoft\Java Runtime Environment', 'HKLM\SOFTWARE\JavaSoft\JDK', 'HKLM\SOFTWARE\JavaSoft\Java Development Kit')) {
            $out += @(& $Script:ExePath['reg.exe'] query $h 2>&1)
        }
        try { $out += ('java -version: ' + ((& java.exe -version 2>&1 | Out-String).Trim())) } catch { $out += ('(java not on PATH)') }
        $out += ('')
        $out += ('== Python ==')
        # python/py launchers are NOT executed (the Windows Store alias stub can open the Store UI); registry + PATH lookup only
        $pyCmd = Get-Command py.exe -ErrorAction SilentlyContinue
        $out += ('py launcher on PATH   : ' + $(if ($pyCmd) { $pyCmd.Source } else { '(not found)' }))
        $pyExe = Get-Command python.exe -ErrorAction SilentlyContinue
        $pyNote = ''
        if ($pyExe -and ([string]$pyExe.Source -like '*\WindowsApps\python.exe')) { $pyNote = '   (Windows Store alias stub - not a real install)' }
        $out += ('python on PATH        : ' + $(if ($pyExe) { $pyExe.Source } else { '(not found)' }) + $pyNote)

        foreach ($h in @('HKLM\SOFTWARE\Python', 'HKCU\SOFTWARE\Python')) { $out += @(& $Script:ExePath['reg.exe'] query $h /s 2>&1) }
        $out += ('')
        $out += ('== .NET Framework (release keys) ==')
        foreach ($h in @('HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full', 'HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Client')) {
            $out += @(& $Script:ExePath['reg.exe'] query $h 2>&1)
        }
        $out += ('Release >= 528040 corresponds to .NET Framework 4.8.')
        try { $out += ('dotnet --list-runtimes: ' + ((& dotnet.exe --list-runtimes 2>&1 | Out-String).Trim())) } catch { $out += ('(dotnet CLI not present)') }
        $out += ('')
        $out += ('== PowerShell ==')
        $out += ('Windows PowerShell version: ' + $PSVersionTable.PSVersion.ToString())
        $out += ('CLR version: ' + $PSVersionTable.CLRVersion)
        $pwsh = Get-Command pwsh.exe -ErrorAction SilentlyContinue
        if ($pwsh) {
            try { $out += ('PowerShell 7+: ' + ((& pwsh.exe -NoProfile -Command '$PSVersionTable.PSVersion.ToString()' 2>&1 | Out-String).Trim()) + '  (' + $pwsh.Source + ')') } catch { }
        } else { $out += ('(PowerShell 7 not found on PATH)') }
        $out
    }

    Invoke-Capture -Id '10.D' -Category 'Software' -Information 'Tooling presence: dev, database, SSH, network diagnostics' `
        -Method 'Get-Command probes' -ChecklistItems @('10.20','10.21','10.22','10.23') -Script {
        $tools = @('git','node','npm','docker','python','pip','go','cargo','mvn','gradle','java','dotnet','ssh','plink','putty','pscp','sqlcmd','mysql','psql','mongo','redis-cli','nmap','nc','netcat','curl','wget','tcpdump','wireshark','tshark','netsh','adb','kubectl','az','aws')
        $out = @()
        foreach ($t in $tools) {
            $cmd = Get-Command $t -ErrorAction SilentlyContinue
            if ($cmd) { $out += (('{0,-12} : {1}' -f $t, $cmd.Source)) }
        }
        if ($out.Count -eq 0) { $out += ('(none of the probed tools found on PATH)') }
        $out
    }

    Invoke-Capture -Id '10.E' -Category 'Software' -Information 'Security/AV/EDR/VPN/remote-admin/remote-desktop software classification' `
        -Method 'keyword classification of installed apps' -ChecklistItems @('10.09','10.10','10.11','10.12','10.13','10.14','10.15','17.01','17.02') -Script {
        $classes = [ordered]@{
            'Antivirus/AV'     = 'defender|antivirus|avast|avg|mcafee|norton|symantec|kaspersky|eset|bitdefender|sophos|trend|f-secure|panda|avira'
            'EDR/Threat'       = 'crowdstrike|sentinel|carbon ?black|cylance|tanium|cynet|cortex|xdr|trellix|s1 agent|cybereason'
            'VPN'              = 'vpn|globalprotect|anyconnect|openvpn|forticlient|wireguard|ztna|prisma'
            'Remote admin'     = 'teamviewer|anydesk|radmin|dameware|pdq|screenconnect|connectwise|splashtop|vnc|realvnc|ultravnc|tightvnc|rustdesk'
            'Remote desktop'   = 'remote desktop|rdp|citrix|vmware view|horizon'
            'Security tools'   = 'burp|nmap|wireshark|metasploit|sysinternals|process explorer|process monitor|procmon'
        }
        $apps = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName }
        $out = @()
        foreach ($cls in $classes.Keys) {
            $out += (('== {0} ==' -f $cls))
            $hits = @($apps | Where-Object { $_.DisplayName -match $classes[$cls] } | Select-Object DisplayName, DisplayVersion, Publisher)
            if ($hits.Count -gt 0) { $out += @($hits | Format-Table -AutoSize | Out-String -Width 200) } else { $out += ('  (none matched)') }
        }
        $out
    }
}

function Invoke-Section11 {
    if (-not (Test-SectionEnabled '11')) { return }
    Write-Host ''
    Write-Host '=== SECTION 11: Endpoint security ==='

    Invoke-Capture -Id '11.A' -Category 'Endpoint Security' -Information 'Microsoft Defender status (AV, real-time, cloud, tamper)' `
        -Method 'Get-MpComputerStatus' -ChecklistItems @('11.01','11.02','11.03','11.04','11.05') -Script {
        try { Get-MpComputerStatus -ErrorAction Stop | Format-List AMServiceEnabled, AMServiceVersion, AntivirusEnabled, AntivirusSignatureVersion, AntivirusSignatureLastUpdated, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, NISEnabled, IsTamperProtected, MAPSReporting, QuickScanStartTime, FullScanStartTime, AMRunningMode }
        catch { 'Get-MpComputerStatus unavailable: ' + $_.Exception.Message }
    }

    Invoke-Capture -Id '11.B' -Category 'Endpoint Security' -Information 'EDR / monitoring agents (cross-section indicators)' `
        -Method 'service+process heuristics and Defender mode' -ChecklistItems @('11.06','11.27','16.16') -Script {
        $out = @()
        $edrPattern = '(?i)crowdstrike|sentinel|carbon ?black|cylance|tanium|cynet|sophos|trend|mcafee|trellix|msmpeng|mssense|windefend|xdr|cybereason|edr'
        $out += ('== EDR-like services ==')
        $out += @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { ($_.Name -match $edrPattern) -or ($_.DisplayName -match $edrPattern) } |
            Format-Table Name, DisplayName, State, StartMode -AutoSize | Out-String -Width 250)
        $out += ('== EDR-like processes ==')
        $out += @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $edrPattern } |
            Format-Table Id, ProcessName, Path -AutoSize | Out-String -Width 300)
        try {
            $mode = (Get-MpComputerStatus -ErrorAction Stop).AMRunningMode
            $out += ('Defender AMRunningMode: ' + $mode + '  (Passive Mode/SBS mode indicates a third-party AV/EDR is primary)')
        } catch { }
        $out
    }

    Invoke-Capture -Id '11.C' -Category 'Endpoint Security' -Information 'ASR rules and Controlled Folder Access' `
        -Method 'Get-MpPreference' -ChecklistItems @('11.07','11.08') -Script {
        try {
            Get-MpPreference -ErrorAction Stop |
                Format-List AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions, EnableControlledFolderAccess, ControlledFolderAccessProtectedFolders, ControlledFolderAccessAllowedApplications, EnableNetworkProtection
        } catch { 'Get-MpPreference unavailable: ' + $_.Exception.Message }
    }

    Invoke-Capture -Id '11.D' -Category 'Endpoint Security' -Information 'Enabled firewall rules (inbound/outbound, all profiles)' `
        -Method 'Get-NetFirewallRule -Enabled True' -Format 'Csv' -ChecklistItems @('11.10','11.11','14.11') `
        -Remarks 'Inventory of ENABLED rules only. Profile enable state and default actions are in 04.J; remote-access rule groups are filtered in 14.G.' `
        -Script {
        Get-NetFirewallRule -Enabled True -ErrorAction Stop |
            Select-Object DisplayName, DisplayGroup, Direction, Action, Profile |
            Sort-Object DisplayGroup, Direction, DisplayName
    }
    Invoke-Capture -Id '11.E' -Category 'Endpoint Security' -Information 'SmartScreen status' `
        -Method 'registry' -ChecklistItems @('11.12') -Script {
        $out = @()
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer'
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
        $out += Get-RegAllValues 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppHost'
        $out
    }

    Invoke-Capture -Id '11.G' -Category 'Endpoint Security' -Information 'Secure Boot status' `
        -Method 'Confirm-SecureBootUEFI (requires elevation)' -ChecklistItems @('11.15') -Script {
        $out = @()
        try { $out += ('SecureBoot enabled: ' + (Confirm-SecureBootUEFI -ErrorAction Stop)) }
        catch { $out += ('Confirm-SecureBootUEFI failed (commonly requires elevation or legacy BIOS): ' + $_.Exception.Message) }
        $out
    }

    Invoke-Capture -Id '11.H' -Category 'Endpoint Security' -Information 'TPM status' `
        -Method 'Get-Tpm / Win32_Tpm (requires elevation)' -ChecklistItems @('11.16') -Script {
        $out = @()
        try { $out += @(Get-Tpm -ErrorAction Stop | Format-List TpmPresent, TpmReady, TpmEnabled, ManufacturerIdTxt, ManufacturerVersion, ManagedAuthLevel, OwnerClearDisabled | Out-String) }
        catch { $out += ('Get-Tpm failed (commonly requires elevation): ' + $_.Exception.Message) }
        try {
            $tpm = Get-CimInstance -Namespace 'root\cimv2\security\microsofttpm' -ClassName Win32_Tpm -ErrorAction Stop
            $out += @($tpm | Format-List IsEnabled_InitialValue, IsActivated_InitialValue, IsOwned_InitialValue, ManufacturerIdTxt | Out-String)
        } catch { $out += ('Win32_Tpm CIM unavailable: ' + $_.Exception.Message) }
        $out
    }

    Invoke-Capture -Id '11.I' -Category 'Endpoint Security' -Information 'BitLocker status (endpoint security view)' `
        -Method 'manage-bde -status / Get-BitLockerVolume' -ChecklistItems @('11.17') -Script {
        $out = @()
        try { $out += @(Get-BitLockerVolume -ErrorAction Stop | Format-List MountPoint, VolumeStatus, ProtectionStatus, EncryptionPercentage, VolumeType | Out-String) }
        catch { $out += ('Get-BitLockerVolume failed: ' + $_.Exception.Message) }
        try { $out += @(& $Script:ExePath['manage-bde.exe'] -status 2>&1) } catch { }
        $out
    }

    Invoke-Capture -Id '11.J' -Category 'Endpoint Security' -Information 'Windows Hello / Passport for Work configuration' `
        -Method 'registry PassportForWork + NGC' -ChecklistItems @('11.18','12.11') -Script {
        $out = @()
        foreach ($h in @('HKLM\SOFTWARE\Policies\Microsoft\PassportForWork', 'HKLM\SOFTWARE\Policies\Microsoft\Biometrics', 'HKLM\SOFTWARE\Microsoft\Policies\PassportForWork')) {
            $out += ('reg query ' + $h + ' /s:')
            $out += @(& $Script:ExePath['reg.exe'] query $h /s 2>&1)
            $out += ('')
        }
        $out
    }

    Invoke-Capture -Id '11.K' -Category 'Endpoint Security' -Information 'LSA / LSASS protection configuration (PPL, WDigest, NoLMHash)' `
        -Method 'registry Lsa / WDigest' -ChecklistItems @('11.19','11.20','20.19') -Script {
        $out = @()
        $out += ('== Lsa (RunAsPPL etc.) ==')
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $out += ('')
        $out += ('== WDigest (UseLogonCredential=1 means plaintext creds kept in LSASS) ==')
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
        $out += ('')
        $out += ('== LSA notification packages / security providers presence check ==')
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\Notification Packages'
        $out
    }

    Invoke-Capture -Id '11.L' -Category 'Endpoint Security' -Information 'Remote Credential Guard / Restricted Admin registry state' `
        -Method 'registry CredentialsDelegation' -ChecklistItems @('11.21','12.19') -Script {
        $out = @()
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation'
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 
        $out += ('')
        $out += ('Keys of interest: DisableRestrictedAdmin (0=enabled RRA, 1=disabled), DisableRestrictedAdminOutboundCreds.')
        $out
    }

    Invoke-Capture -Id '11.M' -Category 'Endpoint Security' -Information 'AppLocker configuration (service + effective policy summary)' `
        -Method 'Get-Service AppIDSvc + policy XML' -ChecklistItems @('11.22') -Script {
        $out = @()
        try { $out += @(Get-Service AppIDSvc -ErrorAction Stop | Format-List Name, Status, StartType | Out-String) } catch { $out += ('(AppIDSvc not found)') }
        try { $out += ('== Effective AppLocker policy =='); $out += @(Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop) } catch { $out += ('Effective policy unavailable: ' + $_.Exception.Message) }
        $out
    }

    Invoke-Capture -Id '11.O' -Category 'Endpoint Security' -Information 'PowerShell logging configuration and language mode' `
        -Method 'registry + $ExecutionContext' -ChecklistItems @('11.24','11.25') -Script {
        $out = @()
        $out += ('== ScriptBlockLogging / ModuleLogging / Transcription (HKLM) ==')
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'
        $out += ('')
        $out += ('== Per-user (HKCU) ==')
        $out += Get-RegAllValues 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
        $out += Get-RegAllValues 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'
        $out += ('')
        $out += ('Current session LanguageMode : ' + $ExecutionContext.SessionState.LanguageMode)
        $out += ('Current session PSVersion    : ' + $PSVersionTable.PSVersion.ToString())
        $out
    }

    Invoke-Capture -Id '11.Q' -Category 'Endpoint Security' -Information 'Endpoint management agents (SCCM/Intune/Ivanti/BigFix etc.)' `
        -Method 'service/process heuristics + PolicyManager registry' -ChecklistItems @('11.27') -Script {
        $pattern = '(?i)ccmexec|intune|sccm|configmgr|ivanti|landesk|bigfix|tanium|altitude365|workspace one|airwatch|ninja|datto|atera|kaseya|acronis|syncro'
        $out = @()
        $out += ('== Management-agent services ==')
        $out += @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { ($_.Name -match $pattern) -or ($_.DisplayName -match $pattern) } |
            Format-Table Name, DisplayName, State, StartMode, PathName -AutoSize | Out-String -Width 300)
        $out += ('== Management-agent processes ==')
        $out += @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $pattern } |
            Format-Table Id, ProcessName, Path -AutoSize | Out-String -Width 300)
        $out += ('== PolicyManager / MDM enrollment registry (top-level) ==')
        $out += @(& $Script:ExePath['reg.exe'] query 'HKLM\SOFTWARE\Microsoft\PolicyManager\current' 2>&1)
        $out
    }
}

function Invoke-Section12 {
    if (-not (Test-SectionEnabled '12')) { return }
    Write-Host ''
    Write-Host '=== SECTION 12: Authentication & credential security (metadata only) ==='

    Invoke-Capture -Id '12.A' -Category 'Authentication' -Information 'Kerberos tickets cache (metadata: SPN, etype, end time - no credentials)' `
        -Method 'klist (ticket metadata)' -ChecklistItems @('12.01','12.05','12.06') -Script {
        $out = @()
        $out += ('== klist (user ticket cache - SPN/etype/expiry metadata only) ==')
        try { $out += @(& $Script:ExePath['klist.exe'] 2>&1) } catch { }
        $out += ('')
        $out += ('== klist for the machine account (0x3e7) ==')
        try { $out += @(& $Script:ExePath['klist.exe'] -li 0x3e7 2>&1) } catch { }
        $out += ('')
        $out += ('NOTE: ticket metadata only. No key material or credentials are collected.')
        $out
    }

    Invoke-Capture -Id '12.B' -Category 'Authentication' -Information 'NTLM availability, restriction and auditing configuration' `
        -Method 'registry Lsa + Netlogon parameters' -ChecklistItems @('12.02','12.03','12.04') -Script {
        $out = @()
        $out += ('== Lsa registry (LmCompatibilityLevel, NTLM restriction/audit values) ==')
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $out += ('')
        $out += ('== Netlogon parameters (vulnerable-protocol & audit indicators) ==')
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
        $out += ('')
        $out += ('Decode notes: LmCompatibilityLevel absent = default 3 (NTLMv2 only).')
        $out += ('restrictsendingntlmtraffic / restrictreceivingntlmtraffic: 0=allow all, 1=audit, 2=refuse.')
        $out
    }

    Invoke-Capture -Id '12.C' -Category 'Authentication' -Information 'Cached interactive logon configuration' `
        -Method 'registry Winlogon' -ChecklistItems @('12.08') -Script {
        $out = @()
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        $out += ('')
        $out += ('Key of interest: CachedLogonsCount (number of cached domain credentials on the machine).')
        $out += ('NOTE: only the policy value is collected; no cached hashes or credential material are touched.')
        $out
    }

    Invoke-Capture -Id '12.D' -Category 'Authentication' -Information 'Authentication & credential providers (registry)' `
        -Method 'reg query Authentication Providers + Credential Providers' -ChecklistItems @('12.09','12.10','12.13') -Script {
        $out = @()
        $out += ('== Authentication providers ==')
        $out += @(& $Script:ExePath['reg.exe'] query 'HKLM\SYSTEM\CurrentControlSet\Control\Authentication\Providers' /s 2>&1)
        $out += ('')
        $out += ('== Credential providers (names/GUIDs) ==')
        $out += @(& $Script:ExePath['reg.exe'] query 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers' 2>&1)
        $out += ('')
        $out
    }

    Invoke-Capture -Id '12.F' -Category 'Authentication' -Information 'MFA / cloud authentication indicators (dsregcmd + CloudAP)' `
        -Method 'dsregcmd summary + CloudAP registry' -ChecklistItems @('12.12','19.25','19.26','21.01','21.02','21.06','21.08','21.10') -Script {
        $out = @()
        $out += ('== Azure/hybrid join summary (see also section 21) ==')
        $out += Get-AadJoinSummary
        $out += ('')
        $out += ('== CloudAP registry (cloud authentication state) ==')
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\CloudAP'
        $out += @(& $Script:ExePath['reg.exe'] query 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa\CloudAP' /s 2>&1)
        $out += ('')
        $out += ('NOTE: indicator metadata only; no tokens, certificates or secrets are collected.')
        $out
    }

    Invoke-Capture -Id '12.G' -Category 'Authentication' -Information 'Smart card authentication configuration' `
        -Method 'registry smart-card settings' -ChecklistItems @('12.13') -Script {
        $out = @()
        foreach ($h in @('HKLM\SOFTWARE\Microsoft\Cryptography\Defaults\Provider Types', 'HKLM\SYSTEM\CurrentControlSet\Control\CryptoProviders')) {
            $out += ('reg query ' + $h + ':')
            $out += @(& $Script:ExePath['reg.exe'] query $h 2>&1)
            $out += ('')
        }
        $out += ('Smart-card-required login (domain) is a domain-side policy; check gpresult report / deferred to AD phase.')
        $out
    }

    Invoke-Capture -Id '12.H' -Category 'Authentication' -Information 'LDAP signing & channel binding (client policy + server signing probe)' `
        -Method 'registry LDAP client/DC policy values + unsigned SASL-negotiate probe' -NoAccessScan `
        -ChecklistItems @('12.14','12.15','19.20') -Script {
        $out = @()
        $out += '== Client LDAP signing policy (LDAPClientIntegrity: absent/1 = negotiate (default), 2 = require signing) =='
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Services\ldap'
        $out += ''
        $out += '== LDAP hardening policy values as present on this machine (only authoritative on a domain controller) =='
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\LDAP'
        $out += ''
        $out += '== Server signing-requirement probe =='
        $out += Test-LdapServerSigning -Server (Get-FirstDomainControllerName)
        $out
    }
    Invoke-Capture -Id '12.I' -Category 'Authentication' -Information 'SMB signing and encryption configuration' `
        -Method 'Get-SmbClientConfiguration / Get-SmbServerConfiguration' -ChecklistItems @('12.16','12.17','13.01','13.02','13.04','13.05') -Script {
        $out = @()
        $out += ('== SMB client configuration ==')
        try { $out += @(Get-SmbClientConfiguration -ErrorAction Stop | Format-List RequireSecuritySignature, EnableSecuritySignature, EncryptData, EncryptionCiphers, ValidateDisplayNameNotShare, EnableInsecureGuestLogons | Out-String) }
        catch { $out += ('Get-SmbClientConfiguration failed: ' + $_.Exception.Message) }
        $out += ('== SMB server configuration (requires elevation) ==')
        try { $out += @(Get-SmbServerConfiguration -ErrorAction Stop | Format-List RequireSecuritySignature, EnableSecuritySignature, EncryptData, EnableSMB1Protocol, EnableSMB2Protocol, RejectUnencryptedAccess | Out-String) }
        catch { $out += ('Get-SmbServerConfiguration failed (requires elevation): ' + $_.Exception.Message) }
        $out
    }

    Invoke-Capture -Id '12.J' -Category 'Authentication' -Information 'RDP authentication configuration (NLA / SecurityLayer)' `
        -Method 'registry Terminal Server' -ChecklistItems @('12.18','14.01','14.02','14.03') -Script {
        $out = @()
        $out += ('== Terminal Server (fDenyTSConnections, UserAuthentication, SecurityLayer, PortNumber) ==')
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
        $out += ('')
        $out += ('== RDP-Tcp WinStation ==')
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
        $out += ('')
        $out += ('Decode: fDenyTSConnections 1=RDP disabled, 0=enabled. UserAuthentication 1=NLA required. SecurityLayer 2=SSL+TLS, 1=NLA-default.')
        $out
    }
}

function Invoke-Section13 {
    if (-not (Test-SectionEnabled '13')) { return }
    Write-Host ''
    Write-Host '=== SECTION 13: SMB & file sharing ==='

    Invoke-Capture -Id '13.A' -Category 'SMB & Sharing' -Information 'SMB client configuration and protocol versions' `
        -Method 'Get-SmbClientConfiguration + SMB1 driver state' -ChecklistItems @('13.01','13.03','13.04','13.05') -Script {
        $out = @()
        try { $out += @(Get-SmbClientConfiguration -ErrorAction Stop | Format-List RequireSecuritySignature, EnableSecuritySignature, EncryptData, EnableInsecureGuestLogons, AutoDisconnectTimeout | Out-String) }
        catch { $out += ('Get-SmbClientConfiguration failed: ' + $_.Exception.Message) }
        $out += ('== SMB1 client driver (mrxsmb10) ==')
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10'
        $out += ('Start value 4 = disabled, 3 = on-demand (SMB1 client available).')
        $out += ('')
        try { $opt = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction Stop; $out += ('SMB1Protocol feature state: ' + $opt.State) }
        catch { $out += ('Get-WindowsOptionalFeature unavailable without elevation: ' + $_.Exception.Message) }
        $out
    }

    Invoke-Capture -Id '13.B' -Category 'SMB & Sharing' -Information 'SMB server configuration (requires elevation)' `
        -Method 'Get-SmbServerConfiguration' -ChecklistItems @('13.02','13.03','13.04','13.05') -Script {
        try { Get-SmbServerConfiguration -ErrorAction Stop | Format-List RequireSecuritySignature, EnableSecuritySignature, EncryptData, EnableSMB1Protocol, EnableSMB2Protocol, RejectUnencryptedAccess, AnnounceServer }
        catch { 'Get-SmbServerConfiguration requires an elevated session: ' + $_.Exception.Message }
    }

    Invoke-Capture -Id '13.C' -Category 'SMB & Sharing' -Information 'Active SMB connections (dialect visible per connection)' `
        -Method 'Get-SmbConnection' -ChecklistItems @('13.06') -Script {
        try { Get-SmbConnection -ErrorAction Stop | Format-List ServerName, ShareName, UserName, CredentialType, Dialect, Encrypted, Signed }
        catch { 'Get-SmbConnection failed: ' + $_.Exception.Message }
    }

    Invoke-Capture -Id '13.D' -Category 'SMB & Sharing' -Information 'Mapped network drives and share mappings' `
        -Method 'net use / Get-SmbMapping / registry' -ChecklistItems @('13.07','13.08') -Script {
        $out = @()
        $out += ('== net use ==')
        try { $out += @(& $Script:ExePath['net.exe'] use 2>&1) } catch { }
        $out += ('')
        $out += ('== Get-SmbMapping ==')
        try { $out += @(Get-SmbMapping -ErrorAction Stop | Format-Table Status, LocalPath, RemotePath -AutoSize | Out-String -Width 200) }
        catch { $out += ('(Get-SmbMapping unavailable)') }
        $out += ('== HKCU\Network (persistent mappings) ==')
        $out += @(& $Script:ExePath['reg.exe'] query 'HKCU\Network' /s 2>&1)
        $out
    }

    Invoke-Capture -Id '13.E' -Category 'SMB & Sharing' -Information 'Accessible shares (localhost and DC - names only)' `
        -Method 'net share / net view \\<DC>' -ChecklistItems @('13.09','13.14') -Script {
        $out = @()
        $out += '== Local shares (net share) =='
        try { $out += (Get-NativeText { & $Script:ExePath['net.exe'] share }) } catch { }
        $out += ''
        if ($Script:IsDomainJoined) {
            $dcName = Get-FirstDomainControllerName
            if ($dcName) {
                $out += ('== Shares visible on DC \\{0} (names only; authorized listing) ==' -f $dcName)
                try { $out += (Get-NativeText { & $Script:ExePath['net.exe'] view ('\\' + $dcName) }) } catch { }
                $out += ''
            }
        }
        $out += 'NOTE: domain-wide share browsing (net view /domain) is intentionally not performed - it is slow, browse-dependent and noisy.'
        $out
    }
    Invoke-Capture -Id '13.F' -Category 'SMB & Sharing' -Information 'Local share permissions (authorized inspection)' `
        -Method 'Get-SmbShare + Get-SmbShareAccess' -ChecklistItems @('13.10') -Script {
        $out = @()
        try {
            $shares = Get-SmbShare -ErrorAction Stop
            foreach ($s in $shares) {
                $out += (('Share: {0}  Path: {1}  Description: {2}' -f $s.Name, $s.Path, $s.Description))
                try { $out += @(Get-SmbShareAccess -Name $s.Name -ErrorAction Stop | Format-Table Name, ScopeName, AccountName, AccessControlType, AccessRight -AutoSize | Out-String -Width 200) }
                catch { $out += ('  (access enumeration failed: ' + $_.Exception.Message + ')') }
            }
        } catch { $out += ('Get-SmbShare requires elevation: ' + $_.Exception.Message) }
        $out
    }

    Invoke-Capture -Id '13.G' -Category 'SMB & Sharing' -Information 'NTFS permissions sample on sensitive locations (authorized inspection)' `
        -Method 'icacls' -ChecklistItems @('13.11') -Script {
        $out = @()
        foreach ($p in @('C:\', 'C:\Program Files', 'C:\ProgramData', 'C:\Users')) {
            $out += (('== icacls {0} ==' -f $p))
            try { $out += @(& $Script:ExePath['icacls.exe'] $p 2>&1) } catch { }
            $out += ('')
        }
        $out += ('Full ACL reviews on other authorized targets should be performed with icacls <path> /save during the assessment phase.')
        $out
    }

    Invoke-Capture -Id '13.H' -Category 'SMB & Sharing' -Information 'Offline Files configuration' `
        -Method 'registry CSC + service' -ChecklistItems @('13.12') -Script {
        $out = @()
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Services\CSC'
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Services\CscService\Parameters'
        try { $out += @(Get-Service CscService -ErrorAction Stop | Format-List Name, Status, StartType | Out-String) } catch { $out += ('(CscService not present)') }
        $out
    }

    Invoke-Capture -Id '13.I' -Category 'SMB & Sharing' -Information 'DFS namespace mappings' `
        -Method 'Get-DfsnRoot / dfsutil / net use paths' -ChecklistItems @('13.13') -Script {
        $out = @()
        if (Get-Command Get-DfsnRoot -ErrorAction SilentlyContinue) {
            try { $out += @(Get-DfsnRoot -ErrorAction Stop | Format-Table Domain, Namespace, State, Type -AutoSize | Out-String -Width 200) }
            catch { $out += ('Get-DfsnRoot failed: ' + $_.Exception.Message) }
        } else { $out += ('(DFS namespace cmdlets not installed - RSAT module absent)') }
        try { $out += ('== dfsutil =='); $out += @(& $Script:ExePath['dfsutil.exe'] root list 2>&1) } catch { $out += ('(dfsutil not present)') }
        $out += ('')
        $out += ('DFS paths among mapped drives (see 13.D evidence):')
        try { $mapped = & $Script:ExePath['net.exe'] use 2>&1 | Select-String -Pattern '\\\\' | ForEach-Object { $_.Line.Trim() }; $out += @($mapped) } catch { }
        $out
    }
}

function Invoke-Section14 {
    if (-not (Test-SectionEnabled '14')) { return }
    Write-Host ''
    Write-Host '=== SECTION 14: Remote access & management ==='

    Invoke-Capture -Id '14.A' -Category 'Remote Access' -Information 'RDP configuration (12.J cross-evidence + service state)' `
        -Method 'registry Terminal Server + TermService' -ChecklistItems @('14.01','14.02','14.03') -Script {
        $out = @()
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
        try { $out += @(Get-Service TermService -ErrorAction Stop | Format-List Name, Status, StartType | Out-String) } catch { $out += ('(TermService not found)') }
        $out
    }

    Invoke-Capture -Id '14.B' -Category 'Remote Access' -Information 'WinRM and PowerShell Remoting configuration' `
        -Method 'winrm get config / listeners / TrustedHosts / Get-WSManCredSSP' -ChecklistItems @('14.04','14.05') -Script {
        $out = @()
        $out += ('== winrm get winrm/config ==')
        try { $out += @(& winrm.cmd get winrm/config 2>&1) } catch { $out += ('winrm get failed: ' + $_.Exception.Message) }
        $out += ('')
        $out += ('== listeners ==')
        try { $out += @(& winrm.cmd enumerate winrm/config/listener 2>&1) } catch { }
        $out += ('')
        $out += ('== TrustedHosts ==')
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN'
        $out += ('')
        $out += ('== CredSSP ==')
        try { $out += @(Get-WSManCredSSP -ErrorAction SilentlyContinue | Out-String) } catch { }
        $out += ('== WinRM service ==')
        try { $out += @(Get-Service WinRM -ErrorAction Stop | Format-List Name, Status, StartType | Out-String) } catch { $out += ('(WinRM service not found)') }
        $out
    }

    Invoke-Capture -Id '14.C' -Category 'Remote Access' -Information 'SSH server configuration' `
        -Method 'services + ssh -V + sshd_config' -ChecklistItems @('14.06') -Script {
        $out = @()
        try { $out += @(Get-Service sshd -ErrorAction Stop | Format-List Name, Status, StartType | Out-String) } catch { $out += ('(sshd service not installed)') }
        try { $out += ('ssh -V: ' + ((& ssh.exe -V 2>&1 | Out-String).Trim())) } catch { $out += ('(ssh client not on PATH)') }
        $cfg = "$env:ProgramData\ssh\sshd_config"
        $out += ('sshd_config exists: ' + (Test-Path $cfg))
        if (Test-Path $cfg) { $out += ('== sshd_config =='); $out += @(Get-Content $cfg -ErrorAction SilentlyContinue | Where-Object { $_ -notmatch '^\s*#' -and $_.Trim() }) }
        $out += ('')
        $out += ('NOTE: machine SSH configuration only; user authorized_keys and keys are NOT read.')
        $out
    }

    Invoke-Capture -Id '14.D' -Category 'Remote Access' -Information 'Remote Assistance configuration' `
        -Method 'registry Remote Assistance' -ChecklistItems @('14.07') -Script {
        Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance'
    }

    Invoke-Capture -Id '14.E' -Category 'Remote Access' -Information 'Remote management software inventory (keyword classification)' `
        -Method 'installed-app keyword filter' -Format 'Csv' -ChecklistItems @('14.08','10.13','10.14') -Script {
        $pattern = '(?i)teamviewer|anydesk|radmin|dameware|pdq|screenconnect|connectwise|splashtop|vnc|rustdesk|remote desktop|citrix|goassist|logmein|ammyy|supremo'
        Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -match $pattern } |
            Select-Object DisplayName, DisplayVersion, Publisher, InstallLocation
    }

    Invoke-Capture -Id '14.F' -Category 'Remote Access' -Information 'VPN client configuration metadata' `
        -Method 'Get-VpnConnection + rasdial + installed VPN clients' -ChecklistItems @('14.09','04.18') -Script {
        $out = @()
        try { $out += @(Get-VpnConnection -ErrorAction Stop | Format-List Name, ServerAddress, TunnelType, SplitTunneling, EncryptionLevel | Out-String) } catch { $out += ('(no user VPN connections / cmdlet failed: ' + $_.Exception.Message + ')') }
        try { $out += ('== rasdial =='); $out += @(& $Script:ExePath['rasdial.exe'] 2>&1) } catch { }
        $out += ('')
        $out += ('Installed VPN clients (inventory match):')
        Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -match '(?i)vpn|globalprotect|anyconnect|forticlient|openvpn|wireguard' } |
            ForEach-Object { $out += ('  ' + $_.DisplayName + ' ' + $_.DisplayVersion) }
        $out
    }

    Invoke-Capture -Id '14.G' -Category 'Remote Access' -Information 'Remote access firewall rules (RDP/WinRM/Remote Assistance/remote management groups)' `
        -Method 'Get-NetFirewallRule by DisplayGroup' -Format 'Csv' -ChecklistItems @('14.10','14.11') -Script {
        Get-NetFirewallRule -ErrorAction Stop |
            Where-Object { $_.DisplayGroup -match '(?i)remote desktop|remote management|winrm|remote assistance|remote event log|remote service|remote scheduled tasks|windows management instrumentation|network discovery|file and printer sharing' } |
            Select-Object DisplayName, DisplayGroup, Direction, Action, Enabled, Profile |
            Sort-Object DisplayGroup, Direction, DisplayName
    }
}
function Invoke-Section15 {
    if (-not (Test-SectionEnabled '15')) { return }
    Write-Host ''
    Write-Host '=== SECTION 15: Certificates & PKI (metadata only) ==='

    Invoke-Capture -Id '15.A' -Category 'Certificates' -Information 'Local machine certificate stores (metadata; no private keys exported)' `
        -Method 'Get-ChildItem Cert:\LocalMachine\*' -Format 'Csv' -ChecklistItems @('15.01','15.03','15.04','15.05','15.06','15.07','15.08','15.10','15.11') -Script {
        $rows = @()
        foreach ($store in @('Root', 'CA', 'AuthRoot', 'Disallowed', 'My', 'TrustedPeople', 'TrustedPublisher')) {
            $path = "Cert:\LocalMachine\$store"
            if (-not (Test-Path $path)) { continue }
            foreach ($c in (Get-ChildItem $path -ErrorAction SilentlyContinue)) { $rows += Get-CertSummaryRow -Cert $c -StoreName "LocalMachine\$store" }
        }
        $rows
    }

    Invoke-Capture -Id '15.B' -Category 'Certificates' -Information 'Current user certificate stores (metadata; no private keys exported)' `
        -Method 'Get-ChildItem Cert:\CurrentUser\*' -Format 'Csv' -ChecklistItems @('15.02','15.06','15.10','15.11') -Script {
        $rows = @()
        foreach ($store in @('Root', 'CA', 'AuthRoot', 'My', 'TrustedPeople', 'Disallowed')) {
            $path = "Cert:\CurrentUser\$store"
            if (-not (Test-Path $path)) { continue }
            foreach ($c in (Get-ChildItem $path -ErrorAction SilentlyContinue)) { $rows += Get-CertSummaryRow -Cert $c -StoreName "CurrentUser\$store" }
        }
        $rows
    }

    Invoke-Capture -Id '15.C' -Category 'Certificates' -Information 'Enterprise CA information visible to the workstation' `
        -Method 'LDAP pKIEnrollmentService + root-store CA names' -ChecklistItems @('15.03','15.14','19.22') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - enterprise CA lookup skipped' }
        $out = @()
        $cnf = ''
        try {
            $rdse = [ADSI]'LDAP://RootDSE'
            $cnf = [string]($rdse.Properties['configurationNamingContext'][0])
        } catch { }
        if ($cnf) {
            $out += ('== Enrollment services (pKIEnrollmentService) ==')
            $rows = Invoke-LdapFind -SearchBase $cnf -Filter '(objectClass=pKIEnrollmentService)' -Properties @('cn', 'dNSHostName')
            foreach ($r in $rows) {
                if ($r.PSObject.Properties.Name -contains 'LDAP_ERROR') { $out += ('LDAP error: ' + $r.LDAP_ERROR); continue }
                $out += ('CA: ' + $r.cn + '   Host: ' + $r.dNSHostName)
            }
            $out += ('')
            $out += ('== Certification authorities (certificationAuthority) ==')
            $rows2 = Invoke-LdapFind -SearchBase $cnf -Filter '(objectClass=certificationAuthority)' -Properties @('cn') -SizeLimit 50
            foreach ($r in $rows2) {
                if ($r.PSObject.Properties.Name -contains 'LDAP_ERROR') { $out += ('LDAP error: ' + $r.LDAP_ERROR); continue }
                $out += ('  ' + $r.cn)
            }
        } else { $out += ('configurationNamingContext unavailable') }
        $out += ('')
        $out += ('== CA names visible in machine Root/CA stores ==')
        foreach ($store in @('Root', 'CA')) {
            $path = "Cert:\LocalMachine\$store"
            foreach ($c in (Get-ChildItem $path -ErrorAction SilentlyContinue)) {
                if ($c.Issuer -match '(?i)CA|certificat') { $out += ('  [' + $store + '] ' + $c.Issuer) }
            }
        }
        $out
    }

    Invoke-Capture -Id '15.D' -Category 'Certificates' -Information 'Certificate templates visible via AD (authorized visibility)' `
        -Method 'LDAP CN=Certificate Templates' -ChecklistItems @('15.09','19.22') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - template lookup skipped' }
        $out = @()
        $cnf = ''
        try {
            $rdse = [ADSI]'LDAP://RootDSE'
            $cnf = [string]($rdse.Properties['configurationNamingContext'][0])
        } catch { }
        if (-not $cnf) { return 'configurationNamingContext unavailable' }
        $base = 'CN=Certificate Templates,CN=Public Key Services,CN=Services,' + $cnf
        $rows = Invoke-LdapFind -SearchBase $base -Filter '(objectClass=pKICertificateTemplate)' -Properties @('cn', 'displayName', 'msPKI-Template-Schema-Version') -SizeLimit 200
        if ($rows.Count -eq 0) { $out += ('(no templates returned / not visible)') }
        foreach ($r in $rows) {
            if ($r.PSObject.Properties.Name -contains 'LDAP_ERROR') { $out += ('LDAP error: ' + $r.LDAP_ERROR); continue }
            $out += (('  {0}  (display: {1}, schema v{2})' -f $r.cn, $r.displayName, $r.'msPKI-Template-Schema-Version'))
        }
        $out
    }

    Invoke-Capture -Id '15.E' -Category 'Certificates' -Information 'Certificate auto-enrollment configuration' `
        -Method 'registry Cryptography policy + gpresult scan' -ChecklistItems @('15.12') -Script {
        $out = @()
        foreach ($h in @('HKLM\SOFTWARE\Policies\Microsoft\Windows\Cryptography', 'HKLM\SOFTWARE\Policies\Microsoft\Cryptography', 'HKCU\SOFTWARE\Policies\Microsoft\Windows\Cryptography')) {
            $out += ('reg query ' + $h + ' /s:')
            $out += @(& $Script:ExePath['reg.exe'] query $h /s 2>&1)
            $out += ('')
        }
        $hits = Search-GpReport -Pattern 'Autoenroll|Certificate Services|certsvc'
        if ($hits.Count -gt 0) { $out += ('== gpresult HTML scan =='); $out += $hits } else { $out += ('(no auto-enrollment strings found in gpresult HTML)') }
        $out
    }

    Invoke-Capture -Id '15.F' -Category 'Certificates' -Information 'Certificate revocation endpoints (CDP/AIA URLs from certificates)' `
        -Method 'X509 extension parsing' -Format 'Csv' -ChecklistItems @('15.13') -Script {
        $rows = @()
        foreach ($scope in @('LocalMachine', 'CurrentUser')) {
            foreach ($store in @('My', 'Root', 'CA')) {
                $path = "Cert:\$scope\$store"
                if (-not (Test-Path $path)) { continue }
                foreach ($c in (Get-ChildItem $path -ErrorAction SilentlyContinue)) {
                    foreach ($ext in $c.Extensions) {
                        $type = ''
                        if ($ext.Oid.Value -eq '2.5.29.31') { $type = 'CRL-Distribution-Point' }
                        if ($ext.Oid.Value -eq '1.3.6.1.5.5.7.1.1') { $type = 'Authority-Information-Access' }
                        if ($type) {
                            $urls = [regex]::Matches($ext.Format($false), 'URL=([^\r\n]+)') | ForEach-Object { $_.Groups[1].Value.Trim() }
                            foreach ($u in $urls) {
                                $rows += [PSCustomObject]@{ Store = "$scope\$store"; Subject = $c.Subject; Type = $type; URL = $u }
                            }
                        }
                    }
                }
            }
        }
        if ($rows.Count -eq 0) { $rows += [PSCustomObject]@{ Store = ''; Subject = '(no CDP/AIA URLs found in scanned stores)'; Type = ''; URL = '' } }
        $rows
    }
}

function Invoke-Section16 {
    if (-not (Test-SectionEnabled '16')) { return }
    Write-Host ''
    Write-Host '=== SECTION 16: Event logs & audit ==='

    Invoke-Capture -Id '16.A' -Category 'Event Logs & Audit' -Information 'Audit policy configuration (auditpol all categories)' `
        -Method 'auditpol /get /category:*' -ChecklistItems @('16.17','06.12') -Script {
        & $Script:ExePath['auditpol.exe'] /get /category:*
    }

    Invoke-Capture -Id '16.B' -Category 'Event Logs & Audit' -Information 'Event log inventory, retention and size configuration' `
        -Method 'Get-WinEvent -ListLog' -Format 'Csv' -ChecklistItems @('16.18','16.19') -Script {
        Get-WinEvent -ListLog * -ErrorAction SilentlyContinue |
            Select-Object LogName, IsEnabled, RecordCount, MaximumSizeInBytes, LogMode, IsLogFull, LogType |
            Sort-Object LogName
    }

    $logs = @(
        @{ Log = 'Security'; Id = '16.C1'; Items = @('16.01'); Sens = 'Restricted' },
        @{ Log = 'System'; Id = '16.C2'; Items = @('16.02'); Sens = 'Restricted' },
        @{ Log = 'Application'; Id = '16.C3'; Items = @('16.03'); Sens = 'Restricted' },
        @{ Log = 'Windows PowerShell'; Id = '16.C4'; Items = @('16.04'); Sens = 'Internal' },
        @{ Log = 'Microsoft-Windows-PowerShell/Operational'; Id = '16.C5'; Items = @('16.04'); Sens = 'Internal' },
        @{ Log = 'Microsoft-Windows-Windows Defender/Operational'; Id = '16.C6'; Items = @('16.05'); Sens = 'Internal' },
        @{ Log = 'Microsoft-Windows-GroupPolicy/Operational'; Id = '16.C7'; Items = @('16.06'); Sens = 'Internal' },
        @{ Log = 'Microsoft-Windows-TaskScheduler/Operational'; Id = '16.C8'; Items = @('16.07'); Sens = 'Internal' },
        @{ Log = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id = '16.C9'; Items = @('16.08'); Sens = 'Restricted' },
        @{ Log = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Id = '16.C10'; Items = @('16.08'); Sens = 'Restricted' },
        @{ Log = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'; Id = '16.C11'; Items = @('16.09'); Sens = 'Internal' },
        @{ Log = 'Microsoft-Windows-DNS-Client/Operational'; Id = '16.C12'; Items = @('16.10'); Sens = 'Internal' },
        @{ Log = 'Microsoft-Windows-WLAN-AutoConfig/Operational'; Id = '16.C13'; Items = @('16.11'); Sens = 'Internal' },
        @{ Log = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = '16.C14'; Items = @('16.12', '16.13'); Sens = 'Internal' },
        @{ Log = 'Microsoft-Windows-AppLocker/EXE and DLL'; Id = '16.C15'; Items = @('16.14'); Sens = 'Internal' },
        @{ Log = 'Microsoft-Windows-AppLocker/MSI and Script'; Id = '16.C16'; Items = @('16.14'); Sens = 'Internal' },
        @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = '16.C17'; Items = @('16.15'); Sens = 'Internal' }
    )
    foreach ($l in $logs) {
        Export-EventLogBounded -LogName $l.Log -Id $l.Id -ChecklistItems $l.Items -Sensitivity $l.Sens
    }

    Invoke-Capture -Id '16.D' -Category 'Event Logs & Audit' -Information 'Log forwarding (WEF) and SIEM integration indicators' `
        -Method 'registry EventForwarding + wecutil + agent heuristics' -ChecklistItems @('16.20','16.21','16.16') -Script {
        $out = @()
        $out += ('== Event Forwarding registry ==')
        $out += @(& $Script:ExePath['reg.exe'] query 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding' /s 2>&1)
        $out += ('')
        $out += ('== wecutil es (subscriptions; requires elevation) ==')
        try { $out += @(& $Script:ExePath['wecutil.exe'] es 2>&1) } catch { }
        $out += ('')
        $out += ('== SIEM/forwarder service & process indicators ==')
        $pattern = '(?i)splunk|qradar|sentinel|logrhythm|graylog|elastic|winlogbeat|filebeat|nxlog|syslog|wazuh|sysmon|tanium|velociraptor|defender|mssense'
        $out += @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { ($_.Name -match $pattern) -or ($_.DisplayName -match $pattern) } |
            Format-Table Name, DisplayName, State, StartMode -AutoSize | Out-String -Width 250)
        $out
    }
}

function Invoke-Section17 {
    if (-not (Test-SectionEnabled '17')) { return }
    Write-Host ''
    Write-Host '=== SECTION 17: Browser & internet security ==='

    Invoke-Capture -Id '17.A' -Category 'Browser' -Information 'Browser enterprise policies (Chrome/Edge/Firefox registry trees)' `
        -Method 'reg query policy trees' -ChecklistItems @('17.03','17.07','17.08','17.09','17.10') -Script {
        $out = @()
        foreach ($hive in @(
                'HKLM\SOFTWARE\Policies\Google\Chrome',
                'HKCU\SOFTWARE\Policies\Google\Chrome',
                'HKLM\SOFTWARE\Policies\Microsoft\Edge',
                'HKCU\SOFTWARE\Policies\Microsoft\Edge',
                'HKLM\SOFTWARE\Policies\Mozilla\Firefox',
                'HKCU\SOFTWARE\Policies\Mozilla\Firefox',
                'HKLM\SOFTWARE\Policies\Chromium'
            )) {
            $out += ('== reg query ' + $hive + ' /s ==')
            $out += @(& $Script:ExePath['reg.exe'] query $hive /s 2>&1)
            $out += ('')
        }
        $out += ('Policies of interest: DownloadRestrictions, DownloadDirectory, SafeBrowsing*, PasswordManagerEnabled,')
        $out += ('Update*, ExtensionInstallForcelist, ExtensionInstallBlocklist/Allowlist, ProxyMode, CertificateTransparency.')
        $out
    }

    Invoke-Capture -Id '17.B' -Category 'Browser' -Information 'Browser extension inventory (policy lists + optional profile metadata)' `
        -Method 'policy extension lists' -ChecklistItems @('17.04') -Script {
        $out = @()
        $out += ('== Policy-driven extension lists (Forcelist / Allowed / Blocked) ==')
        foreach ($hive in @(
                'HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist',
                'HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallAllowlist',
                'HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallBlocklist',
                'HKLM\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist',
                'HKLM\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallAllowlist',
                'HKLM\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallBlocklist'
            )) {
            $q = @(& $Script:ExePath['reg.exe'] query $hive 2>&1 | Where-Object { $_ -notmatch 'END OF|HKEY_' })
            if ($q.Count -gt 0) { $out += ('== ' + $hive + ' =='); $out += $q }
        }
        if ($IncludeBrowserProfileMetadata) {
            $out += ('')
            $out += ('== Installed extensions from profiles (metadata: name/version only; opt-in) ==')
            $roots = @("$env:LOCALAPPDATA\Google\Chrome\User Data", "$env:LOCALAPPDATA\Microsoft\Edge\User Data")
            foreach ($root in $roots) {
                if (-not (Test-Path $root)) { continue }
                Get-ChildItem $root -Filter 'Extensions' -Directory -Recurse -Depth 2 -ErrorAction SilentlyContinue | ForEach-Object {
                    Get-ChildItem $_.FullName -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                        $mf = Get-ChildItem $_.FullName -Filter 'manifest.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
                        if ($mf) {
                            try {
                                $j = Get-Content $mf.FullName -Raw -ErrorAction Stop | ConvertFrom-Json
                                $out += (('  {0} : {1} (v{2})' -f $mf.Directory.Name, $j.name, $j.version))
                            } catch { }
                        }
                    }
                }
            }
        } else {
            $out += ('')
            $out += ('Profile-based extension enumeration was skipped (run with -IncludeBrowserProfileMetadata to include name/version metadata; no browsing data is ever read).')
        }
        $out
    }

    Invoke-Capture -Id '17.C' -Category 'Browser' -Information 'Browser proxy and certificate-related configuration summary' `
        -Method 'registry Internet Settings + policy keys' -ChecklistItems @('17.05','17.06') -Script {
        $out = @()
        $out += ('== HKCU Internet Settings ==')
        $out += Get-RegAllValues 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        $out += ('')
        $out += ('== Chrome/Edge policy proxy & cert keys ==')
        foreach ($hive in @('HKLM\SOFTWARE\Policies\Google\Chrome', 'HKLM\SOFTWARE\Policies\Microsoft\Edge')) {
            $q = @(& $Script:ExePath['reg.exe'] query $hive /s 2>&1 | Select-String -Pattern 'Proxy|Certificate|SSLPort|TLS')
            if ($q.Count -gt 0) { $out += ('== ' + $hive + ' (proxy/cert lines) =='); $out += @($q | ForEach-Object { $_.Line }) }
        }
        $out
    }

    Invoke-Capture -Id '17.D' -Category 'Browser' -Information 'Browser isolation / secure web gateway indicators' `
        -Method 'installed-app keyword filter + adapter check' -ChecklistItems @('17.11') -Script {
        $pattern = '(?i)zscaler|netskope|cloudflare warp|menlo|island|apprivat|symantec wss|forcepoint|web gateway|cisco umbrella|secure web'
        $out = @()
        Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -match $pattern } |
            ForEach-Object { $out += ('App: ' + $_.DisplayName + ' ' + $_.DisplayVersion) }
        Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -match $pattern } |
            ForEach-Object { $out += ('Adapter: ' + $_.Name + ' - ' + $_.InterfaceDescription) }
        if ($out.Count -eq 0) { $out += ('(no browser isolation / secure web gateway indicators found)') }
        $out
    }
}

function Invoke-Section18 {
    if (-not (Test-SectionEnabled '18')) { return }
    Write-Host ''
    Write-Host '=== SECTION 18: Patch management ==='

    Invoke-Capture -Id '18.A' -Category 'Patch Management' -Information 'Installed Windows updates (hotfix inventory)' `
        -Method 'Get-HotFix' -Format 'Csv' -ChecklistItems @('18.01') -Script {
        Get-HotFix -ErrorAction SilentlyContinue | Select-Object HotFixID, Description, InstalledOn, InstalledBy | Sort-Object InstalledOn
    }

    Invoke-Capture -Id '18.B' -Category 'Patch Management' -Information 'Latest updates summary (cumulative-update identification hint)' `
        -Method 'Get-HotFix sorted' -ChecklistItems @('18.02','18.03') -Script {
        $out = @()
        $hf = @(Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending)
        $out += (('Total hotfixes: {0}' -f $hf.Count))
        $out += ('== 10 most recent ==')
        $out += @($hf | Select-Object -First 10 | Format-Table HotFixID, Description, InstalledOn, InstalledBy -AutoSize | Out-String -Width 200)
        $out += ('OS build from CIM: ' + (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue | ForEach-Object { '{0} build {1}' -f $_.Caption, $_.BuildNumber }))
        $out += ('NOTE: identify the latest cumulative update and patch level by mapping the newest KB against the OS build (offline/UVD).')
        $out
    }

    Invoke-Capture -Id '18.C' -Category 'Patch Management' -Information 'Pending updates / reboot-required indicators' `
        -Method 'registry reboot keys (+ optional online check)' -ChecklistItems @('18.04','18.05') -Script {
        $out = @()
        $out += ('== Reboot-required indicators ==')
        $out += ('HKLM WindowsUpdate RebootRequired exists : ' + (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'))
        $out += ('HKLM CBS RebootPending exists            : ' + (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'))
        $out += ('HKLM CBS PackagesPending exists          : ' + (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending'))
        $out += ('PendingFileRenameOperations present      : ' + (($null -ne (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction SilentlyContinue).PendingFileRenameOperations)))
        $out += ('')
        if ($IncludeOnlineUpdateCheck) {
            $out += ('== Online update search (opt-in; contacts Microsoft Update) ==')
            try {
                $session = New-Object -ComObject Microsoft.Update.Session
                $searcher = $session.CreateUpdateSearcher()
                $result = $searcher.Search("IsInstalled=0 and Type='Software'")
                $out += (('Missing updates found: {0}' -f $result.Updates.Count))
                foreach ($u in $result.Updates) { $out += ('  ' + $u.Title) }
            } catch { $out += ('Online update search failed: ' + $_.Exception.Message) }
        } else {
            $out += ('Online "missing updates" search skipped (opt-in with -IncludeOnlineUpdateCheck).')
        }
        $out
    }

    Invoke-Capture -Id '18.D' -Category 'Patch Management' -Information 'Windows Update configuration' `
        -Method 'registry AU/policies' -ChecklistItems @('18.06') -Script {
        $out = @()
        foreach ($h in @('HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU', 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update')) {
            $out += ('reg query ' + $h + ' /s:')
            $out += @(& $Script:ExePath['reg.exe'] query $h /s 2>&1)
            $out += ('')
        }
        $out
    }

    Invoke-Capture -Id '18.E' -Category 'Patch Management' -Information 'Driver inventory (for offline vulnerable-driver analysis)' `
        -Method 'driverquery /v /fo csv + Win32_SystemDriver' -ChecklistItems @('18.10') -Script {
        $out = @()
        $out += ('== driverquery /v /fo csv ==')
        try { $out += @(& $Script:ExePath['driverquery.exe'] /v /fo csv 2>&1) } catch { $out += ('driverquery failed: ' + $_.Exception.Message) }
        $out += ('')
        $out += ('== Win32_SystemDriver (name, path, state) ==')
        $out += @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue |
            Select-Object Name, DisplayName, State, StartMode, PathName | Sort-Object Name)
        $out += ('')
        $out += ('NOTE: compare this inventory offline against known-vulnerable driver lists (e.g., Microsoft vulnerable-driver blocklist, LOLDrivers) - no online lookups are performed here.')
        $out
    }

    Invoke-Capture -Id '18.F' -Category 'Patch Management' -Information 'Patch/baseline posture notes and computed baseline snapshot' `
        -Method 'computed from collected settings' -ChecklistItems @('18.07', '18.08', '18.09', '18.11', '18.12', '18.13') -Script {
        $out = @()
        $out += ('== Computed baseline snapshot (key checks) ==')
        $uac = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue)
        $out += ('UAC EnableLUA                  : ' + $uac.EnableLUA + '   (1 = UAC on)')
        $out += ('UAC ConsentPromptBehaviorAdmin : ' + $uac.ConsentPromptBehaviorAdmin + '   (0 = silent elevate - weak; 2/5 = prompt)')
        $lsa = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue)
        $out += ('LSA RunAsPPL                   : ' + $lsa.RunAsPPL + '   (1 = LSASS PPL on)')
        $out += ('Credential Guard LsaCfgFlags   : ' + $lsa.LsaCfgFlags + '   (1 = enabled)')
        $wdigest = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -ErrorAction SilentlyContinue)
        $out += ('WDigest UseLogonCredential     : ' + $wdigest.UseLogonCredential + '   (1 = plaintext in LSASS - weak)')
        $winlogon = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue)
        $out += ('CachedLogonsCount              : ' + $winlogon.CachedLogonsCount)
        $rdp = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue)
        $out += ('RDP fDenyTSConnections         : ' + $rdp.fDenyTSConnections + '   (0 = RDP enabled)')
        $out += ('RDP NLA UserAuthentication     : ' + $rdp.UserAuthentication + '   (1 = NLA enforced)')
        try {
            $smb = Get-SmbClientConfiguration -ErrorAction Stop
            $out += ('SMB client RequireSecuritySignature : ' + $smb.RequireSecuritySignature)
            $out += ('SMB client EncryptData              : ' + $smb.EncryptData)
        } catch { $out += ('SMB client config unavailable') }
        $mp = $null
        try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { }
        if ($mp) {
            $out += ('Defender AV enabled            : ' + $mp.AntivirusEnabled)
            $out += ('Defender real-time             : ' + $mp.RealTimeProtectionEnabled)
            $out += ('Defender tamper protection     : ' + $mp.IsTamperProtected)
        }
        try { $out += ('AppLocker AppIDSvc status      : ' + (Get-Service AppIDSvc -ErrorAction Stop).Status) } catch { $out += ('AppIDSvc not present') }
        $pslog = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -ErrorAction SilentlyContinue)
        $out += ('PS ScriptBlockLogging          : ' + $pslog.EnableScriptBlockLogging)
        $aie = (Get-ItemProperty 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' -ErrorAction SilentlyContinue).AlwaysInstallElevated
        $aie2 = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' -ErrorAction SilentlyContinue).AlwaysInstallElevated
        $out += ('AlwaysInstallElevated HKCU     : ' + $aie + '   HKLM: ' + $aie2 + '   (both must be 1 to be a finding)')
        $out += ('')
        $out += ('== Offline-analysis pointers (this collector deliberately does not fetch vulnerability data) ==')
        $out += ('- 10.A uninstall inventory  -> map versions to CVEs / EOL status offline.')
        $out += ('- 18.E driver inventory     -> compare against known-vulnerable driver lists offline.')
        $out += ('- Audit/AV/UAC/SMB settings -> compare against CIS/Microsoft security baselines offline.')
        $out
    }
}

function Invoke-Section19 {
    if (-not (Test-SectionEnabled '19')) { return }
    Write-Host ''
    Write-Host '=== SECTION 19: AD enumeration (availability & authorized visibility) ==='

    Invoke-Capture -Id '19.A' -Category 'AD Enumeration' -Information 'Domain/forest overview, DCs, GCs, trusts, functional levels' `
        -Method '.NET ADSI + nltest' -ChecklistItems @('19.05','19.08','19.09','19.18','19.19') `
        -Script { Get-DomainForestInfo }

    Invoke-Capture -Id '19.B' -Category 'AD Enumeration' -Information 'Domain users - count and authorized sample' `
        -Method ('LDAP (objectCategory=person), sample {0}' -f $Script:AdSampleSize) -ChecklistItems @('19.01') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - skipped' }
        $all = Invoke-LdapFind -Filter '(objectCategory=person)' -Properties @('sAMAccountName', 'displayName', 'userAccountControl', 'lastLogonTimestamp', 'pwdLastSet', 'adminCount')
        $err = @($all | Where-Object { $_.PSObject.Properties.Name -contains 'LDAP_ERROR' })
        if ($err.Count -gt 0) { return 'LDAP error: ' + $err[0].LDAP_ERROR }
        $out = @()
        $out += (('Total user objects visible: {0}' -f $all.Count))
        $out += (('Sample (first {0}, name/description-level metadata only):' -f $Script:AdSampleSize))
        $sample = @($all | Select-Object -First $Script:AdSampleSize)
        foreach ($r in $sample) {
            $out += (('  {0,-25} {1,-30} UAC={2}' -f $r.sAMAccountName, $r.displayName, (Convert-UacToString ([int]($r.userAccountControl)))))
        }
        $out += ('')
        $out += ('Last-logon/pwdLastSet values are converted for the sample rows in the raw LDAP output above.')
        $out
    }

    Invoke-Capture -Id '19.C' -Category 'AD Enumeration' -Information 'Domain groups - count, sample and nested-relationship view' `
        -Method 'LDAP (objectCategory=group)' -Sensitivity 'Confidential' -ChecklistItems @('19.02', '19.03') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - skipped' }
        $all = @(Invoke-LdapFind -Filter '(objectCategory=group)' -Properties @('sAMAccountName', 'description', 'distinguishedName', 'member', 'groupType'))
        $bad = @($all | Where-Object { Test-LdapRowError $_ })
        if ($bad.Count -gt 0) { return ('LDAP error: ' + $bad[0].LDAP_ERROR) }
        $good = @($all | Where-Object { -not (Test-LdapRowError $_) })
        $groupDns = @{}
        foreach ($r in $good) { if ($r.distinguishedName) { $groupDns[[string]$r.distinguishedName] = $true } }
        $out = @()
        $out += ('Total group objects visible: {0}' -f $good.Count)
        $nestedGroups = @($good | Where-Object { @(@(([string]$_.member) -split '; ') | Where-Object { $groupDns.ContainsKey($_) }).Count -gt 0 })
        $out += ('Groups that contain at least one nested group: {0}' -f $nestedGroups.Count)
        $out += ''
        $out += '== Sample (first 50; name / scope+type / description) =='
        foreach ($r in ($good | Select-Object -First 50)) {
            $gt = 0; try { $gt = [int]$r.groupType } catch { }
            $scope = if ($gt -band 0x2) { 'Global' } elseif ($gt -band 0x4) { 'DomainLocal' } elseif ($gt -band 0x8) { 'Universal' } else { '' }
            $kind = if ($gt -band 0x200) { 'Security' } else { 'Distribution' }
            $out += ('  {0,-35} {1,-22} {2}' -f $r.sAMAccountName, ('{0} {1}' -f $scope, $kind), $r.description)
        }
        $out += ''
        $out += '== Nested membership map for the first 40 groups ([nested] = the member is itself a group) =='
        foreach ($r in ($good | Select-Object -First 40)) {
            if (-not $r.member) { $out += ('  {0} : (no members returned)' -f $r.sAMAccountName); continue }
            $members = @(([string]$r.member) -split '; ')
            $nested = @($members | Where-Object { $groupDns.ContainsKey($_) })
            $out += ('  {0} : {1} member(s), {2} nested group(s)' -f $r.sAMAccountName, $members.Count, $nested.Count)
            foreach ($nd in ($nested | Select-Object -First 10)) { $out += ('      [nested] {0}' -f $nd) }
        }
        $out
    }
    Invoke-Capture -Id '19.D' -Category 'AD Enumeration' -Information 'Domain computers - count and sample (with OS and DC flags)' `
        -Method 'LDAP (objectCategory=computer)' -ChecklistItems @('19.04', '19.05') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - skipped' }
        $all = Invoke-LdapFind -Filter '(objectCategory=computer)' -Properties @('sAMAccountName', 'operatingSystem', 'operatingSystemVersion', 'userAccountControl')
        $err = @($all | Where-Object { $_.PSObject.Properties.Name -contains 'LDAP_ERROR' })
        if ($err.Count -gt 0) { return 'LDAP error: ' + $err[0].LDAP_ERROR }
        $out = @()
        $out += (('Total computer objects visible: {0}' -f $all.Count))
        $dcs = @($all | Where-Object { ([int]($_.userAccountControl)) -band 0x2000 })
        $out += (('Domain controllers (SERVER_TRUST_ACCOUNT flag): {0}' -f $dcs.Count))
        foreach ($d in $dcs) { $out += ('  DC: ' + $d.sAMAccountName) }
        $out += (('Sample computers (first {0}):' -f $Script:AdSampleSize))
        foreach ($r in (@($all) | Select-Object -First $Script:AdSampleSize)) {
            $out += (('  {0,-30} {1} {2}' -f $r.sAMAccountName, $r.operatingSystem, $r.operatingSystemVersion))
        }
        $out
    }

    Invoke-Capture -Id '19.E' -Category 'AD Enumeration' -Information 'Organizational Units (with GPO links)' `
        -Method 'LDAP (objectCategory=organizationalUnit)' -ChecklistItems @('19.06') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - skipped' }
        $all = Invoke-LdapFind -Filter '(objectCategory=organizationalUnit)' -Properties @('distinguishedName', 'description', 'gPLink')
        $err = @($all | Where-Object { $_.PSObject.Properties.Name -contains 'LDAP_ERROR' })
        if ($err.Count -gt 0) { return 'LDAP error: ' + $err[0].LDAP_ERROR }
        $out = @()
        $out += (('Total OUs visible: {0}' -f $all.Count))
        foreach ($r in (@($all) | Select-Object -First $Script:AdQueryLimit)) {
            $gplink = if ($r.gPLink) { ' [GPO-linked]' } else { '' }
            $out += (('  {0}{1}' -f $r.distinguishedName, $gplink))
        }
        $out
    }

    Invoke-Capture -Id '19.F' -Category 'AD Enumeration' -Information 'Group Policy Objects (LDAP groupPolicyContainer)' `
        -Method 'LDAP' -ChecklistItems @('19.07') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - skipped' }
        $all = Invoke-LdapFind -Filter '(objectCategory=groupPolicyContainer)' -Properties @('displayName', 'whenChanged', 'distinguishedName')
        $err = @($all | Where-Object { $_.PSObject.Properties.Name -contains 'LDAP_ERROR' })
        if ($err.Count -gt 0) { return 'LDAP error: ' + $err[0].LDAP_ERROR }
        $out = @()
        $out += (('Total GPO objects visible: {0}' -f $all.Count))
        foreach ($r in (@($all) | Sort-Object displayName | Select-Object -First $Script:AdQueryLimit)) {
            $out += (('  {0}   (changed: {1})' -f $r.displayName, $r.whenChanged))
        }
        $out
    }

    Invoke-Capture -Id '19.G' -Category 'AD Enumeration' -Information 'Service accounts & SPNs (count + sample)' `
        -Method 'LDAP (servicePrincipalName=*)' -ChecklistItems @('19.10', '19.15') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - skipped' }
        $all = Invoke-LdapFind -Filter '(servicePrincipalName=*)' -Properties @('sAMAccountName', 'servicePrincipalName', 'userAccountControl')
        $err = @($all | Where-Object { $_.PSObject.Properties.Name -contains 'LDAP_ERROR' })
        if ($err.Count -gt 0) { return 'LDAP error: ' + $err[0].LDAP_ERROR }
        $out = @()
        $out += (('Objects with SPNs visible: {0}' -f $all.Count))
        $out += (('Sample (first {0}):' -f $Script:AdSampleSize))
        foreach ($r in (@($all) | Select-Object -First $Script:AdSampleSize)) {
            $out += (('  {0}:' -f $r.sAMAccountName))
            foreach ($spn in (($r.servicePrincipalName -split '; '))) { $out += ('    ' + $spn) }
            $out += ('    UAC: ' + (Convert-UacToString ([int]($r.userAccountControl))))
        }
        $out
    }

    Invoke-Capture -Id '19.H' -Category 'AD Enumeration' -Information 'Managed Service Accounts and gMSAs' `
        -Method 'LDAP' -ChecklistItems @('19.11', '19.12') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - skipped' }
        $out = @()
        $out += ('== sMSA (msDS-ManagedServiceAccount) ==')
        $rows = Invoke-LdapFind -Filter '(objectClass=msDS-ManagedServiceAccount)' -Properties @('sAMAccountName', 'distinguishedName')
        foreach ($r in $rows) {
            if ($r.PSObject.Properties.Name -contains 'LDAP_ERROR') { $out += ('LDAP error: ' + $r.LDAP_ERROR); continue }
            $out += ('  ' + $r.sAMAccountName + '   ' + $r.distinguishedName)
        }
        $out += ('')
        $out += ('== gMSA (msDS-GroupManagedServiceAccount) ==')
        $rows2 = Invoke-LdapFind -Filter '(objectClass=msDS-GroupManagedServiceAccount)' -Properties @('sAMAccountName', 'distinguishedName')
        foreach ($r in $rows2) {
            if ($r.PSObject.Properties.Name -contains 'LDAP_ERROR') { $out += ('LDAP error: ' + $r.LDAP_ERROR); continue }
            $out += ('  ' + $r.sAMAccountName + '   ' + $r.distinguishedName)
        }
        $out += ('')
        $out += ('NOTE: only account names are recorded; gMSA password blobs are NOT collected.')
        $out
    }

    Invoke-Capture -Id '19.I' -Category 'AD Enumeration' -Information 'Privileged group members (authorized visibility)' `
        -Method 'LDAP well-known groups' -ChecklistItems @('19.13') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - skipped' }
        $out = @()
        $groups = @('Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators', 'Backup Operators', 'Server Operators', 'Print Operators', 'Group Policy Creator Owners', 'DnsAdmins', 'Protected Users')
        foreach ($g in $groups) {
            $rows = Invoke-LdapFind -Filter ("(&(objectCategory=group)(sAMAccountName={0}))" -f $g) -Properties @('sAMAccountName', 'member', 'distinguishedName')
            $found = $false
            foreach ($r in $rows) {
                if ($r.PSObject.Properties.Name -contains 'LDAP_ERROR') { continue }
                $found = $true
                $out += (('== {0} ({1}) ==' -f $r.sAMAccountName, $r.distinguishedName))
                if ($r.member) {
                    foreach ($m in (($r.member -split '; '))) { $out += ('  ' + $m) }
                } else { $out += ('  (no members returned / not visible)') }
            }
            if (-not $found) { $out += (('== {0} == (group not visible)' -f $g)) }
            $out += ('')
        }
        $out
    }

    Invoke-Capture -Id '19.J' -Category 'AD Enumeration' -Information 'Delegation configuration (unconstrained/RBCD/allowed-to-delegate)' `
        -Method 'LDAP UAC bit queries' -ChecklistItems @('19.14') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - skipped' }
        $out = @()
        $out += ('== TRUSTED_FOR_DELEGATION (unconstrained delegation) ==')
        $rows = Invoke-LdapFind -Filter '(userAccountControl:1.2.840.113556.1.4.803:=524288)' -Properties @('sAMAccountName', 'userAccountControl')
        foreach ($r in $rows) {
            if ($r.PSObject.Properties.Name -contains 'LDAP_ERROR') { $out += ('LDAP error: ' + $r.LDAP_ERROR); continue }
            $out += ('  ' + $r.sAMAccountName)
        }
        $out += ('')
        $out += ('== TRUSTED_TO_AUTH_FOR_DELEGATION (protocol transition) ==')
        $rows2 = Invoke-LdapFind -Filter '(userAccountControl:1.2.840.113556.1.4.803:=16777216)' -Properties @('sAMAccountName', 'userAccountControl')
        foreach ($r in $rows2) {
            if ($r.PSObject.Properties.Name -contains 'LDAP_ERROR') { $out += ('LDAP error: ' + $r.LDAP_ERROR); continue }
            $out += ('  ' + $r.sAMAccountName)
        }
        $out += ('')
        $out += ('== Objects with msDS-AllowedToDelegateTo (RBCD/resource-based) ==')
        $rows3 = Invoke-LdapFind -Filter '(msDS-AllowedToDelegateTo=*)' -Properties @('sAMAccountName', 'msDS-AllowedToDelegateTo')
        foreach ($r in $rows3) {
            if ($r.PSObject.Properties.Name -contains 'LDAP_ERROR') { $out += ('LDAP error: ' + $r.LDAP_ERROR); continue }
            $out += (('  {0} -> {1}' -f $r.sAMAccountName, $r.'msDS-AllowedToDelegateTo'))
        }
        $out
    }

    Invoke-Capture -Id '19.K' -Category 'AD Enumeration' -Information 'Domain password & Kerberos policies (LDAP domain object)' `
        -Method 'LDAP' -ChecklistItems @('19.16') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - skipped' }
        $rows = Invoke-LdapFind -Filter '(objectClass=domainDNS)' `
            -Properties @('distinguishedName','maxPwdAge','minPwdAge','minPwdLength','pwdHistoryLength','pwdProperties','lockoutDuration','lockoutObservationWindow','lockoutThreshold','maxTicketAge','maxRenewAge','maxServiceTicketAge','maxClockSkew')
        $out = @()
        foreach ($r in $rows) {
            if ($r.PSObject.Properties.Name -contains 'LDAP_ERROR') { $out += ('LDAP error: ' + $r.LDAP_ERROR); continue }
            $out += @($r | Format-List | Out-String)
            $out += ('Durations above are negative-FILETIME (ticks); see 02.E evidence for human-readable decode.')
        }
        $out
    }

    Invoke-Capture -Id '19.L' -Category 'AD Enumeration' -Information 'Fine-Grained Password Policies (PSO container)' `
        -Method 'LDAP' -ChecklistItems @('19.17') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - skipped' }
        $out = @()
        $nc = ''
        try { $nc = [string](([ADSI]'LDAP://RootDSE').Properties['defaultNamingContext'][0]) } catch { }
        if (-not $nc) { return 'defaultNamingContext unavailable' }
        $rows = Invoke-LdapFind -SearchBase ('CN=Password Settings Container,CN=System,' + $nc) -Filter '(objectClass=msDS-PasswordSettings)' `
            -Properties @('cn', 'msDS-PasswordSettingsPrecedence', 'msDS-PSOAppliesTo', 'msDS-MinimumPasswordLength', 'msDS-PasswordComplexityEnabled', 'msDS-LockoutThreshold')
        if ($rows.Count -eq 0) { $out += ('(no PSOs returned / not visible)') }
        foreach ($r in $rows) {
            if ($r.PSObject.Properties.Name -contains 'LDAP_ERROR') { $out += ('LDAP error: ' + $r.LDAP_ERROR); continue }
            $out += @($r | Format-List | Out-String)
        }
        $out
    }

    Invoke-Capture -Id '19.M' -Category 'AD Enumeration' -Information 'LDAP configuration (rootDSE capabilities + server signing probe)' `
        -Method '[ADSI] rootDSE + unsigned SASL-negotiate probe' -NoAccessScan -ChecklistItems @('19.20') -Script {
        $out = @()
        $out += Get-RootDse
        $out += ''
        $out += Test-LdapServerSigning -Server (Get-FirstDomainControllerName)
        $out
    }
    Invoke-Capture -Id '19.N' -Category 'AD Enumeration' -Information 'Domain replication configuration (requires DC/RSAT access)' `
        -Method 'repadmin /showrepl attempt' -ChecklistItems @('19.21') -Script {
        $out = @()
        if (Get-Command $Script:ExePath['repadmin.exe'] -ErrorAction SilentlyContinue) {
            $out += @(& $Script:ExePath['repadmin.exe'] /showrepl 2>&1)
        } else {
            $out += ('repadmin.exe not available on this workstation (RSAT not installed).')
            $out += ('Replication visibility is a DC-side capability; record availability and defer to the authorized DC phase.')
        }
        $out
    }

    Invoke-Capture -Id '19.O' -Category 'AD Enumeration' -Information 'AD CS infrastructure (enrollment services + CAs)' `
        -Method 'LDAP (configuration naming context)' -ChecklistItems @('19.22') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - skipped' }
        $out = @()
        $cnf = ''
        try { $cnf = [string](([ADSI]'LDAP://RootDSE').Properties['configurationNamingContext'][0]) } catch { }
        if (-not $cnf) { return 'configurationNamingContext unavailable' }
        $out += ('== pKIEnrollmentService (issuing CAs) ==')
        $rows = Invoke-LdapFind -SearchBase $cnf -Filter '(objectClass=pKIEnrollmentService)' -Properties @('cn', 'dNSHostName')
        foreach ($r in $rows) {
            if ($r.PSObject.Properties.Name -contains 'LDAP_ERROR') { $out += ('LDAP error: ' + $r.LDAP_ERROR); continue }
            $out += ('  ' + $r.cn + '   ' + $r.dNSHostName)
        }
        $out += ('')
        $out += ('== certificationAuthority (CA hierarchy) ==')
        $rows2 = Invoke-LdapFind -SearchBase $cnf -Filter '(objectClass=certificationAuthority)' -Properties @('cn') -SizeLimit 50
        foreach ($r in $rows2) {
            if ($r.PSObject.Properties.Name -contains 'LDAP_ERROR') { $out += ('LDAP error: ' + $r.LDAP_ERROR); continue }
            $out += ('  ' + $r.cn)
        }
        $out
    }

    Invoke-Capture -Id '19.P' -Category 'AD Enumeration' -Information 'LAPS deployment indicators (schema attribute existence - no password values)' `
        -Method 'LDAP schema query (attribute names only)' -ChecklistItems @('19.23') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - skipped' }
        $out = @()
        $cnf = Get-ConfigNamingContext
        if (-not $cnf) { return 'configurationNamingContext unavailable (see 02.H rootDSE evidence)' }
        $rows = @(Invoke-LdapFind -SearchBase ('CN=Schema,' + $cnf) -Filter '(|(lDAPDisplayName=ms-Mcs-AdmPwd)(lDAPDisplayName=ms-Mcs-AdmPwdExpirationTime)(lDAPDisplayName=msLAPS-Password)(lDAPDisplayName=msLAPS-EncryptedPassword)(lDAPDisplayName=msLAPS-PasswordExpirationTime))' -Properties @('lDAPDisplayName', 'name'))
        $bad = @($rows | Where-Object { Test-LdapRowError $_ })
        if ($bad.Count -gt 0) { return ('LDAP error: ' + $bad[0].LDAP_ERROR) }
        $found = @($rows | Where-Object { $_.lDAPDisplayName })
        $out += 'Schema attributes present (names only - attribute VALUES are never read by this collector):'
        if ($found.Count -gt 0) {
            foreach ($r in $found) {
                $flavor = if ([string]$r.lDAPDisplayName -match '(?i)^ms-') { 'legacy Microsoft LAPS (ms-Mcs-*)' } else { 'Windows LAPS (msLAPS-*)' }
                $out += ('  {0,-36} => {1}' -f $r.lDAPDisplayName, $flavor)
            }
            $out += '=> LAPS schema extensions exist in AD (deployment indicator).'
        } else {
            $out += '  (none - no legacy or Windows LAPS schema attributes found, or the schema is not visible)'
        }
        $out += ''
        $out += '== gpresult HTML scan for LAPS policy presence =='
        $hits = Search-GpReport -Pattern 'LAPS|AdmPwd'
        if ($hits.Count -gt 0) { $out += $hits } else { $out += ('(no LAPS strings in gpresult HTML)') }
        $out
    }
    Invoke-Capture -Id '19.Q' -Category 'AD Enumeration' -Information 'Defender for Identity / ATA deployment indicators' `
        -Method 'LDAP SPN search + gpresult scan' -ChecklistItems @('19.24') -Script {
        if (-not $Script:IsDomainJoined) { return '[NOT DOMAIN JOINED] - skipped' }
        $out = @()
        $rows = Invoke-LdapFind -Filter '(|(servicePrincipalName=*AATP*)(servicePrincipalName=*MDI*))' -Properties @('sAMAccountName', 'servicePrincipalName') -SizeLimit 20
        $found = $false
        foreach ($r in $rows) {
            if ($r.PSObject.Properties.Name -contains 'LDAP_ERROR') { $out += ('LDAP error: ' + $r.LDAP_ERROR); continue }
            $found = $true
            $out += ('Match: ' + $r.sAMAccountName + '   SPN: ' + $r.servicePrincipalName)
        }
        if (-not $found) { $out += ('(no AATP/MDI SPN matches visible from this workstation)') }
        $out += ('')
        $out += ('== gpresult HTML scan ==')
        $hits = Search-GpReport -Pattern 'Advanced Threat Analytics|Azure ATP|Defender for Identity|AATP'
        if ($hits.Count -gt 0) { $out += $hits } else { $out += ('(no MDI/ATA strings in gpresult HTML)') }
        $out
    }

    Invoke-Capture -Id '19.R' -Category 'AD Enumeration' -Information 'Entra ID / hybrid identity indicators' `
        -Method 'dsregcmd + CloudAP registry' -ChecklistItems @('19.25', '19.26') -Script {
        $out = @()
        $out += Get-AadJoinSummary
        $out += ('')
        $out += ('== CloudAP registry ==')
        $out += @(& $Script:ExePath['reg.exe'] query 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa\CloudAP' /s 2>&1)
        $out
    }

    Invoke-Capture -Id '19.S' -Category 'AD Enumeration' -Information 'AD security monitoring configuration indicators' `
        -Method 'heuristic summary across collected sections' -ChecklistItems @('19.27') -Script {
        $out = @()
        $out += ('AD security-monitoring visibility from this workstation (indicators):')
        $out += ('- Audit policy (auditpol): see 16.A evidence.')
        $out += ('- SIEM/forwarder agents: see 16.D evidence.')
        $out += ('- Defender for Identity / ATA indicators: see 19.Q evidence.')
        $out += ('- EDR telemetry services: see 11.B / 16.D evidence.')
        $out += ('Server-side monitoring (DC audit policy, MDI sensor state, SIEM coverage) is deferred to the authorized DC-side phase.')
        $out
    }
}

function Invoke-Section20 {
    if (-not (Test-SectionEnabled '20')) { return }
    Write-Host ''
    Write-Host '=== SECTION 20: Privilege & attack surface (indicators only) ==='

    Invoke-Capture -Id '20.A' -Category 'Attack Surface' -Information 'Current user privileges (whoami /priv, annotated)' `
        -Method 'whoami /priv' -ChecklistItems @('20.01','03.13','03.14') -Script {
        $out = @()
        $out += '== whoami /priv =='
        try { $out += (Get-NativeText { & $Script:ExePath['whoami.exe'] /priv }) } catch { }
        $out += ''
        $out += 'Dangerous-privilege quick reference (presence is an indicator, not a finding by itself):'
        $out += 'SeDebugPrivilege / SeTakeOwnershipPrivilege / SeBackupPrivilege / SeRestorePrivilege / SeLoadDriverPrivilege / SeImpersonatePrivilege / SeAssignPrimaryTokenPrivilege / SeTrustedCredManAccessPrivilege'
        $out
    }

    Invoke-Capture -Id '20.B' -Category 'Attack Surface' -Information 'Local administrator privileges check' `
        -Method 'WindowsPrincipal IsInRole + net localgroup' -ChecklistItems @('20.02', '20.10') -Script {
        $out = @()
        try {
            $id = [Security.Principal.WindowsIdentity]::GetCurrent()
            $pr = New-Object Security.Principal.WindowsPrincipal($id)
            foreach ($role in @([Security.Principal.WindowsBuiltInRole]::Administrator, [Security.Principal.WindowsBuiltInRole]::BackupOperator, [Security.Principal.WindowsBuiltInRole]::PowerUser, [Security.Principal.WindowsBuiltInRole]::User)) {
                $inRole = $false
                try { $inRole = $pr.IsInRole($role) } catch { }
                $out += ('IsInRole({0}) : {1}' -f $role, $inRole)
            }
            $out += ('Elevated (admin token)  : ' + $Script:IsAdmin)
            $out += ('Current user            : ' + $id.Name)
            try { $out += ('Token elevation type    : ' + $id.ImpersonationLevel + ' / Owner: ' + $id.Owner) } catch { }
        } catch { $out += ('WindowsIdentity query failed: ' + $_.Exception.Message) }
        $out += ''
        $out += '== net localgroup administrators =='
        try { $out += (Get-NativeText { & $Script:ExePath['net.exe'] localgroup administrators }) } catch { }
        $out
    }

    Invoke-Capture -Id '20.C' -Category 'Attack Surface' -Information 'Dangerous rights assignments for current user + service account identities' `
        -Method 'whoami /priv + Win32_Service StartName' -ChecklistItems @('20.03', '20.04') -Script {
        $out = @()
        $out += '== Current-user dangerous privileges present =='
        $priv = ''
        try { $priv = (Get-NativeText { & $Script:ExePath['whoami.exe'] /priv }) } catch { }
        $present = @()
        foreach ($p in @('SeDebugPrivilege', 'SeTakeOwnershipPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeLoadDriverPrivilege', 'SeImpersonatePrivilege', 'SeAssignPrimaryTokenPrivilege', 'SeTrustedCredManAccessPrivilege', 'SeManageVolumePrivilege', 'SeTcbPrivilege', 'SeSecurityPrivilege')) {
            if ($priv -match ('(?i)' + [regex]::Escape($p))) { $present += $p; $out += ('  [PRESENT] ' + $p) }
        }
        if ($present.Count -eq 0) { $out += '  (none of the listed dangerous privileges are present in the current token)' }
        $out += ''
        $out += '== Service account identities in use (local view; domain-level privilege assessment is deferred) =='
        $out += @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.StartName } |
            Group-Object StartName | Sort-Object Count -Descending | ForEach-Object { ('{0,-60} x{1}' -f $_.Name, $_.Count) })
        $out
    }

    Invoke-Capture -Id '20.D' -Category 'Attack Surface' -Information 'Unquoted service path indicators' `
        -Method 'Win32_Service path scan' -ChecklistItems @('20.05', '20.16') -Script {
        $out = @()
        $flagged = 0
        foreach ($s in (Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
            if (-not $s.PathName) { continue }
            $exe = Get-ServiceExePath -PathName $s.PathName
            if (($s.PathName -notmatch '^"') -and ($exe -match ' ') -and ($exe -match '(?i)\.exe')) {
                $out += ('  [UNQUOTED] {0} : {1}' -f $s.Name, $s.PathName)
                $out += ('      resolved binary: {0}   state={1}   start={2}   account={3}' -f $exe, $s.State, $s.StartMode, $s.StartName)
                $flagged++
            }
        }
        if ($flagged -eq 0) { $out += '  (no unquoted service paths with spaces found)' }
        $out
    }

    Invoke-Capture -Id '20.E' -Category 'Attack Surface' -Information 'Writable service directories and service SDDL (weak-trustee rights)' `
        -Method 'Get-Acl on service binary directories + sc sdshow' -ChecklistItems @('20.06', '20.07', '20.16') `
        -Remarks 'SDDL legend: dangerous = DC (change config), SD (delete), WD (write DAC), WO (write owner), GA/GW; [note] = start/stop only. Out-of-box Windows default directory ACLs are labelled [default-pattern].' `
        -Script {
        $out = @()
        $thirdParty = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.PathName -and ($_.PathName -notmatch '(?i)^"?c:\\windows\\') })
        $out += ('Services whose binary is outside C:\Windows: {0}' -f $thirdParty.Count)
        $out += ''
        $out += '== Service binary directory ACLs =='
        $checked = @{}
        $n = 0
        foreach ($s in $thirdParty) {
            $exe = Get-ServiceExePath -PathName $s.PathName
            if (-not $exe) { continue }
            $key = $exe.ToLowerInvariant()
            if ($checked.ContainsKey($key)) { continue }
            $checked[$key] = $true
            if ($n -ge 60) { continue }
            $n++
            $exists = $false
            try { $exists = Test-Path -LiteralPath $exe -ErrorAction Stop } catch { $out += ('[unreadable] {0}' -f $exe); continue }
            if (-not $exists) { $out += ('[not-found] {0}' -f $exe); continue }
            $out += Find-WeakDirAccess -Path (Split-Path $exe -Parent)
        }
        $out += ''
        $out += '== Service SDDL (sc sdshow): rights granted to weak trustees WD/BU/AU/AN/IU/SU =='
        $n = 0
        foreach ($s in $thirdParty) {
            if ($n -ge 80) { $out += '  (bounded to the first 80 services)'; break }
            $n++
            $raw = @(& $Script:ExePath['sc.exe'] sdshow $s.Name 2>&1)
            $rawErrs = @($raw | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
            if ($rawErrs.Count -gt 0) { $out += ('  [denied] {0}' -f $s.Name); continue }
            $sddl = (@($raw | ForEach-Object { ConvertTo-EvidenceLine $_ })) -join ''
            foreach ($m in [regex]::Matches($sddl, '\((?<type>A|D);;(?<rights>[^;]*);(?<og>[^;]*);(?<iog>[^;]*);(?<sid>[^);]*)\)')) {
                if ($m.Groups['type'].Value -ne 'A') { continue }
                $sid = $m.Groups['sid'].Value.Trim()
                if ($sid -notin @('WD', 'BU', 'AU', 'AN', 'IU', 'SU')) { continue }
                $codes = @([regex]::Matches($m.Groups['rights'].Value, '[A-Z]{2}') | ForEach-Object { $_.Value })
                $danger = @($codes | Where-Object { $_ -in @('DC', 'SD', 'WD', 'WO', 'GA', 'GW') })
                if ($danger.Count -gt 0) { $out += ('  [FLAGGED] {0} : trustee {1} has {2}' -f $s.Name, $sid, ($danger -join ',')) }
                elseif (@($codes | Where-Object { $_ -in @('RP', 'WP') }).Count -gt 0) { $out += ('  [note] {0} : trustee {1} can start/stop the service' -f $s.Name, $sid) }
            }
        }
        $out
    }

    Invoke-Capture -Id '20.F' -Category 'Attack Surface' -Information 'Scheduled tasks outside the Windows directory: task-file and command-directory ACLs' `
        -Method 'Get-ScheduledTask actions + Get-Acl on task files / command directories' -ChecklistItems @('20.08') -Script {
        $out = @()
        $out += '== Tasks folder ACL =='
        $out += Find-WeakDirAccess -Path 'C:\Windows\System32\Tasks'
        $out += ''
        $targets = @{}
        foreach ($t in (Get-ScheduledTask -ErrorAction SilentlyContinue)) {
            foreach ($a in @($t.Actions)) {
                if (-not $a.Execute) { continue }
                $exe = Get-ServiceExePath -PathName ([string]$a.Execute)
                if ($exe -match '(?i)^"?C:\\Windows\\') { continue }
                $key = $exe.ToLowerInvariant()
                if (-not $targets.ContainsKey($key)) { $targets[$key] = @{ exe = $exe; tasks = @() } }
                $targets[$key].tasks += ([string]$t.TaskPath + [string]$t.TaskName)
            }
        }
        $out += ('Tasks executing outside C:\Windows: {0} distinct command path(s)' -f $targets.Count)
        $n = 0
        foreach ($k in @($targets.Keys)) {
            if ($n -ge 40) { $out += '  (bounded to the first 40 command paths)'; break }
            $n++
            $out += ''
            $out += ('  Tasks   : {0}' -f ((@($targets[$k].tasks) | Select-Object -First 5) -join '; '))
            $out += ('  Command : {0}' -f $targets[$k].exe)
            $dir = Split-Path $targets[$k].exe -Parent
            $dirExists = $false
            try { $dirExists = Test-Path -LiteralPath $dir -ErrorAction Stop } catch { }
            if ($dirExists) { foreach ($l in (Find-WeakDirAccess -Path $dir)) { $out += ('  ' + $l) } } else { $out += ('  [not-found] ' + $dir) }
            foreach ($tn in (@($targets[$k].tasks) | Select-Object -First 3)) {
                $tf = Join-Path 'C:\Windows\System32\Tasks' $tn
                foreach ($l in (Find-WeakDirAccess -Path $tf)) { $out += ('  task-file ' + $l) }
            }
        }
        $out
    }

    Invoke-Capture -Id '20.G' -Category 'Attack Surface' -Information 'Writable application directories (weak-trustee write ACEs)' `
        -Method 'Get-Acl on common install paths' -ChecklistItems @('20.09', '20.10') -Script {
        $out = @()
        foreach ($p in @('C:\', 'C:\Program Files', 'C:\Program Files (x86)', 'C:\ProgramData', 'C:\Windows\Temp', $env:USERPROFILE)) {
            if (Test-Path -LiteralPath $p) { $out += Find-WeakDirAccess -Path $p }
        }
        $out
    }

    Invoke-Capture -Id '20.H' -Category 'Attack Surface' -Information 'UAC configuration and AlwaysInstallElevated status' `
        -Method 'registry' -ChecklistItems @('20.11', '20.12') -Script {
        $out = @()
        $out += '== UAC (Policies\System) =='
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        $out += ''
        $out += '== AlwaysInstallElevated =='
        $out += Get-RegAllValues 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer'
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer'
        $out += 'Finding requires AlwaysInstallElevated = 1 in BOTH HKCU and HKLM.'
        $out
    }

    Invoke-Capture -Id '20.I' -Category 'Attack Surface' -Information 'DLL search-order configuration indicators' `
        -Method 'registry Session Manager' -ChecklistItems @('20.13') -Script {
        $out = @()
        $out += Get-RegAllValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
        $out += ''
        $out += 'Keys of interest: SafeDllSearchMode (absent = enabled by default; 0 = weak), CWDIllegalInDllSearch (absent = default; 0 = weak).'
        $out
    }

    Invoke-Capture -Id '20.J' -Category 'Attack Surface' -Information 'Registry permissions on sensitive keys (weak-trustee write ACEs)' `
        -Method 'Get-Acl on sensitive registry keys' -ChecklistItems @('20.14') -Script {
        $out = @()
        foreach ($k in @('HKLM:\SAM', 'HKLM:\SECURITY', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time', 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa')) {
            $out += Find-WeakRegistryAccess -Path $k
        }
        $out
    }

    Invoke-Capture -Id '20.K' -Category 'Attack Surface' -Information 'Sensitive configuration file exposure (existence indicators only - contents NOT read)' `
        -Method 'Test-Path checks' -ChecklistItems @('20.15') -Script {
        $out = @()
        $targets = @(
            'C:\Windows\Panther\unattend.xml', 'C:\Windows\Panther\Unattend\unattend.xml',
            'C:\Windows\System32\Sysprep\unattend.xml', 'C:\Windows\System32\Sysprep\sysprep.inf',
            'C:\unattend.xml', 'C:\Windows\system32\sysprep\panther\unattend.xml',
            'C:\inetpub\wwwroot\web.config', 'C:\inetpub\web.config'
        )
        $found = 0
        foreach ($t in $targets) {
            $exists = $false
            try { $exists = Test-Path -LiteralPath $t -ErrorAction Stop } catch { $out += ('  [unreadable] {0}' -f $t); continue }
            if ($exists) {
                $found++
                $size = -1
                try { $size = (Get-Item -LiteralPath $t -Force -ErrorAction Stop).Length } catch { }
                $out += ('  [PRESENT] {0}  ({1} bytes)' -f $t, $size)
            }
        }
        if ($found -eq 0) { $out += '  (none of the probed unattend/sysprep/web.config paths exist)' }
        $out += ''
        $out += 'Group Policy Preferences files (cpassword in SYSVOL) are a DC-side check, deferred to the authorized AD phase.'
        $out += 'Per the collection boundaries, file contents are not read or exported during baseline collection.'
        $out
    }

    Invoke-Capture -Id '20.L' -Category 'Attack Surface' -Information 'Exposed administrative interfaces (listening ports joined to processes)' `
        -Method 'Get-NetTCPConnection Listen + process names' -ChecklistItems @('20.17', '20.18') -Script {
        $out = @()
        $adminPorts = @(22, 135, 445, 5985, 5986, 3389, 5900, 80, 443, 8080, 8443, 47001)
        $conns = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue)
        $out += '== Listening ports of administrative interest =='
        foreach ($port in $adminPorts) {
            foreach ($r in @($conns | Where-Object { $_.LocalPort -eq $port })) {
                $pname = '(unknown)'
                try { $pname = [string](Get-Process -Id $r.OwningProcess -ErrorAction Stop).ProcessName } catch { }
                $bind = if ($r.LocalAddress -in @('0.0.0.0', '::')) { 'ALL interfaces' } else { 'local only' }
                $out += ('  {0,5}  {1,-24} {2,-26} {3}  (PID {4})' -f $port, $r.LocalAddress, $bind, $pname, $r.OwningProcess)
            }
        }
        $out += ''
        $out += 'Remote-access posture: see 14.A (RDP), 14.B (WinRM), 14.C (SSH) evidence for enabled/disabled state.'
        $out
    }

    Invoke-Capture -Id '20.M' -Category 'Attack Surface' -Information 'Credential protection weaknesses summary (computed from configuration)' `
        -Method 'computed from registry / CIM' -ChecklistItems @('20.19') -Script {
        $out = @()
        $lsa = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
        $wdigest = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -ErrorAction SilentlyContinue
        $winlogon = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
        try {
            $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
            $out += ('Credential Guard running       : ' + (@($dg.SecurityServicesRunning) -contains 1))
        } catch { $out += 'Credential Guard state         : (unavailable)' }
        $out += ('LSASS RunAsPPL                 : ' + $lsa.RunAsPPL + '   (1 = PPL on)')
        $out += ('WDigest UseLogonCredential     : ' + $wdigest.UseLogonCredential + '   (1 = plaintext credentials kept in LSASS)')
        $out += ('CachedLogonsCount              : ' + $winlogon.CachedLogonsCount + '   (default 10; cached domain credential verifiers on disk)')
        $out += ('LmCompatibilityLevel           : ' + $lsa.LmCompatibilityLevel + '   (absent = default 3; 0-2 = weaker LM/NTLMv1 accepted)')
        $out += ('RestrictSendingNTLMTraffic     : ' + $lsa.RestrictSendingNTLMTraffic + '   (absent = allowed; 2 = deny)')
        $out += ('RestrictReceivingNTLMTraffic   : ' + $lsa.RestrictReceivingNTLMTraffic)
        $out += ('NoLMHash                       : ' + $lsa.NoLMHash)
        $out += ('LimitBlankPasswordUse          : ' + $lsa.LimitBlankPasswordUse)
        $out += ''
        $out += 'NOTE: configuration indicators only; no credential material is accessed or exported.'
        $out
    }
}

function Invoke-Section21 {
    if (-not (Test-SectionEnabled '21')) { return }
    Write-Host ''
    Write-Host '=== SECTION 21: Cloud & hybrid ==='

    Invoke-Capture -Id '21.A' -Category 'Cloud & Hybrid' -Information 'Entra ID / hybrid join status (dsregcmd /status)' `
        -Method 'dsregcmd /status' -ChecklistItems @('21.01','21.02','21.06','21.08','21.10','12.12','19.25','19.26') `
        -Script {
        $out = @()
        $out += ('== Key facts ==')
        $out += Get-AadJoinSummary
        $out += ('')
        $out += ('NOTE: device/user identity metadata only; no PRT tokens, certificates or secrets are exported.')
        $out
    }

    Invoke-Capture -Id '21.B' -Category 'Cloud & Hybrid' -Information 'Intune / MDM enrollment and device management status' `
        -Method 'registry Enrollments + services' -ChecklistItems @('21.04', '21.05', '21.12') -Script {
        $out = @()
        foreach ($h in @('HKLM\SOFTWARE\Microsoft\Enrollments', 'HKLM\SOFTWARE\Microsoft\PolicyManager\current', 'HKLM\SOFTWARE\Microsoft\Provisioning\ManagedDevice')) {
            $out += ('reg query ' + $h + ' /s (bounded view):')
            $q = @(& $Script:ExePath['reg.exe'] query $h /s 2>&1)
            if ($q.Count -gt 200) { $out += @($q | Select-Object -First 200); $out += ('  ... (truncated - see transcript)') } else { $out += $q }
            $out += ('')
        }
        try { $out += @(Get-Service IntuneManagementExtension -ErrorAction Stop | Format-List Name, Status, StartType | Out-String) } catch { $out += ('(IntuneManagementExtension service not present)') }
        $out += ('Company Portal installed: ' + ($null -ne (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'Company Portal' })))
        $out
    }

    Invoke-Capture -Id '21.C' -Category 'Cloud & Hybrid' -Information 'Entra Connect & enterprise application integration indicators' `
        -Method 'dsregcmd + registry indicators' -ChecklistItems @('21.03', '21.11') -Script {
        $out = @()
        $out += ('Entra Connect (Azure AD Connect) runs on a server, not the workstation. Indicators visible here:')
        $out += Get-AadJoinSummary
        $out += ('')
        $out += ('Azure/hybrid related registry keys:')
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Microsoft\IdentityStore'
        $out += ('')
        $out += ('Server-side Entra Connect / enterprise app assessment is deferred to the authorized phase.')
        $out
    }

    Invoke-Capture -Id '21.D' -Category 'Cloud & Hybrid' -Information 'Azure VPN configuration metadata' `
        -Method 'Get-VpnConnection + installed Azure VPN client' -ChecklistItems @('21.07') -Script {
        $out = @()
        try { $out += @(Get-VpnConnection -ErrorAction Stop | Where-Object { $_.Name -match '(?i)azure|p2s' } | Format-List Name, ServerAddress, TunnelType, SplitTunneling | Out-String) } catch { }
        $az = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match '(?i)azure vpn' }
        if ($az) { foreach ($a in $az) { $out += ('Installed: ' + $a.DisplayName + ' ' + $a.DisplayVersion) } } else { $out += ('(Azure VPN client not found in installed apps)') }
        $out
    }

    Invoke-Capture -Id '21.E' -Category 'Cloud & Hybrid' -Information 'Microsoft Defender for Endpoint integration' `
        -Method 'Sense service + WDATP onboarding registry' -ChecklistItems @('21.09') -Script {
        $out = @()
        try { $out += @(Get-Service Sense -ErrorAction Stop | Format-List Name, DisplayName, Status, StartType | Out-String) } catch { $out += ('(Sense service not present)') }
        $out += ('== WDATP registry (org metadata only) ==')
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection'
        $out += Get-RegAllValues 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status'
        $out += ('')
        $out += ('NOTE: org GUID and onboarding state only; no tokens or secrets are collected.')
        $out
    }
}

# ================================================================ main flow ====

Write-Host '================================================================'
Write-Host ' AD Baseline Collection (authorized VAPT / Red Team - initial)'
Write-Host (' Script version : ' + $Script:ScriptVersion)
Write-Host (' Client         : ' + $(if ($ClientName) { $ClientName } else { '(not provided)' }))
Write-Host (' Engagement ref : ' + $(if ($EngagementRef) { $EngagementRef } else { '(not provided)' }))
Write-Host (' Assessor       : ' + $(if ($Assessor) { $Assessor } else { '(not provided)' }))
Write-Host (' Host           : ' + $env:COMPUTERNAME)
Write-Host (' User           : ' + $env:USERDOMAIN + '\' + $env:USERNAME)
Write-Host (' Elevated       : ' + $Script:IsAdmin)
Write-Host (' Domain joined  : ' + $Script:IsDomainJoined + $(if ($Script:IsDomainJoined) { ' (' + $Script:DomainFqdn + ')' } else { '' }))
Write-Host (' Output dir     : ' + $Script:RunDir)
Write-Host (' Sections       : ' + ($Sections -join ', '))
Write-Host '================================================================'

if (-not $Script:IsAdmin) {
    Write-Host ''
    Write-Host 'NOTICE: running without elevation. Captures that require administrator rights are recorded as'
    Write-Host 'AccessDenied (nothing usable captured) or Partial (captured with denied parts); see collection_summary.txt.'
}
if (-not $Script:IsDomainJoined) {
    Write-Host ''
    Write-Host 'NOTICE: this machine is NOT domain joined. Domain/AD captures will record the skip gracefully.'
}

try { Start-Transcript -Path (Join-Path $Script:RunDir 'collection_transcript.log') -ErrorAction SilentlyContinue | Out-Null } catch { }

# engagement.json
$engagement = [PSCustomObject][ordered]@{
    ClientName    = $ClientName
    EngagementRef = $EngagementRef
    Assessor      = $Assessor
    CollectionStart = $Script:StartTime.ToString('yyyy-MM-dd HH:mm:ss')
    Hostname      = $env:COMPUTERNAME
    User          = "$env:USERDOMAIN\$env:USERNAME"
    IsElevated    = $Script:IsAdmin
    IsDomainJoined = $Script:IsDomainJoined
    DomainFqdn    = $Script:DomainFqdn
    OSCaption     = $Script:OsCaption
    PSVersion     = $PSVersionTable.PSVersion.ToString()
    LanguageMode  = $Script:LanguageMode
    ScriptVersion = $Script:ScriptVersion
    EventLogDays  = $Script:EventLogDays
    AdSampleSize  = $Script:AdSampleSize
    Sections      = ($Sections -join ',')
    Boundaries    = 'No credential material collected: no LSASS dumps, no SAM/SECURITY/SYSTEM hive export, no certificate private keys, no browser history/cookies/passwords, no cloud tokens or application secrets. Indicator/config collection only.'
}
$engPath = Join-Path $Script:RunDir 'engagement.json'
$engagement | ConvertTo-Json | Set-Content -Path $engPath -Encoding UTF8
Add-ManifestRow -Id '00.A' -Information 'Engagement context record' -Method 'script metadata' -FilePath $engPath -Category 'Evidence Management'

# run sections
foreach ($sec in $Sections) {
    try { & "Invoke-Section$sec" }
    catch { Write-Host ("SECTION {0} FAILED: {1}" -f $sec, $_.Exception.Message) }
}

# ------------------------------------------------ final artifacts (section 22) ----

function Build-CoverageRows {
    # maps every checklist item to the evidence rows that claim it (used for the summary and the CSV)
    param([switch]$IncludePending)
    $rows = @()
    foreach ($secKey in $Script:Checklist.Keys) {
        $secDef = $Script:Checklist[$secKey]
        $selected = (($Sections -contains $secKey) -or ($secKey -eq '22'))
        foreach ($item in $secDef.Items) {
            $parts = @(([string]$item) -split '\|', 2)
            $itemId = $parts[0]
            $itemText = $(if ($parts.Count -gt 1) { $parts[1] } else { '' })
            $evIds = @(); $evStatus = @()
            foreach ($row in $Script:Manifest) {
                if (-not $row.ChecklistItems) { continue }
                if ((@(([string]$row.ChecklistItems) -split '; ')) -contains $itemId) {
                    $evIds += $row.CollectionID
                    $evStatus += $row.Status
                }
            }
            $covered = 'NO'
            if ($evIds.Count -gt 0 -or ($IncludePending -and $secKey -eq '22')) { $covered = 'Yes' }
            elseif (-not $selected) { $covered = 'Skipped (section not selected)' }
            $rows += [PSCustomObject][ordered]@{
                ChecklistID           = $itemId
                Section               = $secKey
                SectionTitle          = $secDef.Title
                Item                  = $itemText
                Covered               = $covered
                EvidenceCollectionIDs = ($evIds -join '; ')
                EvidenceStatus        = ((@($evStatus | Select-Object -Unique)) -join '; ')
            }
        }
    }
    return $rows
}

# --- 22.D boundary attestation ---------------------------------------------------------------
$boundaryText = @(
    'COLLECTION BOUNDARY ATTESTATION - Collect-ADBaseline.ps1 v' + $Script:ScriptVersion,
    '',
    'This collector performs configuration and posture metadata collection only. During this run:',
    ' * LSASS was not accessed; no memory dumps and no credential-dumping tools were invoked.',
    ' * The SAM, SECURITY and SYSTEM hives were not exported (no reg save / secret extraction).',
    ' * No certificate private keys, PFX/PKCS#12 files or key material were exported (certificate metadata only).',
    ' * No browser history, cookies, saved passwords or personal browsing data were collected.',
    ' * No cloud access tokens, refresh tokens or application secrets were collected.',
    ' * No exploitation of identified weaknesses was performed (indicator collection only).',
    ' * Identified access-denied items require an authorized elevated rerun; no privileges were escalated to obtain them.',
    '',
    'Run context: host ' + $env:COMPUTERNAME + ', user ' + $env:USERDOMAIN + '\' + $env:USERNAME + ', started ' + $Script:StartTime.ToString('yyyy-MM-dd HH:mm:ss') + ', elevated: ' + $Script:IsAdmin
)
$boundaryPath = Join-Path $Script:RunDir 'boundaries_statement.txt'
$boundaryText | Set-Content -LiteralPath $boundaryPath -Encoding UTF8
Add-ManifestRow -Id '22.D' -Information 'Collection boundary attestation' -Method 'script attestation' -FilePath $boundaryPath -ChecklistItems @('22.04')

# --- capture statistics (generated section-22 artifacts are excluded from the counts) ----------
$captures = @($Script:Manifest | Where-Object { $_.Category -ne 'Evidence Management' })
$elevationNeeded = @($captures | Where-Object { ($_.Status -eq 'AccessDenied') -or (($_.Status -eq 'Partial') -and ($_.Remarks -match '(?i)denied|elevated')) })
$failed = @($captures | Where-Object { $_.Status -eq 'Error' })
$notPresent = @($captures | Where-Object { $_.Status -eq 'NotPresent' })
$empty = @($captures | Where-Object { $_.Status -eq 'Empty' })
$clmBlocked = @($Script:Manifest | Where-Object { $_.Remarks -match 'Constrained Language Mode' })
$coveragePreview = @(Build-CoverageRows -IncludePending)
$uncovered = @($coveragePreview | Where-Object { $_.Covered -eq 'NO' })
$skippedCount = @($coveragePreview | Where-Object { $_.Covered -like 'Skipped*' }).Count
$duration = (Get-Date) - $Script:StartTime

$summary = @()
$summary += 'AD BASELINE COLLECTION SUMMARY'
$summary += ('Script version : ' + $Script:ScriptVersion)
$summary += ('Client         : ' + $(if ($ClientName) { $ClientName } else { '(not provided)' }))
$summary += ('Engagement ref : ' + $(if ($EngagementRef) { $EngagementRef } else { '(not provided)' }))
$summary += ('Assessor       : ' + $(if ($Assessor) { $Assessor } else { '(not provided)' }))
$summary += ('Host / user    : ' + $env:COMPUTERNAME + ' / ' + $env:USERDOMAIN + '\' + $env:USERNAME)
$summary += ('Elevated       : ' + $Script:IsAdmin + '     Language mode: ' + $Script:LanguageMode)
$summary += ('Domain joined  : ' + $Script:IsDomainJoined + $(if ($Script:IsDomainJoined) { ' (' + $Script:DomainFqdn + ')' } else { '' }))
$summary += ('Collection ran : ' + $Script:StartTime.ToString('yyyy-MM-dd HH:mm:ss') + '  (about ' + [string][int]$duration.TotalSeconds + ' seconds)')
$summary += ''
$summary += 'Integrity: collection_manifest.csv lists every artifact with its SHA256; the manifest''s own digest is in collection_manifest.sha256.'
$summary += ''
$summary += '=== Capture counts ==='
foreach ($k in @('Success', 'Partial', 'Empty', 'AccessDenied', 'Error', 'NotPresent')) { $summary += ('  {0,-12} : {1}' -f $k, $Script:Counters[$k]) }
$summary += ''
$summary += '=== Checklist coverage ==='
$summary += ('  Covered items                 : {0} / {1}' -f ($coveragePreview.Count - $uncovered.Count), $coveragePreview.Count)
if ($skippedCount -gt 0) { $summary += ('  Items in sections not selected : {0}' -f $skippedCount) }
if ($uncovered.Count -gt 0) {
    $summary += '  Uncovered items (no evidence row claims them):'
    foreach ($u in $uncovered) { $summary += ('    ' + $u.ChecklistID + '  ' + $u.Item) }
}
$summary += ''
if ($clmBlocked.Count -gt 0) {
    $summary += '=== Blocked by PowerShell Constrained Language Mode (finding for 11.25) ==='
    foreach ($c in $clmBlocked) { $summary += ('  ' + $c.CollectionID + '  ' + $c.Information) }
    $summary += ''
}
if ($elevationNeeded.Count -gt 0) {
    $summary += '=== Elevation needed (rerun elevated if authorized) ==='
    $summary += '    AccessDenied = nothing usable captured;  Partial = captured, but part of it was denied in this session'
    foreach ($e in $elevationNeeded) { $summary += ('  {0,-11} {1}  {2}' -f $e.Status, $e.CollectionID, $e.Information) }
    $summary += ''
}
if ($failed.Count -gt 0) {
    $summary += '=== Errors (inspect the evidence file and transcript) ==='
    foreach ($f in $failed) { $summary += ('  ' + $f.CollectionID + '  ' + $f.Information + '  -> ' + $f.Remarks) }
    $summary += ''
}
if ($empty.Count -gt 0) {
    $summary += '=== Empty results (command ran, nothing returned - normally "none found") ==='
    foreach ($e in $empty) { $summary += ('  ' + $e.CollectionID + '  ' + $e.Information) }
    $summary += ''
}
if ($notPresent.Count -gt 0) {
    $summary += '=== Components not present on this system ==='
    foreach ($n in $notPresent) { $summary += ('  ' + $n.CollectionID + '  ' + $n.Information) }
    $summary += ''
}
$summary += 'Boundaries: no credential material (LSASS/hashes/private keys/cookies/tokens) was collected. See boundaries_statement.txt.'
$summaryPath = Join-Path $Script:RunDir 'collection_summary.txt'
$summary | Set-Content -LiteralPath $summaryPath -Encoding UTF8
Add-ManifestRow -Id '22.C' -Information 'Collection summary (counts, elevation-needed list, coverage)' -Method 'manifest aggregation' -FilePath $summaryPath -ChecklistItems @('22.03')

# --- manifest --------------------------------------------------------------------------------------
$manifestPath = Join-Path $Script:RunDir 'collection_manifest.csv'
foreach ($stale in @($manifestPath, (Join-Path $Script:RunDir 'collection_manifest.json'), (Join-Path $Script:RunDir 'collection_manifest.sha256'))) {
    if (Test-Path -LiteralPath $stale) { Remove-Item -LiteralPath $stale -Force }
}
Add-ManifestRow -Id '22.A' -Information 'Collection manifest (this ledger: ID, category, info, timestamp, source, method, file, SHA256, sensitivity, remarks)' `
    -Method 'manifest export' -FilePath $manifestPath -ChecklistItems @('22.01') `
    -Remarks 'Self-referential row: the manifest is written after this row, so its own digest is published in collection_manifest.sha256.'

$coveragePath = Join-Path $Script:RunDir 'checklist_coverage.csv'
$coverageRows = @(Build-CoverageRows -IncludePending)
$coverageRows | Export-Csv -Path $coveragePath -NoTypeInformation -Encoding UTF8
Add-ManifestRow -Id '22.B' -Information 'Checklist coverage report (every checklist item -> evidence IDs and status)' -Method 'manifest join' -FilePath $coveragePath -ChecklistItems @('22.02')

# rebuild now that all 22.x rows exist, so item 22.02 also carries its own evidence ID
$coverageRows = @(Build-CoverageRows)
$coverageRows | Export-Csv -Path $coveragePath -NoTypeInformation -Encoding UTF8
$row22B = @($Script:Manifest | Where-Object { $_.CollectionID -eq '22.B' })[0]
if ($row22B) { $row22B.SHA256 = (Get-FileHash -LiteralPath $coveragePath -Algorithm SHA256).Hash }

$Script:Manifest | Export-Csv -Path $manifestPath -NoTypeInformation -Encoding UTF8
$Script:Manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $Script:RunDir 'collection_manifest.json') -Encoding UTF8
$manifestHash = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash
($manifestHash + ' *collection_manifest.csv') | Set-Content -LiteralPath (Join-Path $Script:RunDir 'collection_manifest.sha256') -Encoding ASCII

try { Stop-Transcript | Out-Null } catch { }
$transcriptHash = ''
try { $transcriptHash = (Get-FileHash -LiteralPath (Join-Path $Script:RunDir 'collection_transcript.log') -Algorithm SHA256).Hash } catch { }

Write-Host ''
Write-Host '================================================================'
Write-Host ' COLLECTION COMPLETE'
Write-Host (' Output           : ' + $Script:RunDir)
Write-Host (' Manifest         : collection_manifest.csv  SHA256 ' + $manifestHash)
Write-Host (' Coverage         : checklist_coverage.csv    (' + ($coverageRows.Count - @($coverageRows | Where-Object { $_.Covered -eq 'NO' }).Count) + '/' + $coverageRows.Count + ' items covered)')
Write-Host (' Summary          : collection_summary.txt')
Write-Host (' Transcript SHA256: ' + $transcriptHash)
if ($elevationNeeded.Count -gt 0) { Write-Host (' Elevation needed : ' + $elevationNeeded.Count + ' capture(s) - see collection_summary.txt') }
if (@($coverageRows | Where-Object { $_.Covered -eq 'NO' }).Count -gt 0) { Write-Host (' Uncovered items  : see checklist_coverage.csv') }
Write-Host '================================================================'