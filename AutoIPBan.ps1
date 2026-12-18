# ============================================================
# AUTO IP BAN - WINDOWS SERVER 20XX
# Download at: github.com/nickcrepeau/AutoIPBan
# ============================================================

$ErrorActionPreference = "Continue"

# ============================================================
# REQUIRE ADMINISTRATOR PRIVILEGES
# ============================================================

$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()

$principal = New-Object System.Security.Principal.WindowsPrincipal($identity)

if (-not $principal.IsInRole(
    [System.Security.Principal.WindowsBuiltInRole]::Administrator
)) {

    Add-Type -AssemblyName System.Windows.Forms

    [System.Windows.Forms.MessageBox]::Show(
        "AutoIPBan must be run as Administrator.`r`n`r`nPlease close the application and restart it using Run as administrator.",
        "Administrator Privileges Required",
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Warning
    )

    exit 1
}

# ============================================================
# HIDE POWERSHELL CONSOLE WINDOW
# ============================================================

Add-Type @"
using System;
using System.Runtime.InteropServices;

public class ConsoleWindow {
    [DllImport("kernel32.dll")]
    public static extern IntPtr GetConsoleWindow();

    [DllImport("user32.dll")]
    public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
}
"@

$consoleHandle = [ConsoleWindow]::GetConsoleWindow()

if ($consoleHandle -ne [IntPtr]::Zero) {
    [ConsoleWindow]::ShowWindow($consoleHandle, 0)
}

# ============================================================
# SINGLE INSTANCE PROTECTION
# ============================================================

$script:InstanceMutex = $null
$createdNew = $false

$script:InstanceMutex = New-Object System.Threading.Mutex(
    $true,
    "Local\AutoIPBan-Security-Monitor",
    [ref]$createdNew
)

if (-not $createdNew) {

    Write-Host "AutoIPBan is already running." -ForegroundColor Yellow

    $script:InstanceMutex.Dispose()
    exit
}

Write-Host "AutoIPBan single-instance protection acquired." `
    -ForegroundColor Green

# CONFIGURATION

$script:Threshold = 10
$script:WindowMinutes = 1440
$PollSeconds = 3
$BatchSize = 1000
$FirewallAuditMinutes = 5
$HistoryDays = 30
$script:FeedLimit = 500
$script:SecurityLogClearCheckIntervalSeconds = 60
$script:LastSecurityLogClearCheck = [datetime]::MinValue
$script:LastSecurityLogClearError = $null
$script:LastSecurityLogReadError = $null
$script:LatestSecurityLogClearRecordId = $null
$script:LastObservedSecurityRecordId = $null

$TrustedIPs = @(
    "1.1.1.1"
)

$Folder = "C:\ProgramData\AutoIPBan"
$StateFile = "$Folder\state.xml"
$LogFile = "$Folder\activity.log"
$FirewallGroup = "Auto-IPBan-4625"

$LogonTypes = @("3", "10")

New-Item -ItemType Directory -Path $Folder -Force | Out-Null

# LOGGING

function Write-Log {
    param([string]$Message)

    try {
        if ((Test-Path $LogFile) -and
            (Get-Item $LogFile).Length -gt 5MB) {

            $archive = Join-Path $Folder (
                "activity-" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".log"
            )

            Move-Item $LogFile $archive -Force
        }

        "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $Message" |
            Add-Content -Path $LogFile -ErrorAction Stop
    }
    catch {
        Write-Host "LOG ERROR: $_"
    }
}

# ============================================================
# HARD PROCESS MEMORY LIMIT
# ============================================================

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class AutoIPBanMemoryLimit
{
    [StructLayout(LayoutKind.Sequential)]
    private struct BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EXTENDED_LIMIT_INFORMATION
    {
        public BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    private static IntPtr jobHandle = IntPtr.Zero;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObject(
        IntPtr attributes, string name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(
        IntPtr job, int infoClass,
        ref EXTENDED_LIMIT_INFORMATION info, uint length);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(
        IntPtr job, IntPtr process);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    public static string Apply(ulong bytes)
    {
        if (IntPtr.Size != 8)
            return "64-bit PowerShell is required.";

        IntPtr job = CreateJobObject(IntPtr.Zero, null);

        if (job == IntPtr.Zero)
            return "CreateJobObject failed: " +
                Marshal.GetLastWin32Error();

        EXTENDED_LIMIT_INFORMATION info =
            new EXTENDED_LIMIT_INFORMATION();

        // JOB_OBJECT_LIMIT_PROCESS_MEMORY
        info.BasicLimitInformation.LimitFlags = 0x100;
        info.ProcessMemoryLimit = new UIntPtr(bytes);

        if (!SetInformationJobObject(
            job, 9, ref info,
            (uint)Marshal.SizeOf(typeof(EXTENDED_LIMIT_INFORMATION))))
        {
            int error = Marshal.GetLastWin32Error();
            CloseHandle(job);
            return "SetInformationJobObject failed: " + error;
        }

        if (!AssignProcessToJobObject(job, GetCurrentProcess()))
        {
            int error = Marshal.GetLastWin32Error();
            CloseHandle(job);
            return "AssignProcessToJobObject failed: " + error;
        }

        // Keep the job handle open for the life of AutoIPBan.
        jobHandle = job;

        return null;
    }
}
'@

$memoryLimitError = [AutoIPBanMemoryLimit]::Apply(
    [UInt64]8589934592
)

if ($null -eq $memoryLimitError) {
    Write-Log "HARD MEMORY LIMIT ACTIVE: 8 GB PER PROCESS."
}
else {
    Write-Log "WARNING: 8 GB HARD MEMORY LIMIT NOT ACTIVE: $memoryLimitError"
}


# IP VALIDATION

function Test-PublicIPv4 {
    param([string]$IP)

    $addr = $null

    # REQUIRE STANDARD FOUR-OCTET IPv4 FORMAT

    if ($IP -notmatch '^\d{1,3}(\.\d{1,3}){3}$') {
        return $false
    }

    if (-not [System.Net.IPAddress]::TryParse($IP, [ref]$addr)) {
        return $false
    }

    # REJECT NONCANONICAL REPRESENTATIONS

    if ($addr.ToString() -ne $IP) {
        return $false
    }

    if ($addr.AddressFamily -ne
        [System.Net.Sockets.AddressFamily]::InterNetwork) {
        return $false
    }

    $b = $addr.GetAddressBytes()

    $excluded = (
        $b[0] -eq 0 -or
        $b[0] -eq 10 -or
        $b[0] -eq 127 -or
        $b[0] -ge 224 -or
        ($b[0] -eq 169 -and $b[1] -eq 254) -or
        ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
        ($b[0] -eq 192 -and $b[1] -eq 168) -or
        ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) -or
        ($b[0] -eq 192 -and $b[1] -eq 0 -and $b[2] -eq 0) -or
        ($b[0] -eq 192 -and $b[1] -eq 0 -and $b[2] -eq 2) -or
        ($b[0] -eq 192 -and $b[1] -eq 88 -and $b[2] -eq 99) -or
        ($b[0] -eq 198 -and ($b[1] -eq 18 -or $b[1] -eq 19)) -or
        ($b[0] -eq 198 -and $b[1] -eq 51 -and $b[2] -eq 100) -or
        ($b[0] -eq 203 -and $b[1] -eq 0 -and $b[2] -eq 113)
    )

    return (-not $excluded)
}

function Test-TrustedIP {
    param([string]$IP)

    return (
        ($TrustedIPs -contains $IP) -or
        ($State.Whitelisted -contains $IP)
    )
}

# STATE

# ============================================================
# SAFE STATE SAVING
# ============================================================

function Save-State-Core {

    $temp = Join-Path $Folder (
        "state-" + [guid]::NewGuid().ToString() + ".tmp"
    )

    $backup = Join-Path $Folder "state-backup.xml"

    $mutex = $null
    $mutexHeld = $false
    $saveSucceeded = $false

    $backupInterval = [TimeSpan]::FromHours(1)

    try {

        # PREVENT SIMULTANEOUS STATE WRITES

        $mutex = New-Object System.Threading.Mutex(
            $false,
            "Local\AutoIPBan-State-Writer"
        )

        try {
            $mutexHeld = $mutex.WaitOne(10000)
        }
        catch [System.Threading.AbandonedMutexException] {
            $mutexHeld = $true
        }

        if (-not $mutexHeld) {
            throw "Unable to acquire state file mutex."
        }

        # CHECK WHETHER A BACKUP IS REQUIRED

        $createBackup = (
            -not (Test-Path $backup) -or
            ((Get-Date) - (Get-Item $backup).LastWriteTime) -ge $backupInterval
        )

        # WRITE TO UNIQUE TEMPORARY FILE

        $State |
            Export-Clixml `
                -Path $temp `
                -Force `
                -ErrorAction Stop

				# VERIFY TEMPORARY XML WITHOUT LOADING A SECOND STATE COPY

				$reader = $null

				try {

					$xmlSettings = New-Object System.Xml.XmlReaderSettings
					$xmlSettings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
					$xmlSettings.XmlResolver = $null

					$reader = [System.Xml.XmlReader]::Create(
						$temp,
						$xmlSettings
					)

					while ($reader.Read()) {
						# STREAM THROUGH XML TO VERIFY WELL-FORMEDNESS
					}
				}
				finally {

					if ($null -ne $reader) {
						$reader.Dispose()
					}
				}

        # REPLACE EXISTING STATE WITH BACKUP

        if (Test-Path $StateFile) {

            if ($createBackup) {

                [System.IO.File]::Replace(
                    $temp,
                    $StateFile,
                    $backup
                )

                Write-Log "STATE SAVED. HOURLY BACKUP UPDATED."

            }
            else {

                $replaceBackup = Join-Path $Folder (
                    "state-replace-" + [guid]::NewGuid().ToString() + ".tmp"
                )

                try {

                    [System.IO.File]::Replace(
                        $temp,
                        $StateFile,
                        $replaceBackup
                    )

                }
                finally {

                    if (Test-Path $replaceBackup) {
                        Remove-Item $replaceBackup -Force -ErrorAction SilentlyContinue
                    }
                }
            }
        }
        else {

            Move-Item `
                -Path $temp `
                -Destination $StateFile `
                -ErrorAction Stop

            Write-Log "INITIAL STATE FILE CREATED."
        }

        $saveSucceeded = $true
    }
    catch {

        Write-Log "STATE SAVE ERROR: $_"
    }
    finally {

        try {
            if ($mutexHeld -and $null -ne $mutex) {
                $mutex.ReleaseMutex()
            }
        }
        catch {
            Write-Log "STATE MUTEX RELEASE ERROR: $_"
        }

        try {
            if ($null -ne $mutex) {
                $mutex.Dispose()
            }
        }
        catch {
            Write-Log "STATE MUTEX DISPOSE ERROR: $_"
        }

        if (Test-Path $temp) {
            Remove-Item $temp -Force -ErrorAction SilentlyContinue
        }
    }

    return $saveSucceeded
}

# SECURITY LOG CLEAR DETECTION


function Save-State {
    return (Save-State-Core)
}

function Get-LatestSecurityLogClearTime {

    $script:LatestSecurityLogClearRecordId = $null
    $query = $null
    $reader = $null
    $clearEvent = $null

    try {

        $query = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery(
            "Security",
            [System.Diagnostics.Eventing.Reader.PathType]::LogName,
            "*[System[(EventID=1102)]]"
        )
        $query.ReverseDirection = $true

        $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
        $clearEvent = $reader.ReadEvent()

        $script:LastSecurityLogClearError = $null

        if ($null -ne $clearEvent) {
            $script:LatestSecurityLogClearRecordId = [long]$clearEvent.RecordId
            return [datetime]$clearEvent.TimeCreated
        }

        return $null
    }
    catch {

        $message = $_.Exception.Message

        if ($script:LastSecurityLogClearError -ne $message) {
            Write-Log "SECURITY LOG CLEAR CHECK ERROR: $message"
            $script:LastSecurityLogClearError = $message
        }

        return $null
    }
    finally {
        if ($null -ne $clearEvent) { $clearEvent.Dispose() }
        if ($null -ne $reader) { $reader.Dispose() }
    }
}

function Get-LatestSecurityRecordId {

    $query = $null
    $reader = $null
    $latest = $null

    try {

        $query = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery(
            "Security",
            [System.Diagnostics.Eventing.Reader.PathType]::LogName,
            "*"
        )
        $query.ReverseDirection = $true

        $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
        $latest = $reader.ReadEvent()

        if ($null -eq $latest) {
            return [long]0
        }

        return [long]$latest.RecordId
    }
    finally {
        if ($null -ne $latest) { $latest.Dispose() }
        if ($null -ne $reader) { $reader.Dispose() }
    }
}

function Initialize-State {

    $latestClearTime = Get-LatestSecurityLogClearTime

    if (Test-Path $StateFile) {

        try {

            $script:State = Import-Clixml `
                -Path $StateFile `
                -ErrorAction Stop

            if ($State -isnot [System.Collections.IDictionary]) {
                throw "State file does not contain a valid state dictionary."
            }

            Write-Log "STATE FILE SUCCESSFULLY LOADED."

        }
        catch {

            $corruptBackup = Join-Path $Folder (
                "CORRUPTED-STATE-" +
                (Get-Date -Format "yyyyMMdd-HHmmss") +
                ".xml"
            )

            Copy-Item `
                -Path $StateFile `
                -Destination $corruptBackup `
                -Force

            Write-Log "FATAL STATE ERROR. ORIGINAL PRESERVED: $corruptBackup"

            throw "State file is corrupted. Original preserved at $corruptBackup. $($_.Exception.Message)"
        }

        foreach ($key in @("Failures", "Banned")) {
            if (-not $State.ContainsKey($key)) {
                $State[$key] = @{}
            }
        }

        if (-not $State.ContainsKey("BanHistory")) {
            $State.BanHistory = @()
        }

        if (-not $State.ContainsKey("Whitelisted")) {
            $State.Whitelisted = @()
        }

        if (-not $State.ContainsKey("LastRecordId")) {

			$State.LastRecordId = Get-LatestSecurityRecordId

			Write-Log "STATE MIGRATION: INITIAL RECORD ID ESTABLISHED."
		}

        # MIGRATE OLDER STATE FILES

        if (-not $State.ContainsKey("LastLogClearTime")) {
            $State.LastLogClearTime = $latestClearTime
        }

        Write-Log "EXISTING STATE RESTORED."
    }
    else {

		$script:State = @{
			LastRecordId = Get-LatestSecurityRecordId
            LastLogClearTime = $latestClearTime
            Failures = @{}
            Banned = @{}
            BanHistory = @()
            Whitelisted = @()
        }

        Write-Log "INITIALIZED. HISTORICAL EVENTS IGNORED."
    }

    # ADD CONFIGURATION-PROTECTED IPs

    foreach ($ip in $TrustedIPs) {

        if ($ip -notin $State.Whitelisted) {
            $State.Whitelisted += $ip
        }
    }

    # RESTORE SAVED SETTINGS

    if (-not $State.ContainsKey("Settings") -or
        $null -eq $State.Settings) {

        $State.Settings = @{}
    }

    # DEFAULT SETTINGS

    $defaultSettings = @{
        Threshold = 10
        WindowMinutes = 1440
        FirewallAuditMinutes = 5
        InitialAuditDelay = 2
    }

    foreach ($key in $defaultSettings.Keys) {

        $settingValue = 0

        $validSetting = (
            $State.Settings.ContainsKey($key) -and
            [int]::TryParse(
                [string]$State.Settings[$key],
                [ref]$settingValue
            ) -and
            $settingValue -ge 1
        )

        if (-not $validSetting) {
            $State.Settings[$key] = $defaultSettings[$key]
        }
    }

    # RESTORE AND VALIDATE SETTINGS

    $script:Threshold = [Math]::Min(1000, [Math]::Max(1, [int]$State.Settings.Threshold))
    $script:WindowMinutes = [Math]::Min(10080, [Math]::Max(1, [int]$State.Settings.WindowMinutes))
    $script:FirewallAuditMinutes = [Math]::Min(1440, [Math]::Max(1, [int]$State.Settings.FirewallAuditMinutes))
    $script:InitialAuditDelay = [Math]::Min(1000, [Math]::Max(1, [int]$State.Settings.InitialAuditDelay))

    # SAVE VALIDATED VALUES

    $State.Settings.Threshold = $script:Threshold
    $State.Settings.WindowMinutes = $script:WindowMinutes
    $State.Settings.FirewallAuditMinutes = $script:FirewallAuditMinutes
    $State.Settings.InitialAuditDelay = $script:InitialAuditDelay

    # SAVE COMPLETED INITIALIZATION ONCE

    if (-not (Save-State)) {
        throw "Unable to save initialized application state. Startup aborted."
    }
}

# FIREWALL BAN
# FIREWALL BAN

# NetSecurity versions differ in the error identifier used when a rule lookup
# returns no objects. Treat only the known no-match signatures as an empty result;
# all other provider/query failures must remain visible and fail closed.
function Test-FirewallRuleNotFoundError {
    param([System.Management.Automation.ErrorRecord]$ErrorRecord)

    if ($null -eq $ErrorRecord) { return $false }

    $errorId = [string]$ErrorRecord.FullyQualifiedErrorId
    if ($errorId -like 'NoMatchingRulesFound*') { return $true }

    $messages = @(
        [string]$ErrorRecord.Exception.Message,
        [string]$ErrorRecord.ToString()
    )

    foreach ($message in $messages) {
        if (
            $message -match 'No\s+MSFT_NetFirewallRule\s+objects\s+found\s+with\s+property' -and
            $message -match 'InstanceID'
        ) {
            return $true
        }
    }

    return $false
}

function Add-IPBan {
    param(
        [string]$IP,
        [switch]$DeferSave,
        [hashtable]$KnownFirewallRules
    )

    if (Test-TrustedIP $IP) {
        Write-Log "WHITELISTED IP PROTECTED: $IP"
        return $false
    }

    if (-not (Test-PublicIPv4 $IP)) {
        return $false
    }

    $ruleName = "Auto-IPBan-4625-$IP"

    # RETRIEVE EXISTING RULES

    if ($PSBoundParameters.ContainsKey('KnownFirewallRules')) {

        if ($KnownFirewallRules.ContainsKey($ruleName)) {
            $existingRules = @($KnownFirewallRules[$ruleName])
        }
        else {
            $existingRules = @()
        }
    }
  
	else {

		try {

			$existingRules = @(
				Get-NetFirewallRule -Name $ruleName -ErrorAction Stop
			)
		}
		catch {

			if (Test-FirewallRuleNotFoundError -ErrorRecord $_) {
				$existingRules = @()
			}
			else {
				Write-Log "FIREWALL QUERY ERROR: $IP - $_"
				return $false
			}
		}
	}

    # VALIDATE EXISTING RULE

    $repairRequired = ($existingRules.Count -ne 1)

    if ($existingRules.Count -eq 1) {

        try {

            $rule = $existingRules[0]

            $addressFilter = @(
                Get-NetFirewallAddressFilter `
                    -AssociatedNetFirewallRule $rule `
                    -ErrorAction Stop
            )

            $remoteAddresses = @(
                $addressFilter | ForEach-Object {
                    $_.RemoteAddress
                }
            )

            $correctAddress = (
                $remoteAddresses.Count -eq 1 -and
                [string]$remoteAddresses[0] -eq $IP
            )

            if (
                $rule.Enabled -ne "True" -or
                $rule.Action -ne "Block" -or
                $rule.Direction -ne "Inbound" -or
                $rule.Profile -ne "Any" -or
                $rule.Group -ne $FirewallGroup -or
                -not $correctAddress
            ) {

                $repairRequired = $true

                Write-Log "EXISTING FIREWALL RULE INVALID. REPAIR REQUIRED: $IP"
            }
        }
        catch {
            Write-Log "FIREWALL RULE VALIDATION ERROR: $IP - $_"
            return $false
        }
    }

    # REPAIR OR CREATE FIREWALL RULE

    if ($repairRequired) {

        try {

            foreach ($existingRule in $existingRules) {

                Remove-NetFirewallRule `
                    -InputObject $existingRule `
                    -ErrorAction Stop
            }

            $newRule = New-NetFirewallRule `
                -Name $ruleName `
                -DisplayName "Auto IP Ban - $IP" `
                -Group $FirewallGroup `
                -Direction Inbound `
                -Action Block `
                -RemoteAddress $IP `
                -Profile Any `
                -Enabled True `
                -ErrorAction Stop

            # UPDATE PRELOADED INVENTORY

            if ($PSBoundParameters.ContainsKey('KnownFirewallRules')) {
                $KnownFirewallRules[$ruleName] = @($newRule)
            }

            $State.BanHistory += [PSCustomObject]@{
                IP = $IP
                Date = Get-Date
            }

            Write-Log "PERMANENT FIREWALL BAN: $IP"

        }
        catch {
            Write-Log "FIREWALL ERROR: $IP - $_"
            return $false
        }
    }
    else {

        Write-Log "EXISTING FIREWALL BAN VERIFIED: $IP"
    }

    # UPDATE BAN STATE

    $State.Banned[$IP] = Get-Date

    if (-not $DeferSave) {

        if (-not (Save-State)) {

            Write-Log "CRITICAL: BAN CREATED BUT STATE SAVE FAILED: $IP"

            $script:StateSaveFailed = $true
            $script:Monitoring = $false

            if ($null -ne $script:MonitorTimer) {
                $script:MonitorTimer.Stop()
            }

            if ($null -ne $toggleButton) {
                $toggleButton.Text = "RESTART REQUIRED"
                $toggleButton.Enabled = $false
            }

            if ($null -ne $status) {
                $status.Text = "STATE SAVE FAILED - RESTART REQUIRED"
                $status.ForeColor = [System.Drawing.Color]::Red
            }

            [System.Windows.Forms.MessageBox]::Show(
                "The firewall ban was created, but AutoIPBan could not save its state.`r`n`r`nMonitoring has been stopped. Please close and restart AutoIPBan.",
                "Critical State Save Failure",
                "OK",
                "Error"
            )

            return $false
        }
    }

    return $true
}

function Audit-FirewallBans-Core {

    Write-Log "FIREWALL AUDIT STARTED."

    $expectedRules = @{}
    $rulesByName = @{}
    $validIPs = New-Object 'System.Collections.Generic.List[string]'

    $expectedFirewallRules = $null
    $managedRules = $null
    $rules = $null
    $rule = $null
    $addressFilters = $null
    $addressFilter = $null
    $remoteAddresses = $null
    $existingRule = $null
    $orphanIP = $null
    $ruleName = $null
    $ip = $null
    $repairRequired = $null
    $correctAddress = $null

    $auditFailed = $false
    $auditWarning = $false
    $expectedInventoryFailed = $false
    $groupInventoryFailed = $false

    try {

        # BUILD EXPECTED RULE LIST

        foreach ($ip in $State.Banned.Keys) {

            if (
                -not (Test-PublicIPv4 $ip) -or
                (Test-TrustedIP $ip)
            ) {

                Write-Log "AUDIT WARNING: INVALID OR PROTECTED IP IN BAN STATE: $ip"
                $auditWarning = $true
                continue
            }

            $ruleName = "Auto-IPBan-4625-$ip"

            $expectedRules[$ruleName] = $true
            $validIPs.Add([string]$ip)
        }

        # RETRIEVE ALL AUTOBAN RULES IN ONE QUERY

        try {

            $expectedFirewallRules = @(
                Get-NetFirewallRule `
                    -Name "Auto-IPBan-4625-*" `
                    -ErrorAction Stop
            )

            foreach ($rule in $expectedFirewallRules) {

                if (-not $rulesByName.ContainsKey($rule.Name)) {

                    $rulesByName[$rule.Name] =
                        New-Object 'System.Collections.Generic.List[object]'
                }

                $rulesByName[$rule.Name].Add($rule)
            }

            Write-Log "AUTOBAN FIREWALL RULES RETRIEVED: $($expectedFirewallRules.Count)"
        }
        catch {

            if (Test-FirewallRuleNotFoundError -ErrorRecord $_) {

                Write-Log "NO EXISTING AUTOBAN FIREWALL RULES FOUND."
            }
            else {

                $auditFailed = $true
                $expectedInventoryFailed = $true

                Write-Log "AUTOBAN FIREWALL INVENTORY ERROR: $_"
            }
        }

        $expectedFirewallRules = $null
        $rule = $null

        # RETRIEVE MANAGED FIREWALL GROUP

        try {

            $managedRules = @(
                Get-NetFirewallRule `
                    -Group $FirewallGroup `
                    -ErrorAction Stop
            )

            Write-Log "MANAGED FIREWALL RULES RETRIEVED: $($managedRules.Count)"
        }
        catch {

            if (Test-FirewallRuleNotFoundError -ErrorRecord $_) {

                $managedRules = @()

                Write-Log "NO MANAGED FIREWALL RULES FOUND."
            }
            else {

                $auditFailed = $true
                $groupInventoryFailed = $true

                Write-Log "FIREWALL GROUP AUDIT ERROR: $_"
            }
        }

        # AUDIT EACH BANNED IP IN MEMORY

        foreach ($ip in $validIPs) {

            if ($expectedInventoryFailed) {

                $auditFailed = $true
                continue
            }

            $ruleName = "Auto-IPBan-4625-$ip"
            $rules = $null
            $rule = $null
            $addressFilters = $null
            $addressFilter = $null
            $remoteAddresses = $null
            $repairRequired = $false
            $correctAddress = $false

            try {

                if ($rulesByName.ContainsKey($ruleName)) {
                    $rules = $rulesByName[$ruleName]
                }
                else {
                    $rules = New-Object 'System.Collections.Generic.List[object]'
                }

                # MISSING OR DUPLICATE RULES

                if ($rules.Count -ne 1) {

                    $repairRequired = $true

                    if ($rules.Count -eq 0) {
                        Write-Log "AUDIT MISSING RULE: $ip"
                    }
                    else {
                        Write-Log "AUDIT DUPLICATE RULES FOUND: $ip COUNT=$($rules.Count)"
                    }
                }
                else {

                    $rule = $rules[0]

                    # RETRIEVE ADDRESS FILTER THROUGH EXPLICIT ASSOCIATION

                    try {

                        $addressFilters = @(
                            Get-NetFirewallAddressFilter `
                                -AssociatedNetFirewallRule $rule `
                                -ErrorAction Stop
                        )

                        if ($addressFilters.Count -ne 1) {

                            $repairRequired = $true

                            Write-Log "AUDIT MISSING OR DUPLICATE ADDRESS FILTER: $ip"
                        }
                        else {

                            $addressFilter = $addressFilters[0]
                            $remoteAddresses = @($addressFilter.RemoteAddress)

                            $correctAddress = (
                                $remoteAddresses.Count -eq 1 -and
                                [string]$remoteAddresses[0] -eq $ip
                            )

                            if (-not $correctAddress) {

                                $repairRequired = $true

                                Write-Log "AUDIT INCORRECT ADDRESS FILTER: $ip"
                            }

                            # VALIDATE FIREWALL RULE PROPERTIES

                            if (
                                $rule.Enabled -ne "True" -or
                                $rule.Action -ne "Block" -or
                                $rule.Direction -ne "Inbound" -or
                                $rule.Profile -ne "Any" -or
                                $rule.Group -ne $FirewallGroup
                            ) {

                                $repairRequired = $true

                                Write-Log "AUDIT INCORRECT FIREWALL RULE PROPERTIES: $ip"
                            }
                        }
                    }
                    catch {

                        throw "ADDRESS FILTER QUERY FAILED FOR $ip. $($_.Exception.Message)"
                    }
                    finally {

                        $addressFilters = $null
                        $addressFilter = $null
                        $remoteAddresses = $null
                    }
                }

                # REPAIR MISSING, INCORRECT OR DUPLICATE RULES

                if ($repairRequired) {

                    Write-Log "AUDIT REPAIR STARTED: $ip"

                    foreach ($existingRule in $rules) {

                        Remove-NetFirewallRule `
                            -InputObject $existingRule `
                            -ErrorAction Stop
                    }

                    New-NetFirewallRule `
                        -Name $ruleName `
                        -DisplayName "Auto IP Ban - $ip" `
                        -Group $FirewallGroup `
                        -Direction Inbound `
                        -Action Block `
                        -RemoteAddress $ip `
                        -Profile Any `
                        -Enabled True `
                        -ErrorAction Stop | Out-Null

                    Write-Log "AUDIT REPAIR SUCCESSFUL: $ip"
                }
            }
            catch {

                $auditFailed = $true

                Write-Log "AUDIT IP CHECK FAILED: IP=$ip ERROR=$_"
            }
            finally {

                $addressFilters = $null
                $addressFilter = $null
                $remoteAddresses = $null
                $rule = $null
                $rules = $null
                $existingRule = $null
                $repairRequired = $null
                $correctAddress = $null
            }
        }

        # CHECK FOR UNEXPECTED RULES

        if (-not $groupInventoryFailed) {

            foreach ($rule in $managedRules) {

                if (-not $expectedRules.ContainsKey($rule.Name)) {

                    if ($rule.Name -match '^Auto-IPBan-4625-(?<IP>\d{1,3}(?:\.\d{1,3}){3})$') {

                        $orphanIP = $Matches['IP']

                        if (
                            ($orphanIP -in $State.Whitelisted) -or
                            (-not $State.Banned.ContainsKey($orphanIP))
                        ) {

                            try {

                                Remove-NetFirewallRule `
                                    -InputObject $rule `
                                    -ErrorAction Stop

                                Write-Log "AUDIT: REMOVED ORPHANED FIREWALL RULE FOR $orphanIP"
                            }
                            catch {

                                $auditWarning = $true

                                Write-Log "AUDIT WARNING: FAILED TO REMOVE ORPHANED FIREWALL RULE FOR $orphanIP. $($_.Exception.Message)"
                            }
                        }
                        else {

                            $auditWarning = $true

                            Write-Log "AUDIT WARNING: UNEXPECTED FIREWALL RULE FOUND: $($rule.Name)"
                        }
                    }
                    else {

                        $auditWarning = $true

                        Write-Log "AUDIT WARNING: UNEXPECTED FIREWALL RULE FOUND: $($rule.Name)"
                    }
                }
            }
        }
    }
    catch {

        $auditFailed = $true

        Write-Log "FIREWALL AUDIT UNEXPECTED ERROR: $_"
    }
    finally {

        # RELEASE ALL AUDIT INVENTORY REFERENCES

        $expectedFirewallRules = $null
        $managedRules = $null
        $rules = $null
        $rule = $null
        $addressFilters = $null
        $addressFilter = $null
        $remoteAddresses = $null
        $existingRule = $null
        $orphanIP = $null
        $ruleName = $null
        $ip = $null

        $validIPs.Clear()
        $validIPs = $null

        $rulesByName.Clear()
        $rulesByName = $null

        $expectedRules.Clear()
        $expectedRules = $null
    }

    # UPDATE FIREWALL AUDIT RESULT

    if ($auditFailed) {

        $script:FirewallAuditResult = "FAILED"

        Write-Log "FIREWALL AUDIT COMPLETED WITH ERRORS."
    }
    elseif ($auditWarning) {

        $script:FirewallAuditResult = "WARNING"

        Write-Log "FIREWALL AUDIT COMPLETED WITH WARNINGS."
    }
    else {

        $script:FirewallAuditResult = "OK"

        Write-Log "FIREWALL AUDIT COMPLETED SUCCESSFULLY."
    }

    switch ($script:FirewallAuditResult) {

        "OK" {
            Add-ActivityFeed -Category "AUDIT OK" -Message "Firewall audit completed successfully."
        }

        "WARNING" {
            Add-ActivityFeed -Category "AUDIT WARNING" -Message "Firewall audit completed with warnings."
        }

        "FAILED" {
            Add-ActivityFeed -Category "AUDIT ERROR" -Message "Firewall audit completed with errors."
        }
    }

    Update-FirewallAuditDisplay
}

# FIREWALL AUDIT COUNTDOWN DISPLAY

$script:FirewallAuditResult = "PENDING"

function Audit-FirewallBans {
    Audit-FirewallBans-Core
}

function Update-FirewallAuditDisplay {

    if (-not $script:NextFirewallAudit) {
        return
    }

    $remaining = $script:NextFirewallAudit - (Get-Date)

    if ($remaining.TotalSeconds -lt 0) {
        $remaining = [TimeSpan]::Zero
    }

	$hours = [int][Math]::Floor($remaining.TotalHours)
	$minutes = $remaining.Minutes
	$seconds = $remaining.Seconds

	$countdown = "{0:D2}:{1:D2}:{2:D2}" -f $hours, $minutes, $seconds

    if ($script:FirewallAuditResult -eq "PENDING") {

        $auditStatus.Text = "FIREWALL AUDIT: PENDING - $countdown"
        $auditStatus.ForeColor = [System.Drawing.Color]::Orange

    }
    else {

        $auditStatus.Text = "FIREWALL AUDIT: $($script:FirewallAuditResult) - NEXT: $countdown"

        switch ($script:FirewallAuditResult) {

            "OK" {
                $auditStatus.ForeColor = [System.Drawing.Color]::LimeGreen
            }

            "WARNING" {
                $auditStatus.ForeColor = [System.Drawing.Color]::Orange
            }

            "FAILED" {
                $auditStatus.ForeColor = [System.Drawing.Color]::Red
            }
        }
    }
}

# ============================================================
# WINDOWS FORMS GUI
# ============================================================

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName Microsoft.VisualBasic

[System.Windows.Forms.Application]::EnableVisualStyles()

$script:TotalSuccesses = 0
$script:TotalFailures = 0
$script:Monitoring = $true
$script:FeedLimit = 500

$form = New-Object System.Windows.Forms.Form

$form.Text = "AutoIPBan - Security Monitor"
$form.Size = New-Object System.Drawing.Size(1300,850)
$form.MinimumSize = New-Object System.Drawing.Size(1300,750)
$form.StartPosition = "CenterScreen"
$form.BackColor = [System.Drawing.Color]::FromArgb(20,27,38)
$form.ForeColor = [System.Drawing.Color]::White

# LABEL HELPER

function New-GUILabel {
    param(
        [string]$Text,
        [int]$X,
        [int]$Y,
        [int]$Width,
        [int]$Height = 30,
        [int]$Size = 11
    )

    $label = New-Object System.Windows.Forms.Label
    $label.Text = $Text
    $label.Location = New-Object System.Drawing.Point($X,$Y)
    $label.Size = New-Object System.Drawing.Size($Width,$Height)
    $label.ForeColor = [System.Drawing.Color]::White
    $label.Font = New-Object System.Drawing.Font("Segoe UI",$Size)

    return $label
}

# HEADER

$header = New-GUILabel "AUTO IP BAN for Failed Logins" 25 15 500 40 22
$header.Font = New-Object System.Drawing.Font(
    "Segoe UI",22,[System.Drawing.FontStyle]::Bold
)
$form.Controls.Add($header)

# STATUS LABELS

$status = New-GUILabel "PROTECTION ACTIVE" 550 25 220 30 13
$status.ForeColor = [System.Drawing.Color]::LimeGreen
$form.Controls.Add($status)

$auditStatus = New-GUILabel "FIREWALL AUDIT: PENDING" 770 25 335 30 13
$auditStatus.ForeColor = [System.Drawing.Color]::Orange
$form.Controls.Add($auditStatus)

# SETTINGS BUTTON

$settingsButton = New-Object System.Windows.Forms.Button
$settingsButton.Text = "SETTINGS"
$settingsButton.Location = New-Object System.Drawing.Point(1105,20)
$settingsButton.Size = New-Object System.Drawing.Size(130,38)
$settingsButton.BackColor = [System.Drawing.Color]::FromArgb(45,65,90)
$settingsButton.ForeColor = [System.Drawing.Color]::White
$settingsButton.FlatStyle = "Flat"

$form.Controls.Add($settingsButton)

$settingsButton.Add_Click({
    Open-BanSettings
})

# AUTOMATIC WINDOW DISPLAY

function Get-WindowDisplay {

    $days = [int][Math]::Floor($WindowMinutes / 1440)
    $hours = [int][Math]::Floor(($WindowMinutes % 1440) / 60)
    $minutes = $WindowMinutes % 60

    # DAYS

    if ($days -gt 0) {

        if ($hours -gt 0) {
            return "${days}D ${hours}H"
        }

        if ($days -eq 1) {
            return "1 DAY"
        }

        return "$days DAYS"
    }

    # HOURS

    if ($hours -gt 0) {

        if ($minutes -gt 0) {
            return "${hours}H ${minutes}M"
        }

        if ($hours -eq 1) {
            return "1 HOUR"
        }

        return "$hours HOURS"
    }

    # MINUTES

    if ($minutes -eq 1) {
        return "1 MINUTE"
    }

    return "$minutes MINUTES"
	
    # WEEKS

    $weeks = [int][Math]::Floor($WindowMinutes / 10080)
    $remainingDays = [int][Math]::Floor(($WindowMinutes % 10080) / 1440)

    if ($weeks -gt 0) {

        if ($remainingDays -gt 0) {
            return "${weeks}W ${remainingDays}D"
        }

        if ($weeks -eq 1) {
            return "1 WEEK"
        }

        return "$weeks WEEKS"
    }
}

# STATISTICS

function New-StatLabel {
    param($Title,$X,$Y,$Color)

    $label = New-GUILabel $Title $X $Y 250 65 13
    $label.BackColor = [System.Drawing.Color]::FromArgb(36,47,63)
    $label.Padding = New-Object System.Windows.Forms.Padding(10)
    $label.ForeColor = $Color

    return $label
}

$failedLabel = New-StatLabel "FAILED LOGINS: 0" 25 75 ([System.Drawing.Color]::Tomato)
$successLabel = New-StatLabel "SUCCESSFUL LOGINS: 0" 315 75 ([System.Drawing.Color]::LimeGreen)
$banLabel = New-StatLabel "ACTIVE BANS: 0" 640 75 ([System.Drawing.Color]::Orange)
$thresholdLabel = New-StatLabel "BAN AFTER: $Threshold FAILS / $(Get-WindowDisplay)" 895 75 ([System.Drawing.Color]::White)

# IMPROVED STATISTICS HEADER SIZING

$failedLabel.Height = 52
$successLabel.Height = 52
$banLabel.Height = 52
$thresholdLabel.Height = 52

# FONT SIZES

$failedLabel.Font = New-Object System.Drawing.Font("Segoe UI",16)
$successLabel.Font = New-Object System.Drawing.Font("Segoe UI",16)
$banLabel.Font = New-Object System.Drawing.Font("Segoe UI",16)
$thresholdLabel.Font = New-Object System.Drawing.Font("Segoe UI",16)

# WIDEN BAN AFTER DISPLAY

$failedLabel.Width = 270
$successLabel.Width = 305
$banLabel.Width = 235
$thresholdLabel.Width = 360

$form.Controls.AddRange(@(
    $failedLabel,
    $successLabel,
    $banLabel,
    $thresholdLabel
))

# IP MANAGEMENT HEADINGS

$whiteTitle = New-GUILabel "WHITELISTED IP ADDRESSES" 25 145 400 25 13
$whiteTitle.ForeColor = [System.Drawing.Color]::LightGreen
$form.Controls.Add($whiteTitle)

$banTitle = New-GUILabel "BANNED IP ADDRESSES" 725 145 600 25 13
$banTitle.ForeColor = [System.Drawing.Color]::Salmon
$form.Controls.Add($banTitle)

# WHITELIST LIST - MULTI COLUMNS

$whiteList = New-Object System.Windows.Forms.ListBox
$whiteList.Location = New-Object System.Drawing.Point(25,175)
$whiteList.Size = New-Object System.Drawing.Size(450,133)
$whiteList.BackColor = [System.Drawing.Color]::FromArgb(25,34,48)
$whiteList.ForeColor = [System.Drawing.Color]::LightGreen
$whiteList.BorderStyle = "FixedSingle"
$whiteList.Font = New-Object System.Drawing.Font("Consolas",10)

$whiteList.MultiColumn = $true
$whiteList.ColumnWidth = 128
$whiteList.HorizontalScrollbar = $true
$whiteList.IntegralHeight = $false

$form.Controls.Add($whiteList)

# BAN LIST - MULTI COLUMNS

$banList = New-Object System.Windows.Forms.ListBox
$banList.Location = New-Object System.Drawing.Point(500,175)
$banList.Size = New-Object System.Drawing.Size(655,133)
$banList.BackColor = [System.Drawing.Color]::FromArgb(25,34,48)
$banList.ForeColor = [System.Drawing.Color]::Salmon
$banList.BorderStyle = "FixedSingle"
$banList.Font = New-Object System.Drawing.Font("Consolas",10)

$banList.MultiColumn = $true
$banList.ColumnWidth = 128
$banList.HorizontalScrollbar = $true
$banList.IntegralHeight = $false

$form.Controls.Add($banList)

# LIVE ACTIVITY TITLE

$feedTitle = New-GUILabel "LIVE SECURITY ACTIVITY" 25 365 600 30 15
$feedTitle.Font = New-Object System.Drawing.Font(
    "Segoe UI",14,[System.Drawing.FontStyle]::Bold
)
$form.Controls.Add($feedTitle)

# SCROLLING EVENT GRID

$grid = New-Object System.Windows.Forms.DataGridView
$grid.Location = New-Object System.Drawing.Point(25,400)
$grid.Size = New-Object System.Drawing.Size(1130,300)
$grid.BackgroundColor = [System.Drawing.Color]::FromArgb(25,34,48)
$grid.ForeColor = [System.Drawing.Color]::White
$grid.GridColor = [System.Drawing.Color]::FromArgb(55,65,81)
$grid.BorderStyle = "None"
$grid.AllowUserToAddRows = $false
$grid.AllowUserToDeleteRows = $false
$grid.AllowUserToResizeRows = $false
$grid.ReadOnly = $true
$grid.RowHeadersVisible = $false
$grid.SelectionMode = "FullRowSelect"
$grid.MultiSelect = $false
$grid.AutoSizeColumnsMode = "Fill"
$grid.ScrollBars = "Vertical"
$grid.RowTemplate.Height = 28
$grid.ColumnHeadersHeight = 35
$grid.EnableHeadersVisualStyles = $false

$grid.ColumnHeadersDefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(36,47,63)
$grid.ColumnHeadersDefaultCellStyle.ForeColor = [System.Drawing.Color]::White
$grid.DefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(25,34,48)
$grid.DefaultCellStyle.ForeColor = [System.Drawing.Color]::White
$grid.DefaultCellStyle.SelectionBackColor = [System.Drawing.Color]::FromArgb(55,75,100)
$grid.DefaultCellStyle.SelectionForeColor = [System.Drawing.Color]::White
$grid.Font = New-Object System.Drawing.Font("Consolas",9)

# SHARED FONT FOR ACTIVITY FEED ROWS
$script:FeedFont = New-Object System.Drawing.Font(
    "Consolas",
    9,
    [System.Drawing.FontStyle]::Bold
)

$columns = @(
    "RecordID",
    "DateTime",
    "EventID",
    "Status",
    "SourceIP",
    "Username",
    "LogonType",
    "Failures"
)

foreach ($column in $columns) {
    $grid.Columns.Add($column,$column) | Out-Null
}

$grid.Columns["Username"].HeaderText = "DETAILS"

# RECORD ID COLUMN FORMATTING

$grid.Columns["RecordID"].AutoSizeMode = "None"
$grid.Columns["RecordID"].Width = 90

$grid.Columns["RecordID"].DefaultCellStyle.Alignment =
    [System.Windows.Forms.DataGridViewContentAlignment]::MiddleRight

$grid.Columns["RecordID"].HeaderCell.Style.Alignment =
    [System.Windows.Forms.DataGridViewContentAlignment]::MiddleRight

$form.Controls.Add($grid)

# LOGIN FEED

function Add-LoginFeed {
    param(
        [string]$RecordID = "",
        [string]$Time,
        [int]$EventID,
        [string]$IP,
        [string]$Username,
        [string]$LogonType,
        [string]$Failures = "-",
        [string]$Status = ""
    )

    $eventStatus = if (-not [string]::IsNullOrWhiteSpace($Status)) {
        $Status
    }
    elseif ($EventID -eq 4624) {
        "SUCCESS"
    }
    else {
        "FAILED"
    }

    $grid.Rows.Insert(
        0,
        $RecordID,
        $Time,
        $EventID,
        $eventStatus,
        $IP,
        $Username,
        $LogonType,
        $Failures
    )

    $row = $grid.Rows[0]

    if ($eventStatus -eq "PROBE") {
        $row.DefaultCellStyle.ForeColor = [System.Drawing.Color]::Silver
    }
    elseif ($EventID -eq 4624) {
        $row.DefaultCellStyle.ForeColor = [System.Drawing.Color]::LightGreen
    }
    else {
        $row.DefaultCellStyle.ForeColor = [System.Drawing.Color]::Salmon
    }

    while ($grid.Rows.Count -gt $script:FeedLimit) {
        $grid.Rows.RemoveAt($grid.Rows.Count - 1)
    }

    return $row
}

# BAN NOTIFICATION

function Add-BanNotification {
    param([string]$IP)

    # INSERT NEWEST NOTIFICATION DIRECTLY AT TOP

    $grid.Rows.Insert(
        0,
        "",
        (Get-Date -Format "yyyy-MM-dd HH:mm:ss"),
        "",
        "BANNED!!!",
        $IP,
        "",
        "",
        "$Threshold/$Threshold"
    )

    $row = $grid.Rows[0]

    $row.DefaultCellStyle.ForeColor = [System.Drawing.Color]::Red
    $row.DefaultCellStyle.Font = $script:FeedFont

    # ENFORCE FEED LIMIT

    while ($grid.Rows.Count -gt $script:FeedLimit) {
        $grid.Rows.RemoveAt($grid.Rows.Count - 1)
    }
}

# GENERAL SECURITY ACTIVITY FEED


function Add-ActivityFeed {
    param(
        [string]$Category,
        [string]$Message,
        [string]$IP = ""
    )

    $grid.Rows.Insert(
        0,
        "",
        (Get-Date -Format "yyyy-MM-dd HH:mm:ss"),
        "",
        $Category,
        $IP,
        $Message,
        "",
        ""
    )

    $row = $grid.Rows[0]

    switch ($Category) {

        { $_ -match "SUCCESS|COMPLETED|ADDED|UNBANNED|AUDIT OK|BANS CLEARED" } {
            $row.DefaultCellStyle.ForeColor = [System.Drawing.Color]::LightGreen
            break
        }

        { $_ -match "WARNING|PAUSED" } {
            $row.DefaultCellStyle.ForeColor = [System.Drawing.Color]::Orange
            break
        }

        { $_ -match "ERROR|FAILED" } {
            $row.DefaultCellStyle.ForeColor = [System.Drawing.Color]::Red
            break
        }

        { $_ -match "BANNED|REMOVED|MANUAL BAN" } {
            $row.DefaultCellStyle.ForeColor = [System.Drawing.Color]::Salmon
            break
        }

        default {
            $row.DefaultCellStyle.ForeColor = [System.Drawing.Color]::Silver
        }
    }

    $row.DefaultCellStyle.Font = $script:FeedFont

    while ($grid.Rows.Count -gt $script:FeedLimit) {
        $grid.Rows.RemoveAt($grid.Rows.Count - 1)
    }

    return $row
}

# UPDATE IP LISTS

function Update-IPLists {

    $whiteList.Items.Clear()
    $banList.Items.Clear()
	
	$banLabel.Text = "ACTIVE BANS: $($State.Banned.Count)"

    # PROTECTED IPS FIRST

    foreach ($ip in $TrustedIPs) {

        if ($ip -in $State.Whitelisted) {
            [void]$whiteList.Items.Add("* $ip")
        }
    }

    # MANUALLY WHITELISTED IPS

    foreach ($ip in @(
        $State.Whitelisted |
        Where-Object { $_ -notin $TrustedIPs } |
        Sort-Object -Unique
    )) {

        [void]$whiteList.Items.Add($ip)
    }

    # BANNED IPS

    foreach ($ip in @($State.Banned.Keys | Sort-Object)) {
        [void]$banList.Items.Add($ip)
    }
}

# ============================================================
# IP MANAGEMENT
# ============================================================

# UNBAN IP

function Remove-IPBan {
    param([string]$IP)

    if ([string]::IsNullOrWhiteSpace($IP)) {
        return
    }

    $ruleName = "Auto-IPBan-4625-$IP"

    try {
        $rule = $null

        try {
            $rule = Get-NetFirewallRule -Name $ruleName -ErrorAction Stop
        }
        catch {
            if (-not (Test-FirewallRuleNotFoundError -ErrorRecord $_)) {
                throw
            }
        }

        if ($rule) {
            Remove-NetFirewallRule -Name $ruleName -ErrorAction Stop
        }

		# PRESERVE STATE FOR POSSIBLE SAVE ROLLBACK

		$hadBan = $State.Banned.ContainsKey($IP)
		$previousBanTime = $null

		if ($hadBan) {
			$previousBanTime = $State.Banned[$IP]
		}

		$hadFailures = $State.Failures.ContainsKey($IP)
		$previousFailures = $null

		if ($hadFailures) {
			$previousFailures = @($State.Failures[$IP])
		}

		# REMOVE BAN AND FAILURE STATE

		if ($hadBan) {
			$State.Banned.Remove($IP)
		}

		if ($hadFailures) {
			$State.Failures.Remove($IP)
		}
		
        if (-not (Save-State)) {

            # RESTORE PREVIOUS IN-MEMORY STATE

            if ($hadBan) {
                $State.Banned[$IP] = $previousBanTime
            }

            if ($hadFailures) {
                $State.Failures[$IP] = @($previousFailures)
            }

            Write-Log "UNBAN WARNING: FIREWALL RULE REMOVED BUT STATE SAVE FAILED FOR $IP. PREVIOUS STATE RESTORED IN MEMORY."

            Update-IPLists

            [System.Windows.Forms.MessageBox]::Show(
                "The firewall rule was removed, but the change could not be saved.`n`nThe previous ban has been restored in memory. The next firewall audit will attempt to restore its firewall protection.",
                "Unban Save Failed",
                "OK",
                "Warning"
            )

            return
        }

        Update-IPLists
		
        Write-Log "IP UNBANNED: $IP"
		Add-ActivityFeed -Category "BAN REMOVED" -Message "IP address manually unbanned." -IP $IP

        [System.Windows.Forms.MessageBox]::Show(
            "$IP has been unbanned.",
            "AutoIPBan",
            "OK",
            "Information"
        )
    }
    catch {
        Write-Log "UNBAN ERROR: $IP - $_"
    }
}

# CLEAR ALL BANS

function Clear-AllBans {

    $confirm1 = [System.Windows.Forms.MessageBox]::Show(
        "WARNING!`n`n" +
        "You are about to remove ALL AutoIPBan firewall bans.`n`n" +
        "All saved banned IP addresses and failure counters will be cleared.`n`n" +
        "Your whitelist will NOT be affected.`n`n" +
        "Do you want to continue?",
        "CLEAR ALL BANS - WARNING 1 OF 2",
        "YesNo",
        "Warning"
    )

    if ($confirm1 -ne "Yes") {
        return
    }

    $confirm2 = [System.Windows.Forms.MessageBox]::Show(
        "FINAL WARNING!`n`n" +
        "This will permanently remove every firewall rule " +
        "belonging to the Auto-IPBan group.`n`n" +
        "This action cannot be undone automatically.`n`n" +
        "Are you absolutely sure?",
        "CLEAR ALL BANS - FINAL CONFIRMATION",
        "YesNo",
        "Warning"
    )

    if ($confirm2 -ne "Yes") {
        return
    }

    $overlayStarted = $false
    $previousAuditMessage = $auditMessage.Text

    try {

        # SHOW PROGRESS OVERLAY

        $overlayStarted = $true
        Update-ImportProgress "CLEARING ALL FIREWALL BANS..."

        # GET ALL AUTOBAN FIREWALL RULES

        try {

			$managedRules = @(
				Get-NetFirewallRule `
					-Group $FirewallGroup `
					-ErrorAction Stop
			)

            $rules = @($managedRules)

        }
        catch {

            if (Test-FirewallRuleNotFoundError -ErrorRecord $_) {
                $rules = @()
            }
            else {
                throw
            }
        }

        $ruleCount = $rules.Count

        # REMOVE ALL RULES IN ONE OPERATION

        if ($ruleCount -gt 0) {

            Update-ImportProgress "REMOVING $ruleCount FIREWALL RULES..."

            Remove-NetFirewallRule `
                -InputObject $rules `
                -ErrorAction Stop
        }

        # CLEAR SAVED BAN AND FAILURE DATA

        Update-ImportProgress "CLEARING BAN STATE AND FAILURE COUNTERS..."

        $State.Banned.Clear()
        $State.Failures.Clear()

        if (-not (Save-State)) {
            throw "Unable to save the cleared ban state."
        }

        # UPDATE GUI

        Update-ImportProgress "UPDATING DISPLAY..."

        Update-GUIStatistics

        Write-Log "ALL AUTOBAN FIREWALL RULES REMOVED. BAN STATE CLEARED. RULES REMOVED: $ruleCount."
		Add-ActivityFeed -Category "BANS CLEARED" -Message "All bans cleared successfully. Firewall rules removed: $ruleCount. Failure counters reset."

        [System.Windows.Forms.MessageBox]::Show(
            "All bans have been successfully cleared!`n`n" +
            "Firewall rules removed: $ruleCount`n" +
            "Banned IP list cleared.`n" +
            "Failure counters reset.`n" +
            "Whitelist preserved.",
            "AutoIPBan - Bans Cleared",
            "OK",
            "Information"
        )

    }
    catch {

        Write-Log "CLEAR ALL BANS ERROR: $_"
		Add-ActivityFeed -Category "CLEAR BANS FAILED" -Message "Unable to clear all bans: $_"

        [System.Windows.Forms.MessageBox]::Show(
            "Unable to complete the clear operation.`n`n" +
            "Some firewall rules may have already been removed.`n`n" +
            "$_",
            "Clear Bans Error",
            "OK",
            "Error"
        )
    }
    finally {

        # RESTORE ORIGINAL AUDIT DISPLAY

        if ($overlayStarted) {

            $auditOverlay.Visible = $false
            $auditMessage.Text = $previousAuditMessage
        }
    }
}

# ADD IP TO WHITELIST

function Add-TrustedIP {
    param([string]$IP)

    $IP = $IP.Trim()

    if (-not (Test-PublicIPv4 $IP)) {
        [System.Windows.Forms.MessageBox]::Show(
            "Please enter a valid public IPv4 address.",
            "Invalid IP",
            "OK",
            "Warning"
        )
        return
    }

    if ($IP -in $State.Whitelisted) {
        [System.Windows.Forms.MessageBox]::Show(
            "$IP is already whitelisted.",
            "AutoIPBan",
            "OK",
            "Information"
        )
        return
    }

    try {
		$State.Whitelisted += $IP

		if (-not (Save-State)) {

			$State.Whitelisted = @(
				$State.Whitelisted | Where-Object { $_ -ne $IP }
			)

			Write-Log "WHITELIST FAILED: STATE SAVE FAILED FOR $IP"

			[System.Windows.Forms.MessageBox]::Show(
				"The whitelist change could not be saved. No firewall changes were made.",
				"State Save Failed",
				"OK",
				"Error"
			)

			return
		}

        $ruleName = "Auto-IPBan-4625-$IP"

		$matchingRules = @()

		try {

			$matchingRules = @(
				Get-NetFirewallRule `
					-Name $ruleName `
					-ErrorAction Stop
			)
		}
		catch {

			if (-not (Test-FirewallRuleNotFoundError -ErrorRecord $_)) {
				throw
			}
		}


        if ($matchingRules.Count -gt 0) {
            Remove-NetFirewallRule -InputObject $matchingRules -ErrorAction Stop
        }

		if ($State.Banned.ContainsKey($IP)) {
			$State.Banned.Remove($IP)
		}

		if ($State.Failures.ContainsKey($IP)) {
			$State.Failures.Remove($IP)
		}

		$cleanupStateSaved = Save-State
		Update-IPLists

        if (-not $cleanupStateSaved) {

            Write-Log "WARNING: WHITELIST SAVED BUT BAN CLEANUP STATE SAVE FAILED: $IP"

            Add-ActivityFeed -Category "WHITELIST WARNING" -Message "IP was whitelisted, but ban cleanup state could not be saved." -IP $IP

            [System.Windows.Forms.MessageBox]::Show(
                "$IP was successfully added to the whitelist.`r`n`r`nHowever, the ban cleanup changes could not be saved.`r`n`r`nThe whitelist is protected, but stale ban or failure records may reappear after restarting AutoIPBan.",
                "Whitelist Added - Cleanup Warning",
                "OK",
                "Warning"
            )

            return
        }

        Write-Log "IP ADDED TO WHITELIST: $IP"

        Add-ActivityFeed -Category "WHITELIST ADDED" -Message "IP address added to whitelist." -IP $IP

        [System.Windows.Forms.MessageBox]::Show(
            "$IP has been successfully added to the whitelist.",
            "Whitelist Added",
            "OK",
            "Information"
        )
    }
    catch {
        Write-Log "WHITELIST ERROR: $IP - $_"

        $message = (
            "$IP may have been successfully added to the whitelist, " +
            "but firewall cleanup encountered an error.`r`n`r`n" +
            "Please check the firewall rules for this address.`r`n`r`n" +
            "$_"
        )

        [System.Windows.Forms.MessageBox]::Show(
            $message,
            "Whitelist Cleanup Warning",
            "OK",
            "Warning"
        )

        Update-IPLists
    }
}

# REMOVE IP FROM WHITELIST

function Remove-TrustedIP {
    param([string]$IP)

    if ([string]::IsNullOrWhiteSpace($IP)) {
        return
    }

    if ($IP -in $TrustedIPs) {
        [System.Windows.Forms.MessageBox]::Show(
            "This IP is protected in the script configuration and cannot be removed here.",
            "Protected IP",
            "OK",
            "Warning"
        )
        return
    }

    $previousWhitelist = @($State.Whitelisted)

    $State.Whitelisted = @(
        $State.Whitelisted | Where-Object { $_ -ne $IP }
    )

    if (-not (Save-State)) {

        $State.Whitelisted = $previousWhitelist

        Write-Log "WHITELIST REMOVAL FAILED: STATE SAVE FAILED FOR $IP"

        [System.Windows.Forms.MessageBox]::Show(
            "The whitelist change could not be saved. The IP remains whitelisted.",
            "State Save Failed",
            "OK",
            "Error"
        )

        return
    }

    Update-IPLists

    Write-Log "IP REMOVED FROM WHITELIST: $IP"
	Add-ActivityFeed -Category "WHITELIST REMOVED" -Message "IP address removed from whitelist." -IP $IP
}

# ============================================================
# IMPORT / EXPORT IP LISTS
# ============================================================

function Export-IPLists {

    $dialog = New-Object System.Windows.Forms.SaveFileDialog
    $dialog.Title = "Export AutoIPBan Lists"
    $dialog.Filter = "JSON Files (*.json)|*.json"
    $dialog.FileName = "AutoIPBan-Lists-$(Get-Date -Format 'yyyyMMdd-HHmmss').json"

    if ($dialog.ShowDialog() -ne "OK") {
        return
    }

    $overlayStarted = $false

    try {

        # SHOW EXPORT OVERLAY

        Update-ImportProgress (
            "IP LIST EXPORT IN PROGRESS`r`n`r`n" +
            "Preparing exported IP lists. Please wait..."
        )

        $overlayStarted = $true

        # PREPARE EXPORT DATA

        Update-ImportProgress (
            "IP LIST EXPORT IN PROGRESS`r`n`r`n" +
            "Collecting whitelist and banned IP addresses..."
        )

        $exportData = [PSCustomObject]@{
            Version = 1
            ExportedAt = (Get-Date).ToString("o")

            Whitelisted = @(
                $State.Whitelisted | Sort-Object -Unique
            )

            Banned = @(
                $State.Banned.Keys |
                Where-Object {
                    $_ -notin $State.Whitelisted
                } |
                Sort-Object -Unique
            )
        }

        # WRITE EXPORT FILE

        Update-ImportProgress (
            "IP LIST EXPORT IN PROGRESS`r`n`r`n" +
            "Writing export file..."
        )

        $exportData |
            ConvertTo-Json -Depth 5 |
            Set-Content -Path $dialog.FileName -Encoding UTF8 -ErrorAction Stop

        Write-Log "IP LISTS EXPORTED: $($dialog.FileName)"
		Add-ActivityFeed -Category "EXPORT SUCCESS" -Message "IP lists exported successfully."

        $auditOverlay.Visible = $false

        [System.Windows.Forms.MessageBox]::Show(
            "Lists successfully exported.`n`n$($dialog.FileName)",
            "AutoIPBan Export",
            "OK",
            "Information"
        )

    }
    catch {

        Write-Log "EXPORT ERROR: $_"
		Add-ActivityFeed -Category "EXPORT FAILED" -Message "IP list export failed: $_"

        $auditOverlay.Visible = $false

        [System.Windows.Forms.MessageBox]::Show(
            "Export failed.`n$_",
            "Export Error",
            "OK",
            "Error"
        )
    }
    finally {

        if ($overlayStarted) {
            $auditOverlay.Visible = $false
            $auditMessage.Text = "FIREWALL AUDIT IN PROGRESS`r`n`r`nPlease wait while AutoIPBan verifies firewall protection."
        }
    }
}

function Import-IPLists {

    $dialog = New-Object System.Windows.Forms.OpenFileDialog
    $dialog.Title = "Import AutoIPBan Lists"
    $dialog.Filter = "JSON Files (*.json)|*.json"

    if ($dialog.ShowDialog() -ne "OK") {
        return
    }

    $stateChanged = $false
    $overlayStarted = $false

    try {

        $data = Get-Content -Path $dialog.FileName -Raw -ErrorAction Stop |
            ConvertFrom-Json -ErrorAction Stop

        if ($data.Version -ne 1) {
            throw "Unsupported backup file version."
        }

        if ($null -eq $data.Whitelisted -or $null -eq $data.Banned) {
            throw "Backup file is missing required IP lists."
        }

        $confirm = [System.Windows.Forms.MessageBox]::Show(
            "Imported IP addresses will be merged with the existing lists. Continue?",
            "Confirm Import",
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Question
        )

        if ($confirm -ne "Yes") {
            return
        }

        # SHOW IMPORT OVERLAY

        Update-ImportProgress (
            "IP LIST IMPORT IN PROGRESS`r`n`r`n" +
            "Preparing imported IP lists. Please wait..."
        )

        $overlayStarted = $true

        $addedWhitelist = 0
        $addedBanned = 0
        $skipped = 0
        $cleanupFailures = 0

        # BUILD WHITELIST LOOKUP

        $whitelistLookup = @{}

        foreach ($ip in @($State.Whitelisted)) {
            $whitelistLookup[$ip] = $true
        }

        $validWhitelist = @()
        $newWhitelist = @()

        foreach ($ip in @($data.Whitelisted)) {

            if (Test-PublicIPv4 $ip) {

                $validWhitelist += $ip

                if (-not $whitelistLookup.ContainsKey($ip)) {

                    $newWhitelist += $ip
                    $whitelistLookup[$ip] = $true
                }
            }
        }

        # RETRIEVE FIREWALL RULES ONCE

        Update-ImportProgress (
            "IP LIST IMPORT IN PROGRESS`r`n`r`n" +
            "Checking existing firewall rules..."
        )

        try {

            $existingFirewallRules = @(
                Get-NetFirewallRule `
                    -Name "Auto-IPBan-4625-*" `
                    -ErrorAction Stop
            )

            Write-Log "AUTOBAN FIREWALL RULES FOUND FOR IMPORT: $($existingFirewallRules.Count)"
        }
        catch {

            if (Test-FirewallRuleNotFoundError -ErrorRecord $_) {

                $existingFirewallRules = @()
                Write-Log "NO EXISTING AUTOBAN FIREWALL RULES FOUND FOR IMPORT."

            }
            else {

                Write-Log "IMPORT FIREWALL INVENTORY ERROR: $_"
                throw
            }
        }

		$knownFirewallRules = @{}

		foreach ($rule in $existingFirewallRules) {

			if (-not $knownFirewallRules.ContainsKey($rule.Name)) {
				$knownFirewallRules[$rule.Name] = @()
			}

			$knownFirewallRules[$rule.Name] += $rule
		}

        # APPLY NEW WHITELIST ENTRIES

        foreach ($ip in $newWhitelist) {

            $State.Whitelisted += $ip
            $addedWhitelist++
            $stateChanged = $true
        }

        # CLEAR BAN AND FAILURE STATE FOR ALL IMPORTED WHITELIST IPS

        foreach ($ip in $validWhitelist) {

            if ($State.Banned.ContainsKey($ip)) {
                $State.Banned.Remove($ip)
                $stateChanged = $true
            }

            if ($State.Failures.ContainsKey($ip)) {
                $State.Failures.Remove($ip)
                $stateChanged = $true
            }
        }

        # SAVE WHITELIST BEFORE FIREWALL CLEANUP

        if ($stateChanged) {

            Update-ImportProgress (
                "IP LIST IMPORT IN PROGRESS`r`n`r`n" +
                "Saving whitelist changes..."
            )

            if (-not (Save-State)) {
                throw "Unable to save imported whitelist changes."
            }

            $stateChanged = $false
        }


        # REMOVE WHITELISTED FIREWALL RULES

        Update-ImportProgress (
            "IP LIST IMPORT IN PROGRESS`r`n`r`n" +
            "Removing firewall rules for whitelisted addresses..."
        )

        foreach ($ip in $validWhitelist) {

            $ruleName = "Auto-IPBan-4625-$ip"

            if ($knownFirewallRules.ContainsKey($ruleName)) {

                try {
                    Remove-NetFirewallRule -Name $ruleName -ErrorAction Stop
                    $knownFirewallRules.Remove($ruleName)
                }
                catch {

                    $cleanupFailures++

                    Write-Log "IMPORT FIREWALL CLEANUP ERROR FOR $ip : $_"
                    Add-ActivityFeed -Category "IMPORT WARNING" -Message "Firewall cleanup failed for $ip : $_"
                }
            }
        }

        # IMPORT BANNED IP ADDRESSES

        Update-ImportProgress (
            "IP LIST IMPORT IN PROGRESS`r`n`r`n" +
            "Importing banned IP addresses..."
        )

        foreach ($entry in @($data.Banned)) {

            $ip = [string]$entry

            if (
                -not (Test-PublicIPv4 $ip) -or
                (Test-TrustedIP $ip) -or
                $whitelistLookup.ContainsKey($ip)
            ) {
                $skipped++
                continue
            }

            $result = Add-IPBan `
                -IP $ip `
                -DeferSave `
                -KnownFirewallRules $knownFirewallRules

            if ($result) {
                $addedBanned++
                $stateChanged = $true
            }
            else {
                $skipped++
            }
        }

        # SAVE FINAL STATE

        if ($stateChanged) {

            Update-ImportProgress (
                "IP LIST IMPORT IN PROGRESS`r`n`r`n" +
                "Saving imported ban data..."
            )

            if (-not (Save-State)) {
                throw "Unable to save imported ban data."
            }
        }

        Update-GUIStatistics

        if ($cleanupFailures -gt 0) {

            Write-Log "IP LIST IMPORT COMPLETED WITH WARNINGS. WHITELISTED: $addedWhitelist | BANNED: $addedBanned | SKIPPED: $skipped | CLEANUP FAILURES: $cleanupFailures"

            Add-ActivityFeed -Category "IMPORT WARNING" -Message "Import completed with firewall cleanup warnings. Whitelisted: $addedWhitelist | Banned: $addedBanned | Skipped: $skipped | Cleanup failures: $cleanupFailures"
        }
        else {

            Write-Log "IP LIST IMPORT COMPLETED. WHITELISTED: $addedWhitelist | BANNED: $addedBanned | SKIPPED: $skipped"

            Add-ActivityFeed -Category "IMPORT SUCCESS" -Message "IP lists imported successfully. Whitelisted: $addedWhitelist | Banned: $addedBanned | Skipped: $skipped"
        }

        $auditOverlay.Visible = $false

        if ($cleanupFailures -gt 0) {

            $message = (
                "Import completed with warnings.`r`n`r`n" +
                "Whitelisted: $addedWhitelist`r`n" +
                "Banned: $addedBanned`r`n" +
                "Skipped: $skipped`r`n" +
                "Firewall cleanup failures: $cleanupFailures`r`n`r`n" +
                "Some previously banned addresses may still have firewall rules."
            )

            $title = "Import Completed With Warnings"
            $icon = [System.Windows.Forms.MessageBoxIcon]::Warning
        }
        else {

            $message = (
                "Import completed successfully.`r`n`r`n" +
                "Whitelisted: $addedWhitelist`r`n" +
                "Banned: $addedBanned`r`n" +
                "Skipped: $skipped"
            )

            $title = "Import Complete"
            $icon = [System.Windows.Forms.MessageBoxIcon]::Information
        }

        [System.Windows.Forms.MessageBox]::Show(
            $message,
            $title,
            [System.Windows.Forms.MessageBoxButtons]::OK,
            $icon
        )

    }
    catch {

        $importError = $_.ToString()

        Write-Log "IP LIST IMPORT ERROR: $importError"

        Add-ActivityFeed -Category "IMPORT FAILED" -Message "IP list import failed: $importError"

        if ($stateChanged) {

            try {

                if (-not (Save-State)) {
                    Write-Log "CRITICAL: IMPORT RECOVERY SAVE FAILED. PARTIAL IMPORT CHANGES MAY NOT BE PERSISTED."
                }

            }
            catch {
                Write-Log "IMPORT RECOVERY SAVE ERROR: $_"
            }
        }

        Update-GUIStatistics

        $auditOverlay.Visible = $false

        [System.Windows.Forms.MessageBox]::Show(
            "The import did not complete successfully.`r`n`r`nSome changes may already have been applied.`r`n`r`nPlease review the whitelist, banned IPs, and firewall rules.`r`n`r`n$importError",
            "Import Failed - Partial Changes Possible",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        )
    }
    finally {

        if ($overlayStarted) {
            $auditOverlay.Visible = $false
            $auditMessage.Text = "FIREWALL AUDIT IN PROGRESS`r`n`r`nPlease wait while AutoIPBan verifies firewall protection."
        }
    }
}

# MANUALLY BAN IP

function Add-ManualBan {

    $IP = [Microsoft.VisualBasic.Interaction]::InputBox(
        "Enter the public IPv4 address you want to ban:",
        "Manually Ban IP",
        ""
    ).Trim()

    if ([string]::IsNullOrWhiteSpace($IP)) {
        return
    }

    if (-not (Test-PublicIPv4 $IP)) {
        [System.Windows.Forms.MessageBox]::Show(
            "Please enter a valid public IPv4 address.",
            "Invalid IP",
            "OK",
            "Warning"
        )
        return
    }

    if (Test-TrustedIP $IP) {
        [System.Windows.Forms.MessageBox]::Show(
            "$IP is whitelisted and cannot be banned.",
            "Protected IP",
            "OK",
            "Warning"
        )
        return
    }
	
	# CHECK IF ALREADY BANNED

	if ($State.Banned.ContainsKey($IP)) {
		[System.Windows.Forms.MessageBox]::Show(
			"$IP is already banned.",
			"Already Banned",
			"OK",
			"Information"
		)
		return
	}

    if (Add-IPBan -IP $IP) {

        Write-Log "MANUAL BAN: $IP"
		Add-ActivityFeed -Category "MANUAL BAN" -Message "IP address manually banned." -IP $IP

        Add-BanNotification -IP $IP

        Update-IPLists

        [System.Windows.Forms.MessageBox]::Show(
            "$IP has been manually banned.",
            "AutoIPBan",
            "OK",
            "Information"
        )
    }
    else {
        Write-Log "MANUAL BAN FAILED: $IP - Add-IPBan returned false; see preceding firewall/state error."
        [System.Windows.Forms.MessageBox]::Show(
            "AutoIPBan could not create or verify the firewall ban for $IP.`r`n`r`nCheck activity.log for the exact firewall or state error. The IP was NOT recorded as banned.",
            "Manual Ban Failed",
            "OK",
            "Error"
        )
    }
}

# MANUALLY ADD TO WHITELIST

function Add-ManualWhitelist {

    $IP = [Microsoft.VisualBasic.Interaction]::InputBox(
        "Enter the public IPv4 address you want to whitelist:",
        "Add IP to Whitelist",
        ""
    ).Trim()

    if ([string]::IsNullOrWhiteSpace($IP)) {
        return
    }

    Add-TrustedIP -IP $IP
}

# ============================================================
# MANAGEMENT BUTTONS
# ============================================================

# REMOVE WHITELIST

$removeWhitelistButton = New-Object System.Windows.Forms.Button
$removeWhitelistButton.Text = "REMOVE WHITELIST"
$removeWhitelistButton.Size = New-Object System.Drawing.Size(230,35)
$removeWhitelistButton.BackColor = [System.Drawing.Color]::FromArgb(70,55,55)
$removeWhitelistButton.ForeColor = [System.Drawing.Color]::White
$removeWhitelistButton.FlatStyle = "Flat"
$form.Controls.Add($removeWhitelistButton)

$removeWhitelistButton.Add_Click({

    if ($null -eq $whiteList.SelectedItem) {
        [System.Windows.Forms.MessageBox]::Show(
            "Please select an IP from the whitelist.",
            "Select IP",
            "OK",
            "Warning"
        )
        return
    }

    $selectedIP = ([string]$whiteList.SelectedItem) -replace '^\* ', ''

	Remove-TrustedIP -IP $selectedIP
})

# ADD WHITELIST

$addWhitelistButton = New-Object System.Windows.Forms.Button
$addWhitelistButton.Text = "ADD WHITELIST IP"
$addWhitelistButton.Size = New-Object System.Drawing.Size(230,35)
$addWhitelistButton.BackColor = [System.Drawing.Color]::FromArgb(30,90,55)
$addWhitelistButton.ForeColor = [System.Drawing.Color]::White
$addWhitelistButton.FlatStyle = "Flat"
$form.Controls.Add($addWhitelistButton)

$addWhitelistButton.Add_Click({
    Add-ManualWhitelist
})

# UNBAN

$unbanButton = New-Object System.Windows.Forms.Button
$unbanButton.Text = "UNBAN SELECTED IP"
$unbanButton.Size = New-Object System.Drawing.Size(180,35)
$unbanButton.BackColor = [System.Drawing.Color]::DarkGreen
$unbanButton.ForeColor = [System.Drawing.Color]::White
$unbanButton.FlatStyle = "Flat"
$form.Controls.Add($unbanButton)

$unbanButton.Add_Click({

    if ($null -eq $banList.SelectedItem) {
        [System.Windows.Forms.MessageBox]::Show(
            "Please select an IP from the banned list.",
            "Select IP",
            "OK",
            "Warning"
        )
        return
    }

    Remove-IPBan -IP ([string]$banList.SelectedItem)
})

# MANUAL BAN

$manualBanButton = New-Object System.Windows.Forms.Button
$manualBanButton.Text = "MANUALLY BAN IP"
$manualBanButton.Size = New-Object System.Drawing.Size(200,35)
$manualBanButton.BackColor = [System.Drawing.Color]::DarkRed
$manualBanButton.ForeColor = [System.Drawing.Color]::White
$manualBanButton.FlatStyle = "Flat"
$form.Controls.Add($manualBanButton)

$manualBanButton.Add_Click({
    Add-ManualBan
})

# BAN SELECTED IP FROM LIVE ACTIVITY

$banSelectedButton = New-Object System.Windows.Forms.Button
$banSelectedButton.Text = "BAN SELECTED IP"
$banSelectedButton.Size = New-Object System.Drawing.Size(180,35)
$banSelectedButton.BackColor = [System.Drawing.Color]::FromArgb(150,45,35)
$banSelectedButton.ForeColor = [System.Drawing.Color]::White
$banSelectedButton.FlatStyle = "Flat"

$form.Controls.Add($banSelectedButton)

$banSelectedButton.Add_Click({

    if ($grid.SelectedRows.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show(
            "Please select a login event first.",
            "Select Event",
            "OK",
            "Warning"
        )
        return
    }

    $IP = [string]$grid.SelectedRows[0].Cells["SourceIP"].Value

    if (-not (Test-PublicIPv4 $IP)) {
        [System.Windows.Forms.MessageBox]::Show(
            "The selected event does not contain a valid public IPv4 address.",
            "Invalid IP",
            "OK",
            "Warning"
        )
        return
    }

    if (Test-TrustedIP $IP) {
        [System.Windows.Forms.MessageBox]::Show(
            "$IP is protected by the whitelist and cannot be banned.",
            "Protected IP",
            "OK",
            "Warning"
        )
        return
    }

    if ($State.Banned.ContainsKey($IP)) {
        [System.Windows.Forms.MessageBox]::Show(
            "$IP is already banned.",
            "Already Banned",
            "OK",
            "Information"
        )
        return
    }

    $confirm = [System.Windows.Forms.MessageBox]::Show(
        "Permanently ban $IP?",
        "Confirm Ban",
        "YesNo",
        "Warning"
    )

    if ($confirm -ne "Yes") {
        return
    }

    if (Add-IPBan -IP $IP) {

        Write-Log "MANUAL BAN FROM LIVE ACTIVITY: $IP"
		Add-ActivityFeed -Category "MANUAL BAN" -Message "IP address manually banned from live activity." -IP $IP

        Add-BanNotification -IP $IP

        Update-GUIStatistics

        [System.Windows.Forms.MessageBox]::Show(
            "$IP has been banned successfully.",
            "AutoIPBan",
            "OK",
            "Information"
        )
    }
    else {
        Write-Log "LIVE ACTIVITY MANUAL BAN FAILED: $IP - Add-IPBan returned false; see preceding firewall/state error."
        [System.Windows.Forms.MessageBox]::Show(
            "AutoIPBan could not create or verify the firewall ban for $IP.`r`n`r`nCheck activity.log for the exact firewall or state error. The IP was NOT recorded as banned.",
            "Manual Ban Failed",
            "OK",
            "Error"
        )
    }
})

# EXPORT BUTTON

$exportButton = New-Object System.Windows.Forms.Button
$exportButton.Text = "EXPORT LISTS"
$exportButton.Size = New-Object System.Drawing.Size(120,35)
$exportButton.BackColor = [System.Drawing.Color]::FromArgb(35,75,110)
$exportButton.ForeColor = [System.Drawing.Color]::White
$exportButton.FlatStyle = "Flat"
$form.Controls.Add($exportButton)

$exportButton.Add_Click({
    Export-IPLists
})

# IMPORT BUTTON

$importButton = New-Object System.Windows.Forms.Button
$importButton.Text = "IMPORT LISTS"
$importButton.Size = New-Object System.Drawing.Size(120,35)
$importButton.BackColor = [System.Drawing.Color]::FromArgb(30,90,55)
$importButton.ForeColor = [System.Drawing.Color]::White
$importButton.FlatStyle = "Flat"
$form.Controls.Add($importButton)

$importButton.Add_Click({
    Import-IPLists
})

# CLEAR ALL BANS BUTTON

$clearAllBansButton = New-Object System.Windows.Forms.Button
$clearAllBansButton.Text = "CLEAR ALL BANS"
$clearAllBansButton.Size = New-Object System.Drawing.Size(115,28)
$clearAllBansButton.BackColor = [System.Drawing.Color]::FromArgb(150,25,25)
$clearAllBansButton.ForeColor = [System.Drawing.Color]::White
$clearAllBansButton.FlatStyle = "Flat"

$form.Controls.Add($clearAllBansButton)

$clearAllBansButton.Add_Click({
    Clear-AllBans
})

# ============================================================
# STATISTICS
# ============================================================

function Update-GUIStatistics {

    $failedLabel.Text = "FAILED LOGINS: $script:TotalFailures"
    $successLabel.Text = "SUCCESSFUL LOGINS: $script:TotalSuccesses"
    $banLabel.Text = "ACTIVE BANS: $($State.Banned.Count)"

    $thresholdLabel.Text = "BAN AFTER: $Threshold FAILS / $(Get-WindowDisplay)"

    Update-IPLists
}

# ============================================================
# LIVE BAN SETTINGS WINDOW
# ============================================================

function Open-BanSettings {

    $settingsForm = New-Object System.Windows.Forms.Form
    $settingsForm.Text = "AutoIPBan Settings"
    $settingsForm.Size = New-Object System.Drawing.Size(380,440)
    $settingsForm.StartPosition = "CenterParent"
    $settingsForm.FormBorderStyle = "FixedDialog"
    $settingsForm.MaximizeBox = $false
    $settingsForm.BackColor = [System.Drawing.Color]::FromArgb(20,27,38)
    $settingsForm.ForeColor = [System.Drawing.Color]::White

    $label1 = New-GUILabel "Failed attempts before ban:" 20 20 320 25 11
    $settingsForm.Controls.Add($label1)

    $thresholdInput = New-Object System.Windows.Forms.NumericUpDown
    $thresholdInput.Location = New-Object System.Drawing.Point(20,50)
    $thresholdInput.Size = New-Object System.Drawing.Size(320,30)
    $thresholdInput.Minimum = 1
    $thresholdInput.Maximum = 1000
    $thresholdInput.Value = $Threshold
    $settingsForm.Controls.Add($thresholdInput)

    $label2 = New-GUILabel "Detection window (minutes):" 20 95 320 25 11
    $settingsForm.Controls.Add($label2)

    $windowInput = New-Object System.Windows.Forms.NumericUpDown
    $windowInput.Location = New-Object System.Drawing.Point(20,125)
    $windowInput.Size = New-Object System.Drawing.Size(320,30)
    $windowInput.Minimum = 1
    $windowInput.Maximum = 10080
    $windowInput.Value = $WindowMinutes
    $settingsForm.Controls.Add($windowInput)
	
	# FIREWALL AUDIT FREQUENCY

	$label3 = New-GUILabel "Firewall audit frequency (minutes):" 20 165 320 25 11
	$settingsForm.Controls.Add($label3)

	$auditFrequencyInput = New-Object System.Windows.Forms.NumericUpDown
	$auditFrequencyInput.Location = New-Object System.Drawing.Point(20,195)
	$auditFrequencyInput.Size = New-Object System.Drawing.Size(320,30)
	$auditFrequencyInput.Minimum = 1
	$auditFrequencyInput.Maximum = 1440
	$auditFrequencyInput.Value = $FirewallAuditMinutes
	$settingsForm.Controls.Add($auditFrequencyInput)

	# INITIAL FIREWALL AUDIT DELAY

	$label4 = New-GUILabel "Initial firewall audit delay (minutes):" 20 235 320 25 11
	$settingsForm.Controls.Add($label4)

	$initialDelayInput = New-Object System.Windows.Forms.NumericUpDown
	$initialDelayInput.Location = New-Object System.Drawing.Point(20,265)
	$initialDelayInput.Size = New-Object System.Drawing.Size(320,30)
	$initialDelayInput.Minimum = 1
	$initialDelayInput.Maximum = 1000
	$initialDelayInput.Value = $InitialAuditDelay
	$settingsForm.Controls.Add($initialDelayInput)

    $saveButton = New-Object System.Windows.Forms.Button
    $saveButton.Text = "SAVE SETTINGS"
    $saveButton.Location = New-Object System.Drawing.Point(20,345)
    $saveButton.Size = New-Object System.Drawing.Size(150,35)
    $saveButton.BackColor = [System.Drawing.Color]::FromArgb(30,90,55)
    $saveButton.ForeColor = [System.Drawing.Color]::White
    $saveButton.FlatStyle = "Flat"
    $settingsForm.Controls.Add($saveButton)

    $cancelButton = New-Object System.Windows.Forms.Button
    $cancelButton.Text = "CANCEL"
    $cancelButton.Location = New-Object System.Drawing.Point(190,345)
    $cancelButton.Size = New-Object System.Drawing.Size(150,35)
    $cancelButton.BackColor = [System.Drawing.Color]::FromArgb(70,55,55)
    $cancelButton.ForeColor = [System.Drawing.Color]::White
    $cancelButton.FlatStyle = "Flat"
    $settingsForm.Controls.Add($cancelButton)

    $saveButton.Add_Click({

        # PRESERVE CURRENT SETTINGS

        $oldThreshold = $script:Threshold
        $oldWindowMinutes = $script:WindowMinutes
        $oldFirewallAuditMinutes = $script:FirewallAuditMinutes
        $oldInitialAuditDelay = $script:InitialAuditDelay
        $oldSettings = $State.Settings

        # APPLY NEW SETTINGS

        $script:Threshold = [int]$thresholdInput.Value
        $script:WindowMinutes = [int]$windowInput.Value
        $script:FirewallAuditMinutes = [int]$auditFrequencyInput.Value
        $script:InitialAuditDelay = [int]$initialDelayInput.Value

        $State.Settings = @{
            Threshold = $script:Threshold
            WindowMinutes = $script:WindowMinutes
            FirewallAuditMinutes = $script:FirewallAuditMinutes
            InitialAuditDelay = $script:InitialAuditDelay
        }

        # SAVE SETTINGS

        if (-not (Save-State)) {

            # RESTORE PREVIOUS SETTINGS

            $script:Threshold = $oldThreshold
            $script:WindowMinutes = $oldWindowMinutes
            $script:FirewallAuditMinutes = $oldFirewallAuditMinutes
            $script:InitialAuditDelay = $oldInitialAuditDelay
            $State.Settings = $oldSettings

            [System.Windows.Forms.MessageBox]::Show(
                "Settings could not be saved. Your previous settings have been restored.",
                "Settings Save Failed",
                "OK",
                "Error"
            )

            return
        }

        # APPLY NEW FIREWALL AUDIT SCHEDULE

        $script:NextFirewallAudit = (
            Get-Date
        ).AddMinutes($script:FirewallAuditMinutes)

        Update-FirewallAuditDisplay

        Update-GUIStatistics

        Write-Log "SETTINGS UPDATED: THRESHOLD=$Threshold WINDOW=$WindowMinutes MINUTES FIREWALL AUDIT=$FirewallAuditMinutes MINUTES"

        $settingsForm.Close()
    })

    $cancelButton.Add_Click({
        $settingsForm.Close()
    })

    [void]$settingsForm.ShowDialog($form)
}

# ============================================================
# RESPONSIVE LAYOUT
# ============================================================

function Set-GUILayout {

    $clientWidth = $form.ClientSize.Width
    $clientHeight = $form.ClientSize.Height

	$margin = 25
	$gap = 20

    # WHITELIST GETS LESS WIDTH
    # BAN LIST GETS MORE WIDTH

    $whiteWidth = [int](($clientWidth - ($margin * 2) - $gap) * 0.424)
    $banWidth = $clientWidth - ($margin * 2) - $gap - $whiteWidth

    $rightX = $margin + $whiteWidth + $gap

    $whiteTitle.Location = New-Object System.Drawing.Point($margin,145)
    $whiteTitle.Size = New-Object System.Drawing.Size($whiteWidth,25)

	$banTitle.Location = New-Object System.Drawing.Point($rightX,145)
	$banTitle.Size = New-Object System.Drawing.Size(($banWidth - 165),25)

	# CLEAR ALL BANS - BESIDE BAN LIST HEADING

	$clearAllBansButton.Location = New-Object System.Drawing.Point(
		($rightX + $banWidth - 120),140
	)
	
	# SETTINGS - RIGHT ANCHORED

	$settingsButton.Location = New-Object System.Drawing.Point(
		($clientWidth - $margin - $settingsButton.Width),
		20
	)
	
    $whiteList.Location = New-Object System.Drawing.Point($margin,175)
    $whiteList.Size = New-Object System.Drawing.Size($whiteWidth,140)

    $banList.Location = New-Object System.Drawing.Point($rightX,175)
    $banList.Size = New-Object System.Drawing.Size($banWidth,140)

	# WHITELIST BUTTONS

	$removeWhitelistButton.Location = New-Object System.Drawing.Point($margin,318)

	$addWhitelistButton.Location = New-Object System.Drawing.Point(
		($margin + 240),318
	)

    # BAN BUTTONS

    $unbanButton.Location = New-Object System.Drawing.Point($rightX,318)

    $manualBanButton.Location = New-Object System.Drawing.Point(
        ($rightX + 190),318
    )
	
	# FOOTER

	$toggleButton.Location = New-Object System.Drawing.Point(
		$margin,($clientHeight - 65)
	)

	# LOG LABEL - LEAVE ROOM FOR BAN SELECTED BUTTON

	$banSelectedButton.Location = New-Object System.Drawing.Point(
		($clientWidth - $margin - 190),
		($clientHeight - 65)
	)
	
	# RUNTIME DISPLAY - LEFT OF BAN SELECTED BUTTON

	$runtimeLabel.Location = New-Object System.Drawing.Point(
		($banSelectedButton.Left - 200),
		($clientHeight - 58)
	)

	$runtimeLabel.Size = New-Object System.Drawing.Size(200,30)
	$runtimeLabel.BringToFront()

	$logLabel.Location = New-Object System.Drawing.Point(
		270,($clientHeight - 55)
	)

	$logLabel.Width = [Math]::Max(
		200,
		($runtimeLabel.Left - $logLabel.Left - 10)
	)
	
	# IMPORT / EXPORT BUTTONS - RIGHT ANCHORED

	$importButton.Location = New-Object System.Drawing.Point(
		($clientWidth - $margin - 120),318
	)

	$exportButton.Location = New-Object System.Drawing.Point(
		($importButton.Left - 130),318
	)

    # LIVE ACTIVITY

    $feedTitle.Location = New-Object System.Drawing.Point($margin,365)

    $grid.Location = New-Object System.Drawing.Point($margin,400)

    $grid.Size = New-Object System.Drawing.Size(
        ($clientWidth - ($margin * 2)),
        [Math]::Max(150,($clientHeight - 500))
    )

    # FOOTER

    $toggleButton.Location = New-Object System.Drawing.Point(
        $margin,($clientHeight - 65)
    )

    $logLabel.Location = New-Object System.Drawing.Point(
        270,($clientHeight - 55)
    )
}

$form.Add_Resize({
    Set-GUILayout
})

# ============================================================
# EVENT PROCESSING
# ============================================================

function Process-Event-Core {
    param($Event)

    $eventXml = $null
    $xml = $null
    $data = $null
    $item = $null
    $recent = $null
    $row = $null

    try {

        # EXTRACT EVENT DATA

        $eventXml = $Event.ToXml()
        $xml = [xml]$eventXml
        $eventXml = $null

        $data = @{}

        foreach ($item in $xml.Event.EventData.Data) {
            $data[$item.Name] = $item.InnerText
        }

        $eventID = [int]$xml.Event.System.EventID
        $type = [string]$data["LogonType"]
        $ip = [string]$data["IpAddress"]
        $username = [string]$data["TargetUserName"]

        if ($type -notin $LogonTypes) {
            return
        }

        if (-not (Test-PublicIPv4 $ip)) {
            return
        }

        $isTrusted = Test-TrustedIP $ip
        $eventTime = $Event.TimeCreated
        $displayTime = $eventTime.ToString("yyyy-MM-dd HH:mm:ss")
        $recordID = [string]$Event.RecordId

                # SUCCESSFUL LOGIN

        if ($eventID -eq 4624) {

            $targetSid = [string]$data["TargetUserSid"]
            $lmPackage = [string]$data["LmPackageName"]

            if ($username -eq "ANONYMOUS LOGON" -or $targetSid -eq "S-1-5-7") {

                $probeDetail = if (-not [string]::IsNullOrWhiteSpace($lmPackage) -and $lmPackage -ne "-") {
                    "Null Session Probe ($lmPackage)"
                }
                else {
                    "Null Session Probe"
                }

                Add-LoginFeed `
                    -RecordID $recordID `
                    -Time $displayTime `
                    -EventID 4624 `
                    -Status "PROBE" `
                    -IP $ip `
                    -Username $probeDetail `
                    -LogonType $type

                Write-Log "NULL SESSION PROBE: IP=$ip TYPE=$type PACKAGE=$lmPackage"

                return
            }

            $script:TotalSuccesses++

            Add-LoginFeed `
                -RecordID $recordID `
                -Time $displayTime `
                -EventID 4624 `
                -IP $ip `
                -Username $username `
                -LogonType $type

            if ($State.Failures.ContainsKey($ip)) {

                $State.Failures.Remove($ip)

                Write-Log "SUCCESSFUL LOGIN - COUNTER RESET: IP=$ip USER=$username TYPE=$type"
            }

            return
        }


        # FAILED LOGIN

        if ($eventID -ne 4625) {
            return
        }

        # WHITELISTED FAILED LOGIN

        if ($isTrusted) {

            Add-LoginFeed `
                -RecordID $recordID `
                -Time $displayTime `
                -EventID 4625 `
                -IP $ip `
                -Username $username `
                -LogonType $type `
                -Failures "WHITELISTED"

            return
        }

        if ($State.Banned.ContainsKey($ip)) {
            return
        }

        # TRACK FAILURE WINDOW

        $cutoff = $eventTime.AddMinutes(-$WindowMinutes)

        if (-not $State.Failures.ContainsKey($ip)) {
            $State.Failures[$ip] = @()
        }

        $recent = @(
            $State.Failures[$ip] |
            Where-Object {
                $_ -gt $cutoff -and $_ -le $eventTime
            }
        )

        $recent += $eventTime
        $State.Failures[$ip] = $recent

        $count = $recent.Count

        $script:TotalFailures++

        $failureDisplay = "$count/$Threshold"

        $row = Add-LoginFeed `
            -RecordID $recordID `
            -Time $displayTime `
            -EventID 4625 `
            -IP $ip `
            -Username $username `
            -LogonType $type `
            -Failures $failureDisplay

        Write-Log "FAILED LOGIN: IP=$ip USER=$username TYPE=$type COUNT=$count/$Threshold"

        # BAN THRESHOLD

        if ($count -ge $Threshold) {

            if (Add-IPBan -IP $ip -DeferSave) {

                Write-Log "BAN TRIGGERED BY EVENT 4625: $ip"

                $row.Cells["Status"].Value = "BANNED!!!"
                $row.Cells["Failures"].Value = "BANNED!!!"

                $row.DefaultCellStyle.ForeColor =
                    [System.Drawing.Color]::Red

                Add-BanNotification -IP $ip

                if ($State.Failures.ContainsKey($ip)) {
                    $State.Failures.Remove($ip)
                }
            }
            else {
                Write-Log "AUTOMATIC BAN FAILED: $ip - Add-IPBan returned false; see preceding firewall/state error."
            }
        }
    }
    finally {

        # RELEASE TEMPORARY EVENT PARSING DATA

        if ($null -ne $data) {
            $data.Clear()
        }

        $eventXml = $null
        $xml = $null
        $data = $null
        $item = $null
        $recent = $null
        $row = $null
        $Event = $null
    }
}

# ============================================================
# START / STOP BUTTON
# ============================================================

$toggleButton = New-Object System.Windows.Forms.Button
$toggleButton.Text = "STOP MONITORING"
$toggleButton.Size = New-Object System.Drawing.Size(220,45)
$toggleButton.BackColor = [System.Drawing.Color]::DarkRed
$toggleButton.ForeColor = [System.Drawing.Color]::White
$toggleButton.FlatStyle = "Flat"

$toggleButton.Font = New-Object System.Drawing.Font(
    "Segoe UI",10,[System.Drawing.FontStyle]::Bold
)

$form.Controls.Add($toggleButton)

$logLabel = New-GUILabel "LOG: $LogFile" 270 670 850 25 9
$logLabel.ForeColor = [System.Drawing.Color]::Silver
$form.Controls.Add($logLabel)

# RUNTIME DISPLAY

$script:StartTime = Get-Date

$runtimeLabel = New-GUILabel "RUNTIME: 00:00:00" 900 670 200 25 11
$runtimeLabel.ForeColor = [System.Drawing.Color]::Silver
$runtimeLabel.Font = New-Object System.Drawing.Font(
    "Segoe UI",10,[System.Drawing.FontStyle]::Bold
)

$form.Controls.Add($runtimeLabel)

# FIREWALL AUDIT OVERLAY

$auditOverlay = New-Object System.Windows.Forms.Panel
$auditOverlay.Dock = "Fill"
$auditOverlay.BackColor = [System.Drawing.Color]::Black
$auditOverlay.Visible = $false

$auditMessage = New-Object System.Windows.Forms.Label
$auditMessage.Dock = "Fill"
$auditMessage.TextAlign = "MiddleCenter"
$auditMessage.ForeColor = [System.Drawing.Color]::White
$auditMessage.BackColor = [System.Drawing.Color]::Black
$auditMessage.Font = New-Object System.Drawing.Font(
    "Segoe UI",24,[System.Drawing.FontStyle]::Bold
)

$auditMessage.Text = "FIREWALL AUDIT IN PROGRESS`r`n`r`nPlease wait while AutoIPBan verifies firewall protection."

$auditOverlay.Controls.Add($auditMessage)

$form.Controls.Add($auditOverlay)

$auditOverlay.BringToFront()

# INITIAL SECURITY EVENT CATCH-UP OVERLAY (SEPARATE FROM FIREWALL AUDIT)
# These are different operations and must never overwrite each other's status.
$initializingOverlay = New-Object System.Windows.Forms.Panel
$initializingOverlay.Dock = "Fill"
$initializingOverlay.BackColor = [System.Drawing.Color]::Black
$initializingOverlay.Visible = $false

$initializingMessage = New-Object System.Windows.Forms.Label
$initializingMessage.Dock = "Fill"
$initializingMessage.TextAlign = "MiddleCenter"
$initializingMessage.ForeColor = [System.Drawing.Color]::White
$initializingMessage.BackColor = [System.Drawing.Color]::Black
$initializingMessage.Font = New-Object System.Drawing.Font(
    "Segoe UI",24,[System.Drawing.FontStyle]::Bold
)
$initializingMessage.Text = "AUTOBAN INITIALIZING`r`n`r`nPlease wait while AutoIPBan catches up on Windows Security events."
$initializingOverlay.Controls.Add($initializingMessage)
$form.Controls.Add($initializingOverlay)
$initializingOverlay.BringToFront()

# IMPORT PROGRESS DISPLAY

function Process-Event {
    param($Event)

    Process-Event-Core -Event $Event
}

function Update-ImportProgress {
    param([string]$Message)

    $auditMessage.Text = $Message

    $auditOverlay.Visible = $true
    $auditOverlay.BringToFront()

    $auditOverlay.Refresh()
    $form.Refresh()
}

# ONE UI TIMER + STOPWATCH. The timer refreshes both displays every second;
# the stopwatch measures elapsed runtime independently of UI scheduling.
$script:RuntimeStopwatch = $null
$script:MonitorWorkStopwatch = $null
$script:MonitorWorkFirstTick = $true

function Update-RuntimeDisplay {
    if ($null -eq $script:RuntimeStopwatch) { return }
    $elapsed = $script:RuntimeStopwatch.Elapsed
    $hours = [int][Math]::Floor($elapsed.TotalHours)
    $runtimeLabel.Text = "RUNTIME: {0:00}:{1:00}:{2:00}" -f `
        $hours, $elapsed.Minutes, $elapsed.Seconds
}

# Anchor runtime to when the window is actually displayed, not script startup.
$form.Add_Shown({
    $script:RuntimeStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    Update-RuntimeDisplay
    Update-FirewallAuditDisplay
})

$toggleButton.Add_Click({

    if ($script:Monitoring) {

        $script:Monitoring = $false

        $toggleButton.Text = "START MONITORING"
        $toggleButton.BackColor = [System.Drawing.Color]::DarkGreen

        $status.Text = "MONITORING PAUSED"
        $status.ForeColor = [System.Drawing.Color]::Orange

        Write-Log "MONITORING PAUSED BY USER."

    }
    else {

        $script:Monitoring = $true

        $toggleButton.Text = "STOP MONITORING"
        $toggleButton.BackColor = [System.Drawing.Color]::DarkRed

        $status.Text = "PROTECTION ACTIVE"
        $status.ForeColor = [System.Drawing.Color]::LimeGreen

        Write-Log "MONITORING RESUMED BY USER."
    }
})

# ============================================================
# STARTUP AND MONITORING
# ============================================================

try {
    Initialize-State

	# SCHEDULE FIRST FIREWALL AUDIT

	$script:FirewallAuditResult = "PENDING"

	$script:NextFirewallAudit = (
		Get-Date
	).AddMinutes($InitialAuditDelay)

	Update-FirewallAuditDisplay

	Write-Log "INITIAL FIREWALL AUDIT SCHEDULED IN $InitialAuditDelay MINUTES."

    Write-Log "AUTOBAN GUI SERVICE STARTED."

    Update-GUIStatistics
    Set-GUILayout

	# INITIAL SECURITY EVENT CATCH-UP

	$script:InitialCatchUpPending = $true

	# MEMORY RECOVERY SETTINGS

	$script:MemoryRestartThresholdBytes = [long]4294967296
	$script:RestartAfterClose = $false
	
	# STATE PRUNING AND MEMORY MAINTENANCE SCHEDULES
	$script:LastStatePrune = (Get-Date).AddMinutes(-5)

	# WINDOWS FORMS TIMER

	$script:MonitorTimer = New-Object System.Windows.Forms.Timer
    $script:MonitorTimer.Interval = 1000
    $script:MonitorWorkStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    $script:MonitorWorkFirstTick = $true

    $script:MonitorTimer.Add_Tick({

		try {

            # UI refreshes run every second. Runtime is measured by Stopwatch;
            # the audit countdown is refreshed from the same single timer.
            Update-RuntimeDisplay
            Update-FirewallAuditDisplay

            # Keep all substantive monitoring work on the original 3-second
            # cadence. The first tick runs immediately; later work is gated.
            if (-not $script:MonitorWorkFirstTick) {
                if ($script:MonitorWorkStopwatch.Elapsed.TotalSeconds -lt $PollSeconds) {
                    return
                }
            }
            $script:MonitorWorkFirstTick = $false
            $script:MonitorWorkStopwatch.Restart()

			# CHECK PRIVATE MEMORY USAGE

			$memoryProcess = [System.Diagnostics.Process]::GetCurrentProcess()

			try {
				$privateBytes = $memoryProcess.PrivateMemorySize64
			}
			finally {
				$memoryProcess.Dispose()
			}

			if ($privateBytes -ge $script:MemoryRestartThresholdBytes) {

				$memoryGB = [Math]::Round(
					$privateBytes / 1GB, 2
				)

				Write-Log "MEMORY THRESHOLD REACHED: $memoryGB GB. BEGINNING GRACEFUL RESTART."

				$script:Monitoring = $false
				$script:MonitorTimer.Stop()

				if (Save-State) {

					Write-Log "MEMORY RECOVERY STATE SAVE SUCCESSFUL. CLOSING FOR RESTART."

					$script:RestartAfterClose = $true

					$form.Close()

					return
				}
				else {

					$script:StateSaveFailed = $true

					$toggleButton.Text = "RESTART REQUIRED"
					$toggleButton.Enabled = $false

					$status.Text = "MEMORY RECOVERY SAVE FAILED"
					$status.ForeColor = [System.Drawing.Color]::Red

					Write-Log "CRITICAL: MEMORY RECOVERY SAVE FAILED. AUTOMATIC RESTART CANCELLED."

					[System.Windows.Forms.MessageBox]::Show(
						"AutoIPBan reached its memory recovery threshold, but could not save its state.`r`n`r`nMonitoring has been stopped. The last known good checkpoint has been preserved.",
						"Memory Recovery Failure",
						"OK",
						"Error"
					)

					return
				}
			}

			# UPDATE FIREWALL AUDIT COUNTDOWN

			Update-FirewallAuditDisplay

			# PERIODIC FIREWALL AUDIT

			if ((Get-Date) -ge $script:NextFirewallAudit) {

				# PREVENT TIMER RE-ENTRY DURING AUDIT

				$script:MonitorTimer.Stop()

				try {

					# DISPLAY AUDIT OVERLAY

					$auditOverlay.Visible = $true
					$auditOverlay.BringToFront()

					$auditOverlay.Refresh()
					$form.Refresh()

					Write-Log "FIREWALL AUDIT DISPLAY STARTED."

					Audit-FirewallBans

				}
				finally {

					# HIDE AUDIT OVERLAY

					$auditOverlay.Visible = $false

					# SCHEDULE NEXT AUDIT AFTER COMPLETION

					$script:NextFirewallAudit = (
						Get-Date
					).AddMinutes($FirewallAuditMinutes)

					Update-FirewallAuditDisplay

					# RESUME MONITOR TIMER

					$script:MonitorTimer.Start()
				}
			}

			# PAUSE LOGIN EVENT MONITORING ONLY

			if (-not $script:Monitoring) {
				return
			}

			$stateChanged = $false
			$guiChanged = $false

			# CHECK CURRENT SECURITY LOG POSITION

			$lastId = [long]$State.LastRecordId

			try {

				$currentLatestRecordId = Get-LatestSecurityRecordId
				
				if (
					$script:InitialCatchUpPending -and
					$currentLatestRecordId -gt $lastId
				) {

					$initializingMessage.Text = (
						"AUTOBAN INITIALIZING`r`n`r`n" +
						"Please wait while AutoIPBan catches up on Windows Security events.`r`n`r`n" +
						"This may take several minutes depending on the number of events."
					)

					$initializingOverlay.Visible = $true
					$initializingOverlay.BringToFront()

					$initializingOverlay.Refresh()
					$form.Refresh()

					Write-Log "INITIAL SECURITY EVENT CATCH-UP STARTED."
				}

				$script:LastSecurityLogReadError = $null
			}
			catch {

				$message = $_.Exception.Message

				if ($script:LastSecurityLogReadError -ne $message) {

					Write-Log "SECURITY LOG READ ERROR: $message"

					$script:LastSecurityLogReadError = $message
				}

				return
			}


            # CHECK FOR SECURITY LOG CLEAR EVENT

            $latestClearTime = $null
            $clearEventRecordId = $null

            if (
                ((Get-Date) - $script:LastSecurityLogClearCheck).TotalSeconds `
                    -ge $script:SecurityLogClearCheckIntervalSeconds
            ) {

                $script:LastSecurityLogClearCheck = Get-Date

                $latestClearTime = Get-LatestSecurityLogClearTime

                $clearEventRecordId = $script:LatestSecurityLogClearRecordId
            }

            $logWasCleared = $false
            $clearEventDetected = $false

			$recordIdResetDetected = $false

			# DETECT SECURITY LOG RECORD ID RESET

			if (
				$currentLatestRecordId -lt $lastId -or
				(
					$null -ne $script:LastObservedSecurityRecordId -and
					$currentLatestRecordId -lt $script:LastObservedSecurityRecordId
				)
			) {

				$recordIdResetDetected = $true
				$logWasCleared = $true
			}

			# ESTABLISH CURRENT RECORD ID BASELINE

			$script:LastObservedSecurityRecordId = [long]$currentLatestRecordId

            if ($null -ne $latestClearTime) {

                if ($null -eq $State.LastLogClearTime -or
                    $latestClearTime -gt [datetime]$State.LastLogClearTime) {

                    $logWasCleared = $true
                    $clearEventDetected = $true
                }
            }

            # RECOVER FROM SECURITY LOG CLEAR

            if ($logWasCleared) {

                Write-Log "SECURITY LOG CLEAR OR RECORD ID RESET DETECTED. PREVIOUS RECORD ID=$lastId CURRENT RECORD ID=$currentLatestRecordId"

                # ESTABLISH THE RECOVERY CHECKPOINT

                if ($clearEventDetected -and $null -ne $clearEventRecordId) {

                    $State.LastRecordId = [long]$clearEventRecordId

                    Write-Log "SECURITY LOG CLEAR EVENT CHECKPOINT ESTABLISHED: RECORD ID=$clearEventRecordId"
                }
                elseif ($recordIdResetDetected) {

                    $State.LastRecordId = [long]0

                    Write-Log "SECURITY LOG RESET CHECKPOINT ESTABLISHED: RECORD ID=0"
                }

				Write-Log "SECURITY LOG RECOVERY CHECKPOINT ESTABLISHED: RECORD ID=$($State.LastRecordId)"

				if ($null -ne $latestClearTime) {
					$State.LastLogClearTime = $latestClearTime
				}

				if (-not (Save-State)) {

					$script:StateSaveFailed = $true
					$script:Monitoring = $false

					$script:MonitorTimer.Stop()

					$toggleButton.Text = "RESTART REQUIRED"
					$toggleButton.Enabled = $false

					$status.Text = "STATE SAVE FAILED - RESTART REQUIRED"
					$status.ForeColor = [System.Drawing.Color]::Red

					Write-Log "CRITICAL: SECURITY LOG RECOVERY CHECKPOINT SAVE FAILED. MONITORING STOPPED."

					[System.Windows.Forms.MessageBox]::Show(
						"AutoIPBan could not save its Security log recovery checkpoint.`r`n`r`nMonitoring has been stopped to prevent events from being skipped.`r`n`r`nPlease close and restart AutoIPBan.",
						"Critical State Save Failure",
						"OK",
						"Error"
					)

					return
				}

				$lastId = [long]$State.LastRecordId
            }
            elseif ($null -ne $latestClearTime -and
                $null -eq $State.LastLogClearTime) {

                $State.LastLogClearTime = $latestClearTime
                $stateChanged = $true
            }

			# GET NEW SECURITY EVENTS OLDEST FIRST VIA NATIVE .NET EVENTLOGREADER
			# (AVOIDS GET-WINEVENT PIPELINE & EXCEPTION MEMORY LEAKS)

			$xpath = "*[System[(EventID=4625 or EventID=4624) and (EventRecordID > $lastId)]]"

			$eventQuery = $null
			$eventReader = $null
			$events = New-Object 'System.Collections.Generic.List[System.Diagnostics.Eventing.Reader.EventRecord]'

			try {

				$eventQuery = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery(
					"Security",
					[System.Diagnostics.Eventing.Reader.PathType]::LogName,
					$xpath
				)

				$eventReader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($eventQuery)

				while ($events.Count -lt $BatchSize) {
					$nextRecord = $eventReader.ReadEvent()
					if ($null -eq $nextRecord) {
						break
					}
					$events.Add($nextRecord)
				}
			}
			finally {
				if ($null -ne $eventReader) {
					$eventReader.Dispose()
					$eventReader = $null
				}
				$eventQuery = $null
			}

			# PROCESS EVENTS IN RECORD ID ORDER

			$processedCount = 0
			$batchCount = $events.Count

			try {

				for ($eventIndex = 0; $eventIndex -lt $batchCount; $eventIndex++) {

					$event = $events[$eventIndex]

					try {

						$processedCount++

						if (
							$script:InitialCatchUpPending -and
							($processedCount -eq 1 -or ($processedCount % 25) -eq 0)
						) {

							$initializingMessage.Text = (
								"AUTOBAN INITIALIZING`r`n`r`n" +
								"Catching up on Windows Security events...`r`n`r`n" +
								"Processed $processedCount of $batchCount events in this batch.`r`n`r`n" +
								"Please wait..."
							)

							$initializingOverlay.Visible = $true
							$initializingOverlay.BringToFront()
							$initializingOverlay.Refresh()
							$form.Refresh()
						}

						Process-Event -Event $event

						# CAPTURE RECORD ID BEFORE DISPOSAL

						$processedRecordId = [long]$event.RecordId

						# CHECKPOINT EVERY EVENT

						$State.LastRecordId = $processedRecordId

						if (-not (Save-State)) {

							$script:StateSaveFailed = $true
							$script:Monitoring = $false

							$script:MonitorTimer.Stop()

							$toggleButton.Text = "RESTART REQUIRED"
							$toggleButton.Enabled = $false

							$status.Text = "STATE SAVE FAILED - RESTART REQUIRED"
							$status.ForeColor = [System.Drawing.Color]::Red

							Write-Log "CRITICAL: EVENT CHECKPOINT SAVE FAILED. MONITORING STOPPED. RESTART APPLICATION TO RECOVER."

							[System.Windows.Forms.MessageBox]::Show(
								"AutoIPBan could not save its event checkpoint.`r`n`r`nMonitoring has been stopped to prevent events from being skipped.`r`n`r`nPlease close and restart AutoIPBan.",
								"Critical State Save Failure",
								"OK",
								"Error"
							)

							return
						}

						$stateChanged = $false
						$guiChanged = $true
					}
					finally {

						# DISPOSE CURRENT EVENT IMMEDIATELY

						if ($null -ne $event) {

							try {
								$event.Dispose()
							}
							catch {
								Write-Log "EVENT DISPOSAL WARNING: $_"
							}
						}

						# REMOVE EVENT FROM BATCH LIST

						$events[$eventIndex] = $null

						$event = $null
						$processedRecordId = $null
					}
				}
			}
			finally {

				# DISPOSE ANY EVENTS REMAINING AFTER AN ERROR OR EARLY EXIT

				if ($null -ne $events) {

					for ($remainingIndex = 0; $remainingIndex -lt $events.Count; $remainingIndex++) {

						$eventRecord = $events[$remainingIndex]

						if ($null -ne $eventRecord) {

							try {
								$eventRecord.Dispose()
							}
							catch {
								Write-Log "REMAINING EVENT DISPOSAL WARNING: $_"
							}
						}

						$events[$remainingIndex] = $null
					}

					$events.Clear()
				}

				# RELEASE BATCH REFERENCES

				$event = $null
				$eventRecord = $null
				$events = $null
			}
			
			# COMPLETE INITIAL SECURITY EVENT CATCH-UP

			if ($script:InitialCatchUpPending -and $batchCount -eq 0) {

				$script:InitialCatchUpPending = $false
				$initializingOverlay.Visible = $false

				Write-Log "INITIAL SECURITY EVENT CATCH-UP COMPLETED."
			}

			# PERIODIC STATE PRUNING & GARBAGE COLLECTION

			$now = Get-Date

			if (($now - $script:LastStatePrune).TotalMinutes -ge 5) {

				$script:LastStatePrune = $now

				# PRUNE EXPIRED FAILURE TIMESTAMPS

				$cutoff = $now.AddMinutes(-$WindowMinutes)

				foreach ($ip in @($State.Failures.Keys)) {

					$oldCount = @($State.Failures[$ip]).Count

					$State.Failures[$ip] = @(
						$State.Failures[$ip] |
						Where-Object { $_ -gt $cutoff }
					)

					if ($State.Failures[$ip].Count -ne $oldCount) {
						$stateChanged = $true
					}

					if ($State.Failures[$ip].Count -eq 0) {

						$State.Failures.Remove($ip)
						$stateChanged = $true
					}
				}

				# RETAIN LAST 30 DAYS OF BAN HISTORY

				$historyCutoff = $now.AddDays(-$HistoryDays)

				$oldHistoryCount = @($State.BanHistory).Count

				$State.BanHistory = @(
					$State.BanHistory |
					Where-Object { $_.Date -ge $historyCutoff }
				)

				if ($State.BanHistory.Count -ne $oldHistoryCount) {
					$stateChanged = $true
				}

				# FORCE .NET GC TO RELEASE UNMANAGED EVENTLOG/CIM HANDLES
				[System.GC]::Collect()
				[System.GC]::WaitForPendingFinalizers()
			}

			# SAVE ONLY IF PRUNING OR MIGRATION CHANGED STATE

			if ($stateChanged) {

				if (-not (Save-State)) {
					Write-Log "WARNING: STATE SAVE FAILED AFTER FAILURE/HISTORY PRUNING. CHANGES WILL BE RETRIED ON NEXT APPLICATION SAVE."
				}
			}

			# REFRESH GUI ONLY WHEN EVENTS WERE PROCESSED

			if ($guiChanged) {
				Update-GUIStatistics
			}

			# PREVENT ACCUMULATED POWERSHELL $ERROR GROWTH
			$Error.Clear()
			
		}
		catch {
			Write-Log "MONITOR ERROR: $_"
            Write-Log "MONITOR ERROR DETAIL: Type=$($_.Exception.GetType().FullName) HResult=$($_.Exception.HResult) ScriptStack=$($_.ScriptStackTrace)"
		}
	})

    $script:Monitoring = $true

    # START TIMER

    $script:MonitorTimer.Start()

    # CLOSE WINDOW

	$form.Add_FormClosing({

		$script:Monitoring = $false

		$script:MonitorTimer.Stop()

		if ($script:RestartAfterClose) {

			Write-Log "FINAL STATE SAVE SKIPPED: MEMORY RECOVERY STATE WAS ALREADY SAVED."

		}
		elseif (-not $script:StateSaveFailed) {

			Save-State

		}
		else {

			Write-Log "FINAL STATE SAVE SKIPPED: PREVIOUS CHECKPOINT SAVE FAILED. PRESERVING LAST KNOWN GOOD STATE."

		}

		Write-Log "AUTOBAN GUI SERVICE STOPPED."
	})

	# DISPLAY GUI

	[System.Windows.Forms.Application]::Run($form)

	# RELEASE MONITOR TIMER

	if ($null -ne $script:MonitorTimer) {

		try {
			$script:MonitorTimer.Stop()
			$script:MonitorTimer.Dispose()
		}
		catch {
			Write-Log "MONITOR TIMER DISPOSAL ERROR: $_"
		}

		$script:MonitorTimer = $null
	}

	# RELEASE SHARED FEED FONT

	if ($null -ne $script:FeedFont) {

		try {
			$script:FeedFont.Dispose()
		}
		catch {
			Write-Log "FEED FONT DISPOSAL ERROR: $_"
		}

		$script:FeedFont = $null
	}

	# RELEASE SINGLE INSTANCE PROTECTION

	if ($null -ne $script:InstanceMutex) {

		try {
			$script:InstanceMutex.ReleaseMutex()
		}
		catch {
			Write-Log "INSTANCE MUTEX RELEASE ERROR: $_"
		}

		try {
			$script:InstanceMutex.Dispose()
		}
		catch {
			Write-Log "INSTANCE MUTEX DISPOSE ERROR: $_"
		}

		$script:InstanceMutex = $null
	}

	# AUTOMATIC MEMORY RECOVERY RESTART

	if ($script:RestartAfterClose) {

		try {

			Write-Log "STARTING FRESH AUTOBAN PROCESS AFTER MEMORY RECOVERY."

			Start-Process `
				-FilePath (Join-Path $PSHOME "powershell.exe") `
				-ArgumentList @(
					"-NoProfile",
					"-ExecutionPolicy",
					"Bypass",
					"-File",
					"`"$PSCommandPath`""
				) `
				-WindowStyle Hidden

		}
		catch {

			Write-Log "MEMORY RECOVERY RESTART FAILED: $_"

		}
	}
}

catch {

    Write-Log "FATAL ERROR: $_"

    Write-Host "FATAL ERROR: $_" -ForegroundColor Red
	
	# RELEASE SINGLE INSTANCE PROTECTION

	if ($null -ne $script:InstanceMutex) {

		try {
			$script:InstanceMutex.ReleaseMutex()
		}
		catch {
			Write-Log "INSTANCE MUTEX RELEASE ERROR: $_"
		}

		try {
			$script:InstanceMutex.Dispose()
		}
		catch {
			Write-Log "INSTANCE MUTEX DISPOSE ERROR: $_"
		}

		$script:InstanceMutex = $null
	}

        [System.Windows.Forms.MessageBox]::Show(
        "AutoIPBan encountered a fatal startup error:`r`n`r`n$_",
        "AutoIPBan - Fatal Error",
        "OK",
        "Error"
    )
}
