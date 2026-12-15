# ============================================================
# Qualys Scan Coverage Check
# Checks whether IPs in hosts.txt were scanned in given weeks
# ============================================================

# --- Credentials (replace with your values) ---
$QualysUsername = "YOUR_USERNAME"
$QualysPassword = "YOUR_PASSWORD"

# --- Platform URL (change if your platform is different) ---
# Common ones:
#   https://qualysapi.qualys.com          (US Platform 1)
#   https://qualysapi.qg2.apps.qualys.com (US Platform 2)
#   https://qualysapi.qg3.apps.qualys.com (US Platform 3)
#   https://qualysapi.qg4.apps.qualys.com (US Platform 4)
#   https://qualysapi.qualys.eu          (EU)
$BaseUrl = "https://qualysapi.qualys.com"

# --- Input / Output ---
$HostsFile   = "C:\qualys\hosts.txt"
$OutputCsv   = "C:\qualys\scan_coverage_report.csv"
$LogFile     = "C:\qualys\scan_coverage_log.txt"

# Weeks to check (start of each week). 
# The script will check from that date through +6 days.
$WeekStarts = @(
    "2025-07-27",
    "2025-08-10",
    "2025-08-23",
    "2025-09-07",
    "2025-09-21",
    "2025-10-05",
    "2025-10-19",
    "2025-10-26"
)

# ============================================================
# Helper functions
# ============================================================

function Write-Log {
    param([string]$Message)
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $line = "[$ts] $Message"
    Write-Host $line
    Add-Content -Path $LogFile -Value $line
}

function Get-BasicAuthHeader {
    $pair = "${QualysUsername}:${QualysPassword}"
    $bytes = [System.Text.Encoding]::ASCII.GetBytes($pair)
    $base64 = [System.Convert]::ToBase64String($bytes)
    return @{
        "Authorization"   = "Basic $base64"
        "X-Requested-With"= "PowerShell Qualys Scan Coverage"
    }
}

function Invoke-QualysApi {
    param(
        [string]$Uri,
        [hashtable]$Body,
        [string]$Method = "POST"
    )

    $headers = Get-BasicAuthHeader
    try {
        $response = Invoke-RestMethod -Uri $Uri -Method $Method -Headers $headers -Body $Body -ContentType "application/x-www-form-urlencoded"
        return $response
    }
    catch {
        Write-Log "ERROR calling $Uri : $($_.Exception.Message)"
        if ($_.Exception.Response) {
            $reader = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
            $errorBody = $reader.ReadToEnd()
            Write-Log "Response body: $errorBody"
        }
        throw
    }
}

# ============================================================
# Main
# ============================================================

Write-Log "=== Starting Qualys scan coverage check ==="

# Load IPs
if (-not (Test-Path $HostsFile)) {
    Write-Log "ERROR: Hosts file not found: $HostsFile"
    exit 1
}

$ips = Get-Content $HostsFile |
       Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' } |
       ForEach-Object { $_.Trim() } |
       Select-Object -Unique

Write-Log "Loaded $($ips.Count) unique IP addresses"

if ($ips.Count -eq 0) {
    Write-Log "No valid IPs found. Exiting."
    exit 1
}

# Qualys Scanner Details API accepts multiple IPs (comma-separated).
# For large lists you may need to chunk them (e.g. 50–100 at a time).
$chunkSize = 50
$ipChunks = @()
for ($i = 0; $i -lt $ips.Count; $i += $chunkSize) {
    $ipChunks += ,($ips[$i..([Math]::Min($i + $chunkSize - 1, $ips.Count - 1))] -join ",")
}

$results = @()

foreach ($weekStart in $WeekStarts) {
    $startDate = [datetime]::ParseExact($weekStart, "yyyy-MM-dd", $null)
    $endDate   = $startDate.AddDays(6)

    $since = $startDate.ToString("yyyy-MM-dd")
    $until = $endDate.ToString("yyyy-MM-dd")

    Write-Log "Checking week $since → $until"

    $scannedThisWeek = @{}   # IP → list of scan refs / details

    foreach ($chunk in $ipChunks) {
        $uri = "$BaseUrl/api/2.0/fo/scan/scanner/"
        $body = @{
            action          = "list"
            ips             = $chunk
            scan_date_since = $since
            scan_date_to    = $until
            output_format   = "xml"   # API returns XML
        }

        try {
            $xml = Invoke-QualysApi -Uri $uri -Body $body

            # Parse the XML response
            # Structure is roughly:
            # SCANNER_DETAILS_OUTPUT / RESPONSE / SCANNER_DETAILS_LIST / SCANNER_DETAILS
            if ($xml.SCANNER_DETAILS_OUTPUT.RESPONSE.SCANNER_DETAILS_LIST) {
                $details = $xml.SCANNER_DETAILS_OUTPUT.RESPONSE.SCANNER_DETAILS_LIST.SCANNER_DETAILS
                if ($details -isnot [array]) { $details = @($details) }

                foreach ($d in $details) {
                    $ip = $d.IP
                    if (-not $scannedThisWeek.ContainsKey($ip)) {
                        $scannedThisWeek[$ip] = @()
                    }
                    $scannedThisWeek[$ip] += [PSCustomObject]@{
                        ScanRef     = $d.SCAN_REF
                        ScanDate    = $d.SCAN_DATE
                        Scanner     = $d.SCANNER
                        ScannerType = $d.SCANNER_TYPE
                    }
                }
            }
        }
        catch {
            Write-Log "Failed for chunk in week $since : $_"
        }

        Start-Sleep -Milliseconds 500   # be nice to the API
    }

    # Build result rows for this week
    foreach ($ip in $ips) {
        $wasScanned = $scannedThisWeek.ContainsKey($ip)
        $detail = if ($wasScanned) {
            ($scannedThisWeek[$ip] | ForEach-Object { "$($_.ScanDate) [$($_.ScanRef)] via $($_.Scanner)" }) -join "; "
        } else {
            ""
        }

        $results += [PSCustomObject]@{
            IP              = $ip
            WeekStart       = $since
            WeekEnd         = $until
            Scanned         = $wasScanned
            ScanDetails     = $detail
        }
    }
}

# Also pull current LAST_VULN_SCAN_DATETIME for reference (Host List API)
Write-Log "Fetching current last-scan dates from Host List API..."

$lastScanMap = @{}
foreach ($chunk in $ipChunks) {
    $uri = "$BaseUrl/api/2.0/fo/asset/host/"
    $body = @{
        action           = "list"
        ips              = $chunk
        details          = "Basic"
        truncation_limit = 0
    }

    try {
        $xml = Invoke-QualysApi -Uri $uri -Body $body
        if ($xml.HOST_LIST_OUTPUT.RESPONSE.HOST_LIST) {
            $hosts = $xml.HOST_LIST_OUTPUT.RESPONSE.HOST_LIST.HOST
            if ($hosts -isnot [array]) { $hosts = @($hosts) }
            foreach ($h in $hosts) {
                $lastScanMap[$h.IP] = $h.LAST_VULN_SCAN_DATETIME
            }
        }
    }
    catch {
        Write-Log "Host List call failed: $_"
    }
    Start-Sleep -Milliseconds 500
}

# Enrich results with last known scan date
$results | ForEach-Object {
    $_ | Add-Member -NotePropertyName "CurrentLastVulnScan" -NotePropertyValue ($lastScanMap[$_.IP]) -Force
}

# Export
$results | Export-Csv -Path $OutputCsv -NoTypeInformation -Encoding UTF8
Write-Log "Report written to $OutputCsv"

# Summary
Write-Log "=== Summary ==="
$results | Group-Object WeekStart | ForEach-Object {
    $scannedCount = ($_.Group | Where-Object { $_.Scanned }).Count
    $total = $_.Group.Count
    Write-Log "Week $($_.Name): $scannedCount / $total IPs had scan activity"
}

Write-Log "=== Done ==="
