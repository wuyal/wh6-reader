# WH6 Memory Scanner - PowerShell native
$ErrorActionPreference = "SilentlyContinue"
$start = Get-Date

# Win32 API
Add-Type -Namespace WH6 -Name Native -MemberDefinition @"
[DllImport("kernel32.dll", CharSet=CharSet.Auto)]
public static extern IntPtr OpenProcess(int access, bool inherit, int pid);
[DllImport("kernel32.dll")]
public static extern bool CloseHandle(IntPtr h);
[DllImport("kernel32.dll")]
public static extern int VirtualQuery(IntPtr h, IntPtr addr, byte[] buf, int len);
[DllImport("kernel32.dll")]
public static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, int len, ref int read);
"@

# Find WH6
$wh6 = Get-Process | Where-Object { $_.ProcessName -like "*mytrader*" } | Select-Object -First 1
if (-not $wh6) { Write-Error "WH6 not found"; exit 1 }
$pid = $wh6.Id
$title = $wh6.MainWindowTitle
Write-Host "PID=$pid $title"

# Open
$h = [WH6.Native]::OpenProcess(0x0410, $false, $pid)
if ($h -eq [IntPtr]::Zero) {
    Write-Host "Open FAILED err=$( [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() )"
    exit 1
}
Write-Host "Handle=$h"

# Patterns (GBK bytes)
$PATTERNS = @{
    "position"      = @(0xB3,0xD6,0xB2,0xD6,0x3A)
    "trade_partial" = @(0xB7,0xD6,0xB2,0xD6,0xC3,0xB3,0xB3,0xD6)
    "trade_full"    = @(0xB3,0xD6,0xB2,0xD6,0x28)
    "order_submit"  = @(0xCE,0xDC,0xCC,0xD8,0xB7,0xA5,0xCB,0xCD)
    "order_fail"    = @(0xCE,0xDC,0xCC,0xD8,0xCA,0xD4,0xB0,0xDC)
    "order_success" = @(0xCE,0xDC,0xCC,0xD8,0xB3,0xD6,0xB9,0xE6)
    "equity_bar"    = @(0xCE,0xD2,0xBB,0xAA,0xD4,0xC6,0xBD,0xDA)
    "account_id"    = @(0x31,0x33,0x34,0x32,0x39,0x36,0x39,0x35,0x30,0x33,0x31)
    "al2606"        = @(0x61,0x6C,0x32,0x36,0x30,0x36)
}

$MBI_SIZE = 48
$MAX_READ = 16MB
$MIN_ADDR = [Int64]0x10000
$READABLE = @(@(0x02,0x04,0x08,0x10,0x20,0x40,0x80))

$bufMBI = New-Object byte[] $MBI_SIZE
$bufData = New-Object byte[] $MAX_READ
$scanAddr = $MIN_ADDR
$regions = 0; $matches = 0
$last5s = Get-Date

Write-Host "Scanning..."

while ($true) {
    $ret = [WH6.Native]::VirtualQuery($h, [IntPtr]$scanAddr, $bufMBI, $MBI_SIZE)
    if ($ret -eq 0) { break }

    # Parse MBI: RegionSize at offset 20 (Int32), State at 24 (UInt32), Protect at 28 (UInt32)
    $regionSize = [BitConverter]::ToInt32($bufMBI, 20)
    $state = [BitConverter]::ToUInt32($bufMBI, 24)
    $protect = [BitConverter]::ToUInt32($bufMBI, 28)

    if ($state -eq 0x1000 -and $regionSize -gt 0 -and $regionSize -lt 200MB) {
        if ($protect -in $READABLE) {
            $bytesRead = 0
            $ok = [WH6.Native]::ReadProcessMemory($h, [IntPtr]$scanAddr, $bufData, $MAX_READ, [ref]$bytesRead)
            if ($ok -and $bytesRead -gt 0) {
                $regions++
                if ((Get-Date) -gt $last5s.AddSeconds(10)) {
                    Write-Host "  regions=$regions matches=$matches"
                    $last5s = Get-Date
                }
                foreach ($pname in $PATTERNS.Keys) {
                    $pat = $PATTERNS[$pname]
                    $pLen = $pat.Length
                    for ($i = 0; $i -le ($bytesRead - $pLen); $i++) {
                        $m = $true
                        for ($j = 0; $j -lt $pLen; $j++) {
                            if ($bufData[$i+$j] -ne $pat[$j]) { $m = $false; break }
                        }
                        if ($m) {
                            $matches++
                            $s = [Math]::Max(0, $i - 512)
                            $e = [Math]::Min($bytesRead, $i + $pLen + 4096)
                            $ctx = $bufData[$s..($e-1)]
                            $b64 = [Convert]::ToBase64String($ctx)
                            Write-Output "MATCH|$pname|$([Int64]$scanAddr + $i)|$b64"
                            $i += $pLen
                        }
                    }
                }
            }
        }
    }
    $scanAddr += $regionSize
    if ($regionSize -eq 0) { break }
}

[WH6.Native]::CloseHandle($h) | Out-Null
$elapsed = [Math]::Round(((Get-Date) - $start).TotalSeconds, 1)
Write-Host "Done. regions=$regions matches=$matches time=${elapsed}s"
Write-Output "EOF"
