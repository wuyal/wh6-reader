# WH6 Memory Scanner - Direct ReadProcessMemory, no VirtualQuery
# Just try reading at 64KB intervals and extract patterns
$ErrorActionPreference = "SilentlyContinue"

Add-Type -Namespace WH6Scan -Name Native -MemberDefinition @"
[DllImport("kernel32.dll")]
public static extern IntPtr OpenProcess(int access, bool inherit, int pid);
[DllImport("kernel32.dll")]
public static extern bool CloseHandle(IntPtr h);
[DllImport("kernel32.dll")]
public static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, int len, ref int read);
"@

# Find WH6
$wh6 = Get-Process | Where-Object { $_.Name -like "*mytrader*" } | Select-Object -First 1
if (-not $wh6) { Write-Error "WH6 not found"; exit 1 }
$pid = $wh6.Id
Write-Host "PID=$pid"

# Open
$h = [WH6Scan.Native]::OpenProcess(0x0410, $false, $pid)
if ($h -eq [IntPtr]::Zero) { Write-Error "Open failed"; exit 1 }
Write-Host "Handle=$h"

# Patterns
$PATTERNS = @{
    "position"      = @(0xB3,0xD6,0xB2,0xD6,0x3A)
    "trade_partial" = @(0xB7,0xD6,0xB2,0xD6,0xC3,0xB3,0xB3,0xD6)
    "trade_full"    = @(0xB3,0xD6,0xB2,0xD6,0x28)
    "order_submit"  = @(0xCE,0xDC,0xCC,0xD8,0xB7,0xA5,0xCB,0xCD)
    "order_fail"    = @(0xCE,0xDC,0xCC,0xD8,0xCA,0xD4,0xB0,0xDC)
    "order_success" = @(0xCE,0xDC,0xCC,0xD8,0xB3,0xD6,0xB9,0xE6)
    "equity_bar"    = @(0xCE,0xD2,0xBB,0xAA,0xD4,0xC6,0xBD,0xDA)
    "al2606"        = @(0x61,0x6C,0x32,0x36,0x30,0x36)
}

$GBK = [System.Text.Encoding]::GetEncoding("GBK")
$STEP = 64KB  # 65536
$READ_SIZE = 64KB
$MAX_ADDR = [Int64]0x7FFFFFFFFFFF
$BUF_SIZE = $READ_SIZE
$buf = [byte[]]::new($BUF_SIZE)

$scanAddr = 0x10000
$matches = 0
$reads = 0
$lastReport = Get-Date

Write-Host "Scanning 0x10000 to 0x7FFFFFFFFFFF..."

while ($scanAddr -lt $MAX_ADDR) {
    $bytesRead = 0
    $ok = [WH6Scan.Native]::ReadProcessMemory($h, [IntPtr]$scanAddr, $buf, $BUF_SIZE, [ref]$bytesRead)
    
    if ($ok -and $bytesRead -gt 0) {
        $reads++
        
        if ((Get-Date) -gt $lastReport.AddSeconds(10)) {
            Write-Host "  reads=$reads matches=$matches addr=$($scanAddr.ToString('X16'))"
            $lastReport = Get-Date
        }
        
        foreach ($pname in $PATTERNS.Keys) {
            $pat = $PATTERNS[$pname]
            $pLen = $pat.Length
            
            for ($i = 0; $i -le ($bytesRead - $pLen); $i++) {
                $m = $true
                for ($j = 0; $j -lt $pLen; $j++) {
                    if ($buf[$i+$j] -ne $pat[$j]) { $m = $false; break }
                }
                if ($m) {
                    $matches++
                    $s = [Math]::Max(0, $i - 512)
                    $e = [Math]::Min($bytesRead, $i + $pLen + 4096)
                    $chunk = $buf[$s..($e-1)]
                    $gbkText = $GBK.GetString($chunk)
                    $clean = $gbkText -replace "[^\x20-\x7E\u4E00-\u9FFF]", " "
                    Write-Output "FOUND|$pname|$([Int64]$scanAddr + $i)|$($clean.Trim())"
                    $i += $pLen
                }
            }
        }
    }
    
    $scanAddr += $STEP
}

[WH6Scan.Native]::CloseHandle($h) | Out-Null
Write-Host "DONE|reads=$reads matches=$matches"
