# WH6 Memory Scanner - Final
$ErrorActionPreference = "SilentlyContinue"
$startTime = Get-Date

Add-Type -Namespace WH6Scan -Name Native -MemberDefinition @"
[DllImport("kernel32.dll")]
public static extern IntPtr OpenProcess(int access, bool inherit, int pid);
[DllImport("kernel32.dll")]
public static extern bool CloseHandle(IntPtr h);
[DllImport("kernel32.dll")]
public static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, int len, ref int read);
[DllImport("kernel32.dll")]
public static extern int VirtualQuery(IntPtr hProcess, IntPtr lpAddress, IntPtr lpBuffer, int dwLength);
"@

# Find WH6
$wh6 = Get-Process | Where-Object { $_.Name -like "*mytrader*" } | Select-Object -First 1
if (-not $wh6) { Write-Host "ERROR|WH6 not found"; exit 1 }
$pid = $wh6.Id
Write-Host "PID=$pid"

$h = [WH6Scan.Native]::OpenProcess(0x0410, $false, $pid)
if ($h -eq [IntPtr]::Zero) {
    Write-Host "ERROR|Open failed"
    exit 1
}
Write-Host "Handle=$h"

# Memory scan
$MBI_SZ = 48
$STATE_COMMIT = 0x1000
$READABLE = @(0x02,0x04,0x08,0x10,0x20,0x40,0x80)
$MAX_READ = 8MB

$mbiPtr = [System.Runtime.InteropServices.Marshal]::AllocHGlobal($MBI_SZ)
$buf = [byte[]]::new($MAX_READ)
$scanAddr = [Int64]0x10000
$regionCount = 0
$matchCount = 0
$lastReport = Get-Date

Write-Host "Scanning..."

while ($true) {
    $ret = [WH6Scan.Native]::VirtualQuery($h, [IntPtr]$scanAddr, $mbiPtr, $MBI_SZ)
    if ($ret -eq 0) { break }

    $base = [System.Runtime.InteropServices.Marshal]::ReadInt64($mbiPtr, 0)
    $rsize = [System.Runtime.InteropServices.Marshal]::ReadInt32($mbiPtr, 20)
    $state = [System.Runtime.InteropServices.Marshal]::ReadUInt32($mbiPtr, 24)
    $protect = [System.Runtime.InteropServices.Marshal]::ReadUInt32($mbiPtr, 28)

    if ($state -eq $STATE_COMMIT -and $rsize -gt 0) {
        $regionCount++

        if ((Get-Date) -gt $lastReport.AddSeconds(15)) {
            Write-Host "PROGRESS regions=$regionCount matches=$matchCount at=$($scanAddr.ToString('X16'))"
            $lastReport = Get-Date
        }

        if ($protect -in $READABLE) {
            $readSize = [Math]::Min($rsize, $MAX_READ)
            $bytesRead = 0
            $ok = [WH6Scan.Native]::ReadProcessMemory($h, [IntPtr]$scanAddr, $buf, $readSize, [ref]$bytesRead)

            if ($ok -and $bytesRead -gt 4) {
                scan_chunk $buf $bytesRead $scanAddr
            }
        }
    }

    if ($rsize -eq 0) { break }
    $scanAddr += $rsize
}

[System.Runtime.InteropServices.Marshal]::FreeHGlobal($mbiPtr)
[WH6Scan.Native]::CloseHandle($h) | Out-Null

$elapsed = ((Get-Date) - $startTime).TotalSeconds
Write-Host "DONE regions=$regionCount matches=$matchCount elapsed=$([Math]::Round($elapsed))s"

# Pattern scanner
function scan_chunk($data, $len, $base) {
    $GBK = [System.Text.Encoding]::GetEncoding("GBK")
    $pats = @{
        "position"      = @(0xB3,0xD6,0xB2,0xD6,0x3A)
        "trade_partial" = @(0xB7,0xD6,0xB2,0xD6,0xC3,0xB3,0xB3,0xD6)
        "trade_full"    = @(0xB3,0xD6,0xB2,0xD6,0x28)
        "order_submit"  = @(0xCE,0xDC,0xCC,0xD8,0xB7,0xA5,0xCB,0xCD)
        "order_fail"    = @(0xCE,0xDC,0xCC,0xD8,0xCA,0xD4,0xB0,0xDC)
        "order_success" = @(0xCE,0xDC,0xCC,0xD8,0xB3,0xD6,0xB9,0xE6)
        "equity_bar"    = @(0xCE,0xD2,0xBB,0xAA,0xD4,0xC6,0xBD,0xDA)
    }

    foreach ($pname in $pats.Keys) {
        $pat = $pats[$pname]
        $plen = $pat.Length
        for ($i = 0; $i -le ($len - $plen); $i++) {
            $m = $true
            for ($j = 0; $j -lt $plen; $j++) {
                if ($data[$i+$j] -ne $pat[$j]) { $m = $false; break }
            }
            if ($m) {
                $script:matchCount++
                $s = [Math]::Max(0, $i - 512)
                $e = [Math]::Min($len, $i + $plen + 4096)
                $chunk = $data[$s..($e-1)]
                try {
                    $text = $GBK.GetString($chunk)
                    $clean = ($text -replace "[^\x20-\x7E\u4E00-\u9FFF]", " ").Trim()
                    $addr = $base + $i
                    Write-Output "FOUND|$pname|$($addr.ToString('X12'))|$clean"
                } catch {}
                $i += $plen
            }
        }
    }
}
