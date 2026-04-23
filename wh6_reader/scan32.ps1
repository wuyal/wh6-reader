# WH6 Memory Scanner - 32-bit PowerShell (for WH6 32-bit process)
$ErrorActionPreference = "SilentlyContinue"
$start = Get-Date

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
if (-not $wh6) { Write-Host "ERROR|not found"; exit 1 }
$pid = $wh6.Id
Write-Host "PID=$pid"

$h = [WH6Scan.Native]::OpenProcess(0x0410, $false, $pid)
if ($h -eq [IntPtr]::Zero) { Write-Host "ERROR|open failed"; exit 1 }
Write-Host "OK h=$h"

# Scan committed memory regions
$MBI_SZ = 28  # MEMORY_BASIC_INFORMATION on x86 = 28 bytes
$STATE_COMMIT = 0x1000
$READABLE = @(0x02,0x04,0x08,0x10,0x20,0x40)
$MAX_READ = 4MB

$mbiPtr = [System.Runtime.InteropServices.Marshal]::AllocHGlobal($MBI_SZ)
$buf = [byte[]]::new($MAX_READ)
$scanAddr = [Int32]0
$regionCount = 0
$matchCount = 0
$lastReport = Get-Date

Write-Host "Scan..."

while ($true) {
    $ret = [WH6Scan.Native]::VirtualQuery($h, [IntPtr]$scanAddr, $mbiPtr, $MBI_SZ)
    if ($ret -eq 0) {
        $e = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
        Write-Host "VQ ret=0 err=$e at 0x$($scanAddr.ToString('X8'))"
        break
    }

    $base = [System.Runtime.InteropServices.Marshal]::ReadInt32($mbiPtr, 0)
    $rsize = [System.Runtime.InteropServices.Marshal]::ReadInt32($mbiPtr, 4)
    $state = [System.Runtime.InteropServices.Marshal]::ReadInt32($mbiPtr, 8)
    $protect = [System.Runtime.InteropServices.Marshal]::ReadInt32($mbiPtr, 12)

    if ($state -eq $STATE_COMMIT -and $rsize -gt 0) {
        $regionCount++

        if ((Get-Date) -gt $lastReport.AddSeconds(10)) {
            Write-Host "progress r=$regionCount m=$matchCount at=0x$($scanAddr.ToString('X8'))"
            $lastReport = Get-Date
        }

        if ($protect -in $READABLE) {
            $readSize = [Math]::Min($rsize, $MAX_READ)
            $bytesRead = 0
            $ok = [WH6Scan.Native]::ReadProcessMemory($h, [IntPtr]$scanAddr, $buf, $readSize, [ref]$bytesRead)
            if ($ok -and $bytesRead -gt 64) {
                # Pattern scan
                $GBK = [System.Text.Encoding]::GetEncoding("GBK")
                $pats = @{
                    "pos"  = @(0xB3,0xD6,0xB2,0xD6,0x3A)
                    "tpa"  = @(0xB7,0xD6,0xB2,0xD6,0xC3,0xB3,0xB3,0xD6)
                    "tfl"  = @(0xB3,0xD6,0xB2,0xD6,0x28)
                    "ord"  = @(0xCE,0xDC,0xCC,0xD8,0xB7,0xA5,0xCB,0xCD)
                    "ofa"  = @(0xCE,0xDC,0xCC,0xD8,0xCA,0xD4,0xB0,0xDC)
                    "osu"  = @(0xCE,0xDC,0xCC,0xD8,0xB3,0xD6,0xB9,0xE6)
                    "equ"  = @(0xCE,0xD2,0xBB,0xAA,0xD4,0xC6,0xBD,0xDA)
                }
                foreach ($pn in $pats.Keys) {
                    $pat = $pats[$pn]; $plen = $pat.Length
                    for ($i = 0; $i -le ($bytesRead - $plen); $i++) {
                        $m = $true
                        for ($j = 0; $j -lt $plen; $j++) {
                            if ($buf[$i+$j] -ne $pat[$j]) { $m = $false; break }
                        }
                        if ($m) {
                            $matchCount++
                            $s = [Math]::Max(0, $i - 512)
                            $e2 = [Math]::Min($bytesRead, $i + $plen + 4096)
                            $chunk = $buf[$s..($e2-1)]
                            try {
                                $text = $GBK.GetString($chunk) -replace "[^\x20-\x7E\u4E00-\u9FFF]", " "
                                $addr = $scanAddr + $i
                                Write-Output "MATCH|$pn|0x$($addr.ToString('X8'))|$($text.Trim())"
                            } catch {}
                            $i += $plen
                        }
                    }
                }
            }
        }
    }

    if ($rsize -eq 0) { break }
    $scanAddr += $rsize
}

[System.Runtime.InteropServices.Marshal]::FreeHGlobal($mbiPtr)
[WH6Scan.Native]::CloseHandle($h) | Out-Null
$elapsed = ((Get-Date) - $start).TotalSeconds
Write-Host "DONE r=$regionCount m=$matchCount t=$([Math]::Round($elapsed))s"
