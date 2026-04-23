# WH6 Scanner for 32-bit PowerShell
# Writes JSON to %TEMP%\wh6_result.txt, then exits
$ErrorActionPreference = "SilentlyContinue"

Add-Type -Namespace WH6 -Name Native -MemberDefinition @"
[DllImport("kernel32.dll")]
public static extern IntPtr OpenProcess(int access, bool inherit, int pid);
[DllImport("kernel32.dll")]
public static extern bool CloseHandle(IntPtr h);
[DllImport("kernel32.dll")]
public static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, int len, ref int read);
[DllImport("kernel32.dll")]
public static extern int VirtualQuery(IntPtr hProcess, IntPtr lpAddress, IntPtr lpBuffer, int dwLength);
"@

$outFile = "$env:TEMP\wh6_result.txt"

# Find WH6
$p = Get-Process | Where-Object { $_.Name -like "*mytrader*" } | Select-Object -First 1
if (-not $p) { "ERROR|not_found" | Out-File $outFile -Encoding UTF8; exit 1 }
$pid = $p.Id

# Open
$h = [WH6.Native]::OpenProcess(0x0410, $false, $pid)
if ($h -eq [IntPtr]::Zero) { "ERROR|open_failed" | Out-File $outFile -Encoding UTF8; exit 1 }

# Memory scan using VirtualQuery with IntPtr buffer
$MBI_SZ = 48
$COMMIT = 0x1000
$READABLE = @(0x02,0x04,0x08,0x10,0x20,0x40)
$MAX_READ = 8MB

$mbiPtr = [System.Runtime.InteropServices.Marshal]::AllocHGlobal($MBI_SZ)
$buf = [byte[]]::new($MAX_READ)
$scanAddr = [Int64]0
$regions = 0
$matchCount = 0
$matches = @()
$GBK = [System.Text.Encoding]::GetEncoding("GBK")

# Patterns
$pats = @{
    "position"      = @(0xB3,0xD6,0xB2,0xD6,0x3A)
    "trade_partial" = @(0xB7,0xD6,0xB2,0xD6,0xC3,0xB3,0xB3,0xD6)
    "trade_full"    = @(0xB3,0xD6,0xB2,0xD6,0x28)
    "order_submit"  = @(0xCE,0xDC,0xCC,0xD8,0xB7,0xA5,0xCB,0xCD)
    "order_fail"    = @(0xCE,0xDC,0xCC,0xD8,0xCA,0xD4,0xB0,0xDC)
    "order_success" = @(0xCE,0xDC,0xCC,0xD8,0xB3,0xD6,0xB9,0xE6)
    "equity_bar"   = @(0xCE,0xD2,0xBB,0xAA,0xD4,0xC6,0xBD,0xDA)
}

while ($true) {
    $ret = [WH6.Native]::VirtualQuery($h, [IntPtr]$scanAddr, $mbiPtr, $MBI_SZ)
    if ($ret -eq 0) { break }

    $base = [System.Runtime.InteropServices.Marshal]::ReadInt64($mbiPtr, 0)
    $rsize = [System.Runtime.InteropServices.Marshal]::ReadInt32($mbiPtr, 20)
    $state = [System.Runtime.InteropServices.Marshal]::ReadUInt32($mbiPtr, 24)
    $protect = [System.Runtime.InteropServices.Marshal]::ReadUInt32($mbiPtr, 28)

    if ($state -eq $COMMIT -and $rsize -gt 0) {
        $regions++
        if ($protect -in $READABLE) {
            $readSize = [Math]::Min($rsize, $MAX_READ)
            $bytesRead = 0
            $ok = [WH6.Native]::ReadProcessMemory($h, [IntPtr]$scanAddr, $buf, $readSize, [ref]$bytesRead)
            if ($ok -and $bytesRead -gt 64) {
                foreach ($pname in $pats.Keys) {
                    $pat = $pats[$pname]; $plen = $pat.Length
                    for ($i = 0; $i -le ($bytesRead - $plen); $i++) {
                        $m = $true
                        for ($j = 0; $j -lt $plen; $j++) {
                            if ($buf[$i+$j] -ne $pat[$j]) { $m = $false; break }
                        }
                        if ($m) {
                            $matchCount++
                            $s = [Math]::Max(0, $i - 512)
                            $e = [Math]::Min($bytesRead, $i + $plen + 4096)
                            $chunk = $buf[$s..($e-1)]
                            try {
                                $text = $GBK.GetString($chunk) -replace "[^\x20-\x7E\u4E00-\u9FFF]", " "
                                $addr = $base + $i
                                $matches += "MATCH|$pname|$($addr.ToString('X12'))|$($text.Trim())"
                            } catch {}
                            $i += $plen
                        }
                    }
                }
            }
        }
    }

    if ($rsize -eq 0) { break }
    $scanAddr = $base + $rsize
}

[System.Runtime.InteropServices.Marshal]::FreeHGlobal($mbiPtr)
[WH6.Native]::CloseHandle($h) | Out-Null

# Write results to temp file
$result = @{
    pid = $pid
    regions = $regions
    matches = $matchCount
    timestamp = (Get-Date).ToString("o")
    title = $p.MainWindowTitle
    data = $matches
} | ConvertTo-Json -Depth 10

$result | Out-File $outFile -Encoding UTF8
Write-Host "OK regions=$regions matches=$matchCount"
