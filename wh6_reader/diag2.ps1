# Diagnose VirtualQuery - enumerate all committed regions
Add-Type -Namespace WH6Scan -Name Native -MemberDefinition @"
[DllImport("kernel32.dll")]
public static extern IntPtr OpenProcess(int access, bool inherit, int pid);
[DllImport("kernel32.dll")]
public static extern bool CloseHandle(IntPtr h);
[DllImport("kernel32.dll")]
public static extern int VirtualQuery(IntPtr h, IntPtr addr, IntPtr buf, int len);
"@

$wh6 = Get-Process | Where-Object { $_.Name -like "*mytrader*" } | Select-Object -First 1
if (-not $wh6) { Write-Host "WH6 not found"; exit 1 }
$pid = $wh6.Id
Write-Host "PID=$pid VMSize=$($wh6.VirtualMemorySize64 / 1MB)MB"

$h = [WH6Scan.Native]::OpenProcess(0x0410, $false, $pid)
if ($h -eq [IntPtr]::Zero) { Write-Host "Open failed"; exit 1 }
Write-Host "Handle=$h"

$MBI_SZ = 48
$buf = [byte[]]::new($MBI_SZ)

# Query address 0 first
Write-Host "`nQuery addr=0:"
$r = [WH6Scan.Native]::VirtualQuery($h, [IntPtr]0, [IntPtr]$buf, $MBI_SZ)
Write-Host "  ret=$r"
if ($r -gt 0) {
    $base = [BitConverter]::ToInt64($buf, 0)
    $rs = [BitConverter]::ToInt32($buf, 20)
    $st = [BitConverter]::ToUInt32($buf, 24)
    $pr = [BitConverter]::ToUInt32($buf, 28)
    Write-Host "  Base=0x$($base.ToString('X')) Size=$rs State=0x$($st.ToString('X4')) Protect=0x$($pr.ToString('X4'))"
}

# Walk all committed regions starting from 0
Write-Host "`nAll committed regions (up to 100):"
$scanAddr = [Int64]0
$count = 0
while ($count -lt 100) {
    $r = [WH6Scan.Native]::VirtualQuery($h, [IntPtr]$scanAddr, [IntPtr]$buf, $MBI_SZ)
    if ($r -eq 0) {
        $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
        Write-Host "  VirtualQuery(0x$($scanAddr.ToString('X'))) returned 0. err=$err. Stop."
        break
    }
    
    $base = [BitConverter]::ToInt64($buf, 0)
    $rs = [BitConverter]::ToInt32($buf, 20)
    $st = [BitConverter]::ToUInt32($buf, 24)
    $pr = [BitConverter]::ToUInt32($buf, 28)
    
    if ($st -eq 0x1000) {
        Write-Host "  0x$($base.ToString('X16')) size=$($rs.ToString('N0')) state=COMMIT prot=0x$($pr.ToString('X2'))"
        $count++
    }
    
    if ($rs -eq 0) { break }
    $scanAddr = $base + $rs
}

Write-Host "Total committed regions: $count"

[WH6Scan.Native]::CloseHandle($h) | Out-Null
