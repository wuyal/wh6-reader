# Minimal VirtualQuery test
Add-Type -Namespace WH6Scan -Name Native -MemberDefinition @"
[DllImport("kernel32.dll")]
public static extern IntPtr OpenProcess(int access, bool inherit, int pid);
[DllImport("kernel32.dll")]
public static extern bool CloseHandle(IntPtr h);
[DllImport("kernel32.dll")]
public static extern int VirtualQuery(IntPtr hProcess, IntPtr lpAddress, IntPtr lpBuffer, int dwLength);
"@

$wh6 = Get-Process | Where-Object { $_.Name -like "*mytrader*" } | Select-Object -First 1
if (-not $wh6) { Write-Host "WH6 not found"; exit 1 }
$pid = $wh6.Id

$h = [WH6Scan.Native]::OpenProcess(0x0410, $false, $pid)
if ($h -eq [IntPtr]::Zero) { Write-Host "Open failed"; exit 1 }
Write-Host "Handle=$h"

# Try VirtualQuery at 0x10000
$mbiPtr = [System.Runtime.InteropServices.Marshal]::AllocHGlobal(48)
$r = [WH6Scan.Native]::VirtualQuery($h, [IntPtr]0x10000, $mbiPtr, 48)
Write-Host "VirtualQuery(0x10000) ret=$r"

if ($r -gt 0) {
    $base = [System.Runtime.InteropServices.Marshal]::ReadInt64($mbiPtr, 0)
    $rsize = [System.Runtime.InteropServices.Marshal]::ReadInt32($mbiPtr, 20)
    $state = [System.Runtime.InteropServices.Marshal]::ReadUInt32($mbiPtr, 24)
    Write-Host "  Base=0x$($base.ToString('X16')) Size=$rsize State=0x$($state.ToString('X8'))"
} else {
    $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
    Write-Host "  Failed err=$err"
}

# Also try at 0x00100000
$r2 = [WH6Scan.Native]::VirtualQuery($h, [IntPtr]0x00100000, $mbiPtr, 48)
Write-Host "VirtualQuery(0x00100000) ret=$r2"
if ($r2 -gt 0) {
    $base2 = [System.Runtime.InteropServices.Marshal]::ReadInt64($mbiPtr, 0)
    Write-Host "  Base=0x$($base2.ToString('X16'))"
}

[System.Runtime.InteropServices.Marshal]::FreeHGlobal($mbiPtr)
[WH6Scan.Native]::CloseHandle($h) | Out-Null
