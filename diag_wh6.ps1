# Diagnose WH6 process properties
$ErrorActionPreference = "Continue"
Add-Type -Namespace WH6 -Name Native -MemberDefinition @"
[DllImport("kernel32.dll")]
public static extern IntPtr OpenProcess(int access, bool inherit, int pid);
[DllImport("kernel32.dll")]
public static extern bool CloseHandle(IntPtr h);
[DllImport("kernel32.dll")]
public static extern int VirtualQuery(IntPtr h, IntPtr addr, byte[] buf, int len);
[DllImport("kernel32.dll")]
public static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, int len, ref int read);
[DllImport("kernel32.dll")]
public static extern void GetNativeSystemInfo(out SYSTEM_INFO info);
[StructLayout(LayoutKind.Sequential)]
public struct SYSTEM_INFO {
    public ushort wProcessorArchitecture;
    public ushort wProcessorRevision;
    public uint dwPageSize;
    public UIntPtr lpMinimumApplicationAddress;
    public UIntPtr lpMaximumApplicationAddress;
}
"@

# Get WH6
$wh6 = Get-Process | Where-Object { $_.ProcessName -like "*mytrader*" } | Select-Object -First 1
if (-not $wh6) { Write-Host "WH6 not found"; exit 1 }
$pid = $wh6.Id
Write-Host "=== WH6 Info ==="
Write-Host "PID=$pid"
Write-Host "Bits=$($wh6.ProcessArchitecture)"  
Write-Host "Path=$($wh6.Path)"

# Check architecture
$si = New-Object WH6.Native+SYSTEM_INFO
[WH6.Native]::GetNativeSystemInfo([ref]$si)
Write-Host "System minAddr=0x$($si.lpMinimumApplicationAddress.ToString('X')) maxAddr=0x$($si.lpMaximumApplicationAddress.ToString('X'))"

# Open WH6
$h = [WH6.Native]::OpenProcess(0x0410, $false, $pid)
Write-Host "Handle=$h"
if ($h -eq [IntPtr]::Zero) { Write-Host "Open failed"; exit 1 }

# Try VirtualQuery at various addresses
$MBI_SIZE = 48
$bufMBI = New-Object byte[] $MBI_SIZE

# Test at 0x10000
$ret = [WH6.Native]::VirtualQuery($h, [IntPtr]0x10000, $bufMBI, $MBI_SIZE)
Write-Host "`nVirtualQuery(0x10000) = $ret"
if ($ret -gt 0) {
    $base = [BitConverter]::ToInt64($bufMBI, 0)
    $rs = [BitConverter]::ToInt32($bufMBI, 20)
    $st = [BitConverter]::ToUInt32($bufMBI, 24)
    Write-Host "  BaseAddress=0x$($base.ToString('X'))"
    Write-Host "  RegionSize=$rs"
    Write-Host "  State=0x$($st.ToString('X')) (committed=0x1000)"
}

# Try at 0x1000
$ret2 = [WH6.Native]::VirtualQuery($h, [IntPtr]0x1000, $bufMBI, $MBI_SIZE)
Write-Host "`nVirtualQuery(0x1000) = $ret2"
if ($ret2 -gt 0) {
    $base = [BitConverter]::ToInt64($bufMBI, 0)
    $rs = [BitConverter]::ToInt32($bufMBI, 20)
    $st = [BitConverter]::ToUInt32($bufMBI, 24)
    Write-Host "  BaseAddress=0x$($base.ToString('X'))"
    Write-Host "  RegionSize=$rs"
    Write-Host "  State=0x$($st.ToString('X'))"
}

# Try at very low address
$ret3 = [WH6.Native]::VirtualQuery($h, [IntPtr]0, $bufMBI, $MBI_SIZE)
Write-Host "`nVirtualQuery(0) = $ret3"

# List first 10 committed regions
Write-Host "`n=== First 10 committed regions ==="
$scanAddr = 0
$count = 0
while ($count -lt 10) {
    $ret = [WH6.Native]::VirtualQuery($h, [IntPtr]$scanAddr, $bufMBI, $MBI_SIZE)
    if ($ret -eq 0) { Write-Host "No more regions"; break }
    
    $base = [BitConverter]::ToInt64($bufMBI, 0)
    $allocBase = [BitConverter]::ToInt64($bufMBI, 8)
    $allocProt = [BitConverter]::ToUInt32($bufMBI, 16)
    $rs = [BitConverter]::ToInt32($bufMBI, 20)
    $st = [BitConverter]::ToUInt32($bufMBI, 24)
    $prot = [BitConverter]::ToUInt32($bufMBI, 28)
    $tp = [BitConverter]::ToUInt32($bufMBI, 32)
    
    if ($st -eq 0x1000) {
        Write-Host "  0x$($base.ToString('X16')) size=$($rs.ToString('N0')) prot=0x$($prot.ToString('X2')) type=0x$($tp.ToString('X'))"
        $count++
    }
    $scanAddr = $base + $rs
    if ($rs -eq 0) { break }
}

# Try reading a committed region
Write-Host "`n=== Read test ==="
$buf = New-Object byte[] 128
$read = 0
$testAddr = 0x10000
$ok = [WH6.Native]::ReadProcessMemory($h, [IntPtr]$testAddr, $buf, 128, [ref]$read)
Write-Host "ReadProcessMemory(0x$($testAddr.ToString('X'))) ok=$ok bytes=$read"

[WH6.Native]::CloseHandle($h) | Out-Null
Write-Host "`nDone"
