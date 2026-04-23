# WH6 Memory Scanner - PowerShell
$ErrorActionPreference = "SilentlyContinue"
$wh6_pid = 0

# Find WH6 PID
Get-Process | ForEach-Object {
    $n = $_.ProcessName
    if ($n -like "*mytrader*" -or $n -like "*wh*") {
        $script:wh6_pid = $_.Id
        Write-Host "Found: $($_.ProcessName) PID=$($_.Id)"
    }
}
if ($script:wh6_pid -eq 0) {
    Write-Error "WH6 not found"
    exit 1
}

# C# types for Win32 API
Add-Type -Namespace WH6Scan -Name Win32 -MemberDefinition @'
[DllImport("kernel32.dll")]
public static extern IntPtr OpenProcess(int dwDesiredAccess, bool bInheritHandle, int dwProcessId);
[DllImport("kernel32.dll")]
public static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, int dwSize, ref int lpNumberOfBytesRead);
[DllImport("kernel32.dll")]
public static extern bool CloseHandle(IntPtr hObject);
[DllImport("kernel32.dll")]
public static extern int VirtualQuery(IntPtr hProcess, IntPtr lpAddress, IntPtr lpBuffer, int dwLength);
'@

$P = $script:wh6_pid
$VQ = [WH6Scan.Win32]::VirtualQuery
$RPM = [WH6Scan.Win32]::ReadProcessMemory
$OP = [WH6Scan.Win32]::OpenProcess
$CH = [WH6Scan.Win32]::CloseHandle

$ACCESS = 0x0010 -bor 0x0400  # PROCESS_VM_READ | PROCESS_QUERY_INFORMATION
$STATE_COMMIT = 0x1000
$READABLE = @(0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80)
$MBI_SIZE = 48

$h = $OP.Invoke($ACCESS, $false, $P)
if ($h -eq [IntPtr]::Zero) {
    $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
    Write-Error "OpenProcess($P) FAILED err=$err"
    exit 1
}
Write-Host "Opened PID $P handle=$h"

# Patterns
$PATTERNS = @{
    "position"      = @(0xB3,0xD6,0xB2,0xD6,0x3A)   # 持仓:
    "trade_partial" = @(0xB7,0xD6,0xB2,0xD6,0xC3,0xB3,0xB3,0xD6)  # 部分成交
    "trade_full"    = @(0xB3,0xD6,0xB2,0xD6,0x28)   # 成交(
    "order_submit"  = @(0xCE,0xDC,0xCC,0xD8,0xB7,0xA5,0xCB,0xCD)  # 委托发出
    "order_fail"    = @(0xCE,0xDC,0xCC,0xD8,0xCA,0xD4,0xB0,0xDC)  # 委托失败
    "order_success" = @(0xCE,0xDC,0xCC,0xD8,0xB3,0xD6,0xB9,0xE6)  # 委托成功
    "equity_bar"   = @(0xCE,0xD2,0xBB,0xAA,0xD4,0xC6,0xBD,0xDA)  # 文华模拟
    "account_id"    = @(0x31,0x33,0x34,0x32,0x39,0x36,0x39,0x35,0x30,0x33,0x31)
    "al2606"        = @(0x61,0x6C,0x32,0x36,0x30,0x36)
}

$scanAddr = [Int64]0x10000
$bufMBI = New-Object byte[] $MBI_SIZE
$bufData = $null
$bytesRead = 0
$totalRegions = 0
$totalMatches = 0

Write-Host "Memory scan starting..." -ForegroundColor Yellow

while ($true) {
    $ret = $VQ.Invoke($h, [IntPtr]$scanAddr, $bufMBI, $MBI_SIZE)
    if ($ret -eq 0) { break }
    
    $baseAddr = [BitConverter]::ToInt64($bufMBI, 0)
    $regionSize = [BitConverter]::ToInt32($bufMBI, 20)
    $state = [BitConverter]::ToUInt32($bufMBI, 24)
    $protect = [BitConverter]::ToUInt32($bufMBI, 28)
    
    if ($state -eq $STATE_COMMIT -and $regionSize -gt 0 -and $regionSize -lt 200MB) {
        $isReadable = ($protect -in $READABLE)
        
        if ($isReadable) {
            $chunkSize = [Math]::Min($regionSize, 32MB)
            if ($null -eq $bufData -or $bufData.Length -lt $chunkSize) {
                $bufData = New-Object byte[] $chunkSize
            }
            $bytesRead = 0
            $ok = $RPM.Invoke($h, [IntPtr]$scanAddr, $bufData, $chunkSize, [ref]$bytesRead)
            
            if ($ok -and $bytesRead -gt 0) {
                $totalRegions++
                
                foreach ($pname in $PATTERNS.Keys) {
                    $pat = $PATTERNS[$pname]
                    $patLen = $pat.Length
                    
                    for ($i = 0; $i -le ($bytesRead - $patLen); $i++) {
                        $match = $true
                        for ($j = 0; $j -lt $patLen; $j++) {
                            if ($bufData[$i+$j] -ne $pat[$j]) { $match = $false; break }
                        }
                        if ($match) {
                            $totalMatches++
                            $start = [Math]::Max(0, $i - 512)
                            $end = [Math]::Min($bytesRead, $i + $patLen + 4096)
                            $ctx = $bufData[$start..($end-1)]
                            $ctxB64 = [Convert]::ToBase64String($ctx)
                            $foundAddr = $scanAddr + $i
                            Write-Output "MATCH|$pname|0x$($foundAddr.ToString('X12'))|$ctxB64"
                            $i += $patLen
                        }
                    }
                }
            }
        }
    }
    
    $scanAddr += $regionSize
    if ($regionSize -eq 0 -or $scanAddr -gt [Int64]::MaxValue) { break }
}

$CH.Invoke($h) | Out-Null
Write-Host "Done. Regions=$totalRegions Matches=$totalMatches" -ForegroundColor Green
Write-Output "EOF"
