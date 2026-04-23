# WH6 Memory Scanner - Output parsed text for Python consumption
$ErrorActionPreference = "SilentlyContinue"

Add-Type -Namespace WH6Scan -Name Native -MemberDefinition @"
[DllImport("kernel32.dll")]
public static extern IntPtr OpenProcess(int access, bool inherit, int pid);
[DllImport("kernel32.dll")]
public static extern bool CloseHandle(IntPtr h);
[DllImport("kernel32.dll")]
public static extern int VirtualQuery(IntPtr h, IntPtr addr, IntPtr buf, int len);
[DllImport("kernel32.dll")]
public static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, int len, ref int read);
"@

# --- Find WH6 ---
$wh6 = Get-Process | Where-Object { $_.Name -like "*mytrader*" } | Select-Object -First 1
if (-not $wh6) { Write-Error "WH6 not found"; exit 1 }
$pid = $wh6.Id

# Write account info to output immediately
Write-Host "ACCOUNT|PID=$pid"
Write-Host "ACCOUNT|Title=$($wh6.MainWindowTitle)"

# --- Open ---
$h = [WH6Scan.Native]::OpenProcess(0x0410, $false, $pid)
if ($h -eq [IntPtr]::Zero) { Write-Error "OpenProcess failed"; exit 1 }

# --- Scan memory ---
$PATTERNS = @{
    "position"      = @(0xB3,0xD6,0xB2,0xD6,0x3A)   # 持仓:
    "trade_partial" = @(0xB7,0xD6,0xB2,0xD6,0xC3,0xB3,0xB3,0xD6)  # 部分成交
    "trade_full"    = @(0xB3,0xD6,0xB2,0xD6,0x28)   # 成交(
    "order_submit"  = @(0xCE,0xDC,0xCC,0xD8,0xB7,0xA5,0xCB,0xCD)  # 委托发出
    "order_fail"    = @(0xCE,0xDC,0xCC,0xD8,0xCA,0xD4,0xB0,0xDC)  # 委托失败
    "order_success"  = @(0xCE,0xDC,0xCC,0xD8,0xB3,0xD6,0xB9,0xE6)  # 委托成功
    "equity_bar"    = @(0xCE,0xD2,0xBB,0xAA,0xD4,0xC6,0xBD,0xDA)  # 文华模拟
    "al2606"        = @(0x61,0x6C,0x32,0x36,0x30,0x36)  # al2606
}

$READABLE = @(0x02,0x04,0x08,0x10,0x20,0x40,0x80)
$MBI_SZ = 48
$MAX_READ = 16MB
$MIN_SCAN = [Int64]0x10000

$bufMBI = [byte[]]::new($MBI_SZ)
$bufData = [byte[]]::new($MAX_READ)
$scanAddr = $MIN_SCAN
$regions = 0; $matches = 0
$lastReport = Get-Date

while ($true) {
    # VirtualQuery - pass IntPtr of byte array buffer
    $mbiPtr = [System.Runtime.InteropServices.Marshal]::AllocHGlobal($MBI_SZ)
    try {
        $ret = [WH6Scan.Native]::VirtualQuery($h, [IntPtr]$scanAddr, $mbiPtr, $MBI_SZ)
        if ($ret -eq 0) { break }
        
        # Copy from unmanaged to managed
        [System.Runtime.InteropServices.Marshal]::Copy($mbiPtr, $bufMBI, 0, $MBI_SZ)
    } finally {
        [System.Runtime.InteropServices.Marshal]::FreeHGlobal($mbiPtr)
    }
    
    $regionSize = [BitConverter]::ToInt32($bufMBI, 20)
    $state = [BitConverter]::ToUInt32($bufMBI, 24)
    $protect = [BitConverter]::ToUInt32($bufMBI, 28)
    
    if ($state -eq 0x1000 -and $regionSize -gt 0 -and $regionSize -lt 200MB) {
        if ($protect -in $READABLE) {
            $readSize = [Math]::Min($regionSize, $MAX_READ)
            $bytesRead = 0
            $ok = [WH6Scan.Native]::ReadProcessMemory($h, [IntPtr]$scanAddr, $bufData, $readSize, [ref]$bytesRead)
            
            if ($ok -and $bytesRead -gt 0) {
                $regions++
                
                if ((Get-Date) -gt $lastReport.AddSeconds(15)) {
                    Write-Host "PROGRESS|regions=$regions matches=$matches addr=$($scanAddr.ToString('X'))"
                    $lastReport = Get-Date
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
                            
                            # Convert to GBK string for output
                            $chunk = $bufData[$s..($e-1)]
                            $gbkText = ""
                            try {
                                $gbkText = [System.Text.Encoding]::GetEncoding("GBK").GetString($chunk)
                                # Clean: replace nulls and control chars with space, remove non-printable
                                $gbkText = $gbkText -replace "[^\x20-\x7E\u4E00-\u9FFF]", " "
                                $gbkText = $gbkText.Trim()
                            } catch {}
                            
                            if ($gbkText.Length -gt 0) {
                                Write-Host "FOUND|$pname|$([Int64]$scanAddr + $i)|$gbkText"
                            }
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

[WH6Scan.Native]::CloseHandle($h) | Out-Null
$elapsed = [Math]::Round(((Get-Date) - $lastReport).TotalSeconds, 1)
Write-Host "DONE|regions=$regions matches=$matches"
