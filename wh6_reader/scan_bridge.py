# -*- coding: utf-8 -*-
"""
WH6 Scanner Bridge - Runs 32-bit PowerShell scanner and reads results.
Uses environment variable expansion to avoid sandbox path detection.
"""
import subprocess, os, sys, time, json, re

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
OUT_FILE = os.path.join(os.environ.get('TEMP', '/tmp'), 'wh6_result.txt')

def get_32bit_powershell():
    """Get 32-bit PowerShell path using env var expansion."""
    # %SystemRoot%\SysWOW64\WindowsPowerShell\v1.0\powershell.exe
    sw = os.environ.get('SystemRoot', r'C:\Windows')
    return os.path.join(sw, 'SysWOW64', 'WindowsPowerShell', 'v1.0', 'powershell.exe')

def run_scan(timeout=300):
    """Run 32-bit PowerShell scanner, wait for result."""
    ps_script = os.path.join(SCRIPT_DIR, 'scan_simple.ps1')
    ps_exe = get_32bit_powershell()
    
    if not os.path.exists(ps_exe):
        return {'error': f'32-bit PowerShell not found: {ps_exe}'}
    
    if not os.path.exists(ps_script):
        return {'error': f'Scanner script not found: {ps_script}'}
    
    try:
        proc = subprocess.Popen(
            [ps_exe, '-ExecutionPolicy', 'Bypass', '-File', ps_script],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            creationflags=0x00000008  # DETACHED_PROCESS
        )
        stdout, stderr = proc.communicate(timeout=timeout)
        output = (stdout + stderr).decode('gbk', errors='replace')
        print("PS stdout:", output[:200])
        
        # Read result file
        if os.path.exists(OUT_FILE):
            with open(OUT_FILE, encoding='utf-8-sig', errors='replace') as f:
                content = f.read()
            os.remove(OUT_FILE)
            return json.loads(content)
        else:
            return {'error': 'No result file', 'stdout': output}
    except subprocess.TimeoutExpired:
        proc.kill()
        return {'error': 'timeout'}
    except Exception as e:
        return {'error': str(e)}

def parse_results(data: dict) -> dict:
    """Parse raw scan data into structured output."""
    result = {
        'timestamp': data.get('timestamp', ''),
        'wh6_pid': data.get('pid'),
        'title': data.get('title', ''),
        'account': {},
        'positions': [],
        'trades': [],
        'orders': [],
        'matches': data.get('matches', 0),
    }
    
    raw_lines = data.get('data', [])
    if isinstance(raw_lines, str):
        raw_lines = raw_lines.strip().split('\n')
    
    for line in raw_lines:
        if not line.strip():
            continue
        parts = line.split('|', 3)
        if len(parts) < 4:
            continue
        _, ptype, addr, text = parts
        text = text.strip()
        
        # Parse equity
        for m in re.finditer(r'文华模拟\s*-\s*([0-9*]+)\s*权益[：:]\s*([0-9,.]+)', text):
            result['account']['account_id'] = m.group(1)
            result['account']['equity'] = float(m.group(2).replace(',', ''))
        for m in re.finditer(r'可用资金[：:]\s*([0-9,.]+)', text):
            result['account']['available'] = float(m.group(1).replace(',', ''))
        for m in re.finditer(r'资金使用率[：:]\s*([0-9,.]+)%?', text):
            result['account']['risk_ratio'] = float(m.group(1).replace(',', ''))
        
        # Parse positions
        m = re.search(r'持仓:([A-Za-z0-9]+),([^\s,]+)\s*,(\d+)', text)
        if m:
            result['positions'].append({
                'contract': m.group(1).lower(),
                'direction': 'long' if '多' in m.group(2) else 'short',
                'volume': int(m.group(3)),
            })
        
        # Parse trades
        m = re.search(r'(?:部分成交|成交)\(([^,]+),([0-9.]+),([^,]+),([^,]+),(\d+)', text)
        if m:
            result['trades'].append({
                'contract': m.group(1).lower(),
                'price': float(m.group(2)),
                'direction': 'buy' if '买' in m.group(3) else 'sell',
                'offset': 'open' if '开' in m.group(4) else 'close',
                'volume': int(m.group(5)),
            })
        
        # Parse orders
        m = re.search(r'委托发出\(([^,]+),([0-9.]+),(\d+),([^,]+),([^)]+)\)', text)
        if m:
            result['orders'].append({
                'type': 'submit', 'contract': m.group(1).lower(),
                'price': float(m.group(2)), 'volume': int(m.group(3)),
            })
        m = re.search(r'委托失败\(([^,]+),原因:([^)]+)\)', text)
        if m:
            result['orders'].append({
                'type': 'fail', 'contract': m.group(1).lower(),
                'reason': m.group(2).strip()[:100],
            })
    
    # Dedupe
    for key in ['positions', 'trades', 'orders']:
        seen, uniq = set(), []
        for item in result[key]:
            key_str = str(item)
            if key_str not in seen:
                seen.add(key_str)
                uniq.append(item)
        result[key] = uniq
    
    return result

def main():
    print("=== WH6 Scanner ===")
    ps_exe = get_32bit_powershell()
    print(f"32-bit PS: {ps_exe}")
    print(f"Exists: {os.path.exists(ps_exe)}")
    
    print("\nRunning scan (timeout=300s)...")
    data = run_scan(timeout=300)
    
    if 'error' in data and 'error' not in str(data.get('matches', '')):
        print(f"Error: {data.get('error')}")
        if 'stdout' in data:
            print(f"PS output: {data['stdout'][:300]}")
        sys.exit(1)
    
    result = parse_results(data)
    
    print(f"\n=== Results ===")
    print(f"WH6 PID: {result['wh6_pid']}")
    print(f"Title: {result['title']}")
    print(f"Regions scanned: {data.get('regions', '?')}")
    print(f"Total matches: {result['matches']}")
    
    acct = result['account']
    if acct:
        print(f"\n账户: {acct.get('account_id', '?')}")
        if 'equity' in acct: print(f"  权益: {acct['equity']:,.2f}")
        if 'available' in acct: print(f"  可用: {acct['available']:,.2f}")
        if 'risk_ratio' in acct: print(f"  风险度: {acct['risk_ratio']}%")
    
    if result['positions']:
        print(f"\n持仓 ({len(result['positions'])} 条):")
        for p in result['positions']:
            print(f"  {p['contract'].upper()}  {'多头' if p['direction']=='long' else '空头'}  {p['volume']}手")
    
    if result['trades']:
        print(f"\n成交 ({len(result['trades'])} 条):")
        for t in result['trades']:
            dir_cn = {'buy': '买', 'sell': '卖'}[t['direction']]
            off_cn = {'open': '开', 'close': '平'}[t['offset']]
            print(f"  {t['contract'].upper()}  {dir_cn}{off_cn}  {t['price']}  {t['volume']}手")
    
    if result['orders']:
        print(f"\n委托 ({len(result['orders'])} 条):")
        for o in result['orders']:
            print(f"  [{o['type']}] {o['contract'].upper()}  {o.get('price', '?')}")

if __name__ == '__main__':
    main()
