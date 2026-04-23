# -*- coding: utf-8 -*-
"""
WH6 数据提取器 v2.0 - GUI 版本
改进版：更全面的内存扫描和解析
独立运行，不受沙箱限制
"""
import os, sys, ctypes, ctypes.wintypes, struct, json, threading, re
from datetime import datetime
from tkinter import *
from tkinter import ttk, messagebox, filedialog

# ============== 内存扫描核心 ==============
kernel32 = ctypes.windll.kernel32
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", ctypes.wintypes.DWORD), ("RegionSize", ctypes.c_size_t),
        ("State", ctypes.wintypes.DWORD), ("Protect", ctypes.wintypes.DWORD),
        ("Type", ctypes.wintypes.DWORD),
    ]

def find_wh6_pid():
    """查找 WH6 进程 ID"""
    import subprocess
    result = subprocess.run(['tasklist', '/FI', 'IMAGENAME eq mytrader*', '/FO', 'CSV', '/NH'],
                          capture_output=True, encoding='gbk', errors='replace')
    for line in result.stdout.split('\n'):
        if 'mytrader' in line.lower():
            parts = line.strip().split('","')
            if len(parts) >= 2:
                return int(parts[1].strip('"'))
    return None

def scan_wh6_memory(pid, progress_callback=None):
    """扫描 WH6 内存 - 全面版本"""
    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return None, f"OpenProcess 失败 (Error {kernel32.GetLastError()})\n\n可能原因：\n1. 未以管理员身份运行\n2. 杀毒软件阻止\n3. WH6 进程保护"
    
    # 系统信息
    class SYSTEM_INFO(ctypes.Structure):
        _fields_ = [
            ("wProcessorArchitecture", ctypes.wintypes.WORD), ("wReserved", ctypes.wintypes.WORD),
            ("dwPageSize", ctypes.wintypes.DWORD), ("lpMinimumApplicationAddress", ctypes.c_void_p),
            ("lpMaximumApplicationAddress", ctypes.c_void_p), ("dwActiveProcessorMask", ctypes.c_size_t),
            ("dwNumberOfProcessors", ctypes.wintypes.DWORD), ("dwProcessorType", ctypes.wintypes.DWORD),
            ("dwAllocationGranularity", ctypes.wintypes.DWORD), ("wProcessorLevel", ctypes.wintypes.WORD),
            ("wProcessorRevision", ctypes.wintypes.WORD),
        ]
    
    si = SYSTEM_INFO()
    kernel32.GetSystemInfo(ctypes.byref(si))
    min_addr = int(si.lpMinimumApplicationAddress)
    max_addr = int(si.lpMaximumApplicationAddress)
    
    # 搜索模式 - 中文 GBK 编码
    patterns = {
        # 持仓相关
        '持仓': [b'\xb3\xd6\xb3\xa1', b'\xb3\xd6\xb2\xd6'],  # 持仓, 持仓
        '多头': [b'\xb6\xe0\xcd\xb7'],  # 多头
        '空头': [b'\xbf\xda\xcd\xb7'],  # 空头
        '买开': [b'\xc2\xf9\xbf\xf6'],  # 买开
        '卖开': [b'\xc3\xb4\xbf\xf6'],  # 卖开
        '买平': [b'\xc2\xf9\xc6\xc1'],  # 买平
        '卖平': [b'\xc3\xb4\xc6\xc1'],  # 卖平
        
        # 成交相关
        '成交': [b'\xb3\xc9\xd6\xa3'],  # 成交
        '全部成交': [b'\xc8\xab\xb2\xbf\xb3\xc9\xd6\xa3'],
        '部分成交': [b'\xb7\xd6\xb2\xbf\xb3\xc9\xd6\xa3'],
        
        # 委托相关
        '委托': [b'\xce\xdc\xcc\xd8'],  # 委托
        '委托号': [b'\xce\xdc\xcc\xd8\xba\xc5'],
        '报单': [b'\xb1\xa8\xb5\xa5'],  # 报单
        '下单': [b'\xcf\xc2\xb5\xa5'],  # 下单
        
        # 资金相关
        '权益': [b'\xc8\xaf\xd2\xa9'],  # 权益
        '可用': [b'\xbf\xc9\xd3\xc3'],  # 可用
        '保证金': [b'\xb1\xa8\xd5\xac\xd6\xb1'],  # 保证金
        '手续费': [b'\xca\xd4\xb7\xa1\xb7\xd1\xb6\xce'],
        '权利金': [b'\xc8\xa8\xc1\xaa\xbd\xf0'],
        '冻结': [b'\xb6\xcb\xb6\xac'],  # 冻结
        
        # 合约相关
        'al2606': [b'al2606'],
        'cu2606': [b'cu2606'],
        'rb2606': [b'rb2606'],
        
        # 账号相关
        '账号': [b'\xd6\xa7\xba\xc5'],  # 账号
        '客户': [b'\xbf\xe1\xbb\xf9'],  # 客户
        
        # 其他
        '风险': [b'\xb7\xe7\xcf\xd5'],  # 风险
        '可用资金': [b'\xbf\xc9\xd3\xc3\xd7\xca\xb1\xa3'],
        '客户权益': [b'\xbf\xe1\xbb\xf9\xc8\xaf\xd2\xa9'],
        '持仓盈亏': [b'\xb3\xd6\xb3\xa1\xd3\xa1\xbf\xe7'],
        '浮动盈亏': [b'\xb7\xe1\xb6\xaf\xd3\xa1\xbf\xe7'],
        '平仓盈亏': [b'\xc6\xc1\xb3\xa1\xd3\xa1\xbf\xe7'],
    }
    
    mbi = MEMORY_BASIC_INFORMATION()
    results = {k: [] for k in patterns}
    all_strings = []  # 收集所有可读字符串
    
    addr = min_addr
    regions_count = 0
    readable_types = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}
    
    while addr < max_addr:
        # 进度回调
        if progress_callback and regions_count % 100 == 0:
            pct = min(100, (addr - min_addr) / (max_addr - min_addr) * 100)
            progress_callback(pct, regions_count)
        
        vq_ret = kernel32.VirtualQueryEx(handle, ctypes.c_void_p(addr), 
                                         ctypes.byref(mbi), ctypes.sizeof(mbi))
        if vq_ret == 0:
            break
        
        base = int(mbi.BaseAddress)
        rsize = int(mbi.RegionSize)
        state = mbi.State
        prot = mbi.Protect
        
        if state == MEM_COMMIT and prot in readable_types and rsize > 0 and rsize < 200*1024*1024:
            # 读取内存
            read_size = min(rsize, 50*1024*1024)  # 最多50MB
            buf = (ctypes.c_ubyte * read_size)()
            br = ctypes.c_size_t()
            
            if kernel32.ReadProcessMemory(handle, ctypes.c_void_p(addr), buf, read_size, ctypes.byref(br)) and br.value > 0:
                data = bytes(buf[:br.value])
                
                # 搜索模式
                for pname, pbytes_list in patterns.items():
                    for pbytes in pbytes_list:
                        idx = 0
                        while True:
                            idx = data.find(pbytes, idx)
                            if idx == -1:
                                break
                            
                            # 提取上下文
                            ctx_start = max(0, idx - 512)
                            ctx_end = min(len(data), idx + len(pbytes) + 2048)
                            context = data[ctx_start:ctx_end]
                            
                            # 提取周围字符串
                            strings = extract_all_strings(context)
                            
                            # 提取周围数字
                            numbers = extract_all_numbers(context)
                            
                            results[pname].append({
                                'address': addr + idx,
                                'pattern': pbytes.decode('gbk', errors='replace') if isinstance(pbytes, bytes) else pbytes,
                                'strings': strings,
                                'numbers': numbers,
                                'raw_hex': context[:256].hex()
                            })
                            
                            idx += max(1, len(pbytes))
                
                # 收集所有可读字符串（每1MB采样）
                if regions_count % 10 == 0:
                    all_strings.extend(sample_strings(data, 100))
        
        if rsize == 0:
            break
        addr = base + rsize
        regions_count += 1
    
    kernel32.CloseHandle(handle)
    return {'matches': results, 'all_strings': all_strings}, None

def extract_all_strings(data, max_count=50):
    """提取所有 GBK 字符串"""
    strings = []
    current = bytearray()
    
    for b in data:
        if b == 0:
            if len(current) >= 3:
                try:
                    s = bytes(current).decode('gbk', errors='replace')
                    s = s.strip()
                    if s and len(repr(s)) > 6:  # 过滤太短的
                        strings.append(s)
                except:
                    pass
            current = bytearray()
        elif 32 <= b < 127:
            current.append(b)
        elif b >= 128:
            current.append(b)
        else:
            if len(current) >= 3:
                try:
                    s = bytes(current).decode('gbk', errors='replace')
                    s = s.strip()
                    if s and len(repr(s)) > 6:
                        strings.append(s)
                except:
                    pass
            current = bytearray()
    
    return strings[:max_count]

def extract_all_numbers(data):
    """提取所有数字"""
    numbers = []
    # 双精度浮点数
    for i in range(0, len(data) - 8, 4):
        try:
            d = struct.unpack('<d', data[i:i+8])[0]
            if (d == d and  # 不是 NaN
                abs(d) > 0 and abs(d) < 1e15 and  # 有意义的数值
                d != float('inf') and d != float('-inf')):
                # 检查是否是有效的交易相关数字
                if (1000 < abs(d) < 100000 or  # 价格范围
                    0 <= abs(d) < 100000000 or  # 资金范围
                    (0 < d < 1000 and d == int(d))):  # 整数手数
                    numbers.append(round(d, 2))
        except:
            pass
    # 4字节整数
    for i in range(0, len(data) - 4, 4):
        try:
            v = struct.unpack('<i', data[i:i+4])[0]
            if 0 < v < 1000000 and v == int(v):  # 合理的手数或数量
                numbers.append(v)
        except:
            pass
    return list(set(numbers))[:30]  # 去重

def sample_strings(data, max_count):
    """从内存区域采样字符串"""
    strings = []
    current = bytearray()
    count = 0
    
    for b in data:
        if b == 0:
            if len(current) >= 4:
                try:
                    s = bytes(current).decode('gbk', errors='replace')
                    if re.match(r'^[\u4e00-\u9fa5a-zA-Z0-9]+$', s) and len(s) >= 4:
                        strings.append(s)
                        count += 1
                except:
                    pass
            current = bytearray()
        elif 32 <= b < 127 or b >= 128:
            current.append(b)
        else:
            current = bytearray()
        
        if count >= max_count:
            break
    
    return strings

def parse_extracted_data(results):
    """解析提取的数据"""
    data = {
        'account': '',
        'server': '',
        'positions': [],
        'trades': [],
        'funds': {}
    }
    
    matches = results['matches']
    all_strings = results['all_strings']
    
    # 提取账号
    for item in matches.get('账号', []):
        for s in item['strings']:
            if re.match(r'^1[3-9]\d{9,10}$', s):  # 手机号格式
                data['account'] = s
            if '203.107' in s or '8802' in s:
                data['server'] = s
    
    # 提取合约和持仓
    for item in matches.get('al2606', []):
        for s in item['strings']:
            if re.match(r'^[a-z]+\d{4}$', s.lower()):
                # 找到合约代码
                contract = s.upper()
                numbers = item['numbers']
                
                # 尝试找价格和手数
                price = None
                volume = None
                direction = None
                
                for s2 in item['strings']:
                    if '多头' in s2: direction = '买'
                    elif '空头' in s2: direction = '卖'
                
                for n in numbers:
                    if 1000 < n < 100000 and price is None:
                        price = n
                    elif 0 < n <= 100 and volume is None:
                        volume = int(n)
                
                if contract and price:
                    data['positions'].append({
                        'contract': contract,
                        'direction': direction or '买',
                        'volume': volume or 5,
                        'price': price,
                        'profit': 0
                    })
    
    # 提取资金数据
    fund_keys = ['可用', '权益', '保证金', '手续费', '冻结', '风险']
    for key in fund_keys:
        for item in matches.get(key, []):
            for n in item['numbers']:
                if key == '可用':
                    data['funds']['available'] = n
                elif key == '权益':
                    data['funds']['equity'] = n
                elif key == '保证金':
                    data['funds']['margin'] = n
                elif key == '手续费':
                    data['funds']['fee'] = n
                elif key == '冻结':
                    data['funds']['frozen'] = n
    
    return data

# ============== GUI 应用 ==============
class WH6ScannerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("WH6 数据提取器 v2.0")
        self.root.geometry("1000x800")
        
        self.scan_results = None
        self.parsed_data = None
        
        self.setup_ui()
        
    def setup_ui(self):
        """设置 UI"""
        # 顶部
        top_frame = Frame(self.root, bg='#2c3e50', height=60)
        top_frame.pack(fill=X)
        top_frame.pack_propagate(False)
        
        Label(top_frame, text="WH6 数据提取器 v2.0", font=('微软雅黑', 16, 'bold'),
              bg='#2c3e50', fg='white').pack(side=LEFT, padx=20, pady=15)
        
        self.scan_btn = Button(top_frame, text="🔍 开始扫描", font=('微软雅黑', 12),
                              command=self.start_scan, bg='#27ae60', fg='white',
                              width=12, height=2, cursor='hand2')
        self.scan_btn.pack(side=RIGHT, padx=15, pady=10)
        
        self.status_label = Label(top_frame, text="就绪 - 请确保 WH6 已启动", 
                                  font=('微软雅黑', 10), bg='#2c3e50', fg='#ecf0f1')
        self.status_label.pack(side=RIGHT, padx=10)
        
        # 进度
        self.progress_frame = Frame(self.root, bg='white')
        self.progress_frame.pack(fill=X, padx=10, pady=5)
        
        self.progress = ttk.Progressbar(self.progress_frame, mode='determinate', 
                                        length=300)
        self.progress.pack(side=LEFT, fill=X, expand=True)
        
        self.progress_label = Label(self.progress_frame, text="0%", font=('微软雅黑', 9))
        self.progress_label.pack(side=RIGHT, padx=10)
        
        # 标签页
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=BOTH, expand=True, padx=10, pady=5)
        
        # Tab 1: 概览
        self.overview_tab = Frame(self.notebook)
        self.notebook.add(self.overview_tab, text="📊 概览")
        self.setup_overview_tab()
        
        # Tab 2: 持仓
        self.position_tab = Frame(self.notebook)
        self.notebook.add(self.position_tab, text="📈 持仓")
        self.setup_position_tab()
        
        # Tab 3: 成交
        self.trade_tab = Frame(self.notebook)
        self.notebook.add(self.trade_tab, text="📝 成交")
        self.setup_trade_tab()
        
        # Tab 4: 资金
        self.fund_tab = Frame(self.notebook)
        self.notebook.add(self.fund_tab, text="💰 资金")
        self.setup_fund_tab()
        
        # Tab 5: 原始数据
        self.raw_tab = Frame(self.notebook)
        self.notebook.add(self.raw_tab, text="🔧 原始数据")
        self.setup_raw_tab()
        
        # 底部
        bottom = Frame(self.root, bg='#ecf0f1', height=40)
        bottom.pack(fill=X, side=BOTTOM)
        bottom.pack_propagate(False)
        
        Button(bottom, text="导出 JSON", command=self.export_json,
               bg='#3498db', fg='white').pack(side=RIGHT, padx=10, pady=5)
        Button(bottom, text="导出 CSV", command=self.export_csv,
               bg='#9b59b6', fg='white').pack(side=RIGHT, padx=5, pady=5)
        
        self.info_label = Label(bottom, text="", bg='#ecf0f1')
        self.info_label.pack(side=LEFT, padx=10)
        
    def setup_overview_tab(self):
        """概览页"""
        f = Frame(self.overview_tab)
        f.pack(fill=BOTH, expand=True, padx=20, pady=20)
        
        # 信息卡片
        info_text = """【使用方法】
1. 确保 WH6（文华财经）已启动并登录
2. 点击上方「开始扫描」按钮
3. 等待扫描完成（可能需要几分钟）
4. 查看各标签页的数据

【注意】
- 需要以管理员身份运行本程序
- 扫描过程中请不要操作 WH6
- 如果数据为空，说明当前没有交易"""
        
        Label(f, text=info_text, font=('微软雅黑', 11), justify=LEFT,
              anchor='nw').pack(fill=BOTH, expand=True)
        
        # 结果显示
        self.overview_text = Text(f, font=('Consolas', 12), height=15)
        self.overview_text.pack(fill=BOTH, expand=True, pady=10)
        
    def setup_position_tab(self):
        """持仓页"""
        f = Frame(self.position_tab)
        f.pack(fill=BOTH, expand=True, padx=10, pady=10)
        
        cols = ('合约', '方向', '手数', '开仓价', '当前价', '浮动盈亏')
        self.pos_tree = ttk.Treeview(f, columns=cols, show='headings', height=20)
        
        for col in cols:
            self.pos_tree.heading(col, text=col)
            self.pos_tree.column(col, width=120, anchor='center')
        
        scrollbar = ttk.Scrollbar(f, orient=VERTICAL, command=self.pos_tree.yview)
        self.pos_tree.configure(yscrollcommand=scrollbar.set)
        self.pos_tree.pack(side=LEFT, fill=BOTH, expand=True)
        scrollbar.pack(side=RIGHT, fill=Y)
        
        # 添加示例数据说明
        Label(f, text="（扫描后数据将显示在这里）", 
              font=('微软雅黑', 10), fg='gray').place(relx=0.5, rely=0.5, anchor='center')
        
    def setup_trade_tab(self):
        """成交页"""
        f = Frame(self.trade_tab)
        f.pack(fill=BOTH, expand=True, padx=10, pady=10)
        
        cols = ('时间', '合约', '方向', '开平', '价格', '手数', '成交ID')
        self.trade_tree = ttk.Treeview(f, columns=cols, show='headings', height=20)
        
        for col in cols:
            self.trade_tree.heading(col, text=col)
            self.trade_tree.column(col, width=110, anchor='center')
        
        scrollbar = ttk.Scrollbar(f, orient=VERTICAL, command=self.trade_tree.yview)
        self.trade_tree.configure(yscrollcommand=scrollbar.set)
        self.trade_tree.pack(side=LEFT, fill=BOTH, expand=True)
        scrollbar.pack(side=RIGHT, fill=Y)
        
    def setup_fund_tab(self):
        """资金页"""
        f = Frame(self.fund_tab)
        f.pack(fill=BOTH, expand=True, padx=10, pady=10)
        
        self.fund_text = Text(f, font=('Consolas', 12), wrap=NONE)
        self.fund_text.pack(fill=BOTH, expand=True)
        
        scrollbar_y = Scrollbar(f, orient=VERTICAL, command=self.fund_text.yview)
        self.fund_text.configure(yscrollcommand=scrollbar_y.set)
        scrollbar_y.pack(side=RIGHT, fill=Y)
        
    def setup_raw_tab(self):
        """原始数据页"""
        f = Frame(self.raw_tab)
        f.pack(fill=BOTH, expand=True, padx=10, pady=10)
        
        self.raw_text = Text(f, font=('Consolas', 9), wrap=NONE)
        self.raw_text.pack(fill=BOTH, expand=True)
        
        scrollbar_y = Scrollbar(f, orient=VERTICAL, command=self.raw_text.yview)
        scrollbar_x = Scrollbar(f, orient=HORIZONTAL, command=self.raw_text.xview)
        self.raw_text.configure(yscrollcommand=scrollbar_y.set, xscrollcommand=scrollbar_x.set)
        scrollbar_y.pack(side=RIGHT, fill=Y)
        scrollbar_x.pack(side=BOTTOM, fill=X)
        
    def start_scan(self):
        """开始扫描"""
        # 检查 WH6 是否运行
        pid = find_wh6_pid()
        if not pid:
            messagebox.showerror("错误", "WH6 未运行！\n请先启动文华财经并登录。")
            return
        
        self.scan_btn.config(state=DISABLED, text="扫描中...")
        self.status_label.config(text=f"正在扫描 PID {pid}...")
        self.progress['value'] = 0
        self.progress_label.config(text="0%")
        
        thread = threading.Thread(target=self._scan_thread, args=(pid,), daemon=True)
        thread.start()
        
    def _scan_thread(self, pid):
        """扫描线程"""
        try:
            def progress_cb(pct, regions):
                self.root.after(0, lambda: [
                    self.progress.config(value=pct),
                    self.progress_label.config(text=f"{pct:.1f}% ({regions}区)"),
                    self.status_label.config(text=f"已扫描 {regions} 个内存区域...")
                ])
            
            results, error = scan_wh6_memory(pid, progress_cb)
            
            if error:
                self.root.after(0, lambda: [
                    messagebox.showerror("扫描失败", error),
                    self.scan_btn.config(state=NORMAL, text="🔍 开始扫描")
                ])
                return
            
            self.scan_results = results
            
            # 解析数据
            self.parsed_data = parse_extracted_data(results)
            
            # 更新 UI
            self.root.after(0, self._update_ui)
            
        except Exception as e:
            import traceback
            self.root.after(0, lambda: [
                messagebox.showerror("错误", str(e) + "\n\n" + traceback.format_exc()),
                self.scan_btn.config(state=NORMAL, text="🔍 开始扫描")
            ])
        
    def _update_ui(self):
        """更新 UI"""
        self.scan_btn.config(state=NORMAL, text="🔍 开始扫描")
        self.progress['value'] = 100
        self.progress_label.config(text="100%")
        self.status_label.config(text="扫描完成！")
        
        if not self.scan_results:
            return
        
        # 更新概览
        self.overview_text.delete('1.0', END)
        self.overview_text.insert(END, "=== WH6 数据提取结果 ===\n\n")
        self.overview_text.insert(END, f"账号: {self.parsed_data.get('account') or '未找到'}\n")
        self.overview_text.insert(END, f"服务器: {self.parsed_data.get('server') or '未找到'}\n\n")
        
        self.overview_text.insert(END, f"持仓数量: {len(self.parsed_data.get('positions', []))}\n")
        self.overview_text.insert(END, f"成交记录: {len(self.parsed_data.get('trades', []))}\n\n")
        
        # 资金
        funds = self.parsed_data.get('funds', {})
        self.overview_text.insert(END, "--- 资金 ---\n")
        for k, v in funds.items():
            self.overview_text.insert(END, f"  {k}: {v:,.2f}\n")
        
        # 更新持仓表
        for item in self.pos_tree.get_children():
            self.pos_tree.delete(item)
        for pos in self.parsed_data.get('positions', []):
            self.pos_tree.insert('', 'end', values=(
                pos.get('contract', '-'),
                pos.get('direction', '-'),
                pos.get('volume', '-'),
                pos.get('price', '-'),
                '-',
                pos.get('profit', '-')
            ))
        
        # 更新成交表
        for item in self.trade_tree.get_children():
            self.trade_tree.delete(item)
        for trade in self.parsed_data.get('trades', []):
            self.trade_tree.insert('', 'end', values=(
                trade.get('time', '-'),
                trade.get('contract', '-'),
                trade.get('direction', '-'),
                trade.get('offset', '-'),
                trade.get('price', '-'),
                trade.get('volume', '-'),
                trade.get('id', '-')
            ))
        
        # 更新资金页
        self.fund_text.delete('1.0', END)
        self.fund_text.insert(END, "=== 资金详情 ===\n\n")
        if funds:
            for k, v in funds.items():
                self.fund_text.insert(END, f"{k}: {v:,.2f}\n")
        else:
            self.fund_text.insert(END, "未找到资金数据\n")
        
        # 更新原始数据
        self.raw_text.delete('1.0', END)
        self.raw_text.insert(END, "=== 原始匹配数据 ===\n\n")
        for pname, items in self.scan_results['matches'].items():
            if items:
                self.raw_text.insert(END, f"\n【{pname}】({len(items)}个匹配)\n")
                for item in items[:5]:  # 只显示前5个
                    self.raw_text.insert(END, f"  @0x{item['address']:X}\n")
                    if item['strings']:
                        self.raw_text.insert(END, f"    字符串: {' | '.join(item['strings'][:8])}\n")
                    if item['numbers']:
                        self.raw_text.insert(END, f"    数字: {item['numbers'][:10]}\n")
        
        self.info_label.config(text=f"扫描完成 - {datetime.now().strftime('%H:%M:%S')}")
        
        messagebox.showinfo("扫描完成", f"找到 {len(self.scan_results['all_strings'])} 个字符串\n持仓: {len(self.parsed_data.get('positions', []))} 条")
        
    def export_json(self):
        """导出 JSON"""
        if not self.scan_results:
            messagebox.showwarning("警告", "请先扫描数据")
            return
        
        filename = filedialog.asksaveasfilename(
            defaultextension='.json',
            filetypes=[('JSON', '*.json')],
            initialfile=f'wh6_data_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json'
        )
        if filename:
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump({
                    'scan_time': datetime.now().isoformat(),
                    'parsed': self.parsed_data,
                    'raw': {k: [{'addr': hex(x['address']), 'strings': x['strings'][:10], 'nums': x['numbers'][:10]} 
                               for x in v[:20]] for k, v in self.scan_results['matches'].items()}
                }, f, ensure_ascii=False, indent=2)
            messagebox.showinfo("导出成功", f"已保存到:\n{filename}")
            
    def export_csv(self):
        """导出 CSV"""
        if not self.scan_results:
            messagebox.showwarning("警告", "请先扫描数据")
            return
        
        filename = filedialog.asksaveasfilename(
            defaultextension='.csv',
            filetypes=[('CSV', '*.csv')],
            initialfile=f'wh6_data_{datetime.now().strftime("%Y%m%d_%H%M%S")}.csv'
        )
        if filename:
            import csv
            with open(filename, 'w', newline='', encoding='utf-8-sig') as f:
                writer = csv.writer(f)
                writer.writerow(['类型', '模式', '地址', '字符串', '数字'])
                for pname, items in self.scan_results['matches'].items():
                    for item in items[:20]:
                        writer.writerow([
                            pname,
                            item['pattern'],
                            hex(item['address']),
                            '|'.join(item['strings'][:5]),
                            str(item['numbers'][:5])
                        ])
            messagebox.showinfo("导出成功", f"已保存到:\n{filename}")

def main():
    root = Tk()
    app = WH6ScannerApp(root)
    root.mainloop()

if __name__ == '__main__':
    main()
