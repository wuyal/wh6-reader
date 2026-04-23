# WH6 Reader

从文华 Wh6 期货模拟交易软件的进程内存中直接读取持仓、交易、委托数据，写入 SQLite 数据库。

## 工作原理

WH6 在运行时将交易数据以明文形式存储在进程内存中（GBK 编码）。通过 Windows `ReadProcessMemory` API 扫描进程内存，搜索特定特征字符串即可提取数据，无需解密日志文件。

## 安装

```bash
pip install -r requirements.txt
```

## 使用

### 1. 控制台扫描（立即输出）

```bash
python main.py scan
```

### 2. 写入数据库

```bash
python main.py export-db --db wh6_data.db
```

### 3. 持续监控

```bash
# 每 5 秒扫描一次并写入数据库
python main.py watch --db wh6_data.db --interval 5
```

### 4. 指定进程 PID

```bash
python main.py scan --pid 12345
```

## 数据库

自动创建 `wh6_data.db`，包含以下表：

| 表 | 说明 |
|---|---|
| `account_snapshot` | 账户资金快照 |
| `position` | 持仓记录 |
| `trade_record` | 成交记录 |
| `order_record` | 委托记录 |

## 数据格式

### 账户
- 客户权益、可用资金、资金使用率、手续费

### 持仓
- 合约代码、方向（long/short）、数量、属性（投机/套保/套利）

### 成交
- 合约代码、成交价格、成交量、方向（buy/sell）、开平标志（open/close）、委托号

### 委托
- 合约代码、委托价格、委托数量、状态（submitted/failed/success）、失败原因

## 前置条件

- Windows 系统
- Python 3.8+
- WH6（文华财经）已启动并登录

## 依赖

- `click` - CLI 框架
- `rich` - 终端美化输出
