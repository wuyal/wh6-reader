"""CLI for WH6 memory reader."""
import sys
import time
import click
from datetime import datetime

from .memory_scanner import find_wh6_pid, quick_scan
from .data_parser import parse_scan_results
from .db import Database
from .models import WHScanResult


from .pusher import Pusher, configure, from_config, disable


def _do_scan() -> WHScanResult:
    """Find WH6 process and perform memory scan. Retries on stale PID."""
    pid = find_wh6_pid()
    if not pid:
        click.secho("WH6 未运行，请先启动文华Wh6并登录", fg="red", err=True)
        sys.exit(1)

    try:
        scan_results = quick_scan(pid)
    except RuntimeError as e:
        # Stale PID - re-scan and retry once
        pid2 = find_wh6_pid()
        if pid2 and pid2 != pid:
            try:
                scan_results = quick_scan(pid2)
            except RuntimeError as e2:
                click.secho(f"扫描失败: {e2}", fg="red", err=True)
                sys.exit(1)
        else:
            click.secho(f"扫描失败: {e}", fg="red", err=True)
            sys.exit(1)

    return parse_scan_results(scan_results)


def _print_result(result: WHScanResult):
    """Print scan result to console using rich formatting."""
    try:
        from rich.console import Console
        from rich.table import Table
        from rich.panel import Panel
        from rich.text import Text
    except ImportError:
        _print_result_plain(result)
        return

    console = Console()
    acc = result.account

    # Account info
    account_text = Text()
    if acc.equity is not None:
        account_text.append(f"  客户权益:  ", style="dim")
        account_text.append(f"{acc.equity:>14,.2f}\n", style="cyan bold")
    if acc.available_fund is not None:
        account_text.append(f"  可用资金:  ", style="dim")
        account_text.append(f"{acc.available_fund:>14,.2f}\n", style="green")
    if acc.risk_ratio is not None:
        account_text.append(f"  资金使用率: ", style="dim")
        account_text.append(f"{acc.risk_ratio:>13.2f}%\n", style="yellow")
    if acc.commission is not None:
        account_text.append(f"  手续费:   ", style="dim")
        account_text.append(f"{acc.commission:>14.2f}\n", style="magenta")

    console.print(Panel(account_text, title="[bold]账户资金[/bold]",
                         border_style="blue", expand=False))

    # Positions
    if result.positions:
        table = Table(title="当前持仓", show_header=True, header_style="bold magenta")
        table.add_column("合约", style="cyan")
        table.add_column("方向", style="green")
        table.add_column("数量", justify="right")
        table.add_column("属性", style="dim")
        for pos in result.positions:
            dir_str = "多头" if pos.direction == "long" else "空头"
            table.add_row(
                pos.contract_code.upper(),
                dir_str,
                f"{pos.volume}手",
                pos.attribute or "",
            )
        console.print(table)
    else:
        console.print("[dim]无持仓[/dim]")

    # Trades
    if result.trades:
        table = Table(title="成交记录", show_header=True, header_style="bold magenta")
        table.add_column("合约", style="cyan")
        table.add_column("价格", justify="right")
        table.add_column("方向", style="green")
        table.add_column("开平", style="yellow")
        table.add_column("数量", justify="right")
        table.add_column("委托号", style="dim")
        for tr in result.trades:
            dir_cn = "买" if tr.direction == "buy" else "卖"
            offset_cn = "开" if tr.offset_flag == "open" else "平"
            table.add_row(
                tr.contract_code.upper(),
                f"{tr.trade_price:.0f}",
                dir_cn,
                offset_cn,
                f"{tr.trade_volume}手",
                tr.order_no or "",
            )
        console.print(table)

    # Orders
    if result.orders:
        table = Table(title="委托记录", show_header=True, header_style="bold magenta")
        table.add_column("合约", style="cyan")
        table.add_column("价格", justify="right")
        table.add_column("方向", style="green")
        table.add_column("开平", style="yellow")
        table.add_column("数量", justify="right")
        table.add_column("状态", style="red")
        table.add_column("说明", style="dim")
        for ord_ in result.orders:
            dir_cn = {"buy": "买", "sell": "卖"}.get(ord_.direction or "", ord_.direction or "")
            offset_cn = {"open": "开", "close": "平"}.get(ord_.offset_flag or "", ord_.offset_flag or "")
            status_map = {
                "submitted": ("已发出", "green"),
                "failed": ("失败", "red"),
                "success": ("成功", "cyan"),
                "confirmed": ("已确认", "yellow"),
            }
            status_str, status_color = status_map.get(
                ord_.order_status, (ord_.order_status, "white")
            )
            table.add_row(
                ord_.contract_code.upper(),
                f"{ord_.order_price:.0f}" if ord_.order_price else "-",
                dir_cn,
                offset_cn,
                f"{ord_.order_volume}手" if ord_.order_volume else "-",
                status_str,
                ord_.fail_reason or "",
            )
        console.print(table)

    console.print(f"\n[dim]扫描时间: {result.timestamp}  账号: {acc.account_id or '未知'}[/dim]")


def _print_result_plain(result: WHScanResult):
    """Fallback plain text output when rich is not available."""
    acc = result.account
    print(f"\n=== WH6 数据 ({result.timestamp}) ===\n")
    print("账户资金:")
    print(f"  客户权益: {acc.equity}")
    print(f"  可用资金: {acc.available_fund}")
    print(f"  资金使用率: {acc.risk_ratio}%")
    print(f"  手续费: {acc.commission}")
    print()
    if result.positions:
        print("当前持仓:")
        for pos in result.positions:
            d = "多头" if pos.direction == "long" else "空头"
            print(f"  {pos.contract_code}  {d}  {pos.volume}手")
    else:
        print("当前持仓: 无")
    print()
    if result.trades:
        print("成交记录:")
        for tr in result.trades:
            d = "买" if tr.direction == "buy" else "卖"
            o = "开" if tr.offset_flag == "open" else "平"
            print(f"  {tr.contract_code}  {tr.trade_price}  {d}{o}  {tr.trade_volume}手  {tr.order_no}")
    print()


@click.group()
@click.version_option(version="1.0.0")
def cli():
    """WH6 期货持仓与交易记录读取工具。

    从文华Wh6进程内存中直接提取持仓、交易、委托数据，
    支持控制台输出和SQLite数据库持久化。
    """
    pass


@cli.command("scan")
@click.option("--pid", type=int, default=None, help="直接指定WH6进程PID")
def cmd_scan(pid: int | None):
    """扫描WH6内存，输出持仓和交易数据到控制台。"""
    if pid:
        try:
            scan_results = quick_scan(pid)
        except RuntimeError as e:
            click.secho(f"扫描失败: {e}", fg="red", err=True)
            sys.exit(1)
    else:
        scan_results = _do_scan()

    if isinstance(scan_results, dict):
        result = parse_scan_results(scan_results)
    else:
        result = scan_results

    _print_result(result)


@cli.command("export-db")
@click.option("--db", default="wh6_data.db", help="数据库路径")
@click.option("--pid", type=int, default=None, help="直接指定WH6进程PID")
def cmd_export_db(db: str, pid: int | None):
    """扫描WH6内存，将数据写入SQLite数据库。"""
    if not pid:
        pid = find_wh6_pid()
        if not pid:
            click.secho("WH6 未运行，请先启动文华Wh6并登录", fg="red", err=True)
            sys.exit(1)

    try:
        scan_results = quick_scan(pid)
    except RuntimeError as e:
        click.secho(f"扫描失败: {e}", fg="red", err=True)
        sys.exit(1)

    result = parse_scan_results(scan_results)

    with Database(db) as database:
        rows = database.write_snapshot(result)
        click.secho(f"[green]已写入 {rows} 条记录到 {db}[/green]")
        click.secho(f"  账号: {result.account.account_id}")
        click.secho(f"  持仓: {len(result.positions)} 条")
        click.secho(f"  成交: {len(result.trades)} 条")
        click.secho(f"  委托: {len(result.orders)} 条")


@cli.command("watch")
@click.option("--db", default="wh6_data.db", help="数据库路径")
@click.option("--interval", default=5, help="扫描间隔（秒）")
@click.option("--pid", type=int, default=None, help="直接指定WH6进程PID")
def cmd_watch(db: str, interval: int, pid: int | None):
    """持续监控WH6，定时写入数据库。"""
    if not pid:
        pid = find_wh6_pid()
        if not pid:
            click.secho("WH6 未运行，请先启动文华Wh6并登录", fg="red", err=True)
            sys.exit(1)

    click.secho(f"开始监控 WH6 (PID={pid})，每 {interval} 秒扫描一次", fg="cyan")
    click.secho("按 Ctrl+C 停止\n", fg="dim")

    database = Database(db)
    database.connect()
    count = 0

    try:
        while True:
            try:
                scan_results = quick_scan(pid)
                result = parse_scan_results(scan_results)
                rows = database.write_snapshot(result)
                ts = datetime.now().strftime("%H:%M:%S")
                acc = result.account
                pos_info = f"持仓{len(result.positions)}条" if result.positions else "无持仓"
                click.secho(
                    f"[{ts}] 权益:{acc.equity:>12,.0f}  "
                    f"可用:{acc.available_fund:>12,.0f}  "
                    f"{pos_info}  +{rows}行"
                )
                count += 1
            except RuntimeError as e:
                click.secho(f"[{datetime.now().strftime('%H:%M:%S')}] 扫描失败: {e}", fg="red")
            time.sleep(interval)
    except KeyboardInterrupt:
        database.close()
        click.secho(f"\n已停止，共扫描 {count} 次", fg="cyan")


@cli.command("push")
@click.option("--url", required=True, help="REST 推送目标 URL，例如 http://localhost:8080/api/wh6")
@click.option("--interval", default=5, help="扫描推送间隔（秒）")
def cmd_push(url: str, interval: int):
    """配置推送地址并启动持续推送模式。"""
    pusher = configure(url, interval)
    pid = find_wh6_pid()
    if not pid:
        click.secho("WH6 未运行，请先启动文华Wh6并登录", fg="red", err=True)
        sys.exit(1)

    click.secho(f"推送目标: {url}", fg="cyan")
    click.secho(f"扫描间隔: {interval} 秒\n", fg="dim")

    count = 0
    try:
        while True:
            try:
                scan_results = quick_scan(pid)
                result = parse_scan_results(scan_results)
                ok = pusher.push(result)
                ts = datetime.now().strftime("%H:%M:%S")
                acc = result.account
                if ok:
                    pos_info = f"持仓{len(result.positions)}条" if result.positions else "无持仓"
                    click.secho(
                        f"[{ts}] ✓ 权益:{acc.equity:>12,.0f}  "
                        f"可用:{acc.available_fund:>12,.0f}  "
                        f"{pos_info}  累计:{count + 1}"
                    )
                    count += 1
                else:
                    click.secho(f"[{ts}] ✗ 推送失败: {pusher.status()['last_error']}", fg="red")
            except RuntimeError as e:
                click.secho(f"[{datetime.now().strftime('%H:%M:%S')}] 扫描失败: {e}", fg="red")
            time.sleep(interval)
    except KeyboardInterrupt:
        click.secho(f"\n已停止，共推送 {count} 次", fg="cyan")


@cli.command("push-once")
@click.option("--url", required=True, help="REST 推送目标 URL")
def cmd_push_once(url: str):
    """立即扫描并推送一次，不持续监控。"""
    pusher = Pusher(url)
    pid = find_wh6_pid()
    if not pid:
        click.secho("WH6 未运行，请先启动文华Wh6并登录", fg="red", err=True)
        sys.exit(1)

    try:
        scan_results = quick_scan(pid)
        result = parse_scan_results(scan_results)
        _print_result(result)
        click.secho("")
        ok = pusher.push(result)
        if ok:
            click.secho(f"[green]✓ 推送成功 到 {url}[/green]")
        else:
            click.secho(f"[red]✗ 推送失败: {pusher.status()['last_error']}[/red]")
    except RuntimeError as e:
        click.secho(f"扫描失败: {e}", fg="red", err=True)
        sys.exit(1)


@cli.command("push-status")
def cmd_push_status():
    """查看当前推送配置和状态。"""
    pusher = from_config()
    if pusher is None:
        click.secho("未配置推送目标，请先运行: wh6-reader push --url <url>", fg="yellow")
        return
    st = pusher.status()
    click.secho(f"推送目标: {st['url']}", fg="cyan")
    click.secho(f"累计推送: {st['push_count']} 次")
    click.secho(f"上次推送: {st['last_push'] or '无'}")
    click.secho(f"上次错误: {st['last_error'] or '无'}")


@cli.command("push-disable")
def cmd_push_disable():
    """停止推送（清除配置）。"""
    disable()
    click.secho("[green]推送已禁用[/green]")
