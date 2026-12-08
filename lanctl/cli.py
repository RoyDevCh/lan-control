"""Command-line interface for LAN Control."""

from __future__ import annotations

import argparse
import getpass
import socket
import sys
from pathlib import Path

from . import __version__
from .client import ClientConfig, InputClient
from .crypto import (
    derive_credential_key,
    generate_key_hex,
    normalize_key,
    read_key_file,
    write_key_file,
)
from .host import HostApp, HostConfig, fingerprint
from .hotkey import HotkeyError, parse_hotkey
from .util import (
    APP_NAME,
    DEFAULT_PORT,
    describe_platform,
    default_key_path,
    get_lan_ip,
    get_lan_ips,
    get_virtual_screen_bounds,
    is_admin,
    set_console_title,
    set_dpi_awareness,
    setup_console,
)
from .wininput import InputError, RawInputCapture, get_cursor_pos


class CliError(RuntimeError):
    pass


def _print_key_info(key: bytes, path: Path | None, generated: bool) -> None:
    if generated:
        print(f"[密钥] 已生成新的配对密钥: {path}")
        print(f"[密钥] 指纹: {fingerprint(key)}")
        print("[密钥] 请把整个文件夹复制到另一台电脑，至少必须复制 lancontrol.key。")
    else:
        source = str(path) if path is not None else "命令行参数"
        print(f"[密钥] 使用密钥: {source}（指纹 {fingerprint(key)}）")


def _resolve_password_key(args) -> bytes | None:
    account = getattr(args, "account", None)
    password = getattr(args, "password", None)
    if not account and not password:
        return None
    if not account:
        raise CliError("使用 --password 时还必须提供 --account")
    if not password:
        try:
            password = getpass.getpass("密码: ")
        except (EOFError, KeyboardInterrupt) as exc:
            raise CliError("已取消密码输入") from exc
    try:
        key = derive_credential_key(account, password)
    except ValueError as exc:
        raise CliError(str(exc)) from exc
    print(f"[认证] 账号: {account.strip()}（密码不显示、不经过网络传输）")
    return key


def _resolve_key(args, *, for_host: bool) -> tuple[bytes, Path | None, bool]:
    if getattr(args, "key", None) and getattr(args, "key_file", None):
        raise CliError("--key 和 --key-file 只能使用一个")
    if getattr(args, "key", None):
        try:
            return normalize_key(args.key), None, False
        except ValueError as exc:
            raise CliError(f"密钥无效: {exc}") from exc

    explicit = getattr(args, "key_file", None)
    path = Path(explicit).expanduser() if explicit else default_key_path()
    if path.exists():
        try:
            return read_key_file(path), path, False
        except (OSError, ValueError) as exc:
            raise CliError(f"读取密钥文件失败 ({path}): {exc}") from exc

    if not for_host:
        raise CliError(
            f"找不到密钥文件: {path}\n"
            "请从主机复制 lancontrol.key 到本目录，或使用 --key 指定与主机相同的密钥。"
        )
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        key_hex = write_key_file(path)
    except OSError as exc:
        raise CliError(f"无法生成密钥文件 ({path}): {exc}") from exc
    return normalize_key(key_hex), path, True


def _check_port_free(port: int, bind: str = "0.0.0.0") -> tuple[bool, str]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if exclusive is not None:
            sock.setsockopt(socket.SOL_SOCKET, exclusive, 1)
        sock.bind((bind, port))
        return True, "可用"
    except OSError as exc:
        return False, f"不可用 ({exc})"
    finally:
        sock.close()


def _cmd_host(args) -> int:
    key = _resolve_password_key(args)
    if key is None:
        key, path, generated = _resolve_key(args, for_host=True)
        _print_key_info(key, path, generated)
    try:
        hotkey = parse_hotkey(args.toggle)
    except HotkeyError as exc:
        raise CliError(f"快捷键无效: {exc}") from exc
    edge = None if args.edge == "none" else args.edge
    config = HostConfig(
        key=key,
        hotkey=hotkey,
        bind=args.bind,
        port=args.port,
        edge=edge,
        sensitivity=args.sensitivity,
        beep=args.beep,
    )
    set_console_title(f"LAN Control - 主机 :{config.port}")
    return HostApp(config).run()


def _cmd_client(args) -> int:
    key = _resolve_password_key(args)
    if key is None:
        key, path, generated = _resolve_key(args, for_host=False)
        _print_key_info(key, path, generated)
    config = ClientConfig(
        host=args.host,
        port=args.port,
        key=key,
        reconnect=not args.no_reconnect,
        inject=not args.no_inject,
    )
    set_console_title(f"LAN Control - 副机 -> {config.host}:{config.port}")
    return InputClient(config).run()


def _cmd_keygen(args) -> int:
    if args.print_only:
        key_hex = generate_key_hex()
        print(key_hex)
        print(f"指纹: {fingerprint(normalize_key(key_hex))}", file=sys.stderr)
        return 0

    path = Path(args.out).expanduser()
    if path.exists() and not args.force:
        raise CliError(f"文件已存在: {path}\n如需覆盖请加 --force。")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        key_hex = write_key_file(path)
    except OSError as exc:
        raise CliError(f"无法写入密钥文件 ({path}): {exc}") from exc
    print(f"已生成密钥文件: {path}")
    print(f"密钥指纹: {fingerprint(normalize_key(key_hex))}")
    print("请把这个文件复制到另一台电脑。不要把它发给其他人。")
    return 0


class _NoopHandler:
    def on_key(self, scan, vk, extended, down, extra, flags):
        return False

    def on_mouse_hook(self, message, extra):
        return False

    def on_mouse_move(self, dx, dy, extra):
        return None

    def on_mouse_button(self, button, down, extra):
        return None

    def on_mouse_wheel(self, vertical, horizontal, extra):
        return None


def _cmd_doctor(args) -> int:
    print(f"{APP_NAME} {__version__} - 环境诊断")
    print(f"系统: {describe_platform()}")
    print(f"Python: {sys.version.split()[0]}")
    print(f"权限: {'管理员' if is_admin() else '普通用户'}")
    try:
        cx, cy = get_cursor_pos()
        print(f"交互桌面: 正常 (当前鼠标 {cx},{cy})")
    except OSError as exc:
        print(f"交互桌面: 不可用 ({exc})")
    print(f"虚拟屏幕: {get_virtual_screen_bounds()}")
    ips = get_lan_ips()
    print(f"局域网地址: {', '.join(ips) if ips else '未检测到'}")
    try:
        path = default_key_path()
        if path.exists():
            key = read_key_file(path)
            print(f"密钥文件: {path}（指纹 {fingerprint(key)}）")
        else:
            print(f"密钥文件: {path} 不存在（首次运行主机时会自动生成）")
    except Exception as exc:
        print(f"密钥文件: 读取失败 ({exc})")
    ok, detail = _check_port_free(args.port)
    print(f"端口 {args.port}: {detail}")

    capture = RawInputCapture(_NoopHandler())
    try:
        capture.start()
        print("输入捕获: 正常（Raw Input + 全局钩子）")
    except (InputError, OSError) as exc:
        print(f"输入捕获: 失败 ({exc})")
    finally:
        try:
            capture.stop()
        except Exception:
            pass

    print()
    print("常用命令:")
    ip = get_lan_ip()
    print(f"  主机: LANControl.exe host --account admin --edge right")
    print(f"  副机: LANControl.exe client {ip} --account admin")
    print("  （不写 --password 时会交互式输入密码）")
    print()
    print("如果副机无法连接，请检查:")
    print("  1. 两台电脑在同一局域网，主机 IP 与副机输入的一致；")
    print("  2. Windows 防火墙允许 LANControl.exe 或 TCP 端口传入；")
    print("  3. 副机输入的账号密码与主机设置的一致。")
    print("  防火墙放行示例（管理员 PowerShell）:")
    print(
        f'  New-NetFirewallRule -DisplayName "LAN Control" -Direction Inbound '
        f"-Protocol TCP -LocalPort {args.port} -Action Allow"
    )
    print()
    print("提示: 如果要控制以管理员身份运行的程序，主机程序也需以管理员身份运行。")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="LANControl",
        description="局域网键鼠共享：一套键盘鼠标控制两台 Windows 电脑。",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    host = sub.add_parser("host", help="在连接了键盘鼠标的电脑上运行")
    host.add_argument("--bind", default="0.0.0.0", help="监听地址（默认 0.0.0.0）")
    host.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"监听端口（默认 {DEFAULT_PORT}）")
    host.add_argument("--account", default=None, help="连接账号（推荐；与 --password 一起使用）")
    host.add_argument("--password", default=None, help="连接密码（省略时交互输入）")
    host.add_argument("--key", default=None, help="高级/测试：直接指定 32 字节密钥")
    host.add_argument("--key-file", default=None, help="高级/测试：密钥文件")
    host.add_argument(
        "--edge",
        choices=("none", "right", "left", "top", "bottom"),
        default="none",
        help="从本机哪个边缘移出时切换到副机（默认 none，只用快捷键）",
    )
    host.add_argument("--sensitivity", type=float, default=1.0, help="鼠标灵敏度，1.0 = 每个原始计数 1 像素")
    host.add_argument("--toggle", default="ctrl+alt+f12", help="切换快捷键（默认 ctrl+alt+f12）")
    host.add_argument("--beep", action="store_true", help="启用切换提示音（默认关闭）")
    host.set_defaults(func=_cmd_host)

    client = sub.add_parser("client", help="在另一台电脑上运行")
    client.add_argument("host", help="主机的局域网 IP 或主机名")
    client.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"主机端口（默认 {DEFAULT_PORT}）")
    client.add_argument("--account", default=None, help="连接账号（与主机一致）")
    client.add_argument("--password", default=None, help="连接密码（省略时交互输入）")
    client.add_argument("--key", default=None, help="高级/测试：直接指定 32 字节密钥")
    client.add_argument("--key-file", default=None, help="高级/测试：密钥文件")
    client.add_argument("--no-reconnect", action="store_true", help="断开后不自动重连")
    client.add_argument("--no-inject", action="store_true", help="只连接、不注入输入（诊断用）")
    client.set_defaults(func=_cmd_client)

    keygen = sub.add_parser("keygen", help="生成配对密钥文件")
    keygen.add_argument("--out", default=str(default_key_path()), help="输出路径")
    keygen.add_argument("--force", action="store_true", help="覆盖已有文件")
    keygen.add_argument("--print-only", action="store_true", help="只打印密钥，不写文件")
    keygen.set_defaults(func=_cmd_keygen)

    doctor = sub.add_parser("doctor", help="检查环境、端口和输入捕获")
    doctor.add_argument("--port", type=int, default=DEFAULT_PORT, help="检查的端口")
    doctor.set_defaults(func=_cmd_doctor)
    return parser


def main(argv: list[str] | None = None) -> int:
    setup_console()
    set_dpi_awareness()
    if sys.platform != "win32":
        print("LAN Control 目前仅支持 Windows（10/11，x64）。")
        return 1
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except CliError as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\n已取消。")
        return 130
    except (InputError, ValueError) as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 1
