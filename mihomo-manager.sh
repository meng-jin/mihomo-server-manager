#!/usr/bin/env bash
# Mihomo 服务端一键管理脚本 (Debian 12/13)
# 用法: bash mihomo-manager.sh 或安装为 /usr/local/sbin/mihomo-manager 后运行
set -euo pipefail

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "请使用 root 身份运行此脚本" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y --no-install-recommends python3 ca-certificates
fi

TMP_PY="$(mktemp /tmp/mihomo-manager.XXXXXX.py)"
cleanup() { rm -f "$TMP_PY"; }
trap cleanup EXIT

cat > "$TMP_PY" <<'PYEOF'
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Mihomo 服务端一键管理脚本 (Debian 12/13)
支持: SOCKS5 / Shadowsocks / AnyTLS / Mieru / Snell
TLS: acme.sh (Let's Encrypt) / 自签证书
"""

import base64
import copy
import gzip
import ipaddress
import json
import os
import platform
import pwd
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse

BASE = "/etc/mihomo"
CONFIG = os.path.join(BASE, "config.yaml")
STATE_FILE = os.path.join(BASE, "manager.json")
CERT_DIR = os.path.join(BASE, "certs")
EXPORT_DIR = os.path.join(BASE, "export")
BIN = "/usr/local/bin/mihomo"
LIB_DIR = "/var/lib/mihomo"
SERVICE_FILE = "/etc/systemd/system/mihomo.service"
ACME_HOME = "/root/.acme.sh"
ACME = os.path.join(ACME_HOME, "acme.sh")
SERVICE_NAME = "mihomo"

CIPHERS = [
    ("2022-blake3-aes-256-gcm", 32, "2022-blake3-aes-256-gcm（推荐）"),
    ("2022-blake3-aes-128-gcm", 16, "2022-blake3-aes-128-gcm"),
    ("2022-blake3-chacha20-poly1305", 32, "2022-blake3-chacha20-poly1305"),
    ("aes-256-gcm", 0, "aes-256-gcm"),
    ("chacha20-ietf-poly1305", 0, "chacha20-ietf-poly1305"),
    ("aes-128-gcm", 0, "aes-128-gcm"),
]

TYPE_LABEL = {
    "socks": "SOCKS5",
    "shadowsocks": "Shadowsocks",
    "anytls": "AnyTLS",
    "mieru": "Mieru",
    "snell": "Snell",
}


class UserCancel(Exception):
    pass


class ManagerError(Exception):
    pass


def c(text, color=None):
    codes = {
        "red": "31",
        "green": "32",
        "yellow": "33",
        "blue": "34",
        "cyan": "36",
        "bold": "1",
    }
    if not color or not sys.stdout.isatty():
        return str(text)
    return f"\033[{codes.get(color, '0')}m{text}\033[0m"


def info(msg):
    print(c(f"[信息] {msg}", "cyan"))


def ok(msg):
    print(c(f"[成功] {msg}", "green"))


def warn(msg):
    print(c(f"[警告] {msg}", "yellow"))


def err(msg):
    print(c(f"[错误] {msg}", "red"))


def ask(prompt, default=None):
    suffix = f" [{default}]" if default not in (None, "") else ""
    try:
        value = input(f"{prompt}{suffix}: ").strip()
    except EOFError:
        raise UserCancel()
    return value if value != "" else ("" if default is None else str(default))


def ask_yes(prompt, default=True):
    suffix = "[Y/n]" if default else "[y/N]"
    value = ask(f"{prompt} {suffix}").lower()
    if value == "":
        return default
    return value in ("y", "yes", "是")


def ask_int(prompt, default, minimum=1, maximum=65535):
    while True:
        value = ask(prompt, default)
        try:
            number = int(value)
            if minimum <= number <= maximum:
                return number
        except ValueError:
            pass
        err(f"请输入 {minimum}-{maximum} 之间的整数")


def ask_choice(title, options, default=1):
    print()
    print(c(title, "bold"))
    for idx, (_, label) in enumerate(options, 1):
        print(f"  {idx}) {label}")
    while True:
        value = ask("请选择", default)
        try:
            idx = int(value)
            if 1 <= idx <= len(options):
                return options[idx - 1][0]
        except ValueError:
            pass
        err("选择无效")


def run_cmd(args, check=True, capture=True, timeout=None, env=None, input_text=None):
    try:
        proc = subprocess.run(
            args,
            text=True,
            capture_output=capture,
            timeout=timeout,
            env=env,
            input=input_text,
        )
    except FileNotFoundError as exc:
        raise ManagerError(f"找不到命令: {args[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ManagerError(f"命令执行超时: {' '.join(args)}") from exc
    if check and proc.returncode != 0:
        output = ""
        if capture:
            output = (proc.stdout or "") + (proc.stderr or "")
        raise ManagerError(f"命令失败({proc.returncode}): {' '.join(args)}\n{output.strip()}")
    return proc


def command_exists(name):
    return shutil.which(name) is not None


def check_root():
    if os.geteuid() != 0:
        err("请使用 root 身份运行此脚本")
        sys.exit(1)


def check_os():
    if not os.path.isfile("/etc/os-release"):
        warn("无法识别系统版本，脚本仅针对 Debian 12/13")
        return
    data = {}
    with open("/etc/os-release", "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            if "=" in line:
                key, value = line.strip().split("=", 1)
                data[key] = value.strip().strip('"')
    if data.get("ID") != "debian":
        warn(f"当前系统为 {data.get('PRETTY_NAME', '未知')}，脚本主要适配 Debian 12/13")
    elif data.get("VERSION_ID") not in ("12", "13"):
        warn(f"当前 Debian 版本为 {data.get('VERSION_ID')}，建议 Debian 12 或 13")
    if not os.path.isdir("/run/systemd/system"):
        warn("未检测到 systemd 运行环境，服务管理功能可能不可用")


def ensure_packages():
    need = []
    if not command_exists("curl"):
        need.append("curl")
    if not command_exists("openssl"):
        need.append("openssl")
    if not command_exists("socat"):
        need.append("socat")
    if not command_exists("crontab"):
        need.append("cron")
    if not command_exists("ss"):
        need.append("iproute2")
    if not command_exists("useradd"):
        need.append("passwd")
    if not os.path.exists("/etc/ssl/certs/ca-certificates.crt"):
        need.append("ca-certificates")
    if not need:
        return
    info("安装基础依赖: " + " ".join(sorted(set(need))))
    env = os.environ.copy()
    env["DEBIAN_FRONTEND"] = "noninteractive"
    run_cmd(["apt-get", "update"], capture=False)
    run_cmd(
        ["apt-get", "install", "-y", "--no-install-recommends", *sorted(set(need))],
        capture=False,
        env=env,
    )


def get_uid_gid():
    try:
        entry = pwd.getpwnam("mihomo")
        return entry.pw_uid, entry.pw_gid
    except KeyError:
        return None, None


def ensure_user_dirs():
    uid, gid = get_uid_gid()
    if uid is None:
        info("创建系统用户 mihomo")
        run_cmd([
            "useradd",
            "--system",
            "--home-dir",
            LIB_DIR,
            "--shell",
            "/usr/sbin/nologin",
            "--user-group",
            "mihomo",
        ])
        uid, gid = get_uid_gid()
    if uid is None:
        raise ManagerError("创建 mihomo 用户失败")
    os.makedirs(BASE, mode=0o750, exist_ok=True)
    os.makedirs(CERT_DIR, mode=0o750, exist_ok=True)
    os.makedirs(os.path.join(CERT_DIR, "acme"), mode=0o755, exist_ok=True)
    os.makedirs(os.path.join(CERT_DIR, "selfsigned"), mode=0o755, exist_ok=True)
    os.makedirs(EXPORT_DIR, mode=0o700, exist_ok=True)
    os.makedirs(LIB_DIR, mode=0o750, exist_ok=True)
    os.chown(BASE, 0, gid)
    os.chmod(BASE, 0o750)
    os.chown(CERT_DIR, 0, gid)
    os.chmod(CERT_DIR, 0o750)
    os.chown(LIB_DIR, uid, gid)
    os.chmod(LIB_DIR, 0o750)
    os.chown(EXPORT_DIR, 0, 0)
    os.chmod(EXPORT_DIR, 0o700)
    return uid, gid


def atomic_write(path, content, mode=0o600, uid=None, gid=None):
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(content)
    os.chmod(tmp, mode)
    if uid is not None:
        os.chown(tmp, uid, gid if gid is not None else -1)
    os.replace(tmp, path)


def default_state():
    return {"version": 1, "public_host": "", "listeners": []}


def load_state():
    if not os.path.isfile(STATE_FILE):
        return default_state()
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as fh:
            state = json.load(fh)
    except Exception as exc:
        raise ManagerError(f"读取状态文件失败: {exc}") from exc
    state.setdefault("version", 1)
    state.setdefault("public_host", "")
    state.setdefault("listeners", [])
    return state


def save_state(state):
    atomic_write(STATE_FILE, json.dumps(state, ensure_ascii=False, indent=2) + "\n", 0o600, 0, 0)


def random_token(length=24):
    return secrets.token_urlsafe(length)


def random_hex(length=16):
    return secrets.token_hex(max(1, length // 2))


def random_ss2022_password(size=32):
    return base64.b64encode(os.urandom(size)).decode("ascii")


def valid_b64_len(value, size):
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:
        return False
    return len(raw) == size


def q(value):
    return json.dumps(str(value), ensure_ascii=False)


def b64url_nopad(value):
    if isinstance(value, str):
        value = value.encode("utf-8")
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def url_quote(value):
    return urllib.parse.quote(str(value), safe="")


def safe_name(value):
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("_") or "default"


def is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def valid_domain(value):
    if not value or len(value) > 253 or value.startswith("-") or value.endswith("-"):
        return False
    if "*" in value:
        return False
    labels = value.split(".")
    if len(labels) < 2:
        return False
    for label in labels:
        if not label or len(label) > 63:
            return False
        if not re.match(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$", label):
            return False
    return True


def valid_email(value):
    return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", value))


def valid_host(value):
    return is_ip(value) or valid_domain(value)


def host_for_uri(host):
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


def cert_valid(path, days=7):
    if not os.path.isfile(path):
        return False
    proc = run_cmd(
        ["openssl", "x509", "-checkend", str(days * 86400), "-noout", "-in", path],
        check=False,
    )
    return proc.returncode == 0


def cert_summary(path):
    if not os.path.isfile(path):
        return "文件不存在"
    proc = run_cmd(
        ["openssl", "x509", "-in", path, "-noout", "-subject", "-issuer", "-enddate"],
        check=False,
    )
    if proc.returncode != 0:
        return "无法读取证书"
    return " | ".join(line.strip() for line in proc.stdout.splitlines() if line.strip())


def listening_ports():
    ports = set()
    if command_exists("ss"):
        proc = run_cmd(["ss", "-H", "-ltn"], check=False)
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            local = parts[3]
            port = local.rsplit(":", 1)[-1]
            if port.isdigit():
                ports.add(int(port))
        return ports
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as fh:
                next(fh, None)
                for line in fh:
                    parts = line.split()
                    if len(parts) >= 4 and parts[3] == "0A":
                        local = parts[1]
                        port_hex = local.rsplit(":", 1)[-1]
                        ports.add(int(port_hex, 16))
        except Exception:
            pass
    return ports


def port_in_use(port):
    return int(port) in listening_ports()


def check_port_available(port, state, editing_name=None):
    for item in state.get("listeners", []):
        if item.get("port") == port and item.get("name") != editing_name:
            raise ManagerError(f"端口 {port} 已被监听 {item.get('name')} 使用")
    if port_in_use(port):
        if editing_name:
            for item in state.get("listeners", []):
                if item.get("name") == editing_name and item.get("port") == port:
                    return
        raise ManagerError(f"端口 {port} 已被其他进程占用")


def service_active():
    if not os.path.isfile(SERVICE_FILE):
        return False
    proc = run_cmd(["systemctl", "is-active", "--quiet", SERVICE_NAME], check=False)
    return proc.returncode == 0


def wait_service_active(timeout=8):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if service_active():
            return True
        time.sleep(0.5)
    return False


def show_journal(lines=60):
    if command_exists("journalctl"):
        run_cmd(["journalctl", "-u", SERVICE_NAME, "-n", str(lines), "--no-pager"], check=False, capture=False)


def render_config(state):
    lines = [
        "allow-lan: true",
        'bind-address: "*"',
        "mode: rule",
        "log-level: info",
        "ipv6: true",
        "find-process-mode: off",
        "profile:",
        "  store-selected: true",
        "  store-fake-ip: true",
    ]
    listeners = state.get("listeners", [])
    if not listeners:
        lines.append("listeners: []")
    else:
        lines.append("listeners:")
        for item in listeners:
            kind = item["type"]
            lines.append(f"  - name: {q(item['name'])}")
            lines.append(f"    type: {kind}")
            lines.append(f"    port: {int(item['port'])}")
            lines.append(f"    listen: {q(item.get('listen', '0.0.0.0'))}")
            if kind == "socks":
                lines.append(f"    udp: {'true' if item.get('udp', True) else 'false'}")
                username = item.get("username", "")
                password = item.get("password", "")
                if username and password:
                    lines.append("    users:")
                    lines.append(f"      - username: {q(username)}")
                    lines.append(f"        password: {q(password)}")
                else:
                    lines.append("    users: []")
                tls = item.get("tls")
                if tls and tls.get("cert") and tls.get("key"):
                    lines.append(f"    certificate: {q(tls['cert'])}")
                    lines.append(f"    private-key: {q(tls['key'])}")
            elif kind == "shadowsocks":
                lines.append(f"    cipher: {q(item['cipher'])}")
                lines.append(f"    password: {q(item['password'])}")
                lines.append(f"    udp: {'true' if item.get('udp', True) else 'false'}")
            elif kind == "anytls":
                lines.append("    users:")
                lines.append(f"      {q(item.get('username') or 'default')}: {q(item['password'])}")
                tls = item.get("tls")
                if not tls or not tls.get("cert") or not tls.get("key"):
                    raise ManagerError("AnyTLS 必须配置 TLS 证书")
                lines.append(f"    certificate: {q(tls['cert'])}")
                lines.append(f"    private-key: {q(tls['key'])}")
            elif kind == "mieru":
                lines.append(f"    transport: {q(item.get('transport', 'TCP'))}")
                lines.append("    users:")
                lines.append(f"      {q(item.get('username') or 'mieru')}: {q(item['password'])}")
            elif kind == "snell":
                lines.append(f"    psk: {q(item['psk'])}")
                lines.append(f"    version: {int(item.get('version', 4))}")
                lines.append(f"    udp: {'true' if item.get('udp', True) else 'false'}")
            else:
                raise ManagerError(f"不支持的协议类型: {kind}")
    lines.extend([
        "rules:",
        "  - MATCH,DIRECT",
        "",
    ])
    return "\n".join(lines)


def apply_state(state, restart=True):
    ensure_user_dirs()
    config_text = render_config(state)
    old_config = None
    if os.path.isfile(CONFIG):
        with open(CONFIG, "r", encoding="utf-8") as fh:
            old_config = fh.read()

    tmpdir = tempfile.mkdtemp(prefix="mihomo-test-")
    test_config = os.path.join(tmpdir, "config.yaml")
    try:
        with open(test_config, "w", encoding="utf-8") as fh:
            fh.write(config_text)
        if not os.path.isfile(BIN):
            raise ManagerError("Mihomo 二进制尚未安装")
        proc = run_cmd([BIN, "-t", "-d", tmpdir, "-f", test_config], check=False)
        if proc.returncode != 0:
            output = (proc.stdout or "") + (proc.stderr or "")
            raise ManagerError("Mihomo 配置测试失败:\n" + output.strip())
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    _, gid = get_uid_gid()
    atomic_write(CONFIG, config_text, 0o640, 0, gid)

    if restart and os.path.isfile(SERVICE_FILE):
        run_cmd(["systemctl", "restart", SERVICE_NAME], check=False)
        if not wait_service_active():
            if old_config is not None:
                atomic_write(CONFIG, old_config, 0o640, 0, gid)
                run_cmd(["systemctl", "restart", SERVICE_NAME], check=False)
                time.sleep(1.0)
            show_journal(40)
            raise ManagerError("Mihomo 服务启动失败，已尝试恢复旧配置")
    save_state(state)


def detect_arch():
    override = os.environ.get("MIHOMO_ARCH", "").strip()
    if override:
        return override
    machine = platform.machine().lower()
    mapping = {
        "x86_64": "amd64",
        "amd64": "amd64",
        "aarch64": "arm64",
        "arm64": "arm64",
        "armv7l": "armv7",
        "armv7": "armv7",
        "armv6l": "armv6",
        "armv6": "armv6",
        "i386": "386",
        "i686": "386",
        "riscv64": "riscv64",
        "loongarch64": "loong64-abi2",
        "s390x": "s390x",
        "ppc64le": "ppc64le",
    }
    return mapping.get(machine, machine)


def get_latest_tag():
    version = os.environ.get("MIHOMO_VERSION", "").strip()
    if version:
        return version if version.startswith("v") else f"v{version}"
    api = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest"
    proc = run_cmd(
        ["curl", "-fsSL", "--max-time", "20", "-H", "User-Agent: mihomo-manager", api],
        check=False,
    )
    if proc.returncode == 0:
        try:
            data = json.loads(proc.stdout)
            tag = data.get("tag_name")
            if tag:
                return tag
        except Exception:
            pass
    proc = run_cmd(
        [
            "curl",
            "-fsSLI",
            "--max-time",
            "20",
            "-o",
            "/dev/null",
            "-w",
            "%{url_effective}",
            "https://github.com/MetaCubeX/mihomo/releases/latest",
        ],
        check=False,
    )
    if proc.returncode == 0 and proc.stdout.strip():
        tag = proc.stdout.strip().rstrip("/").split("/")[-1]
        if tag.startswith("v"):
            return tag
    raise ManagerError("获取 Mihomo 最新版本失败，请检查网络或设置 MIHOMO_VERSION 环境变量")


def candidate_assets(tag, arch):
    names = [f"mihomo-linux-{arch}-{tag}.gz"]
    if arch == "amd64":
        names.append(f"mihomo-linux-amd64-compatible-{tag}.gz")
    if arch == "loong64-abi2":
        names.append(f"mihomo-linux-loong64-abi1-{tag}.gz")
    return names


def install_mihomo():
    check_root()
    check_os()
    ensure_packages()
    ensure_user_dirs()
    tag = get_latest_tag()
    arch = detect_arch()
    info(f"准备安装 Mihomo {tag} (架构: {arch})")
    mirror = os.environ.get("MIHOMO_MIRROR", "").strip()
    tmpdir = tempfile.mkdtemp(prefix="mihomo-download-")
    downloaded = None
    try:
        for asset in candidate_assets(tag, arch):
            url = f"https://github.com/MetaCubeX/mihomo/releases/download/{tag}/{asset}"
            if mirror:
                url = mirror.rstrip("/") + "/" + url
            gz_path = os.path.join(tmpdir, asset)
            info(f"下载: {url}")
            proc = run_cmd(
                ["curl", "-fL", "--retry", "3", "--connect-timeout", "15", "-o", gz_path, url],
                check=False,
            )
            if proc.returncode != 0 or not os.path.isfile(gz_path):
                warn(f"下载失败: {asset}")
                continue
            try:
                with gzip.open(gz_path, "rb") as src, open(os.path.join(tmpdir, "mihomo"), "wb") as dst:
                    shutil.copyfileobj(src, dst)
            except Exception as exc:
                warn(f"解压失败: {asset}: {exc}")
                continue
            os.chmod(os.path.join(tmpdir, "mihomo"), 0o755)
            test = run_cmd([os.path.join(tmpdir, "mihomo"), "-v"], check=False)
            if test.returncode == 0:
                downloaded = os.path.join(tmpdir, "mihomo")
                print(test.stdout.strip())
                break
            warn(f"二进制无法运行: {asset}")
        if not downloaded:
            raise ManagerError("下载 Mihomo 失败，请检查网络或尝试设置 MIHOMO_MIRROR")

        if os.path.isfile(SERVICE_FILE):
            run_cmd(["systemctl", "stop", SERVICE_NAME], check=False)
        old_bin = None
        if os.path.isfile(BIN):
            old_bin = BIN + ".bak"
            shutil.copy2(BIN, old_bin)
        shutil.copy2(downloaded, BIN)
        os.chmod(BIN, 0o755)
        os.chown(BIN, 0, 0)

        write_service_file()
        run_cmd(["systemctl", "daemon-reload"], check=False)

        state = load_state()
        try:
            apply_state(state, restart=True)
        except Exception:
            if old_bin and os.path.isfile(old_bin):
                warn("新版本启动失败，恢复旧版本二进制")
                shutil.copy2(old_bin, BIN)
                os.chmod(BIN, 0o755)
                run_cmd(["systemctl", "restart", SERVICE_NAME], check=False)
            raise

        run_cmd(["systemctl", "enable", SERVICE_NAME], check=False)
        if not wait_service_active():
            show_journal(40)
            raise ManagerError("Mihomo 安装完成但服务未启动")
        ok(f"Mihomo {tag} 安装完成，服务已启动")
        print("配置文件:", CONFIG)
        print("管理状态:", STATE_FILE)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def write_service_file():
    unit = """[Unit]
Description=Mihomo Proxy Server
Documentation=https://wiki.metacubex.one
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=mihomo
Group=mihomo
ExecStartPre=/usr/local/bin/mihomo -t -d /var/lib/mihomo -f /etc/mihomo/config.yaml
ExecStart=/usr/local/bin/mihomo -d /var/lib/mihomo -f /etc/mihomo/config.yaml
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
ReadWritePaths=/var/lib/mihomo
StandardOutput=journal
StandardError=journal
SyslogIdentifier=mihomo

[Install]
WantedBy=multi-user.target
"""
    atomic_write(SERVICE_FILE, unit, 0o644, 0, 0)


def listener_tls_desc(item):
    tls = item.get("tls")
    if not tls:
        return "无 TLS"
    mode = "ACME" if tls.get("mode") == "acme" else "自签"
    return f"TLS:{mode}({tls.get('domain', '')})"


def print_listener_brief(item, idx=None):
    prefix = f"{idx:>2}) " if idx is not None else ""
    kind = TYPE_LABEL.get(item["type"], item["type"])
    print(
        f"{prefix}{item['name']:<20} {kind:<13} "
        f"{item.get('listen', '0.0.0.0')}:{item['port']:<6} {listener_tls_desc(item)}"
    )


def print_listener_detail(item):
    print()
    print(c(f"协议配置: {item['name']}", "bold"))
    print(f"  类型: {TYPE_LABEL.get(item['type'], item['type'])}")
    print(f"  监听: {item.get('listen', '0.0.0.0')}:{item['port']}")
    kind = item["type"]
    if kind == "socks":
        print(f"  用户名: {item.get('username') or '(无认证)'}")
        print(f"  密码: {item.get('password') or '(无)'}")
        print(f"  UDP: {'开启' if item.get('udp', True) else '关闭'}")
    elif kind == "shadowsocks":
        print(f"  加密方式: {item['cipher']}")
        print(f"  密码: {item['password']}")
        print(f"  UDP: {'开启' if item.get('udp', True) else '关闭'}")
    elif kind == "anytls":
        print(f"  用户标签: {item.get('username') or 'default'}")
        print(f"  认证密码: {item['password']}")
    elif kind == "mieru":
        print(f"  传输协议: {item.get('transport', 'TCP')}")
        print(f"  用户名: {item.get('username') or 'mieru'}")
        print(f"  密码: {item['password']}")
    elif kind == "snell":
        print(f"  PSK: {item['psk']}")
        print(f"  版本: {item.get('version', 4)}")
        print(f"  UDP: {'开启' if item.get('udp', True) else '关闭'}")
    tls = item.get("tls")
    if tls:
        print(f"  TLS 模式: {'ACME' if tls.get('mode') == 'acme' else '自签证书'}")
        print(f"  证书域名/CN: {tls.get('domain', '')}")
        print(f"  证书: {tls.get('cert')}")
        print(f"  私钥: {tls.get('key')}")
        print(f"  客户端跳过证书校验: {'是' if tls.get('insecure') else '否'}")


def generate_secret_for(kind, item=None):
    if kind == "ss2022":
        return random_ss2022_password(32)
    if kind == "snell":
        return secrets.token_hex(16)
    if kind == "socks":
        return random_hex(16)
    return random_token(24)


def ask_new_secret(label, generator, current=None):
    if current is not None:
        print(f"  {label} 当前: {current}")
        value = ask(f"  {label} 新值（回车保留，输入 r 随机）", "")
        if value == "":
            return current
        if value.lower() == "r":
            return generator()
        return value
    generated = generator()
    print(f"  {label} 已生成: {generated}")
    value = ask(f"  {label}（回车使用随机值，或输入自定义）", "")
    return value if value else generated


def choose_cipher(current=None):
    options = []
    for idx, (cipher, _, label) in enumerate(CIPHERS, 1):
        options.append((cipher, f"{idx}. {label}"))
    default = 1
    if current:
        for idx, (cipher, _, _) in enumerate(CIPHERS, 1):
            if cipher == current:
                default = idx
                break
    return ask_choice("选择 Shadowsocks 加密方式", [(c, label) for c, label in options], default)


def tls_choose(name, state, mandatory, current=None, allow_disable=True):
    options = []
    if current:
        options.append(("keep", "保持当前 TLS 配置"))
    options.append(("acme", "ACME 申请证书（acme.sh / Let's Encrypt）"))
    options.append(("selfsigned", "自签证书"))
    if allow_disable and not mandatory:
        options.append(("none", "不启用 TLS"))
    options.append(("cancel", "取消"))
    choice = ask_choice("TLS 设置", options, 1)
    if choice == "keep":
        return current
    if choice == "cancel":
        raise UserCancel()
    if choice == "none":
        return None
    if choice == "selfsigned":
        default_cn = ""
        if current and current.get("mode") == "selfsigned":
            default_cn = current.get("domain", "")
        if not default_cn:
            default_cn = state.get("public_host") or detect_public_host() or "mihomo.local"
        while True:
            cn = ask("证书 CN / SAN（域名或 IP）", default_cn)
            if valid_host(cn):
                break
            err("请输入合法域名或 IP")
        cert, key = make_selfsigned(name, cn)
        return {
            "mode": "selfsigned",
            "domain": cn,
            "cert": cert,
            "key": key,
            "sni": "" if is_ip(cn) else cn,
            "insecure": True,
        }

    # ACME
    default_domain = ""
    if current and current.get("mode") == "acme":
        default_domain = current.get("domain", "")
    if not default_domain:
        default_domain = state.get("public_host", "")
    if default_domain and is_ip(default_domain):
        default_domain = ""
    while True:
        domain = ask("ACME 域名（需已解析到本机，不支持通配符）", default_domain)
        if valid_domain(domain):
            domain = domain.lower()
            break
        err("请输入合法域名，例如 proxy.example.com")
    default_email = ""
    if current and current.get("mode") == "acme":
        default_email = current.get("email", "")
    email = ""
    while True:
        email = ask("ACME 邮箱（可留空）", default_email)
        if email == "" or valid_email(email):
            break
        err("邮箱格式无效")
    method = ask_choice(
        "ACME 验证方式",
        [
            ("standalone", "standalone（临时监听 80 端口，适合 80 空闲）"),
            ("webroot", "webroot（使用现有网站目录）"),
        ],
        1,
    )
    webroot = ""
    if method == "standalone":
        if port_in_use(80):
            warn("检测到 80 端口已被占用，standalone 可能失败；建议改用 webroot")
            if not ask_yes("仍要继续 standalone 吗？", False):
                raise UserCancel()
    else:
        while True:
            webroot = ask("网站根目录（例如 /var/www/html）", "/var/www/html")
            if os.path.isdir(webroot):
                break
            if ask_yes(f"目录 {webroot} 不存在，是否创建？", False):
                os.makedirs(webroot, mode=0o755, exist_ok=True)
                break
            err("请填写存在的目录")
    cert_dir = os.path.join(CERT_DIR, "acme", safe_name(domain))
    cert = os.path.join(cert_dir, "fullchain.pem")
    key = os.path.join(cert_dir, "privkey.pem")
    force = False
    reuse = False
    if cert_valid(cert, 7) and os.path.isfile(key):
        print("检测到已有有效证书:", cert)
        print(" ", cert_summary(cert))
        if ask_yes("直接复用已有证书？", True):
            reuse = True
        else:
            force = True
    if reuse:
        _, gid = get_uid_gid()
        os.chmod(cert, 0o644)
        os.chmod(key, 0o640)
        os.chown(key, 0, gid)
        ok("已复用现有 ACME 证书")
    else:
        issue_acme(domain, email, method, webroot, force=force)
    return {
        "mode": "acme",
        "domain": domain,
        "email": email,
        "method": method,
        "webroot": webroot,
        "cert": cert,
        "key": key,
        "sni": domain,
        "insecure": False,
    }


def ensure_acme():
    if os.path.isfile(ACME):
        return
    info("安装 acme.sh ...")
    script = os.path.join(tempfile.gettempdir(), "acme_install.sh")
    proc = run_cmd(["curl", "-fsSL", "https://get.acme.sh", "-o", script], check=False)
    if proc.returncode != 0:
        raise ManagerError("下载 acme.sh 安装脚本失败")
    args = ["sh", script]
    if os.environ.get("ACME_EMAIL"):
        args.append(f"email={os.environ['ACME_EMAIL']}")
    run_cmd(args, capture=False)
    if not os.path.isfile(ACME):
        raise ManagerError("acme.sh 安装失败")
    run_cmd([ACME, "--set-default-ca", "--server", "letsencrypt"], check=False)


def issue_acme(domain, email, method, webroot, force=False):
    ensure_packages()
    ensure_acme()
    _, gid = get_uid_gid()
    if email:
        run_cmd([ACME, "--register-account", "-m", email, "--server", "letsencrypt"], check=False)
    args = [ACME, "--issue", "--server", "letsencrypt", "-d", domain, "--keylength", "ec-256"]
    if method == "standalone":
        args.append("--standalone")
    else:
        args.extend(["--webroot", webroot])
    if force:
        args.append("--force")
    info(f"申请证书: {domain} ({method})")
    proc = run_cmd(args, check=False, timeout=300)
    output = ((proc.stdout or "") + (proc.stderr or "")).strip()
    if proc.returncode not in (0, 2):
        raise ManagerError(f"acme.sh 申请证书失败:\n{output}")
    cert_dir = os.path.join(CERT_DIR, "acme", safe_name(domain))
    os.makedirs(cert_dir, mode=0o755, exist_ok=True)
    cert = os.path.join(cert_dir, "fullchain.pem")
    key = os.path.join(cert_dir, "privkey.pem")
    proc = run_cmd(
        [
            ACME,
            "--install-cert",
            "-d",
            domain,
            "--ecc",
            "--fullchain-file",
            cert,
            "--key-file",
            key,
            "--reloadcmd",
            "systemctl restart mihomo",
        ],
        check=False,
        timeout=120,
    )
    output = ((proc.stdout or "") + (proc.stderr or "")).strip()
    if proc.returncode != 0:
        raise ManagerError(f"安装证书失败:\n{output}")
    if not os.path.isfile(cert) or not os.path.isfile(key):
        raise ManagerError("acme.sh 未生成证书文件")
    os.chmod(cert_dir, 0o755)
    os.chmod(cert, 0o644)
    os.chmod(key, 0o640)
    os.chown(key, 0, gid)
    ok(f"证书已安装: {cert}")
    print(" ", cert_summary(cert))


def make_selfsigned(name, cn):
    _, gid = get_uid_gid()
    cert_dir = os.path.join(CERT_DIR, "selfsigned")
    os.makedirs(cert_dir, mode=0o755, exist_ok=True)
    cert = os.path.join(cert_dir, f"{safe_name(name)}.crt")
    key = os.path.join(cert_dir, f"{safe_name(name)}.key")
    san = f"IP:{cn}" if is_ip(cn) else f"DNS:{cn}"
    args = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        key,
        "-out",
        cert,
        "-days",
        "3650",
        "-subj",
        f"/CN={cn}",
        "-addext",
        f"subjectAltName={san}",
    ]
    proc = run_cmd(args, check=False)
    if proc.returncode != 0:
        output = (proc.stdout or "") + (proc.stderr or "")
        raise ManagerError(f"生成自签证书失败:\n{output}")
    os.chmod(cert, 0o644)
    os.chmod(key, 0o640)
    os.chown(key, 0, gid)
    ok(f"自签证书已生成: {cert}")
    print(" ", cert_summary(cert))
    return cert, key


def detect_public_host():
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://ipv4.icanhazip.com"):
        proc = run_cmd(["curl", "-4", "-fsS", "--max-time", "5", url], check=False)
        if proc.returncode == 0:
            value = proc.stdout.strip()
            if value and is_ip(value):
                return value
    proc = run_cmd(["ip", "-4", "route", "get", "1.1.1.1"], check=False)
    if proc.returncode == 0:
        match = re.search(r"\bsrc\s+(\S+)", proc.stdout)
        if match and is_ip(match.group(1)):
            return match.group(1)
    return ""


def ensure_public_host(state, interactive=True):
    host = state.get("public_host", "").strip()
    detected = detect_public_host()
    if interactive:
        print(f"当前导出主机: {host or '(未设置)'}")
        print(f"检测到公网 IP: {detected or '(未知)'}")
        default = host or detected
        while True:
            value = ask("导出使用的主机名/IP", default)
            if valid_host(value):
                host = value
                break
            err("请输入合法域名或 IP")
        state["public_host"] = host
        save_state(state)
        return host
    if not host:
        host = detected
        if not host:
            raise ManagerError("无法检测公网 IP，请先手动设置 public_host")
        state["public_host"] = host
        save_state(state)
    return host


def build_links(state, host):
    links = []
    notes = []
    for item in state.get("listeners", []):
        kind = item["type"]
        name = item["name"]
        port = int(item["port"])
        h = host_for_uri(host)
        frag = url_quote(name)
        if kind == "socks":
            username = item.get("username", "")
            password = item.get("password", "")
            if username and password:
                userinfo = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
                links.append(f"socks://{userinfo}@{h}:{port}#{frag}")
            else:
                links.append(f"socks://{h}:{port}#{frag}")
            if item.get("tls"):
                notes.append(f"{name}: SOCKS TLS 无法用通用 socks:// 链接完整表达，请使用 mihomo-proxies.yaml")
        elif kind == "shadowsocks":
            userinfo = b64url_nopad(f"{item['cipher']}:{item['password']}")
            links.append(f"ss://{userinfo}@{h}:{port}#{frag}")
        elif kind == "anytls":
            password = url_quote(item["password"])
            tls = item.get("tls") or {}
            params = []
            if tls.get("sni"):
                params.append("sni=" + url_quote(tls["sni"]))
            params.append("insecure=" + ("1" if tls.get("insecure") else "0"))
            query = "&".join(params)
            links.append(f"anytls://{password}@{h}:{port}?{query}#{frag}")
        elif kind == "mieru":
            user = url_quote(item.get("username") or "mieru")
            password = url_quote(item["password"])
            transport = item.get("transport", "TCP")
            params = [
                "port=" + str(port),
                "protocol=" + url_quote(transport),
                "multiplexing=MULTIPLEXING_LOW",
                "handshake-mode=HANDSHAKE_STANDARD",
                "profile=" + url_quote(name),
            ]
            links.append(f"mierus://{user}:{password}@{h}?{'&'.join(params)}#{frag}")
        elif kind == "snell":
            notes.append(f"{name}: Snell 没有通用 URI 分享格式，请使用 mihomo-proxies.yaml 导入")
    return links, notes


def render_proxies_yaml(state, host):
    lines = ["proxies:"]
    if not state.get("listeners"):
        lines.append("  []")
        return "\n".join(lines) + "\n"
    for item in state.get("listeners", []):
        kind = item["type"]
        name = item["name"]
        port = int(item["port"])
        lines.append(f"  - name: {q(name)}")
        if kind == "socks":
            lines.append("    type: socks5")
            lines.append(f"    server: {q(host)}")
            lines.append(f"    port: {port}")
            if item.get("username") and item.get("password"):
                lines.append(f"    username: {q(item['username'])}")
                lines.append(f"    password: {q(item['password'])}")
            lines.append(f"    udp: {'true' if item.get('udp', True) else 'false'}")
            tls = item.get("tls")
            if tls:
                lines.append("    tls: true")
                if tls.get("sni"):
                    lines.append(f"    sni: {q(tls['sni'])}")
                if tls.get("insecure"):
                    lines.append("    skip-cert-verify: true")
        elif kind == "shadowsocks":
            lines.append("    type: ss")
            lines.append(f"    server: {q(host)}")
            lines.append(f"    port: {port}")
            lines.append(f"    cipher: {q(item['cipher'])}")
            lines.append(f"    password: {q(item['password'])}")
            lines.append(f"    udp: {'true' if item.get('udp', True) else 'false'}")
        elif kind == "anytls":
            lines.append("    type: anytls")
            lines.append(f"    server: {q(host)}")
            lines.append(f"    port: {port}")
            lines.append(f"    password: {q(item['password'])}")
            tls = item.get("tls") or {}
            if tls.get("sni"):
                lines.append(f"    sni: {q(tls['sni'])}")
            lines.append("    client-fingerprint: chrome")
            lines.append("    udp: true")
            if tls.get("insecure"):
                lines.append("    skip-cert-verify: true")
        elif kind == "mieru":
            lines.append("    type: mieru")
            lines.append(f"    server: {q(host)}")
            lines.append(f"    port: {port}")
            lines.append(f"    transport: {q(item.get('transport', 'TCP'))}")
            lines.append(f"    username: {q(item.get('username') or 'mieru')}")
            lines.append(f"    password: {q(item['password'])}")
            lines.append("    udp: true")
        elif kind == "snell":
            lines.append("    type: snell")
            lines.append(f"    server: {q(host)}")
            lines.append(f"    port: {port}")
            lines.append(f"    psk: {q(item['psk'])}")
            lines.append(f"    version: {int(item.get('version', 4))}")
            lines.append(f"    udp: {'true' if item.get('udp', True) else 'false'}")
    return "\n".join(lines) + "\n"


def write_exports(state, host):
    os.makedirs(EXPORT_DIR, mode=0o700, exist_ok=True)
    links, notes = build_links(state, host)
    links_text = "\n".join(links) + ("\n" if links else "")
    b64_text = base64.b64encode(links_text.encode("utf-8")).decode("ascii") if links_text else ""
    yaml_text = render_proxies_yaml(state, host)
    links_path = os.path.join(EXPORT_DIR, "links.txt")
    b64_path = os.path.join(EXPORT_DIR, "subscription.b64")
    yaml_path = os.path.join(EXPORT_DIR, "mihomo-proxies.yaml")
    readme_path = os.path.join(EXPORT_DIR, "README.txt")
    atomic_write(links_path, links_text, 0o600, 0, 0)
    atomic_write(b64_path, b64_text + ("\n" if b64_text else ""), 0o600, 0, 0)
    atomic_write(yaml_path, yaml_text, 0o600, 0, 0)
    readme = f"""导出主机: {host}

文件说明:
- links.txt            明文协议链接（每行一个）
- subscription.b64     links.txt 的 Base64 编码，可作为 Base64 订阅内容
- mihomo-proxies.yaml  Mihomo/Clash 格式的 proxies 片段，包含全部协议

注意事项:
1. Base64 订阅支持 SOCKS / Shadowsocks / AnyTLS / Mierus 链接。
2. Snell 没有通用 URI 分享格式，请使用 mihomo-proxies.yaml。
3. 启用 TLS 的 SOCKS 无法用通用 socks:// 链接完整表达，请使用 mihomo-proxies.yaml。
4. 自签证书客户端需要开启 skip-cert-verify / insecure。
5. 这些文件包含明文密码，请勿公开分享。
"""
    if notes:
        readme += "\n提示:\n" + "\n".join("- " + n for n in notes) + "\n"
    atomic_write(readme_path, readme, 0o600, 0, 0)
    return links, notes, links_path, b64_path, yaml_path, readme_path


def export_menu(state):
    host = ensure_public_host(state, interactive=True)
    links, notes, links_path, b64_path, yaml_path, readme_path = write_exports(state, host)
    print()
    print(c("协议链接", "bold"))
    if links:
        for line in links:
            print(line)
    else:
        print("(没有可生成 URI 的协议)")
    if notes:
        print()
        print(c("提示", "yellow"))
        for note in notes:
            print("- " + note)
    print()
    print("已导出文件:")
    print(" ", links_path)
    print(" ", b64_path)
    print(" ", yaml_path)
    print(" ", readme_path)
    if links:
        print()
        print(c("Base64 订阅内容", "bold"))
        print(base64.b64encode(("\n".join(links) + "\n").encode()).decode("ascii"))


def create_listener(state, kind):
    existing = {item["name"] for item in state.get("listeners", [])}
    base = kind
    idx = 1
    while f"{base}-{idx}" in existing:
        idx += 1
    name = f"{base}-{idx}"
    item = {"name": name, "type": kind, "listen": "0.0.0.0"}
    if kind == "socks":
        item["port"] = ask_int("监听端口", 1080)
        item["listen"] = ask("监听地址", "0.0.0.0")
        item["username"] = ask("SOCKS 用户名", "mihomo")
        item["password"] = ask_new_secret("SOCKS 密码", lambda: generate_secret_for("socks"))
        item["udp"] = ask_yes("启用 UDP？", True)
        if ask_yes("启用 SOCKS TLS？", False):
            item["tls"] = tls_choose(name, state, mandatory=False, allow_disable=True)
        else:
            item["tls"] = None
    elif kind == "shadowsocks":
        item["port"] = ask_int("监听端口", 8388)
        item["listen"] = ask("监听地址", "0.0.0.0")
        cipher = choose_cipher()
        item["cipher"] = cipher
        need = next((size for c, size, _ in CIPHERS if c == cipher), 0)
        if need:
            item["password"] = ask_new_secret("Shadowsocks 密码（2022 需 Base64）", lambda: random_ss2022_password(need))
            if not valid_b64_len(item["password"], need):
                warn(f"密码不是 {need} 字节的 Base64，已重新生成")
                item["password"] = random_ss2022_password(need)
        else:
            item["password"] = ask_new_secret("Shadowsocks 密码", lambda: random_token(24))
        item["udp"] = ask_yes("启用 UDP？", True)
        item["tls"] = None
    elif kind == "anytls":
        item["port"] = ask_int("监听端口", 443)
        item["listen"] = ask("监听地址", "0.0.0.0")
        item["username"] = ask("AnyTLS 用户标签（仅用于规则匹配）", "default")
        item["password"] = ask_new_secret("AnyTLS 认证密码", lambda: generate_secret_for("anytls"))
        item["tls"] = tls_choose(name, state, mandatory=True, allow_disable=False)
    elif kind == "mieru":
        item["port"] = ask_int("监听端口", 2999)
        item["listen"] = ask("监听地址", "0.0.0.0")
        item["transport"] = ask_choice(
            "Mieru 传输协议",
            [("TCP", "TCP"), ("UDP", "UDP")],
            1,
        )
        item["username"] = ask("Mieru 用户名", "mieru")
        item["password"] = ask_new_secret("Mieru 密码", lambda: generate_secret_for("mieru"))
        item["tls"] = None
    elif kind == "snell":
        item["port"] = ask_int("监听端口", 44046)
        item["listen"] = ask("监听地址", "0.0.0.0")
        item["psk"] = ask_new_secret("Snell PSK", lambda: generate_secret_for("snell"))
        while True:
            version = ask_int("Snell 版本 (1-6)", 4, 1, 6)
            if version == 6 and not (12 <= len(item["psk"].encode("utf-8")) <= 255):
                err("Snell v6 的 PSK 长度必须为 12-255 字节")
                item["psk"] = generate_secret_for("snell")
                print("  已重新生成 PSK:", item["psk"])
                continue
            item["version"] = version
            break
        item["udp"] = ask_yes("启用 UDP？", True)
        item["tls"] = None
    else:
        raise ManagerError("未知协议类型")
    check_port_available(item["port"], state)
    return item


def add_listener_menu(state):
    while True:
        kind = ask_choice(
            "添加协议",
            [
                ("socks", "SOCKS5（支持可选 TLS）"),
                ("shadowsocks", "Shadowsocks（2022 / AEAD）"),
                ("anytls", "AnyTLS（必须 TLS）"),
                ("mieru", "Mieru（TCP/UDP）"),
                ("snell", "Snell（v1-v6）"),
                ("back", "返回"),
            ],
            1,
        )
        if kind == "back":
            return
        try:
            new_state = copy.deepcopy(state)
            item = create_listener(new_state, kind)
            new_state["listeners"].append(item)
            apply_state(new_state, restart=True)
            ok(f"已添加 {item['name']} ({TYPE_LABEL[kind]})，服务已重启")
            print_listener_detail(item)
        except UserCancel:
            info("已取消")
        except Exception as exc:
            err(str(exc))
        state = load_state()


def edit_basic(item, state):
    new_state = copy.deepcopy(state)
    target = next((x for x in new_state["listeners"] if x["name"] == item["name"]), None)
    if not target:
        raise ManagerError("协议不存在")
    kind = target["type"]
    print_listener_detail(target)
    print()
    new_port = ask_int("监听端口", target["port"])
    check_port_available(new_port, new_state, editing_name=target["name"])
    target["port"] = new_port
    target["listen"] = ask("监听地址", target.get("listen", "0.0.0.0"))
    if kind == "socks":
        username = ask("SOCKS 用户名（回车保留，输入 - 清除认证）", target.get("username", ""))
        target["username"] = "" if username == "-" else username
        target["password"] = ask_new_secret(
            "SOCKS 密码", lambda: generate_secret_for("socks"), target.get("password", "")
        )
        target["udp"] = ask_yes("启用 UDP？", target.get("udp", True))
    elif kind == "shadowsocks":
        cipher = choose_cipher(target.get("cipher"))
        target["cipher"] = cipher
        need = next((size for c, size, _ in CIPHERS if c == cipher), 0)
        if need:
            if not valid_b64_len(target.get("password", ""), need):
                target["password"] = random_ss2022_password(need)
                info("密码已自动调整为符合 2022 要求的 Base64")
            target["password"] = ask_new_secret(
                "Shadowsocks 密码（2022 需 Base64）",
                lambda: random_ss2022_password(need),
                target.get("password", ""),
            )
            if not valid_b64_len(target["password"], need):
                warn("密码长度不符合要求，已重新生成")
                target["password"] = random_ss2022_password(need)
        else:
            target["password"] = ask_new_secret(
                "Shadowsocks 密码", lambda: random_token(24), target.get("password", "")
            )
        target["udp"] = ask_yes("启用 UDP？", target.get("udp", True))
    elif kind == "anytls":
        target["username"] = ask("AnyTLS 用户标签", target.get("username") or "default")
        target["password"] = ask_new_secret(
            "AnyTLS 认证密码", lambda: generate_secret_for("anytls"), target.get("password", "")
        )
    elif kind == "mieru":
        target["transport"] = ask_choice(
            "Mieru 传输协议",
            [("TCP", "TCP"), ("UDP", "UDP")],
            1 if target.get("transport", "TCP") == "TCP" else 2,
        )
        target["username"] = ask("Mieru 用户名", target.get("username") or "mieru")
        target["password"] = ask_new_secret(
            "Mieru 密码", lambda: generate_secret_for("mieru"), target.get("password", "")
        )
    elif kind == "snell":
        target["psk"] = ask_new_secret(
            "Snell PSK", lambda: generate_secret_for("snell"), target.get("psk", "")
        )
        while True:
            version = ask_int("Snell 版本 (1-6)", target.get("version", 4), 1, 6)
            if version == 6 and not (12 <= len(target["psk"].encode("utf-8")) <= 255):
                err("Snell v6 的 PSK 长度必须为 12-255 字节")
                target["psk"] = generate_secret_for("snell")
                print("  已重新生成 PSK:", target["psk"])
                continue
            target["version"] = version
            break
        target["udp"] = ask_yes("启用 UDP？", target.get("udp", True))
    apply_state(new_state, restart=True)
    ok("配置已修改并重启服务")


def edit_tls(item, state):
    new_state = copy.deepcopy(state)
    target = next((x for x in new_state["listeners"] if x["name"] == item["name"]), None)
    if not target:
        raise ManagerError("协议不存在")
    print_listener_detail(target)
    mandatory = target["type"] == "anytls"
    current = target.get("tls")
    try:
        new_tls = tls_choose(target["name"], new_state, mandatory, current, allow_disable=True)
    except UserCancel:
        info("已取消")
        return
    if mandatory and not new_tls:
        raise ManagerError("AnyTLS 必须启用 TLS")
    target["tls"] = new_tls
    apply_state(new_state, restart=True)
    ok("TLS 配置已更新并重启服务")


def delete_listener(item, state):
    if not ask_yes(f"确认删除协议 {item['name']}？", False):
        return
    new_state = copy.deepcopy(state)
    new_state["listeners"] = [x for x in new_state["listeners"] if x["name"] != item["name"]]
    apply_state(new_state, restart=True)
    ok(f"已删除 {item['name']}")


def manage_listeners_menu(state):
    while True:
        state = load_state()
        print()
        print(c("协议配置列表", "bold"))
        if not state.get("listeners"):
            print("  (暂无协议，请先添加)")
            return
        for idx, item in enumerate(state["listeners"], 1):
            print_listener_brief(item, idx)
        value = ask("选择协议编号（0 返回）", "0")
        try:
            idx = int(value)
        except ValueError:
            err("请输入编号")
            continue
        if idx == 0:
            return
        if idx < 1 or idx > len(state["listeners"]):
            err("编号超出范围")
            continue
        item = state["listeners"][idx - 1]
        print_listener_detail(item)
        action = ask_choice(
            f"操作 {item['name']}",
            [
                ("edit", "修改端口 / 监听地址 / 认证与协议参数"),
                ("tls", "修改 TLS 设置"),
                ("delete", "删除此协议"),
                ("back", "返回"),
            ],
            1,
        )
        try:
            if action == "edit":
                edit_basic(item, state)
            elif action == "tls":
                edit_tls(item, state)
            elif action == "delete":
                delete_listener(item, state)
        except UserCancel:
            info("已取消")
        except Exception as exc:
            err(str(exc))


def service_menu(state):
    while True:
        action = ask_choice(
            "服务管理",
            [
                ("status", "查看服务状态与监听端口"),
                ("log", "查看最近日志"),
                ("follow", "实时日志（Ctrl+C 退出）"),
                ("restart", "重启服务"),
                ("stop", "停止服务"),
                ("start", "启动服务"),
                ("back", "返回"),
            ],
            1,
        )
        if action == "back":
            return
        try:
            if action == "status":
                service_status()
            elif action == "log":
                show_journal(120)
            elif action == "follow":
                print("按 Ctrl+C 退出实时日志")
                try:
                    subprocess.call(["journalctl", "-u", SERVICE_NAME, "-f"])
                except KeyboardInterrupt:
                    print()
            elif action == "restart":
                run_cmd(["systemctl", "restart", SERVICE_NAME], capture=False)
                if wait_service_active():
                    ok("服务已重启")
                else:
                    show_journal(60)
                    err("服务重启失败")
            elif action == "stop":
                run_cmd(["systemctl", "stop", SERVICE_NAME], capture=False)
                ok("服务已停止")
            elif action == "start":
                run_cmd(["systemctl", "start", SERVICE_NAME], capture=False)
                if wait_service_active():
                    ok("服务已启动")
                else:
                    show_journal(60)
                    err("服务启动失败")
        except Exception as exc:
            err(str(exc))


def service_status():
    state = load_state()
    print()
    print(c("Mihomo 服务状态", "bold"))
    if os.path.isfile(BIN):
        proc = run_cmd([BIN, "-v"], check=False)
        print("版本:", (proc.stdout or proc.stderr).strip())
    else:
        print("版本: 未安装")
    active = run_cmd(["systemctl", "is-active", SERVICE_NAME], check=False)
    enabled = run_cmd(["systemctl", "is-enabled", SERVICE_NAME], check=False)
    print("运行状态:", (active.stdout or "unknown").strip())
    print("开机自启:", (enabled.stdout or "unknown").strip())
    print("配置文件:", CONFIG)
    print("协议数量:", len(state.get("listeners", [])))
    if state.get("listeners"):
        print("配置监听:")
        for item in state["listeners"]:
            print("  -", end=" ")
            print_listener_brief(item)
    print()
    run_cmd(["systemctl", "status", SERVICE_NAME, "--no-pager", "-l"], check=False, capture=False)
    if command_exists("ss"):
        print()
        print("当前 TCP 监听:")
        proc = run_cmd(["ss", "-ltnp"], check=False)
        print(proc.stdout.strip() or "(无)")


def list_certificates():
    print()
    print(c("证书列表", "bold"))
    acme_root = os.path.join(CERT_DIR, "acme")
    if os.path.isdir(acme_root):
        for domain in sorted(os.listdir(acme_root)):
            cert = os.path.join(acme_root, domain, "fullchain.pem")
            if os.path.isfile(cert):
                print(f"  [ACME] {domain}: {cert_summary(cert)}")
    self_root = os.path.join(CERT_DIR, "selfsigned")
    if os.path.isdir(self_root):
        for name in sorted(os.listdir(self_root)):
            if name.endswith(".crt"):
                cert = os.path.join(self_root, name)
                print(f"  [自签] {name[:-4]}: {cert_summary(cert)}")


def renew_acme_cert(domain):
    cert_dir = os.path.join(CERT_DIR, "acme", safe_name(domain))
    cert = os.path.join(cert_dir, "fullchain.pem")
    key = os.path.join(cert_dir, "privkey.pem")
    ensure_acme()
    info(f"续期 ACME 证书: {domain}")
    proc = run_cmd([ACME, "--renew", "-d", domain, "--ecc", "--force"], check=False, timeout=300)
    output = ((proc.stdout or "") + (proc.stderr or "")).strip()
    if proc.returncode not in (0, 2):
        raise ManagerError(f"续期失败:\n{output}")
    proc = run_cmd(
        [
            ACME,
            "--install-cert",
            "-d",
            domain,
            "--ecc",
            "--fullchain-file",
            cert,
            "--key-file",
            key,
            "--reloadcmd",
            "systemctl restart mihomo",
        ],
        check=False,
        timeout=120,
    )
    output = ((proc.stdout or "") + (proc.stderr or "")).strip()
    if proc.returncode != 0:
        raise ManagerError(f"安装续期证书失败:\n{output}")
    _, gid = get_uid_gid()
    os.chmod(key, 0o640)
    os.chown(key, 0, gid)
    ok("证书已续期并重启服务")
    print(" ", cert_summary(cert))


def tls_menu(state):
    while True:
        action = ask_choice(
            "TLS 证书管理",
            [
                ("list", "查看全部证书状态"),
                ("renew", "立即续期 ACME 证书"),
                ("back", "返回"),
            ],
            1,
        )
        if action == "back":
            return
        if action == "list":
            list_certificates()
            continue
        acme_root = os.path.join(CERT_DIR, "acme")
        domains = []
        if os.path.isdir(acme_root):
            for name in sorted(os.listdir(acme_root)):
                if os.path.isfile(os.path.join(acme_root, name, "fullchain.pem")):
                    domains.append(name)
        if not domains:
            warn("没有找到 ACME 证书")
            continue
        domain = ask_choice("选择要续期的证书", [(d, d) for d in domains] + [("back", "返回")], 1)
        if domain == "back":
            continue
        try:
            renew_acme_cert(domain)
        except Exception as exc:
            err(str(exc))


def uninstall_mihomo():
    if not ask_yes("确认卸载 Mihomo 服务？", False):
        info("已取消")
        return
    mode = ask_choice(
        "卸载方式",
        [
            ("keep", "卸载服务和程序，保留 /etc/mihomo 配置与证书"),
            ("full", "完全卸载（删除配置、证书、状态和 mihomo 用户）"),
            ("back", "取消"),
        ],
        1,
    )
    if mode == "back":
        return
    run_cmd(["systemctl", "disable", "--now", SERVICE_NAME], check=False, capture=False)
    if os.path.isfile(SERVICE_FILE):
        os.remove(SERVICE_FILE)
    run_cmd(["systemctl", "daemon-reload"], check=False)
    for path in (BIN, BIN + ".bak"):
        if os.path.isfile(path):
            os.remove(path)
    if mode == "full":
        shutil.rmtree(BASE, ignore_errors=True)
        shutil.rmtree(LIB_DIR, ignore_errors=True)
        run_cmd(["userdel", "mihomo"], check=False)
        ok("Mihomo 已完全卸载（acme.sh 及其 /root/.acme.sh 保留）")
    else:
        ok("Mihomo 服务与程序已卸载，配置保留在 /etc/mihomo")


def print_banner():
    print()
    print(c("=" * 62, "blue"))
    print(c("  Mihomo 服务端一键管理脚本 (Debian 12/13)", "bold"))
    print("  协议: SOCKS5 / Shadowsocks / AnyTLS / Mieru / Snell")
    print("  TLS : acme.sh (Let's Encrypt) / 自签证书")
    print("  文档: https://wiki.metacubex.one")
    print(c("=" * 62, "blue"))


def print_main_menu(state):
    print()
    print(c("主菜单", "bold"))
    print(f"  已配置协议: {len(state.get('listeners', []))} 个")
    print("  1) 安装 / 更新 Mihomo 程序")
    print("  2) 添加协议（SOCKS / Shadowsocks / AnyTLS / Mieru / Snell）")
    print("  3) 查看 / 修改协议配置")
    print("  4) 服务状态 / 日志 / 重启 / 停止")
    print("  5) 生成并导出 Base64 协议链接")
    print("  6) TLS 证书管理")
    print("  7) 卸载 Mihomo")
    print("  0) 退出")


def interactive():
    check_root()
    print_banner()
    state = load_state()
    if not os.path.isfile(BIN) or not os.path.isfile(SERVICE_FILE):
        warn("检测到 Mihomo 尚未安装")
        if ask_yes("是否立即一键安装 Mihomo？", True):
            try:
                install_mihomo()
            except Exception as exc:
                err(str(exc))
                return
            state = load_state()
    while True:
        try:
            state = load_state()
            print_main_menu(state)
            choice = ask("请选择操作", "0")
            if choice == "0":
                print("再见")
                return
            if choice == "1":
                if os.path.isfile(BIN):
                    proc = run_cmd([BIN, "-v"], check=False)
                    print("当前版本:", (proc.stdout or proc.stderr).strip())
                    if not ask_yes("是否下载并更新到最新版本？", True):
                        continue
                try:
                    install_mihomo()
                except Exception as exc:
                    err(str(exc))
            elif choice == "2":
                if not os.path.isfile(BIN):
                    warn("请先安装 Mihomo")
                    continue
                add_listener_menu(state)
            elif choice == "3":
                if not os.path.isfile(BIN):
                    warn("请先安装 Mihomo")
                    continue
                manage_listeners_menu(state)
            elif choice == "4":
                service_menu(state)
            elif choice == "5":
                try:
                    export_menu(state)
                except Exception as exc:
                    err(str(exc))
            elif choice == "6":
                tls_menu(state)
            elif choice == "7":
                uninstall_mihomo()
            else:
                err("无效选择")
        except UserCancel:
            print()
            print("再见")
            return
        except KeyboardInterrupt:
            print()
            print("已中断")
            return
        except Exception as exc:
            err(str(exc))


def main():
    args = sys.argv[1:]
    if not args or args[0] in ("menu", "interactive"):
        interactive()
        return
    cmd = args[0]
    try:
        if cmd in ("install", "update"):
            install_mihomo()
        elif cmd == "status":
            check_root()
            service_status()
        elif cmd == "export":
            check_root()
            state = load_state()
            host = ensure_public_host(state, interactive=False)
            links, notes, links_path, b64_path, yaml_path, readme_path = write_exports(state, host)
            print("已导出:")
            print(" ", links_path)
            print(" ", b64_path)
            print(" ", yaml_path)
            print(" ", readme_path)
            if links:
                print()
                print(base64.b64encode(("\n".join(links) + "\n").encode()).decode("ascii"))
            if notes:
                print()
                print("提示:")
                for note in notes:
                    print("-", note)
        elif cmd == "uninstall":
            check_root()
            uninstall_mihomo()
        elif cmd in ("help", "-h", "--help"):
            print("用法: mihomo-manager [menu|install|update|status|export|uninstall]")
        else:
            err(f"未知命令: {cmd}")
            print("用法: mihomo-manager [menu|install|update|status|export|uninstall]")
            sys.exit(2)
    except UserCancel:
        print()
        sys.exit(0)
    except Exception as exc:
        err(str(exc))
        sys.exit(1)


if __name__ == "__main__":
    main()
PYEOF

python3 "$TMP_PY" "$@"
