#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
VPN 节点测速工具（无第三方依赖，Python 3.9+）

功能：
- 读取订阅链接 / 订阅文件，支持 Clash YAML、Base64、ss/vmess/vless/trojan 等 URI 列表
- 延迟测试：TCP 连接延迟，或通过 Clash/Mihomo 内核测真实节点延迟
- 下载速度测试（--download）：通过 Clash/Mihomo 内核逐个切换节点，
  实际下载测速文件，测每个节点的真实下载带宽（Mbps），测完恢复原来的节点
- 按结果排序，并可导出 CSV

说明：
- 下载测速需要电脑上开着 Clash / Mihomo 客户端并开启外部控制（external-controller），
  订阅已导入客户端。工具会自动探测常见的外部控制端口（9090 / 9097 等）。
- 下载测速会消耗订阅流量：默认只测延迟最好的 8 个节点，每节点最多下载 20 MB，
  开始前会显示预计流量并让你确认。
- 订阅链接只在本机使用，不会保存到文件里。
"""

import argparse
import atexit
import base64
import csv
import io
import json
import os
import re
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
import zipfile
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

INFO_KEYWORDS = ("剩余流量", "套餐到期", "距离下次重置", "官网", "到期时间", "流量剩余")
UDP_TYPES = {"hysteria", "hysteria2", "hy2", "tuic"}


@dataclass
class Node:
    name: str
    protocol: str
    host: str
    port: int
    results: list = field(default_factory=list)  # 成功样本的毫秒数
    attempts: int = 0
    error: str = ""
    download_mbps: float = None
    download_error: str = ""

    @property
    def success_rate(self):
        return (len(self.results) / self.attempts) if self.attempts else 0.0

    @property
    def median(self):
        return statistics.median(self.results) if self.results else None

    @property
    def best(self):
        return min(self.results) if self.results else None

    @property
    def jitter(self):
        if len(self.results) < 2:
            return 0.0
        diffs = [abs(b - a) for a, b in zip(self.results, self.results[1:])]
        return statistics.mean(diffs)

    @property
    def score(self):
        """越小越好：中位延迟 + 抖动惩罚 + 失败惩罚。"""
        if not self.results:
            return float("inf")
        return self.median + self.jitter * 0.5 + (1 - self.success_rate) * 1000


# ---------------- 订阅解析 ----------------

def fetch_subscription(url: str, insecure: bool = False) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "clash-meta/1.0", "Accept": "*/*"},
    )
    ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=25, context=ctx) as resp:
        return resp.read().decode("utf-8", "ignore")


def maybe_base64_decode(text: str) -> str:
    compact = "".join(text.split())
    if "://" in text or "proxies:" in text:
        return text
    try:
        padded = compact + "=" * (-len(compact) % 4)
        decoded = base64.b64decode(padded).decode("utf-8", "ignore")
        if "://" in decoded:
            return decoded
    except Exception:
        pass
    return text


def _yaml_scalar(raw: str) -> str:
    raw = raw.strip().rstrip(",")
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        return raw[1:-1]
    return raw


def parse_clash_yaml(text: str):
    """不用 PyYAML 的轻量解析：只取 proxies 列表里的 name/type/server/port。"""
    nodes = []
    in_proxies = False
    current = None

    def flush():
        if current and current.get("server") and current.get("port"):
            try:
                nodes.append(Node(
                    name=current.get("name") or current["server"],
                    protocol=(current.get("type") or "?").lower(),
                    host=current["server"],
                    port=int(current["port"]),
                ))
            except ValueError:
                pass

    for line in text.splitlines():
        if re.match(r"^proxies\s*:", line):
            in_proxies = True
            continue
        if in_proxies and re.match(r"^[A-Za-z_-]+\s*:", line):
            break
        if not in_proxies:
            continue
        stripped = line.strip()
        if stripped.startswith("- "):
            flush()
            current = {}
            stripped = stripped[2:].strip()
            if not stripped:
                continue
            if stripped.startswith("{"):
                # flow 风格：- { name: ..., type: vless, server: ..., port: 443, ... }
                for key, value in re.findall(
                    r"(?:^|[,{]\s*)(name|type|server|port)\s*:\s*(\"[^\"]*\"|'[^']*'|[^,}]+)",
                    stripped,
                ):
                    current[key] = _yaml_scalar(value)
                continue
        if current is None:
            continue
        m = re.match(r"(name|type|server|port)\s*:\s*(.+)$", stripped)
        if m:
            current[m.group(1)] = _yaml_scalar(m.group(2))
    flush()
    return nodes


def _b64decode_loose(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "ignore")


def parse_uri_list(text: str):
    nodes = []
    for line in text.splitlines():
        line = line.strip()
        if "://" not in line:
            continue
        scheme = line.split("://", 1)[0].lower()
        try:
            if scheme == "vmess":
                payload = json.loads(_b64decode_loose(line.split("://", 1)[1].split("#")[0]))
                nodes.append(Node(
                    name=payload.get("ps") or payload.get("add", "vmess"),
                    protocol="vmess",
                    host=str(payload["add"]),
                    port=int(payload["port"]),
                ))
                continue
            if scheme == "ss":
                rest = line.split("://", 1)[1]
                name = urllib.parse.unquote(rest.split("#", 1)[1]) if "#" in rest else "ss"
                rest = rest.split("#")[0].split("?")[0]
                if "@" not in rest:  # 旧格式整体 base64
                    rest = _b64decode_loose(rest)
                hostport = rest.rsplit("@", 1)[-1]
                host, _, port = hostport.rpartition(":")
                nodes.append(Node(name, "ss", host.strip("[]"), int(port)))
                continue
            parsed = urllib.parse.urlparse(line)
            if parsed.hostname and parsed.port:
                name = urllib.parse.unquote(parsed.fragment) if parsed.fragment else parsed.hostname
                nodes.append(Node(name, scheme, parsed.hostname, int(parsed.port)))
        except Exception:
            continue
    return nodes


def parse_subscription(text: str, include_info: bool = False):
    text = maybe_base64_decode(text.strip())
    nodes = parse_clash_yaml(text) if "proxies:" in text else parse_uri_list(text)
    if not include_info:
        nodes = [n for n in nodes if not any(k in n.name for k in INFO_KEYWORDS)]
    # 去重（同协议+主机+端口保留第一个）
    seen, unique = set(), []
    for n in nodes:
        key = (n.protocol, n.host, n.port, n.name)
        if key not in seen:
            seen.add(key)
            unique.append(n)
    return unique


# ---------------- 测速 ----------------

def tcp_once(host: str, port: int, timeout: float):
    start = time.perf_counter()
    with socket.create_connection((host, port), timeout=timeout):
        return (time.perf_counter() - start) * 1000.0


def test_node(node: Node, rounds: int, timeout: float):
    node.attempts = rounds
    if node.protocol in UDP_TYPES:
        node.error = "UDP 协议，跳过 TCP 测试"
        node.attempts = 0
        return node
    errors = []
    for i in range(rounds):
        try:
            node.results.append(tcp_once(node.host, node.port, timeout))
        except Exception as e:
            errors.append(type(e).__name__)
        if i < rounds - 1:
            time.sleep(0.15)
    if not node.results and errors:
        node.error = errors[-1]
    return node


def clash_delay_once(api: str, secret: str, node_name: str, test_url: str, timeout: float):
    """通过 Clash/Mihomo 外部控制 API 测节点真实延迟（流量实际走节点）。"""
    qs = urllib.parse.urlencode({"timeout": int(timeout * 1000), "url": test_url})
    url = f"{api.rstrip('/')}/proxies/{urllib.parse.quote(node_name, safe='')}/delay?{qs}"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    if secret:
        req.add_header("Authorization", f"Bearer {secret}")
    with urllib.request.urlopen(req, timeout=timeout + 2) as resp:
        data = json.loads(resp.read().decode("utf-8", "ignore"))
    return float(data["delay"])


def test_node_clash(node: Node, api: str, secret: str, test_url: str, rounds: int, timeout: float):
    node.attempts = rounds
    errors = []
    for i in range(rounds):
        try:
            node.results.append(clash_delay_once(api, secret, node.name, test_url, timeout))
        except Exception as e:
            errors.append(type(e).__name__)
        if i < rounds - 1:
            time.sleep(0.15)
    if not node.results and errors:
        node.error = errors[-1]
    return node


# ---------------- Clash API 与下载测速 ----------------

def clash_request(api, secret, path, method="GET", payload=None, timeout=8):
    url = api.rstrip("/") + path
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Accept": "application/json",
                                          "Content-Type": "application/json"})
    if secret:
        req.add_header("Authorization", f"Bearer {secret}")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8", "ignore")
        return json.loads(body) if body.strip() else {}


def detect_clash_api(secret=""):
    """探测本机常见的 Clash/Mihomo 外部控制端口。返回 (api, 是否需要secret)。"""
    import urllib.error
    for port in (9090, 9097, 9091, 9092, 19090, 33210):
        api = f"http://127.0.0.1:{port}"
        try:
            clash_request(api, secret, "/version", timeout=2)
            return api, False
        except urllib.error.HTTPError as e:
            if e.code == 401:
                return api, True
        except Exception:
            continue
    return None, False


def choose_selector_group(api, secret, nodes, group_name=""):
    """挑一个包含这些节点、可以手动切换的 Selector 分组。"""
    proxies = clash_request(api, secret, "/proxies").get("proxies", {})
    try:
        mode = clash_request(api, secret, "/configs").get("mode", "rule")
    except Exception:
        mode = "rule"
    node_names = {n.name for n in nodes}
    if group_name:
        info = proxies.get(group_name)
        if not info:
            raise RuntimeError(f"客户端里没有名为「{group_name}」的分组")
        return group_name, info
    keywords = ("节点选择", "手动选择", "选择节点", "Proxy", "PROXY", "🚀", "🌐")
    best, best_score = None, -1
    for name, info in proxies.items():
        if info.get("type") != "Selector":
            continue
        members = set(info.get("all") or [])
        overlap = len(members & node_names)
        if overlap == 0:
            continue
        score = overlap * 10
        if any(k in name for k in keywords):
            score += 50
        if name == "GLOBAL":
            score += 100 if mode == "global" else -100
        if score > best_score:
            best, best_score = (name, info), score
    if not best:
        raise RuntimeError("没找到包含这些节点的可切换分组，确认订阅已导入 Clash 客户端")
    return best


def download_once(proxy_port, url, max_bytes, max_seconds):
    """通过本地代理端口下载，返回 (Mbps, 实际字节数, 用时秒)。"""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({
        "http": f"http://127.0.0.1:{proxy_port}",
        "https": f"http://127.0.0.1:{proxy_port}",
    }))
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0",
                                               "Accept-Encoding": "identity"})
    total = 0
    samples = []  # (相对时间, 累计字节)
    start = time.perf_counter()
    with opener.open(req, timeout=20) as resp:
        while total < max_bytes:
            if time.perf_counter() - start > max_seconds:
                break
            chunk = resp.read(256 * 1024)
            if not chunk:
                break
            total += len(chunk)
            samples.append((time.perf_counter() - start, total))
    elapsed = time.perf_counter() - start
    if total == 0 or elapsed <= 0:
        raise RuntimeError("没有下载到数据")
    # 跳过前 1 秒的慢启动，用稳态区间算速度；下载太快结束则用全程
    warm = next(((t, b) for t, b in samples if t >= 1.0), None)
    if warm and elapsed - warm[0] >= 0.5:
        mbps = (total - warm[1]) * 8 / (elapsed - warm[0]) / 1e6
    else:
        mbps = total * 8 / elapsed / 1e6
    return mbps, total, elapsed


def run_download_tests(api, secret, candidates, group_name, proxy_port,
                       download_url, max_bytes, max_seconds):
    group, info = choose_selector_group(api, secret, candidates, group_name)
    members = set(info.get("all") or [])
    candidates = [n for n in candidates if n.name in members]
    if not candidates:
        raise RuntimeError(f"分组「{group}」里没有待测节点")
    if not proxy_port:
        configs = clash_request(api, secret, "/configs")
        proxy_port = (configs.get("mixed-port") or configs.get("port")
                      or configs.get("socks-port") or 7890)
    original = info.get("now")
    print(f"\n下载测速：分组「{group}」，代理端口 {proxy_port}，逐个切换节点测试，"
          f"测完恢复「{original}」。")
    try:
        for i, node in enumerate(candidates, 1):
            print(f"[{i}/{len(candidates)}] {node.name} …", end="", flush=True)
            try:
                clash_request(api, secret,
                              f"/proxies/{urllib.parse.quote(group, safe='')}",
                              method="PUT", payload={"name": node.name})
                time.sleep(0.6)
                mbps, total, elapsed = download_once(
                    proxy_port, download_url, max_bytes, max_seconds)
                node.download_mbps = mbps
                print(f" {mbps:.1f} Mbps（下载 {total/1e6:.1f} MB，用时 {elapsed:.1f} 秒）")
            except Exception as e:
                node.download_error = f"{type(e).__name__}: {e}"[:120]
                print(f" 失败（{node.download_error}）")
    finally:
        if original:
            try:
                clash_request(api, secret,
                              f"/proxies/{urllib.parse.quote(group, safe='')}",
                              method="PUT", payload={"name": original})
                print(f"已恢复原来的节点「{original}」。")
            except Exception:
                print(f"注意：恢复原节点「{original}」失败，请在客户端里手动切回。")
    return candidates


def fmt_ms(v):
    return f"{v:.0f} ms" if v is not None else "-"


def print_table(nodes):
    has_download = any(n.download_mbps is not None for n in nodes)
    if has_download:
        ranked = sorted(nodes, key=lambda n: (-(n.download_mbps or -1), n.score))
    else:
        ranked = sorted(nodes, key=lambda n: n.score)
    print()
    print(f"{'#':<4}{'节点':<28}{'协议':<10}{'成功率':>7}{'中位延迟':>10}{'下载速度':>13}  状态")
    print("-" * 96)
    for i, n in enumerate(ranked, 1):
        name = n.name if len(n.name) <= 26 else n.name[:25] + "…"
        status = "可用" if n.results else (n.error or "不可用")
        if n.download_error:
            status = "下载失败"
        rate = f"{n.success_rate*100:.0f}%" if n.attempts else "-"
        speed = f"{n.download_mbps:.1f} Mbps" if n.download_mbps is not None else "-"
        print(f"{i:<4}{name:<28}{n.protocol:<10}{rate:>7}{fmt_ms(n.median):>10}"
              f"{speed:>13}  {status}")
    ok = [n for n in ranked if n.results]
    print("-" * 96)
    if has_download:
        fastest = max(nodes, key=lambda n: n.download_mbps or -1)
        print(f"共 {len(nodes)} 个节点。下载最快：{fastest.name}（{fastest.download_mbps:.1f} Mbps）")
    elif ok:
        print(f"共 {len(nodes)} 个节点，{len(ok)} 个可连接。延迟最低：{ok[0].name}（中位 {fmt_ms(ok[0].median)}）")
    else:
        print(f"共 {len(nodes)} 个节点，没有一个能连通。检查网络，或订阅是否已失效。")
    return ranked


def export_csv(nodes, path):
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["排名", "节点", "协议", "主机", "端口", "成功率", "中位延迟ms",
                    "最低延迟ms", "抖动ms", "下载速度Mbps", "状态"])
        has_download = any(n.download_mbps is not None for n in nodes)
        ranked = (sorted(nodes, key=lambda x: (-(x.download_mbps or -1), x.score))
                  if has_download else sorted(nodes, key=lambda x: x.score))
        for i, n in enumerate(ranked, 1):
            w.writerow([i, n.name, n.protocol, n.host, n.port,
                        f"{n.success_rate:.0%}" if n.attempts else "",
                        f"{n.median:.1f}" if n.median is not None else "",
                        f"{n.best:.1f}" if n.best is not None else "",
                        f"{n.jitter:.1f}" if n.results else "",
                        f"{n.download_mbps:.1f}" if n.download_mbps is not None else "",
                        "可用" if n.results else (n.error or "不可用")])
    print(f"结果已保存到 {path}")


# ---------------- 独立模式（自带内核，不需要 FlClash） ----------------

CORE_DOWNLOAD_URL = ("https://github.com/MetaCubeX/mihomo/releases/download/"
                     "v1.19.35/mihomo-windows-amd64-v1-v1.19.35.zip")


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def build_standalone_config(text, mixed_port, api_port):
    """保留订阅的全部配置，只覆盖端口/模式/外部控制等运行时字段。"""
    # rules 一并丢弃：全局模式下不需要，且 GEOIP 规则会触发内核下载数据库导致卡住
    drop = {"mixed-port", "port", "socks-port", "redir-port", "tproxy-port",
            "external-controller", "external-ui", "external-ui-url", "secret",
            "mode", "allow-lan", "log-level", "bind-address", "rules"}
    lines, skip, skip_dns_fallback = [], False, False
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z0-9_-]+)\s*:", line)
        if m:
            skip = m.group(1) in drop
            skip_dns_fallback = False
            if skip:
                continue
        if skip and (line[:1] in (" ", "\t", "-")):
            continue
        skip = False
        # 去掉 dns 的 fallback（同样会触发 GeoIP 数据库下载）
        if re.match(r"^\s+(fallback|fallback-filter)\s*:", line):
            skip_dns_fallback = True
            continue
        if skip_dns_fallback:
            if re.match(r"^\s+-\s", line) or re.match(r"^\s{4,}\S", line):
                continue
            skip_dns_fallback = False
        lines.append(line)
    lines.append("rules:")
    lines.append("  - MATCH,GLOBAL")
    header = (f"mixed-port: {mixed_port}\n"
              "allow-lan: false\n"
              "mode: global\n"
              "log-level: warning\n"
              f"external-controller: 127.0.0.1:{api_port}\n"
              'secret: ""\n')
    return header + "\n".join(lines)


def find_or_download_core(explicit=""):
    if explicit and os.path.exists(explicit):
        return explicit
    here = os.path.dirname(os.path.abspath(__file__))
    for name in ("mihomo.exe", "mihomo"):
        candidate = os.path.join(here, name)
        if os.path.exists(candidate):
            return candidate
    found = shutil.which("mihomo")
    if found:
        return found
    if sys.platform != "win32":
        return None
    print("没找到测速内核，正在从 GitHub 下载 Mihomo 内核（约 22 MB）…")
    req = urllib.request.Request(CORE_DOWNLOAD_URL,
                                 headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=180) as resp:
        data = resp.read()
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        exe = next(n for n in z.namelist() if n.endswith(".exe"))
        target = os.path.join(here, "mihomo.exe")
        with open(target, "wb") as f:
            f.write(z.read(exe))
    print("内核下载完成。")
    return target


def start_standalone_core(text, core_path):
    """用订阅配置启动一个临时 Mihomo 内核，返回外部控制 API 地址。"""
    if "proxies:" not in text:
        raise RuntimeError("独立模式需要 Clash YAML 格式的订阅")
    mixed_port, api_port = _free_port(), _free_port()
    tmpdir = tempfile.mkdtemp(prefix="vpn-speedtest-")
    config_path = os.path.join(tmpdir, "config.yaml")
    with open(config_path, "w", encoding="utf-8") as f:
        f.write(build_standalone_config(text, mixed_port, api_port))
    proc = subprocess.Popen(
        [core_path, "-d", tmpdir, "-f", config_path],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def cleanup():
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        shutil.rmtree(tmpdir, ignore_errors=True)

    atexit.register(cleanup)
    api = f"http://127.0.0.1:{api_port}"
    for _ in range(60):
        if proc.poll() is not None:
            raise RuntimeError("测速内核启动失败，订阅配置可能有问题")
        try:
            clash_request(api, "", "/version", timeout=2)
            print("独立测速内核已启动（不需要 FlClash）。")
            return api, mixed_port
        except Exception:
            time.sleep(0.5)
    raise RuntimeError("测速内核启动超时")


def main():
    ap = argparse.ArgumentParser(description="VPN 节点延迟测速")
    ap.add_argument("--url", help="订阅链接（不填则交互输入，不会保存）")
    ap.add_argument("--file", help="本地订阅文件（Clash YAML / Base64 / 节点列表）")
    ap.add_argument("--rounds", type=int, default=5, help="每个节点测试次数，默认 5")
    ap.add_argument("--timeout", type=float, default=3.0, help="单次连接超时秒数，默认 3")
    ap.add_argument("--workers", type=int, default=20, help="并发数，默认 20")
    ap.add_argument("--csv", help="导出 CSV 的路径")
    ap.add_argument("--insecure", action="store_true", help="订阅链接证书异常时跳过校验")
    ap.add_argument("--include-info", action="store_true", help="包含流量/到期等信息节点")
    ap.add_argument("--clash-api", help="Clash/Mihomo 外部控制地址，如 http://127.0.0.1:9090；"
                                         "填了就通过代理内核测真实节点延迟（推荐）")
    ap.add_argument("--clash-secret", default="", help="外部控制 API 的 secret（没有可不填）")
    ap.add_argument("--test-url", default="https://www.gstatic.com/generate_204",
                    help="Clash 延迟测试用的 URL")
    ap.add_argument("--download", action="store_true",
                    help="测真实下载速度（需要 Clash/Mihomo 客户端开着并开启外部控制）")
    ap.add_argument("--top", type=int, default=8,
                    help="下载测速只测延迟最好的前 N 个节点，默认 8；0 表示全部")
    ap.add_argument("--download-mb", type=float, default=20,
                    help="每节点最多下载的 MB 数，默认 20")
    ap.add_argument("--download-seconds", type=float, default=10,
                    help="每节点下载测速最长秒数，默认 10")
    ap.add_argument("--download-url", default="",
                    help="自定义测速文件 URL，默认用 Cloudflare 测速")
    ap.add_argument("--group", default="", help="要切换的 Clash 分组名，不填自动识别")
    ap.add_argument("--proxy-port", type=int, default=0,
                    help="本地代理端口，默认从 Clash 配置自动读取")
    ap.add_argument("--yes", action="store_true", help="跳过下载流量确认")
    ap.add_argument("--standalone", action="store_true",
                    help="独立模式：用自带 Mihomo 内核测速，不需要 FlClash/Clash 客户端")
    ap.add_argument("--core", default="", help="Mihomo 内核路径（独立模式用）")
    args = ap.parse_args()

    if args.file:
        text = open(args.file, encoding="utf-8", errors="ignore").read()
    else:
        url = args.url or input("粘贴订阅链接后回车（只在本机使用，不保存）：").strip()
        if not url:
            print("没有输入订阅链接。")
            return 1
        print("正在拉取订阅…")
        try:
            text = fetch_subscription(url, insecure=args.insecure)
        except ssl.SSLError:
            answer = input("订阅链接证书校验失败，跳过校验重试？(y/N) ").strip().lower()
            if answer != "y":
                return 1
            text = fetch_subscription(url, insecure=True)

    nodes = parse_subscription(text, include_info=args.include_info)
    if not nodes:
        print("没解析出节点。确认订阅格式是 Clash YAML、Base64 或节点链接列表。")
        return 1

    if args.standalone:
        args.download = True
        print("独立模式：请先关闭 FlClash 的系统代理/TUN，避免流量绕两层代理测不准。")
        core = find_or_download_core(args.core)
        if not core:
            print("没找到 Mihomo 内核（mihomo.exe），请确认它和工具在同一文件夹。")
            return 1
        try:
            args.clash_api, args.proxy_port = start_standalone_core(text, core)
        except Exception as e:
            print(f"独立内核启动失败：{e}")
            return 1

    if args.download and not args.clash_api:
        args.clash_api, needs_secret = detect_clash_api(args.clash_secret)
        if args.clash_api and needs_secret and not args.clash_secret:
            print(f"已探测到 Clash 外部控制：{args.clash_api}，但需要 secret。")
            args.clash_secret = input("输入外部控制 secret 后回车：").strip()
            try:
                clash_request(args.clash_api, args.clash_secret, "/version", timeout=3)
            except Exception:
                print("secret 不对，或接口仍无法访问。检查 FlClash 设置里的外部控制 secret。")
                return 1
        if args.clash_api:
            print(f"已探测到 Clash 外部控制：{args.clash_api}")
        else:
            print("没探测到 Clash/Mihomo 外部控制。下载测速需要：\n"
                  "1. 电脑上开着 Clash / Mihomo 客户端（FlClash 要点启动，核心在运行），订阅已导入\n"
                  "2. FlClash：设置 → 高级 → 外部控制器，勾选「允许外部控制」，端口 9090，"
                  "改完重启 FlClash 再试\n"
                  "3. 如果设了 secret，工具会提示你输入；端口特殊时用 --clash-api 指定")
            return 1

    mode = "Clash 内核真实延迟" if args.clash_api else "TCP 连接延迟"
    print(f"解析到 {len(nodes)} 个节点，每节点测 {args.rounds} 次（{mode}）…")
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        if args.clash_api:
            futures = [pool.submit(test_node_clash, n, args.clash_api, args.clash_secret,
                                   args.test_url, args.rounds, max(args.timeout, 5.0))
                       for n in nodes]
        else:
            futures = [pool.submit(test_node, n, args.rounds, args.timeout) for n in nodes]
        done = 0
        for _ in as_completed(futures):
            done += 1
            print(f"\r进度 {done}/{len(nodes)}", end="", flush=True)
    print()

    if args.download:
        ranked = sorted([n for n in nodes if n.results], key=lambda n: n.score)
        candidates = ranked if args.top <= 0 else ranked[:args.top]
        if not candidates:
            print("没有延迟测试通过的节点，无法做下载测速。")
            print_table(nodes)
            return 1
        est_mb = len(candidates) * args.download_mb
        print(f"\n将对延迟最好的 {len(candidates)} 个节点做下载测速，"
              f"每节点最多下载 {args.download_mb:.0f} MB，预计最多消耗约 {est_mb:.0f} MB 订阅流量。")
        if not args.yes:
            answer = input("继续吗？(y/N) ").strip().lower()
            if answer != "y":
                print("已取消下载测速，下面是延迟结果。")
                print_table(nodes)
                if args.csv:
                    export_csv(nodes, args.csv)
                return 0
        max_bytes = int(args.download_mb * 1024 * 1024)
        download_url = args.download_url or (
            f"https://speed.cloudflare.com/__down?bytes={max_bytes}")
        try:
            run_download_tests(args.clash_api, args.clash_secret, candidates,
                               args.group, args.proxy_port, download_url,
                               max_bytes, args.download_seconds)
        except Exception as e:
            print(f"下载测速失败：{type(e).__name__}: {e}")
            return 1

    print_table(nodes)
    if args.csv:
        export_csv(nodes, args.csv)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n已取消。")
        sys.exit(130)
