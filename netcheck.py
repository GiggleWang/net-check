#!/usr/bin/env python3
"""
netcheck.py — Network leak detection tool
网络泄露检测工具
"""

import sys
import json
import socket
import struct
import random
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import urllib.request as urlreq
    import urllib.error
except ImportError:
    pass

# ── Colors (defined first, used by everything below) ──────────────────────────
class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    CYAN   = "\033[96m"
    GRAY   = "\033[90m"

def ok(s):   return f"{C.GREEN}+ {s}{C.RESET}"
def warn(s): return f"{C.YELLOW}! {s}{C.RESET}"
def err(s):  return f"{C.RED}x {s}{C.RESET}"
def hdr(s):  return f"\n{C.BOLD}{C.CYAN}{'─'*52}\n  {s}\n{'─'*52}{C.RESET}"

# ── Country display ────────────────────────────────────────────────────────────
_CN_NAMES: dict[str, str] = {
    "CN": "中国", "US": "美国", "JP": "日本", "HK": "香港", "TW": "台湾",
    "SG": "新加坡", "DE": "德国", "GB": "英国", "FR": "法国", "CA": "加拿大",
    "AU": "澳大利亚", "NL": "荷兰", "KR": "韩国", "RU": "俄罗斯", "IN": "印度",
    "BR": "巴西", "SE": "瑞典", "NO": "挪威", "CH": "瑞士", "FI": "芬兰",
    "OM": "阿曼", "IT": "意大利", "ES": "西班牙", "PL": "波兰", "UA": "乌克兰",
    "TR": "土耳其", "MX": "墨西哥", "ID": "印尼", "TH": "泰国", "VN": "越南",
}

_CN_REGION = {"CN", "HK", "TW", "MO"}
_US_REGION = {"US", "CA"}

def country_tag(code: str, lang: str = "zh") -> str:
    """Return a colored [Country] text tag — works in all terminals."""
    if not code or len(code) != 2:
        return f"{C.GRAY}[??]{C.RESET}"
    code = code.upper()
    if code in _CN_REGION:
        color = C.RED
    elif code in _US_REGION:
        color = C.CYAN
    else:
        color = C.YELLOW
    label = _CN_NAMES.get(code, code) if lang == "zh" else code
    return f"{color}[{label}]{C.RESET}"

# ── HTTP helpers ───────────────────────────────────────────────────────────────
def http_get(url: str, timeout: int = 8) -> dict | None:
    try:
        req = urlreq.Request(url, headers={"User-Agent": "netcheck/1.0"})
        with urlreq.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode())
    except Exception:
        return None

def http_get_text(url: str, timeout: int = 8) -> str | None:
    try:
        req = urlreq.Request(url, headers={"User-Agent": "netcheck/1.0"})
        with urlreq.urlopen(req, timeout=timeout) as r:
            return r.read().decode().strip()
    except Exception:
        return None

# ── IP geolocation ─────────────────────────────────────────────────────────────
def geoip(ip: str) -> dict:
    # Primary: ipapi.co
    data = http_get(f"https://ipapi.co/{ip}/json/")
    if data and "country_code" in data and not data.get("error"):
        return {
            "ip": ip,
            "country_code": data.get("country_code", ""),
            "country": data.get("country_name", ""),
            "city": data.get("city", ""),
            "org": data.get("org", ""),
            "asn": data.get("asn", ""),
        }
    # Fallback: ip-api.com
    data2 = http_get(f"https://ip-api.com/json/{ip}?fields=status,country,countryCode,city,isp,as")
    if data2 and data2.get("status") == "success":
        return {
            "ip": ip,
            "country_code": data2.get("countryCode", ""),
            "country": data2.get("country", ""),
            "city": data2.get("city", ""),
            "org": data2.get("isp", ""),
            "asn": data2.get("as", ""),
        }
    return {"ip": ip, "country_code": "", "country": "Unknown", "city": "", "org": "", "asn": ""}

def format_ip_block(info: dict, label: str, lang: str) -> str:
    tag = country_tag(info.get("country_code", ""), lang)
    ip = info.get("ip", "?")
    city = info.get("city", "")
    country = info.get("country", "")
    location = f"{country} {city}".strip()
    org = info.get("org", "")
    asn = info.get("asn", "")

    lines = [f"\n  [{label}]"]
    if lang == "zh":
        lines.append(f"  IP:    {tag} {C.BOLD}{ip}{C.RESET}")
        if location:
            lines.append(f"  位置:  {location}")
        if org:
            lines.append(f"  运营商: {org}")
        if asn:
            lines.append(f"  ASN:   {asn}")
    else:
        lines.append(f"  IP:       {tag} {C.BOLD}{ip}{C.RESET}")
        if location:
            lines.append(f"  Location: {location}")
        if org:
            lines.append(f"  ISP:      {org}")
        if asn:
            lines.append(f"  ASN:      {asn}")
    return "\n".join(lines)

# ══════════════════════════════════════════════════════════════════════════════
# CHECK 1: My IP
# ══════════════════════════════════════════════════════════════════════════════
def check_my_ip(lang: str) -> str | None:
    print(hdr("本机出口 IP" if lang == "zh" else "My Outbound IP"))

    ip = None
    for url in ["https://api.ipify.org", "https://ipv4.icanhazip.com", "https://api4.my-ip.io/ip"]:
        ip = http_get_text(url)
        if ip and "." in ip:
            break

    if not ip:
        print(err("无法获取 IP" if lang == "zh" else "Failed to get IP"))
        return None

    info = geoip(ip)
    label = "当前出口" if lang == "zh" else "Outbound IP"
    print(format_ip_block(info, label, lang))
    return ip

# ══════════════════════════════════════════════════════════════════════════════
# CHECK 2: Connectivity
# ══════════════════════════════════════════════════════════════════════════════
def check_connectivity(lang: str):
    print(hdr("连通性检测" if lang == "zh" else "Connectivity Check"))

    targets = [
        ("claude.ai",     "https://claude.ai"),
        ("anthropic.com", "https://www.anthropic.com"),
        ("google.com",    "https://www.google.com"),
        ("github.com",    "https://github.com"),
    ]

    for name, url in targets:
        t0 = time.time()
        try:
            req = urlreq.Request(url, headers={"User-Agent": "netcheck/1.0"})
            with urlreq.urlopen(req, timeout=8) as r:
                _ = r.read(128)
            ms = int((time.time() - t0) * 1000)
            # claude.ai returns 403 from non-browser but it's reachable
            color = C.GREEN if ms < 2000 else C.YELLOW
            print(f"  {color}+ {name:<20}{C.RESET}  {C.GRAY}{ms}ms{C.RESET}")
        except urllib.error.HTTPError as e:
            ms = int((time.time() - t0) * 1000)
            # HTTP errors (403, 301…) still mean network is reachable
            print(f"  {C.YELLOW}~ {name:<20}{C.RESET}  {C.GRAY}HTTP {e.code}  {ms}ms{C.RESET}")
        except Exception as e:
            print(f"  {err(f'{name:<20}')}  {C.GRAY}{str(e)[:45]}{C.RESET}")

# ══════════════════════════════════════════════════════════════════════════════
# CHECK 3: DNS Leak
# ══════════════════════════════════════════════════════════════════════════════
def _dns_via_bashws() -> list[str]:
    """bash.ws DNS leak test — works when system DNS is a real resolver."""
    test_id = random.randint(1000000, 9999999)
    for i in range(10):
        try:
            socket.getaddrinfo(f"{i}.{test_id}.bash.ws", None)
        except Exception:
            pass
        time.sleep(0.2)
    time.sleep(1)
    result = http_get(f"https://bash.ws/dnsleak/test/{test_id}?json")
    if not result or isinstance(result, dict):
        return []
    return [r.get("ip") for r in result if isinstance(r, dict) and r.get("ip") and r.get("type") == "dns"]

def _dns_from_resolv_conf() -> list[str]:
    resolvers = []
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                line = line.strip()
                if line.startswith("nameserver"):
                    parts = line.split()
                    if len(parts) >= 2:
                        resolvers.append(parts[1])
    except Exception:
        pass
    return resolvers

_CHINA_PREFIXES = [
    "223.5.", "223.6.", "119.29.", "182.254.", "180.76.", "114.114.",
    "223.111.", "223.112.", "221.179.", "124.207.", "211.136.", "211.137.",
    "47.103.", "47.104.", "36.151.", "36.152.",
]

def _is_china(ip: str) -> bool:
    return any(ip.startswith(p) for p in _CHINA_PREFIXES)

_FAKE_IP_PREFIXES = ["198.18.", "198.19.", "28.0.0.", "172.29.", "172.19."]

def _is_fake_ip(ip: str) -> bool:
    return any(ip.startswith(p) for p in _FAKE_IP_PREFIXES)

def check_dns_leak(lang: str):
    print(hdr("DNS 泄露检测" if lang == "zh" else "DNS Leak Detection"))
    msg = "正在查询 DNS 解析器，请稍候..." if lang == "zh" else "Querying DNS resolvers, please wait..."
    print(f"  {C.GRAY}{msg}{C.RESET}")

    resolvers = _dns_via_bashws()
    source = "bash.ws"

    if not resolvers:
        # Check if local resolvers are fake-ip (proxy DNS hijack)
        local = _dns_from_resolv_conf()
        if local and all(_is_fake_ip(ip) for ip in local):
            print()
            if lang == "zh":
                print(ok("DNS 已被代理完全接管（fake-ip 模式）"))
                print(f"  {C.GRAY}本地 DNS: {', '.join(local)}{C.RESET}")
                print(f"  {C.GRAY}外部 DNS 检测服务无法看到你的 resolver，说明 DNS 查询未泄露到代理外。{C.RESET}")
            else:
                print(ok("DNS is fully managed by proxy (fake-ip mode)"))
                print(f"  {C.GRAY}Local DNS: {', '.join(local)}{C.RESET}")
                print(f"  {C.GRAY}External DNS test services cannot see your resolver — DNS is not leaking outside the proxy.{C.RESET}")
            return

        fb = "外部 API 未检测到 resolver，回退到读取本地 /etc/resolv.conf" if lang == "zh" else "External API found no resolvers, falling back to /etc/resolv.conf"
        print(f"  {C.GRAY}{fb}{C.RESET}")
        resolvers = local
        source = "/etc/resolv.conf"

    if not resolvers:
        print(warn("无法获取 DNS 解析器信息" if lang == "zh" else "Could not detect DNS resolvers"))
        return

    # Parallel geoip lookup
    def fetch(idx_ip):
        idx, ip = idx_ip
        return idx, ip, geoip(ip)

    raw = []
    with ThreadPoolExecutor(max_workers=5) as ex:
        futs = [ex.submit(fetch, (i+1, ip)) for i, ip in enumerate(resolvers)]
        for f in as_completed(futs):
            raw.append(f.result())
    results = sorted(raw, key=lambda x: x[0])

    src_label = f"  {C.GRAY}数据来源: {source}{C.RESET}" if lang == "zh" else f"  {C.GRAY}Source: {source}{C.RESET}"
    print(f"\n{src_label}")
    print()
    if lang == "zh":
        print(f"  {'#':<4} {'解析器 IP':<18} {'归属地':<20} {'服务商':<26} 状态")
        print(f"  {'─'*4} {'─'*18} {'─'*20} {'─'*26} {'─'*6}")
    else:
        print(f"  {'#':<4} {'Resolver IP':<18} {'Location':<20} {'Provider':<26} Status")
        print(f"  {'─'*4} {'─'*18} {'─'*20} {'─'*26} {'─'*6}")

    leaked = []
    for idx, ip, info in results:
        tag = country_tag(info.get("country_code", ""), lang)
        city = info.get("city", "")
        country = info.get("country", "")
        location = f"{country} {city}".strip()[:18]
        org = info.get("org", "")[:25]
        is_leak = _is_china(ip)
        if is_leak:
            leaked.append(ip)
            status = f"{C.RED}泄露{C.RESET}" if lang == "zh" else f"{C.RED}LEAK{C.RESET}"
        else:
            status = f"{C.GREEN}正常{C.RESET}" if lang == "zh" else f"{C.GREEN}OK{C.RESET}"
        # tag is ~15 chars with ANSI, pad location separately
        print(f"  {idx:<4} {ip:<18} {tag} {location:<18} {org:<26} {status}")

    print()
    if leaked:
        msg = f"检测到 DNS 泄露！中国大陆 DNS: {', '.join(leaked)}" if lang == "zh" else f"DNS leak detected! Mainland China DNS: {', '.join(leaked)}"
        print(warn(msg))
    else:
        print(ok("未检测到 DNS 泄露" if lang == "zh" else "No DNS leak detected"))

# ══════════════════════════════════════════════════════════════════════════════
# CHECK 4: UDP / STUN leak
# ══════════════════════════════════════════════════════════════════════════════
STUN_SERVERS = [
    ("stun.l.google.com",        19302),
    ("stun1.l.google.com",       19302),
    ("stun.cloudflare.com",      3478),
    ("stun.nextcloud.com",       443),
    ("stun.voip.blackberry.com", 3478),
    ("stun.sipgate.net",         3478),
]

def stun_probe(host: str, port: int, timeout: float = 4.0) -> str | None:
    """RFC 5389 Binding Request → returns external IPv4 or None."""
    MAGIC = 0x2112A442
    tid = random.randbytes(12)
    msg = struct.pack(">HHI", 0x0001, 0, MAGIC) + tid
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(msg, (host, port))
        data, _ = s.recvfrom(1024)
        s.close()
    except Exception:
        return None

    if len(data) < 20 or struct.unpack(">H", data[0:2])[0] != 0x0101:
        return None

    offset = 20
    while offset + 4 <= len(data):
        atype, alen = struct.unpack(">HH", data[offset:offset+4])
        val = data[offset+4:offset+4+alen]
        if atype == 0x0001 and len(val) >= 8 and val[1] == 0x01:
            return socket.inet_ntoa(val[4:8])
        if atype == 0x0020 and len(val) >= 8 and val[1] == 0x01:
            xip = struct.unpack(">I", val[4:8])[0] ^ MAGIC
            return socket.inet_ntoa(struct.pack(">I", xip))
        offset += 4 + alen + (4 - alen % 4) % 4
    return None

def check_udp_leak(lang: str, tcp_ip: str | None = None):
    print(hdr("UDP / STUN 泄露检测" if lang == "zh" else "UDP / STUN Leak Detection"))
    msg = "向多个 STUN 服务器发送 UDP 探测包..." if lang == "zh" else "Sending UDP probes to multiple STUN servers..."
    print(f"  {C.GRAY}{msg}{C.RESET}\n")

    discovered: dict[str, list[str]] = {}

    def probe(srv):
        host, port = srv
        return host, port, stun_probe(host, port)

    rows = []
    with ThreadPoolExecutor(max_workers=6) as ex:
        for f in as_completed(ex.submit(probe, srv) for srv in STUN_SERVERS):
            host, port, ip = f.result()
            rows.append((host, port, ip))

    # Sort for stable display
    rows.sort(key=lambda x: x[0])
    for host, port, ip in rows:
        label = f"{host}:{port}"
        if ip:
            discovered.setdefault(ip, []).append(label)
            print(f"  {C.GREEN}+{C.RESET} {label:<42}  {C.BOLD}{ip}{C.RESET}")
        else:
            nr = "无响应" if lang == "zh" else "no response"
            print(f"  {C.GRAY}-{C.RESET} {label:<42}  {C.GRAY}{nr}{C.RESET}")

    print()
    if not discovered:
        print(warn("所有 STUN 无响应，UDP 可能被完全屏蔽" if lang == "zh"
                   else "All STUN servers unreachable — UDP may be fully blocked"))
        return

    print(f"  {'STUN 发现的外网 IP：' if lang == 'zh' else 'IPs seen by STUN:'}")
    for ip, servers in discovered.items():
        info = geoip(ip)
        tag = country_tag(info.get("country_code", ""), lang)
        location = f"{info.get('country', '')} {info.get('city', '')}".strip()
        org = info.get("org", "")
        print(f"\n    {tag} {C.BOLD}{ip}{C.RESET}  {location}")
        print(f"    {C.GRAY}{org}{C.RESET}")
        srv_label = "来源:" if lang == "zh" else "From:"
        print(f"    {srv_label} {', '.join(servers)}")

    print()
    if tcp_ip:
        if len(discovered) == 1:
            stun_ip = list(discovered.keys())[0]
            if stun_ip == tcp_ip:
                print(ok("UDP 走代理通道，与 TCP 出口一致，无泄露" if lang == "zh"
                         else "UDP matches TCP exit — no leak"))
            else:
                print(warn("UDP 出口与 TCP 不同，存在 UDP 泄露！" if lang == "zh"
                           else "UDP exit differs from TCP — possible UDP leak!"))
                tcp_lbl = "TCP 出口" if lang == "zh" else "TCP exit"
                udp_lbl = "UDP 出口" if lang == "zh" else "UDP exit"
                print(f"  {tcp_lbl}: {tcp_ip}")
                print(f"  {udp_lbl}: {stun_ip}")
        else:
            print(warn("检测到多个不同 UDP 出口，可能存在分流或泄露" if lang == "zh"
                       else "Multiple different UDP IPs — possible split routing or leak"))

# ══════════════════════════════════════════════════════════════════════════════
# UI
# ══════════════════════════════════════════════════════════════════════════════
def choose_language() -> str:
    print(f"\n{C.BOLD}Language / 语言{C.RESET}")
    print("  1. Chinese / 中文")
    print("  2. English")
    choice = input("\n  Select [1/2, default=1]: ").strip()
    return "en" if choice == "2" else "zh"

def choose_checks(lang: str) -> list[str]:
    if lang == "zh":
        print(f"\n{C.BOLD}选择检测项目（多选，逗号分隔，如 1,3 或 a 全选）:{C.RESET}")
        options = [
            ("ip",   "本机出口 IP 查询"),
            ("conn", "连通性检测（claude.ai / anthropic.com 等）"),
            ("dns",  "DNS 泄露检测"),
            ("udp",  "UDP / STUN 泄露检测"),
        ]
        all_label = "全部"
    else:
        print(f"\n{C.BOLD}Select checks (comma-separated, e.g. 1,3 or a for all):{C.RESET}")
        options = [
            ("ip",   "Outbound IP lookup"),
            ("conn", "Connectivity check (claude.ai / anthropic.com etc.)"),
            ("dns",  "DNS leak detection"),
            ("udp",  "UDP / STUN leak detection"),
        ]
        all_label = "All"

    for i, (_, label) in enumerate(options, 1):
        print(f"  {i}. {label}")
    print(f"  a. {all_label}")

    prompt = "\n  输入 [default=a]: " if lang == "zh" else "\n  Enter [default=a]: "
    raw = input(prompt).strip().lower()
    if not raw or raw == "a":
        return [k for k, _ in options]

    selected = []
    for part in raw.split(","):
        try:
            idx = int(part.strip()) - 1
            if 0 <= idx < len(options):
                selected.append(options[idx][0])
        except ValueError:
            pass
    return selected or [k for k, _ in options]

# ══════════════════════════════════════════════════════════════════════════════
# Main
# ══════════════════════════════════════════════════════════════════════════════
BANNER = r"""
  ███╗   ██╗███████╗████████╗ ██████╗██╗  ██╗███████╗ ██████╗██╗  ██╗
  ████╗  ██║██╔════╝╚══██╔══╝██╔════╝██║  ██║██╔════╝██╔════╝██║ ██╔╝
  ██╔██╗ ██║█████╗     ██║   ██║     ███████║█████╗  ██║     █████╔╝
  ██║╚██╗██║██╔══╝     ██║   ██║     ██╔══██║██╔══╝  ██║     ██╔═██╗
  ██║ ╚████║███████╗   ██║   ╚██████╗██║  ██║███████╗╚██████╗██║  ██╗
  ╚═╝  ╚═══╝╚══════╝   ╚═╝    ╚═════╝╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝
"""

def main():
    print(f"{C.BOLD}{C.CYAN}{BANNER}{C.RESET}", end="")
    print(f"{C.CYAN}  {'─'*68}")
    print("  Network Leak Detection Tool  ·  网络泄露检测工具")
    print(f"  {'─'*68}{C.RESET}\n")

    lang = choose_language()
    checks = choose_checks(lang)

    tcp_ip = None

    if "ip" in checks:
        tcp_ip = check_my_ip(lang)
    if "conn" in checks:
        check_connectivity(lang)
    if "dns" in checks:
        check_dns_leak(lang)
    if "udp" in checks:
        check_udp_leak(lang, tcp_ip)

    print(f"\n{C.GRAY}{'─'*52}")
    print(f"{'检测完成' if lang == 'zh' else 'Done'}{C.RESET}\n")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n  Cancelled.")
        sys.exit(0)
