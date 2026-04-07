# NetCheck

**Network Leak Detection Tool · 网络泄露检测工具**

NetCheck is a lightweight Python command-line tool for checking whether your network traffic is leaking outside your expected proxy/tunnel path.

NetCheck 是一个轻量级 Python 命令行工具，用于检测你的网络流量是否绕过了预期的代理 / 隧道路径并发生泄露。

It currently supports:

- Outbound IP lookup / 本机出口 IP 查询
- Connectivity checks / 常见站点连通性检测
- DNS leak detection / DNS 泄露检测
- UDP / STUN leak detection / UDP / STUN 泄露检测

---

## Features / 功能特性

### English

- **Interactive bilingual UI**: choose Chinese or English at startup
- **Outbound IP detection**: identify your current public IPv4 address and geolocation
- **Connectivity test**: check whether common sites such as `claude.ai`, `anthropic.com`, `google.com`, and `github.com` are reachable
- **DNS leak detection**:
  - Uses `bash.ws` DNS leak test when available
  - Falls back to local `/etc/resolv.conf` parsing
  - Detects fake-IP proxy DNS takeover scenarios
- **UDP / STUN leak detection**:
  - Sends STUN binding requests to multiple servers
  - Compares UDP-discovered IP with your TCP outbound IP
  - Helps identify UDP split routing or leaks
- **Readable terminal output** with colored status indicators

### 中文

- **中英文双语交互界面**：启动时可选择中文或英文
- **出口 IP 检测**：获取当前公网 IPv4 地址及地理信息
- **连通性检测**：测试 `claude.ai`、`anthropic.com`、`google.com`、`github.com` 等常见站点是否可达
- **DNS 泄露检测**：
  - 优先使用 `bash.ws` 进行 DNS leak 测试
  - 若失败则回退到读取本地 `/etc/resolv.conf`
  - 可识别代理 fake-ip 模式下的 DNS 接管情况
- **UDP / STUN 泄露检测**：
  - 向多个 STUN 服务器发送绑定请求
  - 比较 UDP 出口 IP 与 TCP 出口 IP 是否一致
  - 帮助识别 UDP 分流或泄露
- **终端彩色输出**，结果更直观

---

## Requirements / 运行要求

### English

- Python **3.10+** recommended
- Standard library only, no third-party dependencies required

### 中文

- 推荐使用 Python **3.10+**
- 仅依赖 Python 标准库，无需安装第三方包

---

## Installation / 安装方式

### English

Clone the repository or save the script locally:

```bash
python <(curl -fsSL https://raw.githubusercontent.com/GiggleWang/net-check/refs/heads/main/netcheck.py)
```

Or simply download `netcheck.py` and run it directly.

### 中文

克隆仓库或直接保存脚本文件：

```bash
python <(curl -fsSL https://raw.githubusercontent.com/GiggleWang/net-check/refs/heads/main/netcheck.py)
```

也可以直接下载 `netcheck.py` 后运行。

---

## Usage / 使用方法

### English

Run:

```bash
python3 netcheck.py
```

Or:

```bash
./netcheck.py
```

Then follow the interactive prompts:

1. Select language
2. Choose one or more checks
3. View results in the terminal

### 中文

运行：

```bash
python3 netcheck.py
```

或者：

```bash
./netcheck.py
```

随后根据交互提示：

1. 选择语言
2. 选择要执行的检测项
3. 在终端中查看结果

---

## Available Checks / 检测项说明

### 1. Outbound IP Lookup / 本机出口 IP 查询

**English**  
Fetches your current public IPv4 address using multiple fallback services, then queries geolocation and ASN/provider information.

**中文**  
通过多个公网 IP 服务获取当前出口 IPv4 地址，并查询地理位置、运营商及 ASN 信息。

---

### 2. Connectivity Check / 连通性检测

**English**  
Attempts HTTPS access to several commonly used sites and reports latency or HTTP-level reachability.

Note: Some websites may return HTTP errors such as `403`, but that still indicates that the network path is reachable.

**中文**  
对多个常用站点发起 HTTPS 请求，并显示时延或 HTTP 级别可达性。

注意：部分站点可能返回 `403` 等 HTTP 错误，但这通常仍说明网络路径是通的。

---

### 3. DNS Leak Detection / DNS 泄露检测

**English**  
Detects which DNS resolvers are actually handling your queries.

Logic:

- First tries `bash.ws` DNS leak test
- If unavailable, falls back to local resolver parsing from `/etc/resolv.conf`
- If the local DNS is in fake-IP ranges, it recognizes that DNS may be fully handled by the proxy

It flags possible DNS leaks when resolvers appear to be in Mainland China IP ranges.

**中文**  
检测实际为你执行 DNS 解析的解析器地址。

逻辑如下：

- 优先尝试 `bash.ws` DNS leak 测试
- 若不可用，则回退到读取 `/etc/resolv.conf`
- 若本地 DNS 为 fake-ip 网段，则识别为 DNS 已被代理完全接管

当解析器命中中国大陆常见 DNS 前缀时，会提示可能存在 DNS 泄露。

---

### 4. UDP / STUN Leak Detection / UDP / STUN 泄露检测

**English**  
Sends STUN binding requests to multiple public STUN servers to discover the external IP seen over UDP.

If a TCP outbound IP is already known, the tool compares:

- **TCP outbound IP**
- **UDP external IP discovered by STUN**

If they differ, UDP traffic may be bypassing your proxy/tunnel.

**中文**  
向多个公共 STUN 服务器发送绑定请求，以发现 UDP 流量在外部看到的公网 IP。

如果已经获取到 TCP 出口 IP，工具会比较：

- **TCP 出口 IP**
- **STUN 发现的 UDP 外网 IP**

若两者不一致，则说明 UDP 流量可能绕过代理 / 隧道。

---

## Example / 使用示例

### English

```bash
$ python3 netcheck.py
Language / 语言
  1. Chinese / 中文
  2. English

  Select [1/2, default=1]: 2
```

### 中文

```bash
$ python3 netcheck.py
Language / 语言
  1. Chinese / 中文
  2. English

  Select [1/2, default=1]: 1
```

---

## How to Interpret Results / 如何理解检测结果

### English

- **No DNS leak detected**  
  Your DNS requests appear to be handled as expected.

- **DNS leak detected**  
  Your DNS traffic may be using unintended resolvers instead of those inside your proxy/tunnel.

- **UDP matches TCP exit — no leak**  
  UDP and TCP are exiting through the same path.

- **UDP exit differs from TCP — possible UDP leak**  
  UDP traffic may be bypassing your intended route.

- **Multiple different UDP IPs**  
  May indicate split routing, multiple egress paths, or inconsistent proxy handling.

### 中文

- **未检测到 DNS 泄露**  
  说明 DNS 请求大概率走在预期的代理 / 隧道路径中。

- **检测到 DNS 泄露**  
  说明 DNS 请求可能没有走代理，而是使用了非预期解析器。

- **UDP 走代理通道，与 TCP 出口一致，无泄露**  
  说明 UDP 与 TCP 基本走的是同一路径。

- **UDP 出口与 TCP 不同，存在 UDP 泄露**  
  说明 UDP 可能绕过了预期代理路径。

- **检测到多个不同 UDP 出口**  
  可能表示分流、多出口，或代理配置不一致。

---

## Limitations / 限制说明

### English

- This tool focuses on **practical leak detection**, not full network forensics
- DNS leak judgment is currently based partly on predefined IP prefixes
- Geolocation accuracy depends on third-party IP geolocation services
- STUN-based UDP detection depends on public STUN server availability
- Some environments may block UDP entirely, which can prevent STUN results

### 中文

- 本工具主要面向**实用型泄露检测**，不是完整的网络取证工具
- DNS 泄露判断目前部分依赖预设 IP 前缀
- 地理位置信息依赖第三方 IP 查询服务，可能存在误差
- UDP 检测依赖公共 STUN 服务器可用性
- 某些网络环境会完全屏蔽 UDP，导致无法获得 STUN 结果

---

## Exit Codes / 退出行为

### English

- Normal completion: exits normally
- `Ctrl+C`: exits gracefully with `Cancelled.`

### 中文

- 正常完成：正常退出
- `Ctrl+C`：优雅退出并显示 `Cancelled.`

---

## Privacy / 隐私说明

### English

This tool sends requests to public network services for IP, DNS leak, geolocation, and STUN checks, including but not limited to:

- IP echo services
- IP geolocation APIs
- `bash.ws`
- Public STUN servers

Do not use it if you are not comfortable sending diagnostic traffic to these external services.

### 中文

本工具会向公开网络服务发送请求，用于完成 IP、DNS 泄露、地理定位和 STUN 检测，包括但不限于：

- 公网 IP 回显服务
- IP 地理位置 API
- `bash.ws`
- 公共 STUN 服务器

如果你不希望向这些外部服务发送诊断流量，请勿使用本工具。

---

## Future Improvements / 后续可改进方向

### English

- Add IPv6 detection
- Add non-interactive CLI arguments
- Export results as JSON
- Improve DNS leak classification using ASN or GeoIP rules
- Add more target sites and custom check lists

### 中文

- 增加 IPv6 检测
- 增加非交互式命令行参数
- 支持 JSON 输出
- 使用 ASN / GeoIP 规则改进 DNS 泄露判断
- 支持更多站点与自定义检测列表

---

## Disclaimer / 免责声明

### English

This tool is provided **as is**, without any warranty of any kind, express or implied.  
The results are intended for **informational and diagnostic purposes only** and should not be considered authoritative proof of network security, privacy protection, or absence of leaks.

Network behavior may vary depending on your operating system, proxy configuration, DNS settings, firewall rules, ISP routing, and the availability or behavior of third-party services used by this tool. Because of this, detection results may be incomplete, inaccurate, or affected by external factors beyond the tool itself.

By using this tool, you understand and agree that:

- the author is **not responsible** for any direct or indirect loss, damage, or consequences arising from its use;
- the tool may send requests to third-party public services as part of its detection process;
- you are solely responsible for evaluating the results and deciding how to act on them.

If you require security assurance for production, enterprise, compliance, or high-risk environments, use this tool only as a supplementary diagnostic utility and combine it with professional auditing, monitoring, and security testing methods.

Please comply with all applicable local laws and regulations when using this tool.

### 中文

本工具按“**现状**”提供，不附带任何形式的明示或默示担保。  
检测结果仅供**信息参考与诊断辅助**，不应被视为对网络安全性、隐私保护能力或“无泄露状态”的权威证明。

实际网络行为可能受到操作系统、代理配置、DNS 设置、防火墙规则、运营商路由，以及本工具依赖的第三方服务可用性与返回结果的影响。因此，检测结果可能存在不完整、不准确，或受到外部因素干扰的情况。

使用本工具即表示你理解并同意：

- 作者**不对**因使用本工具而导致的任何直接或间接损失、风险或后果承担责任；
- 本工具在检测过程中可能会向第三方公共服务发送网络请求；
- 你需要自行判断检测结果，并自行决定是否基于结果采取进一步操作。

如果你的场景涉及生产环境、企业安全、合规审计或高风险用途，请仅将本工具作为辅助诊断工具使用，并结合专业审计、监控与安全测试手段进行综合判断。

使用本工具时，请遵守你所在地区的相关法律法规。
