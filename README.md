# CampusKeeper

Windows 校园网有线 / WiFi 智能保活、反规律多账号轮替与隐私保护客户端（PySide6 + Windows 原生网络 API + Selenium Edge）。

## 核心特性

- **稳定保活 & 永不放弃自动重连**
  - 基于 Windows 原生 `iphlpapi.dll`（`GetAdaptersAddresses` / `GetIfEntry2`）毫秒级监测物理网卡状态，零 PowerShell 子进程开销。
  - 外网探测通过 `IP_UNICAST_IF` 强制绑定物理网卡出站并绕过 TUN/VPN Fake-IP（`198.18.0.0/15`）干扰；门户已认证时具备二次防抖确认，避免瞬时网络抖动误踢在线会话。
  - 掉网后自动按策略遍历本机账号池重试，账号临时并发满或波动仅降权冷却、永不永久放弃，采用温和封顶退避持续自愈。
  - 原生调用 Windows `wlanapi.dll` 管理 WiFi 目标网络与自动重连。

- **反规律多账号轮替策略**
  - **每日固定时间** / **每日随机时间窗口（推荐）** / **按在线时长随机抖动** 三种轮替模式。
  - **顺序轮替** / **随机洗牌轮替** / **最少使用优先（LRU）** 三种选号策略，打破固定时间和顺序指纹。
  - **智能空闲切换**：到达轮替窗口时自动监测维护网卡实时吞吐量，避免下载或会议期间暴力断网。
  - 账号凭据全程使用 **Windows DPAPI** 当前用户加密存储，不落明文。

- **局域网多机主备协作 & 仅隐私守护模式（共享 WiFi 路由器专属）**
  - **防抢号自动主备选举**：同一 WiFi 路由器下的多台 CampusKeeper 客户端通过局域网 UDP 心跳自动互认，永远仅由 **1 台主维护节点** 负责登录与轮替，其余有号池节点自动进入 **热备待命**，绝不互相踢号；主节点关机或断网超时后，热备节点自动无缝接管（可选配 HMAC-SHA256 宿舍协作口令）。
  - **仅隐私守护模式**：没有账号池的室友也可安装，切换到「仅隐私守护模式」后**绝不碰校园网认证与轮替**，可一键开启本机 DoH 加密 DNS 并查看同 WiFi 在线维护节点状态。

- **隐私保护与一键体检（Windows 10 / 11 全系统同等体验）**
  - **加密 DNS（DoH）检测与一键配置**：自动检测是否处于校园内网明文 DNS，支持一键开启全系统 DoH 加密（阿里 DoH / 腾讯 DNSPod DoH / Cloudflare DoH）或一键恢复 DHCP 自动 DNS。
    - **Windows 11**：直接配置系统原生 DoH（强制自动升级、禁止回退 UDP）；
    - **Windows 10**：自动启用客户端内置的 **RFC 8484 全系统 DoH 加密引擎（`127.0.0.53:53`）**，支持 UDP/TCP、Keep-Alive 连接池、高速 TTL 缓存与公共备用 DNS 防断网兜底，无需管理员常驻权限即可实现浏览器、微信及全系统软件的域名全程 HTTPS 加密！
  - **登录代理严格白名单隔离**：浏览器登录仅放行认证门户地址，自动拦截 Edge 后台遥测与非门户 HTTPS 连接，使用 `--inprivate` + 用完即毁临时配置目录。
  - **自适应探活抖动** & **隐私日志模式** & **一键清理本地痕迹**。

- **内置 GitHub 一键更新**
  - 在「设置 → 软件版本」中随时点击 **「检查更新」** 和 **「一键更新」**，自动校验 `SHA256SUMS.txt` 并原地备份升级，**完整保留本地加密账号池、设置与驱动**。

## 下载与安装

前往 [GitHub Releases](https://github.com/AronKenway/CampusKeeper/releases) 下载最新版本：

1. **新用户推荐**：下载 **`CampusKeeper-Setup-<版本号>.exe`**，双击运行安装向导（免管理员权限，自动创建桌面与开始菜单快捷方式）。
2. **老用户升级**：直接打开客户端，在 **「设置 → 软件版本」** 中点击 **「检查更新」→「一键更新」**；或下载 `CampusKeeper_Upgrade_<版本号>.zip` 解压后运行 `Upgrade.bat`。

> 前置要求：Windows 10 / 11（64 位），已安装 Microsoft Edge（客户端会在 Edge 升级后自动匹配并更新 `msedgedriver.exe`）。

## 隐私保护技术边界说明

- **账号轮替**可打散“实名账号 ↔ 上网时段”的单一关联；
- **DoH 加密 DNS** 可防止校园网内网 DNS 服务器明文记录域名解析；
- 若网络网关部署了针对 HTTPS 握手的 TLS SNI 深度包检测，请同时配合浏览器 ECH（Encrypted Client Hello）或合规加密隧道使用。

## 本地开发与构建

```powershell
# 运行单元测试
python -m unittest discover -s tests -p "test_*.py" -v

# 本地源码启动
python campus_keeper_app.py

# 一键构建便携包、原地升级包、Windows 安装程序 (.exe) 及 SHA256SUMS.txt
powershell -ExecutionPolicy Bypass -File .\build_release.ps1
```

## License

[MIT](LICENSE)
