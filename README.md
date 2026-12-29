<div align="center">
  <img src="static/favicon.svg" width="88" height="88" alt="CloudChat logo">
  <h1>CloudChat</h1>
  <p><strong>轻量、实时、零第三方运行时依赖的在线聊天室。</strong></p>
  <p>一个 Python 文件作为后端 · SQLite 持久化 · 原生 WebSocket · 精致响应式界面 · 完整管理员面板</p>

  [![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
  [![Dependencies](https://img.shields.io/badge/runtime%20dependencies-0-22c55e)](#为什么选择-cloudchat)
  [![License](https://img.shields.io/badge/license-MIT-6366f1)](LICENSE)
  [![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS-0ea5e9)](#快速开始)

  [简体中文](README.md) · [English](README.en.md)
</div>

---

## 目录

- [为什么选择 CloudChat](#为什么选择-cloudchat)
- [功能亮点](#功能亮点)
- [界面预览](#界面预览)
- [架构](#架构)
- [快速开始](#快速开始)
- [生产部署](#生产部署)
- [配置说明](#配置说明)
- [头像系统](#头像系统)
- [管理员面板](#管理员面板)
- [安全设计](#安全设计)
- [HTTP API 概览](#http-api-概览)
- [测试](#测试)
- [项目结构](#项目结构)
- [贡献与路线图](#贡献与路线图)
- [许可证](#许可证)

## 为什么选择 CloudChat

大多数自托管聊天软件需要 Node.js、MongoDB、PostgreSQL、Redis、容器编排或庞大的构建工具链。CloudChat 选择另一条路径：

- **零第三方运行时依赖**：只需 Python 3.11+ 标准库与一个现代浏览器。
- **单文件后端**：HTTP、WebSocket、鉴权、限流、头像、管理接口全部在 `server.py`。
- **资源占用低**：实测空闲时进程内存约 20–35 MiB，CPU 接近 0，适合 1–2 核小内存 VPS。
- **开箱即用**：内置 TLS、SQLite WAL、自动迁移、系统自我保护和响应式 Web 客户端，不需要单独的 Nginx 或前端构建步骤。
- **适合阅读与二次开发**：没有隐藏框架魔法，一份 CSS、一份 JS、一份 Python 后端即可掌握整个项目。

## 功能亮点

| 模块 | 能力 |
| --- | --- |
| 实时聊天 | WebSocket 消息推送、在线成员、输入中提示、消息回显、断线重连自动补齐 |
| 多房间 | 默认公共房间，所有登录用户可创建新房间，历史消息分页加载 |
| 账号体系 | 注册、登录、退出、7 天会话、HttpOnly + Secure + SameSite Cookie、频率限制 |
| 个人头像 | 12 款彩色 Emoji 预设、本地上传自动裁剪压缩、恢复默认、实时同步 |
| 消息管理 | 作者可删除自己的消息；管理员可审查并删除任意消息，操作实时广播 |
| 用户管理 | 搜索、设为/取消管理员、停用/启用、重置密码、永久删除、自我保护 |
| 房间管理 | 查看创建者与消息数、编辑名称简介、删除房间并级联清理消息 |
| 系统设置 | 管理面板一键开放/关闭自助注册，立即生效，无需重启 |
| 审计日志 | 记录关键管理操作，不包含密码或会话令牌 |
| 部署 | systemd 沙箱、仅授予绑定低端口能力、acme.sh 自动续期、SQLite 在线备份 |
| 界面 | 桌面三栏 / 平板侧栏 / 手机抽屉、无障碍标签、减少动态效果偏好、零外部 CDN |

## 界面预览

### 桌面聊天与个性化头像

![CloudChat desktop chat with preset avatar](docs/screenshots/chat-preset-avatar.png)

### 头像编辑器

![CloudChat avatar picker](docs/screenshots/avatar-picker.png)

### 管理员面板

| 运行概览 | 用户管理 |
| --- | --- |
| ![Admin overview](docs/screenshots/admin-overview.png) | ![Admin users](docs/screenshots/admin-users.png) |

| 房间管理 | 内容审查 |
| --- | --- |
| ![Admin rooms](docs/screenshots/admin-rooms.png) | ![Admin moderation](docs/screenshots/admin-messages.png) |

### 手机端

<img src="docs/screenshots/admin-mobile.png" width="300" alt="CloudChat administrator console on mobile">

> 仓库截图均来自独立测试环境与合成测试账号，不包含真实用户数据或凭据。

## 架构

```text
                     ┌─────────────────────────────────────────────┐
  Browser ── HTTPS ─▶│ Python asyncio HTTP + WebSocket (server.py) │
     │               │  ├─ static/ 原生 HTML / CSS / JS            │
     └── WSS ───────▶│  ├─ PBKDF2-HMAC-SHA256 + 随机会话令牌        │
                     │  ├─ 头像预设与 256×256 图片上传              │
                     │  ├─ 管理员 API + 角色校验 + 审计日志         │
                     │  └─ TLS 1.2+ / ACME HTTP-01 挑战文件         │
                     └──────────────────┬──────────────────────────┘
                                        │ sqlite3（WAL）
                                        ▼
                              data/chat.db + 备份文件
```

- **传输**：同一个 asyncio 进程监听 HTTP 与 HTTPS。生产模式 HTTP 仅处理 ACME 与 HTTPS 跳转。
- **存储**：SQLite 单文件，启用外键、WAL、`busy_timeout`；启动时执行幂等增量迁移。
- **身份**：密码以随机盐 + PBKDF2-HMAC-SHA256（310,000 次迭代）哈希；浏览器只保存随机会话 Cookie，数据库只保存令牌 SHA-256。
- **实时事件**：REST 负责写入与历史读取，写入成功后通过 WebSocket 广播 `message`、`presence`、`typing`、`room_*`、`user_*` 等事件。

## 快速开始

### 环境要求

- Python **3.11 或更高版本**（仅标准库）。
- 一个现代浏览器。Node.js 仅用于可选的 JavaScript 语法检查，不是运行依赖。

### 本地运行

```bash
git clone https://github.com/<your-account>/cloudchat.git
cd cloudchat

# 本地示例监听 127.0.0.1:8080，使用 HTTP + 非 Secure Cookie，仅用于本机开发
cp config.local.example.json config.local.json

# 创建一个管理员（密码至少 8 位且同时包含字母和数字）
printf '%s\n' 'Admin#ChangeMe2026' | python3 manage.py \
  --config config.local.json create-user --username admin --password-stdin --admin

# 启动
python3 server.py --config config.local.json --http-only
```

打开 <http://127.0.0.1:8080>。其他访客可在注册页自行创建普通账号，管理员用 `admin` 登录后从左下角进入「管理员面板」。

Windows PowerShell 示例：

```powershell
Copy-Item config.local.example.json config.local.json
'Admin#ChangeMe2026' | python manage.py --config config.local.json create-user --username admin --password-stdin --admin
python server.py --config config.local.json --http-only
```

> `http_only_test: true` 会关闭 HTTPS 跳转和 Secure Cookie，只应绑定 `127.0.0.1` 用于本地开发；生产请使用下方部署指南。

### 常用管理命令

```bash
# 查看用户（不显示密码）
python3 manage.py --config config.local.json list-users

# 重置密码并撤销该用户全部会话
printf '%s\n' 'NewStrongPass#2026' | python3 manage.py \
  --config config.local.json set-password --username alice --password-stdin

# 创建普通用户 / 管理员
printf '%s\n' 'UserPass#2026' | python3 manage.py --config config.local.json create-user --username bob --password-stdin

# 删除用户（级联清理其消息与会话；拒绝删除最后一位管理员）
python3 manage.py --config config.local.json delete-user --username bob
```

## 生产部署

生产部署推荐 Debian 12 / Ubuntu 22.04+，使用 systemd 运行、Let's Encrypt 证书和自动备份。完整分步命令见 [docs/deployment.md](docs/deployment.md)，核心步骤：

1. 为域名添加 **A 记录**指向服务器公网 IP。
2. 创建无登录权限的 `cloudchat` 系统用户和目录。
3. 将项目放到 `/opt/cloudchat`，根据 [config.example.json](config.example.json) 创建 `/opt/cloudchat/config.json`。
4. 安装 [deploy/cloudchat.service](deploy/cloudchat.service) 并启用 systemd 沙箱与 `CAP_NET_BIND_SERVICE`。
5. 使用 acme.sh 的 webroot 模式签发证书，配置自动续期和 [deploy/cloudchat-cert-reload.sh](deploy/cloudchat-cert-reload.sh)。
6. 安装 [deploy/cloudchat-backup.sh](deploy/cloudchat-backup.sh) 与每日备份定时器。

应用内置 TLS，不需要 Nginx/Apache 反向代理；也可以按需放在已有的负载均衡器之后，但请保持 `domain` 与实际访问域名一致。

生产环境职责：

- 保护 SSH、域名注册商与 DNS 账户。
- 保留 `/root/.acme.sh` 账户密钥与证书私钥的权限。
- 定期验证备份可恢复性，而不是仅检查备份文件存在。
- 关注 Python 安全更新与项目发布说明。

## 配置说明

`server.py` 接受 `--config <path>` 指向 JSON 配置文件；未提供的键使用默认值。`manage.py --config` 必须指向同一数据库。

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `domain` | `chat.example.com` | 对外域名；用于 HTTPS 跳转、WebSocket Origin 校验、会话 Cookie 场景 |
| `bind_host` | `0.0.0.0` | 监听地址；本地开发建议 `127.0.0.1` |
| `http_port` | `80` | ACME HTTP-01 与 HTTPS 跳转端口；测试可用高端口 |
| `https_port` | `443` | TLS 端口 |
| `database` | `/opt/cloudchat/data/chat.db` | SQLite 文件路径 |
| `static_dir` | 程序目录下 `static` | 前端静态资源目录 |
| `acme_root` | `/var/www/acme` | ACME webroot；程序从 `.well-known/acme-challenge/` 提供挑战文件 |
| `tls_cert` | `/etc/cloudchat/tls/fullchain.pem` | 完整证书链 |
| `tls_key` | `/etc/cloudchat/tls/privkey.pem` | 私钥；建议 `root:cloudchat` 640 |
| `session_days` | `7` | 登录会话有效天数 |
| `registration_open` | `true` | **仅首次初始化**写入数据库；之后由管理员面板管理 |

> 请勿提交真实 `config.json`、数据库、日志、证书或 `.env` 文件。项目的 [.gitignore](.gitignore) 已默认忽略这些产物。

## 头像系统

- 点击聊天界面左下角自己的头像或用户名即可打开编辑器。
- **预设头像**：`fox`、`panda`、`cat`、`frog`、`penguin`、`unicorn`、`lion`、`koala`、`rabbit`、`tiger`、`owl`、`whale`，每个都有独立渐变背景。
- **上传头像**：接受 PNG / JPG / WebP 原文件（≤ 5 MB）；浏览器用 Canvas 居中裁剪为正方形、缩放为 256×256、压缩成 JPEG，再以 Data URL 上传。服务器再次校验解码后的真实字节数（≤ 256 KB）与文件魔数。
- 拒绝 SVG、MIME 伪造、超限或损坏图片；头像以 BLOB 持久化到 SQLite，随备份一起保存。
- 头像读取接口要求登录，URL 形如 `/api/users/<id>/avatar?v=<version>`；更新后版本号递增，旧缓存自动失效。
- 个人信息更新会通过 WebSocket `user_updated` 广播到聊天消息、历史消息、在线成员、管理面板用户列表以及同一账号的其他标签页。

## 管理员面板

角色为 `admin` 的用户会在侧栏看到专属入口，其他用户即使直接请求 `/api/admin/*` 也只会得到 `403`。

### 运行概览

注册/活跃/停用用户数、实时在线人数、房间数、消息总数、近 24 小时消息、近 7 天注册数；自助注册开关；最近管理操作与快捷入口。

### 用户管理

- 按用户名或 ID 搜索，查看在线状态与消息数量。
- 设为管理员 / 取消管理员；角色立即生效。
- 停用/启用账号：停用会撤销全部会话并即时断开 WebSocket，登录返回 `403`；重新启用后需重新登录。
- 重置密码：随机生成 16 进制强密码或自定义；旧密码立即失效，对方所有会话被撤销。
- 删除用户：级联删除其全部消息和会话；被删消息通过 `user_deleted` 事件从在线客户端移除。
- 自我保护：不能停用、删除、降级自己，也不能通过管理接口重置自己的密码（请使用服务器上的 `manage.py set-password`）；不能删除最后一位管理员。

### 房间管理

查看创建者、创建时间、消息数量；编辑名称与简介；删除房间及其中全部消息。至少保留一个房间；删除当前在线用户正在查看的房间时，客户端自动切换到其他可用房间并提示。

### 内容审查

跨房间按时间倒序浏览、全文关键词搜索（`%`、`_` 作为字面量转义）以及按房间过滤；删除使用与聊天界面相同的消息删除接口，因此权限与实时广播一致。

### 操作日志

记录管理员对用户、房间、消息和站点设置的关键操作。日志只保存操作者、动作、对象 ID、可读描述和时间，**从不保存密码输入**。

## 安全设计

| 风险 | 处理方式 |
| --- | --- |
| 密码泄露 | 随机盐 PBKDF2-HMAC-SHA256，310,000 次迭代；数据库不存明文 |
| 会话窃取 | 32 字节随机令牌，仅存 SHA-256；Cookie `HttpOnly; Secure; SameSite=Lax`；生产强制 HTTPS |
| XSS | 所有用户内容通过 `textContent`/DOM 文本节点渲染；严格 CSP 无 `unsafe-inline`/`unsafe-eval` |
| 点击劫持 | `X-Frame-Options: DENY`、`frame-ancestors 'none'` |
| 跨站 WebSocket | 握手校验会话 Cookie 与 Origin 域名 |
| 恶意图片 | 服务器只接受 PNG/JPEG/WebP 魔数，限制大小并拒绝 SVG/HTML |
| 暴力破解/刷屏 | 登录失败、注册、发言、创建房间的内存滑动窗口限流 |
| 越权 | 每个 `/api/admin/*` 请求实时读取数据库角色并校验；普通用户无法删除他人消息 |
| 服务提权 | systemd 独立用户、仅 `CAP_NET_BIND_SERVICE`、`NoNewPrivileges`、只读系统、`ProtectHome` 等 |
| 传输 | TLS 1.2+，证书和私钥 640/644 权限；HSTS 一年 |
| 断线噪声 | 对端在 TLS/HTTP 中途断开不会产生未处理任务异常；优雅停止先关闭 WebSocket 再等待 |

### 已知边界

- 这是面向小到中型社区的**单进程 SQLite** 应用，不是为多节点水平扩展或万人同时在线设计的分布式系统。
- 没有内置 SMTP，因此不提供邮件验证、邮件找回密码或邮件邀请；管理员可通过面板重置用户密码。
- 没有端到端加密（E2E）；服务器可以读取消息以提供历史、搜索和管理员审查。请勿将其用于需要端到端保密的场景。
- 默认房间与消息对全体登录用户可见，没有私密房间/DM。
- 管理员可以读取用户消息并删除内容，请只将管理员权限授予可信人员。
- 部署者负责操作系统补丁、SSH、DNS、证书账户密钥与备份安全。

发现漏洞请不要公开提交利用细节，按 [SECURITY.md](SECURITY.md) 私下报告。

## HTTP API 概览

所有请求/响应均为 JSON，除头像读取和静态资源。认证使用 Cookie。

| 方法 | 路径 | 权限 | 作用 |
| --- | --- | --- | --- |
| GET | `/api/health` | 公开 | 健康检查与版本 |
| GET | `/api/site` | 公开 | 应用版本与当前注册开关 |
| POST | `/api/register` | 公开 | 注册并建立会话 |
| POST | `/api/login` / `/api/logout` | 公开/会话 | 登录与退出 |
| GET | `/api/me` | 登录 | 当前用户与版本 |
| PUT | `/api/me/avatar` | 登录 | 设置预设/上传图片/恢复默认头像 |
| GET | `/api/users/{id}/avatar` | 登录 | 读取头像字节（ETag） |
| GET/POST | `/api/rooms` | 登录 | 房间列表 / 创建房间 |
| GET/POST | `/api/rooms/{id}/messages` | 登录 | 历史（`before`,`limit`）/ 发送消息 |
| DELETE | `/api/messages/{id}` | 作者或管理员 | 删除消息 |
| GET | `/api/admin/overview` | 管理员 | 概览统计、设置、最近审计 |
| GET | `/api/admin/users` | 管理员 | 用户列表（可 `?q=`） |
| POST | `/api/admin/users/{id}/role` | 管理员 | `{role:"admin"\|"member"}` |
| POST | `/api/admin/users/{id}/status` | 管理员 | `{disabled:true\|false}` |
| POST | `/api/admin/users/{id}/password` | 管理员 | `{password:"..."}` |
| DELETE | `/api/admin/users/{id}` | 管理员 | 删除用户 |
| GET | `/api/admin/rooms` | 管理员 | 房间管理列表 |
| PATCH/DELETE | `/api/admin/rooms/{id}` | 管理员 | 编辑 / 删除房间 |
| GET | `/api/admin/messages` | 管理员 | `?q=&room_id=&limit=` 内容审查 |
| GET | `/api/admin/audit` | 管理员 | 最近操作日志 |
| PUT | `/api/admin/settings` | 管理员 | `{registration_open:true\|false}` |

WebSocket 端点：`/ws`（需登录 Cookie）。客户端可发送 `{"type":"typing","room_id":1}`，其余实时事件由服务器推送。

## 测试

项目自带零第三方依赖的 HTTP + WebSocket 端到端测试，覆盖：

- 认证、会话撤销、退出、输入边界、消息持久化、分页、实时广播、删除权限、管理员审查。
- 头像预设/上传/非法格式/超限/权限、全部管理接口的 403 隔离、角色、停用、密码重置、级联删除、房间编辑、消息搜索、注册开关、审计日志不含密码。

```bash
# 自动为每组测试启动独立服务器和临时 SQLite，不读写本地 data/ 或生产配置
python3 tests/run.py

# 可选：JavaScript 语法检查（需要 Node.js）
node --check static/app.js
```

GitHub Actions 在 Python 3.11 与 3.12 上运行同一测试入口，并检查前端 JS 语法。测试使用合成账号、随机临时数据库与本机端口，测试结束即清理。

## 项目结构

```text
cloudchat/
├── .github/
│   ├── workflows/ci.yml
│   ├── ISSUE_TEMPLATE/
│   └── pull_request_template.md
├── deploy/                     # systemd、备份与证书钩子模板
├── docs/
│   ├── deployment.md           # 生产部署与排障
│   └── screenshots/            # 合成测试环境截图
├── static/
│   ├── index.html              # 单页结构、弹窗与管理面板骨架
│   ├── styles.css              # 设计系统与响应式布局
│   ├── app.js                  # 无框架前端状态、WebSocket、头像与后台
│   └── favicon.svg
├── tests/
│   ├── run.py                  # 隔离运行器
│   ├── test_chat.py            # 核心聊天/认证/WebSocket 验收
│   └── test_upgrade.py         # 头像、权限隔离与管理接口验收
├── server.py                   # HTTP/WebSocket/TLS/SQLite/管理 API 后端
├── manage.py                   # 创建用户、重置密码、删除用户 CLI
├── config.example.json         # 生产配置样例
├── config.local.example.json   # 本地开发配置样例
├── CHANGELOG.md
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── SECURITY.md
└── LICENSE
```

## 贡献与路线图

欢迎 Issue、设计建议与 Pull Request！开始之前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)。安全漏洞请走私密渠道，见 [SECURITY.md](SECURITY.md)。

适合贡献的方向：

- 英文或其他语言界面、可选主题与更多预设头像。
- Docker / Podman 官方镜像与 Compose 示例（需要真实构建与运行测试）。
- 私密房间、消息引用/表情回应、已读状态。
- 管理员可配置的站点名称、公告与邮件/SMTP 支持。
- 更多自动化浏览器与可访问性测试。
- 更丰富的备份恢复脚本与可观测性指标。

提交前请运行 `python3 tests/run.py` 与 `node --check static/app.js`，并确保不包含任何真实凭据、域名私密配置、数据库或用户内容。

## 许可证

CloudChat 使用 [MIT License](LICENSE) 开源。你可以自由使用、修改、分发与商业化，请保留版权与许可声明。

<div align="center"><sub>为真实、轻量、可掌控的交流而建。</sub></div>
