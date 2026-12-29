# Contributing to CloudChat

感谢你愿意改进 CloudChat！这是一个保持**零第三方运行时依赖**的轻量项目，请在增加复杂度前先讨论设计。

## 行为准则

参与项目即表示同意遵守 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)。请保持尊重、耐心与建设性。

## 报告问题

- 使用仓库的 Issue 模板。
- 提供 CloudChat 版本、Python 版本、操作系统/浏览器、最小复现步骤、预期与实际结果。
- **不要**提交真实密码、Cookie、令牌、私钥、生产域名私密配置、数据库或他人聊天内容。截图和日志请先脱敏，最好用临时账号和临时数据库复现。
- 安全漏洞不要公开提交，按 [SECURITY.md](SECURITY.md) 私密报告。

## 开发环境

需要 Python 3.11+。可选安装 Node.js 仅用于 `node --check static/app.js`。

```bash
cp config.local.example.json config.local.json
printf '%s\n' 'Admin#ChangeMe2026' | python3 manage.py --config config.local.json create-user --username admin --password-stdin --admin
python3 server.py --config config.local.json --http-only
python3 tests/run.py
```

`config.local.json`、`data/`、数据库、证书和日志已被 `.gitignore` 忽略；提交前请确认 `git status` 中没有运行产物。

## 代码约定

- **仅标准库**：后端、测试和工具不得引入需要 pip 安装的运行时依赖；不要加入构建步骤。
- **Python**：保持 3.11+ 兼容；对外部输入做显式类型/边界校验；错误信息使用中文并避免泄露敏感细节。改动数据库时提供幂等、向后兼容的 `_ensure_column` 或新表迁移。
- **JavaScript**：原生浏览器 API；用户/管理数据一律通过 `textContent` 或 DOM 文本节点渲染，禁止将不可信字符串拼接到 `innerHTML`。保持 CSP 无 `unsafe-inline`/`unsafe-eval`。
- **CSS**：沿用现有变量、圆角和响应式断点；确保 390px 手机与 1440px 桌面都不横向溢出。
- **权限**：新增 `/api/admin/*` 端点必须调用 `require_admin` 并明确校验方法；新增自我操作时考虑管理员锁死风险。
- **隐私**：审计日志、错误与测试输出不得包含密码、令牌、Cookie 或原始哈希。测试只用合成数据。
- **部署模板**：与服务器端实际路径、权限、退出码保持一致；无法实测的平台相关改动请在 PR 中明确说明。

## 提交 Pull Request

1. 从最新主分支创建短生命周期分支。
2. 保持改动聚焦；如涉及数据库结构、配置键、公开 API 或部署方式变化，同时更新 README、docs 与 CHANGELOG。
3. 运行：

```bash
python3 tests/run.py
node --check static/app.js   # 如果安装了 Node.js
```

4. 在 PR 中说明：动机、实现要点、测试方式、界面改动前后截图（仅合成数据）、兼容性/安全影响。
5. 若修改测试，确保新增断言真正覆盖行为而不是绕过检查；不要删除现有安全回归用例。

不需要 CLA；贡献按项目的 MIT License 授权。请勿在贡献中包含来源不明或与项目许可证不兼容的代码、图片、字体或表情资源。

## 好的贡献方向

见 README 的路线图。开始较大功能前先开 Issue 对齐范围，尤其是多用户并发、数据库迁移、上传与隐私相关改动。
