# `X-Device-Token` 配置教程（国内版 CN）

本文提供 `v2.9.1` 起 `X-Device-Token` 的完整配置指南，用于解决国内版（CN）账号「重登后连续请求 20 次正常、第 21 次返回 `401` / `refresh` 返回 `12153 invalid_grant: refresh token revoked`」的问题。官方 CodeBuddy CLI `2.192.0` 起也采集并在模型请求上发送 `X-Device-Token`，因此 `product=cli` 的国内账号同样需要配置。

> **说明**：本仓库与 Docker 镜像**不内置、不下载**官方 `turing-sdk`、`node.exe` 或 Wine 运行时，也不会伪造假的 `X-Device-Token`。未配置真实 token 时，网关会优雅省略该请求头。

---

## 0. 先看自己需不需要配

| 使用场景 | 是否需要配置 |
| --- | --- |
| **仅使用国际版（Intl）** | **不需要**（`upstream.device_token_intl` 默认为 `false`） |
| **使用国内版（CN）且遇到 20 次请求后 401 / `12153`** | **需要** |
| **使用 `product=cli` 身份（CN）** | **需要**（官方 CLI `2.192.0` 起发送 `X-Device-Token`；本网关按同一五层解析注入） |

### 五层优先级与校验规则（Python + Go 双内核完全一致）

网关按以下顺序读取 `X-Device-Token`：

1. **按号 HTTP 推送**：`PUT /settings/device-token/accounts/<uid>`（落盘于受保护的 `.wb-device-tokens.state`，`0600` 权限，不进备份导出，双内核 **5 秒**缓存共读）
2. **`upstream.device_token_file`**：
   - **单文件模式**：文件内容非空即用（缓存 **5 秒**）
   - **按号目录模式**：路径指向目录时，按 `<dir>/<uid>.txt` → `<dir>/<uid>` 读取（**缺号严格不回退全局**，防止串号；OAuth 登录发起 `uid` 为空时读取 `<dir>/default.txt`）
3. **全局 HTTP 推送**：`PUT /settings/device-token`
4. **账号凭据 JSON 中的 `deviceToken` / `device_token`**（OAuth 登录时自动持久化）
5. **全局静态 `upstream.device_token`**（当存在按号推送且没有全局推送时，已知 `uid` **不回退**本项）

校验与区域边界：
- **长度与字符**：上限 **4096 字节（4KB）**（官方 SDK 实测完整 `v3:` 令牌约 **1054–1250 字节**；读文件留 64B 换行余量），仅接受**单行可见 ASCII**（`0x21..0x7e`）。
- **国内版（CN）**：默认开启。
- **国际版（Intl）**：默认关闭（`upstream.device_token_intl: false`），避免多号共用同一设备 token 被关联。
- **CLI 身份（`product=cli`）**：从官方 CLI `2.192.0` 起与 workbuddy/vscode 一样发送；CN 默认开启，Intl 仍遵循 `upstream.device_token_intl`（默认关闭）。缺少 token 时省略该头，不伪造 `X-Device-Token-Error`。
- **按产品生成、不要跨产品复用**：官方 WorkBuddy 桌面端 CN 通道为 `109144`（WorkBuddy / 5.13.2），CLI `2.192.0` 与 VSCode `5.1.46889733` CN 通道为 `109137`。同一账号应配置其当前 `product` 对应 SDK/通道生成的 token，并在切换产品后重新生成；三个产品 token 的协议头相同，但不应假设可跨通道互换。

---

## 1. 第一步：准备外部 Feeder（`scripts/device-token/generate.cjs`）

仓库附带了无外部依赖的纯 Node 脚本 `scripts/device-token/generate.cjs`，可调用本机已安装官方客户端里的 TuringShield SDK，支持 **`--out` 原子写文件** 和 **`--push` 直接推送 HTTP API**（可同时使用），且日志只输出长度、绝不打印令牌正文。

脚本通过 `--client workbuddy|cli|vscode`（默认 `workbuddy`）选择官方 SDK API、通道和产品参数：

| `--client` | 官方 SDK / API | CN 默认通道 | 默认产品 / 版本 |
| --- | --- | --- | --- |
| `workbuddy` | 桌面端 `native/turing-sdk`（`index.cjs`，`configure` + `fetchDeviceToken`） | `109144` | `WorkBuddy` / `5.13.2` |
| `cli` | 官方 CLI 2.192.0 SDK（`configure` + `fetchDeviceToken`；产品/版本不传，走原生默认） | `109137` | 原生默认（`undefined`） |
| `vscode` | 官方 VSCode 5.1.46889733 的 `@tencent/turing-shield-sdk` 1.6.3（`initialize` + `fetchRiskDetect`） | `109137` | `CodeBuddy` / `5.1.46889733` |

`--sdk` 可指向：WorkBuddy 的 `native/turing-sdk` 目录；CLI 官方包根目录、`vendor/turing/win32-x64` 或 `turing_sdk.node`；VSCode 扩展的 `native/turing-shield` 目录或原生 addon。可用 `--channel` / `--product` / `--version` 覆盖默认值，环境变量为 `WB_TURING_CLIENT`、`WB_TURING_SDK_DIR`、`WB_TURING_CHANNEL`、`WB_TURING_PRODUCT`、`WB_TURING_VERSION`。**不要把一个产品的 token 复用到另一个产品**：WorkBuddy 与 CLI/VSCode 的通道不同，且 VSCode 使用不同 SDK API。

### 方案 A：Windows 宿主机（无需单独装 Node）

可直接复用官方 WorkBuddy 桌面端自带 Electron 的 Node 模式：

```powershell
$env:ELECTRON_RUN_AS_NODE = "1"
& "C:\path\to\WorkBuddy.exe" scripts\device-token\generate.cjs `
  --client workbuddy `
  --sdk "C:\path\to\resources\app.asar.unpacked\native\turing-sdk" `
  --out "C:\workbuddy\device-token.txt" `
  --push "http://127.0.0.1:8788" `
  --api-key "<面板密码或API Key>" `
  --ttl 600
```

按号隔离推送时加上 `--uid <账号UID>`。用「任务计划程序」每 **3–4 分钟**执行一次。

CLI / VSCode 的 SDK 不是 Electron 宿主内置的 WorkBuddy 版本时，直接用本机 `node.exe` 指向对应官方 SDK：

```powershell
node scripts\device-token\generate.cjs --client cli `
  --sdk "C:\path\to\codebuddy-code\package" --out "C:\workbuddy\token-cli.txt"
node scripts\device-token\generate.cjs --client vscode `
  --sdk "C:\path\to\extension\out\extension\native\turing-shield" --out "C:\workbuddy\token-vscode.txt"
```

### 方案 B：Linux 无头服务器（`wine64` + Windows `node.exe` + systemd）

1. 安装 `wine64`：
   ```bash
   sudo apt-get install -y --no-install-recommends wine64
   ```
2. 将对应官方 Windows 版 SDK（WorkBuddy `native/turing-sdk/`、CLI 包、VSCode `native/turing-shield/`）与 Windows 版 `node.exe`（v22+）放到 `/opt/turing-linux/`。
3. **避坑**：直接用 `subprocess.check_output` 或 shell `$(...)` 捕获 `wine64` 输出可能被 `wineserver` 继承管道句柄而卡死，请重定向 stdout/stderr 到临时文件再读取（systemd 写 journal 不受影响）。
4. 使用 `systemd.timer`（如 `OnUnitActiveSec=180s`）按账号的 `product` 选择对应 `--client` / SDK 定时执行 `generate.cjs`，原子更新文件或 `--push`。

### Docker / NAS 部署建议

- **免挂载方案（推荐跨机场景）**：直接用 `--push http://<网关地址>:8788 --api-key <key> --ttl 600`，令牌写入账号目录 `.wb-device-tokens.state`，Python/Go 双内核 5 秒内自动生效，无需挂载额外目录。
- **挂载文件方案**：建议**只读挂载目录**而非单文件（避免宿主机 `mv` 替换单文件后 inode 脱钩）：
  ```yaml
  volumes:
    - /host/turing-token:/app/turing-token:ro
  ```
  网关里填容器内路径：`/app/turing-token/device-token.txt`（单文件）或 `/app/turing-token`（按号目录）。

---

## 2. 第二步：在网关配置路径或使用推送 API

### 方式 1：网页看板配置单文件 / 按号目录（推荐，免重启）

1. 打开看板 **「设置 → 网络 → 设备 Token 文件」**；
2. 填入绝对路径（单文件如 `/app/turing-token/device-token.txt`，按号目录如 `/app/turing-token`）；
3. 点 **「保存路径」**，再点 **「重新加载」**，查看脱敏状态（来源、模式、长度、按号推送数）。

### 方式 2：编辑 `settings.json`

```json
{
  "upstream": {
    "device_token_file": "/app/turing-token/device-token.txt",
    "device_token": "",
    "device_token_intl": false
  }
}
```

### 方式 3：HTTP 推送 API（鉴权支持面板会话 `X-Panel-Token` 或 `Authorization: Bearer <api_key>`）

```bash
# 全局推送（ttl_seconds 可选 0..86400，0 = 不设硬过期；请求体上限 16 KiB）
curl -fsS -X PUT "http://127.0.0.1:8788/settings/device-token" \
  -H "Authorization: Bearer <key>" -H "Content-Type: application/json" \
  -d '{"token":"v3:...","ttl_seconds":600}'

# 按号推送（删号时自动清理该号推送，最多 2048 个账号）
curl -fsS -X PUT "http://127.0.0.1:8788/settings/device-token/accounts/<uid>" \
  -H "Authorization: Bearer <key>" -H "Content-Type: application/json" \
  -d '{"token":"v3:...","ttl_seconds":600}'

# 查询脱敏状态（含 mode/source/ready/stale/token_prefix/length/pushed_accounts，绝不回显全文）
curl -fsS "http://127.0.0.1:8788/settings/device-token" -H "Authorization: Bearer <key>"

# 立即清缓存重读并淘汰过期推送（仅限面板会话 X-Panel-Token）
curl -fsS -X POST "http://127.0.0.1:8788/settings/device-token/reload" -H "X-Panel-Token: <panel_token>" -d '{}'

# 清除全局 / 按号 / 全部推送
curl -fsS -X DELETE "http://127.0.0.1:8788/settings/device-token" -H "Authorization: Bearer <key>"
curl -fsS -X DELETE "http://127.0.0.1:8788/settings/device-token/accounts/<uid>" -H "Authorization: Bearer <key>"
curl -fsS -X DELETE "http://127.0.0.1:8788/settings/device-token?all=1" -H "Authorization: Bearer <key>"
```

登录接口也支持环境变量覆盖（仅对允许发送该头的区域生效）：
- `CODEBUDDY_LOGIN_DEVICE_TOKEN`
- `CODEBUDDY_LOGIN_DEVICE_TOKEN_FILE`

---

## 3. 第三步：重登国内版（CN）账号（关键）

已因缺失 `X-Device-Token` 创建或已被 `12153` 吊销的旧会话，**仅事后补填文件或推送不会重置上游校验状态**。请确认令牌就绪后重新执行一次 OAuth 扫码登录：
- `POST /v2/plugin/auth/state` 与 `GET /v2/plugin/auth/token` 会自动携带令牌并写入账号文件的 `deviceToken`（不会发往 `LOGIN_ACCOUNT_PATH`）；
- 后续续期、对话与媒体请求均按五层优先级热读最新令牌。

---

## 4. 常见排查

- **显示未加载 / 长度为 0**：检查路径权限、是否为单行可见 ASCII 且 **≤ 4096 字节**（`v2.9.0` 的 1024B 上限已修复）。
- **Docker 文件更新后容器内不变**：请改用**目录只读挂载**或直接使用 `--push` HTTP 推送 API。
- **多号隔离提示**：全局单文件 / 全局推送会让全部非 `cli` 的 CN 账号共享同一设备令牌；需要隔离请使用按号目录或按号推送（同一台机器跑同一 SDK 生成的仍是同一底层设备画像）。
