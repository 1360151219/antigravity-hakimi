# antigravity-hakimi · 哈基米（Antigravity v2.43.1 Windows 版）

针对 **Antigravity（Windows x86-64，当前适配 v2.43.1）** 的独立增强版构建与地区 / Free-tier 自适应解锁补丁。构建产物为独立副本 `%LOCALAPPDATA%\Programs\Hakimi`，共享官方登录态与历史会话，**官方安装目录保持零修改**。

## 功能概览

- **地区 / Free-tier 解锁**：按指令特征自适应定位 `language_server.exe` 中 free-tier 判定并改写分支，不依赖 SHA-256 或固定偏移，兼容 v2.43.1 及 v2.39.0 等旧版本。
- **独立副本**：桌面与开始菜单生成 **哈基米** 快捷方式，与官方客户端程序隔离、数据共享。
- **增强能力**：简体中文界面、顶栏 Context Meter 实时监控、模型额度卡片、消息级 Fork、Shell 代码块一键运行、多账号冷切换、双源自动更新、自定义图标等。

完整使用说明见 [`docs/WINDOWS_GUIDE.md`](docs/WINDOWS_GUIDE.md)。

## 环境要求

- Windows 10 / 11（x86-64）
- Node.js `>= 22.4.0`
- 官方 Antigravity 已安装在 `%LOCALAPPDATA%\Programs\Antigravity`（只读）
- 可选：7-Zip（自动升级拆包更快；未安装时回退系统 `tar.exe`）

## 快速开始

在外部独立 PowerShell 终端中执行：

```powershell
.\build-hakimi.ps1
```

脚本会编译渲染层、只读检测官方客户端、在临时沙盒中完成补丁与模块注入、替换到 `%LOCALAPPDATA%\Programs\Hakimi` 并创建桌面 / 开始菜单快捷方式，最后启动 **哈基米**。

> 首次切换建议先完全退出官方 Antigravity，避免两个客户端同时占用 `%APPDATA%\Antigravity` 用户数据锁。

### 常用参数

| 命令 | 说明 |
|---|---|
| `.\build-hakimi.ps1` | 默认一键构建、安装并启动 |
| `.\build-hakimi.ps1 --stage-only` | 仅在 `%TEMP%` 沙盒试构建校验，不动已安装目录与运行进程 |
| `.\build-hakimi.ps1 --no-restart` | 构建安装但不自动启动 |
| `.\build-hakimi.ps1 --icon C:\path\to\hakimi.png` | 指定自定义图标（PNG / JPG / BMP / ICO） |
| `.\build-hakimi.ps1 --restore-icon` | 还原官方默认图标 |
| `.\build-hakimi.ps1 --client-lang en` | 默认英文界面（可在面板内随时切换中 / 英） |
| `.\build-hakimi.ps1 --from D:\Custom\Antigravity` | 指定非默认路径的官方只读源目录 |
| `.\build-hakimi.ps1 --no-desktop-shortcut` | 仅创建开始菜单快捷方式 |

也可以双击 `install-hakimi.bat` 调用同一构建脚本。

## 验证补丁状态

```powershell
# 官方原版（应显示 unpatched）
node scripts/region-unlock.js --analyze "$env:LOCALAPPDATA\Programs\Antigravity\resources\bin\language_server.exe"

# 哈基米（应显示 patched）
node scripts/region-unlock.js --analyze "$env:LOCALAPPDATA\Programs\Hakimi\resources\bin\language_server.exe"
```

加 `--json` 可输出完整分析结果；`--apply <文件>` 可对指定副本直接应用补丁。

## 补丁原理

[`payload/dist/meter-region-unlock.js`](payload/dist/meter-region-unlock.js) 解析 `language_server.exe` 的 Go `.pclntab` 符号表（兼容 PE32+ 与 macOS ARM64 Mach-O），按优先级在以下函数中搜索 free-tier 判定：

| 优先级 | 函数 | 适用版本 |
|---|---|---|
| 1 | `authclient.checkFreeTierEligibility` | v2.39.0+ |
| 2 | `authclient.ValidateAndOnboardAccount` | ≤ v2.38.x |
| 3 | `authclient.shouldProbeWorkspaceOverage` | 辅助检查 |

定位到 `cmp reg, 9` + `"free-tie"` 常量 + 条件回跳循环后，按判定方向改写长度判定分支：

- **旧版（命中即受限）**：改为无条件跳过比较；
- **v2.43.1+（命中即 `return nil` 放行）**：判定方向反转，改为无条件跳转到该放行返回路径。

两种情况都不会落入拒绝分支；若检测到旧版补丁改反方向（如 v2.43.1 上残留的 `eb 18`），会重新识别并修正为正确跳转。

匹配器（[`payload/dist/binary-utils.js`](payload/dist/binary-utils.js)）兼容三种字节比较编码（低寄存器 / SIB / REX 前缀），并可跟随 trampoline 解析真实回跳目标。v2.43.1 中第 9 字节比较为 `41 80 78 08 72`，长度判定分支经 `movabs "free-tie"` + `jmp` trampoline 跳回循环头。

## 项目结构

```
build-hakimi.ps1              Windows 一键构建入口
install-hakimi.bat            双击安装包装
scripts/
  build-hakimi-win.js         Windows 独立副本构建 / 补丁 / 图标 / 快捷方式
  region-unlock.js            地区解锁只读分析 / 手动应用 CLI
  build-renderer.js           编译 src/renderer -> payload/dist/meter-renderer.js
  doctor.js                   只读健康诊断（npm run doctor）
payload/dist/                  运行时注入模块（解锁、汉化、监控、账号、更新、打包）
src/renderer/                  前端监控面板源码
test/                          单元测试（Windows 相关见 windows-support.test.js）
docs/WINDOWS_GUIDE.md          完整使用说明与 FAQ
linux/ · unlock/ · build-hakimi.sh   上游跨平台（Linux / macOS）支持，保留兼容
```

## 测试与诊断

```powershell
# 仅编译渲染层
npm run build:renderer

# Windows 支持相关测试
node --test test/windows-support.test.js

# 只读健康诊断
npm run doctor
```

## 常见问题

1. **提示 `Node.js (>= 22.4.0) is required`**
   - 确认 `node -v` 输出 `v22.4.0` 以上。若使用 nvm-windows，执行 `nvm use 22` 重建 `C:\nvm4w\nodejs` 符号链接后重开 PowerShell。
2. **替换或冷切换提示 `EBUSY` / `EPERM`**
   - 先彻底退出正在运行的哈基米，不要在哈基米内嵌终端中覆盖安装自身。
3. **自动升级提示 `EnableEmbeddedAsarIntegrityValidation=1`**
   - 官方新版启用了 ASAR 强制完整性校验，构建器会主动拦截，等待仓库适配。
4. **如何查看日志**
   - 运行时日志位于 `%LOCALAPPDATA%\AntigravityContextMeter\runtime\`（`cold-switch.log`、`hakimi-upgrade-cold.log` 等），均不含 OAuth Token 明文。
