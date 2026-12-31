# antigravity-hakimi · Antigravity v2.43.1 Windows 地区解锁补丁

针对 **Antigravity v2.43.1**（Windows x86-64）的地区 / Free-tier 自适应解锁补丁。生成独立副本，官方安装目录保持零修改。

v2.43.1 重构了 free-tier 判定：第 9 字节比较改用 REX 前缀编码（`41 80 78 08 72`），长度判定分支经 trampoline（`movabs "free-tie"` + `jmp`）跳回循环头。本补丁按指令特征自适应定位，不依赖 SHA-256 或固定偏移，同时兼容 v2.39.0 及更早版本。

## 运行要求

- Windows 10 / 11（x86-64）
- Node.js `>= 22.4.0`
- 官方 Antigravity 已安装在 `%LOCALAPPDATA%\Programs\Antigravity`（只读）

## 一键构建、安装并启动

```powershell
.\build-hakimi.ps1
```

完成后独立副本位于 `%LOCALAPPDATA%\Programs\Hakimi`，桌面和开始菜单会生成 **哈基米** 快捷方式。

## 常用命令

```powershell
# 仅在临时沙盒试构建校验，不动已安装目录与运行进程
.\build-hakimi.ps1 --stage-only

# 构建但不自动重启
.\build-hakimi.ps1 --no-restart

# 指定自定义图标（PNG/JPG/BMP/ICO）
.\build-hakimi.ps1 --icon C:\path\to\hakimi.png

# 只读健康诊断
npm run doctor
```

## 验证补丁状态

```powershell
# 官方原版（应显示 unpatched）
node scripts/region-unlock.js --analyze "$env:LOCALAPPDATA\Programs\Antigravity\resources\bin\language_server.exe"

# 哈基米（应显示 patched）
node scripts/region-unlock.js --analyze "$env:LOCALAPPDATA\Programs\Hakimi\resources\bin\language_server.exe"
```

## 补丁原理

[`payload/dist/meter-region-unlock.js`](payload/dist/meter-region-unlock.js) 解析 `language_server.exe` 的 Go `.pclntab` 符号表，按优先级在以下函数中搜索 free-tier 判定：

| 优先级 | 函数 | 适用版本 |
|---|---|---|
| 1 | `authclient.checkFreeTierEligibility` | v2.39.0+ |
| 2 | `authclient.ValidateAndOnboardAccount` | ≤ v2.38.x |
| 3 | `authclient.shouldProbeWorkspaceOverage` | 辅助检查 |

定位到 `cmp reg, 9` + `"free-tie"` 常量 + 条件回跳循环后，把长度判定分支改为无条件跳过，使 free-tier 不再被判为受限，从而绕过地区校验。

匹配器（[`payload/dist/binary-utils.js`](payload/dist/binary-utils.js)）兼容三种字节比较编码（低寄存器 / SIB / REX 前缀），并能跟随 trampoline 解析真实回跳目标。
