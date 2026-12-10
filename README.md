# antigravity-hakimi · v2.39.0 Windows 地区解锁补丁

针对 **Antigravity v2.39.0**（Windows x86-64）的地区 / Free-tier 自适应解锁补丁。

v2.39.0 官方重构把 free-tier 检查从 `authclient.ValidateAndOnboardAccount` 拆到了新函数 `authclient.checkFreeTierEligibility`，旧补丁只能匹配老函数名会被静默跳过。本补丁同时兼容新旧版本。

## 运行要求

- Windows 10 / 11（x86-64）
- Node.js `>= 22.4.0`
- 官方 Antigravity 已安装在 `%LOCALAPPDATA%\Programs\Antigravity`（**只读，零修改**）

## 一键构建、安装并启动

```powershell
.\build-hakimi.ps1
```

完成后独立副本位于 `%LOCALAPPDATA%\Programs\Hakimi`，桌面和开始菜单会生成 **哈基米** 快捷方式。

## 常用命令

```powershell
# 仅在临时沙盒试构建校验，不动已安装目录与运行进程
.\build-hakimi.ps1 --stage-only

# 指定自定义图标（PNG/JPG/BMP/ICO，可选）
.\build-hakimi.ps1 --icon C:\path\to\hakimi.png

# 构建但不自动重启
.\build-hakimi.ps1 --no-restart

# 只读健康诊断（官方纯净隔离、ASAR、版本同步、补丁状态、运行进程）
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

[`payload/dist/meter-region-unlock.js`](payload/dist/meter-region-unlock.js) 解析 `language_server.exe` 的 Go `.pclntab` 符号表，在三个候选函数里按优先级搜索：

| 优先级 | 函数 | 适用版本 |
|---|---|---|
| 1 | `authclient.checkFreeTierEligibility` | **v2.39.0+**（新函数） |
| 2 | `authclient.ValidateAndOnboardAccount` | ≤ v2.38.x（旧函数） |
| 3 | `authclient.shouldProbeWorkspaceOverage` | 辅助检查 |

找到后分析指令特征（`cmp reg, 9` + `"free-tie"` 字符串 + 条件回跳循环），把 ineligible 分支的 `jne` 改成 `nop; jmp`，实现免费账户地区解锁。不依赖 SHA-256 或固定偏移。
