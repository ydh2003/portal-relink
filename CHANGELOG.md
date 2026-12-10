# 更新记录

## v0.1.7 · 2026-12-10

- Windows 窗口和托盘新增「检查更新」。打包版会自动检查 GitHub Releases，发现新版后可在窗口点击「更新并重启」。
- 下载后校验 ZIP 的大小、SHA-256 和程序版本。更新沿用原数据目录、守护状态和 Windows 凭据，换版遇到文件占用时尝试恢复旧版。
- 新增 Windows 发布工作流，随 ZIP 发布更新清单。从 v0.1.6 或更早版本升级时需要手动安装一次。

## v0.1.6 · 2026-12-10

- 新增 Windows 物理以太网诊断，可区分链路断开、等待 IPv4、等待网关和链路就绪。 [#1](https://github.com/ydh2003/portal-relink/issues/1)
- 支持电子科技大学清水河有线深澜门户。程序绑定网卡和网关，通过官方页面重登，并分别复查门户会话和外网状态。网页没有跳转时也可识别有效会话；结果暂不明确时继续只读检查。 [#2](https://github.com/ydh2003/portal-relink/issues/2)
- 提供清水河有线入口和独立的本机凭据。通用预设导入导出和运营商预设仍在跟进。 [#3](https://github.com/ydh2003/portal-relink/issues/3)
- 改版 Windows 主窗口，加入概览、有线校园网、门户校准、凭据与代理、报告与日志页面。已保存账号和密码保存状态可在界面查看，下拉菜单可更换凭据。托盘可暂停和恢复当前场景。 [#4](https://github.com/ydh2003/portal-relink/issues/4)
- 新增可通过窗口或 `inspect-srun` 生成的有线门户脱敏报告。

已验证真实校园网的物理有线绑定、登录页和已认证会话。自动重登和状态复查通过离线回归测试。修正版的自然掉线复验、真实代理配合和现场拔插继续跟踪于 [#2](https://github.com/ydh2003/portal-relink/issues/2)。

## v0.1.5

补齐打包版本通过 Windows 凭据管理器读取凭据时的 `win32timezone` 依赖，并增加 Windows FILETIME 离线自测。 [v0.1.5 发布说明](https://github.com/ydh2003/portal-relink/releases/tag/v0.1.5)
