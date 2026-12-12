<p align="center">
  <img src="docs/images/campus.svg" width="100%" alt="Portal Relink · Windows 校园网自动重连">
</p>

<p align="center">
  <strong>Wi-Fi 还连着，校园网又要登录？</strong><br>
  Portal Relink 在托盘运行，核对官方登录页后尝试自动重登，再检查能否上网。
</p>

<p align="center">
  <a href="https://github.com/ydh2003/portal-relink/releases/latest/download/InternetGuard-Windows-x64.zip"><img src="docs/images/download.svg" width="222" alt="下载 Windows x64 版 ZIP"></a>
</p>

<p align="center">
  <a href="START-HERE.md">快速开始</a> · <a href="GUIDE.md">使用手册</a> · <a href="https://github.com/ydh2003/portal-relink/releases/latest">最新版</a> · <a href="https://github.com/ydh2003/portal-relink/issues">反馈</a>
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.png">
  <img src="docs/images/overview-light.png" width="100%" alt="运行状态示例：宿舍 Wi-Fi 已恢复联网，最近记录依次显示检测到网页登录、自动登录、确认恢复、网络正常。">
</picture>

<p align="center"><sub>v0.1.9 运行界面 · 示例网络、账号与重连记录</sub></p>

## 哪些情况用得上？

| 你的场景 | 程序的响应 |
| --- | --- |
| 校园网登录过期 | 连续检测到联网异常后，核对网络、站点和表单，再尝试登录。 |
| 宿舍用 Wi-Fi，实验室插网线 | 分开保存两套入口和账号，连上已授权的网络后自动切换方案。 |
| 想测试，又不想断网 | 保持在线完成预检，或用本机模拟门户演练掉线和重连。 |
| 开着 Clash，登录页打不开 | 经你允许，临时调整系统代理或 Clash TUN，结束后[尝试还原](GUIDE.md#clash-协同与恢复)。 |

**适用范围**：需要网页登录的校园网。如果网线松了、Wi-Fi 断开或宽带故障，请先恢复网络连接。遇到验证码、账号受限或页面不匹配，程序会停止尝试并提示你处理。

## 第一次用，不用等掉线

[下载最新版 ZIP](https://github.com/ydh2003/portal-relink/releases/latest/download/InternetGuard-Windows-x64.zip)，完整解压后双击 `InternetGuard.exe`。保留旁边的 `_internal` 文件夹，无需另装 Python 或浏览器。

**只想试试？** 打开「诊断与日志 → 模拟重连」，不用填真实账号，就能看到从掉线到恢复的整个流程。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/rehearsal-dark.png">
    <img src="docs/images/rehearsal-light.png" width="656" alt="诊断与日志里的本机演练卡片，右侧是“模拟重连”按钮。">
  </picture>
</p>

**要守护自己的网络？** 打开「连接与认证」，完成三步设置：

1. **选网络**：确认程序识别出的 Wi-Fi 或有线网口，点击「使用此网络」。
2. **检查连接**：电子科技大学清水河校园网可用内置深澜入口；电信网或自定义门户需填写官方登录网址。点击「检查连接（不提交密码）」。
3. **开启守护**：检查通过后填写账号，点击「保存并开启自动重连」。关掉窗口即可留在托盘运行。

> 在线预检通过不代表密码正确。首次真正需要登录时，程序仍会核对站点和表单。[查看各类检查结果的含义](GUIDE.md#在线预检)

## 从实验室回到宿舍，账号跟着网络切换

为每个常用网络完成一次设置，在「第三步 · 账号与开启」勾选 **连接到此网络时，自动切换到该方案并开启守护**。每个网络单独授权，默认关闭。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/auto-switch-dark.png">
    <img src="docs/images/auto-switch-light.png" width="656" alt="账号与开启：已勾选连接到此网络时自动切换并开启守护。">
  </picture>
</p>

- **同时连着网线和 Wi-Fi**：优先保留正在守护的网络。需要切换时，只选已授权的系统首选网络。
- **这次不想自动开启**：在确认时点击「本次暂不开启」，或直接暂停守护。下次重新接入或重启程序时，授权仍有效。
- **不想再自动切换**：取消勾选。若守护还在运行，另点「暂停自动重连」。[多网络设置与管理](GUIDE.md#多网络方案)

## 常见问题

<details>
<summary><strong>我的学校能用吗？</strong></summary>

除了内置的清水河校园网入口，还可以配置其他网页登录门户。自定义门户需要能识别可信登录站点、账号框、密码框和提交按钮。请先用官方的固定登录网址检查，不要粘贴带临时票据的跳转链接。需要扫码或验证码的步骤仍需手动完成。[配置与检查](GUIDE.md#下载与设置)

</details>

<details>
<summary><strong>密码存在哪里？换电脑会同步吗？</strong></summary>

密码保存在当前用户的 Windows 凭据管理器中，不写进配置文件。配置和账号不会跨电脑自动同步。只为可信网络开启自动切换，同一网卡上的同名 Wi-Fi 无法仅凭名称区分。门户提供 HTTPS 入口时请优先使用，HTTP 页面及传输可能被篡改。[数据与卸载](GUIDE.md#数据与卸载)

</details>

<details>
<summary><strong>怎么开机启动或更新？</strong></summary>

先从托盘退出，再运行随包的 `Install.ps1`，确认后会在当前 Windows 用户登录时启动。v0.1.7 及以后的打包版可通过窗口左下角或托盘的「检查更新」升级。[升级说明](GUIDE.md#应用内更新) · [更新记录](CHANGELOG.md)

</details>

<details>
<summary><strong>没有自动重连，如何排查？</strong></summary>

先看「运行状态 → 最近自动重连记录」。如果显示「代理故障」，先检查代理，不要反复登录。若未识别登录页，可运行「检查连接」或「运行只读自检」，到「诊断与日志」查看报告。[命令行诊断](GUIDE.md#诊断和离线自测)

</details>

## 反馈与开发

[提交问题](https://github.com/ydh2003/portal-relink/issues/new) 时，请说明程序版本、接入方式、认证方式和界面提示。需要附报告时只分享核对过的脱敏检查报告。**不要公开账号、密码、Cookie、原始 HAR、完整诊断文件或整个数据目录。**

<details>
<summary><strong>从源码构建、测试与发布</strong></summary>

使用 CPython 3.12 x64 在当前目录创建 `.venv`，运行 `scripts/build.ps1`。构建阶段需要联网安装 `requirements.lock` 和预下载浏览器。脚本先跑测试，再生成 GUI/CLI 运行文件夹并执行离线模拟自测。传入 `-Archive` 可同时生成发布用 ZIP 和 `update.json`。

```powershell
python -m venv .venv
.\scripts\build.ps1
```

单独运行测试：`.\.venv\Scripts\python.exe -m pytest -q`。依赖已固定版本；浏览器修订版本由 Playwright 1.63.0 固定。原始 HAR 和 Word 不会进入安装包。

### 发布 Windows 版本

更新 `pyproject.toml`、`src/internet_guard/__init__.py` 和 `CHANGELOG.md` 并提交。将发布工作流合入默认分支后，在 Actions 中运行 **Publish Windows release**，填入 `v主版本.次版本.修订版本` 标签和完整源码提交 SHA。工作流会构建、测试并上传 `InternetGuard-Windows-x64.zip` 与 `update.json`。

`update.json` 的 `schema` 为 `1`，`version` 使用不带 `v` 的版本号，`size` 为 ZIP 字节数，`sha256` 为 ZIP 的小写 SHA-256。应用根据最新正式 Release 及其附件检查更新。手动发布时应上传完整打包 ZIP 和与它对应的清单。

真实登录、真实 TUN 开关、开机/锁屏/休眠以及代理恢复的现场验收需要用户参与。模拟测试通过不等于这些场景已经实测通过。

</details>

[MIT License](LICENSE)
