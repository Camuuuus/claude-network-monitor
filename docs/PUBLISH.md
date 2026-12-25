# 发布指南

## 已经有本地 ZIP

1. 在 GitHub 创建空仓库，例如 `claude-network-monitor`。可以先设为 Private，检查后再决定是否公开。只上传本源码目录的内容，包含隐藏的 `.github/workflows/windows.yml`。不要上传上一级项目目录、个人版、日志、用户配置或构建缓存。
2. 将代码推送到 main。若使用 GitHub Desktop，可在本地选择本项目根目录后初始化仓库并提交，确认待发布文件列表再发布仓库。仓库根目录应直接看到 README.md、src、tests 和 tools。
3. 打开仓库的 **Releases → Draft a new release**。从 main 创建标签 `v2.9.0`，标题建议为 `2.9.0 · Windows x64 便携版`。可复制 [更新说明](../CHANGELOG.md) 的当前版本。
4. 在附件区放入同一构建产生的 **ClaudeNetworkMonitor-2.9.0-windows-x64.zip** 和 **SHA256SUMS.txt**。保存草稿后检查附件与版本，再自行发布。GitHub 自动生成的源码包不含 EXE。

项目暂未指定开源许可证。公开前请决定希望授予他人的使用、修改和再分发权限。第三方声明只覆盖对应依赖。请参考 [GitHub 许可证说明](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/licensing-a-repository)。

## 使用仓库的自动构建

推送 main 分支、v 开头的标签、提交拉取请求或手动运行 Windows portable 都会触发验证和构建。工作流只申请读取仓库的权限，不会自动发布。打开 Actions 中成功的任务，下载 `windows-x64-release` 构件并解开外层 ZIP，将里面的程序 ZIP 和 SHA256SUMS.txt 上传至同一 Release。不要混用不同构建的校验文件。工作流需要 GitHub 托管的 Windows 运行器。

## 本机重新构建

使用官方 Windows x64 Python 3.12（含 Tcl/Tk），在仓库根目录运行。使用独立、空的输出目录，脚本不会覆盖已有构建文件夹。

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -I -m pip install --only-binary=:all: -r requirements-build.txt
.\.venv\Scripts\python.exe -I -B -X utf8 tests/test_windows.py -v
.\.venv\Scripts\python.exe -I -B -X utf8 tools/build.py
```

默认输出在 dist。可在 build.py 后传入新的构建目录。请只分发最终 ZIP 和校验文件，intermediate 和 bin 中可能包含开发机绝对路径。发布前从 ZIP 解压到全新目录，用普通用户测试启动和退出。先不要开启实际规则。

## 下载者如何核对

在下载目录运行以下命令，比对输出和同版本 SHA256SUMS.txt 中的第一列。

```powershell
Get-FileHash .\ClaudeNetworkMonitor-2.9.0-windows-x64.zip -Algorithm SHA256
```

本构建没有代码签名，校验值只能检查文件一致性。不能确认发布者或文件来源时请停止运行。发布新版本前请同步检查依赖版本、运行库声明、文件名、窗口标题和更新说明。

[GitHub Releases 操作说明](https://docs.github.com/en/repositories/releasing-projects-on-github/managing-releases-in-a-repository)
