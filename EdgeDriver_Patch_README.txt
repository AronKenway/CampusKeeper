CampusKeeper EdgeDriver 更新补丁 2.0.0
================================

用途
----
当 Microsoft Edge 自动升级后，使用本补丁更新 CampusKeeper 携带的 EdgeDriver。

使用方法
--------
1. 让客户先连接自己的手机热点，确保能访问微软下载服务器。
2. 把 CampusKeeper_EdgeDriver_Updater.exe 放进 CampusKeeper 客户端目录。
3. 双击运行补丁。
4. 补丁会自动检测 Edge 版本、下载匹配驱动、备份旧驱动并完成验证。
5. 更新成功后会重新启动 CampusKeeper。

如果补丁不在客户端目录中，它会自动搜索；仍找不到时请选择包含 CampusKeeper.exe
或 campus_keeper.exe 的文件夹。

说明
----
- 目标电脑需要能够访问微软 EdgeDriver 官方下载服务器。
- 官方规则是 Edge 与 EdgeDriver 的前三段版本号匹配；补丁按该规则校验，不会安装不兼容驱动。
- 如果系统环境中配置了失效的本地代理（例如 127.0.0.1:7890），补丁会自动尝试直连，不需要手动修改环境变量。
- 连接手机热点后仍失败时，可把窗口日志或 `CampusKeeperEdgeDriverPatch.log` 发回排查。
- 无需安装 Python、Anaconda 或 Codex。
- 旧驱动备份保存在客户端的 drivers 文件夹中。
- 补丁只会停止并重启客户端以释放驱动文件，不会覆盖客户端主体、账号池、设置或日志。
- 补丁不会读取、修改或导出账号池，也不会保存网络密码。
