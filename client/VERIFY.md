# 验证当前 LS Link 连接与客户端脚本

打开要核对的远程设备工作区。下面的连接状态来自当前标签页，设备列表中的网络探测可能发生在不同时间。

## 核对本次握手的设备和路径

1. 在设备终端的 Agent 启动输出或设备本机的 `agent.log` 找到「端到端加密安全指纹」，记下 `XXXX-XXXX` 格式的短码。在网站「管理远程设备」展开同一设备，先核对登记的安全指纹。配对时输入的一次性短码用于添加设备。
2. 打开工作区的浏览器开发者工具，在 **Network → WS** 下刷新页面。选中以 `/_e2ee` 结尾的连接，打开 **Messages**。最初三条握手消息是可读的 JSON，依次为 `client_hello`、`server_hello`、`client_finished`。
3. 在同一标签页的 **Console** 输入 `window.__CLOUD_AGY_E2EE_STATE__`。确认 `state` 为 `active`，把 `fingerprint.shortCode` 与设备本机显示的短码逐字核对。浏览器根据本次握手收到的设备公钥算出这个值。如果短码不一致、状态缺失或页面只显示「标准 TLS 中继（兼容模式）」，请暂停发送敏感内容，检查打开的设备及 Agent 版本。
4. 读同一对象的 `activeTransport`。`wss` 表示当前经平台转发加密帧。`webrtc` 表示当前使用 DataChannel，此时 `rtcRoute` 的 `lan`、`nat` 表示观察到直连候选，`relay` 表示选中了 TURN 中继，空值表示候选类型尚未确定。切换网络后，重新执行该命令查看新状态。

发送一句无敏感信息的测试消息。经 WSS 中继时，可以在 **Messages** 看到握手后的二进制业务帧。切至 WebRTC 后，业务帧走 DataChannel，控制用的 WSS 仍会保留。切回 **Network → All** 查看此次工作区启动和对话，受保护的设备请求应通过隧道传送。若出现单独发往设备的 HTTP `/auth` 或承载对话的普通 `/connect-websocket`，请核实当前模式。帧的二进制外观只能说明编码形式。可以继续检查代码中的加密验签和路径选择。[共享协议](shared/e2ee-mux-protocol.mjs) · [浏览器实现](renderer/workspace-e2ee.mjs)

## 比对网页脚本和公开版本

需要 curl、Node.js 24 和 npm。示例在 macOS 或 Linux 的终端运行。Linux 也可以用 `sha256sum` 代替 `shasum -a 256`。

1. 在 **Network → All** 中找到这个工作区加载的 `workspace-e2ee.js`，打开 **Headers**，复制实际的 **Request URL**。在一个新建目录中运行下列第一行，粘贴完整 HTTPS 地址并回车，然后运行其余两行。该公开静态资源可匿名获取。

   ```sh
   read -r asset_url
   curl --fail --silent --show-error --compressed "$asset_url" -o workspace-e2ee.online.js
   shasum -a 256 workspace-e2ee.online.js
   ```

2. 在公开 Release 中打开附件 `SHA256SUMS`，查找脚本所在行并比对 64 位十六进制摘要。新版清单中的路径是 `client/workspace-e2ee.js`，早期版本是 `workspace-e2ee.js`。两者随 Release 下载的脚本附件均名为 `workspace-e2ee.js`。网页地址中的短版本号标识整组资源。若最新 Release 的脚本摘要不同，可查看较早版本。找到匹配项后，下载同一标签的 **Source code**，在刚才保存线上脚本的目录中解压。[公开 Releases](https://github.com/padeoe/AGY-Mirror/releases)

3. 进入解压后的源码根目录（能看到 `SHA256SUMS`），运行以下命令。它会在该版本的客户端目录重建脚本，并从根目录核对清单。

   ```sh
   if [ -f client/package.json ]; then
     client_dir=client
   else
     client_dir=.
   fi
   npm --prefix "$client_dir" ci --ignore-scripts &&
     npm --prefix "$client_dir" run build &&
     shasum -a 256 -c SHA256SUMS &&
     cmp "$client_dir/workspace-e2ee.js" ../workspace-e2ee.online.js
   ```

清单中每一项都应显示 `OK`。最后的 `cmp` 无输出且退出状态为零，表示重建的脚本与下载的响应逐字节一致。若出现差异，请记录标签、实际脚本 URL 及两个摘要，并确认核对期间是否发生发布或回退。

curl 比对的是重新请求该 URL 时收到的字节。若浏览器支持保存原始响应体，也可直接保存那次请求解压后的脚本并核对，保留原始换行。此结果覆盖所比较的脚本。同页其他代码、设备程序和模型服务各有自己的信任边界。[安全模型](SECURITY-MODEL.md)
