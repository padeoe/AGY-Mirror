# AGY Mirror · 远程设备会话传输

打开自己设备上的 **LS Link** 工作区时，浏览器先经平台与设备建立端到端加密连接。两端成功建立 WebRTC 直连后，后续对话数据可以直接传输。穿透失败或直连中断时，平台通过 WebSocket 转发加密帧。在这两种路径上，仅持有该次加密连接的网关流量，无法解出其中的提示词和回复。

这项保证需要当前工作区实际启用端到端加密。设备使用托管模型网关时，模型请求还会在托管网关解密。白皮书列出了平台可见的信息及用户仍需信任的端点。[安全模型](SECURITY-MODEL.md)

## 30 秒检查当前会话

1. **核对设备。** 在设备终端的 Agent 启动输出或设备本机的 `agent.log` 中找到「端到端加密安全指纹」。在网站「管理远程设备」展开同一台 LS Link 设备，核对「安全指纹」的八个字符（`XXXX-XXXX`）。配对时输入的一次性短码也有八个字符，核对时请认准「安全指纹」。
2. **看这次握手。** 打开该设备工作区，在浏览器开发者工具的 Network 中选 WS，刷新页面，点开以 `/_e2ee` 结尾的连接，查看 Messages。开头会看到 `client_hello`、`server_hello` 和 `client_finished` 三条可读 JSON。发一句无敏感内容的测试消息。使用 WSS 中继时，握手后的业务帧显示为二进制。直连时，消息走 DataChannel，页面仍保留 WSS。切回 Network 的 All 检查，在受保护的工作区启动和会话操作中，应看不到单独发往设备的 HTTP `/auth` 或承载对话的普通 `/connect-websocket` WebSocket。
3. **确认实际对端与路径。** 在该工作区页面的 Console 输入 `window.__CLOUD_AGY_E2EE_STATE__`。检查 `state` 为 `active`，再把 `fingerprint.shortCode` 与设备终端逐字比较。这个短码由浏览器用本次握手收到的公钥计算。读 `activeTransport` 看此刻的路径，`wss` 表示平台中继，`webrtc` 表示 DataChannel。后者可再看 `rtcRoute`，`lan` 或 `nat` 表示直连候选，`relay` 表示使用 TURN 中继。切网后请重新读取。设备列表中的闪电标志也可能来自近期单独发起的探测。

如果出现指纹变化、两端短码不同、仅有「标准 TLS 中继（兼容模式）」或无法确认活动握手，请先暂停发送敏感内容，核实设备、Agent 版本和站点连接状态。二进制帧的外观只能说明编码形式。加密与密钥处理可在下列源码中检查。[浏览器传输](renderer/workspace-e2ee.mjs) · [共享协议](shared/e2ee-mux-protocol.mjs)

## 核对网页脚本与公开源码

在 Network 中点开工作区实际加载的 `workspace-e2ee.js`，复制 Request URL。地址中的短版本号标识一组网页资源。用于比对单个脚本的是 Release 清单中 `workspace-e2ee.js` 那一行的完整 SHA-256。公开 Release 随附脚本及清单，标签为 `audit-<清单的 SHA-256>`。在匹配的 Release 下载 Source code 并解压。[公开版本](https://github.com/padeoe/agy-mirror-client-security/releases)

在解压目录中运行以下命令。使用 Node.js 24、npm 和 curl，在 Linux 可用 `sha256sum` 代替 `shasum -a 256`。

```sh
npm ci --ignore-scripts
npm run build
shasum -a 256 -c SHA256SUMS
```

确认输出包含 `workspace-e2ee.js: OK`。然后输入刚才复制的完整 HTTPS 地址。这里下载的是公开静态资源，无需携带 Cookie。

```sh
read -r asset_url
curl --fail --silent --show-error --compressed "$asset_url" -o workspace-e2ee.online.js
shasum -a 256 workspace-e2ee.online.js workspace-e2ee.js
```

两行摘要应完全一致。若浏览器可以保存该请求的原始响应体，也可以直接计算保存文件的摘要。请保留解压后的原始字节及末尾换行。curl 会重新发起请求，因此它比对的是同一 URL 在校验时返回的字节。遇到差异时，记录公开标签、脚本地址和两个摘要，先确认是否跨越发布或回退，再判断该版本能否复现。

本仓库公开浏览器传输实现、两端共用的协议实现、锁定的构建依赖和字节摘要。MIT 授权范围及第三方代码声明随源码提供。设备完整 Agent、其他页面脚本和模型服务各有独立的信任边界。[许可证](LICENSE) · [第三方声明](THIRD_PARTY_NOTICES.md)
