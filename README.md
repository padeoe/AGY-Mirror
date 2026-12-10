# AGY-Mirror

AGY-Mirror 让你在浏览器里继续使用远程电脑上的 Antigravity。比如，你在家里的电脑上开了一个项目，出门后可以用笔记本打开同一个工作区，查看上次的对话、继续改代码。Antigravity 仍在家里的电脑上运行，项目文件也保存在那里。[打开 AGY-Mirror](https://agy-mirror.com/)

这个仓库按模块公开 AGY-Mirror 的代码。目前可以查看的是 `client/` 下的 **LS Link 远程会话传输**。它包含浏览器端的传输实现，以及浏览器和设备共用的加密协议。[浏览客户端模块](client/README.md)

## 我的对话会经过平台吗？

在启用端到端加密的 LS Link 工作区，浏览器先加密消息，再发送给远程设备。两端能通过 WebRTC 直连时，对话可以绕过平台。需要中继时，平台转发密文，单凭中继流量读不到对话。远程设备解密后向模型发起请求，模型提供方和途经的模型网关可以读取推理所需的内容。

```mermaid
flowchart TD
    B["笔记本上的浏览器"]
    P["AGY-Mirror 中继"]
    D["家里的电脑 · 运行 Antigravity"]
    M["设备配置的模型服务"]
    B <-->|直连时，加密传输| D
    B <-->|需要中继时，传输密文| P
    P <-->|转发密文| D
    D <-->|发送推理请求，接收回复| M
```

| 我想了解 | 从哪里开始 |
| --- | --- |
| 核对当前连到哪台设备、对话有没有走中继 | [检查当前连接](client/VERIFY.md) |
| 查看平台能看到的信息和用户仍需信任的环节 | [会话安全模型](client/SECURITY-MODEL.md) |
| 重建浏览器加载的脚本并比对 SHA-256 | [复现步骤](client/VERIFY.md#比对网页脚本和公开版本) · [公开版本](https://github.com/padeoe/AGY-Mirror/releases) |

公开的自有客户端源码使用 MIT 许可证，第三方依赖的许可见模块内的声明。[许可证](LICENSE) · [第三方声明](client/THIRD_PARTY_NOTICES.md)
