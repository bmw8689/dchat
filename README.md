# dchat

去中心化聊天平台原型:浏览器之间通过 WebRTC DataChannel 直连通信,消息不经过服务器;服务器只负责极小的信令中继(交换 SDP/ICE)。

## 架构

```
apps/web          浏览器 UI(只依赖 @dchat/core 的抽象接口)
packages/core     消息模型 + Transport 接口 + ChatClient(业务无关)
packages/transport-webrtc   WebRTC 全连接网格传输(可替换实现)
apps/signaling    信令中继 + 静态托管 + 登录认证(Node + ws,看不到聊天内容)
```

`Transport` 接口是整个系统的可插拔接缝:后续可新增 `transport-libp2p`、`transport-nostr` 等实现,上层代码零改动。

## 登录方式

| 方式 | 说明 | 启用条件 |
|---|---|---|
| 账号密码 | 用户名 + 密码注册/登录,服务端 scrypt 加盐哈希存储,默认标签页 | 默认可用 |
| 游客 | 昵称即用,无账号 | 默认 |
| 手机验证码 | 6 位码,5 分钟有效,一次性 | 默认(开发模式验证码输出到控制台,响应附带 `dev_code`) |
| 邮箱验证码 | 同上 | 同上 |
| GitHub OAuth | 身份 = GitHub 用户 ID | 配置 `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` |
| 微信 OAuth | 身份 = 微信 openid | 配置 `WECHAT_APP_ID` / `WECHAT_APP_SECRET`(需微信开放平台网站应用) |

登录成功后服务端签发 HMAC token(7 天),进入房间时携带;信令服务器验证 token 后以登录身份为准,拒绝伪造 token。生产接入短信/邮件服务商在 `apps/signaling/src/auth.ts` 的 `issueCode` 驱动点扩展。

## 运行

```bash
npm install
npm run dev          # 构建前端并启动服务
# 打开 http://localhost:8787 两个标签页,输入相同房间码即可互发 P2P 消息
```

## 参与开发

本项目公开、共同开发。上手方式与代码边界约定见 [CONTRIBUTING.md](CONTRIBUTING.md),任务在 [Issues](https://github.com/bmw8689/dchat/issues) 中认领。

## 支持项目

dchat 由个人独立维护,服务器、域名和开发时间都是真金白银。如果这个项目对你有帮助,欢迎微信扫码打赏,金额随意:

<img src="apps/web/assets/wechat-qr.png" width="220" alt="微信收款码">

也可以直接来 [GitHub Profile](https://github.com/bmw8689) 主页查看,同样有打赏入口。感谢支持!

## 许可证

AGPL-3.0,详见 [LICENSE](LICENSE)。任何基于本项目提供网络服务的衍生版本必须同样开源。

## 路线图

- [ ] 端到端加密身份(密钥对替代随机 UUID)
- [ ] 离线消息(引入 Nostr relay 或 store-and-forward 传输)
- [ ] TURN 服务器支持(对称 NAT 场景)
- [ ] libp2p 传输实现(去除中心化信令依赖)
