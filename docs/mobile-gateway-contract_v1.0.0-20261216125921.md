# ==============================================================================
# 文档名称: memex 移动网关契约（Android 远程接续）
# File Name: mobile-gateway-contract_v1.0.0-20261216125921.md
# File Path: /本地界面与云端授权部署权威设计/memex-shell/docs/mobile-gateway-contract_v1.0.0-20261216125921.md
# 版本: v1.0.0-20261216125921
# 更新时间: 2026-12-16 12:59:21 UTC+8
# 作者: Kerry（审定）· DeepSeek（起草）
# 文档性质: 技术契约
# 项目: memex（BlueberryPie 通用壳，memex 首发）
# 参考实现: memex-mobile-core / memex-shell mobile_gateway
# 依据: 门1功能设计要素清单 v1.0.1 / 门2技术路线 v1.0.2 / 990-000E7 / A1_001 v2.8.7
# 总章节数: 6
# ==============================================================================

> 本契约为 memex Android chat-only 远程接续端的协议与移动 API 冻结基线，覆盖 C1–C10 实现；不含 memex code（SSH）/终端/代码编辑器/远程桌面/本地 QEMU。

## 一、协议版本与总则

- `protocolVersion = 1`；`coreVersion` 取 `memex-mobile-core` crate 版本。
- 所有移动接口路径前缀 `/api/mobile/v1/`；未列入白名单的路径/方法/查询参数一律拒绝。
- 请求体上限 72 KiB，响应上限 4 MiB；不转发 Cookie、重定向、hop-by-hop 头。
- 明文仅允许本机回环（`127.0.0.1`）；局域网/中继必须 TLS/WSS + 应用层 E2EE。
- 宿主锁定（WTS 锁屏/手动锁定/unknown）时返回 423 或只读语义；禁止伪造在线。

## 二、配对与设备信任

- 主机身份：Ed25519 密钥对（凭据库 `service=memex-shell,user=host-identity`）；主机指纹 `SHA256:hex(SHA-256(spki))`。
- 设备身份：Android Keystore P-256（secp256r1）；设备指纹 `SHA256:hex(SHA-256(public DER))`。
- 配对 payload（二维码/配对码）：`v, hostId, hostName, hostPubKey(base64), hostFingerprint, lanEndpoints[], relayUrl?, pairToken, expiresAt, nonce`；`pairToken` 32 字节随机、一次性、120 秒过期；由主机身份签名。
- 手机配对：校验主机指纹（用户确认）→ 用设备私钥签 `transcript = v || hostPubKey || devicePubKey || nonce || pairToken` → 主机验签并登记设备（deviceId/model/platform/platformVersion/fingerprint/pairedAt/lastSeenAt/revoked）。
- 主机可列出/撤销设备；撤销立即断连并拒绝后续握手；手机可忘记主机（清密文与主机记录，保留设备密钥）。
- 重连凭据：随机 lookup token；手机用 Keystore AES-256-GCM 加密保存，AAD 绑定 `relayUrl+hostFingerprint`；主机仅存 `SHA-256(lookup token)`。

## 三、加密握手与帧

- 每连接临时 X25519 ECDH；握手 transcript 包含协议版本、主机/设备公钥、双方临时公钥、nonce、模式（lan/relay）；双方以身份密钥签名。
- `HKDF-SHA256(sharedSecret, salt=transcriptHash, info="memex-mobile/v1/a2h"|"h2a")` 派生双向 32 字节密钥。
- `MobileEnvelope`：`{v, kind, seq, sessionId, nonce, ciphertext}`；AES-256-GCM，AAD=`v|kind|seq|sessionId|direction`；seq 单调递增，拒绝重放/回退；密文 base64。
- 中继只转发密文帧；主机与手机双向验签/固定指纹；不信任中继房间身份本身。

## 四、移动 API 白名单

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/mobile/v1/host/status` | 宿主版本/协议版本/在线/锁定/可用模式/中继配置状态 |
| GET/POST | `/api/mobile/v1/sessions` | 会话列表 / 新建 chat 会话 |
| GET | `/api/mobile/v1/sessions/{uuid}` | 会话详情 |
| GET | `/api/mobile/v1/sessions/{uuid}/events?after=<seq>` | 增量事件 |
| POST | `/api/mobile/v1/sessions/{uuid}/messages` | 发送消息（`clientMessageId` 幂等） |
| POST | `/api/mobile/v1/sessions/{uuid}/stop` | 停止本轮 |
| POST | `/api/mobile/v1/sessions/{uuid}/approval` | 一次性审批 `{approvalId, allow}` |
| GET | `/api/mobile/v1/sessions/{uuid}/log-summary` | 只读脱敏日志摘要 |
| GET | `/api/mobile/v1/notifications` | 应用内通知 |
| POST | `/api/mobile/v1/device/ping` | 设备心跳（更新 lastSeenAt） |
| POST | `/api/mobile/v1/pair/confirm` | 配对确认 |

禁止：SSH/PTY/终端/任意 shell/文件系统读写/端口转发/远程桌面/远程浏览器/代码编辑器接口。

## 五、数据模型与错误码

- Session：`id, title, status(idle/running/done/failed/waitingApproval), updatedAt, lastMessagePreview, unreadCount`。
- Message：`id, clientMessageId, role(user/assistant/system), content, status(sending/sent/failed), createdAt`。
- Approval：`approvalId, sessionId, actionType, summary, parameters, path?, scope?, riskLevel(low/medium/high), expiresAt, status(pending/approved/denied/expired)`。
- Notification：`notificationId, type(taskDone/taskFailed/approvalPending/hostOnline/hostOffline), sessionId?, title, body, createdAt, read`。
- 错误码：`400 BAD_REQUEST`、`401 UNAUTHENTICATED`、`403 FORBIDDEN`、`404 NOT_FOUND`、`409 CONFLICT`、`413 PAYLOAD_TOO_LARGE`、`423 HOST_LOCKED`、`426 UPGRADE_REQUIRED`（协议/版本不兼容）、`429 RATE_LIMITED`、`500 INTERNAL`。
- 审批：只允许一次；`high` 风险仅 Windows 本地确认；过期/已处理返回最新状态；审计 `audit.jsonl` 记录 `mobile_approval_allow`/`mobile_approval_deny`；不修改全局 `writeAuthorized`。

## 六、版本协商与兼容

- 握手携带 `protocolVersion` 与 `coreVersion`；`host/status` 返回 `protocolVersion/appMinVersion/hostVersion`。
- 主版本/协议不兼容：返回 `426 UPGRADE_REQUIRED` 或 `host/status` 标记不兼容；Android 阻断写操作并提示升级，不静默降级。
- 端点/字段变更须升 `memex-mobile-core` 版本并同步本契约；双端共享测试向量必须一致。

# ==============================================================================
# 文档尾部标注
# 文档名称: memex 移动网关契约（Android 远程接续）
# 版本: v1.0.0-20261216125921
# 更新时间: 2026-12-16 12:59:21 UTC+8
# 作者: Kerry（审定）· DeepSeek（起草）
# ==============================================================================
