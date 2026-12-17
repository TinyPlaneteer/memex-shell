# ==============================================================================
# 文档名称: memex 移动网关契约（Android 远程接续）
# File Name: mobile-gateway-contract_v1.1.0-20261216232001.md
# File Path: /本地界面与云端授权部署权威设计/memex-shell/docs/mobile-gateway-contract_v1.1.0-20261216232001.md
# 版本: v1.1.0-20261216232001
# 更新时间: 2026-12-16 23:20:01 UTC+8
# 作者: Kerry（审定）· Memex chat（起草）
# 文档性质: 技术契约
# 项目: memex（BlueberryPie 通用壳，memex 首发）
# 参考实现: memex-mobile-core / memex-shell mobile_gateway
# 依据: 门1功能设计要素清单 v1.0.3-20261216231822 / 门2技术路线 v1.0.4-20261216231826 / memex登录与连接绑定关系-设计方案讨论纪要 v1.0.0-20261216183240 / 990-000E7 / A1_001 v2.8.7
# 总章节数: 7
# ==============================================================================

> 本契约为 memex Android chat-only 远程接续端的协议与移动 API 冻结基线（门3调整 C11 产出），替代 v1.0.0-20261216125921；核心变化：账号登录独立、双向扫码快捷登录、一登录一扫码一绑定、禁止持久化绑定/永久设备记录/长期重连 token、退出/关闭宿主/超时/撤销即解除、仅当前登录会话绑定有效期间允许 LAN/中继运行时连接。不含 memex code（SSH）/终端/代码编辑器/远程桌面/本地 QEMU。

## 一、协议版本与总则

- `protocolVersion = 2`（v1 旧客户端与新宿主不兼容，返回 `426 UPGRADE_REQUIRED`）；`coreVersion` 取 `memex-mobile-core` crate 版本；`appMinVersion` 由宿主配置返回。
- 所有移动接口路径前缀 `/api/mobile/v1/`；未列入白名单的路径/方法/查询参数一律拒绝。
- 请求体上限 72 KiB，响应上限 4 MiB；不转发 Cookie、重定向、hop-by-hop 头。
- 明文仅允许本机回环（`127.0.0.1`）；局域网/中继必须 TLS/WSS + 应用层 E2EE。
- 宿主锁定（WTS 锁屏/手动锁定/unknown）时返回 423 或只读语义；禁止伪造在线、禁止伪造已登录/已完成。
- 账号登录状态与当前登录会话绑定状态分离：未登录不得建立会话绑定；绑定解除不等于账号退出（另一端的账号会话不受影响）。

## 二、账号登录（两端独立）

### 2.1 登录方式

1. **手动账号登录**：两端各自提供账号表单（账号/密码或验证码等云端登录方式）；真实云端接口未上线时仅调试构建允许 `TestAuth` 且界面显式“测试模式”；生产构建不得伪造登录成功。
2. **Windows 未登录 -> 手机扫码同意登录**：
   - Windows 生成一次性登录二维码票据（`purpose=hostLogin`，TTL 120 秒，一次性，绑定随机 nonce）；
   - 已登录手机通过 `POST /auth/qr/approve` 提交确认（含 ticketId、nonce、设备签名）；Windows 轮询/查询票据状态变 `approved` 后完成本次账号登录；拒绝/过期返回相应状态；
   - 票据只用于本次登录授权，不传密码，不形成永久设备绑定；退出/过期即失效。
3. **手机未登录 -> 扫 Windows 登录二维码快捷登录**：
   - 已登录 Windows 展示登录二维码（`purpose=clientLogin`，TTL 120 秒，一次性）；
   - 手机扫码后提交 `POST /auth/qr/scan`（含 ticketId、nonce、设备公钥/签名）；Windows 端确认后手机账号登录成功；
   - 票据只用于本次登录，不形成永久绑定。
4. **登录状态各自维护**：两端独立保存账号会话（按登录机制保存，退出清除）；退出任一端不影响另一端账号会话；退出登录立即解除该端参与的当前登录会话绑定并清理会话凭据。

### 2.2 登录对象字段

- `LoginSession`：`loginSessionId, accountId, accountName, loggedIn(bool), loginMethod(manual|qrHostLogin|qrClientLogin), createdAt, expiresAt?`。
- `LoginQrTicket`：`ticketId, purpose(hostLogin|clientLogin), status(pending|approved|denied|expired), nonce, createdAt, expiresAt, approvedByDeviceFingerprint?`。
- 所有登录票据：TTL 120 秒（可配置但不大于 120 秒），一次性，重复使用/过期/拒绝必须失败；比对 nonce；不得在日志输出 token/密码。

## 三、会话绑定（一登录一扫码一绑定，禁止持久化）

- **定义**：当前登录会话绑定（SessionBinding）是手机在当前登录会话内接续 Windows 宿主的唯一允许关系；每次登录会话最多形成一次，由一次扫码 + 主机指纹核对 + 确认建立。
- **禁止持久化**：不写永久 `devices.json`；不保存长期 lookup token；不把绑定记录写入 Host 文件、SharedPreferences、DataStore 或 Android 文件；重启宿主/Android 后不得自动恢复旧绑定；临时使用电脑退出/关机/过期即解除。
- **解除触发**：任一端退出登录、关闭宿主、登录会话结束、绑定超时（由契约配置，建议 30 分钟无活动或按登录会话结束）或主动撤销（`POST /session-binding/revoke`）→ 双方立即解除绑定、清除会话绑定状态、关闭/失效中继房间与 LAN 会话通道，后续请求返回 `409 BINDING_REQUIRED` 或 `401 LOGIN_REQUIRED`。
- **绑定字段**：`sessionBindingId, loginSessionId, hostId, hostName, hostPlatform("windows"), hostFingerprint, deviceId(会话内临时), deviceModel, deviceFingerprint, relayUrl?, onlineState(online|offline|locked|unknown), boundAt, state(active|revoked)`；仅内存/会话态。
- **扫码绑定**：当前登录会话内生成一次性 pair payload（二维码/配对码）；`pairToken` 32 字节随机、一次性、120 秒过期；由主机身份签名；字段：`v, protocolVersion, hostId, hostName, hostPubKey(base64), hostFingerprint, tlsCertFingerprint, lanEndpoints[], relayUrl?, pairToken, expiresAt, nonce, loginSessionId?`；手机核对主机指纹（用户确认）→ 用设备私钥签 `transcript = v || protocolVersion || hostPubKey || devicePubKey || nonce || pairToken` → 主机验签、校验票据未过期未使用、当前登录会话有效；成功返回会话绑定并立即作废票据；过期/重用/指纹不符/签名失败拒绝并写 `audit.jsonl`。
- **TLS 与身份**：主机身份 Ed25519 密钥（凭据库 `service=memex-shell,user=host-identity`）可保留用于本机身份；LAN TLS 证书可随宿主进程会话生成，会话结束失效，不承诺跨会话固定指纹；手机按当前二维码配对包核对当前会话主机指纹；不信任中继房间身份本身。
- **设备密钥**：手机设备密钥存 Android Keystore P-256；私钥不导出、不进日志；仅用于当前会话签名/握手，不构成持久绑定。

## 四、加密握手与帧

- 每连接临时 X25519 ECDH；握手 transcript 包含协议版本（2）、主机/设备公钥、双方临时公钥、nonce、模式（lan/relay）、loginSessionId；双方以身份密钥签名。
- `HKDF-SHA256(sharedSecret, salt=transcriptHash, info="memex-mobile/v2/a2h"|"h2a")` 派生双向 32 字节密钥。
- `MobileEnvelope`：`{v, kind, seq, sessionId, nonce, ciphertext}`；AES-256-GCM，AAD=`v|kind|seq|sessionId|direction`；seq 单调递增，拒绝重放/回退；密文 base64。
- 中继只转发密文帧；主机与手机双向验签/固定当前会话指纹；中继房间仅在当前登录会话绑定有效时存在，绑定解除/宿主退出立即失效；中继不保存内容、不保存长期 lookup token。

## 五、移动 API 白名单

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/mobile/v1/auth/manual` | 手动账号登录（契约/调试替身；生产接云端） |
| POST | `/api/mobile/v1/auth/logout` | 退出登录；解除本端参与的当前会话绑定并清理会话凭据 |
| POST | `/api/mobile/v1/auth/qr/create` | 生成登录二维码票据（hostLogin/clientLogin） |
| GET | `/api/mobile/v1/auth/qr/{ticketId}` | 查询登录票据状态 |
| POST | `/api/mobile/v1/auth/qr/approve` | 已登录手机扫码同意 Windows 登录 |
| POST | `/api/mobile/v1/auth/qr/scan` | 手机扫 Windows 登录二维码快捷登录（待 Windows 端确认） |
| GET | `/api/mobile/v1/session-binding/status` | 查询当前登录会话绑定状态 |
| POST | `/api/mobile/v1/pair/confirm` | 建立当前登录会话扫码绑定（仅当前会话；不写永久设备记录） |
| POST | `/api/mobile/v1/session-binding/revoke` | 解除当前登录会话绑定（退出/超时/主动撤销同清理路径） |
| GET | `/api/mobile/v1/host/status` | 宿主版本/协议版本/在线/锁定/可用模式/登录状态/当前会话绑定状态/中继配置状态 |
| GET/POST | `/api/mobile/v1/sessions` | 会话列表 / 新建 chat 会话 |
| GET | `/api/mobile/v1/sessions/{uuid}` | 会话详情 |
| GET | `/api/mobile/v1/sessions/{uuid}/events?after=<seq>` | 增量事件 |
| POST | `/api/mobile/v1/sessions/{uuid}/messages` | 发送消息（`clientMessageId` 幂等） |
| POST | `/api/mobile/v1/sessions/{uuid}/stop` | 停止本轮 |
| POST | `/api/mobile/v1/sessions/{uuid}/approval` | 一次性审批 `{approvalId, allow}` |
| GET | `/api/mobile/v1/sessions/{uuid}/log-summary` | 只读脱敏日志摘要 |
| GET | `/api/mobile/v1/notifications` | 应用内通知 |
| POST | `/api/mobile/v1/device/ping` | 当前会话心跳（更新会话内 lastSeen；不写永久设备记录） |

**移除（废止）**：永久设备登记/设备列表/跨会话撤销、长期 lookup token、旧 v1 语义。旧 `/api/mobile/v1/device/*` 永久设备管理接口不再提供；未列路径/方法一律拒绝。禁止：SSH/PTY/终端/任意 shell/文件系统读写/端口转发/远程桌面/远程浏览器/代码编辑器接口。

## 六、数据模型与错误码

- `HostStatus` 增补：`protocolVersion(2), loggedIn(bool), accountId?, loginSessionId?, sessionBound(bool), bindingState(none|active|revoked), appMinVersion`。
- `HostStatus.locked`：`false/true/unknown`；`onlineState` 如实反映，不伪造。
- `Session`、`Message`、`Approval`、`Notification`、`LogSummary` 字段沿用原契约；会话/消息/审批仅在当前登录会话绑定有效时允许写操作（绑定解除后只读缓存/离线草稿或拒绝写）。
- 错误码：`400 BAD_REQUEST`、`401 UNAUTHENTICATED`、`403 FORBIDDEN`、`404 NOT_FOUND`、`409 CONFLICT`、`413 PAYLOAD_TOO_LARGE`、`423 HOST_LOCKED`、`426 UPGRADE_REQUIRED`（协议/版本不兼容，含旧 protocolVersion=1）、`429 RATE_LIMITED`、`500 INTERNAL`；业务错误扩展：`LOGIN_REQUIRED`（未登录）、`LOGIN_TICKET_EXPIRED`、`LOGIN_TICKET_USED`、`LOGIN_TICKET_DENIED`、`BINDING_REQUIRED`（无当前会话绑定）、`BINDING_REVOKED`、`BINDING_EXPIRED`、`PAIR_EXPIRED`、`PAIR_USED`。
- 审批：只允许一次；`high` 风险仅 Windows 本地确认；过期/已处理返回最新状态；审计 `audit.jsonl` 记录 `mobile_login`/`mobile_logout`/`mobile_session_bind`/`mobile_session_unbind`/`mobile_approval_allow`/`mobile_approval_deny`；不修改全局 `writeAuthorized`。

## 七、版本协商与兼容

- 握手携带 `protocolVersion(2)` 与 `coreVersion`；`host/status` 返回 `protocolVersion/appMinVersion/hostVersion`；旧 v1 客户端/宿主返回 `426 UPGRADE_REQUIRED` 并在宿主 UI 提示升级。
- 绑定记录不持久化：宿主/Android 重启后 `sessionBound=false`、`bindingState=none`，必须重新登录并在当前会话重新扫码绑定。
- 端点/字段变更须升 `memex-mobile-core` 版本并同步本契约；双端共享测试向量必须一致；契约未冻结前不得继续 C12 之后实现。

## 版本历史

| 版本 | 时间 | 变更 |
|---|---|---|
| v1.1.0-20261216232001 | 2026-12-16 23:20:01 UTC+8 | C11 契约修订冻结：protocolVersion 升至 2；新增账号登录独立与双向扫码登录接口/票据模型；新增当前登录会话绑定语义（一登录一扫码一绑定、禁止持久化、不写 devices.json、不保存长期重连 token、退出/关闭/超时/撤销即解除）；更新 API 白名单、HostStatus/错误码、加密握手 info 版本、TLS 会话级、中继房间会话内有效、移除永久设备登记/列表/撤销与长期 lookup token；头尾作者改为 Memex chat |
| v1.0.0-20261216125921 | 2026-12-16 12:59:21 UTC+8 | 初始版本：覆盖 C1–C10 的协议/配对/加密/API/错误码/版本协商基线 |

# ==============================================================================
# 文档尾部标注
# 文档名称: memex 移动网关契约（Android 远程接续）
# 版本: v1.1.0-20261216232001
# 更新时间: 2026-12-16 23:20:01 UTC+8
# 作者: Kerry（审定）· Memex chat（起草）
# ==============================================================================
