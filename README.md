# memex-shell

memex 壳启动器（Windows / Tauri 2）开源仓库。

## 这个仓库包含什么

- `src/`：壳启动器界面（原生 HTML/CSS/JavaScript）；
- `src-tauri/`：Tauri 2 壳本体，含启动校验、日志控制台、镜像安装/更新/重置、隔离环境页与手机接续移动网关（`mobile_gateway/`）；
- `memex-mobile-core/`：壳与移动端共享的 Rust 协议核心（`mobile_gateway` 的编译依赖）；
- `docs/`：移动网关契约文档。

## 不包含什么（闭源部分）

本仓库只开源壳启动器及其编译所需的共享协议核心。以下内容不在本仓库、也不随本仓库分发：

- memex 本地会话界面与设置界面的产品实现；
- 云端账号/认证服务、模型代理与计量、订阅/Credits/支付、后台管理系统；
- Android 远程接续端客户端与应用打包产物；
- 云端密钥、支付密钥、内部部署配置与运行数据。

壳启动器中的 TestAuth / TestRunner 为显式测试替身，仅用于开发与测试，不代表已接入真实云端服务。

## 构建与运行

环境要求：Windows 10/11 x64、Rust（stable）、Node.js 22+、Tauri 2 CLI、WebView2 Runtime。逐步说明见 [BUILD.md](BUILD.md)。

快速命令：

```bash
npm ci
cargo test --manifest-path src-tauri/Cargo.toml mobile_gateway
cargo build --release -j 1 --manifest-path src-tauri/Cargo.toml
npx tauri build
```

## 下载与校验

- 正式发布与源码归档见本仓库 Releases 页面；
- 未签名预览包命名带 `-unsigned`，Windows 可能提示“未知发布者”，请核对随附的 `SHA256SUMS` 后手动安装；
- 自动更新仅对已签名版本启用。

## 许可

本项目采用 [MIT License](LICENSE)。第三方依赖许可见 [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) 与 [NOTICE](NOTICE)。

代码开源不包含商标/品牌授权；BlueberryPie、memex 名称与标识归其权利人所有。本项目为独立项目，与任何第三方无隶属关系。

## 参与

提交问题或建议前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)；安全相关问题请按 [SECURITY.md](SECURITY.md) 私下报告。
