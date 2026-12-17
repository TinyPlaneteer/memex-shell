# 构建说明（BUILD）

## 1. 环境要求

- Windows 10 22H2 / Windows 11 x64
- Rust stable 工具链（`rustup`）
- Node.js 22+ 与 npm
- Microsoft Edge WebView2 Runtime（Windows 11 默认自带）
- Tauri 2 CLI（通过 `package.json` 的 devDependency `@tauri-apps/cli` 提供）
- NSIS 打包由 Tauri bundler 自动处理（首次构建会下载所需工具）

## 2. 获取依赖

```bash
npm ci
```

## 3. 测试

```bash
cargo test --manifest-path memex-mobile-core/Cargo.toml
cargo test --manifest-path src-tauri/Cargo.toml mobile_gateway
```

## 4. 构建壳

```bash
cargo build --release -j 1 --manifest-path src-tauri/Cargo.toml
```

## 5. 生成安装包

```bash
npx tauri build
```

产物默认位于 `src-tauri/target/release/bundle/nsis/`。如需生成未签名预览包，可按发布流程重命名并附带 `SHA256SUMS`。

## 6. 目录说明

```text
src/                    壳界面（index.html / main.js / styles.css）
src-tauri/              Tauri 2 工程（Rust 壳与 mobile_gateway）
memex-mobile-core/      共享 Rust 协议核心（路径依赖）
docs/                   移动网关契约文档
```

## 7. 常见问题

- 首次构建需要联网下载 Cargo/npm 依赖与 NSIS 工具；
- Windows 路径建议使用 ASCII 路径，避免部分工具链对中文路径敏感；
- 未签名构建在 SmartScreen 下可能显示“未知发布者”，属预期行为。
