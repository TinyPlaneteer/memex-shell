// ==============================================================================
// 模块名称: memex-mobile-core 共享协议核心
// 版本: v0.1.1-20261216232023
// 更新时间: 2026-12-16 23:20:23 UTC+8
// File Name: lib.rs
// File Path: /本地界面与云端授权部署权威设计/memex-mobile-core/src/lib.rs
// 项目: memex
// 基于: 门2技术路线 v1.0.4（方案 B）/ 移动网关契约 v1.1.0
// ==============================================================================

pub mod error;
pub mod protocol;
pub mod crypto;
pub mod pairing;
pub mod session_binding;
pub mod state;
pub mod ffi;

uniffi::setup_scaffolding!();

pub const PROTOCOL_VERSION: u32 = 2;
pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");
