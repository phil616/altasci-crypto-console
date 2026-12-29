//! AltasCI密码学操作台的控制台引擎和内存文件系统。
pub mod completion;
pub mod console;
pub mod engine;
pub mod keytree;
pub mod syntax;
pub mod templates;
pub mod vault;
pub mod vfs;

/// Display name shared by the desktop, CLI and release metadata.
pub const APP_NAME: &str = env!("CARGO_PKG_DESCRIPTION");

/// Short label shared by the desktop and terminal. The integration test compares
/// it to the upstream CLI version built by native/build.sh.
pub const OPENSSL_LABEL: &str = "OpenSSL 4.1.1";
