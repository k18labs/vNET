//! Optional Memguard process-wide allocator integration.
//!
//! The feature is disabled by default. Enabling it requires the native Memguard
//! shared library to be available at link and runtime. The runtime intentionally
//! stays alive until process exit so global allocations cannot outlive shutdown.

use std::sync::OnceLock;

use memguard::{MemguardGlobal, Profile, Runtime};

#[global_allocator]
static GLOBAL: MemguardGlobal = MemguardGlobal;

static RUNTIME: OnceLock<Runtime> = OnceLock::new();

pub fn initialize() -> anyhow::Result<()> {
    let runtime = Runtime::new(Profile::Balanced)?;
    RUNTIME
        .set(runtime)
        .map_err(|_| anyhow::anyhow!("Memguard runtime was already initialized"))
}
