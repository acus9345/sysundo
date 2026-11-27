//! Shared contract for every sysundo crate. Slice owners code against these types; change them
//! only through the core owner (S1) so the other crates keep compiling.
//!
//! Spec: Obsidian `01-Projects/Sysundo.md` (GITH-2).

pub mod denylist;
pub mod ids;
pub mod model;
pub mod plan;
pub mod protocol;
pub mod retention;
pub mod store;
pub mod traits;

pub use model::*;
