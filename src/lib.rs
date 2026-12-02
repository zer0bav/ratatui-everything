//! ratatui-everything: open anything as a TUI.
//!
//! The `rte` binary is a thin CLI over this library. Every viewer can also run
//! headlessly (`snapshot`) and describe itself as JSON (`Viewer::inspect`), which is
//! what the MCP server and the benchmarks use.

pub mod analysis;
pub mod app;
pub mod detect;
pub mod mcp;
pub mod snapshot;
pub mod source;
pub mod theme;
pub mod viewer;
pub mod widgets;
