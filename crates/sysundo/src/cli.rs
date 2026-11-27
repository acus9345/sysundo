//! Command-line argument definitions (`clap` derive) matching the spec help text.

use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use sysundo_core::model::Kind;

#[derive(Debug, Parser)]
#[command(
    name = "sysundo",
    version = "0.1.0",
    about = "Undo for AI agents across the whole Windows system: files, registry, window layout and clipboard"
)]
pub struct Cli {
    /// Override the store directory (defaults to `%USERPROFILE%\.sysundo`).
    #[arg(long, global = true, value_name = "DIR")]
    pub store: Option<PathBuf>,

    /// Capture/restore tier (`auto` uses broker if reachable, otherwise falls back to Tier A).
    #[arg(long, global = true, value_enum, default_value_t = TierArg::Auto)]
    pub tier: TierArg,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TierArg {
    Auto,
    A,
    B,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KindArg {
    Fs,
    Reg,
    Windows,
    Clipboard,
    Processes,
}

impl From<KindArg> for Kind {
    fn from(value: KindArg) -> Self {
        match value {
            KindArg::Fs => Kind::Fs,
            KindArg::Reg => Kind::Reg,
            KindArg::Windows => Kind::Windows,
            KindArg::Clipboard => Kind::Clipboard,
            KindArg::Processes => Kind::Processes,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Mark now; agent process trees are attributed from here.
    Checkpoint {
        /// Optional human-readable checkpoint name.
        name: Option<String>,
        /// Agent/actor name to register (e.g. `claude`, `antigravity`).
        #[arg(long)]
        agent: Option<String>,
        /// Root PIDs for the actor (defaults to parent process PID when `--agent` is set).
        #[arg(long = "pid")]
        pids: Vec<u32>,
        /// Force a fresh VSS snapshot in Tier B instead of reusing one < 10 min old.
        #[arg(long)]
        force_snapshot: bool,
    },

    /// List checkpoints and applied undos.
    History {
        /// Maximum number of entries to show.
        #[arg(default_value_t = 20)]
        n: usize,
    },

    /// Preview (default) or apply (`--apply`) an undo back to a checkpoint.
    Undo {
        /// Checkpoint ID or name to restore to (defaults to latest checkpoint).
        #[arg(long)]
        to: Option<String>,
        /// Apply a previously previewed plan by ID (re-checks every fingerprint).
        #[arg(long)]
        plan: Option<String>,
        /// Execute the plan instead of previewing only.
        #[arg(long)]
        apply: bool,
        /// Include `Other` and `Unattributed` changes (default: agent-attributed only).
        #[arg(long)]
        all: bool,
        /// Limit to changes attributed to a specific actor.
        #[arg(long)]
        actor: Option<String>,
        /// Glob filter(s) on target paths / registry keys.
        #[arg(long = "only")]
        only: Vec<String>,
        /// Limit to one or more change kinds.
        #[arg(long = "kind", value_enum)]
        kinds: Vec<KindArg>,
        /// Override `Mixed`, `drift_before_checkpoint`, or fingerprint-drift blocks.
        #[arg(long)]
        force: bool,
        /// Allow posting `WM_CLOSE` to windows of newly started processes (never terminates).
        #[arg(long)]
        close_new: bool,
        /// Proceed even if a redo blob would exceed the 50 MB cap.
        #[arg(long)]
        no_redo: bool,
    },

    /// Put back what a previous undo replaced (preview by default; `--apply` runs).
    Redo {
        /// Plan ID to redo (defaults to the most recently applied undo).
        plan: Option<String>,
        /// Execute the redo instead of previewing only.
        #[arg(long)]
        apply: bool,
        /// Override fingerprint-drift blocks.
        #[arg(long)]
        force: bool,
    },

    /// Show current tier, broker reachability, store size and latest checkpoint.
    Status,

    /// Run read-only diagnostics (broker, VSS service, NTFS volumes, diff area, store).
    Doctor,

    /// Enforce retention limits (7 days, 1 GB store, 50 MB blobs, 8 own snapshots).
    Gc,

    /// Elevated broker helper for whole-system Tier B coverage.
    Broker {
        #[command(subcommand)]
        action: BrokerAction,
    },

    /// Install agent SessionStart hooks and MCP server configuration.
    Hooks {
        #[command(subcommand)]
        action: HooksAction,
    },

    /// Run the Model Context Protocol (MCP) server on stdio.
    Mcp,
}

#[derive(Debug, Clone, Copy, Subcommand)]
pub enum BrokerAction {
    /// Install the elevated broker service (requests UAC).
    Install,
    /// Uninstall the broker service.
    Uninstall,
    /// Run the broker service loop (invoked by Windows SCM).
    Run,
}

#[derive(Debug, Subcommand)]
pub enum HooksAction {
    /// Add a SessionStart checkpoint hook and MCP entry for an agent CLI.
    Install {
        /// Which agent config to update.
        #[arg(value_enum)]
        target: HookTarget,
        /// Print the diff without writing the config file.
        #[arg(long)]
        dry_run: bool,
        /// Override the config file path (recommended for testing).
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookTarget {
    Claude,
    Gemini,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_spec_cli_invocations() {
        let c = Cli::try_parse_from([
            "sysundo",
            "checkpoint",
            "before-edit",
            "--agent",
            "claude",
            "--pid",
            "1234",
            "--pid",
            "5678",
        ])
        .unwrap();
        match c.command {
            Commands::Checkpoint {
                name, agent, pids, ..
            } => {
                assert_eq!(name.as_deref(), Some("before-edit"));
                assert_eq!(agent.as_deref(), Some("claude"));
                assert_eq!(pids, vec![1234, 5678]);
            }
            _ => panic!("expected checkpoint"),
        }

        let u = Cli::try_parse_from([
            "sysundo",
            "--tier",
            "a",
            "--json",
            "undo",
            "--to",
            "cp-1",
            "--all",
            "--only",
            "*.rs",
            "--kind",
            "fs",
            "--kind",
            "windows",
        ])
        .unwrap();
        assert_eq!(u.tier, TierArg::A);
        assert!(u.json);
        match u.command {
            Commands::Undo {
                to,
                all,
                only,
                kinds,
                apply,
                ..
            } => {
                assert_eq!(to.as_deref(), Some("cp-1"));
                assert!(all);
                assert!(!apply);
                assert_eq!(only, vec!["*.rs"]);
                assert_eq!(kinds, vec![KindArg::Fs, KindArg::Windows]);
            }
            _ => panic!("expected undo"),
        }

        let ua = Cli::try_parse_from([
            "sysundo",
            "undo",
            "--plan",
            "plan-9",
            "--apply",
            "--force",
            "--close-new",
        ])
        .unwrap();
        match ua.command {
            Commands::Undo {
                plan,
                apply,
                force,
                close_new,
                ..
            } => {
                assert_eq!(plan.as_deref(), Some("plan-9"));
                assert!(apply && force && close_new);
            }
            _ => panic!("expected undo"),
        }

        let h = Cli::try_parse_from(["sysundo", "hooks", "install", "claude", "--dry-run"])
            .unwrap();
        assert!(matches!(
            h.command,
            Commands::Hooks {
                action: HooksAction::Install {
                    target: HookTarget::Claude,
                    dry_run: true,
                    ..
                }
            }
        ));

        let m = Cli::try_parse_from(["sysundo", "mcp"]).unwrap();
        assert!(matches!(m.command, Commands::Mcp));

        let d = Cli::try_parse_from(["sysundo", "doctor"]).unwrap();
        assert!(matches!(d.command, Commands::Doctor));
    }
}
