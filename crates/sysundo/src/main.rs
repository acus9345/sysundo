//! S5b. CLI, MCP stdio server, hook installers, doctor. See spec `01-Projects/Sysundo.md` §S5.

const HELP: &str = "\
sysundo 0.1.0 - undo for AI agents across the whole Windows system

sysundo checkpoint [NAME] [--agent NAME] [--pid PID]...   mark now; agent trees are attributed from here
sysundo history [n]                                        checkpoints and applied undos
sysundo undo [--to CHECKPOINT] [--all] [--only GLOB]... [--kind fs|reg|windows|clipboard|processes]
             PREVIEW (default): what would be restored, with class and why steps are blocked
sysundo undo --plan ID --apply [--force] [--close-new]     run a previewed plan (re-checks every step)
sysundo redo [PLAN] [--apply]                              put back what an undo replaced
sysundo status | doctor | gc
sysundo broker install | uninstall | run                   elevated helper for whole-system coverage (Tier B)
sysundo hooks install claude|gemini [--dry-run]            checkpoint automatically when an agent session starts
sysundo mcp                                                MCP server on stdio";

fn main() {
    println!("{HELP}");
}
