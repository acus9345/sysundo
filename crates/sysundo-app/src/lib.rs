//! S5a. Window layout (EnumWindows + GetWindowPlacement), clipboard formats, processes started
//! since the checkpoint, read-only deskcrew log bridge. Restores never activate a window (ADR-008).
//! Implements `ChangeSource` + `Restorer` for Windows/Clipboard/Processes. See spec §S5.
