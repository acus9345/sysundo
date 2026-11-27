//! S4a. Runs with the caller's token. Tier A protected-scope manifests and baselines; restore
//! writer for both tiers (content, attributes, timestamps), redo blobs, Recycle Bin.
//! Implements `ChangeSource` (Tier A) and `Restorer` for `Kind::Fs`. See spec §S4.
