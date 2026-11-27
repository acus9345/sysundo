//! S2. Broker side, runs elevated. VSS client-accessible snapshots (create/list/delete own, tagged),
//! USN journal marks and change reads on every fixed NTFS volume, snapshot file reads.
//! Implements `ChangeSource` for `Kind::Fs` (Tier B). See spec `01-Projects/Sysundo.md` §S2.
