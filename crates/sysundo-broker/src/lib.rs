//! S3b. Windows service (`sysundo broker run`), named pipe server with a DACL for the interactive
//! user + Administrators, request dispatch to sysundo-snap / sysundo-etw, and caller-access checks
//! on every snapshot read. Never writes user files or registry. See spec §S3.
