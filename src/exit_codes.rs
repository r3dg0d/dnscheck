//! Process exit codes (see README "Exit codes"), following the PrivSec conventions.

pub const SUCCESS: i32 = 0;
pub const GENERAL_ERROR: i32 = 1;
/// Usage error (clap uses 2 as well).
pub const USAGE_ERROR: i32 = 2;
/// Finished, but a finding needs attention, evidence was unavailable, or
/// (for `changes`) an unexpected resolver change was detected.
pub const ATTENTION: i32 = 3;
pub const INTERRUPTED: i32 = 130;
