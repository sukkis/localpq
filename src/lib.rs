//! localpq: checks whether the local machine is ready for post-quantum
//! cryptography and tells the user what, if anything, to do about it.
//!
//! The library runs the checks and returns findings; the binary prints them
//! and turns them into an exit code.

pub mod audit;
pub mod base64;
pub mod cli;
pub mod finding;
pub mod platform;
pub mod report;
pub mod ssh;

#[cfg(test)]
mod test_support;
