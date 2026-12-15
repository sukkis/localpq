//! Checks for OpenSSH: key inventory, and the client's version, capabilities
//! and effective configuration.

pub mod capability;
pub mod classify;
pub mod client;
pub mod effective_config;
pub mod private_key;
pub mod pubkey;
pub mod scan;
pub mod version;
