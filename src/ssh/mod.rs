//! Checks for OpenSSH: key inventory, client version and capabilities, and
//! (in progress) the client's effective configuration.

pub mod capability;
pub mod classify;
pub mod client;
pub mod effective_config;
pub mod private_key;
pub mod pubkey;
pub mod scan;
pub mod version;
