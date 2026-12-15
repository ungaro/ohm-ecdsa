//! Durability and key-material protection: the persistent presignature
//! store + transcript archive, AEAD sealing at rest, page-locked secrets, and
//! the scheduled profile's public-state snapshot journal.

pub mod locked;
pub mod persist;
pub mod scheduled;
pub mod seal;
