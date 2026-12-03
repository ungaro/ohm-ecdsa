//! Isolated C-1/H-1 remediation profile.
//!
//! This crate deliberately exposes no legacy raw-record signing entry point.
//! It implements direct signed intents, positive in-memory presign provenance,
//! acknowledgement certificates, pre-release state transitions, and scheduled
//! offline slots. It is research code under review, not a secure deployment.

#![forbid(unsafe_code)]

pub mod broadcast;
pub mod error;
pub mod intent;
pub mod offline;
pub mod schedule;

pub use error::{RemediationError, Result};
