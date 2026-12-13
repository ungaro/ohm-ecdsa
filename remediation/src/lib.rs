//! Isolated security-remediation profile.
//!
//! This crate deliberately exposes no legacy raw-record signing entry point.
//! It implements direct signed intents, positive in-memory presign provenance,
//! acknowledgement certificates, pre-release state transitions, scheduled
//! offline slots, and an isolated signed-reveal H-4 evidence token. It is
//! research code under review, not a secure deployment.

#![forbid(unsafe_code)]

pub mod broadcast;
pub mod distributed;
pub mod distributed_presign;
pub mod error;
pub mod evidence;
pub mod intent;
pub mod offline;
pub mod pedersen;
pub mod schedule;

pub use error::{RemediationError, Result};
