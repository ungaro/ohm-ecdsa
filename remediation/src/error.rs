//! Error type for the isolated remediation profile.

/// Errors are fail-closed transition failures; no error releases a share.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RemediationError {
    #[error("invalid parameters: {0}")]
    InvalidParams(&'static str),
    #[error("session admission refused: {0}")]
    Admission(&'static str),
    #[error("unknown or ineligible presignature")]
    UnknownRecord,
    #[error("duplicate or conflicting record/id binding")]
    RecordConflict,
    #[error("intent is invalid or not coordinator-signed")]
    InvalidIntent,
    #[error("presignature is already burned, acknowledged, or released")]
    Terminal,
    #[error("certificate is invalid or below the acknowledgement quorum")]
    InvalidCertificate,
    #[error("local authorization denied the message")]
    Unauthorized,
    #[error("release preconditions are not satisfied")]
    ReleaseDenied,
    #[error("not enough valid signature shares")]
    NotEnoughShares,
    #[error("invalid signature share from party {0}")]
    InvalidShare(usize),
    #[error("final ECDSA verification failed")]
    InvalidSignature,
    #[error("invalid or premature broadcast chain")]
    InvalidChain,
    #[error("offline protocol aborted: {0:?}")]
    ProtocolAbort(ohm_ecdsa::IdentifiableAbort),
    #[error("offline protocol aborted with dealt-share evidence: {abort:?}")]
    ProtocolAbortWithEvidence {
        abort: ohm_ecdsa::IdentifiableAbort,
        evidence: Box<crate::evidence::ScheduledDealtShareBlameToken>,
    },
    #[error("offline protocol failed: {0}")]
    Protocol(String),
}

pub type Result<T> = std::result::Result<T, RemediationError>;
