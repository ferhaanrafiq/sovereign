use thiserror::Error;

use crate::{error, identity::key_derivation_meta::{KeyPurpose, KeyScope}};


#[derive(Debug, Error)]
pub enum IdentityError {
    /// OS CSPRNG failure when generating random entropy (e.g., a new `MasterSeed`).
    #[error("key generation failed: {0}")]
    KeyGenerationError(#[from] getrandom::Error),

    #[error("randomness generation failed: {0}")]
    RandomnessGenerationFailed(&'static str),

    /// Requested HKDF-SHA3-512 output length is 0 or exceeds 255 * 64 bytes.
    #[error("invalid key derivation output length: {0}")]
    InvalidDerivationLength(usize),

    /// Disallowed `(KeyScope, KeyPurpose)` combination (e.g., `Root` + `SymmetricEncryption`).
    #[error("invalid key derivation pair: scope={scope:?}, purpose={purpose:?}")]
    InvalidKeyDerivation {
        scope: KeyScope,
        purpose: KeyPurpose,
    },

    /// A raw slice or seed buffer didn't match the primitive's required byte length.
    #[error("invalid key length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },

    /// Backend primitive (`MlDsa87`, `MlKem1024`, `XChaCha20Poly1305`) rejected the derived seed/bytes.
    /// Intentionally omits raw bytes or inner debug strings to avoid leaking secrets.
    #[error("failed to construct key material from derived seed")]
    KeyConstructionFailed,

    /// Derived or stored metadata doesn't match the expected version/epoch.
    #[error("unsupported derivation version: {0}")]
    UnsupportedVersion(u16),

    /// Public bundle (`minicbor`) encoding/decoding or verification failures.
    #[error("failed to encode identity bundle")]
    BundleEncodeError,

    #[error("failed to decode identity bundle")]
    BundleDecodeError,

    #[error("signature verification failed")]
    SignatureVerificationFailed,
}
