use zeroize::{Zeroize};



#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AlgorithmId {
    MlDsa87 = 0x01,
    MlKem1024 = 0x02,
    XChaCha20Poly1305 = 0x10,
}

// 1. Base trait: only what EVERY algorithm shares
pub trait Algorithm {
    const ID: AlgorithmId;
    type SeedBytes: AsRef<[u8]> + AsMut<[u8]> + Zeroize;
}

// 2. Asymmetric algorithms ONLY define Public + Private
pub trait AsymmetricAlgorithm: Algorithm {
    type PublicBytes: AsRef<[u8]> + AsMut<[u8]>;
    type PrivateBytes: AsRef<[u8]> + AsMut<[u8]> + Zeroize;
}

// 3. Symmetric algorithms ONLY define Secret
pub trait SymmetricAlgorithm: Algorithm {
    type SecretBytes: AsRef<[u8]> + AsMut<[u8]> + Zeroize;
}



// Concrete algorithms
pub struct MlDsa87;
pub struct MlKem1024;
pub struct XChaCha20Poly1305;


impl Algorithm for MlDsa87 {
    const ID: AlgorithmId = AlgorithmId::MlDsa87;
    type SeedBytes = [u8; 32];
}
impl AsymmetricAlgorithm for MlDsa87 {
    type PublicBytes = [u8; 2592];
    type PrivateBytes = [u8; 4896];
}

impl Algorithm for MlKem1024 {
    const ID: AlgorithmId = AlgorithmId::MlKem1024;
    type SeedBytes = [u8; 64];
}

impl AsymmetricAlgorithm for MlKem1024 {
    type PublicBytes = [u8; 1568];
    type PrivateBytes = [u8; 3168];
}

impl Algorithm for XChaCha20Poly1305 {
    const ID: AlgorithmId = AlgorithmId::XChaCha20Poly1305;
    type SeedBytes = [u8; 32];
}

impl SymmetricAlgorithm for XChaCha20Poly1305 {
    type SecretBytes = [u8; 32];
}