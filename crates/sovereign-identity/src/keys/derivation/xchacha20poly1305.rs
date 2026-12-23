use zeroize::Zeroizing;

use crate::error::IdentityError;
use crate::identity::{key_derivation_meta::KeyDerivationMeta, master_seed::MasterSeed};
use crate::keys::algorithm::XChaCha20Poly1305 as AlgoXChaCha20Poly1305;
use crate::keys::derivation::utils::derive_keygen_seed_hkdf_sha3_512;
use crate::keys::key::Key;
use crate::keys::role::Secret;

impl Key<Secret, AlgoXChaCha20Poly1305> {
    pub fn derive(
        master_seed: &MasterSeed,
        meta: &KeyDerivationMeta,
    ) -> Result<Self, IdentityError> {
        let key_bytes: Zeroizing<[u8; 32]> =
            derive_keygen_seed_hkdf_sha3_512::<32>(master_seed, meta)?;

        Ok(Self::from_seed(&key_bytes))
    }

    pub fn from_seed(seed: &Zeroizing<[u8; 32]>) -> Self {
        let mut key_buf = Zeroizing::new([0u8; 32]);
        key_buf.copy_from_slice(seed.as_slice());

        Key::<Secret, AlgoXChaCha20Poly1305>::new(key_buf)
    }
}
