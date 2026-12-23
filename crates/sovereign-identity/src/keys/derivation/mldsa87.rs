use ml_dsa::{MlDsa87, SigningKey, Keypair};
use zeroize::{Zeroize, Zeroizing};

use crate::error::IdentityError;
use crate::identity::{key_derivation_meta::KeyDerivationMeta, master_seed::MasterSeed};
use crate::keys::algorithm::MlDsa87 as AlgoMlDsa87;
use crate::keys::derivation::utils::derive_keygen_seed_hkdf_sha3_512;
use crate::keys::key::{Key, KeyPair};
use crate::keys::role::{Private, Public};

impl KeyPair<AlgoMlDsa87> {
    pub fn derive(
        master_seed: &MasterSeed,
        meta: &KeyDerivationMeta,
    ) -> Result<Self, IdentityError> {
        let seed: Zeroizing<[u8; 32]> = derive_keygen_seed_hkdf_sha3_512::<32>(master_seed, meta)?;
        Ok(Self::from_seed(&seed))
    }

    pub fn from_seed(seed: &Zeroizing<[u8; 32]>) -> Self {
        Self {
            private: Key::<Private, AlgoMlDsa87>::from_seed(seed),
            public: Key::<Public, AlgoMlDsa87>::from_seed(seed),
        }
    }
}

impl Key<Public, AlgoMlDsa87> {
    pub fn derive(
        master_seed: &MasterSeed,
        meta: &KeyDerivationMeta,
    ) -> Result<Self, IdentityError> {
        let seed: Zeroizing<[u8; 32]> = derive_keygen_seed_hkdf_sha3_512::<32>(master_seed, meta)?;
        Ok(Self::from_seed(&seed))
    }

    pub fn from_seed(seed: &Zeroizing<[u8; 32]>) -> Self {
        let signing_key = SigningKey::<MlDsa87>::from_seed(&(**seed).into());
        let verifying_key = signing_key.verifying_key();

        let encoded_pk = verifying_key.encode();
        let mut public_buf = [0u8; 2592];
        public_buf.copy_from_slice(encoded_pk.as_slice());

        Key::<Public, AlgoMlDsa87>::new(public_buf)
    }
}

impl Key<Private, AlgoMlDsa87> {
    pub fn derive(
        master_seed: &MasterSeed,
        meta: &KeyDerivationMeta,
    ) -> Result<Self, IdentityError> {
        let seed: Zeroizing<[u8; 32]> = derive_keygen_seed_hkdf_sha3_512::<32>(master_seed, meta)?;
        Ok(Self::from_seed(&seed))
    }

    pub fn from_seed(seed: &Zeroizing<[u8; 32]>) -> Self {
        let signing_key = SigningKey::<MlDsa87>::from_seed(&(**seed).into());
        let mut encoded_sk = signing_key.expanded_key().to_expanded();

        let mut private_buf = Zeroizing::new([0u8; 4896]);
        private_buf.copy_from_slice(encoded_sk.as_slice());
        encoded_sk.zeroize();

        Key::<Private, AlgoMlDsa87>::new(private_buf)
    }
}
