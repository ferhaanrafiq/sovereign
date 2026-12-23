use ml_kem::{DecapsulationKey, ExpandedKeyEncoding, KeyExport, MlKem1024, Seed};
use zeroize::{Zeroize, Zeroizing};

use crate::error::IdentityError;
use crate::identity::{key_derivation_meta::KeyDerivationMeta, master_seed::MasterSeed};
use crate::keys::algorithm::MlKem1024 as AlgoMlKem1024;
use crate::keys::derivation::utils::derive_keygen_seed_hkdf_sha3_512;
use crate::keys::key::{Key, KeyPair};
use crate::keys::role::{Private, Public};

impl KeyPair<AlgoMlKem1024> {
    pub fn derive(
        master_seed: &MasterSeed,
        meta: &KeyDerivationMeta,
    ) -> Result<Self, IdentityError> {
        let seed: Zeroizing<[u8; 64]> = derive_keygen_seed_hkdf_sha3_512::<64>(master_seed, meta)?;
        Ok(Self::from_seed(&seed))
    }

    pub fn from_seed(seed: &Zeroizing<[u8; 64]>) -> Self {
        Self {
            private: Key::<Private, AlgoMlKem1024>::from_seed(seed),
            public: Key::<Public, AlgoMlKem1024>::from_seed(seed),
        }
    }
}

impl Key<Public, AlgoMlKem1024> {
    pub fn derive(
        master_seed: &MasterSeed,
        meta: &KeyDerivationMeta,
    ) -> Result<Self, IdentityError> {
        let seed: Zeroizing<[u8; 64]> = derive_keygen_seed_hkdf_sha3_512::<64>(master_seed, meta)?;
        Ok(Self::from_seed(&seed))
    }

    pub fn from_seed(seed: &Zeroizing<[u8; 64]>) -> Self {
        let kem_seed: Seed = (**seed).into();
        let dk = DecapsulationKey::<MlKem1024>::from_seed(kem_seed);
        let ek = dk.encapsulation_key();
        let encoded_ek = ek.to_bytes();

        let mut public_buf = [0u8; 1568];
        public_buf.copy_from_slice(encoded_ek.as_slice());

        Key::<Public, AlgoMlKem1024>::new(public_buf)
    }
}

impl Key<Private, AlgoMlKem1024> {
    pub fn derive(
        master_seed: &MasterSeed,
        meta: &KeyDerivationMeta,
    ) -> Result<Self, IdentityError> {
        let seed: Zeroizing<[u8; 64]> = derive_keygen_seed_hkdf_sha3_512::<64>(master_seed, meta)?;
        Ok(Self::from_seed(&seed))
    }

    pub fn from_seed(seed: &Zeroizing<[u8; 64]>) -> Self {
        let kem_seed: Seed = (**seed).into();
        let dk = DecapsulationKey::<MlKem1024>::from_seed(kem_seed);
        let mut encoded_dk = dk.to_expanded_bytes();

        let mut private_buf = Zeroizing::new([0u8; 3168]);
        private_buf.copy_from_slice(encoded_dk.as_slice());
        encoded_dk.zeroize();

        Key::<Private, AlgoMlKem1024>::new(private_buf)
    }
}
