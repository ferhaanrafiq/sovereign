use zeroize::Zeroizing;

use crate::keys::algorithm::Algorithm;


pub struct DerivedSeed<Alg: Algorithm> {
    pub meta: KeyDerivationMeta,
    pub seed: Zeroizing<Alg::SeedBytes>,
    pub _marker: core::marker::PhantomData<Alg>,
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyScope {
    Root,
    Operational,
}

impl KeyScope {
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Root => b"root",
            Self::Operational => b"op",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyPurpose {
    Signing,
    SymmetricEncryption,
    AsymmetricEncryption,
}

impl KeyPurpose {
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Signing => b"signing",
            Self::SymmetricEncryption => b"symmetric",
            Self::AsymmetricEncryption => b"asymmetric",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyDerivationMeta {
    pub scope: KeyScope,
    pub purpose: KeyPurpose,
    pub version: u16,
    pub epoch: u32,
}

impl KeyDerivationMeta {
    pub fn to_info_bytes(&self) -> Vec<u8> {
        let scope_bytes = self.scope.as_bytes();
        let purpose_bytes = self.purpose.as_bytes();

        let mut info = Vec::with_capacity(
            9 + 2 + scope_bytes.len() + 2 + purpose_bytes.len() + 2 + 4,
        );
        info.extend_from_slice(b"sovereign");

        info.extend_from_slice(&(scope_bytes.len() as u16).to_le_bytes());
        info.extend_from_slice(scope_bytes);

        info.extend_from_slice(&(purpose_bytes.len() as u16).to_le_bytes());
        info.extend_from_slice(purpose_bytes);

        info.extend_from_slice(&self.version.to_le_bytes());
        info.extend_from_slice(&self.epoch.to_le_bytes());

        info
    }
}