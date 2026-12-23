use crate::identity::key_derivation_meta::DerivedSeed;
use crate::identity::master_seed::MasterSeed;
use crate::keys::algorithm::{ MlDsa87, MlKem1024, XChaCha20Poly1305};


pub struct RootAuthority {
    pub signing: DerivedSeed<MlDsa87>,
    pub symmetric_encryption: DerivedSeed<XChaCha20Poly1305>
}

pub struct OperationalKeys {
    pub signing: DerivedSeed<MlDsa87>,
    pub symmetric_encryption: DerivedSeed<XChaCha20Poly1305>,
    pub asymmetric_encryption: DerivedSeed<MlKem1024>,
}

pub struct Identity {
    pub master_seed: MasterSeed,
    pub root: RootAuthority,
    pub operational: OperationalKeys,
}

