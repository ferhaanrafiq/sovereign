mod keys;
mod error;
mod identity;
mod utils;
use sovereign_identity::identity::identity::{Identity, OperationalKeys, RootAuthority};
use sovereign_identity::keys::derivation::utils::derive_keygen_seed_hkdf_sha3_512;
use sovereign_identity::keys::key::{KeyPair, Key};
use sovereign_identity::keys::role::{Public, Private, Secret};
use sovereign_identity::keys::algorithm::{Algorithm, AsymmetricAlgorithm, MlDsa87, MlKem1024, XChaCha20Poly1305};
use sovereign_identity::identity::key_derivation_meta::{DerivedSeed, KeyDerivationMeta, KeyPurpose, KeyScope};
use sovereign_identity::identity::master_seed::MasterSeed;
use zeroize::Zeroizing;


fn main() {
    
}
 
