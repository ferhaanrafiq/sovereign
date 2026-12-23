use zeroize::{Zeroizing};
use crate::keys::algorithm::{Algorithm, AsymmetricAlgorithm, SymmetricAlgorithm};



pub struct Public;
pub struct Private;
pub struct Secret;

pub trait KeyMaterial<Alg: Algorithm> {
    type Storage;
}

impl<Alg: AsymmetricAlgorithm> KeyMaterial<Alg> for Public {
    type Storage = Alg::PublicBytes;
}

impl<Alg: AsymmetricAlgorithm> KeyMaterial<Alg> for Private {
    type Storage = Zeroizing<Alg::PrivateBytes>;
} 

impl<Alg: SymmetricAlgorithm> KeyMaterial<Alg> for Secret {
    type Storage = Zeroizing<Alg::SecretBytes>;
}