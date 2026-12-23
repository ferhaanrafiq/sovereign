use core::marker::PhantomData;

use crate::keys::algorithm::{Algorithm, AsymmetricAlgorithm};
use crate::keys::role::{KeyMaterial, Public, Private};


pub struct Key<Role: KeyMaterial<Alg>, Alg: Algorithm> {
    pub material: Role::Storage, 
    pub _marker: PhantomData<(Role, Alg)>,
}

impl <Role: KeyMaterial<Alg>, Alg: Algorithm> Key<Role, Alg> {
    pub fn new(material: Role::Storage) -> Self {
        Key::<Role, Alg> { 
            material,
            _marker: core::marker::PhantomData
        } 
    }
}

// Only AsymmetricAlgorithms can ever form a KeyPair!
pub struct KeyPair<Alg: AsymmetricAlgorithm> {
    pub public: Key<Public, Alg>,
    pub private: Key<Private, Alg>,
}
