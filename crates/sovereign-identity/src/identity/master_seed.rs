use zeroize::Zeroizing;

use crate::error::IdentityError;



#[derive(Debug, Clone)]
pub struct MasterSeed {
    material: Zeroizing<[u8; 64]>,
}

impl MasterSeed {
    pub fn generate() -> Result<Self, IdentityError> {
        let mut material = Zeroizing::new([0u8; 64]);
        getrandom::fill(material.as_mut()).map_err(|_| IdentityError::RandomnessGenerationFailed("Master Seed generation error"))?;
        Ok(Self { material })
    }

    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        Self {
            material: Zeroizing::new(bytes),
        }
    }

    pub fn material(&self) -> &Zeroizing<[u8; 64]> {
        &self.material
    }

    pub fn as_bytes(&self) -> &[u8] {
        &*self.material
    }
}