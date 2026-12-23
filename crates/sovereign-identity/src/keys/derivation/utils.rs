use hkdf::Hkdf;
use sha3::Sha3_512;
use zeroize::Zeroizing;

use crate::{error::IdentityError, identity::{key_derivation_meta::KeyDerivationMeta, master_seed::MasterSeed}};





pub fn derive_keygen_seed_hkdf_sha3_512<const N: usize>(
    master_seed: &MasterSeed,
    meta: &KeyDerivationMeta,
) -> Result<Zeroizing<[u8; N]>, IdentityError> {
    // SHA3-512 output block size is 64 bytes; RFC 5869 limits HKDF expand to 255 * HashLen.
    const MAX_OKM_LEN: usize = 255 * 64;
    if N == 0 || N > MAX_OKM_LEN {
        return Err(IdentityError::InvalidDerivationLength(N));
    }

    let info = meta.to_info_bytes();
    let hk = Hkdf::<Sha3_512>::new(None, master_seed.as_bytes());

    let mut okm = Zeroizing::new([0u8; N]);
    hk.expand(&info, &mut *okm)
        .map_err(|_| IdentityError::InvalidDerivationLength(N))?;

    Ok(okm)
}
