use crate::primitives::provider::hpke_rs::{HpkePrivateKey, HpkePublicKey};
use crate::primitives::provider::kem::{PrivateKey, PublicKey};
use rand_core::{CryptoRng, RngCore};

const DH_AKEM_PUBLIC_KEY_LEN: usize = crate::primitives::provider::curve25519::PK_LEN;
const DH_AKEM_PRIVATE_KEY_LEN: usize = crate::primitives::provider::curve25519::SK_LEN;
pub(crate) const DH_AKEM_SECRET_LEN: usize = crate::primitives::provider::curve25519::LEN_DH_SHARE;
pub(crate) const DH_AKEM_ENCAPS_SECRET_LEN: usize =
    crate::primitives::provider::curve25519::LEN_DH_SHARE;
const DH_AKEM_SEED_LEN: usize = DH_AKEM_PRIVATE_KEY_LEN;

/// An DH-AKEM public key.
#[derive(Debug, Clone)]
pub(crate) struct DhAkemPublicKey([u8; DH_AKEM_PUBLIC_KEY_LEN]);

/// An DH-AKEM private key.
#[derive(Debug, Clone)]
#[cfg_attr(not(hax), derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop))]
pub(crate) struct DhAkemPrivateKey([u8; DH_AKEM_PRIVATE_KEY_LEN]);

/// An DH-AKEM shared secret.
#[derive(Debug, Clone)]
#[cfg_attr(not(hax), derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop))]
pub(crate) struct DhAkemSecret([u8; DH_AKEM_SECRET_LEN]);

impl DhAkemPublicKey {
    pub(crate) const LEN: usize = DH_AKEM_PUBLIC_KEY_LEN;

    pub(crate) fn as_bytes(&self) -> &[u8; DH_AKEM_PUBLIC_KEY_LEN] {
        &self.0
    }

    pub(crate) fn from_bytes(bytes: [u8; DH_AKEM_PUBLIC_KEY_LEN]) -> Self {
        Self(bytes)
    }
}

impl DhAkemPrivateKey {
    pub(crate) const LEN: usize = DH_AKEM_PRIVATE_KEY_LEN;
    pub(crate) const SEED_LEN: usize = DH_AKEM_SEED_LEN;

    pub(crate) fn as_bytes(&self) -> &[u8; DH_AKEM_PRIVATE_KEY_LEN] {
        &self.0
    }

    pub(crate) fn from_bytes(bytes: [u8; DH_AKEM_PRIVATE_KEY_LEN]) -> Self {
        Self(bytes)
    }
}

impl DhAkemSecret {
    pub(crate) fn as_bytes(&self) -> &[u8; DH_AKEM_SECRET_LEN] {
        &self.0
    }

    pub(crate) fn from_bytes(bytes: [u8; DH_AKEM_SECRET_LEN]) -> Self {
        Self(bytes)
    }
}

/// Clamp a scalar to ensure it's a valid X25519 scalar.
fn clamp(scalar: &mut [u8; 32]) {
    // Clear the 3 least significant bits of the first byte
    scalar[0] &= 248u8;
    // Clear the most significant bit of the last byte
    scalar[31] &= 127u8;
    // Set the second most significant bit of the last byte
    scalar[31] |= 64u8;
}

/// Generate DH-AKEM keypair from external randomness
/// FOR TEST PURPOSES ONLY
pub(crate) fn deterministic_keygen(
    mut randomness: [u8; DH_AKEM_SEED_LEN],
) -> Result<(DhAkemPrivateKey, DhAkemPublicKey), anyhow::Error> {
    use crate::primitives::provider::kem::{Algorithm, key_gen_derand};

    // Note that the key_gen_derand function expects the seed to be a valid scalar for X25519
    clamp(&mut randomness);

    let (sk, pk) = key_gen_derand(Algorithm::X25519, &randomness)
        .map_err(|e| anyhow::anyhow!("DH-AKEM deterministic key generation failed: {:?}", e))?;

    typed(sk, pk)
}

impl From<DhAkemPrivateKey> for HpkePrivateKey {
    fn from(sk: DhAkemPrivateKey) -> Self {
        HpkePrivateKey::from(sk.0.to_vec())
    }
}

impl From<DhAkemPublicKey> for HpkePublicKey {
    fn from(pk: DhAkemPublicKey) -> Self {
        HpkePublicKey::from(pk.0.to_vec())
    }
}

#[cfg_attr(hax, hax_lib::fstar::verification_status(lax))]
/// Helper, convert libcrux type to our key types
fn typed(
    sk: PrivateKey,
    pk: PublicKey,
) -> Result<(DhAkemPrivateKey, DhAkemPublicKey), anyhow::Error> {
    // Convert to our types
    let private_key_bytes = sk.encode();
    let public_key_bytes = pk.encode();

    // Validate key sizes (X25519 should have consistent sizes)
    if private_key_bytes.len() != DH_AKEM_PRIVATE_KEY_LEN
        || public_key_bytes.len() != DH_AKEM_PUBLIC_KEY_LEN
    {
        // 1. This branch is skipped if the conditions are met dynamically.
        //
        // 2. Implication: this branch is *unreachable* based on the
        //    postconditions of `encode()` assumed (in the stub) or subsequently
        //    proven (by the crate itself).
        //
        // 3. Implication: this conditional and the error-handling below are
        //    unnecessary if the postconditions of `encode()` are proven (by the
        //    crate itself), and this function can return `(private_key,
        //    public_key)` directly, without wrapping it in a `Result`.
        return Err(anyhow::anyhow!(
            "Unexpected DH-AKEM key sizes: private={}, public={}",
            private_key_bytes.len(),
            public_key_bytes.len()
        ));
    }

    let private_key = DhAkemPrivateKey::from_bytes(
        private_key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("Failed to convert private key bytes"))?,
    );
    let public_key = DhAkemPublicKey::from_bytes(
        public_key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("Failed to convert public key bytes"))?,
    );

    Ok((private_key, public_key))
}

/// Generate a new DH-AKEM key pair using libcrux_kem
pub(crate) fn generate_dh_akem_keypair<R: RngCore + CryptoRng>(
    rng: &mut R,
) -> Result<(DhAkemPrivateKey, DhAkemPublicKey), anyhow::Error> {
    use crate::primitives::provider::kem::{Algorithm, key_gen};

    // Generate DH-AKEM keypair using libcrux_kem with X25519
    let (sk, pk) = key_gen(Algorithm::X25519, rng)
        .map_err(|e| anyhow::anyhow!("DH-AKEM key generation failed: {:?}", e))?;
    typed(sk, pk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    #[test]
    fn test_dh_akem_secrets_zeroize() {
        use zeroize::{Zeroize, ZeroizeOnDrop};
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

        assert_zeroize_on_drop::<DhAkemPrivateKey>();
        let mut secret = DhAkemPrivateKey::from_bytes([0xa5; DH_AKEM_PRIVATE_KEY_LEN]);
        assert_ne!(secret.as_bytes(), &[0u8; DH_AKEM_PRIVATE_KEY_LEN]);
        secret.zeroize();
        assert_eq!(secret.as_bytes(), &[0u8; DH_AKEM_PRIVATE_KEY_LEN]);

        assert_zeroize_on_drop::<DhAkemSecret>();
        let mut secret = DhAkemSecret::from_bytes([0xa5; DH_AKEM_SECRET_LEN]);
        assert_ne!(secret.as_bytes(), &[0u8; DH_AKEM_SECRET_LEN]);
        secret.zeroize();
        assert_eq!(secret.as_bytes(), &[0u8; DH_AKEM_SECRET_LEN]);
    }

    #[test]
    fn test_dh_akem_key_generation() {
        let mut rng = ChaCha20Rng::seed_from_u64(42);

        let (private_key, public_key) =
            generate_dh_akem_keypair(&mut rng).expect("Should generate DH-AKEM keypair");

        // Verify key sizes
        assert_eq!(private_key.as_bytes().len(), DH_AKEM_PRIVATE_KEY_LEN);
        assert_eq!(public_key.as_bytes().len(), DH_AKEM_PUBLIC_KEY_LEN);

        // Verify keys are different
        assert_ne!(private_key.as_bytes(), public_key.as_bytes());
    }

    #[test]
    fn test_dh_akem_key_serialization() {
        let mut rng = ChaCha20Rng::seed_from_u64(42);

        let (private_key, public_key) =
            generate_dh_akem_keypair(&mut rng).expect("Should generate DH-AKEM keypair");

        // Test round-trip serialization
        let private_bytes = *private_key.as_bytes();
        let public_bytes = *public_key.as_bytes();

        let reconstructed_private = DhAkemPrivateKey::from_bytes(private_bytes);
        let reconstructed_public = DhAkemPublicKey::from_bytes(public_bytes);

        assert_eq!(private_key.as_bytes(), reconstructed_private.as_bytes());
        assert_eq!(public_key.as_bytes(), reconstructed_public.as_bytes());
    }

    #[test]
    fn test_deterministic_keygen() {
        proptest!(|(randomness in proptest::array::uniform32(any::<u8>()).prop_filter("exclude zero", |arr| arr != &[0u8; 32]))| {
            let (private_key, public_key) = deterministic_keygen(randomness).unwrap();
        });
    }
}
