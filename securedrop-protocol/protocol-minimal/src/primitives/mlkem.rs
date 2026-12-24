use crate::primitives::provider::kem::{PrivateKey, PublicKey};
use crate::primitives::provider::mlkem::{KEY_GENERATION_SEED_SIZE, mlkem768};
use rand_core::{CryptoRng, RngCore};

// From NIST ML-KEM spec:
// https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf
// See Table 2 which shows k = 3 for ML-KEM-768 and
// Algorithm 19 which defines the size of the encap and decap keys in terms of k
const MLKEM768_PUBLIC_KEY_LEN: usize = 1184;
const MLKEM768_PRIVATE_KEY_LEN: usize = 2400;

pub(crate) const LEN_MLKEM_SHAREDSECRET_ENCAPS: usize = 1088;
const MLKEM768_SEED_LEN: usize = KEY_GENERATION_SEED_SIZE;

/// MLKEM-768 public key.
#[derive(Debug, Clone)]
pub(crate) struct MLKEM768PublicKey([u8; MLKEM768_PUBLIC_KEY_LEN]);

/// MLKEM-768 private key.
#[derive(Debug, Clone)]
#[cfg_attr(not(hax), derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop))]
pub(crate) struct MLKEM768PrivateKey([u8; MLKEM768_PRIVATE_KEY_LEN]);

impl MLKEM768PublicKey {
    pub(crate) const LEN: usize = MLKEM768_PUBLIC_KEY_LEN;

    pub(crate) fn as_bytes(&self) -> &[u8; MLKEM768_PUBLIC_KEY_LEN] {
        &self.0
    }

    pub(crate) fn from_bytes(bytes: [u8; MLKEM768_PUBLIC_KEY_LEN]) -> Self {
        Self(bytes)
    }
}

impl MLKEM768PrivateKey {
    pub(crate) const LEN: usize = MLKEM768_PRIVATE_KEY_LEN;
    pub(crate) const SEED_LEN: usize = MLKEM768_SEED_LEN;

    pub(crate) fn as_bytes(&self) -> &[u8; MLKEM768_PRIVATE_KEY_LEN] {
        &self.0
    }

    pub(crate) fn from_bytes(bytes: [u8; MLKEM768_PRIVATE_KEY_LEN]) -> Self {
        Self(bytes)
    }
}

// TODO: this uses generate_key_pair from mlkem768 library, the other uses keygen derand
pub(crate) fn from_bytes(
    seed: [u8; KEY_GENERATION_SEED_SIZE],
) -> Result<(MLKEM768PrivateKey, MLKEM768PublicKey), anyhow::Error> {
    let (sk, pk) = mlkem768::generate_key_pair(seed).into_parts();
    let mlkem_encaps = MLKEM768PublicKey::from_bytes(*pk.as_slice());
    let mlkem_decaps = MLKEM768PrivateKey::from_bytes(*sk.as_slice());

    Ok((mlkem_decaps, mlkem_encaps))
}

/// Generate MLKEM-768 keypair from external randomness
/// FOR TEST PURPOSES ONLY
pub(crate) fn deterministic_keygen(
    randomness: [u8; KEY_GENERATION_SEED_SIZE],
) -> Result<(MLKEM768PrivateKey, MLKEM768PublicKey), anyhow::Error> {
    use crate::primitives::provider::kem::{Algorithm, key_gen_derand};

    // Generate MLKEM-768 keypair using libcrux_kem with deterministic randomness
    let (sk, pk) = key_gen_derand(Algorithm::MlKem768, &randomness)
        .map_err(|e| anyhow::anyhow!("MLKEM-768 deterministic key generation failed: {:?}", e))?;

    typed(sk, pk)
}

#[cfg_attr(hax, hax_lib::fstar::verification_status(lax))]
/// Helper, convert libcrux type to our key types
fn typed(
    sk: PrivateKey,
    pk: PublicKey,
) -> Result<(MLKEM768PrivateKey, MLKEM768PublicKey), anyhow::Error> {
    // Convert to our types
    let private_key_bytes = sk.encode();
    let public_key_bytes = pk.encode();

    // Validate key sizes (MLKEM-768 should have consistent sizes)
    if private_key_bytes.len() != MLKEM768_PRIVATE_KEY_LEN
        || public_key_bytes.len() != MLKEM768_PUBLIC_KEY_LEN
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
            "Unexpected MLKEM-768 key sizes: private={}, public={}",
            private_key_bytes.len(),
            public_key_bytes.len()
        ));
    }

    let private_key = MLKEM768PrivateKey::from_bytes(
        private_key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("Failed to convert private key bytes"))?,
    );
    let public_key = MLKEM768PublicKey::from_bytes(
        public_key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("Failed to convert public key bytes"))?,
    );

    Ok((private_key, public_key))
}

/// Generate a new MLKEM-768 keypair using libcrux_kem
pub(crate) fn generate_mlkem768_keypair<R: RngCore + CryptoRng>(
    rng: &mut R,
) -> Result<(MLKEM768PrivateKey, MLKEM768PublicKey), anyhow::Error> {
    use crate::primitives::provider::kem::{Algorithm, key_gen};

    // Generate MLKEM-768 keypair using libcrux_kem
    let (sk, pk) = key_gen(Algorithm::MlKem768, rng)
        .map_err(|e| anyhow::anyhow!("MLKEM-768 key generation failed: {:?}", e))?;

    typed(sk, pk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    #[test]
    fn test_mlkem768_private_key_zeroize() {
        use zeroize::{Zeroize, ZeroizeOnDrop};
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

        assert_zeroize_on_drop::<MLKEM768PrivateKey>();
        let mut secret = MLKEM768PrivateKey::from_bytes([0xa5; MLKEM768_PRIVATE_KEY_LEN]);
        assert_ne!(secret.as_bytes(), &[0u8; MLKEM768_PRIVATE_KEY_LEN]);
        secret.zeroize();
        assert_eq!(secret.as_bytes(), &[0u8; MLKEM768_PRIVATE_KEY_LEN]);
    }

    #[test]
    fn test_mlkem768_key_generation() {
        let mut rng = ChaCha20Rng::seed_from_u64(42);

        let (private_key, public_key) =
            generate_mlkem768_keypair(&mut rng).expect("Should generate MLKEM-768 keypair");

        // Verify key sizes
        assert_eq!(private_key.as_bytes().len(), MLKEM768_PRIVATE_KEY_LEN);
        assert_eq!(public_key.as_bytes().len(), MLKEM768_PUBLIC_KEY_LEN);

        // Verify keys are different (they have different sizes anyway)
        assert_ne!(private_key.as_bytes().len(), public_key.as_bytes().len());
    }

    #[test]
    fn test_mlkem768_key_serialization() {
        let mut rng = ChaCha20Rng::seed_from_u64(42);

        let (private_key, public_key) =
            generate_mlkem768_keypair(&mut rng).expect("Should generate MLKEM-768 keypair");

        // Test round-trip serialization
        let private_bytes = *private_key.as_bytes();
        let public_bytes = *public_key.as_bytes();

        let reconstructed_private = MLKEM768PrivateKey::from_bytes(private_bytes);
        let reconstructed_public = MLKEM768PublicKey::from_bytes(public_bytes);

        assert_eq!(private_key.as_bytes(), reconstructed_private.as_bytes());
        assert_eq!(public_key.as_bytes(), reconstructed_public.as_bytes());
    }
}
