/// Import required crypto provider params.
/// Allows other modules to use crypto provider opaquely
///
pub mod curve25519 {

    pub(crate) const SK_LEN: usize = libcrux_curve25519::DK_LEN;

    pub(crate) const PK_LEN: usize = libcrux_curve25519::EK_LEN;

    pub(crate) const LEN_DH_SHARE: usize = libcrux_curve25519::SS_LEN;

    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) use libcrux_curve25519::secret_to_public;
}

/// ristretto255 [RFC 9496] backed by `curve25519-dalek`.
pub mod ristretto255 {

    #[cfg_attr(hax, hax_lib::opaque)]
    use curve25519_dalek::{RistrettoPoint, Scalar as DalekScalar, ristretto::CompressedRistretto};

    /// A canonically encoded scalar in $\mathbb{Z}_\ell$.
    pub(crate) const SK_LEN: usize = 32;

    /// A compressed group element.
    pub(crate) const PK_LEN: usize = 32;

    /// Uniform bytes needed to sample a scalar.
    ///
    /// We follow [RFC 9496] section 4.4 which describes wide
    /// input reduced modulo the group order $\ell$.
    pub(crate) const SEED_LEN: usize = 64;

    /// An decompressed element of the ristretto255 group.
    ///
    /// # Security
    ///
    /// A `Point` can only be obtained by decoding, by the
    /// element derivation function, or by a group operation on other `Point`s,
    /// as described in [RFC 9496] section 6. The decompressed representation is
    /// held across operations so that no operation is unnecessarily decoding
    /// or encoding.
    #[cfg_attr(hax, hax_lib::opaque)]
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Point(RistrettoPoint);

    /// A scalar in $\mathbb{Z}_\ell$.
    #[cfg_attr(hax, hax_lib::opaque)]
    #[derive(Clone, Copy, Debug)]
    #[cfg_attr(not(hax), derive(zeroize::Zeroize))]
    pub(crate) struct Scalar(DalekScalar);

    /// Sample $x \in \mathbb{F}_\ell$ by reducing `seed` modulo $\ell$.
    ///
    /// # Security
    ///
    /// The seed should be uniformly distributed, e.g. the output of a
    /// domain-separated hash function. See [RFC 9496] section 4.4.
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) fn scalar_from_wide(seed: &[u8; SEED_LEN]) -> Scalar {
        Scalar(DalekScalar::from_bytes_mod_order_wide(seed))
    }

    /// Validate `bytes` as a canonical scalar in $\mathbb{Z}_\ell$.
    ///
    /// Returns `None` if `bytes` is not a canonical scalar.
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) fn scalar_decode(bytes: &[u8; SK_LEN]) -> Option<Scalar> {
        let scalar: Option<DalekScalar> = DalekScalar::from_canonical_bytes(*bytes).into();
        Some(Scalar(scalar?))
    }

    /// The canonical encoding of `scalar`.
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) fn scalar_encode(scalar: &Scalar) -> [u8; SK_LEN] {
        scalar.0.to_bytes()
    }

    /// Map `seed` to a group element.
    ///
    /// This is hash to group as specified in RFC 9496 section 4.3.4.
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) fn from_uniform_bytes(seed: &[u8; SEED_LEN]) -> Point {
        Point(RistrettoPoint::from_uniform_bytes(seed))
    }

    /// Decode `bytes` as a ristretto255 group element by performing point decompression
    /// as specified in RFC 9496 section 4.3.1.
    ///
    /// Returns `None` if `bytes` is not a canonical encoding of a group element.
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) fn decode(bytes: &[u8; PK_LEN]) -> Option<Point> {
        Some(Point(
            CompressedRistretto::from_slice(bytes).ok()?.decompress()?,
        ))
    }

    /// The canonical encoding of `point`, per RFC 9496 section 4.3.2.
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) fn encode(point: &Point) -> [u8; PK_LEN] {
        point.0.compress().to_bytes()
    }

    /// Compute $pk = [sk] B$, where $B$ is the ristretto255 basepoint.
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) fn secret_to_public(secret_key: &Scalar) -> Point {
        Point(RistrettoPoint::mul_base(&secret_key.0))
    }

    /// Diffie–Hellman agreement: compute $[scalar]\,P$.
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) fn dh(public_key: &Point, scalar: &Scalar) -> Point {
        Point(public_key.0 * scalar.0)
    }
}

pub mod ed25519 {
    use rand_core::CryptoRng;

    /// Generate an ed25519 keypair
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) fn keygen<R: CryptoRng>(rng: &mut R) -> Result<([u8; 32], [u8; 32]), anyhow::Error> {
        let (sk, vk) = libcrux_ed25519::generate_key_pair(rng)
            .map_err(|_| anyhow::anyhow!("Key generation failed"))?;
        Ok((sk.into_bytes(), vk.into_bytes()))
    }

    /// Sign `payload` with Ed25519 secret key bytes.
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) fn sign(payload: &[u8], private_key: &[u8; 32]) -> [u8; 64] {
        libcrux_ed25519::sign(payload, private_key).expect("Ed25519 signing is infallible")
    }

    /// Verify an Ed25519 `signature` over `payload` with verifying key bytes.
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) fn verify(
        payload: &[u8],
        public_key: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<(), anyhow::Error> {
        libcrux_ed25519::verify(payload, public_key, signature)
            .map_err(|_| anyhow::anyhow!("Signature verification failed"))
    }

    /// Derive the Ed25519 public key from a secret key.
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) fn secret_to_public(public_key: &mut [u8; 32], secret_key: &[u8; 32]) {
        libcrux_ed25519::secret_to_public(public_key, secret_key)
    }
}

pub mod rng {
    use rand_core::{CryptoRng, RngCore};

    /// Fill `dest` with random bytes from `rng`
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) fn fill_bytes<R: RngCore + CryptoRng, const N: usize>(
        rng: &mut R,
        dest: &mut [u8; N],
    ) {
        rng.fill_bytes(dest);
    }
}

pub mod uuid_parse {

    /// Parse a `Uuid` from bytes
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) fn from_slice(bytes: &[u8]) -> ::uuid::Uuid {
        ::uuid::Uuid::from_slice(bytes).expect("message id must be 16 bytes")
    }
}

pub mod kem {

    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) use libcrux_kem::{
        Algorithm, MlKem768, PrivateKey, PublicKey, key_gen, key_gen_derand,
    };
}

pub mod traits {

    // todo deprecate
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) use libcrux_traits::kem::owned::Kem as OwnedKem;
}

pub mod mlkem {

    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) const KEY_GENERATION_SEED_SIZE: usize = libcrux_ml_kem::KEY_GENERATION_SEED_SIZE;

    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) use libcrux_ml_kem::mlkem768;
}

pub mod chacha20poly1305 {

    #[cfg_attr(hax, hax_lib::opaque)]
    use libcrux_chacha20poly1305::AeadError;

    pub(crate) const KEY_LEN: usize = libcrux_chacha20poly1305::KEY_LEN;

    pub(crate) const NONCE_LEN: usize = libcrux_chacha20poly1305::NONCE_LEN;

    pub(crate) const TAG_LEN: usize = libcrux_chacha20poly1305::TAG_LEN;

    // #[cfg_attr(hax, hax_lib::opaque)]
    // pub(crate) use libcrux_chacha20poly1305::{decrypt, encrypt};

    /// ChaCha20-Poly1305 encryption
    #[cfg_attr(hax, hax_lib::requires(
        plaintext.len() <= u32::MAX as usize
            && aad.len() <= u32::MAX as usize
            && ciphertext.len() >= TAG_LEN
            && plaintext.len() <= ciphertext.len() - TAG_LEN
    ))]
    #[cfg_attr(hax, hax_lib::ensures(|result| result.is_ok() && future(ciphertext).len() == ciphertext.len()))]
    #[cfg_attr(hax, hax_lib::opaque)]
    pub fn encrypt(
        key: &[u8; KEY_LEN],
        plaintext: &[u8],
        ciphertext: &mut [u8],
        aad: &[u8],
        nonce: &[u8; NONCE_LEN],
    ) -> Result<(), AeadError> {
        libcrux_chacha20poly1305::encrypt(key, plaintext, ciphertext, aad, nonce).map(|_| ())
    }

    // Hax extraction is struggling with the types
    #[cfg_attr(hax, hax_lib::opaque)]
    pub fn decrypt(
        key: &[u8; KEY_LEN],
        plaintext: &mut [u8],
        ciphertext: &[u8],
        aad: &[u8],
        nonce: &[u8; NONCE_LEN],
    ) -> Result<(), AeadError> {
        libcrux_chacha20poly1305::decrypt(key, plaintext, ciphertext, aad, nonce).map(|_| ())
    }
}

pub mod sha2 {

    /// The length of a SHA-512 digest.
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) const SHA512_LEN: usize = libcrux_sha2::SHA512_LENGTH;

    /// SHA-512 over `payload`.
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) fn sha512(payload: &[u8]) -> [u8; SHA512_LEN] {
        libcrux_sha2::sha512(payload)
    }
}

pub mod hkdf {

    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) use libcrux_hkdf::ExpandError;

    #[cfg_attr(hax, hax_lib::opaque)]
    use libcrux_hkdf::Algorithm;

    /// HKDF-SHA256
    #[cfg_attr(hax, hax_lib::opaque)]
    #[cfg_attr(hax, hax_lib::requires(
        okm.len() <= 255 * 32
            && salt.len() <= u32::MAX as usize
            && ikm.len() <= u32::MAX as usize
            && info.len() <= u32::MAX as usize
    ))]
    #[cfg_attr(hax, hax_lib::ensures(|result| result.is_ok() && future(okm).len() == okm.len()))]
    pub(crate) fn sha256(
        okm: &mut [u8],
        salt: &[u8],
        ikm: &[u8],
        info: &[u8],
    ) -> Result<(), ExpandError> {
        libcrux_hkdf::hkdf(Algorithm::Sha256, okm, salt, ikm, info)
    }
}

pub mod hpke_rs {
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) use hpke_rs::{
        Hpke, HpkePrivateKey, HpkePublicKey, Mode, hpke_types::AeadAlgorithm,
        hpke_types::AeadAlgorithm::ChaCha20Poly1305, hpke_types::KdfAlgorithm::HkdfSha256,
        hpke_types::KemAlgorithm::DhKem25519, hpke_types::KemAlgorithm::XWingDraft06,
        libcrux::HpkeLibcrux,
    };
}

pub mod constants {

    // Message ID (uuid) and KMID
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) const LEN_MESSAGE_ID: usize = 16;
    // Encryption uses ChaCha20-Poly1305 as its AEAD algorithm
    pub(crate) const LEN_AEAD_TAG: usize = crate::primitives::provider::chacha20poly1305::TAG_LEN;
    // Encryption uses fixed nonce (not transported over the wire)
    #[cfg_attr(hax, hax_lib::opaque)]
    pub(crate) const LEN_KMID: usize = LEN_AEAD_TAG + LEN_MESSAGE_ID;
}

// A panic on use Rng used for decryption contexts
pub struct NoRng;

#[derive(Debug)]
pub struct NoRngError;

#[cfg_attr(hax, hax_lib::exclude)]
impl core::fmt::Display for NoRngError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "randomness requested from a NoRng")
    }
}

#[cfg_attr(hax, hax_lib::exclude)]
impl core::error::Error for NoRngError {}

#[cfg_attr(hax, hax_lib::exclude)]
impl rand_core::TryRng for NoRng {
    type Error = NoRngError;
    fn try_next_u32(&mut self) -> Result<u32, NoRngError> {
        Err(NoRngError)
    }
    fn try_next_u64(&mut self) -> Result<u64, NoRngError> {
        Err(NoRngError)
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), NoRngError> {
        Err(NoRngError)
    }
}

#[cfg_attr(hax, hax_lib::exclude)]
impl rand_core::TryCryptoRng for NoRng {}

#[cfg(test)]
mod tests {
    use super::*;
    use ::hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
    use ::hpke_rs::libcrux::HpkeLibcrux;
    use ::hpke_rs::{Hpke, HpkeError, Mode};
    use proptest::prelude::*;

    #[test]
    fn test_norng_panic_on_seal() {
        let mut hpke = Hpke::<HpkeLibcrux<NoRng>>::new_with_rng(
            ::hpke_rs::Mode::Base,
            KemAlgorithm::DhKem25519,
            KdfAlgorithm::HkdfSha256,
            AeadAlgorithm::ChaCha20Poly1305,
            NoRng,
        );
        let (_sk_r, pk_r) = hpke.derive_key_pair(&[0x42; 32]).unwrap().into_keys();

        let result = hpke.seal(&pk_r, b"info", b"aad", b"plaintext", None, None, None);
        assert!(
            matches!(result, Err(HpkeError::InsufficientRandomness)),
            "expected InsufficientRandomness, got {result:?}"
        );
    }

    /// Upper bound on the length of randomized variable-length test inputs - this is far
    /// larger than any input we actually pass
    const TEST_BYTE_RANGE: usize = 1024;

    // The hax contracts on `hkdf::sha256` and `chacha20poly1305::encrypt` assume that the
    // libcrux calls return `Ok` whenever the `requires` bounds hold
    proptest! {
        #[test]
        fn test_hkdf_sha256_ok_within_bounds(
            // HKDF can output at most 255 blocks of the hash length, which is 32 bytes for SHA-256
            okm_len in 0usize..=255 * 32,
            // The contract does allow `salt`, `ikm` and `info` to be up to `u32::MAX` bytes but here
            // we use reasonable test ranges
            salt in prop::collection::vec(any::<u8>(), 0..TEST_BYTE_RANGE),
            ikm in prop::collection::vec(any::<u8>(), 0..TEST_BYTE_RANGE),
            info in prop::collection::vec(any::<u8>(), 0..TEST_BYTE_RANGE)
        ) {
            let mut okm = alloc::vec![0u8; okm_len];
            prop_assert!(hkdf::sha256(&mut okm, &salt, &ikm, &info).is_ok());
        }

        #[test]
        fn test_chacha20poly1305_encrypt_ok_within_bounds(
            key in any::<[u8; chacha20poly1305::KEY_LEN]>(),
            nonce in any::<[u8; chacha20poly1305::NONCE_LEN]>(),
            // The contract allows `plaintext` and `aad` up to `u32::MAX` bytes
            // but we use reasonable test ranges
            plaintext in prop::collection::vec(any::<u8>(), 0..2 * TEST_BYTE_RANGE),
            aad in prop::collection::vec(any::<u8>(), 0..TEST_BYTE_RANGE)
        ) {
            let mut ciphertext =
                alloc::vec![0u8; plaintext.len() + chacha20poly1305::TAG_LEN];
            prop_assert!(
                chacha20poly1305::encrypt(&key, &plaintext, &mut ciphertext, &aad, &nonce).is_ok()
            );
        }
    }
}
