use crate::Envelope;
use alloc::vec::Vec;
use anyhow::Error;

pub(crate) const LEN: usize = Envelope::LEN - Envelope::OVERHEAD;

pub(crate) const PREFIX_LEN: usize = 4;
pub(crate) const MAX_CONTENT_LEN: usize = LEN - PREFIX_LEN;

// The content fits after the length prefix.
#[cfg_attr(hax, hax_lib::requires(content.len() <= MAX_CONTENT_LEN))]
#[cfg_attr(hax, hax_lib::ensures(|result| hax_lib::Prop::from(
    // The padded output always has the fixed length.
    result.len() == LEN
        // It starts with the content's length as a big-endian `u32`.
        && result[..PREFIX_LEN] == (content.len() as u32).to_be_bytes()[..]
        // The content follows the length prefix unchanged.
        && result[PREFIX_LEN..PREFIX_LEN + content.len()] == *content
// Every byte after the content is zero.
) & hax_lib::forall(|i: usize| hax_lib::implies!(
    PREFIX_LEN + content.len() <= i && i < LEN,
    result[i] == 0
))))]
pub(crate) fn pad_bytes(content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(LEN);
    out.extend_from_slice(&(content.len() as u32).to_be_bytes());
    out.extend_from_slice(content);
    out.resize(LEN, 0);
    out
}

// The input has the fixed padded length.
#[cfg_attr(hax, hax_lib::requires(bytes.len() == LEN))]
#[cfg_attr(hax, hax_lib::ensures(|result| {
    let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    let zero_padded = hax_lib::forall(|i: usize| hax_lib::implies!(
        PREFIX_LEN + len <= i && i < LEN,
        bytes[i] == 0
    ));
    // A length prefix larger than `MAX_CONTENT_LEN` is rejected.
    hax_lib::implies!(len > MAX_CONTENT_LEN, result.is_err())
        & hax_lib::implies!(
            len <= MAX_CONTENT_LEN,
            // Success means every byte after the content is zero.
            hax_lib::Prop::from(result.is_ok()).implies(zero_padded)
                // Zero padding means success, returning exactly the content.
                & zero_padded.implies(match &result {
                    Ok(content) => **content == bytes[PREFIX_LEN..PREFIX_LEN + len],
                    Err(_) => false,
                })
        )
}))]
pub(crate) fn unpad_bytes(bytes: &[u8]) -> Result<&[u8], Error> {
    // All constructors guarantee a PaddedPlaintext has length LEN
    #[cfg(not(hax))]
    {
        debug_assert!(bytes.len() == LEN, "PaddedPlaintext has invalid length");
    }
    // Read the first 4 bytes as the length of the content.
    let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if len > MAX_CONTENT_LEN || len > bytes.len() - PREFIX_LEN {
        return Err(anyhow::anyhow!("Content too large to unpad"));
    }

    // Check that the padding is all zeros after the content.
    for i in PREFIX_LEN + len..bytes.len() {
        if bytes[i] != 0 {
            return Err(anyhow::anyhow!("Invalid zero padding"));
        }
    }
    Ok(&bytes[PREFIX_LEN..PREFIX_LEN + len])
}
