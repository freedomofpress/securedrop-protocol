use crate::Envelope;
use alloc::vec::Vec;
use anyhow::Error;

pub(crate) const LEN: usize = Envelope::LEN - Envelope::OVERHEAD;

pub(crate) const PREFIX_LEN: usize = 4;
pub(crate) const MAX_CONTENT_LEN: usize = LEN - PREFIX_LEN;

pub(crate) fn pad_bytes(content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(LEN);
    out.extend_from_slice(&(content.len() as u32).to_be_bytes());
    out.extend_from_slice(content);
    out.resize(LEN, 0);
    out
}

pub(crate) fn unpad_bytes(bytes: &[u8]) -> Result<&[u8], Error> {
    // All constructors guarantee a PaddedPlaintext has length LEN
    #[cfg(not(hax))]
    {
        debug_assert!(bytes.len() == LEN, "PaddedPlaintext has invalid length");
    }
    // Read the first 4 bytes as the length of the content.
    let (len_bytes, payload) = bytes.split_at_checked(PREFIX_LEN).expect("prefix split should not fail as PaddedPlaintext is guaranteed to have length padded bytes");

    let len =
        u32::from_be_bytes(len_bytes.try_into().expect("prefix slice must be 4 bytes")) as usize;
    if len > MAX_CONTENT_LEN || len > payload.len() {
        return Err(anyhow::anyhow!("Content too large to unpad"));
    }

    // Check that the padding is all zeros after the content.
    let (content, padding) = payload.split_at_checked(len).expect(
        "content splitting should not fail as the split value was checked to be in range",
    );
    for &byte in padding {
        if byte != 0 {
            return Err(anyhow::anyhow!("Invalid zero padding"));
        }
    }
    Ok(content)
}
