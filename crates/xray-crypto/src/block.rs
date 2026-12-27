//! AES-128 single-block encryption (the raw ECB primitive).
//!
//! This exists for exactly one consumer: the QUIC header-protection mask
//! (RFC 9001 §5.4.2), where `mask = AES-ECB(hp_key, sample)` and
//! nothing else is defined over the cipher. The API deliberately exposes
//! only single-block encryption — no streaming ECB mode — so the primitive
//! cannot be misused to encrypt payloads.

use aes::cipher::{BlockCipherEncrypt, KeyInit, array::Array};

/// An AES-128 block cipher holding the expanded round keys. The `aes`
/// crate is compiled with the `zeroize` feature, so the round keys are
/// wiped when this value drops.
pub struct Aes128BlockCipher {
    cipher: aes::Aes128,
}

impl Aes128BlockCipher {
    /// Expand a 16-byte key into the block cipher.
    pub fn new(key: &[u8; 16]) -> Self {
        Self {
            cipher: aes::Aes128::new_from_slice(key).expect("AES-128 key is 16 bytes"),
        }
    }

    /// Encrypt one 16-byte block in place.
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let block: &mut Array<u8, aes::cipher::consts::U16> =
            (&mut block[..]).try_into().expect("block is 16 bytes");
        self.cipher.encrypt_block(block);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 197 Appendix C.1 (AES-128): key `000102...0f`, plaintext
    /// `00112233445566778899aabbccddeeff` → ciphertext
    /// `69c4e0d86a7b0430d8cdb78070b4c55a`.
    #[test]
    fn aes128_single_block_fips197() {
        let cipher = Aes128BlockCipher::new(&[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ]);
        let mut block = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        cipher.encrypt_block(&mut block);
        assert_eq!(
            block,
            [
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
                0xc5, 0x5a
            ]
        );
    }
}
