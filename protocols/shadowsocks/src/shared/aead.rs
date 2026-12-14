pub(crate) mod buffered;
use super::*;
impl CipherKind {
    fn ring_algorithm(self) -> Result<&'static ring::aead::Algorithm, Error> {
        use ring::aead;
        match self {
            Self::Aes128Gcm | Self::Blake3Aes128Gcm => Ok(&aead::AES_128_GCM),
            Self::Aes256Gcm | Self::Blake3Aes256Gcm => Ok(&aead::AES_256_GCM),
            Self::Chacha20Poly1305 | Self::Blake3Chacha20Poly1305 => Ok(&aead::CHACHA20_POLY1305),
            _ => Err(Error::Protocol("ss: cipher requires reduced-round backend")),
        }
    }
}

// AEAD encrypt / decrypt.

#[cfg(feature = "crypto")]
pub fn aead_encrypt(
    cipher: CipherKind,
    key: &[u8],
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    if cipher == CipherKind::Blake3Chacha8Poly1305 {
        return chacha8::encrypt(key, nonce, plaintext);
    }
    if cipher.is_extra_aead() {
        return extra_aead::encrypt(cipher, key, nonce, plaintext);
    }
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
    let unbound = UnboundKey::new(cipher.ring_algorithm()?, key)
        .map_err(|_| Error::Protocol("ss: invalid key"))?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(*nonce);
    let mut buf = Vec::with_capacity(plaintext.len() + cipher.tag_len());
    buf.extend_from_slice(plaintext);
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut buf)
        .map_err(|_| Error::Protocol("ss: encryption failed"))?;
    Ok(buf)
}

#[cfg(feature = "crypto")]
pub fn aead_decrypt(
    cipher: CipherKind,
    key: &[u8],
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    if cipher == CipherKind::Blake3Chacha8Poly1305 {
        return chacha8::decrypt(key, nonce, ciphertext);
    }
    if cipher.is_extra_aead() {
        return extra_aead::decrypt(cipher, key, nonce, ciphertext);
    }
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
    if ciphertext.len() < cipher.tag_len() {
        return Err(Error::Protocol("ss: ciphertext too short"));
    }
    let unbound = UnboundKey::new(cipher.ring_algorithm()?, key)
        .map_err(|_| Error::Protocol("ss: invalid key"))?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(*nonce);
    let mut buf = ciphertext.to_vec();
    let plain_len = key
        .open_in_place(nonce, Aad::empty(), &mut buf)
        .map_err(|_| Error::Protocol("ss: decryption failed"))?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

// UDP AEAD uses per-packet salt and a fixed zero nonce.

#[cfg(feature = "crypto")]
pub(crate) fn aead_encrypt_udp(
    cipher: CipherKind,
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    if cipher == CipherKind::Blake3Chacha8Poly1305 {
        return chacha8::encrypt(key, nonce, plaintext);
    }
    if cipher.is_extra_aead() {
        return extra_aead::encrypt(cipher, key, nonce, plaintext);
    }
    if cipher.is_2022_chacha() {
        use chacha20poly1305::{
            aead::{AeadInPlace, KeyInit},
            XChaCha20Poly1305, XNonce,
        };
        if nonce.len() != 24 {
            return Err(Error::Protocol("ss: invalid xchacha nonce length"));
        }
        let cipher = XChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| Error::Protocol("ss: invalid key"))?;
        let mut buf =
            Vec::with_capacity(plaintext.len() + CipherKind::Blake3Chacha20Poly1305.tag_len());
        buf.extend_from_slice(plaintext);
        cipher
            .encrypt_in_place(XNonce::from_slice(nonce), b"", &mut buf)
            .map_err(|_| Error::Protocol("ss: encryption failed"))?;
        return Ok(buf);
    }

    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
    let nonce: &[u8; 12] = nonce
        .try_into()
        .map_err(|_| Error::Protocol("ss: invalid nonce length"))?;
    let unbound = UnboundKey::new(cipher.ring_algorithm()?, key)
        .map_err(|_| Error::Protocol("ss: invalid key"))?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(*nonce);
    let mut buf = Vec::with_capacity(plaintext.len() + cipher.tag_len());
    buf.extend_from_slice(plaintext);
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut buf)
        .map_err(|_| Error::Protocol("ss: encryption failed"))?;
    Ok(buf)
}

#[cfg(feature = "crypto")]
pub(crate) fn aead_decrypt_udp(
    cipher: CipherKind,
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    if cipher == CipherKind::Blake3Chacha8Poly1305 {
        return chacha8::decrypt(key, nonce, ciphertext);
    }
    if cipher.is_extra_aead() {
        return extra_aead::decrypt(cipher, key, nonce, ciphertext);
    }
    if cipher.is_2022_chacha() {
        use chacha20poly1305::{
            aead::{AeadInPlace, KeyInit},
            XChaCha20Poly1305, XNonce,
        };
        if nonce.len() != 24 {
            return Err(Error::Protocol("ss: invalid xchacha nonce length"));
        }
        if ciphertext.len() < cipher.tag_len() {
            return Err(Error::Protocol("ss: ciphertext too short"));
        }
        let cipher = XChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| Error::Protocol("ss: invalid key"))?;
        let mut buf = ciphertext.to_vec();
        cipher
            .decrypt_in_place(XNonce::from_slice(nonce), b"", &mut buf)
            .map_err(|_| Error::Protocol("ss: decryption failed"))?;
        return Ok(buf);
    }

    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
    if ciphertext.len() < cipher.tag_len() {
        return Err(Error::Protocol("ss: ciphertext too short"));
    }
    let nonce: &[u8; 12] = nonce
        .try_into()
        .map_err(|_| Error::Protocol("ss: invalid nonce length"))?;
    let unbound = UnboundKey::new(cipher.ring_algorithm()?, key)
        .map_err(|_| Error::Protocol("ss: invalid key"))?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(*nonce);
    let mut buf = ciphertext.to_vec();
    let plain_len = key
        .open_in_place(nonce, Aad::empty(), &mut buf)
        .map_err(|_| Error::Protocol("ss: decryption failed"))?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

#[cfg(feature = "crypto")]
pub(crate) enum StreamAeadKey {
    Ring {
        cipher: CipherKind,
        key: alloc::boxed::Box<ring::aead::LessSafeKey>,
        tag_len: usize,
    },
    Dynamic {
        cipher: CipherKind,
        key: Vec<u8>,
    },
}

#[cfg(feature = "crypto")]
impl StreamAeadKey {
    pub(crate) fn new(cipher: CipherKind, key: &[u8]) -> Result<Self, Error> {
        if cipher == CipherKind::Blake3Chacha8Poly1305 || cipher.is_extra_aead() {
            return Ok(Self::Dynamic {
                cipher,
                key: key.to_vec(),
            });
        }
        let unbound = ring::aead::UnboundKey::new(cipher.ring_algorithm()?, key)
            .map_err(|_| Error::Protocol("ss: invalid key"))?;
        Ok(Self::Ring {
            cipher,
            key: alloc::boxed::Box::new(ring::aead::LessSafeKey::new(unbound)),
            tag_len: cipher.tag_len(),
        })
    }

    pub(crate) fn cipher(&self) -> CipherKind {
        match self {
            Self::Ring { cipher, .. } | Self::Dynamic { cipher, .. } => *cipher,
        }
    }

    pub(crate) fn seal_in_place_append(
        &self,
        nonce: &[u8; 12],
        out: &mut Vec<u8>,
        plaintext: &[u8],
    ) -> Result<(), Error> {
        match self {
            Self::Ring { key, tag_len, .. } => {
                let start = out.len();
                out.reserve(plaintext.len() + *tag_len);
                out.extend_from_slice(plaintext);
                let tag = key
                    .seal_in_place_separate_tag(
                        ring::aead::Nonce::assume_unique_for_key(*nonce),
                        ring::aead::Aad::empty(),
                        &mut out[start..],
                    )
                    .map_err(|_| Error::Protocol("ss: encryption failed"))?;
                out.extend_from_slice(tag.as_ref());
                Ok(())
            }
            Self::Dynamic { cipher, key } => {
                let encrypted = aead_encrypt(*cipher, key, nonce, plaintext)?;
                out.extend_from_slice(&encrypted);
                Ok(())
            }
        }
    }

    pub(crate) fn open_in_place(&self, nonce: &[u8; 12], buf: &mut [u8]) -> Result<usize, Error> {
        match self {
            Self::Ring { key, tag_len, .. } => {
                if buf.len() < *tag_len {
                    return Err(Error::Protocol("ss: ciphertext too short"));
                }
                let plain = key
                    .open_in_place(
                        ring::aead::Nonce::assume_unique_for_key(*nonce),
                        ring::aead::Aad::empty(),
                        buf,
                    )
                    .map_err(|_| Error::Protocol("ss: decryption failed"))?;
                Ok(plain.len())
            }
            Self::Dynamic { cipher, key } => {
                let plain = aead_decrypt(*cipher, key, nonce, buf)?;
                let len = plain.len();
                buf[..len].copy_from_slice(&plain);
                Ok(len)
            }
        }
    }
}
