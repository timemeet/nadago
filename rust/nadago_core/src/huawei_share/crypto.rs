//! Cryptographic primitives for Huawei Share (ephemeral RSA-2048, OAEP MGF1-SHA1/SHA256,
//! AES-256-GCM with 12-byte & 16-byte nonces, AES-128-GCM, ChaCha20-Poly1305).

use aes_gcm::aead::consts::U16;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::aes::{Aes128, Aes256};
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm, Nonce};
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rsa::pkcs8::{DecodePublicKey, EncodePublicKey};
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;
use sha2::Sha256;

use crate::types::{CoreError, CoreResult};

type Aes256Gcm16 = AesGcm<Aes256, U16>;
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OaepMgf {
    Sha1,
    Sha256,
}

/// Ephemeral per-session RSA-2048 identity (session keys and private key never leave RAM).
pub struct HuaweiIdentity {
    pub private_key: RsaPrivateKey,
    pub public_der: Vec<u8>,
    pub fingerprint: [u8; 32],
    /// 12 uppercase hex chars (`fingerprint[..6]`) used in `DEVICE_ID` / CoAP `UDID`.
    pub device_id: String,
    /// 16 uppercase ASCII hex bytes (`fingerprint[..8]`) used in module-9 envelopes.
    pub identity_hash: [u8; 16],
}

impl HuaweiIdentity {
    pub fn generate() -> CoreResult<Self> {
        let mut rng = rand::thread_rng();
        let private_key = RsaPrivateKey::new(&mut rng, 2048)
            .map_err(|e| CoreError::Crypto(format!("RSA-2048 generation failed: {e}")))?;
        let public_der = private_key
            .to_public_key()
            .to_public_key_der()
            .map_err(|e| CoreError::Crypto(format!("SPKI DER export failed: {e}")))?
            .as_bytes()
            .to_vec();
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&public_der[..16])
            .map_err(|e| CoreError::Crypto(e.to_string()))?;
        mac.update(&public_der);
        let digest = mac.finalize().into_bytes();
        let mut fingerprint = [0u8; 32];
        fingerprint.copy_from_slice(&digest);

        let device_id = hex_upper(&fingerprint[..6]);
        let id_hash_str = hex_upper(&fingerprint[..8]);
        let mut identity_hash = [0u8; 16];
        identity_hash.copy_from_slice(id_hash_str.as_bytes());
        Ok(Self {
            private_key,
            public_der,
            fingerprint,
            device_id,
            identity_hash,
        })
    }

    pub fn meta_node_id(&self) -> CoreResult<String> {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.public_der[..16])
            .map_err(|e| CoreError::Crypto(e.to_string()))?;
        mac.update(b"anDrop META_NODE_ID\0");
        mac.update(&self.public_der);
        Ok(hex_lower(&mac.finalize().into_bytes()))
    }
}

pub fn load_peer_rsa2048(der: &[u8]) -> CoreResult<RsaPublicKey> {
    let key = RsaPublicKey::from_public_key_der(der)
        .map_err(|e| CoreError::Crypto(format!("invalid peer RSA SPKI DER: {e}")))?;
    if rsa::traits::PublicKeyParts::size(&key) != 256 {
        return Err(CoreError::Crypto("peer RSA key must be 2048 bits".into()));
    }
    Ok(key)
}

pub fn rsa_oaep_encrypt(pub_key: &RsaPublicKey, mgf: OaepMgf, plaintext: &[u8]) -> CoreResult<Vec<u8>> {
    let mut rng = rand::thread_rng();
    let padding = match mgf {
        OaepMgf::Sha1 => Oaep::new_with_mgf_hash::<Sha256, Sha1>(),
        OaepMgf::Sha256 => Oaep::new::<Sha256>(),
    };
    pub_key
        .encrypt(&mut rng, padding, plaintext)
        .map_err(|e| CoreError::Crypto(format!("RSA-OAEP encrypt failed: {e}")))
}

pub fn rsa_oaep_decrypt(priv_key: &RsaPrivateKey, mgf: OaepMgf, ciphertext: &[u8]) -> CoreResult<Vec<u8>> {
    let padding = match mgf {
        OaepMgf::Sha1 => Oaep::new_with_mgf_hash::<Sha256, Sha1>(),
        OaepMgf::Sha256 => Oaep::new::<Sha256>(),
    };
    priv_key
        .decrypt(padding, ciphertext)
        .map_err(|e| CoreError::Crypto(format!("RSA-OAEP decrypt failed: {e}")))
}

pub fn aes256_gcm_encrypt_16(key: &[u8; 32], plaintext: &[u8]) -> CoreResult<([u8; 16], Vec<u8>)> {
    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    let cipher = Aes256Gcm16::new(key.into());
    let ct = cipher
        .encrypt((&nonce).into(), plaintext)
        .map_err(|_| CoreError::Crypto("AES-256-GCM(16) encrypt failed".into()))?;
    Ok((nonce, ct))
}

pub fn aes256_gcm_encrypt_16_with_nonce(
    key: &[u8; 32],
    nonce: &[u8; 16],
    plaintext: &[u8],
) -> CoreResult<Vec<u8>> {
    let cipher = Aes256Gcm16::new(key.into());
    cipher
        .encrypt(nonce.into(), plaintext)
        .map_err(|_| CoreError::Crypto("AES-256-GCM(16) encrypt failed".into()))
}

pub fn aes256_gcm_decrypt_var_nonce(
    key: &[u8; 32],
    nonce: &[u8],
    ciphertext: &[u8],
) -> CoreResult<Vec<u8>> {
    match nonce.len() {
        12 => {
            let n: [u8; 12] = nonce.try_into().unwrap();
            aes256_gcm_decrypt_12(key, &n, ciphertext)
        }
        16 => {
            let n: [u8; 16] = nonce.try_into().unwrap();
            let cipher = Aes256Gcm16::new(key.into());
            cipher
                .decrypt((&n).into(), ciphertext)
                .map_err(|_| CoreError::Crypto("AES-256-GCM(16) decrypt failed".into()))
        }
        other => Err(CoreError::Crypto(format!("unsupported GCM nonce length {other}"))),
    }
}

pub fn aes256_gcm_encrypt_12(key: &[u8; 32], plaintext: &[u8]) -> CoreResult<([u8; 12], Vec<u8>)> {
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let cipher = Aes256Gcm::new(key.into());
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext)
        .map_err(|_| CoreError::Crypto("AES-256-GCM(12) encrypt failed".into()))?;
    Ok((nonce, ct))
}

pub fn aes256_gcm_encrypt_12_with_nonce(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> CoreResult<Vec<u8>> {
    let cipher = Aes256Gcm::new(key.into());
    cipher
        .encrypt(Nonce::from_slice(nonce), plaintext)
        .map_err(|_| CoreError::Crypto("AES-256-GCM(12) encrypt failed".into()))
}

pub fn aes256_gcm_decrypt_12(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> CoreResult<Vec<u8>> {
    let cipher = Aes256Gcm::new(key.into());
    cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| CoreError::Crypto("AES-256-GCM(12) decrypt failed".into()))
}

/// DFile v2 negotiated AEAD cipher (`AES-128-GCM` or `ChaCha20-Poly1305`).
pub enum DFileCipher {
    Aes128Gcm(Box<Aes128Gcm>),
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
}

impl DFileCipher {
    pub fn aes128(file_key: &[u8; 32]) -> Self {
        let mut k = [0u8; 16];
        k.copy_from_slice(&file_key[..16]);
        let _ = Aes128::new_from_slice(&k); // compile-time sanity
        Self::Aes128Gcm(Box::new(
            Aes128Gcm::new_from_slice(&k).expect("16-byte AES-128 key"),
        ))
    }

    pub fn chacha20(file_key: &[u8; 32]) -> Self {
        Self::ChaCha20Poly1305(Box::new(
            ChaCha20Poly1305::new_from_slice(file_key).expect("32-byte key"),
        ))
    }

    pub fn encrypt(&self, nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> CoreResult<Vec<u8>> {
        let payload = Payload { msg: plaintext, aad };
        match self {
            Self::Aes128Gcm(c) => c
                .encrypt(Nonce::from_slice(nonce), payload)
                .map_err(|_| CoreError::Crypto("DFile AES-128-GCM encrypt failed".into())),
            Self::ChaCha20Poly1305(c) => c
                .encrypt(chacha20poly1305::Nonce::from_slice(nonce), payload)
                .map_err(|_| CoreError::Crypto("DFile ChaCha20 encrypt failed".into())),
        }
    }

    pub fn decrypt(&self, nonce: &[u8; 12], ciphertext: &[u8], aad: &[u8]) -> CoreResult<Vec<u8>> {
        let payload = Payload { msg: ciphertext, aad };
        match self {
            Self::Aes128Gcm(c) => c
                .decrypt(Nonce::from_slice(nonce), payload)
                .map_err(|_| CoreError::Crypto("DFile AES-128-GCM decrypt failed".into())),
            Self::ChaCha20Poly1305(c) => c
                .decrypt(chacha20poly1305::Nonce::from_slice(nonce), payload)
                .map_err(|_| CoreError::Crypto("DFile ChaCha20 decrypt failed".into())),
        }
    }
}

pub fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

pub fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
