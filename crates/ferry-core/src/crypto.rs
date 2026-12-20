use aes_gcm::{
    aead::{Aead, KeyInit as AeadKeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use p256::{
    ecdh::EphemeralSecret,
    elliptic_curve::{sec1::ToSec1Point, Generate},
    PublicKey,
};
use rand::{Rng, RngExt};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    rand::rng().fill_bytes(&mut buf);
    buf
}

pub fn generate_pin() -> String {
    let n: u32 = rand::rng().random_range(0..1_000_000);
    format!("{n:06}")
}

pub fn generate_passphrase() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut rng = rand::rng();
    (0..16)
        .map(|_| {
            let idx = rng.random_range(0..ALPHABET.len());
            ALPHABET[idx] as char
        })
        .collect()
}

pub fn b64_encode(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>> {
    B64.decode(s).context("invalid base64")
}

pub struct EphemeralKeyPair {
    secret: EphemeralSecret,
    pub public_sec1: Vec<u8>,
}

impl EphemeralKeyPair {
    pub fn generate() -> Self {
        let secret = EphemeralSecret::generate_from_rng(&mut rand::rng());
        let public = PublicKey::from(&secret);
        let encoded = public.to_sec1_point(false);
        let public_sec1 = encoded.as_bytes().to_vec();
        Self {
            secret,
            public_sec1,
        }
    }

    pub fn public_b64(&self) -> String {
        b64_encode(&self.public_sec1)
    }

    pub fn diffie_hellman(self, peer_sec1: &[u8]) -> Result<[u8; 32]> {
        let peer_pk = PublicKey::from_sec1_bytes(peer_sec1)
            .map_err(|e| anyhow!("invalid peer P-256 public key: {e}"))?;
        let shared = self.secret.diffie_hellman(&peer_pk);
        let bytes: [u8; 32] = shared.raw_secret_bytes().as_slice().try_into()?;
        Ok(bytes)
    }
}

pub fn derive_pin_key(pin: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), pin.trim().as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(b"ferry-pair-v1", &mut okm)
        .map_err(|_| anyhow!("hkdf expand failed"))?;
    Ok(okm)
}

pub fn compute_pair_tag(
    pin_key: &[u8; 32],
    label: &[u8],
    client_eph: &[u8],
    server_eph: &[u8],
    client_nonce: &[u8],
    server_nonce: &[u8],
) -> Result<[u8; 32]> {
    let mut mac = <HmacSha256 as HmacKeyInit>::new_from_slice(pin_key)
        .map_err(|e| anyhow!("hmac init error: {e}"))?;
    mac.update(label);
    mac.update(client_eph);
    mac.update(server_eph);
    mac.update(client_nonce);
    mac.update(server_nonce);
    let out = mac.finalize().into_bytes();
    Ok(out.into())
}

pub fn derive_master_key(
    ecdh_secret: &[u8; 32],
    pin_key: &[u8; 32],
    client_nonce: &[u8],
    server_nonce: &[u8],
) -> Result<[u8; 32]> {
    let mut ikm = Vec::with_capacity(64);
    ikm.extend_from_slice(ecdh_secret);
    ikm.extend_from_slice(pin_key);
    let mut salt = Vec::with_capacity(client_nonce.len() + server_nonce.len());
    salt.extend_from_slice(client_nonce);
    salt.extend_from_slice(server_nonce);

    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut master = [0u8; 32];
    hk.expand(b"ferry-master-v1", &mut master)
        .map_err(|_| anyhow!("hkdf master expand failed"))?;
    Ok(master)
}

pub fn compute_session_auth_tag(
    master_key: &[u8; 32],
    label: &[u8],
    client_eph: &[u8],
    server_eph: &[u8],
    client_nonce: &[u8],
    server_nonce: &[u8],
) -> Result<[u8; 32]> {
    let mut mac = <HmacSha256 as HmacKeyInit>::new_from_slice(master_key)
        .map_err(|e| anyhow!("hmac init error: {e}"))?;
    mac.update(label);
    mac.update(client_eph);
    mac.update(server_eph);
    mac.update(client_nonce);
    mac.update(server_nonce);
    let out = mac.finalize().into_bytes();
    Ok(out.into())
}

pub fn verify_tag_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Clone)]
pub struct TxCipher {
    cipher: Aes256Gcm,
    dir: u8,
    counter: u64,
}

impl TxCipher {
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce_bytes = SessionCipher::make_nonce(self.dir, self.counter);
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| anyhow!("tx nonce overflow"))?;
        let nonce = Nonce::from(nonce_bytes);
        self.cipher
            .encrypt(&nonce, plaintext)
            .map_err(|e| anyhow!("aes-gcm encrypt error: {e}"))
    }
}

#[derive(Clone)]
pub struct RxCipher {
    cipher: Aes256Gcm,
    dir: u8,
    counter: u64,
}

impl RxCipher {
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let nonce_bytes = SessionCipher::make_nonce(self.dir, self.counter);
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| anyhow!("rx nonce overflow"))?;
        let nonce = Nonce::from(nonce_bytes);
        self.cipher
            .decrypt(&nonce, ciphertext)
            .map_err(|e| anyhow!("aes-gcm decrypt error: {e}"))
    }
}

#[derive(Clone)]
pub struct SessionCipher {
    tx: TxCipher,
    rx: RxCipher,
}

impl SessionCipher {
    pub fn derive(
        ecdh_secret: &[u8; 32],
        master_key: &[u8; 32],
        client_nonce: &[u8],
        server_nonce: &[u8],
        is_client: bool,
    ) -> Result<Self> {
        let mut ikm = Vec::with_capacity(64);
        ikm.extend_from_slice(ecdh_secret);
        ikm.extend_from_slice(master_key);

        let mut salt = Vec::with_capacity(client_nonce.len() + server_nonce.len());
        salt.extend_from_slice(client_nonce);
        salt.extend_from_slice(server_nonce);

        let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut c2s_key = [0u8; 32];
        let mut s2c_key = [0u8; 32];
        hk.expand(b"ferry-session-c2s-v1", &mut c2s_key)
            .map_err(|_| anyhow!("hkdf c2s failed"))?;
        hk.expand(b"ferry-session-s2c-v1", &mut s2c_key)
            .map_err(|_| anyhow!("hkdf s2c failed"))?;

        let c2s = Aes256Gcm::new_from_slice(&c2s_key)
            .map_err(|e| anyhow!("aes init failed: {e}"))?;
        let s2c = Aes256Gcm::new_from_slice(&s2c_key)
            .map_err(|e| anyhow!("aes init failed: {e}"))?;

        if is_client {
            Ok(Self {
                tx: TxCipher {
                    cipher: c2s,
                    dir: 0x01,
                    counter: 0,
                },
                rx: RxCipher {
                    cipher: s2c,
                    dir: 0x02,
                    counter: 0,
                },
            })
        } else {
            Ok(Self {
                tx: TxCipher {
                    cipher: s2c,
                    dir: 0x02,
                    counter: 0,
                },
                rx: RxCipher {
                    cipher: c2s,
                    dir: 0x01,
                    counter: 0,
                },
            })
        }
    }

    pub fn split(self) -> (TxCipher, RxCipher) {
        (self.tx, self.rx)
    }

    fn make_nonce(dir: u8, counter: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[0] = dir;
        nonce[4..12].copy_from_slice(&counter.to_be_bytes());
        nonce
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.tx.encrypt(plaintext)
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.rx.decrypt(ciphertext)
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}
