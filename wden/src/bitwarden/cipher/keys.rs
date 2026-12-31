use base64::prelude::*;
use hkdf::Hkdf;
use rsa::{PublicKey, pkcs8::DecodePrivateKey};
use secure_buffer::SecureBuffer;
use sha2::Sha256;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::{Cipher, CipherError, PbkdfParameters, get_pbkdf};

const CREDENTIAL_LEN: usize = 256 / 8;

pub struct MasterKey(SecureBuffer<'static, CREDENTIAL_LEN>);
impl MasterKey {
    pub(super) fn new() -> Self {
        MasterKey(SecureBuffer::from_pool())
    }

    pub(super) fn buf_mut(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }

    // Encrypts this MasterKey into a cipher using given EncMacKeys.
    // The result is decryptable with the same keys using decrypt_from.
    pub fn encrypt(&self, keys: &EncMacKeys) -> Result<Cipher, CipherError> {
        Cipher::encrypt(self.0.as_slice(), keys)
    }

    pub fn decrypt_from(cipher: &Cipher, keys: &EncMacKeys) -> Result<Self, CipherError> {
        let mut buf = SecureBuffer::<{ secure_buffer::MAX_LEN }>::from_pool();
        let dec_cipher = cipher.decrypt_to(keys, buf.as_mut_slice())?;
        if dec_cipher.len() != CREDENTIAL_LEN {
            return Err(CipherError::InvalidKeyLength);
        }
        let mut mk = Self::new();
        mk.buf_mut().copy_from_slice(dec_cipher);
        Ok(mk)
    }

    /// Derives a key for encrypting API key details.
    ///
    /// The key is derived from the master key as follows:
    /// 1. HKDF is first used to derive a key for the specific wden API key encryption scheme, for the profile name.
    ///    This provides explicit domain separation.
    /// 2. Argon2id is used with relatively heavy options. This mitigates the problem that
    ///    the local encrypted data could be used as an "easier" brute force target than
    ///    the Bitwarden server.
    /// 3. HKDF is used to derive the final enc and mac keys.
    pub fn api_key_keys(&self, profile: &str, salt: &[u8; 16]) -> Result<EncMacKeys, CipherError> {
        let mut info = b"wden:apikey:v2:stretch".to_vec();
        info.extend_from_slice(&(profile.len() as u64).to_be_bytes());
        info.extend_from_slice(profile.as_bytes());

        // 1) HKDF to get tmp key
        let mut tmp_domain_key = SecureBuffer::<CREDENTIAL_LEN>::from_pool();
        Hkdf::<Sha256>::from_prk(self.0.as_slice())
            .unwrap()
            .expand(&info, tmp_domain_key.as_mut_slice())
            .unwrap();

        // RFC 9106 recommended config; this is quite heavy already
        // Changing these will require a new ApiKey storage format version
        const ARGON2_PARAMS: argon2::Params =
            match argon2::Params::new(64 * 1024, 3, 4, Some(CREDENTIAL_LEN)) {
                Ok(x) => x,
                Err(_) => panic!("Invalid Argon2 params"),
            };
        let kdf = argon2::Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            ARGON2_PARAMS,
        );
        // 2) Argon2
        let mut tmp_argon2_derived = SecureBuffer::<CREDENTIAL_LEN>::from_pool();
        kdf.hash_password_into(
            tmp_domain_key.as_slice(),
            salt,
            tmp_argon2_derived.as_mut_slice(),
        )
        .map_err(CipherError::KdfError)?;

        // 3) Derive final keys
        let prk = Hkdf::<Sha256>::from_prk(tmp_argon2_derived.as_slice()).unwrap();
        let mut keys = EncMacKeys::empty();
        prk.expand(b"wden:apikey:v2:enc", keys.enc_mut()).unwrap();
        prk.expand(b"wden:apikey:v2:mac", keys.mac_mut()).unwrap();
        Ok(keys)
    }

    #[cfg(test)]
    pub(super) fn from_base64(b64_data: &str) -> Result<Self, base64::DecodeSliceError> {
        let mut key = Self::new();

        let len = BASE64_STANDARD.decode_slice(b64_data, key.0.as_mut_slice())?;
        if len == key.0.len() {
            Ok(key)
        } else {
            Err(base64::DecodeSliceError::DecodeError(
                base64::DecodeError::InvalidLength(len.abs_diff(key.0.len())),
            ))
        }
    }

    #[cfg(test)]
    pub(super) fn base64_encoded(&self) -> Zeroizing<String> {
        BASE64_STANDARD.encode(self.0.as_slice()).into()
    }
}

pub struct MasterPasswordHash(SecureBuffer<'static, CREDENTIAL_LEN>);
impl MasterPasswordHash {
    fn new() -> Self {
        MasterPasswordHash(SecureBuffer::from_pool())
    }

    pub fn base64_encoded(&self) -> Zeroizing<String> {
        BASE64_STANDARD.encode(self.0.as_slice()).into()
    }
}

impl Default for MasterPasswordHash {
    fn default() -> Self {
        Self::new()
    }
}

pub struct EncMacKeys(SecureBuffer<'static, { EncMacKeys::total_len() }>);
impl EncMacKeys {
    fn empty() -> Self {
        Self(SecureBuffer::from_pool())
    }

    fn enc_mut(&mut self) -> &mut [u8] {
        &mut self.0.as_mut_slice()[..CREDENTIAL_LEN]
    }

    fn mac_mut(&mut self) -> &mut [u8] {
        &mut self.0.as_mut_slice()[CREDENTIAL_LEN..]
    }

    pub(super) fn enc(&self) -> &[u8] {
        &self.0.as_slice()[..CREDENTIAL_LEN]
    }
    pub(super) fn mac(&self) -> &[u8] {
        &self.0.as_slice()[CREDENTIAL_LEN..]
    }

    pub fn secure_generate() -> Result<Self, CipherError> {
        use rand::TryRng;

        let mut emk = Self::empty();

        // Use SysRng over ThreadRng because SysRng is stateless; we don't want the rng state to remain in memory.
        let mut rng = rand::rngs::SysRng;
        rng.try_fill_bytes(emk.0.as_mut_slice())?;

        Ok(emk)
    }

    pub const fn total_len() -> usize {
        2 * CREDENTIAL_LEN
    }

    pub fn store_to_slice(&self, buf: &mut [u8]) -> Result<(), CipherError> {
        if buf.len() < Self::total_len() {
            return Err(CipherError::InvalidKeyLength);
        }
        buf[..self.0.len()].copy_from_slice(self.0.as_slice());
        Ok(())
    }

    pub fn from_slice(buf: &[u8]) -> Result<Self, CipherError> {
        if buf.len() != Self::total_len() {
            return Err(CipherError::InvalidKeyLength);
        }
        let mut emk = Self::empty();
        emk.0.as_mut_slice().copy_from_slice(buf);
        Ok(emk)
    }

    // Serializes this EncMacKey, and encrypts it into a cipher using another EncMacKeys.
    // The result is decryptable and the keys can be extracted with
    pub fn encrypt_serialized(&self, encrypt_with: &EncMacKeys) -> Result<Cipher, CipherError> {
        Cipher::encrypt(self.0.as_slice(), encrypt_with)
    }

    pub fn decrypt_from(
        cipher: &Cipher,
        decryption_keys: &EncMacKeys,
    ) -> Result<Self, CipherError> {
        const LEN: usize = secure_buffer::MAX_LEN;
        let mut data = SecureBuffer::<LEN>::from_pool();
        let dec_cipher = cipher.decrypt_to(decryption_keys, data.as_mut_slice())?;
        Self::from_slice(dec_cipher)
    }
}

// Private key is in DER format
#[derive(ZeroizeOnDrop)]
pub struct DerPrivateKey(Vec<u8>);
impl From<Vec<u8>> for DerPrivateKey {
    fn from(data: Vec<u8>) -> Self {
        DerPrivateKey(data)
    }
}
impl DerPrivateKey {
    pub(super) fn data(&self) -> &[u8] {
        &self.0
    }

    pub fn public_key(&self) -> Result<PublicKey, rsa::Error> {
        let priv_key = rsa::PrivateKey::from_pkcs8_der(self.data())?;
        Ok(priv_key.to_public_key())
    }
}

pub fn create_master_key(
    user_email: &str,
    user_password: &[u8],
    pbkdf_params: &PbkdfParameters,
) -> Result<MasterKey, CipherError> {
    get_pbkdf(pbkdf_params).create_master_key(user_email, user_password)
}

pub fn create_master_password_hash(
    master_key: &MasterKey,
    user_password: &[u8],
) -> MasterPasswordHash {
    let mut res = MasterPasswordHash::new();
    pbkdf2::pbkdf2_hmac::<Sha256>(
        master_key.0.as_slice(),
        user_password,
        1,
        res.0.as_mut_slice(),
    );
    res
}

pub fn decrypt_symmetric_keys(
    key_cipher: &Cipher,
    master_key: &MasterKey,
) -> Result<EncMacKeys, CipherError> {
    let keys = expand_master_key(master_key);
    EncMacKeys::decrypt_from(key_cipher, &keys)
}

pub fn decrypt_item_keys(
    keys: &EncMacKeys,
    item_key_cipher: &Cipher,
) -> Result<EncMacKeys, CipherError> {
    EncMacKeys::decrypt_from(item_key_cipher, keys)
}

pub fn decrypt_org_keys(
    private_key: &DerPrivateKey,
    org_key_cipher: &Cipher,
) -> Result<EncMacKeys, CipherError> {
    let dec_cipher = Zeroizing::new(org_key_cipher.decrypt_with_private_key(private_key)?);
    EncMacKeys::from_slice(&dec_cipher)
}

pub(in crate::bitwarden) fn expand_master_key(master_key: &MasterKey) -> EncMacKeys {
    type HkdfSha256 = Hkdf<Sha256>;

    let prk = HkdfSha256::from_prk(master_key.0.as_slice()).unwrap();

    let enc_info = "enc".as_bytes();
    let mac_info = "mac".as_bytes();

    let mut emk = EncMacKeys::empty();
    prk.expand(enc_info, emk.enc_mut()).unwrap();
    prk.expand(mac_info, emk.mac_mut()).unwrap();

    emk
}

#[test]
fn api_key_derivation_vector() {
    let mut master = MasterKey::new();
    master.buf_mut().fill(0);
    let keys = master.api_key_keys("test", &[0; 16]).unwrap();
    let vault = expand_master_key(&master);
    assert_ne!(keys.enc(), vault.enc());
    assert_ne!(keys.mac(), vault.mac());
    assert_eq!(
        BASE64_STANDARD.encode(keys.enc()),
        "L0+mUyro0AswuaQUN8ErQUxaE4XF/ZktxEra9UIviJw="
    );
    assert_eq!(
        BASE64_STANDARD.encode(keys.mac()),
        "cBt2E9sQWADHk9GLtOska6Y/0pO7XmqrffCAfWdVq7Y="
    );
}
