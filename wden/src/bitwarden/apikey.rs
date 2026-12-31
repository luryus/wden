use anyhow::Context;
use anyhow::anyhow;
use base64::prelude::*;
use rand::TryRng;
use serde::{Deserialize, Serialize};
use zeroize::ZeroizeOnDrop;
use zeroize::Zeroizing;

use crate::bitwarden::cipher::MasterKey;

use super::cipher::{self, Cipher, PbkdfParameters};

#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
pub struct ApiKey {
    pub email: String,
    pub client_id: String,
    pub client_secret: String,
}

#[derive(Deserialize, Serialize, Clone)]
pub struct EncryptedApiKey {
    encrypted_key: Cipher,
    account_kdf: PbkdfParameters,
    salt: String,
}

fn validate(params: &PbkdfParameters) -> anyhow::Result<()> {
    anyhow::ensure!(params.iterations > 0, "Invalid KDF iterations");
    if params.kdf == cipher::KeyDerivationFunction::Argon2id {
        anyhow::ensure!(
            params.memory_mib > 0
                && params.memory_mib.checked_mul(1024).is_some()
                && params.parallelism > 0,
            "Invalid Argon2 parameters"
        );
    }
    Ok(())
}

impl EncryptedApiKey {
    pub fn kdf_params(&self) -> &PbkdfParameters {
        &self.account_kdf
    }

    /// Verifies the master key by decrypting the vault key returned by the server.
    ///
    /// Reuses the master key that decrypted the stored API key unless the server's
    /// current KDF parameters differ from the stored ones. In that case, derives
    /// a new master key from `email` and `password` using the current parameters.
    ///
    /// Returns the verified master key and a flag that is `true` if the KDF
    /// parameters changed and the caller should re-encrypt the stored API key
    /// with the returned key and current parameters.
    pub fn verify_login(
        &self,
        master_key: cipher::MasterKey,
        email: &str,
        password: &[u8],
        params: &PbkdfParameters,
        vault_key: &Cipher,
    ) -> anyhow::Result<(cipher::MasterKey, bool)> {
        validate(params)?;
        let refresh = &self.account_kdf != params;
        let master_key = if refresh {
            cipher::create_master_key(email, password, params)?
        } else {
            master_key
        };
        cipher::decrypt_symmetric_keys(vault_key, &master_key)
            .context("Master password verification failed. Re-enroll if your password changed.")?;
        Ok((master_key, refresh))
    }

    pub fn decrypt(
        &self,
        profile_name: &str,
        email: &str,
        master_key: &MasterKey,
    ) -> anyhow::Result<ApiKey> {
        validate(&self.account_kdf)?;
        let salt: [u8; 16] = BASE64_STANDARD
            .decode(&self.salt)?
            .try_into()
            .map_err(|_| anyhow!("Invalid API key salt"))?;
        let api_key_keys = master_key.api_key_keys(profile_name, &salt)?;
        let bytes = Zeroizing::new(self.encrypted_key.decrypt(&api_key_keys)?);
        let key = ApiKey::deserialize_from_bytes(&bytes)?;
        anyhow::ensure!(key.email == email, "API key email mismatch");
        Ok(key)
    }
}

impl ApiKey {
    pub fn new(email: String, client_id: String, client_secret: String) -> Self {
        Self {
            email,
            client_id,
            client_secret,
        }
    }

    pub fn serialize_to_bytes(&self) -> anyhow::Result<Vec<u8>> {
        serde_json::to_vec(self).context("Serializing API key failed")
    }

    pub fn deserialize_from_bytes(data: &[u8]) -> anyhow::Result<Self> {
        serde_json::from_slice(data).context("Parsing API key failed")
    }

    pub fn encrypt(
        &self,
        profile: &str,
        master: &cipher::MasterKey,
        params: &PbkdfParameters,
    ) -> anyhow::Result<EncryptedApiKey> {
        validate(params)?;

        let mut salt = [0; 16];
        rand::rngs::SysRng.try_fill_bytes(&mut salt)?;

        let keys = master.api_key_keys(profile, &salt)?;
        let serialized = Zeroizing::new(self.serialize_to_bytes()?);
        let encrypted_key = Cipher::encrypt(&serialized, &keys)?;

        Ok(EncryptedApiKey {
            encrypted_key,
            account_kdf: params.clone(),
            salt: BASE64_STANDARD.encode(salt),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipher::KeyDerivationFunction::{Argon2id, Pbkdf2};

    const EMAIL: &str = "test@example.org";
    const PASSWORD: &[u8] = b"test password";
    const PARAMS: PbkdfParameters = PbkdfParameters {
        kdf: Pbkdf2,
        iterations: 100,
        memory_mib: 0,
        parallelism: 0,
    };

    fn example() -> ApiKey {
        ApiKey::new(EMAIL.into(), "id".into(), "secret".into())
    }

    #[test]
    fn refresh_after_account_kdf_change() {
        let master = cipher::create_master_key(EMAIL, PASSWORD, &PARAMS).unwrap();
        let stored = example().encrypt("test", &master, &PARAMS).unwrap();
        let params = PbkdfParameters {
            kdf: Argon2id,
            iterations: 2,
            memory_mib: 19,
            parallelism: 1,
        };
        let current_master = cipher::create_master_key(EMAIL, PASSWORD, &params).unwrap();
        let wrapping_keys = cipher::expand_master_key(&current_master);
        let vault = cipher::EncMacKeys::secure_generate()
            .unwrap()
            .encrypt_serialized(&wrapping_keys)
            .unwrap();
        let cached = cipher::create_master_key(EMAIL, PASSWORD, stored.kdf_params()).unwrap();
        let api = stored.decrypt("test", EMAIL, &cached).unwrap();
        assert!(
            stored
                .verify_login(master, EMAIL, b"wrong", &params, &vault)
                .is_err()
        );
        let (master, refresh) = stored
            .verify_login(cached, EMAIL, PASSWORD, &params, &vault)
            .unwrap();
        assert!(refresh);
        let encrypted = api.encrypt("test", &master, &params).unwrap();
        let stored: EncryptedApiKey =
            serde_json::from_slice(&serde_json::to_vec(&encrypted).unwrap()).unwrap();
        let cached = cipher::create_master_key(EMAIL, PASSWORD, stored.kdf_params()).unwrap();
        let api = stored.decrypt("test", EMAIL, &cached).unwrap();
        let (_, refresh) = stored
            .verify_login(cached, EMAIL, PASSWORD, &params, &vault)
            .unwrap();
        assert!(!refresh);
        assert_eq!(api.client_secret, "secret");
    }

    #[test]
    fn v2_rejects_changes() {
        let master = cipher::create_master_key(EMAIL, PASSWORD, &PARAMS).unwrap();
        let encrypt =
            || serde_json::to_value(example().encrypt("test", &master, &PARAMS).unwrap()).unwrap();
        let record = encrypt();
        let other = encrypt();
        assert_ne!(record["salt"], other["salt"]);
        assert_ne!(record["encrypted_key"], other["encrypted_key"]);
        let stored: EncryptedApiKey = serde_json::from_value(record.clone()).unwrap();
        let wrong = cipher::create_master_key(EMAIL, b"wrong", stored.kdf_params()).unwrap();
        assert!(stored.decrypt("test", EMAIL, &wrong).is_err());
        assert!(stored.decrypt("other", EMAIL, &master).is_err());
        for (field, value) in [
            ("/account_kdf/iterations", 0.into()),
            ("/account_kdf/iterations", 101.into()),
            ("/salt", "AA==".into()),
            ("/salt", other["salt"].clone()),
            ("/encrypted_key", other["encrypted_key"].clone()),
            ("/encrypted_key", "0.AA==|AA==".into()),
        ] {
            let mut changed = record.clone();
            *changed.pointer_mut(field).unwrap() = value;
            let Ok(stored) = serde_json::from_value::<EncryptedApiKey>(changed) else {
                continue;
            };
            let key = cipher::create_master_key(EMAIL, PASSWORD, stored.kdf_params()).unwrap();
            assert!(stored.decrypt("test", EMAIL, &key).is_err(), "{field}");
        }
    }
}
