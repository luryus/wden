use std::cell::RefCell;

use anyhow::Context;
use secure_buffer::SecureBuffer;
use windows::Win32::Security::Cryptography::{
    CRYPTPROTECTMEMORY_BLOCK_SIZE, CRYPTPROTECTMEMORY_SAME_PROCESS, CryptProtectMemory,
    CryptUnprotectMemory,
};
use zeroize::Zeroizing;

use super::PlatformKeystore;

pub struct WindowsKeystore {
    encrypted_data: Option<Zeroizing<Vec<u8>>>,
}

pub fn get_windows_keystore() -> anyhow::Result<Box<RefCell<dyn PlatformKeystore>>> {
    Ok(Box::new(RefCell::new(WindowsKeystore {
        encrypted_data: None,
    })))
}

impl PlatformKeystore for WindowsKeystore {
    fn store_key(&mut self, data: &[u8]) -> anyhow::Result<()> {
        use secure_buffer::MAX_LEN;

        self.encrypted_data = None; // drop + zeroize any existing via Zeroizing

        anyhow::ensure!(
            data.len()
                .is_multiple_of(CRYPTPROTECTMEMORY_BLOCK_SIZE as usize),
            "Key len must be multiple of {CRYPTPROTECTMEMORY_BLOCK_SIZE}"
        );
        anyhow::ensure!(data.len() <= MAX_LEN, "Key len must be <= {MAX_LEN}");

        let mut enc_data: SecureBuffer<'_, MAX_LEN> = SecureBuffer::from_pool();
        let enc_data_slice = &mut enc_data.as_mut_slice()[..data.len()];
        enc_data_slice.copy_from_slice(data);

        // SAFETY: enc_data_slice buffer is aligned. The len has been validated to be
        // small enough and multiple of CRYPTPROTECTMEMORY_BLOCK_SIZE as CryptProtectMemory
        // requires.
        unsafe {
            CryptProtectMemory(
                enc_data_slice.as_mut_ptr() as *mut core::ffi::c_void,
                enc_data_slice.len() as u32,
                CRYPTPROTECTMEMORY_SAME_PROCESS,
            )
            .context("CryptProtectMemory failed")?;
        };

        self.encrypted_data = Some(Zeroizing::new(enc_data_slice.to_vec()));
        Ok(())
    }

    fn retrieve_key_to<'a>(&mut self, buf: &'a mut [u8]) -> anyhow::Result<&'a [u8]> {
        let encrypted = self
            .encrypted_data
            .take()
            .context("No encrypted data stored")?;

        anyhow::ensure!(
            encrypted.len() <= buf.len(),
            "Encrypted data ({}) exceeds buffer size ({})",
            encrypted.len(),
            buf.len()
        );
        assert!(
            encrypted
                .len()
                .is_multiple_of(CRYPTPROTECTMEMORY_BLOCK_SIZE as usize),
            "Encrypted length {} is not valid for CryptUnprotectMemory",
            encrypted.len()
        );

        // Copy data to the target buffer to decrypt in-place.
        let target_slice = &mut buf[..encrypted.len()];
        target_slice.copy_from_slice(&encrypted);

        // SAFETY: Length has been validated to match the CryptUnprotectMemory contract.
        unsafe {
            CryptUnprotectMemory(
                target_slice.as_mut_ptr() as *mut core::ffi::c_void,
                target_slice
                    .len()
                    .try_into()
                    .expect("target_slice.len() could not fit u32"),
                CRYPTPROTECTMEMORY_SAME_PROCESS,
            )
            .context("CryptUnprotectMemory failed")?;
        }

        Ok(target_slice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bitwarden::cipher::EncMacKeys;

    #[test]
    fn enc_mac_keys_round_trip_only_once() -> anyhow::Result<()> {
        let store = get_windows_keystore()?;
        let mut store = store.borrow_mut();
        let data: [u8; EncMacKeys::total_len()] = std::array::from_fn(|i| i as u8);
        store.store_enc_mac_keys(&EncMacKeys::from_slice(&data)?)?;

        let mut recovered = [0; EncMacKeys::total_len()];
        store
            .retrieve_enc_mac_keys()?
            .store_to_slice(&mut recovered)?;
        assert_eq!(recovered, data);
        assert!(store.retrieve_enc_mac_keys().is_err());
        Ok(())
    }

    #[test]
    fn storing_again_replaces_the_key() -> anyhow::Result<()> {
        let store = get_windows_keystore()?;
        let mut store = store.borrow_mut();
        let replacement = [2; EncMacKeys::total_len()];
        store.store_key(&[1; EncMacKeys::total_len()])?;
        store.store_key(&replacement)?;

        let mut buf = [0; secure_buffer::MAX_LEN];
        assert_eq!(store.retrieve_key_to(&mut buf)?, replacement);
        Ok(())
    }

    #[test]
    fn rejects_invalid_key_lengths() -> anyhow::Result<()> {
        let store = get_windows_keystore()?;
        let mut store = store.borrow_mut();
        const BLOCK: usize = CRYPTPROTECTMEMORY_BLOCK_SIZE as usize;
        assert!(store.store_key(&[0; BLOCK - 1]).is_err());
        assert!(
            store
                .store_key(&[0; secure_buffer::MAX_LEN + BLOCK])
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn rejects_short_output_buffer() -> anyhow::Result<()> {
        let store = get_windows_keystore()?;
        let mut store = store.borrow_mut();
        store.store_key(&[1; EncMacKeys::total_len()])?;
        let mut buf = [0; EncMacKeys::total_len() - 1];
        assert!(store.retrieve_key_to(&mut buf).is_err());
        Ok(())
    }
}
