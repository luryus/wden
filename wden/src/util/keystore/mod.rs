use std::cell::RefCell;

use secure_buffer::SecureBuffer;

use crate::bitwarden::cipher::EncMacKeys;

pub trait PlatformKeystore {
    fn store_key(&mut self, data: &[u8]) -> anyhow::Result<()>;
    fn retrieve_key_to<'a>(&mut self, buf: &'a mut [u8]) -> anyhow::Result<&'a [u8]>;

    fn store_enc_mac_keys(&mut self, keys: &EncMacKeys) -> anyhow::Result<()> {
        let mut buf: SecureBuffer<'_, { EncMacKeys::total_len() }> = SecureBuffer::from_pool();
        keys.store_to_slice(buf.as_mut_slice())?;
        self.store_key(buf.as_slice())
    }

    fn retrieve_enc_mac_keys(&mut self) -> anyhow::Result<EncMacKeys> {
        let mut buf: SecureBuffer<'_, { EncMacKeys::total_len() }> = SecureBuffer::from_pool();
        let key_data = self.retrieve_key_to(buf.as_mut_slice())?;
        Ok(EncMacKeys::from_slice(key_data)?)
    }
}

pub fn get_platform_keystore() -> anyhow::Result<Box<RefCell<dyn PlatformKeystore>>> {
    #[cfg(target_os = "linux")]
    {
        linux_keystore::get_linux_keystore()
    }

    #[cfg(windows)]
    {
        windows_keystore::get_windows_keystore()
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    {
        anyhow::bail!("Platform keystore not supported on this OS")
    }
}

#[cfg(target_os = "linux")]
mod linux_keystore;

#[cfg(windows)]
mod windows_keystore;
