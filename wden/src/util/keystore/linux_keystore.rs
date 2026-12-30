use std::cell::RefCell;

use super::PlatformKeystore;

use anyhow::Context;
use linux_keyutils::{Key, KeyRing, KeyRingIdentifier};

pub struct LinuxKeystore {
    keyring: KeyRing,
    lock_key: Option<Key>,
}

pub fn get_linux_keystore() -> anyhow::Result<Box<RefCell<dyn PlatformKeystore>>> {
    let keyring =
        KeyRing::from_special_id(KeyRingIdentifier::Process, true).context("KeyRing init fail")?;

    Ok(Box::new(RefCell::new(LinuxKeystore {
        keyring,
        lock_key: None,
    })))
}

impl Drop for LinuxKeystore {
    fn drop(&mut self) {
        if let Some(key) = self.lock_key.take()
            && let Err(e) = key.invalidate()
        {
            log::warn!("Failed to invalidate key while dropping LinuxKeystore: {e}");
        }
    }
}

impl PlatformKeystore for LinuxKeystore {
    fn store_key(&mut self, key_data: &[u8]) -> anyhow::Result<()> {
        if let Some(existing_key) = self.lock_key.take() {
            existing_key
                .invalidate()
                .context("Invalidating existing key failed")?;
        }

        let key = self
            .keyring
            .add_key("lock_key", key_data)
            .context("Adding key failed")?;
        self.lock_key = Some(key);

        Ok(())
    }

    fn retrieve_key_to<'a>(&mut self, mut buf: &'a mut [u8]) -> anyhow::Result<&'a [u8]> {
        let key = self.lock_key.take().context("Lock key not present")?;
        let read_res = key.read(&mut buf);
        if let Err(e) = key.invalidate() {
            log::warn!(
                "Failed to invalidate lock key from keyring after retrieval: {:?}",
                e
            );
        }
        let count = read_res.context("Data read failed")?;
        Ok(&buf[..count])
    }
}
