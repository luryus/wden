use crate::{
    bitwarden::{
        api::{self, CipherItem, Collection, Organization, TokenResponseSuccess},
        apikey::ApiKey,
        cipher::{self, Cipher, EncMacKeys, MasterKey, MasterPasswordHash, PbkdfParameters},
    },
    profile::{GlobalSettings, ProfileStore},
    ui::lock::{EncryptedLockData, LockData},
    util::keystore::PlatformKeystore,
};
use anyhow::Context;
use cipher::decrypt_symmetric_keys;
use maybe_owned::MaybeOwned;
use rayon::iter::{IntoParallelIterator, ParallelIterator};

use std::{
    cell::RefCell,
    cmp::Reverse,
    collections::HashMap,
    fmt::Display,
    marker::PhantomData,
    sync::{Arc, Mutex},
};

use super::{autolock::Autolocker, collections::CollectionSelection};

macro_rules! get_state_data {
    ($app_state_data: expr, $state: path) => {{
        match $app_state_data {
            $state(a) => a,
            _ => panic!(
                "App not in expected state: requested {}, was {}",
                stringify!($state),
                $app_state_data
            ),
        }
    }};
}

pub struct LoggedOut;

pub struct LoggingIn {
    email: Arc<String>,
    pbkdf: Arc<PbkdfParameters>,
    master_key: Arc<cipher::MasterKey>,
    master_password_hash: Arc<cipher::MasterPasswordHash>,
    api_key: Option<Arc<ApiKey>>,
}

pub struct Refreshing {
    email: Arc<String>,
    pbkdf: Arc<PbkdfParameters>,
    master_key: Arc<cipher::MasterKey>,
    api_key: Option<Arc<ApiKey>>,
}

impl From<LoggingIn> for Refreshing {
    fn from(logging_in: LoggingIn) -> Self {
        Self {
            email: logging_in.email,
            pbkdf: logging_in.pbkdf,
            master_key: logging_in.master_key,
            api_key: logging_in.api_key,
        }
    }
}

pub struct LoggedIn {
    refreshing_data: Refreshing,
    encrypted_user_key: Cipher,
}

impl LoggedIn {
    fn decrypt_keys(&self) -> Option<EncMacKeys> {
        let token_key = &self.encrypted_user_key;
        let master_key = &self.refreshing_data.master_key;
        decrypt_symmetric_keys(token_key, master_key).ok()
    }
}

pub struct Syncing {
    logged_in_data: LoggedIn,
    token: Arc<TokenResponseSuccess>,
}

pub struct Unlocked {
    logged_in_data: LoggedIn,
    token: Arc<TokenResponseSuccess>,
    vault_data: Arc<HashMap<String, CipherItem>>,
    organizations: Arc<HashMap<String, Organization>>,
    collections: Arc<HashMap<String, Collection>>,
}

impl Unlocked {
    fn get_organization_keys<'a>(
        &self,
        organization_id: &str,
        user_keys: &EncMacKeys,
        cache: Option<&'a HashMap<&str, EncMacKeys>>,
    ) -> anyhow::Result<MaybeOwned<'a, EncMacKeys>> {
        if let Some(c) = cache
            && let Some(cached_keys) = c.get(organization_id)
        {
            return Ok(cached_keys.into());
        }
        Ok(self
            .decrypt_organization_keys(organization_id, user_keys)?
            .into())
    }

    fn decrypt_organization_keys(
        &self,
        organization_id: &str,
        user_keys: &EncMacKeys,
    ) -> anyhow::Result<EncMacKeys> {
        let organization = self
            .organizations
            .get(organization_id)
            .with_context(|| format!("Org not found with id {organization_id}"))?;
        let private_key = self.token.private_key.decrypt(user_keys)?.into();
        Ok(cipher::decrypt_org_keys(&private_key, &organization.key)?)
    }

    fn get_keys_for_item(&self, item: &api::CipherItem) -> Option<EncMacKeys> {
        let user_keys = self.logged_in_data.decrypt_keys()?;
        let resolved =
            crate::bitwarden::keys::resolve_item_keys(item, user_keys.into(), |oid, uk| {
                self.get_organization_keys(oid, uk, None)
                    .inspect_err(|e| log::warn!("Org key decryption failed: {e}"))
                    .ok()
            })?;

        match resolved {
            MaybeOwned::Owned(keys) => Some(keys),
            MaybeOwned::Borrowed(_) => {
                panic!("Bug: get_keys_for_item should only handle owned keys")
            }
        }
    }

    fn get_keys_for_collection(&self, collection: &Collection) -> Option<EncMacKeys> {
        let user_keys = self.logged_in_data.decrypt_keys()?;
        self.decrypt_organization_keys(&collection.organization_id, &user_keys)
            .inspect_err(|e| log::warn!("Error decrypting org keys: {e}"))
            .ok()
    }

    fn get_org_key_cache_for_vault(&self, user_keys: &EncMacKeys) -> HashMap<&str, EncMacKeys> {
        // Can't cache a big number of organisation keys because our SecureBuffer pool is limited.
        // 16 has been determined as a "good" limit based on the current SecureBuffer pool size, its usage patterns,
        // and the rayon thread limit for parallel decryption ops.
        const ORG_KEY_CACHE_LIMIT: usize = 16;

        let org_ids: Vec<_> = if self.organizations.len() > ORG_KEY_CACHE_LIMIT {
            log::warn!(
                "Only {ORG_KEY_CACHE_LIMIT} out of {} organizations will get decrypted keys cached. Performance may suffer.",
                self.organizations.len()
            );

            // Prefer caching the biggest organisations (the ones with most items and collections), as they will benefit
            // most from the cache.
            let mut org_item_counts: HashMap<&str, usize> = self
                .organizations
                .keys()
                .map(|oid| (oid.as_str(), 0))
                .collect();
            let org_ids = self
                .vault_data
                .values()
                .filter_map(|i| i.organization_id.as_ref())
                .chain(self.collections.values().map(|c| &c.organization_id));
            for id in org_ids {
                if let Some(c) = org_item_counts.get_mut(id.as_str()) {
                    *c += 1;
                }
            }

            let mut org_item_counts: Vec<_> = org_item_counts.into_iter().collect();
            org_item_counts.sort_unstable_by_key(|(_, c)| Reverse(*c));

            org_item_counts
                .into_iter()
                .map(|(oid, _)| oid)
                .take(ORG_KEY_CACHE_LIMIT)
                .collect()
        } else {
            self.organizations.keys().map(|s| s.as_str()).collect()
        };

        org_ids
            .into_par_iter()
            .filter_map(|oid| {
                self.decrypt_organization_keys(oid, user_keys)
                    .inspect_err(|e| log::warn!("Decrypting org {oid} keys failed: {e}"))
                    .ok()
                    .map(|key| (oid, key))
            })
            .collect()
    }
}

pub struct Locked {
    email: Arc<String>,
    pbkdf: Arc<PbkdfParameters>,
    encrypted_user_key: Cipher,
    vault_data: Arc<HashMap<String, CipherItem>>,
    organizations: Arc<HashMap<String, Organization>>,
    collections: Arc<HashMap<String, Collection>>,
    encrypted_lock_data: EncryptedLockData,
    user_pw_encrypted_lock_key: Cipher,
    keystore: Option<Box<RefCell<dyn PlatformKeystore>>>,
    collection_selection: CollectionSelection,
}

pub struct Unlocking {
    locked_data: Locked,
    master_key: Arc<MasterKey>,
}

impl Unlocking {
    fn decrypt_keys(&self) -> anyhow::Result<EncMacKeys> {
        let token_key = &self.locked_data.encrypted_user_key;
        let master_key = &self.master_key;
        decrypt_symmetric_keys(token_key, master_key).context("Decrypting keys failed")
    }
}

enum AppStateData {
    LoggedOut(LoggedOut),
    LoggingIn(LoggingIn),
    Refreshing(Refreshing),
    Syncing(Syncing),
    Unlocked(Unlocked),
    Locked(Locked),
    Unlocking(Unlocking),

    // An intermediate helper state used for moving the data values
    // from behind references
    Intermediate,
}

impl Display for AppStateData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AppStateData::LoggedOut(_) => f.write_str("LoggedOut"),
            AppStateData::LoggingIn(_) => f.write_str("LoggingIn"),
            AppStateData::Refreshing(_) => f.write_str("Refreshing"),
            AppStateData::Syncing(_) => f.write_str("Syncing"),
            AppStateData::Unlocked(_) => f.write_str("Unlocked"),
            AppStateData::Locked(_) => f.write_str("Locked"),
            AppStateData::Unlocking(_) => f.write_str("Unlocking"),
            AppStateData::Intermediate => f.write_str("Intermediate"),
        }
    }
}

pub struct UserData {
    global_settings: Arc<GlobalSettings>,
    profile_store: Arc<ProfileStore>,
    autolocker: Arc<Mutex<Autolocker>>,
    state_data: AppStateData,
}

/// A pseudo-state: either LoggingIn or Refreshing
pub struct LoggingInLikeState;

pub struct StatefulUserData<'a, T> {
    user_data: &'a mut UserData,
    state: PhantomData<T>,
}

impl<'a, T> StatefulUserData<'a, T> {
    fn new(user_data: &'a mut UserData) -> Self {
        Self {
            user_data,
            state: PhantomData,
        }
    }

    pub fn global_settings(&self) -> &Arc<GlobalSettings> {
        &self.user_data.global_settings
    }

    pub fn profile_store(&self) -> Arc<ProfileStore> {
        self.user_data.profile_store.clone()
    }

    pub fn autolocker(&self) -> Arc<Mutex<Autolocker>> {
        self.user_data.autolocker.clone()
    }
}

impl UserData {
    pub fn new(
        global_settings: Arc<GlobalSettings>,
        profile_store: Arc<ProfileStore>,
        autolocker: Arc<Mutex<Autolocker>>,
    ) -> UserData {
        let state = AppStateData::LoggedOut(LoggedOut);
        UserData {
            autolocker,
            profile_store,
            global_settings,
            state_data: state,
        }
    }

    pub fn with_logged_out_state(&mut self) -> Option<StatefulUserData<'_, LoggedOut>> {
        match &self.state_data {
            &AppStateData::LoggedOut(_) => Some(StatefulUserData::new(self)),
            _ => None,
        }
    }

    pub fn with_logging_in_state(&mut self) -> Option<StatefulUserData<'_, LoggingIn>> {
        match &self.state_data {
            &AppStateData::LoggingIn(_) => Some(StatefulUserData::new(self)),
            _ => None,
        }
    }

    pub fn with_unlocked_state(&mut self) -> Option<StatefulUserData<'_, Unlocked>> {
        match &self.state_data {
            &AppStateData::Unlocked(_) => Some(StatefulUserData::new(self)),
            _ => None,
        }
    }

    pub fn with_syncing_state(&mut self) -> Option<StatefulUserData<'_, Syncing>> {
        match &self.state_data {
            &AppStateData::Syncing(_) => Some(StatefulUserData::new(self)),
            _ => None,
        }
    }

    pub fn with_locked_state(&mut self) -> Option<StatefulUserData<'_, Locked>> {
        match &self.state_data {
            &AppStateData::Locked(_) => Some(StatefulUserData::new(self)),
            _ => None,
        }
    }

    pub fn with_logging_in_like_state(
        &mut self,
    ) -> Option<StatefulUserData<'_, LoggingInLikeState>> {
        match &self.state_data {
            AppStateData::Refreshing(_) => Some(StatefulUserData::new(self)),
            AppStateData::LoggingIn(_) => Some(StatefulUserData::new(self)),
            _ => None,
        }
    }
}

impl<'a> StatefulUserData<'a, LoggedOut> {
    pub fn into_logging_in(
        self,
        master_key: Arc<MasterKey>,
        master_password_hash: Arc<MasterPasswordHash>,
        pbkdf: Arc<PbkdfParameters>,
        email: Arc<String>,
        api_key: Option<Arc<ApiKey>>,
    ) -> StatefulUserData<'a, LoggingIn> {
        self.user_data.state_data = AppStateData::LoggingIn(LoggingIn {
            email,
            pbkdf,
            master_key,
            master_password_hash,
            api_key,
        });

        StatefulUserData::new(self.user_data)
    }
}

impl<'a> StatefulUserData<'a, LoggingIn> {
    fn state(&self) -> &LoggingIn {
        get_state_data!(&self.user_data.state_data, AppStateData::LoggingIn)
    }

    pub fn into_logged_out(self) -> StatefulUserData<'a, LoggedOut> {
        into_logged_out_impl(self.user_data)
    }

    pub fn master_password_hash(&self) -> Arc<MasterPasswordHash> {
        self.state().master_password_hash.clone()
    }
}

impl<'a> StatefulUserData<'a, LoggingInLikeState> {
    pub fn into_syncing(self, token: Arc<TokenResponseSuccess>) -> StatefulUserData<'a, Syncing> {
        let state_data =
            std::mem::replace(&mut self.user_data.state_data, AppStateData::Intermediate);

        // LoggingIn-like: either LoggingIn or Refreshing
        let refreshing_data = match state_data {
            AppStateData::LoggingIn(logging_in) => logging_in.into(),
            _ => get_state_data!(state_data, AppStateData::Refreshing),
        };

        self.user_data.state_data = AppStateData::Syncing(Syncing {
            logged_in_data: LoggedIn {
                refreshing_data,
                encrypted_user_key: token.key.clone(),
            },
            token,
        });

        StatefulUserData::new(self.user_data)
    }

    pub fn into_logged_out(self) -> StatefulUserData<'a, LoggedOut> {
        into_logged_out_impl(self.user_data)
    }
}

fn into_logged_out_impl(user_data: &mut UserData) -> StatefulUserData<'_, LoggedOut> {
    user_data.autolocker.lock().unwrap().clear_autolock_time();
    user_data.state_data = AppStateData::LoggedOut(LoggedOut);
    StatefulUserData::new(user_data)
}

impl<'a> StatefulUserData<'a, Syncing> {
    fn state(&self) -> &Syncing {
        get_state_data!(&self.user_data.state_data, AppStateData::Syncing)
    }

    pub fn email(&self) -> &Arc<String> {
        &self.state().logged_in_data.refreshing_data.email
    }

    pub fn api_key(&self) -> Option<Arc<ApiKey>> {
        self.state().logged_in_data.refreshing_data.api_key.clone()
    }

    pub fn token(&self) -> Arc<TokenResponseSuccess> {
        self.state().token.clone()
    }

    pub fn into_unlocked(
        self,
        token: Arc<TokenResponseSuccess>,
        vault_data: Arc<HashMap<String, CipherItem>>,
        organizations: Arc<HashMap<String, Organization>>,
        collections: Arc<HashMap<String, Collection>>,
    ) -> StatefulUserData<'a, Unlocked> {
        let state_data =
            std::mem::replace(&mut self.user_data.state_data, AppStateData::Intermediate);
        let syncing_data = get_state_data!(state_data, AppStateData::Syncing);
        let unlocked_data = Unlocked {
            token,
            logged_in_data: syncing_data.logged_in_data,
            vault_data,
            organizations,
            collections,
        };

        self.user_data.state_data = AppStateData::Unlocked(unlocked_data);

        StatefulUserData::new(self.user_data)
    }

    pub fn into_refreshing(self) -> StatefulUserData<'a, Refreshing> {
        let state_data =
            std::mem::replace(&mut self.user_data.state_data, AppStateData::Intermediate);
        let syncing_data = get_state_data!(state_data, AppStateData::Syncing);

        self.user_data.state_data =
            AppStateData::Refreshing(syncing_data.logged_in_data.refreshing_data);

        StatefulUserData::new(self.user_data)
    }
}

impl<'a> StatefulUserData<'a, Unlocked> {
    fn state(&self) -> &Unlocked {
        get_state_data!(&self.user_data.state_data, AppStateData::Unlocked)
    }

    pub fn into_locked(
        self,
        encrypted_lock_data: EncryptedLockData,
        user_pw_encrypted_lock_key: Cipher,
        keystore: Option<Box<RefCell<dyn PlatformKeystore>>>,
        collection_selection: CollectionSelection,
    ) -> StatefulUserData<'a, Locked> {
        let state_data =
            std::mem::replace(&mut self.user_data.state_data, AppStateData::Intermediate);
        let unlocked_data = get_state_data!(state_data, AppStateData::Unlocked);

        self.user_data
            .autolocker
            .lock()
            .unwrap()
            .clear_autolock_time();

        let locked_data = Locked {
            email: unlocked_data.logged_in_data.refreshing_data.email,
            pbkdf: unlocked_data.logged_in_data.refreshing_data.pbkdf,
            encrypted_user_key: unlocked_data.logged_in_data.encrypted_user_key.clone(),
            vault_data: unlocked_data.vault_data,
            organizations: unlocked_data.organizations,
            collections: unlocked_data.collections,
            encrypted_lock_data,
            user_pw_encrypted_lock_key,
            keystore,
            collection_selection,
        };

        self.user_data.state_data = AppStateData::Locked(locked_data);

        StatefulUserData::new(self.user_data)
    }

    pub fn into_syncing(self) -> StatefulUserData<'a, Syncing> {
        let state_data =
            std::mem::replace(&mut self.user_data.state_data, AppStateData::Intermediate);
        let unlocked_data = get_state_data!(state_data, AppStateData::Unlocked);

        self.user_data
            .autolocker
            .lock()
            .unwrap()
            .clear_autolock_time();
        self.user_data.state_data = AppStateData::Syncing(Syncing {
            logged_in_data: unlocked_data.logged_in_data,
            token: unlocked_data.token,
        });

        StatefulUserData::new(self.user_data)
    }

    pub fn decrypt_keys(&self) -> Option<EncMacKeys> {
        self.state().logged_in_data.decrypt_keys()
    }

    pub fn vault_data(&self) -> &Arc<HashMap<String, CipherItem>> {
        &self.state().vault_data
    }

    pub fn collections(&self) -> &Arc<HashMap<String, Collection>> {
        &self.state().collections
    }

    pub fn get_keys_for_item(&self, item: &CipherItem) -> Option<EncMacKeys> {
        self.state().get_keys_for_item(item)
    }

    pub fn get_keys_for_collection(&self, collection: &Collection) -> Option<EncMacKeys> {
        self.state().get_keys_for_collection(collection)
    }

    pub(super) fn organization_key_resolver<'cache>(
        &'cache self,
        cache: &'cache HashMap<&str, EncMacKeys>,
    ) -> impl Fn(&String, &EncMacKeys) -> Option<MaybeOwned<'cache, EncMacKeys>> + Sync {
        let unlocked = self.state();
        move |oid, keys| unlocked.get_organization_keys(oid, keys, Some(cache)).ok()
    }

    pub fn get_org_key_cache_for_vault(&self, user_keys: &EncMacKeys) -> HashMap<&str, EncMacKeys> {
        self.state().get_org_key_cache_for_vault(user_keys)
    }

    pub fn token(&self) -> Arc<TokenResponseSuccess> {
        self.state().token.clone()
    }

    pub fn master_key(&self) -> &MasterKey {
        &self.state().logged_in_data.refreshing_data.master_key
    }

    pub fn api_key(&self) -> Option<Arc<ApiKey>> {
        self.state().logged_in_data.refreshing_data.api_key.clone()
    }

    pub fn email(&self) -> &Arc<String> {
        &self.state().logged_in_data.refreshing_data.email
    }
}

impl<'a> StatefulUserData<'a, Unlocking> {
    fn state(&self) -> &Unlocking {
        get_state_data!(&self.user_data.state_data, AppStateData::Unlocking)
    }

    pub fn decrypt_lock_data(&self) -> anyhow::Result<LockData> {
        let s = self.state();
        let keys = s.decrypt_keys()?;

        let lock_keys = EncMacKeys::decrypt_from(&s.locked_data.user_pw_encrypted_lock_key, &keys)?;
        s.locked_data.encrypted_lock_data.decrypt_data(&lock_keys)
    }

    pub fn collection_selection(&self) -> CollectionSelection {
        self.state().locked_data.collection_selection.clone()
    }

    pub fn into_unlocked(
        self,
        token: Arc<TokenResponseSuccess>,
        api_key: Option<Arc<ApiKey>>,
    ) -> StatefulUserData<'a, Unlocked> {
        let state_data =
            std::mem::replace(&mut self.user_data.state_data, AppStateData::Intermediate);
        let unlocking_data = get_state_data!(state_data, AppStateData::Unlocking);
        let locked_data = unlocking_data.locked_data;

        let unlocked_data = Unlocked {
            logged_in_data: LoggedIn {
                refreshing_data: Refreshing {
                    email: locked_data.email,
                    pbkdf: locked_data.pbkdf,
                    master_key: unlocking_data.master_key,
                    api_key,
                },
                encrypted_user_key: locked_data.encrypted_user_key,
            },
            organizations: locked_data.organizations,
            vault_data: locked_data.vault_data,
            collections: locked_data.collections,
            token,
        };

        self.user_data.state_data = AppStateData::Unlocked(unlocked_data);

        StatefulUserData::new(self.user_data)
    }
}

impl<'a> StatefulUserData<'a, Locked> {
    fn state(&self) -> &Locked {
        get_state_data!(&self.user_data.state_data, AppStateData::Locked)
    }

    pub fn email(&self) -> &Arc<String> {
        &self.state().email
    }

    pub fn pbkdf(&self) -> &Arc<PbkdfParameters> {
        &self.state().pbkdf
    }

    pub fn encrypted_user_key(&self) -> &Cipher {
        &self.state().encrypted_user_key
    }

    pub fn has_biometric_keys(&self) -> bool {
        self.state().keystore.is_some()
    }

    pub fn keystore(&self) -> Option<&RefCell<dyn PlatformKeystore>> {
        self.state().keystore.as_ref().map(|x| x.as_ref())
    }

    pub fn encrypted_lock_data(&self) -> &EncryptedLockData {
        &self.state().encrypted_lock_data
    }

    pub fn into_unlocking(self, master_key: Arc<MasterKey>) -> StatefulUserData<'a, Unlocking> {
        let state_data =
            std::mem::replace(&mut self.user_data.state_data, AppStateData::Intermediate);
        let locked_data = get_state_data!(state_data, AppStateData::Locked);

        let unlocking_data = Unlocking {
            locked_data,
            master_key,
        };

        self.user_data.state_data = AppStateData::Unlocking(unlocking_data);

        StatefulUserData::new(self.user_data)
    }
}
