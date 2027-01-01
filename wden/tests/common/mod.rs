use api::VaultwardenClient;
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};
use user_init::{PBKDF2_USER_EMAIL, PBKDF2_USER_MASTER_PW_HASH, PBKDF2_USER_PASSWORD};
use wden::profile;

mod api;
pub mod puppet;
pub mod testdata;
pub mod user_init;
mod vault_init;

pub struct IntegrationTestContext {
    _container: ContainerAsync<GenericImage>,
    pub client: VaultwardenClient,
    pub http_port: u16,
    pub profile_name: String,
}

pub async fn setup() -> anyhow::Result<IntegrationTestContext> {
    let container = testcontainers::GenericImage::new("docker.io/vaultwarden/server", "latest")
        .with_exposed_port(80.tcp())
        .with_wait_for(WaitFor::message_on_stdout("Rocket has launched"))
        .with_env_var("I_REALLY_WANT_VOLATILE_STORAGE", "true")
        .start()
        .await?;

    let http_port = container.get_host_port_ipv4(80.tcp()).await?;
    let mut client = VaultwardenClient::new(http_port);

    if let Err(e) = prepare_data(&mut client).await {
        println!("Preparing Vaultwarden data failed. Printing logs...");
        let mut test_stdout = tokio::io::stdout();
        let mut vw_stdout = container.stdout(false);
        tokio::io::copy_buf(&mut vw_stdout, &mut test_stdout).await?;
        let mut vw_stderr = container.stderr(false);
        tokio::io::copy_buf(&mut vw_stderr, &mut test_stdout).await?;
        return Err(e);
    };

    let profile_name = format!("integrationtest_{}", uuid::Uuid::new_v4());

    Ok(IntegrationTestContext {
        _container: container,
        client,
        http_port,
        profile_name,
    })
}

async fn prepare_data(client: &mut VaultwardenClient) -> anyhow::Result<()> {
    user_init::init_users(client).await?;
    vault_init::init_vault_data(
        client,
        PBKDF2_USER_EMAIL,
        PBKDF2_USER_MASTER_PW_HASH,
        PBKDF2_USER_PASSWORD.as_bytes(),
    )
    .await?;

    Ok(())
}

// When dropping IntegrationTestContext, try to remove profile file
impl Drop for IntegrationTestContext {
    fn drop(&mut self) {
        let _ = profile::ProfileStore::delete(&self.profile_name);
    }
}
