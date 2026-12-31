#![cfg(feature = "puppet-integration-tests")]

mod common;

#[tokio_test_shutdown_timeout::test]
pub(crate) async fn test_normal_flows_pbkdf2() -> anyhow::Result<()> {
    use cursive::{
        backends::puppet::observed::ObservedPieceInterface,
        event::{Event, Key},
    };
    use wden::bitwarden::server::ServerConfiguration;

    use common::puppet::*;

    let ctx = common::setup().await?;
    let profile_name = ctx.profile_name.clone();

    let server_config = ServerConfiguration::single_host(
        format!("http://localhost:{}", ctx.http_port)
            .parse()
            .unwrap(),
    );

    let ui = launch_ui(profile_name, Some(server_config), true)?;
    let (input, output) = (&ui.input, &ui.output);

    // Login
    println!("Logging in...");
    wait_until_string_visible("Log in", output)?;
    send_string("test.pbkdf2@example.com", input)?;
    input.send(Some(Event::Key(Key::Tab)))?;
    send_string("testpassword", input)?;
    input.send(Some(Event::Key(Key::Enter)))?;
    wait_until_string_visible("Vault", output)?;

    // Lock and unlock
    input.send(Some(Event::CtrlChar('l')))?;
    wait_until_string_visible("Vault locked", output)?;
    send_string("testpassword", input)?;
    input.send(Some(Event::Key(Key::Enter)))?;
    let screen = wait_until_string_visible("Vault", output)?;
    println!("Logged in.");

    // Verify all the items are visible
    let item_names = [
        common::testdata::PERSONAL_CARD_1.name,
        common::testdata::PERSONAL_LOGIN_1.name,
        common::testdata::PERSONAL_LOGIN_2.name,
        common::testdata::PERSONAL_LOGIN_3.name,
        common::testdata::PERSONAL_NOTE_1.name,
        common::testdata::PERSONAL_NOTE_2.name,
        common::testdata::ORG_1_COLL_1_LOGIN_1.name,
        common::testdata::ORG_1_COLL_1_LOGIN_2.name,
        common::testdata::ORG_1_COLL_1_LOGIN_3.name,
        common::testdata::ORG_1_COLL_2_LOGIN_1.name,
        common::testdata::ORG_1_COLL_2_LOGIN_2.name,
        common::testdata::ORG_1_COLL_2_LOGIN_3.name,
        common::testdata::ORG_2_COLL_3_LOGIN_1.name,
        common::testdata::ORG_2_COLL_3_LOGIN_2.name,
        common::testdata::ORG_2_COLL_3_LOGIN_3.name,
        common::testdata::PERSONAL_LOGIN_WITH_ATTACHMENT.name,
    ];
    for n in item_names {
        assert!(!screen.find_occurences(n).is_empty());
    }

    // Open the org 1 coll 1 login 1 item by cilicking the row twice
    let pos = screen
        .find_occurences(common::testdata::ORG_1_COLL_1_LOGIN_1.name)
        .first()
        .unwrap()
        .min();
    click_position(pos, input)?;
    click_position(pos, input)?;

    let screen = wait_until_string_visible("Uri", output)?;
    assert!(
        !screen
            .find_occurences(common::testdata::ORG_1_COLL_1_LOGIN_1.name)
            .is_empty()
    );
    assert!(
        !screen
            .find_occurences(common::testdata::ORG_1_COLL_1_LOGIN_1.username)
            .is_empty()
    );
    assert!(
        !screen
            .find_occurences(common::testdata::ORG_1_COLL_1_LOGIN_1.uri)
            .is_empty()
    );
    assert!(
        !screen
            .find_occurences(common::testdata::ORG_1_COLL_1_LOGIN_1.notes)
            .is_empty()
    );
    assert!(!screen.find_occurences("*****").is_empty());

    input.send(Some(Event::Char('s')))?;
    let screen =
        wait_until_string_visible(common::testdata::ORG_1_COLL_1_LOGIN_1.password, output)?;

    // Close the item detail dialog by clicking the Close button
    let pos = screen.find_occurences("Close").first().unwrap().min();
    click_position(pos, input)?;

    // Open the item with an attachment
    let screen = wait_until_string_visible(
        common::testdata::PERSONAL_LOGIN_WITH_ATTACHMENT.name,
        output,
    )?;
    let pos = screen
        .find_occurences(common::testdata::PERSONAL_LOGIN_WITH_ATTACHMENT.name)
        .first()
        .unwrap()
        .min();
    click_position(pos, input)?;
    click_position(pos, input)?;

    // Verify attachment info is shown in item details
    let screen = wait_until_string_visible("Download attachment", output)?;
    assert!(
        !screen
            .find_occurences(common::testdata::ATTACHMENT_1.attachment_filename)
            .is_empty()
    );

    // Press 'd' to download — since there's 1 attachment, goes directly to file browser
    input.send(Some(Event::Char('d')))?;
    let screen = wait_until_string_visible("Save attachment", output)?;
    // Verify the default filename is pre-filled
    assert!(
        !screen
            .find_occurences(common::testdata::ATTACHMENT_1.attachment_filename)
            .is_empty()
    );

    // Determine expected save directory (same logic as file browser's default_start_dir)
    let save_dir = {
        let mut dir = std::env::temp_dir();
        if let Some(user_dirs) = directories_next::UserDirs::new() {
            if user_dirs.download_dir().is_some_and(|d| d.is_dir()) {
                dir = user_dirs.download_dir().unwrap().to_path_buf();
            } else if user_dirs.home_dir().is_dir() {
                dir = user_dirs.home_dir().to_path_buf();
            }
        }
        dir
    };

    // Use a unique filename to avoid conflicts
    let unique_filename = format!("wden_test_{}.txt", uuid::Uuid::new_v4());
    let expected_save_path = save_dir.join(&unique_filename);

    // Tab to the filename EditView (from the directory list)
    input.send(Some(Event::Key(Key::Tab)))?;
    // Select all text in the edit field and replace with our unique filename
    input.send(Some(Event::CtrlChar('u')))?;
    send_string(&unique_filename, input)?;

    // Tab to Save button and press Enter
    input.send(Some(Event::Key(Key::Tab)))?;
    input.send(Some(Event::Key(Key::Enter)))?;

    // Wait for download to complete
    wait_until_string_visible("Download complete", output)?;

    // Verify file content matches original
    let saved_content = std::fs::read(&expected_save_path).unwrap_or_else(|e| {
        panic!(
            "Failed to read saved file {}: {e}",
            expected_save_path.display()
        )
    });
    assert_eq!(
        saved_content,
        common::testdata::ATTACHMENT_1.attachment_content,
        "Downloaded file content does not match original"
    );

    // Clean up the downloaded file
    let _ = std::fs::remove_file(&expected_save_path);

    // Dismiss the download complete dialog
    input.send(Some(Event::Key(Key::Enter)))?;

    ui.close().await?;

    Ok(())
}

#[tokio_test_shutdown_timeout::test]
async fn api_key_login_refreshes_stored_kdf() -> anyhow::Result<()> {
    use anyhow::Context;
    use common::{
        puppet::*,
        user_init::{
            PBKDF2_USER_EMAIL as EMAIL, PBKDF2_USER_MASTER_PW_HASH,
            PBKDF2_USER_PASSWORD as PASSWORD,
        },
    };
    use cursive::event::{Event, Key};

    use wden::{
        bitwarden::{
            apikey::ApiKey,
            cipher::{self, KeyDerivationFunction, PbkdfParameters},
            server::ServerConfiguration,
        },
        profile::{ProfileData, ProfileStore},
    };

    let ctx = common::setup().await?;
    let user_id = ctx.client.get_user_id().await?;
    let response: serde_json::Value = ctx
        .client
        .post_response(
            "/api/accounts/api-key",
            &serde_json::json!({"masterPasswordHash": PBKDF2_USER_MASTER_PW_HASH}),
        )
        .await?;
    let secret = response["apiKey"].as_str().context("Missing API key")?;
    let api_key = ApiKey::new(EMAIL.into(), format!("user.{user_id}"), secret.into());

    // Simulate a profile saved before the account changed to 600,000 iterations.
    let old = PbkdfParameters {
        kdf: KeyDerivationFunction::Pbkdf2,
        iterations: 100_000,
        memory_mib: 0,
        parallelism: 0,
    };
    let master = cipher::create_master_key(EMAIL, PASSWORD.as_bytes(), &old)?;
    let profile = ctx.profile_name.clone();
    let store = ProfileStore::new(&profile);
    store.store(&ProfileData {
        saved_email: Some(EMAIL.into()),
        encrypted_api_key: Some(api_key.encrypt(&profile, &master, &old)?),
        server_configuration: ServerConfiguration::single_host(
            format!("http://localhost:{}", ctx.http_port).parse()?,
        ),
        ..Default::default()
    })?;

    let login = async || -> anyhow::Result<_> {
        let ui = launch_ui(profile.clone(), None, false)?;
        let (input, output) = (&ui.input, &ui.output);
        wait_until_string_visible("API key stored for email", output)?;
        send_string(PASSWORD, input)?;
        input.send(Some(Event::Key(Key::Enter)))?;
        wait_until_string_visible(common::testdata::PERSONAL_LOGIN_1.name, output)?;

        input.send(Some(Event::CtrlChar('l')))?;
        wait_until_string_visible("Vault locked", output)?;
        send_string(PASSWORD, input)?;
        input.send(Some(Event::Key(Key::Enter)))?;
        wait_until_string_visible(common::testdata::PERSONAL_LOGIN_1.name, output)?;
        ui.close().await?;

        store
            .load()?
            .encrypted_api_key
            .context("Missing stored API key")
    };

    let saved = login().await?;
    assert_eq!(saved.kdf_params().iterations, 600_000);
    let current = cipher::create_master_key(EMAIL, PASSWORD.as_bytes(), saved.kdf_params())?;
    let decrypted = saved.decrypt(&ctx.profile_name, EMAIL, &current)?;
    assert!(decrypted.client_secret == secret);
    assert_eq!(decrypted.client_id, api_key.client_id);

    // With current KDF settings, logging in again should preserve the entire record.
    let unchanged = login().await?;
    assert_eq!(
        serde_json::to_value(&saved)?,
        serde_json::to_value(&unchanged)?
    );
    Ok(())
}
