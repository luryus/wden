use std::sync::Arc;

use anyhow::Context;
use cursive::{
    Cursive, View,
    event::Callback,
    theme::Effect,
    traits::{Nameable, Resizable},
    view::{Margins, Selector},
    views::{Dialog, EditView, LinearLayout, PaddedView, TextView},
};
use cursive_secret_edit_view::SecretEditView;
use secure_buffer::SecureBufferVec;

use crate::{
    bitwarden::{
        self,
        api::{ApiClient, TokenResponse, TwoFactorProviderType},
        cipher::{self, MasterKey, MasterPasswordHash, PbkdfParameters},
    },
    profile::ProfileStore,
    ui::new_dev_verification::new_device_verify_dialog,
};

use super::{sync::do_sync, two_factor::two_factor_dialog, util::cursive_ext::CursiveExt};

const VIEW_NAME_PASSWORD: &str = "password";
const VIEW_NAME_EMAIL: &str = "email";

pub fn login_dialog(
    profile_name: &str,
    saved_email: Option<String>,
    api_key_login: bool,
) -> Dialog {
    debug_assert!(
        !api_key_login || saved_email.is_some(),
        "Bug: email not present while trying to log in with api keys"
    );

    let submit_callback: Arc<dyn Fn(&mut Cursive) + Send + Sync> = if api_key_login {
        let saved_email = saved_email.clone().unwrap();
        Arc::new(move |siv: &mut Cursive| submit_api_key_login(siv, saved_email.clone()))
    } else {
        Arc::new(|siv: &mut Cursive| submit_login(siv))
    };
    let submit_callback2 = Arc::clone(&submit_callback);

    let password_field = SecretEditView::new()
        .on_submit(move |siv| submit_callback(siv))
        .with_name(VIEW_NAME_PASSWORD)
        .fixed_width(40);
    let should_focus_password = saved_email.is_some();

    let mut layout = if !api_key_login {
        let email_field = match saved_email {
            Some(em) => EditView::new().content(em),
            _ => EditView::new(),
        }
        .on_submit(|siv, _| {
            if siv.focus_name(VIEW_NAME_PASSWORD).is_err() {
                log::warn!("Focusing password field failed");
            }
        })
        .with_name(VIEW_NAME_EMAIL)
        .fixed_width(40);

        LinearLayout::vertical()
            .child(TextView::new("Email address"))
            .child(email_field)
    } else {
        LinearLayout::vertical()
            .child(TextView::new("API key stored for email"))
            .child(PaddedView::new(
                Margins::tb(0, 1),
                TextView::new(saved_email.unwrap()).style(Effect::Bold),
            ))
    };

    layout = layout
        .child(TextView::new("Password"))
        .child(password_field);

    if should_focus_password {
        let focus_res = layout.focus_view(&Selector::Name(VIEW_NAME_PASSWORD));
        if focus_res.is_err() {
            log::warn!("Focusing password field failed");
        }
    }

    Dialog::around(layout)
        .title(format!("Log in ({profile_name})"))
        .button("Submit", move |siv| submit_callback2(siv))
}

fn submit_login(c: &mut Cursive) {
    let email = c
        .call_on_name(VIEW_NAME_EMAIL, |view: &mut EditView| view.get_content())
        .unwrap();
    let email = Arc::new(String::clone(&email));
    let email2 = email.clone();

    let pw_secure_buf = read_password_value(c).unwrap();

    c.pop_layer();
    c.add_layer(Dialog::text("Signing in..."));

    let ud = c.get_user_data().with_logged_out_state().unwrap();
    let global_settings = ud.global_settings().clone();
    let profile_store = ud.profile_store();

    c.async_op(
        async move {
            let client = ApiClient::new(
                &global_settings.server_configuration,
                &global_settings.device_id,
                global_settings.accept_invalid_certs,
            );
            let (master_key, master_pw_hash, pbkdf) =
                do_prelogin(&client, &email, pw_secure_buf.vec()).await?;

            do_login(
                &client,
                &email,
                master_pw_hash.clone(),
                None,
                None,
                &profile_store,
            )
            .await
            .map(|t| (t, master_key, master_pw_hash, email, pbkdf))
        },
        move |siv, res| {
            match res {
                Ok((t, master_key, master_pw_hash, em, pbkdf)) => {
                    siv.get_user_data()
                        .with_logged_out_state()
                        .unwrap()
                        .into_logging_in(master_key, master_pw_hash, pbkdf, em.clone(), None);

                    handle_login_response(siv, Ok(t), em, false);
                }
                Err(e) => handle_login_response(siv, Err(e), email2, false),
            };
        },
    )
}

fn read_password_value(cursive: &mut Cursive) -> Option<SecureBufferVec<256>> {
    cursive.call_on_name(VIEW_NAME_PASSWORD, |view: &mut SecretEditView| {
        view.get_content_vec()
    })
}

fn submit_api_key_login(c: &mut Cursive, email: String) {
    let email = Arc::new(email);
    let email2 = email.clone();

    let ud = c.get_user_data().with_logged_out_state().unwrap();
    let global_settings = ud.global_settings().clone();

    let store = ud.profile_store();
    let password = read_password_value(c).unwrap();

    c.pop_layer();
    c.add_layer(Dialog::text("Signing in..."));

    c.async_op(
        async move {
            let client = ApiClient::new(
                &global_settings.server_configuration,
                &global_settings.device_id,
                global_settings.accept_invalid_certs,
            );
            let profile_name = &global_settings.profile;

            // Get encrypted API key details
            let data = store.load()?;
            anyhow::ensure!(data.saved_email.as_deref() == Some(email.as_str()), "Profile email changed");
            let stored = data.encrypted_api_key.context("No stored API key")?;

            // Decrypt the API key
            let master_key = cipher::create_master_key(&email, password.vec(), stored.kdf_params())?;
            let api_key = stored.decrypt(profile_name, &email, &master_key)
                .context("Cannot decrypt API key. Check your password or re-enroll if your master password changed.")?;

            // Authenticate (get auth token) with the API key
            let token = client.get_token_with_api_key(&api_key).await?;

            // Check if the account kdf parameters have changed and if the API key needs to be re-encrypted
            let params = token.pbkdf_parameters().context("Missing account KDF parameters")?;
            // verify_login returns new master_key if the kdf parameters have changed
            let (master_key, refresh) = stored.verify_login(master_key, &email, password.vec(), &params, &token.key)?;

            let failed = if refresh {
                let rewrite_res = api_key.encrypt(profile_name, &master_key, &params)
                    .and_then(|eak| store.edit(|data| data.encrypted_api_key = Some(eak)));
                rewrite_res.is_err()
            } else {
                false
            };
            Ok((TokenResponse::Success(Box::new(token)), Arc::new(master_key), Arc::new(params), email, Arc::new(api_key), failed))
        },
        move |siv, res| {
            match res {
                Ok((t, mk, kdf, em, ak, failed)) => {
                    siv.get_user_data()
                        .with_logged_out_state()
                        .unwrap()
                        .into_logging_in(
                            mk,
                            Arc::new(MasterPasswordHash::default()),
                            kdf,
                            em.clone(),
                            Some(ak),
                        );

                    if failed {
                        siv.pop_layer();
                        let resume_login = Callback::from_fn_once(move |siv| {
                            handle_login_response(siv, Ok(t), em, true);
                        });
                        siv.add_layer(Dialog::text("Could not update API key encryption. The existing protection remains in place. wden will retry on your next login.")
                            .button("Continue", move |siv| resume_login(siv)));
                    } else {
                        handle_login_response(siv, Ok(t), em, true);
                    }
                }
                Err(e) => handle_login_response(siv, Err(e), email2, true),
            };
        },
    )
}

pub fn handle_login_response(
    cursive: &mut Cursive,
    res: Result<TokenResponse, anyhow::Error>,
    email: Arc<String>,
    api_key_login: bool,
) {
    match res {
        Result::Err(e) => {
            let err_msg = format!("Error: {e:?}");
            // User data may be either in the LoggingIn or Refreshing state.
            // In both cases move to LoggedOut
            if let Some(ud) = cursive.get_user_data().with_logging_in_like_state() {
                ud.into_logged_out();
            }
            cursive.pop_layer();
            cursive.add_layer(Dialog::text(err_msg).title("Login error").button(
                "OK",
                move |siv| {
                    // Remove this dialog, and show the login dialog again
                    siv.pop_layer();
                    let d = login_dialog(
                        &siv.get_user_data()
                            .with_logged_out_state()
                            .unwrap()
                            .global_settings()
                            .profile,
                        Some(String::clone(&email)),
                        api_key_login,
                    );
                    siv.add_layer(d);
                },
            ));
        }
        Result::Ok(token) => {
            match token {
                bitwarden::api::TokenResponse::Success(t) => {
                    cursive.pop_layer();
                    let ud = cursive
                        .get_user_data()
                        .with_logging_in_like_state()
                        .unwrap();
                    // Try to store the email, unless this is an api key login. Those must already
                    // have the email stored, and the email is immutable
                    if !api_key_login {
                        let store_res = ud
                            .profile_store()
                            .edit(|d| d.saved_email = Some(String::clone(&email)));
                        if let Err(e) = store_res {
                            log::error!("Failed to store profile data: {e}");
                        }
                    }

                    ud.into_syncing(Arc::new(*t));

                    do_sync(cursive, true);
                }
                bitwarden::api::TokenResponse::TwoFactorRequired(types) => {
                    cursive.pop_layer();
                    let ud = cursive.get_user_data().with_logging_in_state().unwrap();
                    let p = &ud.global_settings().profile;
                    let (dialog, cb) = two_factor_dialog(types, email, p);
                    cursive.add_layer(dialog);
                    cb(cursive);
                }
                bitwarden::api::TokenResponse::DeviceVerificationRequired => {
                    cursive.pop_layer();
                    let ud = cursive.get_user_data().with_logging_in_state().unwrap();
                    let p = &ud.global_settings().profile;
                    let dialog = new_device_verify_dialog(email, p);
                    cursive.add_layer(dialog);
                }
            }
        }
    }
}

async fn do_prelogin(
    client: &ApiClient,
    email: &str,
    password: &[u8],
) -> Result<
    (
        Arc<MasterKey>,
        Arc<MasterPasswordHash>,
        Arc<PbkdfParameters>,
    ),
    anyhow::Error,
> {
    let pbkdf_params = client.prelogin(email).await?;
    let master_key = cipher::create_master_key(email, password, &pbkdf_params)?;
    let master_pw_hash = cipher::create_master_password_hash(&master_key, password);
    Ok((
        Arc::new(master_key),
        Arc::new(master_pw_hash),
        Arc::new(pbkdf_params),
    ))
}

pub async fn do_login(
    client: &ApiClient,
    email: &str,
    master_pw_hash: Arc<MasterPasswordHash>,
    second_factor: Option<(TwoFactorProviderType, &str)>,
    new_device_otp: Option<&str>,
    profile_store: &ProfileStore,
) -> Result<TokenResponse, anyhow::Error> {
    let mut token_res = if let Some((two_factor_type, two_factor_token)) = second_factor {
        client
            .get_token(
                email,
                &master_pw_hash.base64_encoded(),
                Some((two_factor_type, two_factor_token, true)),
                new_device_otp,
            )
            .await?
    } else {
        // Try to read stored 2nd factor token
        let two_factor_param = profile_store
            .load()
            .ok()
            .and_then(|d| d.saved_two_factor_token);

        let two_factor_param = two_factor_param
            .as_ref()
            .map(|t| Some((TwoFactorProviderType::Remember, t.as_str(), false)))
            .unwrap_or(None);

        client
            .get_token(
                email,
                &master_pw_hash.base64_encoded(),
                two_factor_param,
                new_device_otp,
            )
            .await?
    };

    if let bitwarden::api::TokenResponse::Success(t) = &mut token_res
        && let Some(tft) = t.two_factor_token.take()
    {
        profile_store
            .edit(|d| d.saved_two_factor_token = Some(tft))
            .expect("Storing 2nd factor token failed");
    }

    Ok(token_res)
}
