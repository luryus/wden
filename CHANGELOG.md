# Changelog

## next

- Stored API keys now use the account master key plus an additional Argon2id step. You must set up API key login again. Saving a profile removes the old stored key. Changes to account KDF settings take effect locally on the next verified API key login. Older backups retain their original protection.
- Revamped search. Instead of `simsearch`, the `nucleo_matcher` crate is now used for fuzzy searching. Additionally, search now handles word matches a bit better, which should result in better results on top. Search should also be a bit faster in general.
- Improved secrets and memory hygiene in many ways, including: 
  - Fixed generated biometric locking keys potentially being left readable in Rng state
  - Added extra security hardening to limit how other processes can access wden's memory
  - For Windows biometric unlock, use process scoped key encryption and keep the key material only in non-swappable memory
  - Avoid keeping decrypted password in RAM for clipboard until the password is actually copied
  - Tighten locking behaviour

## 0.15.2

- Security: update `rustls-webpki` to remove eMudhra certs from trust store
- Update other dependencies, too

## 0.15.1

- Updated simsearch to a new release. This affects how search works; hopefully the results are now better
- Fixed access token refresh not working after locking and unlocking the vault
- Fixed Windows Hello unlocking crashing if multiple Hello flows were started and canceled or submitted
- Updated dependency crates, including most of the RustCrypto libraries

## 0.15.0

- Added experimental support for unlocking the vault with biometric auth (Windows Hello / PAM). For details, see [doc/biometric_unlock.md](doc/biometric_unlock.md)
- Improved key handling and memory hygiene in many ways
  - Only store decrypted keys and other secrets in memory that's not swapped to disk
  - Use a zeroizing allocator that should help keep sensitive data out of memory
  - When the vault is locked, encrypt everything in memory (previously access tokens were kept unencrypted in memory)
- Added support for downloading attachment files (#14)
- Lots of dependency crate updates

## 0.14.0

- **Breaking change**: Remove support for Bitwarden login captchas. Bitwarden has removed this feature from their server. Wden's API key login feature (released in version 0.13.0) can be used if captchas are still used by a self-hosted instance.
- Add support for Bitwarden's new device verification. Wden now requests a code sent to the account email when Bitwarden requires the new device to be verified.
- Email is now supported as a two-factor authentication method
- If both authenticator and email are enabled as 2FA method, the 2fa method to use can be chosen during login
- Fix profile names incorrectly being shown with `.json` suffix in profile list

## 0.13.3

- Dependency updates, including security patches (https://github.com/advisories/GHSA-4p46-pwfr-66x6, https://github.com/advisories/GHSA-4fcv-w3qc-ppgg, https://github.com/advisories/GHSA-pg9f-39pc-qf8g)

## 0.13.2

- Fix 429 errors on signing in to Bitwarden cloud servers (#403)
- Miscellaneous dependency crate updates

## 0.13.1

- Maybe fix crash upon autolock activating
- Miscellaneous dependency crate updates

## 0.13.0

- Add support for signing in using Bitwarden API keys instead of just email and password. This should be a workaround for issue #366 where Bitwarden's cloud bot detection does not allow wden to log in.
- Internal refactoring and improvements
- Miscellaneous dependency crate updates

## 0.12.0

- Add support for Bitwarden's new item-specific encryption keys (#363)
- Improvements to secret memory handling
- Miscellaneous dependency crate updates

## 0.11.0

- Fix logins to Bitwarden Cloud, once again. This time the issue was caused by Bitwarden removing a deprecated prelogin API that wden still used.
- Update cursive to a new version. This is a major update that should improve UI performance.
- Improvements to secret memory handling
- Miscellaneous dependency crate updates

## 0.10.3

- Fix logins to Bitwarden Cloud (bot detection once again seemed to be unhappy)

## 0.10.2

- Fixed Argon2 not working with Bitwarden servers

## 0.10.1

- Dependency crate updates, including some security fixes

## 0.10.0

- Enabled LTO and debug symbol stripping in release builds
- Changed CI to build Linux binaries on Ubuntu 22.04. The prebuilt Linux binaries are now linked against OpenSSL 3. They should now work on recent versions of most Linux distros.
- Dependency crate updates

## 0.9.1

- Dependency crate updates

## 0.9.0

- Added Wayland clipboard support on Linux (#38)
- Dependency crate updates

## 0.8.1

- Fixed collection list not being scrollable (#224)

## 0.8.0

#### Server configuration changes
Wden now supports easier Bitwarden cloud server configuration. The new flag `--bitwarden-cloud-region <region>` should now be used instead of the `vault.bitwarden.com` server URL.

#### All changes

- Add support for configuring separate API and identity server urls (#221)
- Make selecting Bitwarden US/EU region servers easier (#221)
- Pretty-print profile list as a table using [tabled](https://crates.io/crates/tabled/) (#221)
- Change configuration file format (support the separate API/identity URLs), automatically migrate files into the new format (#221)
- Dependency crate updates

## 0.7.1

- Fix prelogin failing with Vaultwarden
- Dependency crate updates for security fixes

## 0.7.0

- Zeroize password after login form submit (wipe it from memory)
- Add support for Argon2 KDF (#147)
- Dependency crate updates

## 0.6.0

- Dependency crate updates
- Search field is now cleared when it's focused with `/`

## 0.5.0

- Add `--allow-invalid-certs` option for allowing connections with invalid and untrusted certificates.
- Add support for bypassing CAPTCHA checks with personal api keys
- Fix vault loading failing if user name is not set in the profile details
- Add a hidden option `--always-refresh-token-on-sync` for making testing easier

## 0.4.0

- Collection filtering support
- New theme (UI colors)
- Upgrade all RustCrypto crates
- Other crate updates (and Github dependabot integration helping with future updates)
- Support showing identity item details
- Enable gzip in http requests
- A lot of internal refactoring

## 0.3.1

- Fix first row being hidden after unlocking (#8)
- Fix org emoji not shown with all terminal widths (#9)

## 0.3.0

- Added version flag (#11)

## 0.2.0

- Initial (versioned) release
