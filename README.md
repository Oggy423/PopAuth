# PopAuth

Free, open-source two-factor authenticator for Android. Your codes are encrypted on the device and optionally synced securely via the cloud.

## Features

- Time-based (TOTP, RFC 6238) and Counter-based (HOTP, RFC 4226) codes: SHA-1, SHA-256, SHA-512, 6 to 8 digits, any period
- Add accounts by scanning a QR code, from a QR image, or by typing the setup key
- Brand icons for 3,400+ services, offline
- Encrypted vault: your password goes through PBKDF2-SHA256 (600,000 rounds), then AES-256-GCM
- Optional end-to-end encrypted cloud sync with recovery codes
- Fingerprint unlock (key held in the Android Keystore)
- Import from Google Authenticator (export QR, several codes in a row), Aegis, 2FAS and otpauth:// lists
- Encrypted backups, plus an optional plain-text export
- Pin favourites, tags with filter chips, search, sort order
- Hide codes until tapped, "next code" preview when a code is about to change
- Trash with 30-day restore
- Show an account as a QR code to add it to another device
- Passkeys for websites (Android 14+), engine written in Rust
- Wrong-password lockout delay, auto-lock, screenshots blocked

## Get the APK

Download the APK directly, no zip, no setup:

**https://github.com/Oggy423/PopAuth/releases/latest/download/PopAuth.apk**
(SHA-256 Checksum included in release notes)

Open it on your Android phone and allow "install unknown apps" when asked. Every push to `main` builds and publishes a new one
on the [Releases](https://github.com/Oggy423/PopAuth/releases) page, and new builds install over old ones without losing your data.

**About the signing key.** To make updates work, APKs are signed with a key stored in this repository. That key is public, which is
fine for trying the app but means you should only install PopAuth APKs from this repository. To sign with your own private key,
add four repository secrets (Settings, Secrets and variables, Actions): `POPAUTH_KEYSTORE_BASE64` (your keystore file, base64),
`POPAUTH_KEYSTORE_PASSWORD`, `POPAUTH_KEY_ALIAS` and `POPAUTH_KEY_PASSWORD`. The workflow uses them automatically. Note that Android
will not install an update signed with a different key over an existing install, so switch before you have data you care about.

## Passkeys

PopAuth can save and use passkeys for websites (Android 14 or newer). The passkey engine is written in Rust (`rust/`):
it creates an ES256 key pair, builds the WebAuthn registration data, and signs sign-in challenges.

1. Open PopAuth, then menu, then **Passkeys**, then **Turn on PopAuth for passkeys**, and pick PopAuth in Android's settings.
2. On a site that offers a passkey in Chrome (or another supported browser), choose PopAuth when Android asks where to save it.
3. Every save and every sign-in asks for your fingerprint or screen lock.

How it is built:

- Private keys are encrypted with an AES-256 key held in the Android Keystore and never leave the phone.
- Only browsers on Google's privileged-app list (plus a few community-listed ones, `android/app/src/main/assets/privileged_browsers.json`)
  can ask PopAuth for passkeys, because those browsers check the website address for us. Passkeys for other apps are not supported.
- Not included yet: passkey backups or sync, passkeys for native apps, other algorithms than ES256, signature counters.
  Passkeys are lost if you uninstall PopAuth, so keep another way to sign in to each site.

## Sync (v2.0.0+)

PopAuth 2.0+ supports optional encrypted cloud sync.

- Vaults are encrypted client-side with a unique data key.
- Data keys are wrapped by both your password and a randomly generated recovery code.
- Cloud storage uses Netlify Blobs; our servers have no access to your plain-text data.

## Develop

```bash
npm install
npm test                 # RFC test vectors, encryption, importers, Rust passkey engine, cloud sync
npm run rust             # build the Rust engine for Android (needs rustup targets, cargo-ndk and the Android NDK)
npm run icons            # rebuild brand icons from the simple-icons package
python3 scripts/make-icon.py   # rebuild the app icon (needs Playwright + Chrome for the PNGs)
npx cap sync android     # copy www/ into the Android project
npx cap open android     # open in Android Studio
```

## Layout

```
www/                 the whole app (HTML, CSS, JS)
  js/totp.js         code generation, otpauth links
  js/vault.js        encryption, backups, vault v2
  js/importers.js    Google Authenticator, Aegis, 2FAS, text lists
  js/app.js          screens and logic
server/              Netlify Functions core (Node.js)
rust/                passkey engine (WebAuthn, ES256) with JNI bindings
android/             Capacitor Android project
  .../PopCredentialService.java, PasskeyActivity.java, PasskeyStore.java   Android passkey provider
scripts/             icon generators
test/                unit tests
```

## Important

- There is no password or recovery code recovery. Forget them and the vault is gone. Export a backup.
- Uninstalling the app or clearing its data deletes the vault.
- Brand icons are from Simple Icons (CC0); the logos belong to their owners.

## Accounts and sync (v2)
- Sign in with your email: PopAuth emails a 6-digit code. There is no account password.
- A separate vault password encrypts your codes on the phone. The server only stores ciphertext.
- A recovery code is shown once in the app. It is the only way back if you forget the vault password.
- Server: Netlify Functions in `netlify/functions` and `server/`. Set `GMAIL_APP_PASSWORD` (and optionally `GMAIL_USER`, `GOOGLE_CLIENT_ID`, `ALLOWED_ORIGINS`) in Netlify, then put the site URL in `www/js/config.js`.
- The app still works offline once you are signed in. Old v0.3 vaults upgrade in place.
