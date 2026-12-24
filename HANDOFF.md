# PopAuth: handoff for the next AI

## What it is
PopAuth is an open-source 2FA (TOTP) authenticator in the style of Ente Auth. Android first, Windows later. Purple UI and a big "P" icon.
Repo: https://github.com/Oggy423/PopAuth (default branch main). Owner: Oggy423. Package id: com.popauth.app.

The owner does not want anything installed or run on their own device. The AI builds, tests and pushes everything.

## State right now
- PUSHED to GitHub (v0.3.0, CI green, release build-2): local-only app with encrypted vault, QR scan, importers (Google Authenticator, Aegis, 2FAS, otpauth links), encrypted export/import, brand icons, tags, pins, trash, fingerprint unlock, and a Rust passkey provider (Android 14+).
- DONE BUT NOT COMMITTED (v2, version 2.0.0, only in the previous AI sandbox folder /home/claude/popauth):
  - `www/js/vault.js`: vault v2 (random data key wrapped by the password and by a recovery code), `unlockAny` upgrades an old v1 vault without losing data. 13 tests pass.
  - `server/core.mjs`, `server/mailer.mjs`, `netlify/functions/api.mjs`, `netlify.toml`: Netlify Functions + Blobs server. Login by emailed 6-digit code, sessions, encrypted vault sync with revision numbers, delete account. 23 tests pass.
  - `www/js/api.js`, `www/js/config.js`, `www/js/app.js`, `www/index.html`, `www/styles.css`: sign-in screens, recovery code screen (shown once), "forgot password" via recovery code, Account sheet (sync, new recovery code, sign out, delete account), background sync with merge, offline skip for people who already have codes.
  - Browser end-to-end test passes (`e2e3.py`): old v1 phone upgrades, new phone restores from the cloud, recovery-code reset, brand new account. No console errors.
- If the uncommitted work is gone, it has to be rebuilt from this description. Ask the owner to push it first.

## Design decisions (do not change without asking the owner)
- Login is by emailed 6-digit code (no account password). A separate vault password encrypts data on the phone. The server only stores ciphertext.
- Recovery code: 8 groups of 4 base32 chars, shown once in the app. It is NOT emailed (the owner originally asked for that; I advised against it and they did not object. Confirm with them).
- Account is mandatory. Sessions last 90 days, the app works offline after first login.
- Updates must keep old users' codes: the stable public signing key plus an increasing versionCode (100 + CI run number) make new APKs install over old ones.
- Signing keystore is public on purpose (`android/app/popauth-public.keystore`, password `popauth`, alias `popauth`). The owner chose this. Optional private key via GitHub secrets POPAUTH_KEYSTORE_BASE64, POPAUTH_KEYSTORE_PASSWORD, POPAUTH_KEY_ALIAS, POPAUTH_KEY_PASSWORD.
- Apple sign-in waits for iOS. Google sign-in is wired in JS but hidden until `GOOGLE_CLIENT_ID` is set and a native `PopGoogle` plugin exists (not written yet).

## Stack
Capacitor 6 wrapper around vanilla JS (`www/`), Web Crypto (PBKDF2 600k + AES-256-GCM), Rust crate `rust/` (p256 passkeys, JNI), Android Credential Manager provider in `android/app/src/main/java/com/popauth/app/`, GitHub Actions builds the APK and publishes every push to main as release `build-N` (direct link: https://github.com/Oggy423/PopAuth/releases/latest/download/PopAuth.apk).
Tests: `npm test` (core, importers, vault2, server, cargo test).

## Remaining work
1. Run `npm test` fully; commit and push (prefer a branch first, then main only when ready). Pushing to main publishes a new APK to everyone using the "latest" link.
2. Deploy the server to Netlify. Set env vars in Netlify (owner does this): `GMAIL_APP_PASSWORD` (Gmail app password for popsolutionsX@gmail.com), optional `GMAIL_USER`, `GOOGLE_CLIENT_ID`, `ALLOWED_ORIGINS`. Then set the real URL in `www/js/config.js` (`API_BASE` is currently a placeholder, `https://popauth-api.netlify.app`, that probably does not exist). Consider `CapacitorHttp` enabled in `capacitor.config.json`.
3. Android: add INTERNET permission back, with `usesCleartextTraffic=false`. The Google sign-in plugin (`PopGoogle`, GetGoogleIdOption). First-launch prompt to set PopAuth as the passkey/password provider (`android.settings.CREDENTIAL_PROVIDER`, API 34+). Passkey flow polish (Proton Pass style: save, close, return to the calling app).
4. Google Authenticator parity: HOTP (counter) codes, export as `otpauth-migration://` QR, time-correction setting.
5. Refined "P" icon (`scripts/make-icon.py`, `assets/icon.svg`), then check visually.
6. Trust layer in CI: SHA-256 checksum and signing fingerprint in release notes, build provenance attestation. Add `site/index.html` and `site/privacy.html`.
7. README: remove the "no internet / no accounts" claims; document the server, env vars and recovery design. Bump versions to 2.0.0 in `build.gradle`, `package.json`, `app.js` (app.js is already 2.0.0).
8. Test on a real Android phone (camera, fingerprint, share sheet, passkeys, upgrade from v0.3.0). None of this has been tested on a device.
9. Play Store (later): target API 36 by 2026-08-31, AAB build, 12 testers for 14 days on new personal accounts, private signing key, privacy policy, Play service-account key as a GitHub secret.

## Access the next AI needs (the owner must provide it, none is included here)
- Write access to the GitHub repo Oggy423/PopAuth (a GitHub connection in the AI tool, or a token the owner creates). No tokens are stored in this file or in the repo.
- Netlify access to deploy the server (a connector or the owner's login).
- Gmail app password: the owner sets it directly in Netlify. Never paste it into a chat.
- Google Cloud OAuth client (Web client id plus an Android client with the signing cert SHA-1) for Google sign-in.
- Sandbox notes: Android Rust targets cannot be installed in the sandbox, so JNI code only compiles in CI. Chrome for tests is at /usr/bin/google-chrome with Playwright.

## Prompt to paste into the next AI
> You are continuing PopAuth, an open-source Android 2FA authenticator (Capacitor + vanilla JS + Rust passkey engine) at github.com/Oggy423/PopAuth. Read HANDOFF.md in the repo first and follow it. Version 2.0 (email-code accounts, vault v2 with recovery code, encrypted cloud sync via Netlify Functions) is written and tested in a browser but not pushed. Finish the "Remaining work" list in order. Rules: never break existing users' vaults (old phones must update in place and keep their codes); do not change the signing key or versionCode scheme; never ask for or store passwords or tokens in chat or in the repo; do not install anything on the owner's device; don't push to main without telling the owner, because every push to main publishes an APK; show the owner what you changed in plain, short language. Start by running `npm test`.
