# PopAuth

Free, open-source two-factor authenticator for Android. Your codes are encrypted on the device and never leave it.
PopAuth does not even ask for the internet permission, so it cannot send anything anywhere.

## Features

- Time-based one-time codes (RFC 6238): SHA-1, SHA-256, SHA-512, 6 to 8 digits, any period
- Add accounts by scanning a QR code, from a QR image, or by typing the setup key
- Brand icons for 3,400+ services, offline
- Encrypted vault: your password goes through PBKDF2-SHA256 (600,000 rounds), then AES-256-GCM
- Fingerprint unlock (key held in the Android Keystore)
- Import from Google Authenticator (export QR, several codes in a row), Aegis, 2FAS and otpauth:// lists
- Encrypted backups, plus an optional plain-text export
- Pin favourites, tags with filter chips, search, sort order
- Hide codes until tapped, "next code" preview when a code is about to change
- Trash with 30-day restore
- Show an account as a QR code to add it to another device
- Wrong-password lockout delay, auto-lock, screenshots blocked, no cloud backup

## Get the APK (no setup on your own machine)

Every push builds the app on GitHub:

1. Open the **Actions** tab, click the latest **Build APK** run, and download **PopAuth-apk** at the bottom.
2. Unzip it and install `PopAuth.apk` on your phone (allow "install unknown apps" when asked).

To publish a download on the **Releases** page, tag a version: `git tag v0.2.0 && git push --tags`.

The APK is a debug build signed with a debug key. That is fine for installing on your own phone. For the Play Store you would
need a release keystore.

## Develop

```bash
npm install
npm test                 # RFC test vectors, encryption, importers
npm run icons            # rebuild brand icons from the simple-icons package
python3 scripts/make-icon.py   # rebuild the app icon (needs Playwright + Chrome for the PNGs)
npx cap sync android     # copy www/ into the Android project
npx cap open android     # open in Android Studio
```

## Layout

```
www/                 the whole app (HTML, CSS, JS)
  js/totp.js         code generation, otpauth links
  js/vault.js        encryption and backups
  js/importers.js    Google Authenticator, Aegis, 2FAS, text lists
  js/app.js          screens and logic
android/             Capacitor Android project (patched: camera, fingerprint, FLAG_SECURE, no INTERNET)
scripts/             icon generators
test/                unit tests
```

## Important

- There is no password recovery. Forget the password and the vault is gone. Export a backup.
- Uninstalling the app or clearing its data deletes the vault.
- Brand icons are from Simple Icons (CC0); the logos belong to their owners.

## Roadmap

Windows app (same `www/` folder in Tauri), end-to-end encrypted sync, Aegis/2FAS encrypted imports, widgets.
