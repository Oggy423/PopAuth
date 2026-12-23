//! PopAuth passkey engine.
//!
//! * `webauthn`: creates passkeys and signs logins (ES256), pure Rust, fully unit-tested
//! * `jni_api`: the thin Android bridge (only built for Android)

mod cbor;
pub mod webauthn;

#[cfg(target_os = "android")]
mod jni_api;
