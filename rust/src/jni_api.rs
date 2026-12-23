//! JNI entry points. The Java side is com.popauth.app.PasskeyCore (static native methods).
//! Every call goes through `guarded`, so a bug in Rust can never crash the whole app: it becomes an error string.

use crate::webauthn;
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jstring};
use jni::JNIEnv;
use std::panic::{catch_unwind, AssertUnwindSafe};

const PANIC_JSON: &str = r#"{"error":"Internal error in the passkey engine"}"#;

fn read(env: &mut JNIEnv, s: &JString) -> Option<String> {
    env.get_string(s).ok().map(|j| j.into())
}

fn respond(env: &mut JNIEnv, text: &str) -> jstring {
    match env.new_string(text) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn guarded(env: &mut JNIEnv, request: &JString, f: fn(&str) -> String) -> jstring {
    let out = match read(env, request) {
        Some(req) => catch_unwind(AssertUnwindSafe(|| f(&req))).unwrap_or_else(|_| PANIC_JSON.to_string()),
        None => r#"{"error":"Could not read the request"}"#.to_string(),
    };
    respond(env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_popauth_app_PasskeyCore_nativeCreate(mut env: JNIEnv, _class: JClass, request: JString) -> jstring {
    guarded(&mut env, &request, webauthn::create_json)
}

#[no_mangle]
pub extern "system" fn Java_com_popauth_app_PasskeyCore_nativeAssert(mut env: JNIEnv, _class: JClass, request: JString) -> jstring {
    guarded(&mut env, &request, webauthn::assert_json)
}

#[no_mangle]
pub extern "system" fn Java_com_popauth_app_PasskeyCore_nativeRpMatchesOrigin(mut env: JNIEnv, _class: JClass, origin: JString, rp_id: JString) -> jboolean {
    let (o, r) = match (read(&mut env, &origin), read(&mut env, &rp_id)) {
        (Some(o), Some(r)) => (o, r),
        _ => return 0,
    };
    catch_unwind(|| webauthn::rp_id_matches_origin(&o, &r)).unwrap_or(false) as jboolean
}
