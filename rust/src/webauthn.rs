//! WebAuthn authenticator logic for passkeys: ES256 (ECDSA P-256 with SHA-256).
//!
//! Everything goes in and out as JSON so the Android side (Java) stays a thin layer.
//! Byte values are base64url without padding, as in the WebAuthn JSON format.

use crate::cbor::Val;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// ASN.1 prefix of a P-256 SubjectPublicKeyInfo; the 65-byte uncompressed point follows it.
const SPKI_P256_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;
const COSE_ES256: i64 = -7;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateRequest {
    pub rp_id: String,
    #[serde(default)]
    pub rp_name: String,
    pub client_data_hash: String,
    pub user_id: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub user_display_name: String,
    #[serde(default)]
    pub pub_key_cred_params: Vec<i64>,
}

/// A stored passkey. `private_key` is the raw 32-byte P-256 scalar (base64url).
/// The Android layer encrypts this record before it touches disk.
#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    pub id: String,
    pub rp_id: String,
    #[serde(default)]
    pub rp_name: String,
    pub user_id: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub display_name: String,
    pub private_key: String,
    pub created: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateResponse {
    pub credential_id: String,
    pub attestation_object: String,
    pub authenticator_data: String,
    pub public_key: String,
    pub public_key_algorithm: i64,
    pub record: Record,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssertRequest {
    pub rp_id: String,
    pub client_data_hash: String,
    pub record: Record,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssertResponse {
    pub credential_id: String,
    pub authenticator_data: String,
    pub signature: String,
    pub user_handle: String,
}

fn decode(label: &str, s: &str) -> Result<Vec<u8>, String> {
    B64.decode(s.trim_end_matches('=')).map_err(|_| format!("{label} is not valid base64url"))
}

fn client_hash(s: &str) -> Result<Vec<u8>, String> {
    let h = decode("clientDataHash", s)?;
    if h.len() != 32 {
        return Err("clientDataHash must be 32 bytes".into());
    }
    Ok(h)
}

fn rp_id_hash(rp_id: &str) -> Result<[u8; 32], String> {
    if rp_id.is_empty() {
        return Err("rpId is empty".into());
    }
    Ok(Sha256::digest(rp_id.as_bytes()).into())
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Creates a new passkey: fresh P-256 key pair, a random credential ID, and the registration data.
pub fn create(req: &CreateRequest) -> Result<CreateResponse, String> {
    let rp_hash = rp_id_hash(&req.rp_id)?;
    client_hash(&req.client_data_hash)?; // validated here; "none" attestation does not sign it
    let user_id = decode("userId", &req.user_id)?;
    if user_id.is_empty() || user_id.len() > 64 {
        return Err("userId must be 1 to 64 bytes".into());
    }
    if !req.pub_key_cred_params.is_empty() && !req.pub_key_cred_params.contains(&COSE_ES256) {
        return Err("The site does not accept ES256 passkeys".into());
    }

    let key = SigningKey::random(&mut OsRng);
    let point = key.verifying_key().to_encoded_point(false);
    let (x, y) = match (point.x(), point.y()) {
        (Some(x), Some(y)) => (x.to_vec(), y.to_vec()),
        _ => return Err("Could not read the public key".into()),
    };

    let mut cred_id = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut OsRng, &mut cred_id);

    // COSE_Key (EC2, P-256, ES256), keys in CTAP2 canonical order
    let cose = Val::Map(vec![
        (Val::Int(1), Val::Int(2)),
        (Val::Int(3), Val::Int(COSE_ES256)),
        (Val::Int(-1), Val::Int(1)),
        (Val::Int(-2), Val::Bytes(x)),
        (Val::Int(-3), Val::Bytes(y)),
    ])
    .to_vec();

    // authenticatorData: rpIdHash | flags | signCount | AAGUID | credIdLen | credId | COSE key
    let mut auth = Vec::with_capacity(37 + 16 + 2 + 32 + cose.len());
    auth.extend_from_slice(&rp_hash);
    auth.push(FLAG_UP | FLAG_UV | FLAG_AT);
    auth.extend_from_slice(&0u32.to_be_bytes());
    auth.extend_from_slice(&[0u8; 16]);
    auth.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth.extend_from_slice(&cred_id);
    auth.extend_from_slice(&cose);

    let attestation = Val::Map(vec![
        (Val::text("fmt"), Val::text("none")),
        (Val::text("attStmt"), Val::Map(vec![])),
        (Val::text("authData"), Val::Bytes(auth.clone())),
    ])
    .to_vec();

    let mut spki = SPKI_P256_PREFIX.to_vec();
    spki.extend_from_slice(point.as_bytes());

    let id = B64.encode(cred_id);
    let record = Record {
        id: id.clone(),
        rp_id: req.rp_id.clone(),
        rp_name: req.rp_name.clone(),
        user_id: req.user_id.trim_end_matches('=').to_string(),
        user_name: req.user_name.clone(),
        display_name: req.user_display_name.clone(),
        private_key: B64.encode(key.to_bytes()),
        created: now_ms(),
    };
    Ok(CreateResponse {
        credential_id: id,
        attestation_object: B64.encode(attestation),
        authenticator_data: B64.encode(auth),
        public_key: B64.encode(spki),
        public_key_algorithm: COSE_ES256,
        record,
    })
}

/// Signs a login challenge with an existing passkey.
pub fn assert(req: &AssertRequest) -> Result<AssertResponse, String> {
    if req.record.rp_id != req.rp_id {
        return Err("This passkey belongs to a different site".into());
    }
    let rp_hash = rp_id_hash(&req.rp_id)?;
    let cdh = client_hash(&req.client_data_hash)?;
    let secret = decode("privateKey", &req.record.private_key)?;
    let key = SigningKey::from_slice(&secret).map_err(|_| "The stored key is damaged".to_string())?;

    // authenticatorData: rpIdHash | flags | signCount (0: synced-style passkeys do not count)
    let mut auth = Vec::with_capacity(37);
    auth.extend_from_slice(&rp_hash);
    auth.push(FLAG_UP | FLAG_UV);
    auth.extend_from_slice(&0u32.to_be_bytes());

    let mut message = auth.clone();
    message.extend_from_slice(&cdh);
    let sig: Signature = key.sign(&message);

    Ok(AssertResponse {
        credential_id: req.record.id.clone(),
        authenticator_data: B64.encode(&auth),
        signature: B64.encode(sig.to_der().as_bytes()),
        user_handle: req.record.user_id.clone(),
    })
}

/// True when `rp_id` is the origin's host or a parent domain of it (the WebAuthn rule).
pub fn rp_id_matches_origin(origin: &str, rp_id: &str) -> bool {
    let rest = match origin.strip_prefix("https://") {
        Some(r) => r,
        None => return false,
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority.rsplit_once(':').map(|(h, p)| if p.chars().all(|c| c.is_ascii_digit()) { h } else { authority }).unwrap_or(authority);
    let host = host.to_ascii_lowercase();
    let rp = rp_id.to_ascii_lowercase();
    if host.is_empty() || rp.is_empty() || rp.contains('/') || rp.contains(':') {
        return false;
    }
    host == rp || host.ends_with(&format!(".{rp}"))
}

fn to_json<T: Serialize>(r: Result<T, String>) -> String {
    match r {
        Ok(v) => serde_json::to_string(&v).unwrap_or_else(|_| r#"{"error":"Could not build the response"}"#.into()),
        Err(e) => serde_json::json!({ "error": e }).to_string(),
    }
}

pub fn create_json(request: &str) -> String {
    to_json(serde_json::from_str::<CreateRequest>(request).map_err(|e| format!("Bad request: {e}")).and_then(|r| create(&r)))
}

pub fn assert_json(request: &str) -> String {
    to_json(serde_json::from_str::<AssertRequest>(request).map_err(|e| format!("Bad request: {e}")).and_then(|r| assert(&r)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Verifier, VerifyingKey};

    fn hash(s: &str) -> String {
        B64.encode(Sha256::digest(s.as_bytes()))
    }

    fn create_req(rp: &str) -> CreateRequest {
        CreateRequest {
            rp_id: rp.into(),
            rp_name: "Example".into(),
            client_data_hash: hash("client data"),
            user_id: B64.encode([7u8; 16]),
            user_name: "alice".into(),
            user_display_name: "Alice".into(),
            pub_key_cred_params: vec![-7, -257],
        }
    }

    fn cbor_map(bytes: &[u8]) -> Vec<(ciborium::Value, ciborium::Value)> {
        match ciborium::from_reader::<ciborium::Value, _>(bytes).expect("valid CBOR") {
            ciborium::Value::Map(m) => m,
            other => panic!("expected a map, got {other:?}"),
        }
    }

    fn get<'a>(m: &'a [(ciborium::Value, ciborium::Value)], key: &str) -> &'a ciborium::Value {
        &m.iter().find(|(k, _)| k.as_text() == Some(key)).unwrap_or_else(|| panic!("missing {key}")).1
    }

    #[test]
    fn registration_data_is_well_formed() {
        let r = create(&create_req("example.com")).unwrap();
        let att = cbor_map(&B64.decode(&r.attestation_object).unwrap());
        assert_eq!(get(&att, "fmt").as_text(), Some("none"));
        assert!(get(&att, "attStmt").as_map().unwrap().is_empty());
        let auth = get(&att, "authData").as_bytes().unwrap().clone();
        assert_eq!(auth, B64.decode(&r.authenticator_data).unwrap());

        assert_eq!(&auth[..32], &Sha256::digest(b"example.com")[..], "rpIdHash");
        assert_eq!(auth[32], 0x45, "flags UP|UV|AT");
        assert_eq!(&auth[33..37], &[0, 0, 0, 0], "signCount");
        assert_eq!(&auth[37..53], &[0u8; 16], "AAGUID");
        let id_len = u16::from_be_bytes([auth[53], auth[54]]) as usize;
        assert_eq!(id_len, 32);
        assert_eq!(B64.encode(&auth[55..55 + id_len]), r.credential_id);

        // COSE key follows the credential ID and is an EC2 / ES256 / P-256 key
        let cose = cbor_map(&auth[55 + id_len..]);
        let int = |k: i64| cose.iter().find(|(a, _)| a.as_integer().map(i128::from) == Some(k as i128)).unwrap().1.clone();
        assert_eq!(int(1).as_integer().map(i128::from), Some(2));
        assert_eq!(int(3).as_integer().map(i128::from), Some(-7));
        assert_eq!(int(-1).as_integer().map(i128::from), Some(1));
        assert_eq!(int(-2).as_bytes().unwrap().len(), 32);
        assert_eq!(int(-3).as_bytes().unwrap().len(), 32);
    }

    #[test]
    fn public_key_spki_matches_the_cose_key() {
        let r = create(&create_req("example.com")).unwrap();
        let spki = B64.decode(&r.public_key).unwrap();
        assert_eq!(spki.len(), 91);
        assert_eq!(&spki[..26], &SPKI_P256_PREFIX);
        let vk = VerifyingKey::from_sec1_bytes(&spki[26..]).expect("valid point");
        let secret = B64.decode(&r.record.private_key).unwrap();
        let sk = SigningKey::from_slice(&secret).unwrap();
        assert_eq!(vk, *sk.verifying_key());
    }

    #[test]
    fn login_signature_verifies_with_the_registered_key() {
        let created = create(&create_req("example.com")).unwrap();
        let spki = B64.decode(&created.public_key).unwrap();
        let vk = VerifyingKey::from_sec1_bytes(&spki[26..]).unwrap();

        let cdh = hash("login challenge");
        let a = assert(&AssertRequest { rp_id: "example.com".into(), client_data_hash: cdh.clone(), record: created.record.clone() }).unwrap();

        let auth = B64.decode(&a.authenticator_data).unwrap();
        assert_eq!(auth.len(), 37);
        assert_eq!(&auth[..32], &Sha256::digest(b"example.com")[..]);
        assert_eq!(auth[32], 0x05, "flags UP|UV");
        assert_eq!(a.credential_id, created.credential_id);
        assert_eq!(a.user_handle, created.record.user_id);

        let mut msg = auth.clone();
        msg.extend_from_slice(&B64.decode(&cdh).unwrap());
        let sig = Signature::from_der(&B64.decode(&a.signature).unwrap()).expect("DER signature");
        vk.verify(&msg, &sig).expect("signature must verify");

        // a different challenge must not verify with this signature
        let mut other = auth;
        other.extend_from_slice(&B64.decode(hash("another")).unwrap());
        assert!(vk.verify(&other, &sig).is_err());
    }

    #[test]
    fn each_passkey_is_unique() {
        let a = create(&create_req("example.com")).unwrap();
        let b = create(&create_req("example.com")).unwrap();
        assert_ne!(a.credential_id, b.credential_id);
        assert_ne!(a.record.private_key, b.record.private_key);
    }

    #[test]
    fn refuses_wrong_site_and_bad_input() {
        let created = create(&create_req("example.com")).unwrap();
        let wrong = assert(&AssertRequest { rp_id: "evil.com".into(), client_data_hash: hash("x"), record: created.record.clone() });
        assert!(wrong.err().unwrap().contains("different site"));

        let mut bad = create_req("example.com");
        bad.pub_key_cred_params = vec![-257];
        assert!(create(&bad).err().unwrap().contains("ES256"));

        let mut short = create_req("example.com");
        short.client_data_hash = B64.encode([1u8; 5]);
        assert!(create(&short).is_err());

        assert!(create(&create_req("")).is_err());

        let mut damaged = created.record.clone();
        damaged.private_key = B64.encode([0u8; 32]); // zero is not a valid scalar
        assert!(assert(&AssertRequest { rp_id: "example.com".into(), client_data_hash: hash("x"), record: damaged }).is_err());
    }

    #[test]
    fn empty_algorithm_list_defaults_to_es256() {
        let mut r = create_req("example.com");
        r.pub_key_cred_params = vec![];
        assert!(create(&r).is_ok());
    }

    #[test]
    fn json_api_round_trip() {
        let req = serde_json::json!({
            "rpId": "example.com", "clientDataHash": hash("c"), "userId": B64.encode([1u8; 8]),
            "userName": "bob", "pubKeyCredParams": [-7]
        });
        let out: serde_json::Value = serde_json::from_str(&create_json(&req.to_string())).unwrap();
        assert!(out.get("error").is_none(), "{out}");
        let rec = out["record"].clone();
        let a = serde_json::json!({ "rpId": "example.com", "clientDataHash": hash("d"), "record": rec });
        let out2: serde_json::Value = serde_json::from_str(&assert_json(&a.to_string())).unwrap();
        assert!(out2.get("signature").is_some(), "{out2}");

        let bad: serde_json::Value = serde_json::from_str(&create_json("not json")).unwrap();
        assert!(bad["error"].as_str().unwrap().starts_with("Bad request"));
    }

    #[test]
    fn origin_must_match_the_rp_id() {
        assert!(rp_id_matches_origin("https://example.com", "example.com"));
        assert!(rp_id_matches_origin("https://login.example.com", "example.com"));
        assert!(rp_id_matches_origin("https://login.example.com:8443", "example.com"));
        assert!(rp_id_matches_origin("https://EXAMPLE.com/path", "example.com"));
        assert!(!rp_id_matches_origin("https://evilexample.com", "example.com"));
        assert!(!rp_id_matches_origin("https://example.com.evil.com", "example.com"));
        assert!(!rp_id_matches_origin("http://example.com", "example.com"));
        assert!(!rp_id_matches_origin("android:apk-key-hash:abc", "example.com"));
        assert!(!rp_id_matches_origin("https://example.com", ""));
        assert!(!rp_id_matches_origin("https://example.com", "example.com/x"));
    }
}
