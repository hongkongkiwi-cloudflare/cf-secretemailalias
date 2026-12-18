//! Minimal WebAuthn (passkey) verification for the web UI.
//!
//! Supports `none` attestation and assertion verification for ES256 (P-256)
//! and EdDSA (Ed25519) credential keys. Attestation trust is intentionally
//! not verified — passkeys are bound to the RP ID and user on first use.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ciborium::Value as Cbor;
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature as Es256Signature, VerifyingKey as Es256Key};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;
pub const FLAG_BE: u8 = 0x08;
pub const FLAG_BS: u8 = 0x10;
pub const FLAG_AT: u8 = 0x40;

pub const ALG_ES256: i64 = -7;
pub const ALG_EDDSA: i64 = -8;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientData {
    #[serde(rename = "type")]
    pub typ: String,
    pub challenge: String,
    pub origin: String,
    #[serde(rename = "crossOrigin", default)]
    pub cross_origin: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct RegistrationResult {
    pub credential_id: String,
    pub alg: i64,
    pub public_key: Vec<u8>,
    pub sign_count: u32,
    pub aaguid: Option<String>,
    pub backed_up: bool,
    pub transports: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct StoredPasskey {
    pub credential_id: String,
    pub alg: i64,
    pub public_key: Vec<u8>,
    pub sign_count: u32,
}

#[derive(Debug, Clone)]
pub struct AssertionResult {
    pub credential_id: String,
    pub sign_count: u32,
    pub backed_up: bool,
}

pub fn b64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub fn b64url_decode(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(trimmed))
        .map_err(|_| "invalid base64url data".to_string())
}

pub fn generate_challenge() -> String {
    b64url_encode(&crate::util::random_bytes(32))
}

#[allow(clippy::too_many_arguments)]
pub fn registration_options(
    rp_id: &str,
    rp_name: &str,
    user_id: &str,
    user_name: &str,
    display_name: &str,
    challenge: &str,
    exclude_credential_ids: &[String],
) -> Json {
    let exclude: Vec<Json> = exclude_credential_ids
        .iter()
        .map(|id| serde_json::json!({ "type": "public-key", "id": id }))
        .collect();
    serde_json::json!({
        "challenge": challenge,
        "rp": { "name": rp_name, "id": rp_id },
        "user": {
            "id": b64url_encode(user_id.as_bytes()),
            "name": user_name,
            "displayName": display_name
        },
        "pubKeyCredParams": [
            { "type": "public-key", "alg": ALG_ES256 },
            { "type": "public-key", "alg": ALG_EDDSA }
        ],
        "timeout": 60000,
        "attestation": "none",
        "authenticatorSelection": {
            "residentKey": "preferred",
            "userVerification": "preferred"
        },
        "excludeCredentials": exclude
    })
}

pub fn assertion_options(rp_id: &str, challenge: &str) -> Json {
    serde_json::json!({
        "challenge": challenge,
        "rpId": rp_id,
        "timeout": 60000,
        "userVerification": "preferred",
        "allowCredentials": []
    })
}

fn decode_client_data(
    client_data_b64: &str,
    expected_type: &str,
    expected_challenge: &str,
    origin: &str,
) -> Result<ClientData, String> {
    let bytes = b64url_decode(client_data_b64)?;
    let data: ClientData =
        serde_json::from_slice(&bytes).map_err(|_| "invalid clientDataJSON".to_string())?;
    if data.typ != expected_type {
        return Err(format!("unexpected clientData type: {}", data.typ));
    }
    let got_challenge = data.challenge.trim_end_matches('=').to_string();
    if got_challenge != expected_challenge.trim_end_matches('=') {
        return Err("challenge mismatch".to_string());
    }
    if data.origin.trim_end_matches('/') != origin.trim_end_matches('/') {
        return Err("origin mismatch".to_string());
    }
    if data.cross_origin.unwrap_or(false) {
        return Err("cross-origin WebAuthn not allowed".to_string());
    }
    Ok(data)
}

fn rp_hash_ok(auth_data: &[u8], rp_id: &str) -> bool {
    if auth_data.len() < 37 {
        return false;
    }
    let expected = Sha256::digest(rp_id.as_bytes());
    auth_data[..32] == expected[..]
}

fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    let s = data.get(off..off + 2)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let s = data.get(off..off + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn as_i64(v: &Cbor) -> Option<i64> {
    match v {
        Cbor::Integer(i) => i64::try_from(*i).ok(),
        _ => None,
    }
}

fn map_get(map: &[(Cbor, Cbor)], key: i64) -> Option<&Cbor> {
    map.iter()
        .find(|(k, _)| as_i64(k) == Some(key))
        .map(|(_, v)| v)
}

/// Parses a COSE credential public key. Returns (alg, raw key bytes).
pub fn parse_cose_public_key(cose: &Cbor) -> Result<(i64, Vec<u8>), String> {
    let Cbor::Map(map) = cose else {
        return Err("COSE key is not a CBOR map".to_string());
    };
    let kty = map_get(map, 1)
        .and_then(as_i64)
        .ok_or("COSE key missing kty")?;
    let alg = map_get(map, 3)
        .and_then(as_i64)
        .ok_or("COSE key missing alg")?;
    let crv = map_get(map, -1).and_then(as_i64);
    match (kty, alg) {
        (2, ALG_ES256) => {
            if crv != Some(1) {
                return Err("EC2 key must use P-256 (crv=1)".to_string());
            }
            let Cbor::Bytes(x) = map_get(map, -2).ok_or("COSE key missing x")? else {
                return Err("COSE x is not bytes".to_string());
            };
            let Cbor::Bytes(y) = map_get(map, -3).ok_or("COSE key missing y")? else {
                return Err("COSE y is not bytes".to_string());
            };
            if x.len() != 32 || y.len() != 32 {
                return Err("P-256 coordinates must be 32 bytes".to_string());
            }
            let mut raw = Vec::with_capacity(65);
            raw.push(0x04);
            raw.extend_from_slice(x);
            raw.extend_from_slice(y);
            Ok((ALG_ES256, raw))
        }
        (1, ALG_EDDSA) => {
            if crv != Some(6) {
                return Err("OKP key must use Ed25519 (crv=6)".to_string());
            }
            let Cbor::Bytes(x) = map_get(map, -2).ok_or("COSE key missing x")? else {
                return Err("COSE x is not bytes".to_string());
            };
            if x.len() != 32 {
                return Err("Ed25519 public key must be 32 bytes".to_string());
            }
            Ok((ALG_EDDSA, x.clone()))
        }
        _ => Err(format!("unsupported COSE key (kty={}, alg={})", kty, alg)),
    }
}

fn parse_attestation_auth_data(attestation_object: &[u8]) -> Result<Vec<u8>, String> {
    let value: Cbor = ciborium::from_reader(attestation_object)
        .map_err(|_| "invalid attestationObject CBOR".to_string())?;
    let Cbor::Map(map) = value else {
        return Err("attestationObject is not a map".to_string());
    };
    let fmt = map
        .iter()
        .find(|(k, _)| matches!(k, Cbor::Text(t) if t == "fmt"))
        .and_then(|(_, v)| match v {
            Cbor::Text(t) => Some(t.clone()),
            _ => None,
        });
    if fmt.is_none() {
        return Err("attestationObject missing fmt".to_string());
    }
    let auth_data = map
        .iter()
        .find(|(k, _)| matches!(k, Cbor::Text(t) if t == "authData"))
        .and_then(|(_, v)| match v {
            Cbor::Bytes(b) => Some(b.clone()),
            _ => None,
        })
        .ok_or_else(|| "attestationObject missing authData".to_string())?;
    Ok(auth_data)
}

#[allow(clippy::too_many_arguments)]
pub fn verify_registration(
    rp_id: &str,
    origin: &str,
    expected_challenge: &str,
    credential_id_b64: &str,
    client_data_json_b64: &str,
    attestation_object_b64: &str,
    transports: Option<String>,
    name: Option<String>,
) -> Result<RegistrationResult, String> {
    decode_client_data(
        client_data_json_b64,
        "webauthn.create",
        expected_challenge,
        origin,
    )?;
    let att_bytes = b64url_decode(attestation_object_b64)?;
    let auth_data = parse_attestation_auth_data(&att_bytes)?;
    if !rp_hash_ok(&auth_data, rp_id) {
        return Err("rpIdHash mismatch".to_string());
    }
    let flags = auth_data[32];
    if flags & FLAG_UP == 0 {
        return Err("user presence not set".to_string());
    }
    if flags & FLAG_AT == 0 {
        return Err("attested credential data missing".to_string());
    }
    let sign_count = read_u32(&auth_data, 33).ok_or("truncated authData")?;
    let aaguid = auth_data
        .get(37..53)
        .map(|b| b.iter().map(|x| format!("{:02x}", x)).collect::<String>());
    let cred_len = read_u16(&auth_data, 53).ok_or("truncated credential id length")? as usize;
    let cred_id = auth_data
        .get(55..55 + cred_len)
        .ok_or("truncated credential id")?
        .to_vec();
    if credential_id_b64 != b64url_encode(&cred_id)
        && b64url_decode(credential_id_b64).ok().as_deref() != Some(cred_id.as_slice())
    {
        return Err("credential id mismatch".to_string());
    }
    let cose_bytes = auth_data.get(55 + cred_len..).ok_or("truncated COSE key")?;
    if cose_bytes.is_empty() {
        return Err("missing COSE credential public key".to_string());
    }
    let cose: Cbor = ciborium::from_reader(cose_bytes)
        .map_err(|_| "invalid COSE credential public key".to_string())?;
    let (alg, public_key) = parse_cose_public_key(&cose)?;
    Ok(RegistrationResult {
        credential_id: b64url_encode(&cred_id),
        alg,
        public_key,
        sign_count,
        aaguid,
        backed_up: flags & FLAG_BS != 0,
        transports,
        name,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn verify_assertion(
    rp_id: &str,
    origin: &str,
    expected_challenge: &str,
    stored: &StoredPasskey,
    credential_id_b64: &str,
    client_data_json_b64: &str,
    authenticator_data_b64: &str,
    signature_b64: &str,
) -> Result<AssertionResult, String> {
    decode_client_data(
        client_data_json_b64,
        "webauthn.get",
        expected_challenge,
        origin,
    )?;
    if b64url_decode(credential_id_b64).ok().as_deref()
        != b64url_decode(&stored.credential_id).ok().as_deref()
    {
        return Err("credential id mismatch".to_string());
    }
    let auth_data = b64url_decode(authenticator_data_b64)?;
    if !rp_hash_ok(&auth_data, rp_id) {
        return Err("rpIdHash mismatch".to_string());
    }
    let flags = auth_data[32];
    if flags & FLAG_UP == 0 {
        return Err("user presence not set".to_string());
    }
    let sign_count = read_u32(&auth_data, 33).ok_or("truncated authData")?;
    if stored.sign_count != 0 && sign_count != 0 && sign_count <= stored.sign_count {
        return Err("sign count did not increase".to_string());
    }
    let client_data_raw = b64url_decode(client_data_json_b64)?;
    let client_hash = Sha256::digest(&client_data_raw);
    let mut signed = Vec::with_capacity(auth_data.len() + 32);
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(&client_hash);
    let signature = b64url_decode(signature_b64)?;
    match stored.alg {
        ALG_ES256 => {
            let vk = Es256Key::from_sec1_bytes(&stored.public_key)
                .map_err(|_| "invalid stored EC credential key".to_string())?;
            let sig = Es256Signature::from_der(&signature)
                .or_else(|_| Es256Signature::from_slice(&signature))
                .map_err(|_| "invalid ES256 signature".to_string())?;
            vk.verify(&signed, &sig)
                .map_err(|_| "invalid ES256 signature".to_string())?;
        }
        ALG_EDDSA => {
            let key_bytes: [u8; 32] = stored
                .public_key
                .as_slice()
                .try_into()
                .map_err(|_| "invalid stored Ed25519 key".to_string())?;
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&key_bytes)
                .map_err(|_| "invalid Ed25519 key".to_string())?;
            let sig = ed25519_dalek::Signature::from_slice(&signature)
                .map_err(|_| "invalid Ed25519 signature".to_string())?;
            vk.verify(&signed, &sig)
                .map_err(|_| "invalid Ed25519 signature".to_string())?;
        }
        _ => return Err("unsupported passkey algorithm".to_string()),
    }
    Ok(AssertionResult {
        credential_id: b64url_encode(&b64url_decode(&stored.credential_id)?),
        sign_count,
        backed_up: flags & FLAG_BS != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{SigningKey, VerifyingKey};

    fn auth_data(flags: u8, count: u32, extra: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&Sha256::digest(b"example.test"));
        data.push(flags);
        data.extend_from_slice(&count.to_be_bytes());
        data.extend_from_slice(extra);
        data
    }

    fn cose_es256(vk: &VerifyingKey) -> Vec<u8> {
        let pt = vk.to_encoded_point(false);
        let x = pt.x().unwrap().to_vec();
        let y = pt.y().unwrap().to_vec();
        let map = Cbor::Map(vec![
            (Cbor::Integer(1.into()), Cbor::Integer(2.into())),
            (Cbor::Integer(3.into()), Cbor::Integer((-7i64).into())),
            (Cbor::Integer((-1i64).into()), Cbor::Integer(1.into())),
            (Cbor::Integer((-2i64).into()), Cbor::Bytes(x)),
            (Cbor::Integer((-3i64).into()), Cbor::Bytes(y)),
        ]);
        let mut out = Vec::new();
        ciborium::into_writer(&map, &mut out).unwrap();
        out
    }

    #[test]
    fn es256_registration_and_assertion_roundtrip() {
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let vk = VerifyingKey::from(&sk);
        let cred_id = b"cred-123".to_vec();
        let challenge = b64url_encode(b"challenge-abc");
        let origin = "https://example.test";
        let client_data = serde_json::json!({
            "type": "webauthn.create",
            "challenge": challenge,
            "origin": origin
        })
        .to_string();
        let client_data_b64 = b64url_encode(client_data.as_bytes());
        let mut extra = vec![0u8; 16];
        extra.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        extra.extend_from_slice(&cred_id);
        extra.extend_from_slice(&cose_es256(&vk));
        let reg_auth = auth_data(FLAG_UP | FLAG_AT, 0, &extra);
        let att = Cbor::Map(vec![
            (Cbor::Text("fmt".into()), Cbor::Text("none".into())),
            (Cbor::Text("attStmt".into()), Cbor::Map(vec![])),
            (Cbor::Text("authData".into()), Cbor::Bytes(reg_auth.clone())),
        ]);
        let mut att_bytes = Vec::new();
        ciborium::into_writer(&att, &mut att_bytes).unwrap();
        let reg = verify_registration(
            "example.test",
            origin,
            &challenge,
            &b64url_encode(&cred_id),
            &client_data_b64,
            &b64url_encode(&att_bytes),
            Some("internal".into()),
            Some("Test key".into()),
        )
        .unwrap();
        assert_eq!(reg.alg, ALG_ES256);
        assert_eq!(reg.credential_id, b64url_encode(&cred_id));
        assert_eq!(reg.public_key.len(), 65);
        assert_eq!(reg.name.as_deref(), Some("Test key"));

        let stored = StoredPasskey {
            credential_id: reg.credential_id.clone(),
            alg: reg.alg,
            public_key: reg.public_key.clone(),
            sign_count: 0,
        };
        let get_client = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": origin
        })
        .to_string();
        let get_client_b64 = b64url_encode(get_client.as_bytes());
        let assertion_auth = auth_data(FLAG_UP, 1, &[]);
        let mut signed = assertion_auth.clone();
        signed.extend_from_slice(&Sha256::digest(get_client.as_bytes()));
        let sig: Es256Signature = sk.sign(&signed);
        let result = verify_assertion(
            "example.test",
            origin,
            &challenge,
            &stored,
            &reg.credential_id,
            &get_client_b64,
            &b64url_encode(&assertion_auth),
            &b64url_encode(sig.to_bytes().as_slice()),
        )
        .unwrap();
        assert_eq!(result.sign_count, 1);

        let bad = verify_assertion(
            "wrong.test",
            origin,
            &challenge,
            &stored,
            &reg.credential_id,
            &get_client_b64,
            &b64url_encode(&assertion_auth),
            &b64url_encode(sig.to_bytes().as_slice()),
        );
        assert!(bad.is_err());
    }

    #[test]
    fn rejects_wrong_challenge_and_origin() {
        let client = serde_json::json!({
            "type": "webauthn.get",
            "challenge": "other",
            "origin": "https://example.test"
        })
        .to_string();
        let b64 = b64url_encode(client.as_bytes());
        assert!(
            decode_client_data(&b64, "webauthn.get", "expected", "https://example.test").is_err()
        );
        let client2 = serde_json::json!({
            "type": "webauthn.get",
            "challenge": "expected",
            "origin": "https://evil.test"
        })
        .to_string();
        let b64 = b64url_encode(client2.as_bytes());
        assert!(
            decode_client_data(&b64, "webauthn.get", "expected", "https://example.test").is_err()
        );
    }
}
