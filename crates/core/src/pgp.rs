use pgp::composed::{Deserializable, MessageBuilder, SignedPublicKey};
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::KeyDetails;
use rand::rngs::OsRng;

fn parse_public_key(armored: &str) -> Result<SignedPublicKey, String> {
    let (key, _) = SignedPublicKey::from_string(armored.trim())
        .map_err(|e| format!("Invalid PGP public key: {}", e))?;
    Ok(key)
}

pub fn public_key_fingerprint(armored: &str) -> Result<String, String> {
    let key = parse_public_key(armored)?;
    Ok(key.fingerprint().to_string().to_ascii_uppercase())
}

pub fn validate_public_key(armored: &str) -> Result<String, String> {
    let key = parse_public_key(armored)?;
    let has_encryption = key.algorithm().can_encrypt()
        || key
            .public_subkeys
            .iter()
            .any(|sk| sk.algorithm().can_encrypt());
    if !has_encryption {
        return Err("PGP key has no encryption-capable key or subkey".to_string());
    }
    Ok(key.fingerprint().to_string().to_ascii_uppercase())
}

/// Encrypts raw MIME bytes as an ASCII-armored OpenPGP message for the given public key.
pub fn encrypt_mime(armored_key: &str, mime: &[u8]) -> Result<String, String> {
    let key = parse_public_key(armored_key)?;
    let mut rng = OsRng;
    let mut builder = MessageBuilder::from_bytes("", mime.to_vec())
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
    if let Some(subkey) = key
        .public_subkeys
        .iter()
        .find(|sk| sk.algorithm().can_encrypt())
    {
        builder
            .encrypt_to_key(&mut rng, subkey)
            .map_err(|e| format!("PGP encryption failed: {}", e))?;
    } else if key.algorithm().can_encrypt() {
        builder
            .encrypt_to_key(&mut rng, &key)
            .map_err(|e| format!("PGP encryption failed: {}", e))?;
    } else {
        return Err("PGP key has no encryption-capable key or subkey".to_string());
    }
    builder
        .to_armored_string(rng, Default::default())
        .map_err(|e| format!("PGP armor failed: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_garbage_keys() {
        assert!(validate_public_key("not a key").is_err());
        assert!(encrypt_mime("not a key", b"hello").is_err());
    }

    #[test]
    fn validates_and_encrypts_with_fixture_key() {
        let pub_key = include_str!("../tests/fixtures/alice@autocrypt.example.pub.asc");
        let fp = validate_public_key(pub_key).unwrap();
        assert_eq!(fp.len(), 40);
        let armored = encrypt_mime(pub_key, b"hello plaintext").unwrap();
        assert!(armored.starts_with("-----BEGIN PGP MESSAGE-----"));
        assert!(armored.contains("END PGP MESSAGE"));
    }
}
