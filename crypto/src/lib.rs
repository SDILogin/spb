use blake2::{Blake2b, Digest, digest::consts::U32};

mod key_pair;

pub use key_pair::KeyPair;

pub const HASH_LENGTH: usize = 32;

pub fn verify_signature(
    ed25519_public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> bool {
    let Ok(verifying_key) = ed25519_dalek::VerifyingKey::from_bytes(ed25519_public_key) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(signature);
    verifying_key.verify_strict(message, &signature).is_ok()
}

pub fn read_private_key_from_file(
    file: &std::path::Path,
) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let file_content: String = std::fs::read_to_string(file)?;
    let file_content_bytes: Vec<u8> = hex::decode(file_content.trim())?;
    Ok(<[u8; 32]>::try_from(file_content_bytes.as_slice())?)
}

pub fn hash(bytes: &[u8]) -> [u8; HASH_LENGTH] {
    Blake2b::<U32>::digest(bytes).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_with_changed_data() {
        let key_pair = KeyPair::generate();

        let original_message = [0u8; 32];
        let signature = key_pair.sign(&original_message);
        let mut modified_message = original_message;
        modified_message[1] = 1;

        let accepted = verify_signature(&key_pair.public_key(), &modified_message, &signature);
        assert!(!accepted);
    }

    #[test]
    fn verify_with_correct_key() {
        let key_pair = KeyPair::generate();

        let message = [0u8; 32];
        let signature = key_pair.sign(&message);

        let accepted = verify_signature(&key_pair.public_key(), &message, &signature);
        assert!(accepted)
    }

    #[test]
    fn verify_with_incorrect_key() {
        let original_key_pair = KeyPair::generate();
        let other_key_pair = KeyPair::generate();

        let message = [0u8; 32];
        let original_key_pair_signature = original_key_pair.sign(&message);

        let accepted = verify_signature(
            &other_key_pair.public_key(),
            &message,
            &original_key_pair_signature,
        );
        assert!(!accepted);
    }

    #[test]
    fn verify_with_invalid_public_key() {
        let key_pair = KeyPair::generate();

        let message = [0u8; 32];
        let signature = key_pair.sign(&message);
        let invalid_public_key = [0u8; 32];

        let accepted = verify_signature(&invalid_public_key, &message, &signature);
        assert!(!accepted);
    }

    #[test]
    fn verify_with_invalid_signature() {
        let key_pair = KeyPair::generate();

        let message = [0u8; 32];
        let original_signature = key_pair.sign(&message);
        let mut flipped_signature = original_signature;
        flipped_signature[0] ^= 1; // flip lowest bit 

        let accepted = verify_signature(&key_pair.public_key(), &message, &flipped_signature);
        assert!(!accepted);
    }

    #[test]
    fn hash_empty_input_matches_known_vector() {
        let expected =
            hex_literal::hex!("0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8");
        assert_eq!(hash(&[]), expected);
    }

    #[test]
    fn hash_is_deterministic() {
        assert_eq!(hash(b"payload"), hash(b"payload"));
    }

    #[test]
    fn hash_differs_for_different_input() {
        assert_ne!(hash(b"payload"), hash(b"other_payload"));
    }
}
