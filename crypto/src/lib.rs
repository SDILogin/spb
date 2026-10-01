use blake2::{Blake2b, Digest, digest::consts::U32};
use ed25519_dalek::SigningKey;
use getrandom::{SysRng, rand_core::UnwrapErr};

pub const HASH_LENGTH: usize = 32;

pub fn generate_new_signing_key() -> SigningKey {
    SigningKey::generate(&mut UnwrapErr(SysRng::default()))
}

pub fn hash(bytes: &[u8]) -> [u8; HASH_LENGTH] {
    Blake2b::<U32>::digest(bytes).into()
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::Signer;

    use super::*;

    #[test]
    fn verify_with_changed_data() {
        let original_payload = [0u8; 32];
        let signing_key = generate_new_signing_key();
        let signature = signing_key.sign(&original_payload);
        let verifying_key = signing_key.verifying_key();
        let mut changed_payload = original_payload;
        changed_payload[1] = 1;
        let verify_result = verifying_key.verify_strict(&changed_payload, &signature);
        assert!(verify_result.is_err());
    }

    #[test]
    fn verify_with_correct_key() {
        let zero_bytes = [0u8; 32];
        let signing_key = generate_new_signing_key();
        let signature = signing_key.sign(&zero_bytes);
        let verifying_key = signing_key.verifying_key();
        let verify_result = verifying_key.verify_strict(&zero_bytes, &signature);
        assert!(verify_result.is_ok());
    }

    #[test]
    fn verify_with_incorrect_key() {
        let zero_bytes = [0u8; 32];
        let signing_key = generate_new_signing_key();
        let signature = signing_key.sign(&zero_bytes);
        let incorrect_key = generate_new_signing_key();
        let verifying_key = incorrect_key.verifying_key();
        let verify_result = verifying_key.verify_strict(&zero_bytes, &signature);
        assert!(verify_result.is_err());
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
