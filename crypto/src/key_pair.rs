use ed25519_dalek::{Signer, SigningKey};
use getrandom::{SysRng, rand_core::UnwrapErr};

pub struct KeyPair {
    signing_key: SigningKey,
}

impl KeyPair {
    pub fn generate() -> Self {
        let mut secure_random = UnwrapErr(SysRng);
        let signing_key = SigningKey::generate(&mut secure_random);
        KeyPair { signing_key }
    }

    pub fn sign(&self, data: &[u8]) -> [u8; 64] {
        self.signing_key.sign(data).to_bytes()
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_generate_returns_different_key() {
        let key_pair1 = KeyPair::generate();
        let key_pair2 = KeyPair::generate();
        assert_ne!(key_pair1.public_key(), key_pair2.public_key());
    }

    #[test]
    fn sign_returns_the_same_value_for_same_values() {
        let key_pair = KeyPair::generate();
        let data = b"test";
        let signature1 = key_pair.sign(data);
        let signature2 = key_pair.sign(data);
        assert_eq!(signature1, signature2);
    }
}
