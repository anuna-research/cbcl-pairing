//! ML-DSA-87 over the protocol's original bytes with empty context.
pub use provider::*;

#[cfg(target_arch = "wasm32")]
mod provider {
    /// Seed-backed ML-DSA-87 signing key.
    #[derive(Clone)]
    pub struct SigningKey(zeroize::Zeroizing<[u8; 32]>);

    /// Raw verification key.
    pub type PublicKey = [u8; 2592];
    /// Detached signature.
    pub type Signature = [u8; 4627];
    /// Import a 32-byte signing seed.
    pub fn from_seed(seed: &[u8; 32]) -> SigningKey {
        SigningKey(zeroize::Zeroizing::new(*seed))
    }
    /// Encode the public key.
    pub fn public(key: &SigningKey) -> PublicKey {
        aws_lc_browser::public87(&key.0).expect("ML-DSA-87 public key")
    }
    /// Sign the original message.
    pub fn sign(key: &SigningKey, message: &[u8]) -> Signature {
        aws_lc_browser::sign87(&key.0, message).expect("ML-DSA-87 signing failed")
    }
    /// Reject invalid signatures.
    pub fn verify(public: &PublicKey, message: &[u8], signature: &[u8]) -> bool {
        aws_lc_browser::verify87(public, message, signature)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod provider {
    use aws_lc_rs::signature::{
        KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_87, ML_DSA_87_SIGNING,
    };

    pub struct SigningKey(PqdsaKeyPair);
    pub type PublicKey = [u8; 2592];
    pub type Signature = [u8; 4627];

    pub fn from_seed(seed: &[u8; 32]) -> SigningKey {
        SigningKey(
            PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed)
                .expect("ML-DSA-87 seed expansion failed"),
        )
    }
    pub fn public(key: &SigningKey) -> PublicKey {
        key.0
            .public_key()
            .as_ref()
            .try_into()
            .expect("ML-DSA-87 public key length")
    }
    pub fn sign(key: &SigningKey, message: &[u8]) -> Signature {
        let mut out = [0; 4627];
        let len = key
            .0
            .sign(message, &mut out)
            .expect("ML-DSA-87 signing failed");
        assert_eq!(len, out.len());
        out
    }
    pub fn verify(public: &PublicKey, message: &[u8], signature: &[u8]) -> bool {
        signature.len() == 4627
            && UnparsedPublicKey::new(&ML_DSA_87, public)
                .verify(message, signature)
                .is_ok()
    }
}
