use super::super::tests::test_roundtrip;
use crate::encoding::Decodable;
use crate::module::registry::ModuleDecoderRegistry;

#[test_log::test]
fn test_ciphertext() {
    let sks = threshold_crypto::SecretKeySet::random(1, &mut rand::thread_rng());
    let pks = sks.public_keys();
    let pk = pks.public_key();

    let message = b"Hello world!";
    let ciphertext = pk.encrypt(message);
    let decryption_share = sks.secret_key_share(0).decrypt_share(&ciphertext).unwrap();

    test_roundtrip(&ciphertext);
    test_roundtrip(&decryption_share);
}

#[test_log::test]
fn test_public_key_set_rejects_zero_coefficients() {
    let sks = threshold_crypto::SecretKeySet::random(1, &mut rand::thread_rng());
    test_roundtrip(&sks.public_keys());

    // A u64 of 0 encodes as a single 0x00 byte, so this is a set with no
    // coefficients
    let decoded = threshold_crypto::PublicKeySet::consensus_decode_whole(
        &[0u8],
        &ModuleDecoderRegistry::default(),
    );
    assert!(decoded.is_err());
}
