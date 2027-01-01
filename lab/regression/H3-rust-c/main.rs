use rsa::{RsaPrivateKey, Oaep};
use p256::ecdsa::SigningKey;
use x25519_dalek::EphemeralSecret;

fn keys() {
    let mut rng = rand::thread_rng();
    let rsa = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let ec = SigningKey::random(&mut rng);
    let dh = EphemeralSecret::random_from_rng(&mut rng);
}
