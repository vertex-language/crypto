// The `Kem` trait and the parameter-set markers: `MlKem768`, `MlKem1024`
// and `X25519MlKem768`.

package crypto

/// A key encapsulation mechanism (KEM): ML-KEM and the X25519 hybrid.
///
/// Implemented by the parameter-set markers, so code such as `tls` can be
/// generic over the post-quantum group it negotiates:
///
/// ```vertex
/// func keyShare<K: Kem>() -> (K.PrivateKey, Vec<uint8>) {
///     let key = K.generate()
///     let share = K.publicKeyBytes(&K.publicKey(&key))
///     (key, share)
/// }
/// ```
///
/// `decapsulate` uses implicit rejection where the scheme has it: a forged
/// ciphertext of the right length yields an unpredictable secret, not an
/// error. Only a wrong length is an error.
public trait Kem {
    /// The encoded public key size in bytes.
    const PUBLIC_KEY_LENGTH: uint
    /// The ciphertext size in bytes.
    const CIPHERTEXT_LENGTH: uint
    /// The shared secret size in bytes.
    const SHARED_SECRET_LENGTH: uint

    /// The private (decapsulation) key.
    type PrivateKey
    /// The public (encapsulation) key.
    type PublicKey

    /// A new private key from the OS random generator.
    func generate() -> Self.PrivateKey
    /// The public key that goes with `key`.
    func publicKey(key: &Self.PrivateKey) -> Self.PublicKey
    /// Parses and checks an encoded public key.
    func publicKeyFromBytes(bytes: &[uint8]) raises Error -> Self.PublicKey
    /// Encodes a public key.
    func publicKeyBytes(key: &Self.PublicKey) -> Vec<uint8>
    /// A fresh shared secret and the ciphertext that carries it to `key`'s
    /// owner.
    func encapsulate(key: &Self.PublicKey) -> (SharedSecret, Vec<uint8>)
    /// Recovers the shared secret from a ciphertext.
    func decapsulate(key: &Self.PrivateKey, ciphertext: &[uint8]) raises Error -> SharedSecret
}

/// ML-KEM-768 (FIPS 203), security category 3. Keys live in `crypto/mlkem`.
@derive(Clone, Copy, PartialEq, Eq, Debug)
public struct MlKem768

/// ML-KEM-1024 (FIPS 203), security category 5. Keys live in `crypto/mlkem`.
@derive(Clone, Copy, PartialEq, Eq, Debug)
public struct MlKem1024

/// X25519 combined with ML-KEM-768, the TLS group `X25519MLKEM768`
/// (draft-ietf-tls-ecdhe-mlkem). Keys live in `crypto/hybrid`.
@derive(Clone, Copy, PartialEq, Eq, Debug)
public struct X25519MlKem768
