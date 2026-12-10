// Hybrid post-quantum key encapsulation (`crypto/hybrid`).
//
// Implements TLS group `X25519MLKEM768` byte-for-byte per
// draft-ietf-tls-ecdhe-mlkem section 4.1:
// - Public key (client key_share, 1216 bytes): `mlkem768_ek (1184) || x25519_pub (32)`
// - Ciphertext (server key_share, 1120 bytes): `mlkem768_ct (1088) || x25519_pub (32)`
// - Shared secret (64 bytes):                  `mlkem768_ss (32)   || x25519_ss (32)`

package hybrid

import { Debug, Formatter, Result as FmtResult } from "fmt"
import { PhantomData } from "marker"
import {
    Error, ErrorKind, Kem, MlKem768, Result, SharedSecret, X25519MlKem768,
    constantTimeEquals, x25519ScalarMult, zeroize,
} from "crypto"
import mlkem from "crypto/mlkem"
import x25519 from "crypto/x25519"

/// Parameters for a hybrid KEM (`X25519MlKem768`).
public trait HybridParameters: Copy + Eq + static {
    const PUBLIC_KEY_LENGTH: uint
    const CIPHERTEXT_LENGTH: uint
    const SHARED_SECRET_LENGTH: uint
    const NAME: &static string
}

implement HybridParameters for X25519MlKem768 {
    const PUBLIC_KEY_LENGTH: uint = 1216
    const CIPHERTEXT_LENGTH: uint = 1120
    const SHARED_SECRET_LENGTH: uint = 64
    const NAME: &static string = "X25519MLKEM768"
}

/// A hybrid `X25519MLKEM768` private key (zeroed on drop).
public struct PrivateKey<P: HybridParameters> {
    pq: mlkem.PrivateKey<MlKem768>
    classic: x25519.PrivateKey
    params: PhantomData<P>
}

/// A hybrid `X25519MLKEM768` public key (1216 bytes).
public struct PublicKey<P: HybridParameters> {
    pq: mlkem.PublicKey<MlKem768>
    classic: x25519.PublicKey
    params: PhantomData<P>
}

const LOW_ORDER_CHECK_SCALAR: [uint8; 32] = [
    8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x40,
]

implement<P: HybridParameters> PrivateKey<P> {
    /// Generates a fresh hybrid key pair from the OS random generator.
    public func generate() -> PrivateKey<P> {
        PrivateKey {
            pq: mlkem.PrivateKey<MlKem768>.generate(),
            classic: x25519.PrivateKey.generate(),
            params: PhantomData,
        }
    }

    /// Constructs a hybrid private key from explicit ML-KEM-768 and X25519
    /// component keys (useful for deterministic vectors).
    public func fromComponents(pq: mlkem.PrivateKey<MlKem768>, classic: x25519.PrivateKey) -> PrivateKey<P> {
        PrivateKey { pq, classic, params: PhantomData }
    }

    /// The corresponding 1216-byte public key.
    public func publicKey(&self) -> PublicKey<P> {
        PublicKey {
            pq: self.pq.publicKey(),
            classic: self.classic.publicKey(),
            params: PhantomData,
        }
    }

    /// Decapsulates a 1120-byte ciphertext into a 64-byte shared secret
    /// (`mlkem768_ss || x25519_ss`). Fails on wrong length or a low-order
    /// X25519 peer share.
    public func decapsulate(&self, ciphertext: &[uint8]) -> Result<SharedSecret> {
        if ciphertext.len() != 1120 {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/hybrid: X25519MLKEM768 ciphertext must be 1120 bytes"))
        }
        let pqSs = self.pq.decapsulate(&ciphertext[0..1088])?
        let peerClassic = x25519.PublicKey.fromBytes(&ciphertext[1088..1120])?
        let classicSs = self.classic.sharedSecret(&peerClassic)?

        var combined: Vec<uint8> = Vec.withCapacity(64)
        combined.extendFromSlice(pqSs.exposeSecret())
        combined.extendFromSlice(classicSs.exposeSecret())
        Ok(SharedSecret.fromVec(combined))
    }
}

implement<P: HybridParameters> Debug for PrivateKey<P> {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("hybrid.PrivateKey<{}>(..)", P.NAME).asStr())
    }
}

implement<P: HybridParameters> PublicKey<P> {
    /// Parses a 1216-byte `X25519MLKEM768` public key, checking both the
    /// ML-KEM-768 modulus condition and rejecting low-order X25519 keys.
    public func fromBytes(bytes: &[uint8]) -> Result<PublicKey<P>> {
        if bytes.len() != 1216 {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/hybrid: X25519MLKEM768 public key must be 1216 bytes"))
        }
        let pq = mlkem.PublicKey<MlKem768>.fromBytes(&bytes[0..1184])?
        let classic = x25519.PublicKey.fromBytes(&bytes[1184..1216])?
        // Reject low-order X25519 points upfront so encapsulation is infallible.
        let classicBytes = classic.toBytes()
        var check = x25519ScalarMult(&LOW_ORDER_CHECK_SCALAR, &classicBytes)
        let zeros: [uint8; 32] = [0; 32]
        let isLowOrder = constantTimeEquals(&check, &zeros)
        zeroize(&mut check)
        if isLowOrder {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/hybrid: low-order X25519 public key"))
        }
        Ok(PublicKey { pq, classic, params: PhantomData })
    }

    /// Encodes as 1216 bytes: `mlkem768_ek (1184) || x25519_pub (32)`.
    public func toBytes(&self) -> Vec<uint8> {
        var out = Vec.withCapacity(1216)
        out.extendFromSlice(self.pq.toBytes().asSlice())
        out.extendFromSlice(&self.classic.toBytes())
        out
    }

    /// Encapsulates a fresh 64-byte shared secret (`mlkem768_ss || x25519_ss`)
    /// and returns the 1120-byte ciphertext (`mlkem768_ct || x25519_pub`).
    public func encapsulate(&self) -> (SharedSecret, Vec<uint8>) {
        let (pqSs, pqCt) = self.pq.encapsulate()
        let eph = x25519.PrivateKey.generate()
        let ephPub = eph.publicKey()
        let classicSs = eph.sharedSecret(&self.classic).unwrap()

        var ss = Vec.withCapacity(64)
        ss.extendFromSlice(pqSs.exposeSecret())
        ss.extendFromSlice(classicSs.exposeSecret())

        var ct = Vec.withCapacity(1120)
        ct.extendFromSlice(pqCt.asBytes())
        ct.extendFromSlice(&ephPub.toBytes())
        (SharedSecret.fromVec(ss), ct)
    }
}

implement<P: HybridParameters> Clone for PublicKey<P> {
    func clone(&self) -> PublicKey<P> {
        PublicKey { pq: self.pq.clone(), classic: self.classic, params: PhantomData }
    }
}

implement<P: HybridParameters> PartialEq for PublicKey<P> {
    func eq(&self, other: &PublicKey<P>) -> bool {
        self.pq == other.pq && self.classic == other.classic
    }
}

implement<P: HybridParameters> Eq for PublicKey<P> {}

implement<P: HybridParameters> Debug for PublicKey<P> {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("hybrid.PublicKey<{}>({} bytes)", P.NAME, P.PUBLIC_KEY_LENGTH).asStr())
    }
}

implement Kem for X25519MlKem768 {
    const PUBLIC_KEY_LENGTH: uint = 1216
    const CIPHERTEXT_LENGTH: uint = 1120
    const SHARED_SECRET_LENGTH: uint = 64

    type PrivateKey = PrivateKey<X25519MlKem768>
    type PublicKey = PublicKey<X25519MlKem768>

    func generate() -> PrivateKey<X25519MlKem768> { PrivateKey<X25519MlKem768>.generate() }
    func publicKey(key: &PrivateKey<X25519MlKem768>) -> PublicKey<X25519MlKem768> { key.publicKey() }
    func publicKeyFromBytes(bytes: &[uint8]) -> Result<PublicKey<X25519MlKem768>> { PublicKey<X25519MlKem768>.fromBytes(bytes) }
    func publicKeyBytes(key: &PublicKey<X25519MlKem768>) -> Vec<uint8> { key.toBytes() }
    func encapsulate(key: &PublicKey<X25519MlKem768>) -> (SharedSecret, Vec<uint8>) { key.encapsulate() }
    func decapsulate(key: &PrivateKey<X25519MlKem768>, ciphertext: &[uint8]) -> Result<SharedSecret> {
        key.decapsulate(ciphertext)
    }
}
