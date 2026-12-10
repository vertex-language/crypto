// Ed25519 signatures (RFC 8032) with ZIP 215 verification rules.
//
// Constant-time signing and key derivation; cofactored ZIP 215 verification
// (`[8]([S]B - [k]A - R) == O` with strict canonical `S < L`).

package ed25519

import hex from "encoding/hex"
import { Debug, Formatter, Result as FmtResult } from "fmt"
import random from "random"
import {
    EdPoint, EdScalar, Error, ErrorKind, OID_ED25519, Result, SecretBytes,
    SecretString, SecretVec, SignatureAlgorithm, Signer, Verifier,
    copyInto, decodePkcs8Simple, decodeSpkiSimple, ed25519ExpandSeed,
    ed25519SignExpanded, ed25519VerifyRaw, encodePkcs8Simple,
    encodeSpkiSimple, pemDecode, pemEncode, zeroize, zeroizeWords,
} from "crypto"

/// An Ed25519 private key (32-byte seed; zeroed on drop).
public struct PrivateKey {
    seed: [uint8; 32]
    pubBytes: [uint8; 32]
    scalar: EdScalar
    prefix: [uint8; 32]
}

/// An Ed25519 public key (32-byte compressed Edwards point).
@derive(Clone, Copy, PartialEq, Eq, Hash)
public struct PublicKey {
    bytes: [uint8; 32]
}

/// A 64-byte Ed25519 signature.
@derive(Clone, Copy, PartialEq, Eq)
public struct Signature {
    bytes: [uint8; 64]
}

implement PrivateKey {
    /// Generates a new Ed25519 key pair from the OS random generator.
    public func generate() -> PrivateKey {
        var seed: [uint8; 32] = [0; 32]
        random.fill(&mut seed)
        let key = PrivateKey.fromSeed(&seed)
        zeroize(&mut seed)
        key
    }

    /// Derives an Ed25519 key pair from a 32-byte seed (RFC 8032 section 5.1.5).
    public func fromSeed(seed: &[uint8; 32]) -> PrivateKey {
        let (scalar, prefix, pubBytes) = ed25519ExpandSeed(seed)
        PrivateKey { seed: *seed, pubBytes, scalar, prefix }
    }

    /// Loads a 32-byte seed as a private key.
    public func fromBytes(bytes: &[uint8]) -> Result<PrivateKey> {
        if bytes.len() != 32 {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/ed25519: private key seed must be 32 bytes"))
        }
        var seed: [uint8; 32] = [0; 32]
        copyInto(&mut seed, bytes)
        let key = PrivateKey.fromSeed(&seed)
        zeroize(&mut seed)
        Ok(key)
    }

    /// Parses a PKCS #8 DER Ed25519 private key (RFC 8410).
    public func fromDer(der: &[uint8]) -> Result<PrivateKey> {
        var seedVec = decodePkcs8Simple(der, &OID_ED25519, 32)?
        let res = PrivateKey.fromBytes(seedVec.asSlice())
        zeroize(seedVec.asMutSlice())
        res
    }

    /// Parses a PKCS #8 `PRIVATE KEY` PEM Ed25519 private key.
    public func fromPem(pem: &string) -> Result<PrivateKey> {
        let (label, var der) = pemDecode(pem)?
        let res = if label.asStr() == "PRIVATE KEY" {
            PrivateKey.fromDer(der.asSlice())
        } else {
            Err(Error.new(ErrorKind.InvalidEncoding, "crypto/ed25519: expected PRIVATE KEY PEM"))
        }
        zeroize(der.asMutSlice())
        res
    }

    /// Exports the 32-byte seed inside a zeroizing `SecretBytes`.
    public func toBytes(&self) -> SecretBytes<32> {
        SecretBytes.new(self.seed)
    }

    /// Exports as PKCS #8 DER inside a zeroizing `SecretVec`.
    public func toDer(&self) -> SecretVec {
        SecretVec.new(encodePkcs8Simple(&OID_ED25519, &self.seed))
    }

    /// Exports as PKCS #8 `PRIVATE KEY` PEM inside a zeroizing `SecretString`.
    public func toPem(&self) -> SecretString {
        var der = encodePkcs8Simple(&OID_ED25519, &self.seed)
        let pem = pemEncode("PRIVATE KEY", der.asSlice())
        zeroize(der.asMutSlice())
        SecretString.new(pem)
    }

    /// The corresponding public key.
    public func publicKey(&self) -> PublicKey {
        PublicKey { bytes: self.pubBytes }
    }

    /// Signs `message` (deterministic, RFC 8032 section 5.1.6).
    public func sign(&self, message: &[uint8]) -> Signature {
        Signature {
            bytes: ed25519SignExpanded(&self.scalar, &self.prefix, &self.pubBytes, message),
        }
    }
}

implement Signer for PrivateKey {
    func algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm.Ed25519
    }

    func publicKeyDer(&self) -> Vec<uint8> {
        encodeSpkiSimple(&OID_ED25519, &self.pubBytes)
    }

    func sign(&self, message: &[uint8]) -> Result<Vec<uint8>> {
        let sig = PrivateKey.sign(self, message)
        var out = Vec.withCapacity(64)
        out.extendFromSlice(&sig.bytes)
        Ok(out)
    }
}

implement Debug for PrivateKey {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr("ed25519.PrivateKey(..)")
    }
}

implement Drop for PrivateKey {
    func drop(&mut self) {
        zeroize(&mut self.seed)
        zeroize(&mut self.prefix)
        zeroizeWords(&mut self.scalar.limbs)
    }
}

implement PublicKey {
    /// Parses a 32-byte public key, rejecting wrong lengths and off-curve points.
    public func fromBytes(bytes: &[uint8]) -> Result<PublicKey> {
        if bytes.len() != 32 {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/ed25519: public key must be 32 bytes"))
        }
        match EdPoint.fromBytes(bytes) {
            None => Err(Error.new(ErrorKind.InvalidKey, "crypto/ed25519: invalid public key point"))
            Some(_) => {
                var buf: [uint8; 32] = [0; 32]
                copyInto(&mut buf, bytes)
                Ok(PublicKey { bytes: buf })
            }
        }
    }

    /// Parses a SubjectPublicKeyInfo DER Ed25519 public key (RFC 8410).
    public func fromDer(der: &[uint8]) -> Result<PublicKey> {
        let raw = decodeSpkiSimple(der, &OID_ED25519, 32)?
        PublicKey.fromBytes(raw.asSlice())
    }

    /// Parses a PEM `PUBLIC KEY`.
    public func fromPem(pem: &string) -> Result<PublicKey> {
        let (label, der) = pemDecode(pem)?
        if label.asStr() != "PUBLIC KEY" {
            return Err(Error.new(ErrorKind.InvalidEncoding, "crypto/ed25519: expected PUBLIC KEY PEM"))
        }
        PublicKey.fromDer(der.asSlice())
    }

    /// The 32-byte encoded public key.
    public func toBytes(&self) -> [uint8; 32] {
        self.bytes
    }

    /// Encodes as SubjectPublicKeyInfo DER.
    public func toDer(&self) -> Vec<uint8> {
        encodeSpkiSimple(&OID_ED25519, &self.bytes)
    }

    /// Encodes as PEM `PUBLIC KEY`.
    public func toPem(&self) -> string {
        let der = self.toDer()
        pemEncode("PUBLIC KEY", der.asSlice())
    }

    /// Verifies `signature` over `message` using ZIP 215 cofactored rules:
    /// `S < L` strictly, `A` and `R` on curve, and `[8]([S]B - [k]A - R) == O`.
    public func verify(&self, message: &[uint8], signature: &Signature) -> Result<()> {
        if ed25519VerifyRaw(&self.bytes, message, &signature.bytes) {
            Ok(())
        } else {
            Err(Error.verificationFailed())
        }
    }
}

implement Verifier for PublicKey {
    func algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm.Ed25519
    }

    func verify(&self, message: &[uint8], signature: &[uint8]) -> Result<()> {
        let sig = match Signature.fromBytes(signature) {
            Ok(s) => s
            Err(_) => return Err(Error.verificationFailed())
        }
        PublicKey.verify(self, message, &sig)
    }
}

implement Debug for PublicKey {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("ed25519.PublicKey({})", hex.encode(&self.bytes)).asStr())
    }
}

implement Signature {
    /// Parses a 64-byte signature.
    public func fromBytes(bytes: &[uint8]) -> Result<Signature> {
        if bytes.len() != 64 {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/ed25519: signature must be 64 bytes"))
        }
        var buf: [uint8; 64] = [0; 64]
        copyInto(&mut buf, bytes)
        Ok(Signature { bytes: buf })
    }

    /// The 64-byte signature bytes.
    public func toBytes(&self) -> [uint8; 64] {
        self.bytes
    }
}

implement Debug for Signature {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("ed25519.Signature({})", hex.encode(&self.bytes)).asStr())
    }
}
