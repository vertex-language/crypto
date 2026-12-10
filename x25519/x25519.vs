// X25519 key agreement (RFC 7748).
//
// Separate from `crypto/ed25519`: never reuse a key pair for both signing
// and Diffie–Hellman.

package x25519

import hex from "encoding/hex"
import { Debug, Formatter, Result as FmtResult } from "fmt"
import random from "random"
import {
    Error, ErrorKind, OID_X25519, Result, SecretBytes, SecretString,
    SecretVec, SharedSecret, constantTimeEquals, copyInto, decodePkcs8Simple,
    decodeSpkiSimple, encodePkcs8Simple, encodeSpkiSimple, pemDecode,
    pemEncode, x25519ScalarMult, zeroize,
} from "crypto"

const BASEPOINT: [uint8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
]

/// An X25519 private key (32 bytes, zeroed on drop).
public struct PrivateKey {
    bytes: [uint8; 32]
}

/// An X25519 public key (32-byte u-coordinate).
@derive(Clone, Copy, PartialEq, Eq, Hash)
public struct PublicKey {
    bytes: [uint8; 32]
}

implement PrivateKey {
    /// Generates a fresh X25519 private key from the OS random generator.
    public func generate() -> PrivateKey {
        var bytes: [uint8; 32] = [0; 32]
        random.fill(&mut bytes)
        PrivateKey { bytes }
    }

    /// Loads a 32-byte private key.
    public func fromBytes(bytes: &[uint8]) -> Result<PrivateKey> {
        if bytes.len() != 32 {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/x25519: private key must be 32 bytes"))
        }
        var buf: [uint8; 32] = [0; 32]
        copyInto(&mut buf, bytes)
        Ok(PrivateKey { bytes: buf })
    }

    /// Exports the 32-byte private key inside a zeroizing `SecretBytes`.
    public func toBytes(&self) -> SecretBytes<32> {
        SecretBytes.new(self.bytes)
    }

    /// Parses a PKCS #8 DER X25519 private key (RFC 8410).
    public func fromDer(der: &[uint8]) -> Result<PrivateKey> {
        var raw = decodePkcs8Simple(der, &OID_X25519, 32)?
        let res = PrivateKey.fromBytes(raw.asSlice())
        zeroize(raw.asMutSlice())
        res
    }

    /// Parses a PKCS #8 `PRIVATE KEY` PEM X25519 private key.
    public func fromPem(pem: &string) -> Result<PrivateKey> {
        let (label, var der) = pemDecode(pem)?
        let res = if label.asStr() == "PRIVATE KEY" {
            PrivateKey.fromDer(der.asSlice())
        } else {
            Err(Error.new(ErrorKind.InvalidEncoding, "crypto/x25519: expected PRIVATE KEY PEM"))
        }
        zeroize(der.asMutSlice())
        res
    }

    /// Exports as PKCS #8 DER inside a zeroizing `SecretVec`.
    public func toDer(&self) -> SecretVec {
        SecretVec.new(encodePkcs8Simple(&OID_X25519, &self.bytes))
    }

    /// Exports as PKCS #8 `PRIVATE KEY` PEM inside a zeroizing `SecretString`.
    public func toPem(&self) -> SecretString {
        var der = encodePkcs8Simple(&OID_X25519, &self.bytes)
        let pem = pemEncode("PRIVATE KEY", der.asSlice())
        zeroize(der.asMutSlice())
        SecretString.new(pem)
    }

    /// The corresponding public key.
    public func publicKey(&self) -> PublicKey {
        PublicKey { bytes: x25519ScalarMult(&self.bytes, &BASEPOINT) }
    }

    /// Computes the 32-byte X25519 shared secret with `peer`.
    ///
    /// Fails with `InvalidKey` if the output is all zeros (a low-order peer
    /// key; RFC 7748 section 6.1, RFC 8446 section 7.4.2).
    public func sharedSecret(&self, peer: &PublicKey) -> Result<SharedSecret> {
        var out = x25519ScalarMult(&self.bytes, &peer.bytes)
        let zeros: [uint8; 32] = [0; 32]
        if constantTimeEquals(&out, &zeros) {
            zeroize(&mut out)
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/x25519: low-order public key"))
        }
        let secret = SharedSecret.fromSlice(&out)
        zeroize(&mut out)
        Ok(secret)
    }
}

implement Debug for PrivateKey {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr("x25519.PrivateKey(..)")
    }
}

implement Drop for PrivateKey {
    func drop(&mut self) {
        zeroize(&mut self.bytes)
    }
}

implement PublicKey {
    /// Loads a 32-byte X25519 public key.
    public func fromBytes(bytes: &[uint8]) -> Result<PublicKey> {
        if bytes.len() != 32 {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/x25519: public key must be 32 bytes"))
        }
        var buf: [uint8; 32] = [0; 32]
        copyInto(&mut buf, bytes)
        Ok(PublicKey { bytes: buf })
    }

    /// The 32-byte encoded public key.
    public func toBytes(&self) -> [uint8; 32] {
        self.bytes
    }

    /// Parses a SubjectPublicKeyInfo DER X25519 public key (RFC 8410).
    public func fromDer(der: &[uint8]) -> Result<PublicKey> {
        let raw = decodeSpkiSimple(der, &OID_X25519, 32)?
        PublicKey.fromBytes(raw.asSlice())
    }

    /// Parses a PEM `PUBLIC KEY`.
    public func fromPem(pem: &string) -> Result<PublicKey> {
        let (label, der) = pemDecode(pem)?
        if label.asStr() != "PUBLIC KEY" {
            return Err(Error.new(ErrorKind.InvalidEncoding, "crypto/x25519: expected PUBLIC KEY PEM"))
        }
        PublicKey.fromDer(der.asSlice())
    }

    /// Encodes as SubjectPublicKeyInfo DER.
    public func toDer(&self) -> Vec<uint8> {
        encodeSpkiSimple(&OID_X25519, &self.bytes)
    }

    /// Encodes as PEM `PUBLIC KEY`.
    public func toPem(&self) -> string {
        let der = self.toDer()
        pemEncode("PUBLIC KEY", der.asSlice())
    }
}

implement Debug for PublicKey {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("x25519.PublicKey({})", hex.encode(&self.bytes)).asStr())
    }
}
