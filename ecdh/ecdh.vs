// Elliptic Curve Diffie–Hellman over NIST curves P-256, P-384 and P-521.
//
// Separate from `crypto/ecdsa`: never reuse a key pair for both signing and
// key agreement.

package ecdh

import hex from "encoding/hex"
import { Debug, Formatter, Result as FmtResult } from "fmt"
import { Hash, Hasher } from "hash"
import { PhantomData } from "marker"
import {
    Curve, Error, ErrorKind, Result, SecretString, SecretVec, SharedSecret,
    decodeEcPrivateDer, decodeEcSpki, encodeEcPkcs8, nistEcdh,
    nistGenerateScalar, nistPublicKey, nistSpkiDer, nistValidatePoint,
    nistValidateScalar, pemDecode, pemEncode, sliceToVec, zeroize,
} from "crypto"

/// An ECDH private key on curve `C` (`P256`, `P384` or `P521`). Zeroed on drop.
public struct PrivateKey<C: Curve> {
    scalar: Vec<uint8>
    curve: PhantomData<C>
}

/// An ECDH public key on curve `C` (uncompressed SEC 1 encoding `0x04 || X || Y`).
public struct PublicKey<C: Curve> {
    bytes: Vec<uint8>
    curve: PhantomData<C>
}

implement<C: Curve> PrivateKey<C> {
    /// Generates a fresh ECDH private key from the OS random generator.
    public func generate() -> PrivateKey<C> {
        PrivateKey {
            scalar: nistGenerateScalar(C.FIELD_SIZE),
            curve: PhantomData,
        }
    }

    /// Loads a big-endian private scalar (`C.FIELD_SIZE` bytes). Rejects zero
    /// and values `>= n`.
    public func fromBytes(bytes: &[uint8]) -> Result<PrivateKey<C>> {
        if bytes.len() != C.FIELD_SIZE {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/ecdh: invalid private key length"))
        }
        if !nistValidateScalar(C.FIELD_SIZE, bytes) {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/ecdh: private key scalar out of range"))
        }
        Ok(PrivateKey { scalar: sliceToVec(bytes), curve: PhantomData })
    }

    /// Exports the private scalar inside a zeroizing `SecretVec`.
    public func toBytes(&self) -> SecretVec {
        SecretVec.fromSlice(self.scalar.asSlice())
    }

    /// Parses PKCS #8 or legacy SEC 1 (`EC PRIVATE KEY`) DER.
    public func fromDer(der: &[uint8]) -> Result<PrivateKey<C>> {
        let (_, scalar) = decodeEcPrivateDer(der, Some(C.FIELD_SIZE))?
        Ok(PrivateKey { scalar, curve: PhantomData })
    }

    /// Parses PKCS #8 (`PRIVATE KEY`) or legacy `EC PRIVATE KEY` PEM.
    public func fromPem(pem: &string) -> Result<PrivateKey<C>> {
        let (label, var der) = pemDecode(pem)?
        let res = if label.asStr() == "PRIVATE KEY" || label.asStr() == "EC PRIVATE KEY" {
            PrivateKey<C>.fromDer(der.asSlice())
        } else {
            Err(Error.new(ErrorKind.InvalidEncoding, "crypto/ecdh: expected PRIVATE KEY or EC PRIVATE KEY PEM"))
        }
        zeroize(der.asMutSlice())
        res
    }

    /// Exports as PKCS #8 DER inside a zeroizing `SecretVec`.
    public func toDer(&self) -> SecretVec {
        let pubBytes = nistPublicKey(C.FIELD_SIZE, self.scalar.asSlice())
        SecretVec.new(encodeEcPkcs8(C.FIELD_SIZE, self.scalar.asSlice(), pubBytes.asSlice()))
    }

    /// Exports as PKCS #8 `PRIVATE KEY` PEM inside a zeroizing `SecretString`.
    public func toPem(&self) -> SecretString {
        let pubBytes = nistPublicKey(C.FIELD_SIZE, self.scalar.asSlice())
        var der = encodeEcPkcs8(C.FIELD_SIZE, self.scalar.asSlice(), pubBytes.asSlice())
        let pem = pemEncode("PRIVATE KEY", der.asSlice())
        zeroize(der.asMutSlice())
        SecretString.new(pem)
    }

    /// The corresponding uncompressed public key.
    public func publicKey(&self) -> PublicKey<C> {
        PublicKey {
            bytes: nistPublicKey(C.FIELD_SIZE, self.scalar.asSlice()),
            curve: PhantomData,
        }
    }

    /// Computes the ECDH shared secret (big-endian x-coordinate) with `peer`.
    public func sharedSecret(&self, peer: &PublicKey<C>) -> Result<SharedSecret> {
        let raw = nistEcdh(C.FIELD_SIZE, self.scalar.asSlice(), peer.bytes.asSlice())?
        Ok(SharedSecret.fromVec(raw))
    }
}

implement<C: Curve> Debug for PrivateKey<C> {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("ecdh.PrivateKey<{}>(..)", C.NAME).asStr())
    }
}

implement<C: Curve> Drop for PrivateKey<C> {
    func drop(&mut self) {
        zeroize(self.scalar.asMutSlice())
    }
}

implement<C: Curve> PublicKey<C> {
    /// Parses an uncompressed SEC 1 public key (`0x04 || X || Y`), rejecting
    /// off-curve points, infinity, wrong lengths and coordinates `>= p`.
    public func fromBytes(bytes: &[uint8]) -> Result<PublicKey<C>> {
        if bytes.len() != C.UNCOMPRESSED_SIZE {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/ecdh: invalid public key length"))
        }
        if !nistValidatePoint(C.FIELD_SIZE, bytes) {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/ecdh: point is not on curve"))
        }
        Ok(PublicKey { bytes: sliceToVec(bytes), curve: PhantomData })
    }

    /// The uncompressed SEC 1 encoding (`0x04 || X || Y`).
    public func toBytes(&self) -> Vec<uint8> {
        sliceToVec(self.bytes.asSlice())
    }

    /// Parses SubjectPublicKeyInfo DER.
    public func fromDer(der: &[uint8]) -> Result<PublicKey<C>> {
        let pt = decodeEcSpki(der, C.FIELD_SIZE)?
        Ok(PublicKey { bytes: pt, curve: PhantomData })
    }

    /// Parses PEM `PUBLIC KEY`.
    public func fromPem(pem: &string) -> Result<PublicKey<C>> {
        let (label, der) = pemDecode(pem)?
        if label.asStr() != "PUBLIC KEY" {
            return Err(Error.new(ErrorKind.InvalidEncoding, "crypto/ecdh: expected PUBLIC KEY PEM"))
        }
        PublicKey<C>.fromDer(der.asSlice())
    }

    /// Encodes as SubjectPublicKeyInfo DER.
    public func toDer(&self) -> Vec<uint8> {
        nistSpkiDer(C.FIELD_SIZE, self.bytes.asSlice())
    }

    /// Encodes as PEM `PUBLIC KEY`.
    public func toPem(&self) -> string {
        let der = self.toDer()
        pemEncode("PUBLIC KEY", der.asSlice())
    }
}

implement<C: Curve> Clone for PublicKey<C> {
    func clone(&self) -> PublicKey<C> {
        PublicKey { bytes: sliceToVec(self.bytes.asSlice()), curve: PhantomData }
    }
}

implement<C: Curve> PartialEq for PublicKey<C> {
    func eq(&self, other: &PublicKey<C>) -> bool {
        self.bytes == other.bytes
    }
}

implement<C: Curve> Eq for PublicKey<C> {}

implement<C: Curve> Hash for PublicKey<C> {
    func hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state)
    }
}

implement<C: Curve> Debug for PublicKey<C> {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("ecdh.PublicKey<{}>({})", C.NAME, hex.encode(self.bytes.asSlice())).asStr())
    }
}
