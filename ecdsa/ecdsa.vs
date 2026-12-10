// ECDSA over NIST curves P-256, P-384 and P-521 (FIPS 186-4, RFC 6979).
//
// `sign` hashes with the curve's paired hash (P256→SHA-256, P384→SHA-384,
// P521→SHA-512) and uses RFC 6979 hedged with 32 bytes of fresh OS entropy
// (RFC 6979 section 3.6) to protect against fault attacks while remaining
// immune to RNG failure. `signDeterministic` omits the extra entropy for
// reproducible RFC 6979 vectors.

package ecdsa

import hex from "encoding/hex"
import { Debug, Formatter, Result as FmtResult } from "fmt"
import { Hash, Hasher } from "hash"
import { PhantomData } from "marker"
import random from "random"
import {
    Curve, Digest, Error, ErrorKind, HashFunction, P256, P384, P521,
    Result, SecretString, SecretVec, SignatureAlgorithm, Signer, Verifier,
    copyInto, decodeEcPrivateDer, decodeEcSpki, encodeEcPkcs8,
    nistEcdsaSign, nistEcdsaVerify, nistGenerateScalar, nistPublicKey,
    nistSpkiDer, nistValidatePoint, nistValidateScalar, pemDecode, pemEncode,
    sliceToVec, zeroize,
} from "crypto"

/// An ECDSA private key on curve `C` (`P256`, `P384` or `P521`). Zeroed on drop.
public struct PrivateKey<C: Curve> {
    scalar: Vec<uint8>
    curve: PhantomData<C>
}

/// An ECDSA public key on curve `C` (uncompressed SEC 1 encoding `0x04 || X || Y`).
public struct PublicKey<C: Curve> {
    bytes: Vec<uint8>
    curve: PhantomData<C>
}

/// An ECDSA signature `(r, s)` on curve `C`. Encodes to ASN.1 DER (`toDer`)
/// for TLS/X.509 or fixed-width `r || s` (`toFixed`) for JOSE/JWS.
public struct Signature<C: Curve> {
    r: Vec<uint8>
    s: Vec<uint8>
    curve: PhantomData<C>
}

implement<C: Curve> PrivateKey<C> {
    /// Generates a fresh ECDSA private key from the OS random generator.
    public func generate() -> PrivateKey<C> {
        PrivateKey {
            scalar: nistGenerateScalar(C.FIELD_SIZE),
            curve: PhantomData,
        }
    }

    /// Loads a big-endian private scalar (`C.FIELD_SIZE` bytes).
    public func fromBytes(bytes: &[uint8]) -> Result<PrivateKey<C>> {
        if bytes.len() != C.FIELD_SIZE {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/ecdsa: invalid private key length"))
        }
        if !nistValidateScalar(C.FIELD_SIZE, bytes) {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/ecdsa: private key scalar out of range"))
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
            Err(Error.new(ErrorKind.InvalidEncoding, "crypto/ecdsa: expected PRIVATE KEY or EC PRIVATE KEY PEM"))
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

    /// Signs `message` using the curve's paired hash and hedged RFC 6979.
    public func sign(&self, message: &[uint8]) -> Signature<C> {
        let digest = C.hashMessage(message)
        self.signDigest(&digest)
    }

    /// Signs `message` deterministically per RFC 6979 (without extra OS
    /// entropy), useful for known-answer tests and deterministic protocols.
    public func signDeterministic(&self, message: &[uint8]) -> Signature<C> {
        let digest = C.hashMessage(message)
        let (r, s) = nistEcdsaSign<C.DefaultHash>(C.FIELD_SIZE, self.scalar.asSlice(), digest.asBytes(), None)
        Signature { r, s, curve: PhantomData }
    }

    /// Signs a precomputed `digest` (supporting any `HashFunction` pairing),
    /// using RFC 6979 hedged with 32 bytes of fresh OS entropy.
    public func signDigest<H: HashFunction>(&self, digest: &Digest<H>) -> Signature<C> {
        var extra: [uint8; 32] = [0; 32]
        random.fill(&mut extra)
        let (r, s) = nistEcdsaSign<H>(C.FIELD_SIZE, self.scalar.asSlice(), digest.asBytes(), Some(&extra[0..32]))
        zeroize(&mut extra)
        Signature { r, s, curve: PhantomData }
    }
}

implement<C: Curve> Debug for PrivateKey<C> {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("ecdsa.PrivateKey<{}>(..)", C.NAME).asStr())
    }
}

implement<C: Curve> Drop for PrivateKey<C> {
    func drop(&mut self) {
        zeroize(self.scalar.asMutSlice())
    }
}

implement<C: Curve> Signer for PrivateKey<C> {
    func algorithm(&self) -> SignatureAlgorithm {
        C.SIGNATURE_ALGORITHM
    }

    func publicKeyDer(&self) -> Vec<uint8> {
        let pubBytes = nistPublicKey(C.FIELD_SIZE, self.scalar.asSlice())
        nistSpkiDer(C.FIELD_SIZE, pubBytes.asSlice())
    }

    func sign(&self, message: &[uint8]) -> Result<Vec<uint8>> {
        Ok(PrivateKey.sign(self, message).toDer())
    }
}

implement<C: Curve> PublicKey<C> {
    /// Parses an uncompressed SEC 1 public key (`0x04 || X || Y`).
    public func fromBytes(bytes: &[uint8]) -> Result<PublicKey<C>> {
        if bytes.len() != C.UNCOMPRESSED_SIZE {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/ecdsa: invalid public key length"))
        }
        if !nistValidatePoint(C.FIELD_SIZE, bytes) {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/ecdsa: point is not on curve"))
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
            return Err(Error.new(ErrorKind.InvalidEncoding, "crypto/ecdsa: expected PUBLIC KEY PEM"))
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

    /// Verifies `signature` over `message` using the curve's paired hash.
    public func verify(&self, message: &[uint8], signature: &Signature<C>) -> Result<()> {
        let digest = C.hashMessage(message)
        self.verifyDigest(&digest, signature)
    }

    /// Verifies `signature` over a precomputed `digest`.
    public func verifyDigest<H: HashFunction>(&self, digest: &Digest<H>, signature: &Signature<C>) -> Result<()> {
        if nistEcdsaVerify(
            C.FIELD_SIZE,
            self.bytes.asSlice(),
            digest.asBytes(),
            signature.r.asSlice(),
            signature.s.asSlice(),
        ) {
            Ok(())
        } else {
            Err(Error.verificationFailed())
        }
    }
}

implement<C: Curve> Verifier for PublicKey<C> {
    func algorithm(&self) -> SignatureAlgorithm {
        C.SIGNATURE_ALGORITHM
    }

    func verify(&self, message: &[uint8], signature: &[uint8]) -> Result<()> {
        let sig = match Signature<C>.fromDer(signature) {
            Ok(s) => s
            Err(_) => return Err(Error.verificationFailed())
        }
        PublicKey.verify(self, message, &sig)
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
        f.writeStr(format("ecdsa.PublicKey<{}>({})", C.NAME, hex.encode(self.bytes.asSlice())).asStr())
    }
}

// ============================================================================
// ASN.1 DER and fixed-width signature encodings
// ============================================================================

func encodeDerInteger(out: &mut Vec<uint8>, bigEndian: &[uint8]) {
    var start: uint = 0
    while start + 1 < bigEndian.len() && bigEndian[start] == 0 {
        start += 1
    }
    let slice = &bigEndian[start..bigEndian.len()]
    let needZero = (slice[0] & 0x80) != 0
    let len = slice.len() + if needZero { 1 } else { 0 }
    out.push(0x02)
    // ECDSA integers for P-256/P-384/P-521 are at most 67 bytes (< 128).
    out.push(len as uint8)
    if needZero {
        out.push(0x00)
    }
    out.extendFromSlice(slice)
}

func decodeDerLen(data: &[uint8], pos: uint) -> Option<(uint, uint)> {
    if pos >= data.len() {
        return None
    }
    let first = data[pos]
    if (first & 0x80) == 0 {
        return Some((first as uint, pos + 1))
    }
    let numBytes = (first & 0x7f) as uint
    if numBytes == 0 || numBytes > 2 || pos + 1 + numBytes > data.len() {
        return None
    }
    var val: uint = 0
    var i: uint = 0
    while i < numBytes {
        val = (val << 8) | (data[pos + 1 + i] as uint)
        i += 1
    }
    // Reject non-minimal DER lengths.
    if val < 128 || (numBytes == 2 && val < 256) {
        return None
    }
    Some((val, pos + 1 + numBytes))
}

func decodeDerPositiveInt(data: &[uint8], pos: uint, fieldSize: uint) -> Option<(Vec<uint8>, uint)> {
    if pos >= data.len() || data[pos] != 0x02 {
        return None
    }
    let (len, start) = match decodeDerLen(data, pos + 1) {
        Some(v) => v
        None => return None
    }
    if len == 0 || start + len > data.len() {
        return None
    }
    let raw = &data[start..start + len]
    // Must be positive (high bit 0).
    if (raw[0] & 0x80) != 0 {
        return None
    }
    // Reject superfluous leading zero bytes (DER minimal encoding).
    if raw.len() > 1 && raw[0] == 0 && (raw[1] & 0x80) == 0 {
        return None
    }
    let trimmed = if raw[0] == 0 && raw.len() > 1 { &raw[1..raw.len()] } else { raw }
    if trimmed.len() > fieldSize {
        return None
    }
    var out: Vec<uint8> = vec[0; fieldSize]
    copyInto(&mut out[fieldSize - trimmed.len()..fieldSize], trimmed)
    Some((out, start + len))
}

implement<C: Curve> Signature<C> {
    /// Parses a fixed-width `r || s` signature (`2 * C.FIELD_SIZE` bytes),
    /// as used in JOSE/JWS.
    public func fromFixed(bytes: &[uint8]) -> Result<Signature<C>> {
        if bytes.len() != 2 * C.FIELD_SIZE {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/ecdsa: invalid fixed signature length"))
        }
        let r = sliceToVec(&bytes[0..C.FIELD_SIZE])
        let s = sliceToVec(&bytes[C.FIELD_SIZE..2 * C.FIELD_SIZE])
        Ok(Signature { r, s, curve: PhantomData })
    }

    /// Encodes as fixed-width `r || s` (`2 * C.FIELD_SIZE` bytes).
    public func toFixed(&self) -> Vec<uint8> {
        var out = Vec.withCapacity(2 * C.FIELD_SIZE)
        out.extendFromSlice(self.r.asSlice())
        out.extendFromSlice(self.s.asSlice())
        out
    }

    /// Parses a strict ASN.1 DER `Ecdsa-Sig-Value` (`SEQUENCE { INTEGER r, INTEGER s }`).
    public func fromDer(der: &[uint8]) -> Result<Signature<C>> {
        if der.len() < 6 || der[0] != 0x30 {
            return Err(Error.new(ErrorKind.InvalidEncoding, "crypto/ecdsa: invalid DER signature"))
        }
        let (seqLen, bodyStart) = match decodeDerLen(der, 1) {
            Some(v) => v
            None => return Err(Error.new(ErrorKind.InvalidEncoding, "crypto/ecdsa: invalid DER length"))
        }
        if bodyStart + seqLen != der.len() {
            return Err(Error.new(ErrorKind.InvalidEncoding, "crypto/ecdsa: trailing bytes in DER signature"))
        }
        let (r, pos1) = match decodeDerPositiveInt(der, bodyStart, C.FIELD_SIZE) {
            Some(v) => v
            None => return Err(Error.new(ErrorKind.InvalidEncoding, "crypto/ecdsa: invalid DER r integer"))
        }
        let (s, pos2) = match decodeDerPositiveInt(der, pos1, C.FIELD_SIZE) {
            Some(v) => v
            None => return Err(Error.new(ErrorKind.InvalidEncoding, "crypto/ecdsa: invalid DER s integer"))
        }
        if pos2 != der.len() {
            return Err(Error.new(ErrorKind.InvalidEncoding, "crypto/ecdsa: trailing bytes in DER sequence"))
        }
        Ok(Signature { r, s, curve: PhantomData })
    }

    /// Encodes as canonical ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`.
    public func toDer(&self) -> Vec<uint8> {
        var body: Vec<uint8> = Vec.withCapacity(2 * C.FIELD_SIZE + 8)
        encodeDerInteger(&mut body, self.r.asSlice())
        encodeDerInteger(&mut body, self.s.asSlice())
        var out: Vec<uint8> = Vec.withCapacity(body.len() + 3)
        out.push(0x30)
        if body.len() < 128 {
            out.push(body.len() as uint8)
        } else {
            out.push(0x81)
            out.push(body.len() as uint8)
        }
        out.extendFromSlice(body.asSlice())
        out
    }
}

implement<C: Curve> Clone for Signature<C> {
    func clone(&self) -> Signature<C> {
        Signature {
            r: sliceToVec(self.r.asSlice()),
            s: sliceToVec(self.s.asSlice()),
            curve: PhantomData,
        }
    }
}

implement<C: Curve> PartialEq for Signature<C> {
    func eq(&self, other: &Signature<C>) -> bool {
        self.r == other.r && self.s == other.s
    }
}

implement<C: Curve> Eq for Signature<C> {}

implement<C: Curve> Debug for Signature<C> {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("ecdsa.Signature<{}>(r={}, s={})",
            C.NAME, hex.encode(self.r.asSlice()), hex.encode(self.s.asSlice())).asStr())
    }
}
