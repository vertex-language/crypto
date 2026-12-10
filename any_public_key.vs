// `AnyPublicKey`: a public key read from SubjectPublicKeyInfo DER without
// knowing its type up front, as certificates carry them. Checks signatures
// for any scheme that fits the key, for `crypto/x509` and `tls`.

package crypto

import { Debug, Formatter, Result as FmtResult } from "fmt"

/// A public key parsed from SubjectPublicKeyInfo DER: Ed25519, ECDSA over
/// P-256, P-384 or P-521, or RSA (at least 2048 bits).
///
/// One key can check several schemes: an RSA key checks PKCS #1 v1.5 and
/// PSS signatures with any of their hashes. `verify` takes the scheme, and
/// rejects one that doesn't fit the key with `VerificationFailed`, the same
/// error as a bad signature.
@derive(Clone)
public struct AnyPublicKey {
    kind: AnyPublicKind
}

@derive(Clone)
enum AnyPublicKind {
    Ed25519 { bytes: [uint8; 32] }
    Ecdsa { fieldSize: uint; point: Vec<uint8> }
    Rsa { core: RsaPublicCore }
}

implement AnyPublicKey {
    /// Parses SubjectPublicKeyInfo DER (`PUBLIC KEY` PEM's contents, or a
    /// certificate's key). X25519 keys aren't signing keys and are
    /// `Unsupported`.
    public func fromSpkiDer(der: &[uint8]) -> Result<AnyPublicKey> {
        var top = DerReader.new(der)
        var spki = top.readSequence()?
        top.expectEnd()?
        var alg = spki.readSequence()?
        let oid = alg.readOid()?
        if constantTimeEquals(oid, &OID_ED25519) {
            let raw = decodeSpkiSimple(der, &OID_ED25519, 32)?
            var bytes: [uint8; 32] = [0; 32]
            copyInto(&mut bytes, raw.asSlice())
            return Ok(AnyPublicKey { kind: AnyPublicKind.Ed25519 { bytes } })
        }
        if constantTimeEquals(oid, &OID_EC_PUBLIC_KEY) {
            let curve = alg.readOid()?
            let fieldSize = match fieldSizeForCurveOid(curve) {
                Some(n) => n
                None => return Err(Error.new(ErrorKind.Unsupported, "crypto: unsupported EC curve"))
            }
            let point = decodeEcSpki(der, fieldSize)?
            return Ok(AnyPublicKey { kind: AnyPublicKind.Ecdsa { fieldSize, point } })
        }
        if constantTimeEquals(oid, &OID_RSA_ENCRYPTION) {
            let core = RsaPublicCore.fromSpkiDer(der)?
            return Ok(AnyPublicKey { kind: AnyPublicKind.Rsa { core } })
        }
        Err(Error.new(ErrorKind.Unsupported, "crypto: unsupported public key algorithm"))
    }

    /// Parses PEM `PUBLIC KEY`.
    public func fromPem(pem: &string) -> Result<AnyPublicKey> {
        let (label, der) = pemDecode(pem)?
        if label.asStr() != "PUBLIC KEY" {
            return Err(Error.new(ErrorKind.InvalidEncoding, "crypto: expected PUBLIC KEY PEM"))
        }
        AnyPublicKey.fromSpkiDer(der.asSlice())
    }

    /// Encodes the key as SubjectPublicKeyInfo DER.
    public func toSpkiDer(&self) -> Vec<uint8> {
        match &self.kind {
            AnyPublicKind.Ed25519 { bytes } => encodeSpkiSimple(&OID_ED25519, bytes)
            AnyPublicKind.Ecdsa { fieldSize, point } => nistSpkiDer(*fieldSize, point.asSlice())
            AnyPublicKind.Rsa { core } => core.toSpkiDer()
        }
    }

    /// Whether `algorithm` is a scheme this key can check.
    public func supports(&self, algorithm: SignatureAlgorithm) -> bool {
        match &self.kind {
            AnyPublicKind.Ed25519 { .. } => algorithm == SignatureAlgorithm.Ed25519
            AnyPublicKind.Ecdsa { fieldSize, .. } => match algorithm {
                SignatureAlgorithm.EcdsaP256Sha256 => *fieldSize == 32
                SignatureAlgorithm.EcdsaP384Sha384 => *fieldSize == 48
                SignatureAlgorithm.EcdsaP521Sha512 => *fieldSize == 66
                _ => false
            }
            AnyPublicKind.Rsa { .. } => match algorithm {
                SignatureAlgorithm.RsaPkcs1Sha256
                | SignatureAlgorithm.RsaPkcs1Sha384
                | SignatureAlgorithm.RsaPkcs1Sha512
                | SignatureAlgorithm.RsaPssSha256
                | SignatureAlgorithm.RsaPssSha384
                | SignatureAlgorithm.RsaPssSha512 => true
                _ => false
            }
        }
    }

    /// The RSA modulus size in bits, or `None` for other keys.
    public func rsaBits(&self) -> Option<uint> {
        match &self.kind {
            AnyPublicKind.Rsa { core } => Some(core.bitLen())
            _ => None
        }
    }

    /// Checks `signature` over `message` with `algorithm`. ECDSA signatures
    /// are DER, as in TLS and X.509. Any failure, including a scheme that
    /// doesn't fit the key, is `VerificationFailed`.
    public func verify(&self, algorithm: SignatureAlgorithm, message: &[uint8], signature: &[uint8]) -> Result<()> {
        if !self.supports(algorithm) {
            return Err(Error.verificationFailed())
        }
        match &self.kind {
            AnyPublicKind.Ed25519 { bytes } => {
                if signature.len() != 64 {
                    return Err(Error.verificationFailed())
                }
                var sig: [uint8; 64] = [0; 64]
                copyInto(&mut sig, signature)
                if ed25519VerifyRaw(bytes, message, &sig) { Ok(()) } else { Err(Error.verificationFailed()) }
            }
            AnyPublicKind.Ecdsa { fieldSize, point } => {
                let (r, s) = match decodeEcdsaDer(signature, *fieldSize) {
                    Some(rs) => rs
                    None => return Err(Error.verificationFailed())
                }
                let ok = match algorithm {
                    SignatureAlgorithm.EcdsaP256Sha256 => {
                        let d = Sha256.hash(message)
                        nistEcdsaVerify(32, point.asSlice(), d.asBytes(), r.asSlice(), s.asSlice())
                    }
                    SignatureAlgorithm.EcdsaP384Sha384 => {
                        let d = Sha384.hash(message)
                        nistEcdsaVerify(48, point.asSlice(), d.asBytes(), r.asSlice(), s.asSlice())
                    }
                    _ => {
                        let d = Sha512.hash(message)
                        nistEcdsaVerify(66, point.asSlice(), d.asBytes(), r.asSlice(), s.asSlice())
                    }
                }
                if ok { Ok(()) } else { Err(Error.verificationFailed()) }
            }
            AnyPublicKind.Rsa { core } => {
                let res = match algorithm {
                    SignatureAlgorithm.RsaPkcs1Sha256 => core.verifyPkcs1v15<Sha256>(message, signature)
                    SignatureAlgorithm.RsaPkcs1Sha384 => core.verifyPkcs1v15<Sha384>(message, signature)
                    SignatureAlgorithm.RsaPkcs1Sha512 => core.verifyPkcs1v15<Sha512>(message, signature)
                    SignatureAlgorithm.RsaPssSha256 => core.verifyPss<Sha256>(message, signature)
                    SignatureAlgorithm.RsaPssSha384 => core.verifyPss<Sha384>(message, signature)
                    _ => core.verifyPss<Sha512>(message, signature)
                }
                match res {
                    Ok(()) => Ok(())
                    Err(_) => Err(Error.verificationFailed())
                }
            }
        }
    }
}

implement AnyPublicKey {
    /// For `crypto/x509`: checks a DER ECDSA signature over a digest made
    /// with any hash. X.509 allows hashes TLS 1.3 doesn't tie to the curve
    /// (a P-384 CA signing with SHA-256). `false` for non-ECDSA keys.
    internal func verifyEcdsaDigest(&self, digest: &[uint8], signature: &[uint8]) -> bool {
        match &self.kind {
            AnyPublicKind.Ecdsa { fieldSize, point } => match decodeEcdsaDer(signature, *fieldSize) {
                Some((r, s)) => nistEcdsaVerify(*fieldSize, point.asSlice(), digest, r.asSlice(), s.asSlice())
                None => false
            }
            _ => false
        }
    }

    /// Whether this is an ECDSA key.
    internal func isEcdsa(&self) -> bool {
        match &self.kind {
            AnyPublicKind.Ecdsa { .. } => true
            _ => false
        }
    }
}

/// `SEQUENCE { INTEGER r, INTEGER s }`, each left-padded to `fieldSize`.
func decodeEcdsaDer(der: &[uint8], fieldSize: uint) -> Option<(Vec<uint8>, Vec<uint8>)> {
    var top = DerReader.new(der)
    var seq = match top.readSequence() {
        Ok(s) => s
        Err(_) => return None
    }
    if top.expectEnd().isErr() {
        return None
    }
    let r = match seq.readNonNegativeInt() {
        Ok(v) => v
        Err(_) => return None
    }
    let s = match seq.readNonNegativeInt() {
        Ok(v) => v
        Err(_) => return None
    }
    if seq.expectEnd().isErr() || r.len() > fieldSize || s.len() > fieldSize {
        return None
    }
    Some((leftPad(r, fieldSize), leftPad(s, fieldSize)))
}

func leftPad(bytes: &[uint8], width: uint) -> Vec<uint8> {
    var out: Vec<uint8> = Vec.withCapacity(width)
    var i = bytes.len()
    while i < width {
        out.push(0)
        i += 1
    }
    out.extendFromSlice(bytes)
    out
}

implement Debug for AnyPublicKey {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        match &self.kind {
            AnyPublicKind.Ed25519 { .. } => f.writeStr("AnyPublicKey(Ed25519)")
            AnyPublicKind.Ecdsa { fieldSize, .. } => {
                let curve = if *fieldSize == 32 { "P-256" } else if *fieldSize == 48 { "P-384" } else { "P-521" }
                f.writeStr(format("AnyPublicKey(ECDSA {curve})").asStr())
            }
            AnyPublicKind.Rsa { core } => f.writeStr(format("AnyPublicKey(RSA {} bits)", core.bitLen()).asStr())
        }
    }
}
