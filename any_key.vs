// `AnyPrivateKey`: loads any supported signing private key (Ed25519, ECDSA
// P-256/P-384/P-521, or RSA) from PEM or DER without knowing the algorithm
// up front, for `tls`'s `ServerConfig.fromPemFiles`. Implements `Signer`.

package crypto

import { Debug, Formatter, Result as FmtResult } from "fmt"
import random from "random"

/// A private signing key parsed without knowing the algorithm ahead of time.
///
/// Reads PKCS #8 (`PRIVATE KEY`) as well as legacy `EC PRIVATE KEY` and
/// `RSA PRIVATE KEY` PEM/DER formats. Implements `Signer`; RSA keys default
/// to `RsaPssSha256` (TLS 1.3's standard choice) and can be switched with
/// `withAlgorithm`. Zeroed on drop.
public struct AnyPrivateKey {
    kind: AnyKeyKind
}

enum AnyKeyKind {
    Ed25519 {
        seed: [uint8; 32]
        scalar: EdScalar
        prefix: [uint8; 32]
        pubBytes: [uint8; 32]
    }
    Ecdsa {
        fieldSize: uint
        scalar: Vec<uint8>
        pubUncompressed: Vec<uint8>
    }
    Rsa {
        core: RsaPrivateCore
        algorithm: SignatureAlgorithm
    }
}

implement AnyPrivateKey {
    /// Parses a signing private key from PEM (`PRIVATE KEY`, `EC PRIVATE KEY`,
    /// or `RSA PRIVATE KEY`).
    public func fromPem(pem: &string) -> Result<AnyPrivateKey> {
        let (label, var der) = pemDecode(pem)?
        let res = if label.asStr() == "PRIVATE KEY" {
            AnyPrivateKey.fromDer(der.asSlice())
        } else if label.asStr() == "RSA PRIVATE KEY" {
            let core = RsaPrivateCore.fromPkcs1Der(der.asSlice())?
            Ok(AnyPrivateKey {
                kind: AnyKeyKind.Rsa { core, algorithm: SignatureAlgorithm.RsaPssSha256 }
            })
        } else if label.asStr() == "EC PRIVATE KEY" {
            let (fs, scalar) = decodeEcPrivateDer(der.asSlice(), None)?
            let pubUncompressed = nistPublicKey(fs, scalar.asSlice())
            Ok(AnyPrivateKey {
                kind: AnyKeyKind.Ecdsa { fieldSize: fs, scalar, pubUncompressed }
            })
        } else {
            Err(Error.new(ErrorKind.Unsupported, "crypto: unsupported PEM private key label"))
        }
        zeroize(der.asMutSlice())
        res
    }

    /// Parses a signing private key from PKCS #8, legacy PKCS #1 RSA, or
    /// legacy SEC 1 EC DER.
    public func fromDer(der: &[uint8]) -> Result<AnyPrivateKey> {
        var top = DerReader.new(der)
        var seq = top.readSequence()?
        top.expectEnd()?
        let version = seq.readSmallUint()?

        if version == 1 {
            // SEC 1 ECPrivateKey
            let (fs, scalar) = decodeEcPrivateDer(der, None)?
            let pubUncompressed = nistPublicKey(fs, scalar.asSlice())
            return Ok(AnyPrivateKey {
                kind: AnyKeyKind.Ecdsa { fieldSize: fs, scalar, pubUncompressed }
            })
        }
        if version != 0 {
            return Err(Error.new(ErrorKind.InvalidEncoding, "crypto: unsupported private key DER version"))
        }
        match seq.peekTag() {
            Some(0x02) => {
                // Legacy PKCS #1 RSAPrivateKey
                let core = RsaPrivateCore.fromPkcs1Der(der)?
                Ok(AnyPrivateKey {
                    kind: AnyKeyKind.Rsa { core, algorithm: SignatureAlgorithm.RsaPssSha256 }
                })
            }
            Some(0x30) => {
                // PKCS #8 PrivateKeyInfo — dispatch on AlgorithmIdentifier OID.
                var alg = seq.readSequence()?
                let oid = alg.readOid()?
                if constantTimeEquals(oid, &OID_ED25519) {
                    let seedVec = decodePkcs8Simple(der, &OID_ED25519, 32)?
                    var seed: [uint8; 32] = [0; 32]
                    copyInto(&mut seed, seedVec.asSlice())
                    let (scalar, prefix, pubBytes) = ed25519ExpandSeed(&seed)
                    Ok(AnyPrivateKey {
                        kind: AnyKeyKind.Ed25519 { seed, scalar, prefix, pubBytes }
                    })
                } else if constantTimeEquals(oid, &OID_EC_PUBLIC_KEY) {
                    let (fs, scalar) = decodeEcPrivateDer(der, None)?
                    let pubUncompressed = nistPublicKey(fs, scalar.asSlice())
                    Ok(AnyPrivateKey {
                        kind: AnyKeyKind.Ecdsa { fieldSize: fs, scalar, pubUncompressed }
                    })
                } else if constantTimeEquals(oid, &OID_RSA_ENCRYPTION) {
                    let core = RsaPrivateCore.fromDer(der)?
                    Ok(AnyPrivateKey {
                        kind: AnyKeyKind.Rsa { core, algorithm: SignatureAlgorithm.RsaPssSha256 }
                    })
                } else {
                    Err(Error.new(ErrorKind.Unsupported, "crypto: unsupported PKCS#8 algorithm OID"))
                }
            }
            _ => Err(derErr())
        }
    }

    /// Selects a specific RSA signature scheme (e.g. `RsaPssSha384` or
    /// `RsaPkcs1Sha256`). Fails with `Unsupported` if incompatible with this key.
    public func withAlgorithm(var self, alg: SignatureAlgorithm) -> Result<AnyPrivateKey> {
        match &mut self.kind {
            AnyKeyKind.Rsa { algorithm, .. } => {
                match alg {
                    SignatureAlgorithm.RsaPssSha256
                    | SignatureAlgorithm.RsaPssSha384
                    | SignatureAlgorithm.RsaPssSha512
                    | SignatureAlgorithm.RsaPkcs1Sha256
                    | SignatureAlgorithm.RsaPkcs1Sha384
                    | SignatureAlgorithm.RsaPkcs1Sha512 => {
                        *algorithm = alg
                        Ok(self)
                    }
                    _ => Err(Error.new(ErrorKind.Unsupported, "crypto: algorithm incompatible with RSA key"))
                }
            }
            _ => {
                if self.algorithm() == alg {
                    Ok(self)
                } else {
                    Err(Error.new(ErrorKind.Unsupported, "crypto: algorithm incompatible with key type"))
                }
            }
        }
    }
}

func encodeEcdsaSigDer(r: &[uint8], s: &[uint8]) -> Vec<uint8> {
    var body = derIntPositive(r)
    body.extendFromSlice(derIntPositive(s).asSlice())
    derSequence(body.asSlice())
}

implement Signer for AnyPrivateKey {
    func algorithm(&self) -> SignatureAlgorithm {
        match &self.kind {
            AnyKeyKind.Ed25519 { .. } => SignatureAlgorithm.Ed25519
            AnyKeyKind.Ecdsa { fieldSize, .. } => {
                if *fieldSize == 32 {
                    SignatureAlgorithm.EcdsaP256Sha256
                } else if *fieldSize == 48 {
                    SignatureAlgorithm.EcdsaP384Sha384
                } else {
                    SignatureAlgorithm.EcdsaP521Sha512
                }
            }
            AnyKeyKind.Rsa { algorithm, .. } => *algorithm
        }
    }

    func publicKeyDer(&self) -> Vec<uint8> {
        match &self.kind {
            AnyKeyKind.Ed25519 { pubBytes, .. } => encodeSpkiSimple(&OID_ED25519, pubBytes)
            AnyKeyKind.Ecdsa { fieldSize, pubUncompressed, .. } => {
                nistSpkiDer(*fieldSize, pubUncompressed.asSlice())
            }
            AnyKeyKind.Rsa { core, .. } => core.pubKey.toSpkiDer()
        }
    }

    func sign(&self, message: &[uint8]) -> Result<Vec<uint8>> {
        match &self.kind {
            AnyKeyKind.Ed25519 { scalar, prefix, pubBytes, .. } => {
                let sig = ed25519SignExpanded(scalar, prefix, pubBytes, message)
                Ok(sliceToVec(&sig))
            }
            AnyKeyKind.Ecdsa { fieldSize, scalar, .. } => {
                var extra: [uint8; 32] = [0; 32]
                random.fill(&mut extra)
                let (r, s) = if *fieldSize == 32 {
                    let d = Sha256.hash(message)
                    nistEcdsaSign<Sha256>(32, scalar.asSlice(), d.asBytes(), Some(&extra[0..32]))
                } else if *fieldSize == 48 {
                    let d = Sha384.hash(message)
                    nistEcdsaSign<Sha384>(48, scalar.asSlice(), d.asBytes(), Some(&extra[0..32]))
                } else {
                    let d = Sha512.hash(message)
                    nistEcdsaSign<Sha512>(66, scalar.asSlice(), d.asBytes(), Some(&extra[0..32]))
                }
                zeroize(&mut extra)
                Ok(encodeEcdsaSigDer(r.asSlice(), s.asSlice()))
            }
            AnyKeyKind.Rsa { core, algorithm } => {
                match *algorithm {
                    SignatureAlgorithm.RsaPssSha256 => core.signPss<Sha256>(message)
                    SignatureAlgorithm.RsaPssSha384 => core.signPss<Sha384>(message)
                    SignatureAlgorithm.RsaPssSha512 => core.signPss<Sha512>(message)
                    SignatureAlgorithm.RsaPkcs1Sha256 => core.signPkcs1v15<Sha256>(message)
                    SignatureAlgorithm.RsaPkcs1Sha384 => core.signPkcs1v15<Sha384>(message)
                    SignatureAlgorithm.RsaPkcs1Sha512 => core.signPkcs1v15<Sha512>(message)
                    _ => Err(Error.new(ErrorKind.Unsupported, "crypto: unsupported RSA algorithm"))
                }
            }
        }
    }
}

implement Debug for AnyPrivateKey {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("AnyPrivateKey({})", self.algorithm()).asStr())
    }
}

implement Drop for AnyPrivateKey {
    func drop(&mut self) {
        match &mut self.kind {
            AnyKeyKind.Ed25519 { seed, scalar, prefix, .. } => {
                zeroize(seed)
                zeroize(prefix)
                zeroizeWords(&mut scalar.limbs)
            }
            AnyKeyKind.Ecdsa { scalar, .. } => {
                zeroize(scalar.asMutSlice())
            }
            AnyKeyKind.Rsa { .. } => {
                // `RsaPrivateCore` zeroes itself on drop.
            }
        }
    }
}
