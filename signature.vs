// `Signer`, `Verifier` and `SignatureAlgorithm`: signatures without naming
// the algorithm, for `tls` and anything else that takes "a key".

package crypto

import { Debug, Display, Formatter, Error as FmtError } from "fmt"

/// A signature scheme, with its hash where it has one. The names follow
/// TLS 1.3's `SignatureScheme` list.
@derive(Clone, Copy, PartialEq, Eq, Hash, Debug)
public enum SignatureAlgorithm {
    /// Ed25519 (RFC 8032).
    Ed25519
    /// ECDSA over P-256 with SHA-256.
    EcdsaP256Sha256
    /// ECDSA over P-384 with SHA-384.
    EcdsaP384Sha384
    /// ECDSA over P-521 with SHA-512.
    EcdsaP521Sha512
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    RsaPkcs1Sha256
    /// RSASSA-PKCS1-v1_5 with SHA-384.
    RsaPkcs1Sha384
    /// RSASSA-PKCS1-v1_5 with SHA-512.
    RsaPkcs1Sha512
    /// RSASSA-PSS with SHA-256 (salt as long as the hash).
    RsaPssSha256
    /// RSASSA-PSS with SHA-384.
    RsaPssSha384
    /// RSASSA-PSS with SHA-512.
    RsaPssSha512
}

implement SignatureAlgorithm {
    /// The TLS 1.3 `SignatureScheme` code point (RFC 8446 section 4.2.3).
    public func tlsCode(&self) -> uint16 {
        match self {
            SignatureAlgorithm.Ed25519 => 0x0807
            SignatureAlgorithm.EcdsaP256Sha256 => 0x0403
            SignatureAlgorithm.EcdsaP384Sha384 => 0x0503
            SignatureAlgorithm.EcdsaP521Sha512 => 0x0603
            SignatureAlgorithm.RsaPkcs1Sha256 => 0x0401
            SignatureAlgorithm.RsaPkcs1Sha384 => 0x0501
            SignatureAlgorithm.RsaPkcs1Sha512 => 0x0601
            SignatureAlgorithm.RsaPssSha256 => 0x0804
            SignatureAlgorithm.RsaPssSha384 => 0x0805
            SignatureAlgorithm.RsaPssSha512 => 0x0806
        }
    }

    /// The algorithm with TLS 1.3 code point `code`, if there is one.
    public func fromTlsCode(code: uint16) -> Option<SignatureAlgorithm> {
        match code {
            0x0807 => Some(SignatureAlgorithm.Ed25519)
            0x0403 => Some(SignatureAlgorithm.EcdsaP256Sha256)
            0x0503 => Some(SignatureAlgorithm.EcdsaP384Sha384)
            0x0603 => Some(SignatureAlgorithm.EcdsaP521Sha512)
            0x0401 => Some(SignatureAlgorithm.RsaPkcs1Sha256)
            0x0501 => Some(SignatureAlgorithm.RsaPkcs1Sha384)
            0x0601 => Some(SignatureAlgorithm.RsaPkcs1Sha512)
            0x0804 => Some(SignatureAlgorithm.RsaPssSha256)
            0x0805 => Some(SignatureAlgorithm.RsaPssSha384)
            0x0806 => Some(SignatureAlgorithm.RsaPssSha512)
            _ => None
        }
    }
}

implement Display for SignatureAlgorithm {
    func fmt(&self, f: &mut Formatter) raises FmtError {
        f.writeStr(match self {
            SignatureAlgorithm.Ed25519 => "ed25519"
            SignatureAlgorithm.EcdsaP256Sha256 => "ecdsa_secp256r1_sha256"
            SignatureAlgorithm.EcdsaP384Sha384 => "ecdsa_secp384r1_sha384"
            SignatureAlgorithm.EcdsaP521Sha512 => "ecdsa_secp521r1_sha512"
            SignatureAlgorithm.RsaPkcs1Sha256 => "rsa_pkcs1_sha256"
            SignatureAlgorithm.RsaPkcs1Sha384 => "rsa_pkcs1_sha384"
            SignatureAlgorithm.RsaPkcs1Sha512 => "rsa_pkcs1_sha512"
            SignatureAlgorithm.RsaPssSha256 => "rsa_pss_rsae_sha256"
            SignatureAlgorithm.RsaPssSha384 => "rsa_pss_rsae_sha384"
            SignatureAlgorithm.RsaPssSha512 => "rsa_pss_rsae_sha512"
        })?
    }
}

/// Something that signs: an Ed25519, ECDSA or RSA private key, or later a
/// hardware key. `tls` holds a server's key as `Box<dyn Signer>`.
///
/// `sign` raises an error because a hardware key can fail.
public trait Signer: Send + Sync {
    /// The scheme this key signs with.
    func algorithm(&self) -> SignatureAlgorithm
    /// The public key as SubjectPublicKeyInfo DER.
    func publicKeyDer(&self) -> Vec<uint8>
    /// Signs `message` (the scheme hashes it).
    func sign(&self, message: &[uint8]) raises Error -> Vec<uint8>
}

/// Something that checks signatures: a public key with its scheme fixed.
public trait Verifier: Send + Sync {
    /// The scheme this key checks.
    func algorithm(&self) -> SignatureAlgorithm
    /// Checks `signature` over `message`. Any failure is
    /// `VerificationFailed`, with no reason given.
    func verify(&self, message: &[uint8], signature: &[uint8]) raises Error
}
