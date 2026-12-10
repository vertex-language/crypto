// RSA signatures and encryption (`crypto/rsa`): RSASSA-PSS, RSASSA-PKCS1-v1_5,
// and RSAES-OAEP (RFC 8017).
//
// Keys smaller than 2048 bits are rejected on parse and generation. Padding
// is always explicit via `Pss<H>`, `Pkcs1v15<H>` or `Oaep<H>`.

package rsa

import { Debug, Formatter, Result as FmtResult } from "fmt"
import { PhantomData } from "marker"
import {
    Error, ErrorKind, HashFunction, Result, RsaHash, RsaPrivateCore,
    RsaPublicCore, SecretString, SecretVec, SignatureAlgorithm, Signer,
    Verifier, pemDecode, pemEncode, zeroize,
} from "crypto"

/// RSASSA-PSS padding parameterized by hash `H` (salt length = `H.OUTPUT_LENGTH`).
public struct Pss<H: RsaHash> {
    _h: PhantomData<H>
}

implement<H: RsaHash> Pss<H> {
    public func new() -> Pss<H> { Pss { _h: PhantomData } }
}

implement<H: RsaHash> Clone for Pss<H> {
    func clone(&self) -> Pss<H> { Pss { _h: PhantomData } }
}

implement<H: RsaHash> Copy for Pss<H> {}

implement<H: RsaHash> Debug for Pss<H> {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("rsa.Pss({})", H.PSS_ALGORITHM).asStr())
    }
}

/// RSASSA-PKCS1-v1_5 padding parameterized by hash `H`.
public struct Pkcs1v15<H: RsaHash> {
    _h: PhantomData<H>
}

implement<H: RsaHash> Pkcs1v15<H> {
    public func new() -> Pkcs1v15<H> { Pkcs1v15 { _h: PhantomData } }
}

implement<H: RsaHash> Clone for Pkcs1v15<H> {
    func clone(&self) -> Pkcs1v15<H> { Pkcs1v15 { _h: PhantomData } }
}

implement<H: RsaHash> Copy for Pkcs1v15<H> {}

implement<H: RsaHash> Debug for Pkcs1v15<H> {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("rsa.Pkcs1v15({})", H.PKCS1_ALGORITHM).asStr())
    }
}

/// RSAES-OAEP encryption padding parameterized by hash `H`.
public struct Oaep<H: HashFunction> {
    _h: PhantomData<H>
}

implement<H: HashFunction> Oaep<H> {
    public func new() -> Oaep<H> { Oaep { _h: PhantomData } }
}

implement<H: HashFunction> Clone for Oaep<H> {
    func clone(&self) -> Oaep<H> { Oaep { _h: PhantomData } }
}

implement<H: HashFunction> Copy for Oaep<H> {}

implement<H: HashFunction> Debug for Oaep<H> {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr("rsa.Oaep")
    }
}

/// A signature padding scheme accepted by `rsa.PublicKey.verify` and
/// `rsa.PrivateKey.sign`.
public trait SignaturePadding: Copy + Send + Sync {
    func algorithm(&self) -> SignatureAlgorithm
    func verifyWith(&self, pubKey: &PublicKey, message: &[uint8], signature: &[uint8]) -> Result<()>
    func signWith(&self, privKey: &PrivateKey, message: &[uint8]) -> Result<Vec<uint8>>
}

implement<H: RsaHash + Send + Sync> SignaturePadding for Pss<H> {
    func algorithm(&self) -> SignatureAlgorithm { H.PSS_ALGORITHM }
    func verifyWith(&self, pubKey: &PublicKey, message: &[uint8], signature: &[uint8]) -> Result<()> {
        pubKey.core.verifyPss<H>(message, signature)
    }
    func signWith(&self, privKey: &PrivateKey, message: &[uint8]) -> Result<Vec<uint8>> {
        privKey.core.signPss<H>(message)
    }
}

implement<H: RsaHash + Send + Sync> SignaturePadding for Pkcs1v15<H> {
    func algorithm(&self) -> SignatureAlgorithm { H.PKCS1_ALGORITHM }
    func verifyWith(&self, pubKey: &PublicKey, message: &[uint8], signature: &[uint8]) -> Result<()> {
        pubKey.core.verifyPkcs1v15<H>(message, signature)
    }
    func signWith(&self, privKey: &PrivateKey, message: &[uint8]) -> Result<Vec<uint8>> {
        privKey.core.signPkcs1v15<H>(message)
    }
}

/// An RSA private key (at least 2048 bits; zeroed on drop).
public struct PrivateKey {
    core: RsaPrivateCore
}

/// An RSA public key (at least 2048 bits).
@derive(Clone)
public struct PublicKey {
    core: RsaPublicCore
}

/// An RSA public key paired with a fixed signature padding scheme,
/// implementing `crypto.Verifier`.
public struct RsaVerifier<S: SignaturePadding> {
    key: PublicKey
    scheme: S
}

/// An RSA private key paired with a fixed signature padding scheme,
/// implementing `crypto.Signer`.
public struct RsaSigner<S: SignaturePadding> {
    key: PrivateKey
    scheme: S
}

implement PublicKey {
    /// Parses a SubjectPublicKeyInfo DER RSA public key. Rejects keys under
    /// 2048 bits or invalid exponents.
    public func fromDer(der: &[uint8]) -> Result<PublicKey> {
        Ok(PublicKey { core: RsaPublicCore.fromSpkiDer(der)? })
    }

    /// Parses a PEM `PUBLIC KEY`.
    public func fromPem(pem: &string) -> Result<PublicKey> {
        let (label, der) = pemDecode(pem)?
        if label.asStr() != "PUBLIC KEY" {
            return Err(Error.new(ErrorKind.InvalidEncoding, "crypto/rsa: expected PUBLIC KEY PEM"))
        }
        PublicKey.fromDer(der.asSlice())
    }

    /// Encodes as SubjectPublicKeyInfo DER.
    public func toDer(&self) -> Vec<uint8> {
        self.core.toSpkiDer()
    }

    /// Encodes as PEM `PUBLIC KEY`.
    public func toPem(&self) -> string {
        let der = self.toDer()
        pemEncode("PUBLIC KEY", der.asSlice())
    }

    /// Modulus size in bits (e.g. 2048, 3072, 4096).
    public func bitLen(&self) -> uint {
        self.core.bitLen()
    }

    /// Verifies `signature` over `message` using `scheme` (`Pss<H>` or `Pkcs1v15<H>`).
    public func verify<S: SignaturePadding>(&self, message: &[uint8], signature: &[uint8], scheme: S) -> Result<()> {
        scheme.verifyWith(self, message, signature)
    }

    /// Encrypts `plaintext` with RSAES-OAEP (`Oaep<H>`) and optional `label`.
    public func encrypt<H: HashFunction>(&self, plaintext: &[uint8], _scheme: Oaep<H>, label: &[uint8]) -> Result<Vec<uint8>> {
        self.core.encryptOaep<H>(plaintext, label)
    }

    /// Binds `scheme` to a copy of this public key, giving a `crypto.Verifier`.
    public func withPadding<S: SignaturePadding>(&self, scheme: S) -> RsaVerifier<S> {
        RsaVerifier { key: self.clone(), scheme }
    }
}

implement PartialEq for PublicKey {
    func eq(&self, other: &PublicKey) -> bool {
        self.core.e == other.core.e && self.core.nBytes == other.core.nBytes
    }
}

implement Eq for PublicKey {}

implement Debug for PublicKey {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("rsa.PublicKey({} bits)", self.core.bitLen()).asStr())
    }
}

implement<S: SignaturePadding> Verifier for RsaVerifier<S> {
    func algorithm(&self) -> SignatureAlgorithm { self.scheme.algorithm() }
    func verify(&self, message: &[uint8], signature: &[uint8]) -> Result<()> {
        self.scheme.verifyWith(&self.key, message, signature)
    }
}

implement PrivateKey {
    /// Generates a new RSA private key of `bits` bits (e = 65537). Rejects `< 2048`.
    public func generate(bits: uint) -> Result<PrivateKey> {
        Ok(PrivateKey { core: RsaPrivateCore.generate(bits)? })
    }

    /// Parses PKCS #8 or legacy PKCS #1 DER. Rejects keys under 2048 bits.
    public func fromDer(der: &[uint8]) -> Result<PrivateKey> {
        Ok(PrivateKey { core: RsaPrivateCore.fromDer(der)? })
    }

    /// Parses PKCS #8 (`PRIVATE KEY`) or legacy PKCS #1 (`RSA PRIVATE KEY`) PEM.
    public func fromPem(pem: &string) -> Result<PrivateKey> {
        let (label, var der) = pemDecode(pem)?
        let res = if label.asStr() == "PRIVATE KEY" {
            PrivateKey.fromDer(der.asSlice())
        } else if label.asStr() == "RSA PRIVATE KEY" {
            Ok(PrivateKey { core: RsaPrivateCore.fromPkcs1Der(der.asSlice())? })
        } else {
            Err(Error.new(ErrorKind.InvalidEncoding, "crypto/rsa: expected PRIVATE KEY or RSA PRIVATE KEY PEM"))
        }
        zeroize(der.asMutSlice())
        res
    }

    /// Exports as PKCS #8 DER inside a zeroizing `SecretVec`.
    public func toDer(&self) -> SecretVec {
        SecretVec.new(self.core.toPkcs8Der())
    }

    /// Exports as PKCS #8 `PRIVATE KEY` PEM inside a zeroizing `SecretString`.
    public func toPem(&self) -> SecretString {
        var der = self.core.toPkcs8Der()
        let pem = pemEncode("PRIVATE KEY", der.asSlice())
        zeroize(der.asMutSlice())
        SecretString.new(pem)
    }

    /// The corresponding public key.
    public func publicKey(&self) -> PublicKey {
        PublicKey { core: self.core.pubKey.clone() }
    }

    /// Modulus size in bits.
    public func bitLen(&self) -> uint {
        self.core.pubKey.bitLen()
    }

    /// Signs `message` using `scheme` (`Pss<H>` or `Pkcs1v15<H>`).
    public func sign<S: SignaturePadding>(&self, message: &[uint8], scheme: S) -> Result<Vec<uint8>> {
        scheme.signWith(self, message)
    }

    /// Decrypts an RSAES-OAEP ciphertext with optional `label`.
    public func decrypt<H: HashFunction>(&self, ciphertext: &[uint8], _scheme: Oaep<H>, label: &[uint8]) -> Result<Vec<uint8>> {
        self.core.decryptOaep<H>(ciphertext, label)
    }

    /// Binds `scheme` to this private key, giving a `crypto.Signer`.
    public func withPadding<S: SignaturePadding>(self, scheme: S) -> RsaSigner<S> {
        RsaSigner { key: self, scheme }
    }
}

implement Debug for PrivateKey {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("rsa.PrivateKey({} bits)", self.core.pubKey.bitLen()).asStr())
    }
}

implement<S: SignaturePadding> Signer for RsaSigner<S> {
    func algorithm(&self) -> SignatureAlgorithm { self.scheme.algorithm() }
    func publicKeyDer(&self) -> Vec<uint8> { self.key.publicKey().toDer() }
    func sign(&self, message: &[uint8]) -> Result<Vec<uint8>> {
        self.scheme.signWith(&self.key, message)
    }
}
