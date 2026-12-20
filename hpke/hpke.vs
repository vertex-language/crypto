// Hybrid Public Key Encryption — HPKE Base Mode (RFC 9180).
//
// Needed by `tls` for Encrypted Client Hello (ECH). Supports:
// - KEMs: `DhkemX25519Sha256` (0x0020), `DhkemP256Sha256` (0x0010)
// - KDFs: `HkdfSha256` (0x0001), `HkdfSha384` (0x0002), `HkdfSha512` (0x0003)
// - AEADs: `Aes128Gcm` (0x0001), `Aes256Gcm` (0x0002), `ChaCha20Poly1305` (0x0003)

package hpke

import { Debug, Formatter, Error as FmtError } from "fmt"
import {
    Aes128Gcm, Aes256Gcm, ChaCha20Poly1305, Error, ErrorKind, HashFunction, Hkdf, Hmac, P256, Sha256,
    Sha384, Sha512, copyInto, sliceToVec, zeroize,
} from "crypto"
import x25519 from "crypto/x25519"
import ecdh from "crypto/ecdh"

/// HPKE KEM identifier (RFC 9180 §7.1).
@derive(Clone, Copy, PartialEq, Eq, Debug)
public enum KemId {
    DhkemP256Sha256
    DhkemX25519Sha256
}

/// HPKE KDF identifier (RFC 9180 §7.2).
@derive(Clone, Copy, PartialEq, Eq, Debug)
public enum KdfId {
    HkdfSha256
    HkdfSha384
    HkdfSha512
}

/// HPKE AEAD identifier (RFC 9180 §7.3).
@derive(Clone, Copy, PartialEq, Eq, Debug)
public enum AeadId {
    Aes128Gcm
    Aes256Gcm
    ChaCha20Poly1305
}

/// A complete HPKE ciphersuite `(KEM, KDF, AEAD)`.
@derive(Clone, Copy, PartialEq, Eq, Debug)
public struct Suite {
    public kem: KemId
    public kdf: KdfId
    public aead: AeadId
}

implement Suite {
    /// `DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `AES-128-GCM` (common ECH suite).
    public func x25519Aes128Gcm() -> Suite {
        Suite { kem: KemId.DhkemX25519Sha256, kdf: KdfId.HkdfSha256, aead: AeadId.Aes128Gcm }
    }

    /// `DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `ChaCha20Poly1305`.
    public func x25519ChaCha20() -> Suite {
        Suite { kem: KemId.DhkemX25519Sha256, kdf: KdfId.HkdfSha256, aead: AeadId.ChaCha20Poly1305 }
    }

    /// `DHKEM(P-256, HKDF-SHA256)`, `HKDF-SHA256`, `AES-128-GCM`.
    public func p256Aes128Gcm() -> Suite {
        Suite { kem: KemId.DhkemP256Sha256, kdf: KdfId.HkdfSha256, aead: AeadId.Aes128Gcm }
    }
}

func kemCode(id: KemId) -> uint16 {
    match id {
        KemId.DhkemP256Sha256 => 0x0010
        KemId.DhkemX25519Sha256 => 0x0020
    }
}

func kdfCode(id: KdfId) -> uint16 {
    match id {
        KdfId.HkdfSha256 => 0x0001
        KdfId.HkdfSha384 => 0x0002
        KdfId.HkdfSha512 => 0x0003
    }
}

func aeadCode(id: AeadId) -> uint16 {
    match id {
        AeadId.Aes128Gcm => 0x0001
        AeadId.Aes256Gcm => 0x0002
        AeadId.ChaCha20Poly1305 => 0x0003
    }
}

func aeadKeyLen(id: AeadId) -> uint {
    match id {
        AeadId.Aes128Gcm => 16
        AeadId.Aes256Gcm => 32
        AeadId.ChaCha20Poly1305 => 32
    }
}

func pushBe16(v: &mut Vec<uint8>, x: uint16) {
    v.push((x >> 8) as uint8)
    v.push((x & 0xff) as uint8)
}

func labeledExtract<H: HashFunction>(suiteId: &[uint8], salt: &[uint8], label: &[uint8], ikm: &[uint8]) -> Vec<uint8> {
    var labeledIkm = Vec.withCapacity(7 + suiteId.len() + label.len() + ikm.len())
    labeledIkm.extendFromSlice(b"HPKE-v1")
    labeledIkm.extendFromSlice(suiteId)
    labeledIkm.extendFromSlice(label)
    labeledIkm.extendFromSlice(ikm)
    let prk = Hmac<H>.sign(salt, labeledIkm.asSlice())
    zeroize(labeledIkm.asMutSlice())
    sliceToVec(prk.asBytes())
}

func labeledExpand<H: HashFunction>(suiteId: &[uint8], prk: &[uint8], label: &[uint8], info: &[uint8], length: uint) raises Error -> Vec<uint8> {
    var labeledInfo = Vec.withCapacity(2 + 7 + suiteId.len() + label.len() + info.len())
    pushBe16(&mut labeledInfo, length as uint16)
    labeledInfo.extendFromSlice(b"HPKE-v1")
    labeledInfo.extendFromSlice(suiteId)
    labeledInfo.extendFromSlice(label)
    labeledInfo.extendFromSlice(info)
    var out: Vec<uint8> = vec[0; length]
    let hkdf = Hkdf<H>.fromPseudorandomKey(prk)?
    hkdf.expand(labeledInfo.asSlice(), out.asMutSlice())?
    out
}

func kdfLabeledExtract(kdf: KdfId, suiteId: &[uint8], salt: &[uint8], label: &[uint8], ikm: &[uint8]) -> Vec<uint8> {
    match kdf {
        KdfId.HkdfSha256 => labeledExtract<Sha256>(suiteId, salt, label, ikm)
        KdfId.HkdfSha384 => labeledExtract<Sha384>(suiteId, salt, label, ikm)
        KdfId.HkdfSha512 => labeledExtract<Sha512>(suiteId, salt, label, ikm)
    }
}

func kdfLabeledExpand(kdf: KdfId, suiteId: &[uint8], prk: &[uint8], label: &[uint8], info: &[uint8], length: uint) raises Error -> Vec<uint8> {
    match kdf {
        KdfId.HkdfSha256 => labeledExpand<Sha256>(suiteId, prk, label, info, length)?
        KdfId.HkdfSha384 => labeledExpand<Sha384>(suiteId, prk, label, info, length)?
        KdfId.HkdfSha512 => labeledExpand<Sha512>(suiteId, prk, label, info, length)?
    }
}

func kdfNh(kdf: KdfId) -> uint {
    match kdf {
        KdfId.HkdfSha256 => 32
        KdfId.HkdfSha384 => 48
        KdfId.HkdfSha512 => 64
    }
}

func kemExtractAndExpand(kemId: KemId, dh: &[uint8], enc: &[uint8], pkRm: &[uint8]) raises Error -> Vec<uint8> {
    var kemSuiteId = Vec.withCapacity(5)
    kemSuiteId.extendFromSlice(b"KEM")
    pushBe16(&mut kemSuiteId, kemCode(kemId))

    var kemContext = Vec.withCapacity(enc.len() + pkRm.len())
    kemContext.extendFromSlice(enc)
    kemContext.extendFromSlice(pkRm)

    var eaePrk = labeledExtract<Sha256>(kemSuiteId.asSlice(), b"", b"eae_prk", dh)
    let ss = labeledExpand<Sha256>(kemSuiteId.asSlice(), eaePrk.asSlice(), b"shared_secret", kemContext.asSlice(), 32)?
    zeroize(eaePrk.asMutSlice())
    ss
}

struct Context {
    suite: Suite
    key: Vec<uint8>
    baseNonce: [uint8; 12]
    exporterSecret: Vec<uint8>
    seq: uint64
}

implement Drop for Context {
    func drop(&mut self) {
        zeroize(self.key.asMutSlice())
        zeroize(&mut self.baseNonce)
        zeroize(self.exporterSecret.asMutSlice())
    }
}

implement Context {
    func keyScheduleBase(suite: Suite, sharedSecret: &[uint8], info: &[uint8]) raises Error -> Context {
        var suiteId = Vec.withCapacity(10)
        suiteId.extendFromSlice(b"HPKE")
        pushBe16(&mut suiteId, kemCode(suite.kem))
        pushBe16(&mut suiteId, kdfCode(suite.kdf))
        pushBe16(&mut suiteId, aeadCode(suite.aead))

        let pskIdHash = kdfLabeledExtract(suite.kdf, suiteId.asSlice(), b"", b"psk_id_hash", b"")
        let infoHash = kdfLabeledExtract(suite.kdf, suiteId.asSlice(), b"", b"info_hash", info)

        var ksContext = Vec.withCapacity(1 + pskIdHash.len() + infoHash.len())
        ksContext.push(0x00) // mode_base
        ksContext.extendFromSlice(pskIdHash.asSlice())
        ksContext.extendFromSlice(infoHash.asSlice())

        var secret = kdfLabeledExtract(suite.kdf, suiteId.asSlice(), sharedSecret, b"secret", b"")
        let nk = aeadKeyLen(suite.aead)
        let key = kdfLabeledExpand(suite.kdf, suiteId.asSlice(), secret.asSlice(), b"key", ksContext.asSlice(), nk)?
        let nonceVec = kdfLabeledExpand(suite.kdf, suiteId.asSlice(), secret.asSlice(), b"base_nonce", ksContext.asSlice(), 12)?
        var baseNonce: [uint8; 12] = [0; 12]
        copyInto(&mut baseNonce, nonceVec.asSlice())
        let exporterSecret = kdfLabeledExpand(suite.kdf, suiteId.asSlice(), secret.asSlice(), b"exp", ksContext.asSlice(), kdfNh(suite.kdf))?
        zeroize(secret.asMutSlice())

        Context { suite, key, baseNonce, exporterSecret, seq: 0 }
    }

    func computeNonce(&self) -> [uint8; 12] {
        var n = self.baseNonce
        var i: uint = 0
        while i < 8 {
            let shift = ((7 - i) * 8) as uint32
            n[4 + i] ^= ((self.seq >> shift) & 0xff) as uint8
            i += 1
        }
        n
    }

    func seal(&mut self, aad: &[uint8], plaintext: &[uint8]) raises Error -> Vec<uint8> {
        if self.seq == 0xffffffffffffffff {
            raise Error.new(ErrorKind.Unsupported, "crypto/hpke: sequence number overflow")
        }
        let nonce = self.computeNonce()
        let ct = match self.suite.aead {
            AeadId.Aes128Gcm => Aes128Gcm.fromBytes(self.key.asSlice())?.seal(&nonce, plaintext, aad)
            AeadId.Aes256Gcm => Aes256Gcm.fromBytes(self.key.asSlice())?.seal(&nonce, plaintext, aad)
            AeadId.ChaCha20Poly1305 => ChaCha20Poly1305.fromBytes(self.key.asSlice())?.seal(&nonce, plaintext, aad)
        }
        self.seq += 1
        ct
    }

    func open(&mut self, aad: &[uint8], ciphertext: &[uint8]) raises Error -> Vec<uint8> {
        if self.seq == 0xffffffffffffffff {
            raise Error.new(ErrorKind.Unsupported, "crypto/hpke: sequence number overflow")
        }
        let nonce = self.computeNonce()
        let pt = match self.suite.aead {
            AeadId.Aes128Gcm => Aes128Gcm.fromBytes(self.key.asSlice())?.open(&nonce, ciphertext, aad)?
            AeadId.Aes256Gcm => Aes256Gcm.fromBytes(self.key.asSlice())?.open(&nonce, ciphertext, aad)?
            AeadId.ChaCha20Poly1305 => ChaCha20Poly1305.fromBytes(self.key.asSlice())?.open(&nonce, ciphertext, aad)?
        }
        self.seq += 1
        pt
    }

    func export(&self, exporterContext: &[uint8], length: uint) raises Error -> Vec<uint8> {
        var suiteId = Vec.withCapacity(10)
        suiteId.extendFromSlice(b"HPKE")
        pushBe16(&mut suiteId, kemCode(self.suite.kem))
        pushBe16(&mut suiteId, kdfCode(self.suite.kdf))
        pushBe16(&mut suiteId, aeadCode(self.suite.aead))
        kdfLabeledExpand(self.suite.kdf, suiteId.asSlice(), self.exporterSecret.asSlice(), b"sec", exporterContext, length)?
    }
}

/// An HPKE Base-mode sender context (encrypts messages to a recipient).
public struct Sender {
    ctx: Context
    enc: Vec<uint8>
}

/// An HPKE Base-mode recipient context (decrypts messages from a sender).
public struct Recipient {
    ctx: Context
}

implement Sender {
    /// Sets up an HPKE Base sender for `recipientPublicKeyBytes` and returns
    /// `(encapsulatedKey, Sender)`.
    public func new(suite: Suite, recipientPublicKey: &[uint8], info: &[uint8]) raises Error -> (Vec<uint8>, Sender) {
        let (enc, var ss) = match suite.kem {
            KemId.DhkemX25519Sha256 => {
                let pkR = x25519.PublicKey.fromBytes(recipientPublicKey)?
                let skE = x25519.PrivateKey.generate()
                let pkE = skE.publicKey().toBytes()
                let dh = skE.sharedSecret(&pkR)?
                let ss = kemExtractAndExpand(suite.kem, dh.exposeSecret(), &pkE, recipientPublicKey)?
                (sliceToVec(&pkE), ss)
            }
            KemId.DhkemP256Sha256 => {
                let pkR = ecdh.PublicKey<P256>.fromBytes(recipientPublicKey)?
                let skE = ecdh.PrivateKey<P256>.generate()
                let pkE = skE.publicKey().toBytes()
                let dh = skE.sharedSecret(&pkR)?
                let ss = kemExtractAndExpand(suite.kem, dh.exposeSecret(), pkE.asSlice(), recipientPublicKey)?
                (pkE, ss)
            }
        }
        let ctx = Context.keyScheduleBase(suite, ss.asSlice(), info)?
        zeroize(ss.asMutSlice())
        (enc.clone(), Sender { ctx, enc })
    }

    /// Deterministic setup with an explicit ephemeral private key, for RFC 9180
    /// known-answer tests.
    public func newWithEphemeral(suite: Suite, recipientPublicKey: &[uint8], ephemeralPrivateKey: &[uint8], info: &[uint8]) raises Error -> (Vec<uint8>, Sender) {
        let (enc, var ss) = match suite.kem {
            KemId.DhkemX25519Sha256 => {
                let pkR = x25519.PublicKey.fromBytes(recipientPublicKey)?
                let skE = x25519.PrivateKey.fromBytes(ephemeralPrivateKey)?
                let pkE = skE.publicKey().toBytes()
                let dh = skE.sharedSecret(&pkR)?
                let ss = kemExtractAndExpand(suite.kem, dh.exposeSecret(), &pkE, recipientPublicKey)?
                (sliceToVec(&pkE), ss)
            }
            KemId.DhkemP256Sha256 => {
                let pkR = ecdh.PublicKey<P256>.fromBytes(recipientPublicKey)?
                let skE = ecdh.PrivateKey<P256>.fromBytes(ephemeralPrivateKey)?
                let pkE = skE.publicKey().toBytes()
                let dh = skE.sharedSecret(&pkR)?
                let ss = kemExtractAndExpand(suite.kem, dh.exposeSecret(), pkE.asSlice(), recipientPublicKey)?
                (pkE, ss)
            }
        }
        let ctx = Context.keyScheduleBase(suite, ss.asSlice(), info)?
        zeroize(ss.asMutSlice())
        (enc.clone(), Sender { ctx, enc })
    }

    /// The encapsulated ephemeral public key to transmit to the recipient.
    public func encapsulatedKey(&self) -> &[uint8] {
        self.enc.asSlice()
    }

    /// Encrypts `plaintext` with associated data `aad`.
    public func seal(&mut self, aad: &[uint8], plaintext: &[uint8]) raises Error -> Vec<uint8> {
        self.ctx.seal(aad, plaintext)?
    }

    /// Exports a secret of `length` bytes bound to `exporterContext`.
    public func export(&self, exporterContext: &[uint8], length: uint) raises Error -> Vec<uint8> {
        self.ctx.export(exporterContext, length)?
    }
}

implement Debug for Sender {
    func fmt(&self, f: &mut Formatter) raises FmtError { f.writeStr("hpke.Sender(..)")? }
}

implement Recipient {
    /// Sets up an HPKE Base recipient from `recipientPrivateKey` bytes and the
    /// sender's `encapsulatedKey`.
    public func new(suite: Suite, recipientPrivateKey: &[uint8], encapsulatedKey: &[uint8], info: &[uint8]) raises Error -> Recipient {
        var ss = match suite.kem {
            KemId.DhkemX25519Sha256 => {
                let skR = x25519.PrivateKey.fromBytes(recipientPrivateKey)?
                let pkR = skR.publicKey().toBytes()
                let pkE = x25519.PublicKey.fromBytes(encapsulatedKey)?
                let dh = skR.sharedSecret(&pkE)?
                kemExtractAndExpand(suite.kem, dh.exposeSecret(), encapsulatedKey, &pkR)?
            }
            KemId.DhkemP256Sha256 => {
                let skR = ecdh.PrivateKey<P256>.fromBytes(recipientPrivateKey)?
                let pkR = skR.publicKey().toBytes()
                let pkE = ecdh.PublicKey<P256>.fromBytes(encapsulatedKey)?
                let dh = skR.sharedSecret(&pkE)?
                kemExtractAndExpand(suite.kem, dh.exposeSecret(), encapsulatedKey, pkR.asSlice())?
            }
        }
        let ctx = Context.keyScheduleBase(suite, ss.asSlice(), info)?
        zeroize(ss.asMutSlice())
        Recipient { ctx }
    }

    /// Decrypts `ciphertext` with associated data `aad`.
    public func open(&mut self, aad: &[uint8], ciphertext: &[uint8]) raises Error -> Vec<uint8> {
        self.ctx.open(aad, ciphertext)?
    }

    /// Exports a secret of `length` bytes bound to `exporterContext`.
    public func export(&self, exporterContext: &[uint8], length: uint) raises Error -> Vec<uint8> {
        self.ctx.export(exporterContext, length)?
    }
}

implement Debug for Recipient {
    func fmt(&self, f: &mut Formatter) raises FmtError { f.writeStr("hpke.Recipient(..)")? }
}
