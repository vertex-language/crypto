// RSA core operations (RFC 8017): constant-time CRT decryption/signing,
// RSASSA-PSS, RSASSA-PKCS1-v1_5, RSAES-OAEP, and PKCS#8/PKCS#1/SPKI codecs.
//
// Module-internal so both `crypto/rsa` and `crypto.AnyPrivateKey` share one
// implementation.

package crypto

import { blackBox } from "hint"
import random from "random"

internal const MIN_RSA_BITS: uint = 2048
internal const MAX_RSA_BITS: uint = 16384
internal const MAX_PUBLIC_EXPONENT: uint64 = 0x7fffffff

/// Hash functions supported by RSA PKCS#1 v1.5, PSS and OAEP.
public trait RsaHash: HashFunction {
    /// ASN.1 DER DigestInfo prefix for RSASSA-PKCS1-v1_5.
    const PKCS1_DIGEST_INFO_PREFIX: [uint8; 19]
    /// Corresponding `SignatureAlgorithm` for RSASSA-PSS.
    const PSS_ALGORITHM: SignatureAlgorithm
    /// Corresponding `SignatureAlgorithm` for RSASSA-PKCS1-v1_5.
    const PKCS1_ALGORITHM: SignatureAlgorithm
}

const PREFIX_SHA256: [uint8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
]
const PREFIX_SHA384: [uint8; 19] = [
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30,
]
const PREFIX_SHA512: [uint8; 19] = [
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40,
]

implement RsaHash for Sha256 {
    const PKCS1_DIGEST_INFO_PREFIX: [uint8; 19] = PREFIX_SHA256
    const PSS_ALGORITHM: SignatureAlgorithm = SignatureAlgorithm.RsaPssSha256
    const PKCS1_ALGORITHM: SignatureAlgorithm = SignatureAlgorithm.RsaPkcs1Sha256
}

implement RsaHash for Sha384 {
    const PKCS1_DIGEST_INFO_PREFIX: [uint8; 19] = PREFIX_SHA384
    const PSS_ALGORITHM: SignatureAlgorithm = SignatureAlgorithm.RsaPssSha384
    const PKCS1_ALGORITHM: SignatureAlgorithm = SignatureAlgorithm.RsaPkcs1Sha384
}

implement RsaHash for Sha512 {
    const PKCS1_DIGEST_INFO_PREFIX: [uint8; 19] = PREFIX_SHA512
    const PSS_ALGORITHM: SignatureAlgorithm = SignatureAlgorithm.RsaPssSha512
    const PKCS1_ALGORITHM: SignatureAlgorithm = SignatureAlgorithm.RsaPkcs1Sha512
}

@derive(Clone)
internal struct RsaPublicCore {
    n: Modulus
    e: uint64
    nBytes: Vec<uint8>
}

internal struct RsaPrivateCore {
    pubKey: RsaPublicCore
    dBytes: Vec<uint8>
    pBytes: Vec<uint8>
    qBytes: Vec<uint8>
    dpBytes: Vec<uint8>
    dqBytes: Vec<uint8>
    qInvBytes: Vec<uint8>
    pMod: Modulus
    qMod: Modulus
}

implement Drop for RsaPrivateCore {
    func drop(&mut self) {
        zeroize(self.dBytes.asMutSlice())
        zeroize(self.pBytes.asMutSlice())
        zeroize(self.qBytes.asMutSlice())
        zeroize(self.dpBytes.asMutSlice())
        zeroize(self.dqBytes.asMutSlice())
        zeroize(self.qInvBytes.asMutSlice())
    }
}

/// RFC 8017 Appendix B.2.1: MGF1 XORed directly into `out`.
func mgf1Xor<H: HashFunction>(seed: &[uint8], out: &mut [uint8]) {
    var counter: uint32 = 0
    var pos: uint = 0
    var cBytes: [uint8; 4] = [0; 4]
    while pos < out.len() {
        storeBe32(&mut cBytes, 0, counter)
        var h = H.new()
        h.update(seed)
        h.update(&cBytes)
        let digest = h.finalize()
        let db = digest.asBytes()
        var i: uint = 0
        while i < db.len() && pos < out.len() {
            out[pos] ^= db[i]
            pos += 1
            i += 1
        }
        counter += 1
    }
}

implement RsaPublicCore {
    internal func fromComponents(nBytes: &[uint8], e: uint64) -> Result<RsaPublicCore> {
        if e < 3 || (e & 1) == 0 || e > MAX_PUBLIC_EXPONENT {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/rsa: invalid public exponent"))
        }
        let n = Modulus.fromBeBytes(nBytes)?
        if n.bitLen < MIN_RSA_BITS {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/rsa: key smaller than 2048 bits"))
        }
        if n.bitLen > MAX_RSA_BITS {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/rsa: key larger than 16384 bits"))
        }
        let canonicalN = n.toBeBytes()
        Ok(RsaPublicCore { n, e, nBytes: canonicalN })
    }

    internal func bitLen(&self) -> uint {
        self.n.bitLen
    }

    internal func byteLen(&self) -> uint {
        self.n.byteLen
    }

    /// Raw RSA public operation: `x^e mod n`.
    internal func encryptRaw(&self, xBytes: &[uint8]) -> Option<Vec<uint8>> {
        if xBytes.len() != self.n.byteLen {
            return None
        }
        let x = match self.n.fromCanonicalBe(xBytes) {
            Some(v) => v
            None => return None
        }
        let y = self.n.expPublic(&x, self.e)
        Some(self.n.natToBe(&y))
    }

    internal func toSpkiDer(&self) -> Vec<uint8> {
        var algBody = derOid(&OID_RSA_ENCRYPTION)
        algBody.extendFromSlice(derNull().asSlice())
        let algId = derSequence(algBody.asSlice())

        var rsaPubBody = derIntPositive(self.nBytes.asSlice())
        rsaPubBody.extendFromSlice(derIntU64(self.e).asSlice())
        let rsaPubDer = derSequence(rsaPubBody.asSlice())

        var top = algId
        top.extendFromSlice(derBitString(rsaPubDer.asSlice()).asSlice())
        derSequence(top.asSlice())
    }

    internal func fromSpkiDer(der: &[uint8]) -> Result<RsaPublicCore> {
        var top = DerReader.new(der)
        var seq = top.readSequence()?
        top.expectEnd()?
        var alg = seq.readSequence()?
        let oid = alg.readOid()?
        if !constantTimeEquals(oid, &OID_RSA_ENCRYPTION) {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/rsa: not an RSA SPKI key"))
        }
        alg.readNull()?
        alg.expectEnd()?
        let bits = seq.readBitString()?
        seq.expectEnd()?

        var innerTop = DerReader.new(bits)
        var rsaSeq = innerTop.readSequence()?
        innerTop.expectEnd()?
        let nBytes = rsaSeq.readNonNegativeInt()?
        let e = rsaSeq.readSmallUint()?
        rsaSeq.expectEnd()?
        RsaPublicCore.fromComponents(nBytes, e)
    }

    /// RFC 8017 §8.2.2: RSASSA-PKCS1-v1_5 verify.
    internal func verifyPkcs1v15<H: RsaHash>(&self, message: &[uint8], signature: &[uint8]) -> Result<()> {
        let k = self.n.byteLen
        if signature.len() != k {
            return Err(Error.verificationFailed())
        }
        let em = match self.encryptRaw(signature) {
            Some(v) => v
            None => return Err(Error.verificationFailed())
        }
        let digest = H.hash(message)
        let prefix = H.PKCS1_DIGEST_INFO_PREFIX
        let tLen = prefix.len() + digest.asBytes().len()
        if k < tLen + 11 {
            return Err(Error.verificationFailed())
        }
        var expected: Vec<uint8> = vec[0xff; k]
        expected[0] = 0x00
        expected[1] = 0x01
        let psEnd = k - tLen - 1
        expected[psEnd] = 0x00
        copyInto(&mut expected[psEnd + 1..psEnd + 1 + prefix.len()], &prefix)
        copyInto(&mut expected[psEnd + 1 + prefix.len()..k], digest.asBytes())

        if constantTimeEquals(em.asSlice(), expected.asSlice()) {
            Ok(())
        } else {
            Err(Error.verificationFailed())
        }
    }

    /// RFC 8017 §8.1.2: RSASSA-PSS verify with salt length = `H.OUTPUT_LENGTH`.
    internal func verifyPss<H: RsaHash>(&self, message: &[uint8], signature: &[uint8]) -> Result<()> {
        let k = self.n.byteLen
        if signature.len() != k {
            return Err(Error.verificationFailed())
        }
        let em = match self.encryptRaw(signature) {
            Some(v) => v
            None => return Err(Error.verificationFailed())
        }
        let emBits = self.n.bitLen - 1
        let emLen = (emBits + 7) / 8
        let hLen = H.OUTPUT_LENGTH
        let sLen = hLen

        // If emLen < k, leading byte of em must be 0.
        if emLen < k && em[0] != 0 {
            return Err(Error.verificationFailed())
        }
        let emSlice = &em[k - emLen..k]
        if emLen < hLen + sLen + 2 {
            return Err(Error.verificationFailed())
        }
        if emSlice[emLen - 1] != 0xbc {
            return Err(Error.verificationFailed())
        }
        let dbLen = emLen - hLen - 1
        let hSlice = &emSlice[dbLen..dbLen + hLen]

        // Leftmost 8*emLen - emBits bits of maskedDB must be zero.
        let unusedBits = (8 * emLen - emBits) as uint32
        if unusedBits > 0 && (emSlice[0] >> (8 - unusedBits)) != 0 {
            return Err(Error.verificationFailed())
        }

        var db = sliceToVec(&emSlice[0..dbLen])
        mgf1Xor<H>(hSlice, db.asMutSlice())
        if unusedBits > 0 {
            db[0] &= (0xff as uint8) >> unusedBits
        }

        // Check PS = 0x00...0x00 || 0x01 || salt
        let psLen = dbLen - sLen - 1
        var i: uint = 0
        while i < psLen {
            if db[i] != 0 {
                return Err(Error.verificationFailed())
            }
            i += 1
        }
        if db[psLen] != 0x01 {
            return Err(Error.verificationFailed())
        }
        let salt = &db[psLen + 1..dbLen]

        let mHash = H.hash(message)
        var hPrime = H.new()
        let zeros: [uint8; 8] = [0; 8]
        hPrime.update(&zeros)
        hPrime.update(mHash.asBytes())
        hPrime.update(salt)
        let computed = hPrime.finalize()

        if constantTimeEquals(computed.asBytes(), hSlice) {
            Ok(())
        } else {
            Err(Error.verificationFailed())
        }
    }

    /// RFC 8017 §7.1.1: RSAES-OAEP encrypt.
    internal func encryptOaep<H: HashFunction>(&self, plaintext: &[uint8], label: &[uint8]) -> Result<Vec<uint8>> {
        let k = self.n.byteLen
        let hLen = H.OUTPUT_LENGTH
        if k < 2 * hLen + 2 || plaintext.len() > k - 2 * hLen - 2 {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/rsa: message too long for RSA-OAEP"))
        }
        let lHash = H.hash(label)
        let dbLen = k - hLen - 1
        var em: Vec<uint8> = vec[0; k]
        var seed: Vec<uint8> = vec[0; hLen]
        random.fill(seed.asMutSlice())

        copyInto(&mut em[1..1 + hLen], seed.asSlice())
        copyInto(&mut em[1 + hLen..1 + 2 * hLen], lHash.asBytes())
        let msgStart = k - plaintext.len()
        em[msgStart - 1] = 0x01
        copyInto(&mut em[msgStart..k], plaintext)

        // maskedDB = DB ^ MGF1(seed)
        mgf1Xor<H>(seed.asSlice(), &mut em[1 + hLen..k])
        // maskedSeed = seed ^ MGF1(maskedDB)
        let maskedDbCopy = sliceToVec(&em[1 + hLen..k])
        mgf1Xor<H>(maskedDbCopy.asSlice(), &mut em[1..1 + hLen])
        zeroize(seed.asMutSlice())

        match self.encryptRaw(em.asSlice()) {
            Some(ct) => {
                zeroize(em.asMutSlice())
                Ok(ct)
            }
            None => {
                zeroize(em.asMutSlice())
                Err(Error.new(ErrorKind.InvalidKey, "crypto/rsa: OAEP encryption failed"))
            }
        }
    }
}

implement RsaPrivateCore {
    /// Constant-time CRT private-key operation `c^d mod n` using Garner's
    /// formula, verified against `m^e == c mod n` to prevent fault attacks.
    internal func decryptRaw(&self, cBytes: &[uint8]) -> Result<Vec<uint8>> {
        if cBytes.len() != self.pubKey.n.byteLen {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/rsa: invalid input length"))
        }
        let cN = match self.pubKey.n.fromCanonicalBe(cBytes) {
            Some(v) => v
            None => return Err(Error.new(ErrorKind.InvalidEncoding, "crypto/rsa: input >= modulus"))
        }

        // m1 = (c mod p)^dp mod p, m2 = (c mod q)^dq mod q
        let cp = self.pMod.reduceBe(cBytes)
        let cq = self.qMod.reduceBe(cBytes)
        let m1 = self.pMod.expSecret(&cp, self.dpBytes.asSlice())
        let m2 = self.qMod.expSecret(&cq, self.dqBytes.asSlice())

        // h = qInv * (m1 - m2) mod p
        let m2Be = self.qMod.natToBe(&m2)
        let m2ModP = self.pMod.reduceBe(m2Be.asSlice())
        let diff = self.pMod.sub(&m1, &m2ModP)
        let qInvP = self.pMod.reduceBe(self.qInvBytes.asSlice())
        let h = self.pMod.mul(&qInvP, &diff)
        let hBe = self.pMod.natToBe(&h)

        // m = (m2 + h * q) mod n
        let hN = self.pubKey.n.reduceBe(hBe.asSlice())
        let qN = self.pubKey.n.reduceBe(self.qBytes.asSlice())
        let m2N = self.pubKey.n.reduceBe(m2Be.asSlice())
        let hqN = self.pubKey.n.mul(&hN, &qN)
        let mN = self.pubKey.n.add(&m2N, &hqN)

        // Fault-attack check: m^e mod n == c mod n.
        let check = self.pubKey.n.expPublic(&mN, self.pubKey.e)
        if check.limbs != cN.limbs {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/rsa: CRT consistency check failed"))
        }
        Ok(self.pubKey.n.natToBe(&mN))
    }

    internal func signPkcs1v15<H: RsaHash>(&self, message: &[uint8]) -> Result<Vec<uint8>> {
        let k = self.pubKey.n.byteLen
        let digest = H.hash(message)
        let prefix = H.PKCS1_DIGEST_INFO_PREFIX
        let tLen = prefix.len() + digest.asBytes().len()
        if k < tLen + 11 {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/rsa: key too small for hash"))
        }
        var em: Vec<uint8> = vec[0xff; k]
        em[0] = 0x00
        em[1] = 0x01
        let psEnd = k - tLen - 1
        em[psEnd] = 0x00
        copyInto(&mut em[psEnd + 1..psEnd + 1 + prefix.len()], &prefix)
        copyInto(&mut em[psEnd + 1 + prefix.len()..k], digest.asBytes())
        self.decryptRaw(em.asSlice())
    }

    internal func signPss<H: RsaHash>(&self, message: &[uint8]) -> Result<Vec<uint8>> {
        let k = self.pubKey.n.byteLen
        let emBits = self.pubKey.n.bitLen - 1
        let emLen = (emBits + 7) / 8
        let hLen = H.OUTPUT_LENGTH
        let sLen = hLen
        if emLen < hLen + sLen + 2 {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/rsa: key too small for PSS"))
        }

        let mHash = H.hash(message)
        var salt: Vec<uint8> = vec[0; sLen]
        random.fill(salt.asMutSlice())

        var hHasher = H.new()
        let zeros: [uint8; 8] = [0; 8]
        hHasher.update(&zeros)
        hHasher.update(mHash.asBytes())
        hHasher.update(salt.asSlice())
        let hDigest = hHasher.finalize()

        let dbLen = emLen - hLen - 1
        var em: Vec<uint8> = vec[0; k]
        let off = k - emLen
        em[off + dbLen - sLen - 1] = 0x01
        copyInto(&mut em[off + dbLen - sLen..off + dbLen], salt.asSlice())
        mgf1Xor<H>(hDigest.asBytes(), &mut em[off..off + dbLen])

        let unusedBits = (8 * emLen - emBits) as uint32
        if unusedBits > 0 {
            em[off] &= (0xff as uint8) >> unusedBits
        }
        copyInto(&mut em[off + dbLen..off + dbLen + hLen], hDigest.asBytes())
        em[off + emLen - 1] = 0xbc
        zeroize(salt.asMutSlice())

        let sig = self.decryptRaw(em.asSlice())
        zeroize(em.asMutSlice())
        sig
    }

    /// RFC 8017 §7.1.2: RSAES-OAEP decrypt with constant-time padding check.
    internal func decryptOaep<H: HashFunction>(&self, ciphertext: &[uint8], label: &[uint8]) -> Result<Vec<uint8>> {
        let k = self.pubKey.n.byteLen
        let hLen = H.OUTPUT_LENGTH
        if ciphertext.len() != k || k < 2 * hLen + 2 {
            return Err(Error.verificationFailed())
        }
        var em = match self.decryptRaw(ciphertext) {
            Ok(v) => v
            Err(_) => return Err(Error.verificationFailed())
        }

        // Unmask seed then DB.
        let maskedDbCopy = sliceToVec(&em[1 + hLen..k])
        mgf1Xor<H>(maskedDbCopy.asSlice(), &mut em[1..1 + hLen])
        let seedCopy = sliceToVec(&em[1..1 + hLen])
        mgf1Xor<H>(seedCopy.asSlice(), &mut em[1 + hLen..k])

        let lHash = H.hash(label)
        let firstByteOk: uint8 = if em[0] == 0 { 1 } else { 0 }
        let lHashOk: uint8 = if constantTimeEquals(&em[1 + hLen..1 + 2 * hLen], lHash.asBytes()) { 1 } else { 0 }

        // Constant-time scan over PS || 0x01 || M starting at index `1 + 2*hLen`.
        var lookingForOne: uint8 = 1
        var invalidPad: uint8 = 0
        var sepIndex: uint = 0
        var i: uint = 1 + 2 * hLen
        while i < k {
            let b = em[i]
            let isZero: uint8 = if b == 0 { 1 } else { 0 }
            let isOne: uint8 = if b == 1 { 1 } else { 0 }
            let foundHere = lookingForOne & isOne
            // Select sepIndex in constant time
            let mask = blackBox(0 as uint).wrappingSub(foundHere as uint)
            sepIndex = (sepIndex & !mask) | (i & mask)
            lookingForOne &= !isOne
            invalidPad |= lookingForOne & !isZero
            i += 1
        }

        let valid = blackBox(firstByteOk & lHashOk & !lookingForOne & !invalidPad)
        if valid != 1 {
            zeroize(em.asMutSlice())
            return Err(Error.verificationFailed())
        }
        let msg = sliceToVec(&em[sepIndex + 1..k])
        zeroize(em.asMutSlice())
        Ok(msg)
    }

    internal func toPkcs1Der(&self) -> Vec<uint8> {
        var body = derIntU64(0)
        body.extendFromSlice(derIntPositive(self.pubKey.nBytes.asSlice()).asSlice())
        body.extendFromSlice(derIntU64(self.pubKey.e).asSlice())
        body.extendFromSlice(derIntPositive(self.dBytes.asSlice()).asSlice())
        body.extendFromSlice(derIntPositive(self.pBytes.asSlice()).asSlice())
        body.extendFromSlice(derIntPositive(self.qBytes.asSlice()).asSlice())
        body.extendFromSlice(derIntPositive(self.dpBytes.asSlice()).asSlice())
        body.extendFromSlice(derIntPositive(self.dqBytes.asSlice()).asSlice())
        body.extendFromSlice(derIntPositive(self.qInvBytes.asSlice()).asSlice())
        let der = derSequence(body.asSlice())
        zeroize(body.asMutSlice())
        der
    }

    internal func toPkcs8Der(&self) -> Vec<uint8> {
        var algBody = derOid(&OID_RSA_ENCRYPTION)
        algBody.extendFromSlice(derNull().asSlice())
        let algId = derSequence(algBody.asSlice())
        var pkcs1 = self.toPkcs1Der()
        var body = derIntU64(0)
        body.extendFromSlice(algId.asSlice())
        body.extendFromSlice(derOctetString(pkcs1.asSlice()).asSlice())
        zeroize(pkcs1.asMutSlice())
        let der = derSequence(body.asSlice())
        zeroize(body.asMutSlice())
        der
    }

    internal func fromPkcs1Der(der: &[uint8]) -> Result<RsaPrivateCore> {
        var top = DerReader.new(der)
        var seq = top.readSequence()?
        top.expectEnd()?
        let version = seq.readSmallUint()?
        if version != 0 {
            return Err(Error.new(ErrorKind.Unsupported, "crypto/rsa: multi-prime RSA keys are not supported"))
        }
        let nBytes = seq.readNonNegativeInt()?
        let e = seq.readSmallUint()?
        let dBytes = seq.readNonNegativeInt()?
        let pBytes = seq.readNonNegativeInt()?
        let qBytes = seq.readNonNegativeInt()?
        let dpBytes = seq.readNonNegativeInt()?
        let dqBytes = seq.readNonNegativeInt()?
        let qInvBytes = seq.readNonNegativeInt()?
        seq.expectEnd()?

        let pubKey = RsaPublicCore.fromComponents(nBytes, e)?
        let pMod = Modulus.fromBeBytes(pBytes)?
        let qMod = Modulus.fromBeBytes(qBytes)?
        // Sanity check: p * q == n
        let pq = bigMulBe(pBytes, qBytes)
        if pq.asSlice() != pubKey.nBytes.asSlice() {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/rsa: p * q != n"))
        }
        Ok(RsaPrivateCore {
            pubKey,
            dBytes: sliceToVec(dBytes),
            pBytes: sliceToVec(pBytes),
            qBytes: sliceToVec(qBytes),
            dpBytes: sliceToVec(dpBytes),
            dqBytes: sliceToVec(dqBytes),
            qInvBytes: sliceToVec(qInvBytes),
            pMod,
            qMod,
        })
    }

    internal func fromDer(der: &[uint8]) -> Result<RsaPrivateCore> {
        // Distinguish PKCS #8 (version 0 + AlgorithmIdentifier SEQUENCE) from PKCS #1 (version 0 + INTEGER n).
        var top = DerReader.new(der)
        var seq = top.readSequence()?
        top.expectEnd()?
        let version = seq.readSmallUint()?
        if version != 0 {
            return Err(Error.new(ErrorKind.Unsupported, "crypto/rsa: unsupported RSA private key version"))
        }
        match seq.peekTag() {
            Some(0x30) => {
                var alg = seq.readSequence()?
                let oid = alg.readOid()?
                if !constantTimeEquals(oid, &OID_RSA_ENCRYPTION) {
                    return Err(Error.new(ErrorKind.InvalidKey, "crypto/rsa: not an RSA PKCS#8 key"))
                }
                alg.readNull()?
                alg.expectEnd()?
                let pkcs1 = seq.readOctetString()?
                RsaPrivateCore.fromPkcs1Der(pkcs1)
            }
            Some(0x02) => RsaPrivateCore.fromPkcs1Der(der)
            _ => Err(derErr())
        }
    }

    /// Generates an RSA key pair of `bits` bits (e = 65537). Rejects `< 2048`.
    internal func generate(bits: uint) -> Result<RsaPrivateCore> {
        if bits < MIN_RSA_BITS || bits > MAX_RSA_BITS || (bits % 2) != 0 {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/rsa: key size must be an even bit count >= 2048"))
        }
        let half = bits / 2
        let e: uint64 = 65537
        var eBuf: [uint8; 3] = [0x01, 0x00, 0x01]

        while true {
            let pBytes = generateRsaPrime(half)
            let qBytes = generateRsaPrime(half)
            if pBytes == qBytes {
                continue
            }
            let nBytes = bigMulBe(pBytes.asSlice(), qBytes.asSlice())
            let pubKey = match RsaPublicCore.fromComponents(nBytes.asSlice(), e) {
                Ok(pk) => pk
                Err(_) => continue
            }
            if pubKey.bitLen() != bits {
                continue
            }
            let pm1 = bigDecBe(pBytes.asSlice())
            let qm1 = bigDecBe(qBytes.asSlice())
            let phi = bigMulBe(pm1.asSlice(), qm1.asSlice())
            let dBytes = match bigModInvBe(&eBuf, phi.asSlice()) {
                Some(d) => d
                None => continue
            }
            let dpBytes = bigModBe(dBytes.asSlice(), pm1.asSlice())
            let dqBytes = bigModBe(dBytes.asSlice(), qm1.asSlice())
            let qInvBytes = match bigModInvBe(qBytes.asSlice(), pBytes.asSlice()) {
                Some(qi) => qi
                None => continue
            }
            let pMod = Modulus.fromBeBytes(pBytes.asSlice())?
            let qMod = Modulus.fromBeBytes(qBytes.asSlice())?
            return Ok(RsaPrivateCore {
                pubKey, dBytes, pBytes, qBytes, dpBytes, dqBytes, qInvBytes, pMod, qMod,
            })
        }
        Err(Error.new(ErrorKind.InvalidKey, "crypto/rsa: key generation failed"))
    }
}
