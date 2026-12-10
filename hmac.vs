// HMAC (RFC 2104) over any `HashFunction`, and its output `Tag<H>`.

package crypto

import { Debug, Display, Formatter, Result as FmtResult } from "fmt"

/// HMAC with the hash `H`: `Hmac<Sha256>`, `Hmac<Sha384>`, …
///
/// ```vertex
/// let tag = Hmac<Sha256>.sign(key, b"session=42")
/// Hmac<Sha256>.verify(key, b"session=42", tag.asBytes())?
///
/// var mac = Hmac<Sha256>.new(key)          // streaming
/// mac.update(b"session=")
/// mac.update(b"42")
/// mac.finalizeAndVerify(tag.asBytes())?
/// ```
public struct Hmac<H: HashFunction> {
    inner: H
    outer: H
}

implement<H: HashFunction> Hmac<H> {
    /// Starts a MAC with `key`. Any key length works, as RFC 2104 allows;
    /// keys longer than the hash's block are hashed first.
    public func new(key: &[uint8]) -> Hmac<H> {
        var block: [uint8; MAX_BLOCK_LENGTH] = [0; MAX_BLOCK_LENGTH]
        if key.len() > H.BLOCK_LENGTH {
            let digest = H.hash(key)
            copyInto(&mut block, digest.asBytes())
        } else {
            copyInto(&mut block, key)
        }
        var pad: [uint8; MAX_BLOCK_LENGTH] = [0; MAX_BLOCK_LENGTH]
        var i: uint = 0
        while i < H.BLOCK_LENGTH {
            pad[i] = block[i] ^ 0x36
            i += 1
        }
        var inner = H.new()
        inner.update(&pad[0..H.BLOCK_LENGTH])
        i = 0
        while i < H.BLOCK_LENGTH {
            pad[i] = block[i] ^ 0x5c
            i += 1
        }
        var outer = H.new()
        outer.update(&pad[0..H.BLOCK_LENGTH])
        zeroize(&mut block)
        zeroize(&mut pad)
        Hmac { inner, outer }
    }

    /// Feeds more input.
    public func update(&mut self, data: &[uint8]) {
        self.inner.update(data)
    }

    /// Finishes the MAC.
    public func finalize(self) -> Tag<H> {
        let innerDigest = self.inner.finalize()
        var outer = self.outer
        outer.update(innerDigest.asBytes())
        Tag { digest: outer.finalize() }
    }

    /// Finishes the MAC and compares it with `expected` in constant time.
    /// Any mismatch, including a wrong length, is `VerificationFailed`.
    public func finalizeAndVerify(self, expected: &[uint8]) -> Result<()> {
        let tag = self.finalize()
        if constantTimeEquals(tag.asBytes(), expected) {
            Ok(())
        } else {
            Err(Error.verificationFailed())
        }
    }

    /// The MAC of `data` under `key`, in one call.
    public func sign(key: &[uint8], data: &[uint8]) -> Tag<H> {
        var mac = Hmac<H>.new(key)
        mac.update(data)
        mac.finalize()
    }

    /// Checks `expected` against the MAC of `data` under `key`, in
    /// constant time. `expected` must be the full tag.
    public func verify(key: &[uint8], data: &[uint8], expected: &[uint8]) -> Result<()> {
        var mac = Hmac<H>.new(key)
        mac.update(data)
        mac.finalizeAndVerify(expected)
    }

    /// Like `verify`, for protocols that send a prefix of the tag. Tags
    /// shorter than `minLength` bytes are rejected.
    public func verifyTruncated(key: &[uint8], data: &[uint8], expected: &[uint8], minLength: uint) -> Result<()> {
        if expected.len() < minLength || expected.len() > H.OUTPUT_LENGTH {
            return Err(Error.verificationFailed())
        }
        let tag = Hmac<H>.sign(key, data)
        if constantTimeEquals(&tag.asBytes()[0..expected.len()], expected) {
            Ok(())
        } else {
            Err(Error.verificationFailed())
        }
    }
}

implement<H: HashFunction> Clone for Hmac<H> {
    func clone(&self) -> Hmac<H> {
        Hmac { inner: self.inner.clone(), outer: self.outer.clone() }
    }
}

/// The output of `Hmac<H>`. Prints as hex; `==` is constant time.
public struct Tag<H: HashFunction> {
    digest: Digest<H>
}

implement<H: HashFunction> Tag<H> {
    /// The tag bytes.
    public func asBytes(&self) -> &[uint8] { self.digest.asBytes() }
    /// The tag as a new `Vec`.
    public func toVec(&self) -> Vec<uint8> { self.digest.toVec() }
    /// The tag as lowercase hex.
    public func toHex(&self) -> string { self.digest.toHex() }
    /// The tag size in bytes.
    public func len(&self) -> uint { H.OUTPUT_LENGTH }
}

implement<H: HashFunction> Clone for Tag<H> {
    func clone(&self) -> Tag<H> { *self }
}

implement<H: HashFunction> Copy for Tag<H> {}

implement<H: HashFunction> PartialEq for Tag<H> {
    func eq(&self, other: &Tag<H>) -> bool { self.digest == other.digest }
}

implement<H: HashFunction> Eq for Tag<H> {}

implement<H: HashFunction> Display for Tag<H> {
    func fmt(&self, f: &mut Formatter) -> FmtResult { f.writeStr(self.toHex().asStr()) }
}

implement<H: HashFunction> Debug for Tag<H> {
    func fmt(&self, f: &mut Formatter) -> FmtResult { f.writeStr(self.toHex().asStr()) }
}

/// Copies `source` into the start of `target`.
internal func copyInto(target: &mut [uint8], source: &[uint8]) {
    var i: uint = 0
    while i < source.len() {
        target[i] = source[i]
        i += 1
    }
}

implement<H: HashFunction> Debug for Hmac<H> {
    func fmt(&self, f: &mut Formatter) -> FmtResult { f.writeStr("Hmac(..)") }
}
