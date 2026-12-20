// The `HashFunction` trait and `Digest<H>`.

package crypto

import { Debug, Display, Formatter, Error as FmtError } from "fmt"
import { PhantomData } from "marker"

/// The largest output of any hash here (SHA-512), in bytes.
internal const MAX_OUTPUT_LENGTH: uint = 64

/// The longest block of any `HashFunction` (SHA3-224's 144-byte rate), so
/// HMAC can size its key block.
internal const MAX_BLOCK_LENGTH: uint = 144

/// A cryptographic hash function: `Sha256`, `Sha384`, `Sha512`, …
///
/// Not core's `Hasher`, which returns a `uint64` for `HashMap` and has no
/// collision resistance.
public trait HashFunction: Clone {
    /// The digest size in bytes.
    const OUTPUT_LENGTH: uint
    /// The internal block size in bytes (what HMAC pads keys to).
    const BLOCK_LENGTH: uint

    /// A fresh hasher.
    func new() -> Self
    /// Feeds more input.
    func update(&mut self, data: &[uint8])
    /// Writes the digest into the first `OUTPUT_LENGTH` bytes of `out`.
    func finalizeInto(self, out: &mut [uint8])

    /// Finishes hashing.
    func finalize(self) -> Digest<Self> {
        var digest = Digest.zeroed()
        self.finalizeInto(&mut digest.bytes)
        digest
    }

    /// Hashes `data` in one call.
    func hash(data: &[uint8]) -> Digest<Self> {
        var hasher = Self.new()
        hasher.update(data)
        hasher.finalize()
    }
}

/// The output of a hash function.
///
/// `Display` and `Debug` print lowercase hex, and `==` takes the same time
/// whatever the contents. `Digest<Sha256>` and `Digest<Sha512>` are
/// different types, so they can't be compared by mistake.
public struct Digest<H: HashFunction> {
    bytes: [uint8; 64]
    marker: PhantomData<H>
}

implement<H: HashFunction> Digest<H> {
    internal func zeroed() -> Digest<H> {
        Digest { bytes: [0; 64], marker: PhantomData }
    }

    /// Wraps raw digest bytes, e.g. a checksum read from a file.
    public func fromBytes(bytes: &[uint8]) raises Error -> Digest<H> {
        if bytes.len() != H.OUTPUT_LENGTH {
            raise Error.new(ErrorKind.InvalidLength, "crypto: digest has the wrong length")
        }
        var digest = Digest.zeroed()
        var i: uint = 0
        while i < bytes.len() {
            digest.bytes[i] = bytes[i]
            i += 1
        }
        digest
    }

    /// Parses a hex digest (either case), e.g. the first field of a
    /// `sha256sum` line.
    public func fromHex(text: &string) raises Error -> Digest<H> {
        var digest = Digest.zeroed()
        decodeHexInto(text, &mut digest.bytes[0..H.OUTPUT_LENGTH])?
        digest
    }

    /// The digest bytes.
    public func asBytes(&self) -> &[uint8] { &self.bytes[0..H.OUTPUT_LENGTH] }

    /// The digest as a new `Vec`.
    public func toVec(&self) -> Vec<uint8> { sliceToVec(self.asBytes()) }

    /// The digest as lowercase hex.
    public func toHex(&self) -> string { encodeHex(self.asBytes()) }

    /// The digest size in bytes.
    public func len(&self) -> uint { H.OUTPUT_LENGTH }
}

implement<H: HashFunction> Clone for Digest<H> {
    func clone(&self) -> Digest<H> { *self }
}

implement<H: HashFunction> Copy for Digest<H> {}

implement<H: HashFunction> PartialEq for Digest<H> {
    func eq(&self, other: &Digest<H>) -> bool {
        constantTimeEquals(self.asBytes(), other.asBytes())
    }
}

implement<H: HashFunction> Eq for Digest<H> {}

implement<H: HashFunction> Display for Digest<H> {
    func fmt(&self, f: &mut Formatter) raises FmtError {
        f.writeStr(self.toHex().asStr())?
    }
}

implement<H: HashFunction> Debug for Digest<H> {
    func fmt(&self, f: &mut Formatter) raises FmtError {
        f.writeStr(self.toHex().asStr())?
    }
}
