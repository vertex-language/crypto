// `SymmetricKey`: a secret key that zeroes itself and never prints.

package crypto

import { Debug, Formatter, Result as FmtResult } from "fmt"
import random from "random"

/// A secret key for MACs and AEADs.
///
/// - Its memory is zeroed when it's dropped.
/// - `Debug` prints only the length, and there's no `Display`.
/// - `==` takes the same time whatever the contents.
/// - The bytes come out only through `exposeSecret()`, so uses are easy to
///   find in review.
public struct SymmetricKey {
    bytes: Vec<uint8>
}

implement SymmetricKey {
    /// Copies `bytes` into a new key. Empty keys are `InvalidLength`.
    public func fromBytes(bytes: &[uint8]) -> Result<SymmetricKey> {
        if bytes.len() == 0 {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto: empty key"))
        }
        Ok(SymmetricKey { bytes: sliceToVec(bytes) })
    }

    /// A new random key of `length` bytes from the OS generator, e.g. 32
    /// for ChaCha20-Poly1305 or AES-256-GCM. Zero is `InvalidLength`.
    public func generate(length: uint) -> Result<SymmetricKey> {
        if length == 0 {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto: empty key"))
        }
        var bytes: Vec<uint8> = vec[0; length]
        random.fill(bytes.asMutSlice())
        Ok(SymmetricKey { bytes })
    }

    /// The key length in bytes.
    public func len(&self) -> uint { self.bytes.len() }

    /// The raw key bytes.
    public func exposeSecret(&self) -> &[uint8] { self.bytes.asSlice() }
}

implement Clone for SymmetricKey {
    func clone(&self) -> SymmetricKey {
        SymmetricKey { bytes: sliceToVec(self.bytes.asSlice()) }
    }
}

implement PartialEq for SymmetricKey {
    func eq(&self, other: &SymmetricKey) -> bool {
        constantTimeEquals(self.bytes.asSlice(), other.bytes.asSlice())
    }
}

implement Eq for SymmetricKey {}

implement Debug for SymmetricKey {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("SymmetricKey({} bytes)", self.bytes.len()).asStr())
    }
}

implement Drop for SymmetricKey {
    func drop(&mut self) {
        zeroize(self.bytes.asMutSlice())
    }
}
