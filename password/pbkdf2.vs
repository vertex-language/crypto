// PBKDF2 (RFC 8018 section 5.2), generic over any `HashFunction`.

package password

import { PhantomData } from "marker"
import {
    Error, ErrorKind, HashFunction, Hmac, Result, SymmetricKey,
    copyInto, storeBe32, zeroize,
} from "crypto"

/// PBKDF2-HMAC parameterized by hash function `H` (e.g. `Pbkdf2<Sha256>`).
public struct Pbkdf2<H: HashFunction> {
    _h: PhantomData<H>
}

implement<H: HashFunction> Pbkdf2<H> {
    /// Derives `out.len()` bytes into `out`.
    public func deriveInto(
        password: &[uint8],
        salt: &[uint8],
        iterations: uint32,
        out: &mut [uint8],
    ) -> Result<()> {
        if iterations == 0 {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/password: PBKDF2 iterations must be >= 1"))
        }
        if out.len() == 0 {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/password: empty output buffer"))
        }
        let hLen = H.OUTPUT_LENGTH
        let blocks = (out.len() + hLen - 1) / hLen
        var u: Vec<uint8> = vec[0; hLen]
        var t: Vec<uint8> = vec[0; hLen]
        var blockIdxBytes: [uint8; 4] = [0; 4]

        var block: uint = 1
        var outPos: uint = 0
        while block <= blocks {
            storeBe32(&mut blockIdxBytes, 0, block as uint32)
            var mac = Hmac<H>.new(password)
            mac.update(salt)
            mac.update(&blockIdxBytes)
            let u1 = mac.finalize()
            copyInto(u.asMutSlice(), u1.asBytes())
            copyInto(t.asMutSlice(), u1.asBytes())

            var iter: uint32 = 1
            while iter < iterations {
                let un = Hmac<H>.sign(password, u.asSlice())
                copyInto(u.asMutSlice(), un.asBytes())
                var j: uint = 0
                while j < hLen {
                    t[j] ^= u[j]
                    j += 1
                }
                iter += 1
            }

            let take = if out.len() - outPos < hLen { out.len() - outPos } else { hLen }
            copyInto(&mut out[outPos..outPos + take], &t[0..take])
            outPos += take
            block += 1
        }
        zeroize(u.asMutSlice())
        zeroize(t.asMutSlice())
        Ok(())
    }

    /// Derives a `length`-byte `SymmetricKey`.
    public func deriveKey(
        password: &[uint8],
        salt: &[uint8],
        iterations: uint32,
        length: uint,
    ) -> Result<SymmetricKey> {
        if length == 0 {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/password: empty output length"))
        }
        var buf: Vec<uint8> = vec[0; length]
        Pbkdf2<H>.deriveInto(password, salt, iterations, buf.asMutSlice())?
        let key = SymmetricKey.fromBytes(buf.asSlice())
        zeroize(buf.asMutSlice())
        key
    }
}
