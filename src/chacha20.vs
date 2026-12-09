// The ChaCha20 stream cipher (RFC 8439 section 2.4). Package-private until
// `crypto/hazmat` exists; the AEAD is the public way in.

package crypto

import { blackBox } from "hint"

/// ChaCha20 keyed with a 256-bit key and a 96-bit nonce.
internal struct ChaCha20 {
    key: [uint32; 8]
    nonce: [uint32; 3]
}

implement ChaCha20 {
    internal func new(key: &[uint8; 32], nonce: &[uint8; 12]) -> ChaCha20 {
        var keyWords: [uint32; 8] = [0; 8]
        var i: uint = 0
        while i < 8 {
            keyWords[i] = loadLe32(key, 4 * i)
            i += 1
        }
        ChaCha20 {
            key: keyWords,
            nonce: [loadLe32(nonce, 0), loadLe32(nonce, 4), loadLe32(nonce, 8)],
        }
    }

    /// Writes keystream block number `counter` into `out`.
    internal func block(&self, counter: uint32, out: &mut [uint8; 64]) {
        let input: [uint32; 16] = [
            0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
            self.key[0], self.key[1], self.key[2], self.key[3],
            self.key[4], self.key[5], self.key[6], self.key[7],
            counter, self.nonce[0], self.nonce[1], self.nonce[2],
        ]
        var x = input
        var round = 0
        while round < 10 {
            quarterRound(&mut x, 0, 4, 8, 12)
            quarterRound(&mut x, 1, 5, 9, 13)
            quarterRound(&mut x, 2, 6, 10, 14)
            quarterRound(&mut x, 3, 7, 11, 15)
            quarterRound(&mut x, 0, 5, 10, 15)
            quarterRound(&mut x, 1, 6, 11, 12)
            quarterRound(&mut x, 2, 7, 8, 13)
            quarterRound(&mut x, 3, 4, 9, 14)
            round += 1
        }
        var i: uint = 0
        while i < 16 {
            storeLe32(out, 4 * i, x[i].wrappingAdd(input[i]))
            i += 1
        }
    }

    /// XORs `data` with the keystream, starting at block `counter`.
    internal func applyKeystream(&self, counter: uint32, data: &mut [uint8]) {
        assert(data.len() as uint64 <= ((1 as uint64) << 32) * 64 - (counter as uint64) * 64,
            "ChaCha20: message too long for one nonce")
        var stream: [uint8; 64] = [0; 64]
        var blockCounter = counter
        var position: uint = 0
        while position < data.len() {
            self.block(blockCounter, &mut stream)
            var i: uint = 0
            while i < 64 && position < data.len() {
                data[position] = data[position] ^ stream[i]
                position += 1
                i += 1
            }
            blockCounter = blockCounter.wrappingAdd(1)
        }
        zeroize(&mut stream)
    }
}

implement Drop for ChaCha20 {
    func drop(&mut self) {
        var i: uint = 0
        while i < 8 {
            self.key[i] = 0
            i += 1
        }
        let _ = blackBox(&self.key)
    }
}

func quarterRound(x: &mut [uint32; 16], a: uint, b: uint, c: uint, d: uint) {
    x[a] = x[a].wrappingAdd(x[b])
    x[d] = rotl32(x[d] ^ x[a], 16)
    x[c] = x[c].wrappingAdd(x[d])
    x[b] = rotl32(x[b] ^ x[c], 12)
    x[a] = x[a].wrappingAdd(x[b])
    x[d] = rotl32(x[d] ^ x[a], 8)
    x[c] = x[c].wrappingAdd(x[d])
    x[b] = rotl32(x[b] ^ x[c], 7)
}
