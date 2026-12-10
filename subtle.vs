// Constant-time comparison and zeroing.

package crypto

import { blackBox } from "hint"
import { writeVolatile } from "ptr"

/// Compares two byte slices in time that depends only on their lengths.
///
/// Leaks whether the lengths differ, never where the contents differ. Use it
/// to compare API tokens and other secrets; `Digest`, `Tag` and
/// `SymmetricKey` already compare this way with `==`.
public func constantTimeEquals(a: &[uint8], b: &[uint8]) -> bool {
    if a.len() != b.len() {
        return false
    }
    var diff: uint8 = 0
    var i: uint = 0
    while i < a.len() {
        diff = diff | (a[i] ^ b[i])
        i += 1
    }
    blackBox(diff) == 0
}

/// Overwrites `buffer` with zeros in a way the optimizer can't remove.
public func zeroize(buffer: &mut [uint8]) {
    let base = buffer.asMutPtr()
    var i: uint = 0
    while i < buffer.len() {
        unsafe { writeVolatile(base.add(i), 0) }
        i += 1
    }
    let _ = blackBox(base)
}

/// `zeroize` for words: round keys, lane arrays, limbs.
internal func zeroizeWords<T: Copy + Default>(buffer: &mut [T]) {
    let base = buffer.asMutPtr()
    var i: uint = 0
    while i < buffer.len() {
        unsafe { writeVolatile(base.add(i), T.default()) }
        i += 1
    }
    let _ = blackBox(base)
}
