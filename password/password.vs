// Password hashing (`crypto/password`): Argon2id (OWASP defaults, PHC format),
// plus verification of Argon2id, scrypt, and bcrypt hashes, and low-level
// PBKDF2, scrypt and Argon2id builders.

package password

import base64 from "encoding/base64"
import task from "task"
import {
    Error, ErrorKind, Result, constantTimeEquals, sliceToVec, zeroize,
} from "crypto"

/// Hashes `password` with Argon2id (OWASP parameters: 19 MiB, 2 iterations,
/// 1 lane) and returns a PHC string. Runs synchronously on the calling thread.
public func hashBlocking(password: &[uint8]) -> string {
    Argon2id.owasp().hashBlocking(password).unwrap()
}

/// Async version of `hashBlocking`, offloaded onto the blocking thread pool.
public async func hash(password: &[uint8]) -> string {
    let pwCopy = sliceToVec(password)
    task.spawnBlocking(func() {
        var owned = pwCopy
        let res = hashBlocking(owned.asSlice())
        zeroize(owned.asMutSlice())
        res
    }).await
}

/// Verifies `password` against an encoded Argon2id PHC string (`$argon2id$...`),
/// scrypt PHC string (`$scrypt$...`), or bcrypt hash (`$2a$` / `$2b$` / `$2y$`).
/// Returns `VerificationFailed` on mismatch or malformed hash.
public func verifyBlocking(password: &[uint8], encoded: &string) -> Result<()> {
    if encoded.startsWith("$argon2id$") {
        verifyArgon2idPhc(password, encoded)
    } else if encoded.startsWith("$scrypt$") {
        verifyScryptPhc(password, encoded)
    } else if encoded.startsWith("$2a$") || encoded.startsWith("$2b$") || encoded.startsWith("$2y$") {
        verifyBcrypt(password, encoded)
    } else {
        Err(Error.verificationFailed())
    }
}

/// Async version of `verifyBlocking`, offloaded onto the blocking thread pool.
public async func verify(password: &[uint8], encoded: &string) -> Result<()> {
    let pwCopy = sliceToVec(password)
    let encCopy = encoded.toString()
    task.spawnBlocking(func() {
        var owned = pwCopy
        let res = verifyBlocking(owned.asSlice(), encCopy.asStr())
        zeroize(owned.asMutSlice())
        res
    }).await
}

/// Returns `true` if `encoded` is not an Argon2id v19 hash with at least
/// OWASP's recommended parameters (for example, an older bcrypt/scrypt hash
/// or lower memory/iteration count).
public func needsRehash(encoded: &string) -> bool {
    match parseArgon2idHeader(encoded) {
        Some((m, t, p)) => m < OWASP_MEMORY_KIB || t < OWASP_ITERATIONS || p < OWASP_PARALLELISM
        None => true
    }
}

// ============================================================================
// PHC string parsing for `$argon2id$` and `$scrypt$`
// ============================================================================

func splitDollar(s: &string) -> Vec<string> {
    var parts: Vec<string> = vec[]
    let bytes = s.asBytes()
    var start: uint = 0
    var i: uint = 0
    while i < bytes.len() {
        if bytes[i] == 36 { // '$'
            parts.push((&s[start..i]).toString())
            start = i + 1
        }
        i += 1
    }
    parts.push((&s[start..bytes.len()]).toString())
    parts
}

func parseU32(s: &string) -> Option<uint32> {
    let b = s.asBytes()
    if b.len() == 0 { return None }
    var v: uint64 = 0
    var i: uint = 0
    while i < b.len() {
        let ch = b[i]
        if ch < 48 || ch > 57 { return None }
        v = v * 10 + ((ch - 48) as uint64)
        if v > 0xffffffff { return None }
        i += 1
    }
    Some(v as uint32)
}

func decodeBase64NoPad(s: &string) -> Option<Vec<uint8>> {
    var padded = s.toString()
    while (padded.len() % 4) != 0 {
        padded.push('=')
    }
    match base64.decode(padded.asStr()) {
        Ok(v) => Some(v)
        Err(_) => None
    }
}

func parseArgon2idHeader(encoded: &string) -> Option<(uint32, uint32, uint32)> {
    let parts = splitDollar(encoded)
    // ["", "argon2id", "v=19", "m=...,t=...,p=...", salt, hash]
    if parts.len() != 6 || parts[0].asStr() != "" || parts[1].asStr() != "argon2id" || parts[2].asStr() != "v=19" {
        return None
    }
    var m: Option<uint32> = None
    var t: Option<uint32> = None
    var p: Option<uint32> = None
    let paramStr = parts[3].asStr()
    let pb = paramStr.asBytes()
    var start: uint = 0
    var i: uint = 0
    while i <= pb.len() {
        if i == pb.len() || pb[i] == 44 { // ','
            let kv = &paramStr[start..i]
            if kv.startsWith("m=") {
                m = parseU32(&kv[2..kv.len()])
            } else if kv.startsWith("t=") {
                t = parseU32(&kv[2..kv.len()])
            } else if kv.startsWith("p=") {
                p = parseU32(&kv[2..kv.len()])
            } else {
                return None
            }
            start = i + 1
        }
        i += 1
    }
    match (m, t, p) {
        (Some(mv), Some(tv), Some(pv)) => Some((mv, tv, pv))
        _ => None
    }
}

func verifyArgon2idPhc(password: &[uint8], encoded: &string) -> Result<()> {
    let (m, t, p) = match parseArgon2idHeader(encoded) {
        Some(v) => v
        None => return Err(Error.verificationFailed())
    }
    let parts = splitDollar(encoded)
    let salt = match decodeBase64NoPad(parts[4].asStr()) {
        Some(v) => v
        None => return Err(Error.verificationFailed())
    }
    let expected = match decodeBase64NoPad(parts[5].asStr()) {
        Some(v) => v
        None => return Err(Error.verificationFailed())
    }
    if expected.len() < 4 {
        return Err(Error.verificationFailed())
    }
    let cfg = Argon2id.owasp().withMemory(m).withIterations(t).withParallelism(p).withOutputLength(expected.len())
    let computed = match cfg.deriveRaw(password, salt.asSlice()) {
        Ok(v) => v
        Err(_) => return Err(Error.verificationFailed())
    }
    if constantTimeEquals(computed.asSlice(), expected.asSlice()) {
        Ok(())
    } else {
        Err(Error.verificationFailed())
    }
}

/// Verifies PHC scrypt strings of the form `$scrypt$ln=15,r=8,p=1$<salt>$<hash>`.
func verifyScryptPhc(password: &[uint8], encoded: &string) -> Result<()> {
    let parts = splitDollar(encoded)
    if parts.len() != 5 || parts[0].asStr() != "" || parts[1].asStr() != "scrypt" {
        return Err(Error.verificationFailed())
    }
    var ln: Option<uint32> = None
    var r: Option<uint32> = None
    var p: Option<uint32> = None
    let paramStr = parts[2].asStr()
    let pb = paramStr.asBytes()
    var start: uint = 0
    var i: uint = 0
    while i <= pb.len() {
        if i == pb.len() || pb[i] == 44 {
            let kv = &paramStr[start..i]
            if kv.startsWith("ln=") {
                ln = parseU32(&kv[3..kv.len()])
            } else if kv.startsWith("r=") {
                r = parseU32(&kv[2..kv.len()])
            } else if kv.startsWith("p=") {
                p = parseU32(&kv[2..kv.len()])
            } else {
                return Err(Error.verificationFailed())
            }
            start = i + 1
        }
        i += 1
    }
    let (lnv, rv, pv) = match (ln, r, p) {
        (Some(a), Some(b), Some(c)) => (a, b, c)
        _ => return Err(Error.verificationFailed())
    }
    if lnv > 22 {
        return Err(Error.verificationFailed())
    }
    let salt = match decodeBase64NoPad(parts[3].asStr()) {
        Some(v) => v
        None => return Err(Error.verificationFailed())
    }
    let expected = match decodeBase64NoPad(parts[4].asStr()) {
        Some(v) => v
        None => return Err(Error.verificationFailed())
    }
    let scrypt = match Scrypt.new(lnv as uint8, rv, pv) {
        Ok(s) => s
        Err(_) => return Err(Error.verificationFailed())
    }
    let computed = match scrypt.deriveRaw(password, salt.asSlice(), expected.len()) {
        Ok(v) => v
        Err(_) => return Err(Error.verificationFailed())
    }
    if constantTimeEquals(computed.asSlice(), expected.asSlice()) {
        Ok(())
    } else {
        Err(Error.verificationFailed())
    }
}
