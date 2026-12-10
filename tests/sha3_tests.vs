package crypto_tests

import hex from "encoding/hex"
import { BlockingWriter } from "io"
import { ExtendableOutput, HashFunction, Hmac, Sha256, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256 } from "crypto"
import { Md5, Sha1 } from "crypto/insecure"

// Expected values from Python's hashlib and hmac.

/// The test message of length `length`: byte i is `7i + 3`.
func pattern(length: uint) -> Vec<uint8> {
    var out: Vec<uint8> = vec[]
    var i: uint = 0
    while i < length {
        out.push(((i * 7 + 3) & 255) as uint8)
        i += 1
    }
    out
}

/// SHA-256 over `H`'s digests of every pattern length below 400: one value
/// that covers each block and rate boundary.
func chainOf<H: HashFunction>() -> string {
    var acc = Sha256.new()
    var length: uint = 0
    while length < 400 {
        acc.update(H.hash(pattern(length).asSlice()).asBytes())
        length += 1
    }
    acc.finalize().toHex()
}

func xofChainOf<X: ExtendableOutput>() -> string {
    var acc = Sha256.new()
    var length: uint = 0
    while length < 400 {
        acc.update(X.digest(pattern(length).asSlice(), 200).asSlice())
        length += 1
    }
    acc.finalize().toHex()
}

@test
func sha3KnownAnswers() {
    assertEq(Sha3_224.hash(b"").toHex().asStr(), "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7")
    assertEq(Sha3_224.hash(b"abc").toHex().asStr(), "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf")
    assertEq(Sha3_256.hash(b"").toHex().asStr(), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
    assertEq(Sha3_256.hash(b"abc").toHex().asStr(), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
    assertEq(Sha3_384.hash(b"").toHex().asStr(), "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004")
    assertEq(Sha3_384.hash(b"abc").toHex().asStr(), "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25")
    assertEq(Sha3_512.hash(b"").toHex().asStr(), "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26")
    assertEq(Sha3_512.hash(b"abc").toHex().asStr(), "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0")
}

@test
func sha3EveryLength() {
    assertEq(chainOf<Sha3_224>().asStr(), "d022749e1a338cd078dd42e4787c08446f1deb8ad47e537cf8435b76e2887211")
    assertEq(chainOf<Sha3_256>().asStr(), "669899f7771494ce4fedbb276dfae4d4196fc4d7d7cead33106923d09921ee10")
    assertEq(chainOf<Sha3_384>().asStr(), "eab24a35e9e25535a0bc581335385b4bfa6b900a4d79d6122a3059580efab799")
    assertEq(chainOf<Sha3_512>().asStr(), "084f7a59200b91c5d0c90e46a39f1720c9c6c6b478134e4c279e96466d8299d5")
}

@test
func shakeKnownAnswers() {
    assertEq(hex.encode(Shake128.digest(b"", 32).asSlice()).asStr(), "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
    assertEq(hex.encode(Shake128.digest(b"abc", 32).asSlice()).asStr(), "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8")
    assertEq(hex.encode(Shake256.digest(b"", 32).asSlice()).asStr(), "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f")
    assertEq(hex.encode(Shake256.digest(b"abc", 32).asSlice()).asStr(), "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739")
}

@test
func shakeEveryLength() {
    assertEq(xofChainOf<Shake128>().asStr(), "3b3b4279856c57d55e8589b6cf908caba1b6dab23e95c04c8f3d44ff02714910")
    assertEq(xofChainOf<Shake256>().asStr(), "7d0d389b8e3e9a66dd2081f3221249b447969d0330783b8bd7833c0bb30151a4")
}

@test
func shakeReaderContinuesTheStream() {
    var xof = Shake128.new()
    let data = pattern(1000)
    xof.update(&data[0..1])
    xof.update(&data[1..700])
    xof.update(&data[700..])
    var reader = xof.reader()
    var out: Vec<uint8> = vec[0; 500]
    // Reads of 1, 167, 1, 168 and the rest straddle the 168-byte rate.
    reader.read(&mut out[0..1])
    reader.read(&mut out[1..168])
    reader.read(&mut out[168..169])
    reader.read(&mut out[169..337])
    reader.read(&mut out[337..])
    assertEq(hex.encode(out.asSlice()).asStr(), "e666e4224e1a10753e9267e04c93764c4380baad17313529724720d9fca679af826492f91bcec4a81f460b694e8ce8366952c07efc0d5f158bb4a62ab2adbe1ed2b97aa1aab06b5b59aedbd836addb8365473895ce720cae21a3298c3bdc9647afb0f0ceeb6e12b4e5f19daa3bb3af6f363c89abf3dc0f4064d47e9a58acbb398bd959972b608cd0085c78023a144b6c742adf39a7067ff95521bffcffe12acf62a92e80eb5de7204c4ef09864c24a54ffa92efe00da634291d262cd9905bc9571a6e081b7367cad7e8443cf17bda7469e939e049564b9fe9c827eb1b892e4784a11bde0684ecbc7d93966385bb48721286177fb91dbaa2425944b77f945329a457d999945a54219f943746c9c01f0490fc1d1b393cc1385428cdfb93f5f716ec95473656b5618d720cc5fa8c2430f4ffe823893278fa2353cb220adca72d8ae5ea00647aa0a0a69ccba893ea5f55ba7fa140b62e9aad115829fac55f452b5565d94ae0292616876b9123001da0dec02b838e7cd0d267864dd018a494591cebcb0cae05d1a094ff60d2bd12e334a557e27a8250f3a6b6dd7dd604828342467453eea1ff71aad2c2f03f48e2e64028a26ae86e364f28b4e7e2153eed358e87b2bc6289c8452b980e97d79c86a417ad541c8c3fa48226fc5cf5f31c2df11189a62cfdc1af148b2b2a2e9c2924891fd3f8a3a70287b")
}

@test
func sha3StreamingMatchesOneShot() {
    let data = pattern(600)
    let expected = Sha3_256.hash(data.asSlice())
    var split: uint = 0
    while split <= 600 {
        var hasher = Sha3_256.new()
        hasher.writeAllBlocking(&data[0..split]).unwrap()
        hasher.update(&data[split..])
        assert(hasher.finalize() == expected)
        split += 37
    }
}

@test
func hmacOverSha3AndSha1() {
    // Keys shorter than, equal to and longer than SHA3-224's 144-byte block.
    assertEq(Hmac<Sha3_224>.sign(pattern(20).asSlice(), b"message").toHex().asStr(), "a4c4202d97bae736180f49b985edaf49bd83c15e72d53ebe6619daee")
    assertEq(Hmac<Sha3_256>.sign(pattern(20).asSlice(), b"message").toHex().asStr(), "377dc2d8c1fbd156c67c7dbbfdfcf221ce18e4d8011826bb29dffd87988dce8e")
    assertEq(Hmac<Sha3_512>.sign(pattern(20).asSlice(), b"message").toHex().asStr(), "8d67128c9dbcddbba54b14db280ef1798f6c41e505afca281201ada6072ec02851d681681e2d838b7208a377f0c209d69f234c8c782cbc84b612fe8e47a59067")
    assertEq(Hmac<Sha1>.sign(pattern(20).asSlice(), b"message").toHex().asStr(), "507f9611bcecfca9923208776176bb3ea22513f8")
    assertEq(Hmac<Sha3_224>.sign(pattern(136).asSlice(), b"message").toHex().asStr(), "ee131062a5c2ad7e0c0d2eba5c3cc93f4045da316feeba8802e96f7a")
    assertEq(Hmac<Sha3_256>.sign(pattern(136).asSlice(), b"message").toHex().asStr(), "51c7ce3b0484b7fc3807329c1aa119991dbcc8afa7fedf64d1a3e11bdfba1955")
    assertEq(Hmac<Sha3_512>.sign(pattern(136).asSlice(), b"message").toHex().asStr(), "9589a3e64dc6010491b3dd248aba728c0ea87bea165098c84f97e223d18c4c2ad118e9f8fde7a217b0fb42eae6130ecd27d94a8c195a3fa1ddf3a9eceaf09c5c")
    assertEq(Hmac<Sha1>.sign(pattern(136).asSlice(), b"message").toHex().asStr(), "f2c0beea751cc927405350a4ebb7bf461635c298")
    assertEq(Hmac<Sha3_224>.sign(pattern(144).asSlice(), b"message").toHex().asStr(), "38f7cb1328a6f02cba586e8d01573c3b1a713879a3ad114d5b4a2ca1")
    assertEq(Hmac<Sha3_256>.sign(pattern(144).asSlice(), b"message").toHex().asStr(), "a19a4678e0c06bd9d4cbbdaf47840b0f81d2e31899743121b2b1d4f68dc06ddc")
    assertEq(Hmac<Sha3_512>.sign(pattern(144).asSlice(), b"message").toHex().asStr(), "41dfb3d61f136189e6da8ddac68ac5ee867dd058dafbec409289fbb54c13e923d72475dead2d5fcb43176172908031130059c7c6cbb808eed8172a81d857320d")
    assertEq(Hmac<Sha1>.sign(pattern(144).asSlice(), b"message").toHex().asStr(), "e375d26d7274f42445a9fdb304c865a8469f5d87")
    assertEq(Hmac<Sha3_224>.sign(pattern(200).asSlice(), b"message").toHex().asStr(), "10019a7b66bbb68eea63ef42ac417015387920db4f79cf85e534e002")
    assertEq(Hmac<Sha3_256>.sign(pattern(200).asSlice(), b"message").toHex().asStr(), "4a7d552fa24326789fe3ba905288696d6bf6af111316c13b6060565257da2263")
    assertEq(Hmac<Sha3_512>.sign(pattern(200).asSlice(), b"message").toHex().asStr(), "179ac927256d5d1fc9ca8d8355ba6b43da000068301f98a1bd0291a0a89767c548783eb3c949ef6d9b1ecc54cfaf7b4579419dd12787bb0f605285a822995262")
    assertEq(Hmac<Sha1>.sign(pattern(200).asSlice(), b"message").toHex().asStr(), "b67775c5482e58581a998835e4db6a08cb7bcafb")
}

@test
func insecureKnownAnswers() {
    assertEq(Sha1.hash(b"").toHex().asStr(), "da39a3ee5e6b4b0d3255bfef95601890afd80709")
    assertEq(Sha1.hash(b"abc").toHex().asStr(), "a9993e364706816aba3e25717850c26c9cd0d89d")
    assertEq(Sha1.hash(b"The quick brown fox jumps over the lazy dog").toHex().asStr(), "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12")
    assertEq(Md5.hash(b"").toHex().asStr(), "d41d8cd98f00b204e9800998ecf8427e")
    assertEq(Md5.hash(b"abc").toHex().asStr(), "900150983cd24fb0d6963f7d28e17f72")
    assertEq(Md5.hash(b"The quick brown fox jumps over the lazy dog").toHex().asStr(), "9e107d9d372bb6826bd81d3542a419d6")
}

@test
func insecureEveryLength() {
    assertEq(chainOf<Sha1>().asStr(), "dc08bbc766c5c67a84a918b90b329d69dd4e91429708d4436e8b28077375598d")
    assertEq(chainOf<Md5>().asStr(), "22cca6bfe201e6d6ef161e4a49467d6083ade77a47bd0821556681efa4e6f54a")
}

@test
func totpRfc6238() {
    // RFC 6238 appendix B: T = 59 s, HMAC-SHA1, 8 digits -> 94287082.
    let key = b"12345678901234567890"
    var counter: [uint8; 8] = [0; 8]
    counter[7] = 1
    let mac = Hmac<Sha1>.sign(key, &counter)
    let bytes = mac.asBytes()
    let offset = (bytes[19] & 15) as uint
    let code = (((bytes[offset] & 0x7f) as uint32) << 24) | ((bytes[offset + 1] as uint32) << 16)
        | ((bytes[offset + 2] as uint32) << 8) | (bytes[offset + 3] as uint32)
    assertEq(code % 100000000, 94287082)
}
