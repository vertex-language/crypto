// SHA-256, SHA3-256 and BLAKE3 of each argument, or of "hello" with none.
//
//     vertex run ./examples/hash -- abc "another message"
package main

import "env"
import { Sha256, Sha3_256, Blake3 } from "crypto"

func main() {
    let args = env.args()
    let inputs = if args.len() > 1 { args[1..].toVec() } else { vec["hello".toString()] }
    for input in &inputs {
        let data = input.asBytes()
        println("{input:?}")
        println("  sha256    {}", Sha256.hash(data))
        println("  sha3-256  {}", Sha3_256.hash(data))
        println("  blake3    {}", Blake3.hash(data))
    }

    // Streaming gives the same digest as one-shot, compared in constant time.
    var hasher = Sha256.new()
    hasher.update(b"hel")
    hasher.update(b"lo")
    assert(hasher.finalize() == Sha256.hash(b"hello"))
}
