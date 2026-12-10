// `io.BlockingWriter` and `io.Writer` for every hash and XOF, so a file or
// stream hashes with `io.copyBlocking(&mut file, &mut hasher)` or
// `io.copy(&mut stream, &mut hasher).await`. Writes never fail and take the
// whole buffer.

package crypto

import { BlockingWriter, Writer, Result as IoResult } from "io"

implement BlockingWriter for Sha256 {
    func writeBlocking(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    func flushBlocking(&mut self) -> IoResult<()> { Ok(()) }
}

implement Writer for Sha256 {
    async func write(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    async func flush(&mut self) -> IoResult<()> { Ok(()) }
    async func close(&mut self) -> IoResult<()> { Ok(()) }
}

implement BlockingWriter for Sha384 {
    func writeBlocking(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    func flushBlocking(&mut self) -> IoResult<()> { Ok(()) }
}

implement Writer for Sha384 {
    async func write(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    async func flush(&mut self) -> IoResult<()> { Ok(()) }
    async func close(&mut self) -> IoResult<()> { Ok(()) }
}

implement BlockingWriter for Sha512 {
    func writeBlocking(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    func flushBlocking(&mut self) -> IoResult<()> { Ok(()) }
}

implement Writer for Sha512 {
    async func write(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    async func flush(&mut self) -> IoResult<()> { Ok(()) }
    async func close(&mut self) -> IoResult<()> { Ok(()) }
}

implement BlockingWriter for Sha512_256 {
    func writeBlocking(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    func flushBlocking(&mut self) -> IoResult<()> { Ok(()) }
}

implement Writer for Sha512_256 {
    async func write(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    async func flush(&mut self) -> IoResult<()> { Ok(()) }
    async func close(&mut self) -> IoResult<()> { Ok(()) }
}

implement BlockingWriter for Sha3_224 {
    func writeBlocking(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    func flushBlocking(&mut self) -> IoResult<()> { Ok(()) }
}

implement Writer for Sha3_224 {
    async func write(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    async func flush(&mut self) -> IoResult<()> { Ok(()) }
    async func close(&mut self) -> IoResult<()> { Ok(()) }
}

implement BlockingWriter for Sha3_256 {
    func writeBlocking(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    func flushBlocking(&mut self) -> IoResult<()> { Ok(()) }
}

implement Writer for Sha3_256 {
    async func write(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    async func flush(&mut self) -> IoResult<()> { Ok(()) }
    async func close(&mut self) -> IoResult<()> { Ok(()) }
}

implement BlockingWriter for Sha3_384 {
    func writeBlocking(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    func flushBlocking(&mut self) -> IoResult<()> { Ok(()) }
}

implement Writer for Sha3_384 {
    async func write(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    async func flush(&mut self) -> IoResult<()> { Ok(()) }
    async func close(&mut self) -> IoResult<()> { Ok(()) }
}

implement BlockingWriter for Sha3_512 {
    func writeBlocking(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    func flushBlocking(&mut self) -> IoResult<()> { Ok(()) }
}

implement Writer for Sha3_512 {
    async func write(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    async func flush(&mut self) -> IoResult<()> { Ok(()) }
    async func close(&mut self) -> IoResult<()> { Ok(()) }
}

implement BlockingWriter for Shake128 {
    func writeBlocking(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    func flushBlocking(&mut self) -> IoResult<()> { Ok(()) }
}

implement Writer for Shake128 {
    async func write(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    async func flush(&mut self) -> IoResult<()> { Ok(()) }
    async func close(&mut self) -> IoResult<()> { Ok(()) }
}

implement BlockingWriter for Shake256 {
    func writeBlocking(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    func flushBlocking(&mut self) -> IoResult<()> { Ok(()) }
}

implement Writer for Shake256 {
    async func write(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    async func flush(&mut self) -> IoResult<()> { Ok(()) }
    async func close(&mut self) -> IoResult<()> { Ok(()) }
}
