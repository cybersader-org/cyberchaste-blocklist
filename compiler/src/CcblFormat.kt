package cyberchaste.blocklist

import java.io.OutputStream
import java.io.RandomAccessFile

/** Constants and small little-endian I/O helpers shared by the writer and reader. */
object CcblFormat {
    const val MAGIC_STRING = "ccbl1"
    val MAGIC_BYTES: ByteArray = byteArrayOf('c'.code.toByte(), 'c'.code.toByte(), 'b'.code.toByte(), 'l'.code.toByte(), '1'.code.toByte(), 0, 0, 0)

    const val FORMAT_VERSION = 1
    const val HEADER_SIZE = 96
    const val SIGNATURE_SIZE = 64

    // Header field byte offsets (96-byte fixed header).
    const val OFF_MAGIC = 0
    const val OFF_FORMAT_VERSION = 8
    const val OFF_FLAGS = 12
    const val OFF_DOMAIN_COUNT = 16
    const val OFF_BLOOM_OFFSET = 24
    const val OFF_BLOOM_LENGTH = 32
    const val OFF_EXACT_OFFSET = 40
    const val OFF_EXACT_LENGTH = 48
    const val OFF_META_OFFSET = 56
    const val OFF_META_LENGTH = 64
    const val OFF_SIG_OFFSET = 72
    const val OFF_SIG_LENGTH = 80
    const val OFF_RESERVED = 88
}

/** Minimal little-endian binary writer over any [OutputStream]. */
class LEWriter(private val out: OutputStream) {
    var bytesWritten: Long = 0
        private set

    fun u8(v: Int) {
        out.write(v and 0xFF)
        bytesWritten += 1
    }

    fun u32(v: Int) {
        val b = ByteArray(4)
        b[0] = (v and 0xFF).toByte()
        b[1] = ((v ushr 8) and 0xFF).toByte()
        b[2] = ((v ushr 16) and 0xFF).toByte()
        b[3] = ((v ushr 24) and 0xFF).toByte()
        out.write(b)
        bytesWritten += 4
    }

    fun u64(v: Long) {
        val b = ByteArray(8)
        for (i in 0 until 8) b[i] = ((v ushr (8 * i)) and 0xFFL).toByte()
        out.write(b)
        bytesWritten += 8
    }

    fun bytes(b: ByteArray) {
        out.write(b)
        bytesWritten += b.size
    }

    fun zeros(count: Int) {
        if (count <= 0) return
        out.write(ByteArray(count))
        bytesWritten += count
    }
}

/** Minimal little-endian binary reader over a [RandomAccessFile]. */
class LEReader(private val raf: RandomAccessFile) {
    fun seek(pos: Long) = raf.seek(pos)

    fun u32(): Int {
        val b = ByteArray(4)
        raf.readFully(b)
        return (b[0].toInt() and 0xFF) or
            ((b[1].toInt() and 0xFF) shl 8) or
            ((b[2].toInt() and 0xFF) shl 16) or
            ((b[3].toInt() and 0xFF) shl 24)
    }

    fun u64(): Long {
        val b = ByteArray(8)
        raf.readFully(b)
        var result = 0L
        for (i in 0 until 8) result = result or ((b[i].toLong() and 0xFF) shl (8 * i))
        return result
    }

    fun bytes(n: Int): ByteArray {
        val b = ByteArray(n)
        raf.readFully(b)
        return b
    }
}
