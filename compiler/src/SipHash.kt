package cyberchaste.blocklist

/**
 * SipHash-2-4 (c=2 compression rounds, d=4 finalization rounds), per the
 * reference algorithm from Aumasson & Bernstein, "SipHash: a fast
 * short-input PRF" (https://131002.net/siphash/siphash.pdf).
 *
 * This is used ONLY as a keyed table-lookup hash for the compiled blocklist
 * artifact's Bloom filter and exact-match index. It is not
 * used for any cryptographic / security purpose in this tool.
 *
 * The 64-bit output is returned as a Kotlin [Long]. Its bit pattern is
 * identical to the unsigned u64 the spec describes; callers that need
 * unsigned ordering or unsigned arithmetic on the result should use
 * `java.lang.Long.compareUnsigned` / `divideUnsigned` / `remainderUnsigned`,
 * or `.toULong()`.
 */
object SipHash {

    /** Hashes [data] with the 16-byte [key] using SipHash-2-4. */
    fun hash(key: ByteArray, data: ByteArray): Long {
        require(key.size == 16) { "SipHash key must be exactly 16 bytes, got ${key.size}" }

        val k0 = leLong(key, 0)
        val k1 = leLong(key, 8)
        return hash(k0, k1, data)
    }

    /** Hashes [data] with the key given as two little-endian-decoded 64-bit words. */
    fun hash(k0: Long, k1: Long, data: ByteArray): Long {
        var v0 = 0x736f6d6570736575L xor k0
        var v1 = 0x646f72616e646f6dL xor k1
        var v2 = 0x6c7967656e657261L xor k0
        var v3 = 0x7465646279746573L xor k1

        val len = data.size
        val fullBlocksEnd = len - (len % 8)
        var offset = 0

        while (offset < fullBlocksEnd) {
            val m = leLong(data, offset)
            v3 = v3 xor m
            val r0 = sipRound(v0, v1, v2, v3); v0 = r0[0]; v1 = r0[1]; v2 = r0[2]; v3 = r0[3]
            val r1 = sipRound(v0, v1, v2, v3); v0 = r1[0]; v1 = r1[1]; v2 = r1[2]; v3 = r1[3]
            v0 = v0 xor m
            offset += 8
        }

        // Final partial block: low bytes are the tail, top byte is the input length mod 256.
        var last = (len.toLong() and 0xFFL) shl 56
        var shift = 0
        var i = fullBlocksEnd
        while (i < len) {
            last = last or ((data[i].toLong() and 0xFF) shl shift)
            shift += 8
            i++
        }

        v3 = v3 xor last
        run { val r = sipRound(v0, v1, v2, v3); v0 = r[0]; v1 = r[1]; v2 = r[2]; v3 = r[3] }
        run { val r = sipRound(v0, v1, v2, v3); v0 = r[0]; v1 = r[1]; v2 = r[2]; v3 = r[3] }
        v0 = v0 xor last

        v2 = v2 xor 0xffL
        repeat(4) {
            val r = sipRound(v0, v1, v2, v3); v0 = r[0]; v1 = r[1]; v2 = r[2]; v3 = r[3]
        }

        return v0 xor v1 xor v2 xor v3
    }

    private fun sipRound(v0: Long, v1: Long, v2: Long, v3: Long): LongArray {
        var a = v0; var b = v1; var c = v2; var d = v3
        a += b; b = rotl(b, 13); b = b xor a; a = rotl(a, 32)
        c += d; d = rotl(d, 16); d = d xor c
        a += d; d = rotl(d, 21); d = d xor a
        c += b; b = rotl(b, 17); b = b xor c; c = rotl(c, 32)
        return longArrayOf(a, b, c, d)
    }

    private fun rotl(x: Long, bits: Int): Long = (x shl bits) or (x ushr (64 - bits))

    private fun leLong(b: ByteArray, offset: Int): Long {
        var result = 0L
        for (i in 0 until 8) {
            result = result or ((b[offset + i].toLong() and 0xFF) shl (8 * i))
        }
        return result
    }

    /** The 16-byte ASCII key used for h1 (exact-set / primary Bloom hash): "cyberchaste-ccbl". */
    val KEY_H1: ByteArray = "cyberchaste-ccbl".toByteArray(Charsets.US_ASCII)

    /** The 16-byte ASCII key used for h2 (second Bloom hash, double-hashing scheme): "ccbl-bloom-hash2". */
    val KEY_H2: ByteArray = "ccbl-bloom-hash2".toByteArray(Charsets.US_ASCII)

    init {
        require(KEY_H1.size == 16) { "KEY_H1 must be 16 bytes" }
        require(KEY_H2.size == 16) { "KEY_H2 must be 16 bytes" }
    }

    /** h1(domain): the hash used for exact-set membership and as the Bloom base hash. */
    fun h1(domain: String): Long = hash(KEY_H1, domain.toByteArray(Charsets.UTF_8))

    /** h2(domain): the second Bloom hash (double-hashing: idx_i = h1 + i*h2 mod m). */
    fun h2(domain: String): Long = hash(KEY_H2, domain.toByteArray(Charsets.UTF_8))
}
