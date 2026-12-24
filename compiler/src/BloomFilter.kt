package cyberchaste.blocklist

import kotlin.math.ceil
import kotlin.math.ln
import kotlin.math.max
import kotlin.math.roundToLong

/**
 * The ccbl1 Bloom filter: `k` hash probes over an `m`-bit array (m a
 * multiple of 64), using SipHash-2-4 double hashing:
 *
 *   idx_i = (h1(domain) + i * h2(domain)) mod m,  for i in 0..k-1
 *
 * all in unsigned 64-bit arithmetic.
 */
class BloomFilter(val k: Int, val m: Long) {
    // m is a multiple of 64: one Long per 64 bits, bit (i % 64) LSB-first.
    val words: LongArray = LongArray((m / 64).toInt())

    fun add(domain: String) {
        val h1 = SipHash.h1(domain)
        val h2 = SipHash.h2(domain)
        for (i in 0 until k) {
            setBit(bitIndex(h1, h2, i, m))
        }
    }

    fun mightContain(domain: String): Boolean {
        val h1 = SipHash.h1(domain)
        val h2 = SipHash.h2(domain)
        for (i in 0 until k) {
            if (!getBit(bitIndex(h1, h2, i, m))) return false
        }
        return true
    }

    private fun setBit(index: Long) {
        val w = (index / 64).toInt()
        val b = (index % 64).toInt()
        words[w] = words[w] or (1L shl b)
    }

    private fun getBit(index: Long): Boolean {
        val w = (index / 64).toInt()
        val b = (index % 64).toInt()
        return (words[w] ushr b) and 1L == 1L
    }

    companion object {
        /**
         * idx_i = (h1 + i*h2) mod m, unsigned 64-bit throughout. Long overflow
         * on the add/multiply wraps with the same bit pattern as unsigned u64
         * wraparound, so only the final mod-by-m needs an explicit unsigned
         * operation (m fits comfortably in the positive Long range).
         */
        fun bitIndex(h1: Long, h2: Long, i: Int, m: Long): Long {
            val combined = h1 + i.toLong() * h2
            return java.lang.Long.remainderUnsigned(combined, m)
        }

        /**
         * Sizing for n domains at target false-positive rate p:
         *   m = ceil(-n * ln(p) / ln(2)^2), rounded UP to a multiple of 64
         *   k = max(1, round((m/n) * ln 2))
         *
         * n == 0 is a degenerate case (empty artifact): fixed at m=64, k=1
         * since there is nothing to size against.
         */
        fun sizeFor(n: Long, p: Double = 0.01): Pair<Int, Long> {
            if (n <= 0L) return 1 to 64L

            val ln2 = ln(2.0)
            val mRaw = ceil(-n.toDouble() * ln(p) / (ln2 * ln2))
            var m = mRaw.toLong()
            if (m < 1L) m = 1L
            val remainder = m % 64L
            if (remainder != 0L) m += (64L - remainder)
            if (m == 0L) m = 64L

            val kRaw = ((m.toDouble() / n.toDouble()) * ln2).roundToLong()
            val k = max(1L, kRaw).toInt()
            return k to m
        }
    }
}
