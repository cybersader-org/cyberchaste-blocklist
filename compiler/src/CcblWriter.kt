package cyberchaste.blocklist

import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.time.Instant

/** Result of a compile pass, useful for CLI summary output and tests. */
data class CompileResult(
    val domainCount: Long,
    val bloomK: Int,
    val bloomM: Long,
    val fileSize: Long,
)

object CcblWriter {

    /**
     * Reads and normalizes domains from [inputFiles], builds the ccbl1
     * artifact, and writes it to [outFile].
     */
    fun compile(
        inputFiles: List<File>,
        outFile: File,
        sourceId: String,
        sourceVersion: String,
        falsePositiveRate: Double = 0.01,
        builtAt: Instant = Instant.now(),
    ): CompileResult {
        val domains = DomainInput.load(inputFiles)

        // Exact section: h1 of every distinct domain, sorted ascending unsigned.
        val hashes = LongArray(domains.size)
        var idx = 0
        for (d in domains) {
            hashes[idx] = SipHash.h1(d)
            idx++
        }
        hashes.sortUnsigned()

        val n = domains.size.toLong()
        val (k, m) = BloomFilter.sizeFor(n, falsePositiveRate)
        val bloom = BloomFilter(k, m)
        for (d in domains) bloom.add(d)

        val metaJson = MetaJson.build(
            listOf(MetaJson.Source(sourceId, sourceVersion)),
            builtAt,
        )
        val metaBytes = metaJson.toByteArray(Charsets.UTF_8)

        // --- Compute section layout (contiguous: header, bloom, exact, meta, signature) ---
        val headerSize = CcblFormat.HEADER_SIZE.toLong()
        val bloomLength = 4L + 4L + 8L + (m / 64L) * 8L // k, reserved, m, words
        val bloomOffset = headerSize
        val exactLength = n * 8L
        val exactOffset = bloomOffset + bloomLength
        val metaLength = metaBytes.size.toLong()
        val metaOffset = exactOffset + exactLength
        val sigLength = CcblFormat.SIGNATURE_SIZE.toLong()
        val sigOffset = metaOffset + metaLength
        val totalSize = sigOffset + sigLength

        outFile.parentFile?.mkdirs()
        BufferedOutputStream(FileOutputStream(outFile)).use { rawOut ->
            val w = LEWriter(rawOut)

            // Header (96 bytes)
            w.bytes(CcblFormat.MAGIC_BYTES)                 // 0: magic (8)
            w.u32(CcblFormat.FORMAT_VERSION)                 // 8: formatVersion
            w.u32(0)                                         // 12: flags
            w.u64(n)                                         // 16: domainCount
            w.u64(bloomOffset); w.u64(bloomLength)            // 24 / 32
            w.u64(exactOffset); w.u64(exactLength)            // 40 / 48
            w.u64(metaOffset); w.u64(metaLength)              // 56 / 64
            w.u64(sigOffset); w.u64(sigLength)                // 72 / 80
            w.zeros(8)                                       // 88: reserved
            check(w.bytesWritten == headerSize) { "header size drift: ${w.bytesWritten}" }

            // Bloom section
            w.u32(k)
            w.u32(0) // reserved
            w.u64(m)
            for (word in bloom.words) w.u64(word)

            // Exact section
            for (h in hashes) w.u64(h)

            // Meta section
            w.bytes(metaBytes)

            // Signature section: 64-byte zero placeholder filled by the release signer.
            w.zeros(CcblFormat.SIGNATURE_SIZE)

            check(w.bytesWritten == totalSize) { "total size drift: ${w.bytesWritten} != $totalSize" }
        }

        return CompileResult(domainCount = n, bloomK = k, bloomM = m, fileSize = totalSize)
    }
}

/** Sorts this LongArray as unsigned 64-bit values, ascending. */
fun LongArray.sortUnsigned() {
    // Boxing to a Long[] to use Arrays.sort with a comparator is fine at
    // this scale (single-digit millions at most); simplicity over
    // micro-optimizing an offline build tool.
    val boxed = this.toTypedArray()
    boxed.sortWith(java.util.Comparator { a, b -> java.lang.Long.compareUnsigned(a, b) })
    for (i in boxed.indices) this[i] = boxed[i]
}
