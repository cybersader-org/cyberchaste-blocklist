package cyberchaste.blocklist

import java.io.File
import java.io.RandomAccessFile

/** Parsed ccbl1 header fields. */
data class CcblHeader(
    val formatVersion: Int,
    val flags: Int,
    val domainCount: Long,
    val bloomOffset: Long,
    val bloomLength: Long,
    val exactOffset: Long,
    val exactLength: Long,
    val metaOffset: Long,
    val metaLength: Long,
    val sigOffset: Long,
    val sigLength: Long,
)

/** Thrown when an artifact fails structural validation. */
class CcblFormatException(message: String) : Exception(message)

/**
 * An in-memory view of a ccbl1 artifact for structural verification and
 * membership spot checks.
 */
class CcblArtifact(
    val header: CcblHeader,
    val bloom: BloomFilter,
    val exactHashes: LongArray,
    val metaJson: String,
    val signature: ByteArray,
) {
    /** True if [domain] (already normalized) is bloom-positive. */
    fun bloomMightContain(domain: String): Boolean = bloom.mightContain(domain)

    /** True if [domain] (already normalized) is present in the exact set. */
    fun exactContains(domain: String): Boolean {
        val target = SipHash.h1(domain)
        var lo = 0
        var hi = exactHashes.size - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val cmp = java.lang.Long.compareUnsigned(exactHashes[mid], target)
            when {
                cmp == 0 -> return true
                cmp < 0 -> lo = mid + 1
                else -> hi = mid - 1
            }
        }
        return false
    }

    /** True if the artifact considers [domain] blocked: bloom hit and exact hit. */
    fun isMember(domain: String): Boolean {
        val d = DomainNormalizer.normalize(domain)
        return bloomMightContain(d) && exactContains(d)
    }
}

object CcblReader {

    /** Reads header only, validating magic, version, and section bounds. */
    fun readHeader(file: File): CcblHeader {
        RandomAccessFile(file, "r").use { raf ->
            val fileSize = raf.length()
            if (fileSize < CcblFormat.HEADER_SIZE) {
                throw CcblFormatException("file too small for a ccbl1 header: $fileSize bytes")
            }
            val r = LEReader(raf)
            r.seek(CcblFormat.OFF_MAGIC.toLong())
            val magic = r.bytes(8)
            if (!magic.contentEquals(CcblFormat.MAGIC_BYTES)) {
                throw CcblFormatException("bad magic: ${magic.joinToString(" ") { "%02x".format(it) }}")
            }
            r.seek(CcblFormat.OFF_FORMAT_VERSION.toLong())
            val formatVersion = r.u32()
            if (formatVersion != CcblFormat.FORMAT_VERSION) {
                throw CcblFormatException("unsupported formatVersion: $formatVersion")
            }
            val flags = r.u32()
            val domainCount = r.u64()
            val bloomOffset = r.u64(); val bloomLength = r.u64()
            val exactOffset = r.u64(); val exactLength = r.u64()
            val metaOffset = r.u64(); val metaLength = r.u64()
            val sigOffset = r.u64(); val sigLength = r.u64()

            val header = CcblHeader(
                formatVersion, flags, domainCount,
                bloomOffset, bloomLength, exactOffset, exactLength,
                metaOffset, metaLength, sigOffset, sigLength,
            )
            validateBounds(header, fileSize)
            return header
        }
    }

    private fun validateBounds(h: CcblHeader, fileSize: Long) {
        fun checkSection(name: String, offset: Long, length: Long) {
            if (offset < CcblFormat.HEADER_SIZE) throw CcblFormatException("$name offset $offset overlaps header")
            if (length < 0) throw CcblFormatException("$name length $length is negative")
            if (offset + length > fileSize) throw CcblFormatException("$name section [$offset, ${offset + length}) exceeds file size $fileSize")
        }
        checkSection("bloom", h.bloomOffset, h.bloomLength)
        checkSection("exact", h.exactOffset, h.exactLength)
        checkSection("meta", h.metaOffset, h.metaLength)
        checkSection("signature", h.sigOffset, h.sigLength)
        if (h.sigLength != CcblFormat.SIGNATURE_SIZE.toLong()) {
            throw CcblFormatException("signature length must be ${CcblFormat.SIGNATURE_SIZE}, got ${h.sigLength}")
        }
        if (h.exactLength != h.domainCount * 8L) {
            throw CcblFormatException("exact section length ${h.exactLength} != domainCount*8 (${h.domainCount * 8L})")
        }
    }

    /** Fully loads and validates an artifact (header, bloom, exact sortedness, meta JSON, signature slot). */
    fun load(file: File): CcblArtifact {
        val header = readHeader(file)
        RandomAccessFile(file, "r").use { raf ->
            val r = LEReader(raf)

            r.seek(header.bloomOffset)
            val k = r.u32()
            val reserved = r.u32()
            if (reserved != 0) throw CcblFormatException("bloom reserved field must be 0, got $reserved")
            val m = r.u64()
            if (m <= 0 || m % 64L != 0L) throw CcblFormatException("bloom m ($m) must be a positive multiple of 64")
            val expectedBloomLength = 4L + 4L + 8L + (m / 64L) * 8L
            if (expectedBloomLength != header.bloomLength) {
                throw CcblFormatException("bloom section length ${header.bloomLength} != expected $expectedBloomLength for m=$m")
            }
            val bloom = BloomFilter(k, m)
            for (i in bloom.words.indices) bloom.words[i] = r.u64()

            if (header.domainCount > Int.MAX_VALUE.toLong()) {
                throw CcblFormatException("domainCount ${header.domainCount} exceeds in-memory reader limit (${Int.MAX_VALUE})")
            }
            r.seek(header.exactOffset)
            val hashes = LongArray(header.domainCount.toInt())
            for (i in hashes.indices) hashes[i] = r.u64()
            for (i in 1 until hashes.size) {
                if (java.lang.Long.compareUnsigned(hashes[i - 1], hashes[i]) >= 0) {
                    throw CcblFormatException("exact section is not strictly sorted ascending (unsigned) at index $i")
                }
            }

            r.seek(header.metaOffset)
            val metaBytes = r.bytes(header.metaLength.toInt())
            val metaJson = String(metaBytes, Charsets.UTF_8)
            val jsonErr = MetaJson.validateSyntax(metaJson)
            if (jsonErr != null) throw CcblFormatException("meta section is not valid JSON: $jsonErr")

            r.seek(header.sigOffset)
            val signature = r.bytes(header.sigLength.toInt())

            return CcblArtifact(header, bloom, hashes, metaJson, signature)
        }
    }
}
