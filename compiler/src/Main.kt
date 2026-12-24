package cyberchaste.blocklist

import java.io.File
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import kotlin.system.exitProcess

private const val USAGE = """
ccbl-compiler — compiles text domain lists into ccbl1 and verifies artifacts.

Usage:
  compile <input files...> --out <artifact.ccbl1> --source-id <id> --source-version <version> [--fp-rate <p>]
  verify  <artifact.ccbl1> [--check <domain> ...] [--pubkey <hex-or-file>]
"""

// RFC 8410 SubjectPublicKeyInfo prefix for a raw 32-byte Ed25519 public key.
private val ED25519_SPKI_PREFIX = byteArrayOf(
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
)

fun main(args: Array<String>) {
    if (args.isEmpty()) {
        System.err.println(USAGE.trim())
        exitProcess(2)
    }
    when (args[0]) {
        "compile" -> runCompile(args.drop(1))
        "verify" -> runVerify(args.drop(1))
        "-h", "--help", "help" -> {
            println(USAGE.trim())
            exitProcess(0)
        }
        else -> {
            System.err.println("Unknown command: ${args[0]}\n")
            System.err.println(USAGE.trim())
            exitProcess(2)
        }
    }
}

private fun runCompile(args: List<String>) {
    val inputFiles = mutableListOf<File>()
    var out: File? = null
    var sourceId: String? = null
    var sourceVersion: String? = null
    var fpRate = 0.01

    var i = 0
    while (i < args.size) {
        when (val a = args[i]) {
            "--out" -> { out = File(args[requireNext(args, i, a)]); i++ }
            "--source-id" -> { sourceId = args[requireNext(args, i, a)]; i++ }
            "--source-version" -> { sourceVersion = args[requireNext(args, i, a)]; i++ }
            "--fp-rate" -> { fpRate = args[requireNext(args, i, a)].toDouble(); i++ }
            else -> inputFiles.add(File(a))
        }
        i++
    }

    if (inputFiles.isEmpty()) fail("compile requires at least one input file")
    if (out == null) fail("compile requires --out <artifact.ccbl1>")
    if (sourceId == null) fail("compile requires --source-id <id>")
    if (sourceVersion == null) fail("compile requires --source-version <version>")
    for (f in inputFiles) {
        if (!f.isFile) fail("input file not found: ${f.path}")
    }

    val startNanos = System.nanoTime()
    val result = CcblWriter.compile(
        inputFiles = inputFiles,
        outFile = out,
        sourceId = sourceId,
        sourceVersion = sourceVersion,
        falsePositiveRate = fpRate,
    )
    val elapsedMs = (System.nanoTime() - startNanos) / 1_000_000

    println("Compiled ${result.domainCount} domains -> ${out.path}")
    println("  bloom: k=${result.bloomK} m=${result.bloomM} bits (${result.bloomM / 8} bytes)")
    println("  file size: ${result.fileSize} bytes (${"%.2f".format(result.fileSize / 1_048_576.0)} MiB)")
    println("  elapsed: ${elapsedMs} ms")
}

private fun runVerify(args: List<String>) {
    if (args.isEmpty()) fail("verify requires an artifact path")
    val artifactFile = File(args[0])
    if (!artifactFile.isFile) fail("artifact not found: ${artifactFile.path}")

    val checkDomains = mutableListOf<String>()
    var pubkeyArg: String? = null
    var i = 1
    while (i < args.size) {
        when (val a = args[i]) {
            "--check" -> { checkDomains.add(args[requireNext(args, i, a)]); i++ }
            "--pubkey" -> { pubkeyArg = args[requireNext(args, i, a)]; i++ }
            else -> fail("unknown verify argument: $a")
        }
        i++
    }

    println("Validating ${artifactFile.path} ...")
    val artifact = try {
        CcblReader.load(artifactFile)
    } catch (e: CcblFormatException) {
        System.err.println("INVALID: ${e.message}")
        exitProcess(1)
    }

    val h = artifact.header
    println("  format version: ${h.formatVersion}, flags: ${h.flags}")
    println("  domainCount: ${h.domainCount}")
    println("  bloom: k=${artifact.bloom.k} m=${artifact.bloom.m} bits, offset=${h.bloomOffset} length=${h.bloomLength}")
    println("  exact: offset=${h.exactOffset} length=${h.exactLength} (strictly ascending: OK)")
    println("  meta: offset=${h.metaOffset} length=${h.metaLength}")
    println("    ${artifact.metaJson}")
    val sigAllZero = artifact.signature.all { it == 0.toByte() }
    println("  signature: offset=${h.sigOffset} length=${h.sigLength}, zero-filled=$sigAllZero")
    println("Header and section structure: VALID")

    if (pubkeyArg != null) {
        val rawKey = parsePublicKey(pubkeyArg)
        if (sigAllZero) {
            System.err.println("UNSIGNED: ${artifactFile.path} has an all-zero signature slot")
            exitProcess(1)
        }
        val bytes = artifactFile.readBytes()
        val sigStart = h.sigOffset.toInt()
        val sig = bytes.copyOfRange(sigStart, sigStart + CcblFormat.SIGNATURE_SIZE)
        bytes.fill(0, sigStart, sigStart + CcblFormat.SIGNATURE_SIZE)
        val spki = ByteArray(ED25519_SPKI_PREFIX.size + rawKey.size)
        ED25519_SPKI_PREFIX.copyInto(spki, 0)
        rawKey.copyInto(spki, ED25519_SPKI_PREFIX.size)
        val publicKey = KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(spki))
        val verifier = Signature.getInstance("Ed25519")
        verifier.initVerify(publicKey)
        verifier.update(bytes)
        if (!verifier.verify(sig)) {
            System.err.println("INVALID SIGNATURE: ${artifactFile.path} did not verify against the supplied public key")
            exitProcess(1)
        }
        println("Signature verification: VALID")
    }

    if (checkDomains.isNotEmpty()) {
        println("\nMembership spot checks:")
        for (raw in checkDomains) {
            val normalized = DomainNormalizer.normalize(raw)
            val bloomHit = artifact.bloomMightContain(normalized)
            val exactHit = artifact.exactContains(normalized)
            val member = bloomHit && exactHit
            println("  ${raw.padEnd(40)} bloom=$bloomHit exact=$exactHit -> ${if (member) "BLOCKED" else "not blocked"}")
        }
    }
}

private fun parsePublicKey(arg: String): ByteArray {
    val file = File(arg)
    val hex = (if (file.isFile) file.readText() else arg).trim()
    if (hex.length != 64 || !hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
        fail("--pubkey must be a 64-character hex string or a file containing one")
    }
    return ByteArray(32) { idx -> hex.substring(idx * 2, idx * 2 + 2).toInt(16).toByte() }
}

private fun requireNext(args: List<String>, i: Int, flag: String): Int {
    if (i + 1 >= args.size) fail("$flag requires a value")
    return i + 1
}

private fun fail(message: String): Nothing {
    System.err.println("Error: $message")
    exitProcess(2)
}
