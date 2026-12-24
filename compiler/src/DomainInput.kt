package cyberchaste.blocklist

import java.io.File

/** One shared normalized, deduplicated source set for both build targets. */
object DomainInput {
    fun load(inputFiles: List<File>): Set<String> {
        val domains = LinkedHashSet<String>()
        for (file in inputFiles) {
            file.forEachLine(Charsets.UTF_8) { line ->
                DomainNormalizer.parseLine(line)?.let(domains::add)
            }
        }
        return domains
    }
}
