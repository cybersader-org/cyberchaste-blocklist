package cyberchaste.blocklist

/**
 * Parses one raw line from a text blocklist (plain, hosts, wildcard, or
 * Adblock-style) into a normalized registrable-domain string, or `null` if
 * the line contributes no domain (blank, comment, placeholder host, etc.).
 */
object DomainNormalizer {

    // Hostnames that hosts-format lists map to loopback/broadcast and that
    // are not real blocklist entries.
    private val HOSTS_PLACEHOLDERS = setOf(
        "localhost",
        "localhost.localdomain",
        "local",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-allnodes",
        "ip6-allrouters",
        "ip6-localnet",
        "ip6-mcastprefix",
    )

    private val ADBLOCK_DOMAIN_TERMINATORS = charArrayOf('^', '/', '$', '*', ',', '|', '?')

    /**
     * Normalizes [rawLine] into a domain, or returns null if the line has
     * no domain to contribute (blank, comment, adblock exception rule,
     * hosts placeholder, or an unparseable line).
     */
    fun parseLine(rawLine: String): String? {
        var line = rawLine.trim()
        if (line.isEmpty()) return null
        if (line.startsWith("#")) return null
        // Clarification: adblock-style "!" comments are common in lists that
        // also carry "||domain^" rules, and are not covered by the base
        // spec's "#-comments" clause. Treat them as comments too.
        if (line.startsWith("!")) return null
        // Clarification: adblock *exception* rules ("@@||domain^") whitelist
        // rather than block; they are not blocklist entries and the base
        // spec does not describe them. Skip them.
        if (line.startsWith("@@")) return null

        val domain: String? = when {
            line.startsWith("||") -> parseAdblock(line)
            line.startsWith("*.") -> line.substring(2)
            containsWhitespace(line) -> parseHostsOrInlineComment(line)
            else -> line
        }

        val normalized = domain?.let { normalize(it) }
        if (normalized.isNullOrEmpty()) return null
        if (normalized in HOSTS_PLACEHOLDERS) return null
        return normalized
    }

    private fun containsWhitespace(s: String): Boolean = s.any { it == ' ' || it == '\t' }

    /** hosts-format ("0.0.0.0 example.com") or a plain line with a trailing "# comment". */
    private fun parseHostsOrInlineComment(line: String): String? {
        val tokens = line.split(Regex("\\s+")).takeWhile { !it.startsWith("#") }
            .filter { it.isNotEmpty() }
        if (tokens.isEmpty()) return null
        // hosts format: "<ip> <hostname> [aliases...]" -> spec says take the last token.
        // A bare "example.com # comment" line collapses to a single token, which is
        // itself the domain.
        return tokens.last()
    }

    /** Adblock basic rule: "||example.com^" (and variants like "||example.com^$third-party"). */
    private fun parseAdblock(line: String): String? {
        val body = line.substring(2) // strip leading "||"
        var end = body.length
        for (i in body.indices) {
            if (body[i] in ADBLOCK_DOMAIN_TERMINATORS) {
                end = i
                break
            }
        }
        val d = body.substring(0, end)
        return d.ifEmpty { null }
    }

    /**
     * trim whitespace; lowercase ASCII only (leaves IDN/punycode and any
     * non-ASCII text untouched); strip exactly one trailing dot.
     */
    fun normalize(input: String): String {
        var s = input.trim()
        val sb = StringBuilder(s.length)
        for (c in s) {
            sb.append(if (c in 'A'..'Z') c + 32 else c)
        }
        s = sb.toString()
        if (s.endsWith(".")) s = s.substring(0, s.length - 1)
        return s
    }
}
