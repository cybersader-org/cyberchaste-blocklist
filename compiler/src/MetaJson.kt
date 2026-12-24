package cyberchaste.blocklist

import java.time.Instant

/**
 * Builds and (minimally) validates the ccbl1 meta section JSON:
 *   {"sources":[{"id":"...","version":"..."}],"built_at":"<ISO8601>"}
 *
 * No external JSON library is used (this tool has zero dependencies beyond
 * the JDK), so this is a small hand-rolled encoder plus a syntax-only
 * validator for `verify`.
 */
object MetaJson {

    data class Source(val id: String, val version: String)

    fun build(sources: List<Source>, builtAt: Instant = Instant.now()): String {
        val sb = StringBuilder()
        sb.append("{\"sources\":[")
        for ((i, s) in sources.withIndex()) {
            if (i > 0) sb.append(',')
            sb.append("{\"id\":")
            sb.append(quote(s.id))
            sb.append(",\"version\":")
            sb.append(quote(s.version))
            sb.append('}')
        }
        sb.append("],\"built_at\":")
        sb.append(quote(builtAt.toString()))
        sb.append('}')
        return sb.toString()
    }

    private fun quote(s: String): String {
        val sb = StringBuilder(s.length + 2)
        sb.append('"')
        for (c in s) {
            when (c) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> if (c.code < 0x20) sb.append("\\u%04x".format(c.code)) else sb.append(c)
            }
        }
        sb.append('"')
        return sb.toString()
    }

    /**
     * Syntax-only JSON validity check (balanced structure, valid tokens) —
     * not a schema validator. Returns null if valid, or an error message.
     */
    fun validateSyntax(json: String): String? {
        val p = JsonSyntaxParser(json)
        val err = p.parseValue()
        if (err != null) return err
        p.skipWs()
        if (p.pos != json.length) return "trailing content at ${p.pos}"
        return null
    }
}

/** Small stateful recursive-descent JSON syntax checker (no DOM built). */
private class JsonSyntaxParser(val json: String) {
    var pos = 0
    private val n = json.length

    fun skipWs() {
        while (pos < n && json[pos].isWhitespace()) pos++
    }

    fun parseValue(): String? {
        skipWs()
        if (pos >= n) return "unexpected end of input"
        return when {
            json[pos] == '"' -> parseString()
            json[pos] == '{' -> parseObject()
            json[pos] == '[' -> parseArray()
            json.startsWith("true", pos) -> { pos += 4; null }
            json.startsWith("false", pos) -> { pos += 5; null }
            json.startsWith("null", pos) -> { pos += 4; null }
            json[pos] == '-' || json[pos].isDigit() -> {
                val start = pos
                while (pos < n && (json[pos].isDigit() || json[pos] in "-+.eE")) pos++
                if (pos == start) "invalid number at $pos" else null
            }
            else -> "unexpected character '${json[pos]}' at $pos"
        }
    }

    fun parseString(): String? {
        if (pos >= n || json[pos] != '"') return "expected '\"' at $pos"
        pos++
        while (pos < n && json[pos] != '"') {
            if (json[pos] == '\\') {
                pos++
                if (pos >= n) return "unterminated escape"
            }
            pos++
        }
        if (pos >= n) return "unterminated string"
        pos++
        return null
    }

    fun parseArray(): String? {
        pos++ // '['
        skipWs()
        if (pos < n && json[pos] == ']') { pos++; return null }
        while (true) {
            val err = parseValue()
            if (err != null) return err
            skipWs()
            if (pos >= n) return "unterminated array"
            if (json[pos] == ',') { pos++; skipWs(); continue }
            if (json[pos] == ']') { pos++; return null }
            return "expected ',' or ']' at $pos"
        }
    }

    fun parseObject(): String? {
        pos++ // '{'
        skipWs()
        if (pos < n && json[pos] == '}') { pos++; return null }
        while (true) {
            skipWs()
            val keyErr = parseString()
            if (keyErr != null) return keyErr
            skipWs()
            if (pos >= n || json[pos] != ':') return "expected ':' at $pos"
            pos++
            val valErr = parseValue()
            if (valErr != null) return valErr
            skipWs()
            if (pos >= n) return "unterminated object"
            if (json[pos] == ',') { pos++; continue }
            if (json[pos] == '}') { pos++; return null }
            return "expected ',' or '}' at $pos"
        }
    }
}
