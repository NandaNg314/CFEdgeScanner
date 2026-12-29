package io.github.cfedgescanner.core

/**
 * Minimal zero-dependency RFC 8259 JSON parser and serializer.
 * Keeps core parsing logic pure-Kotlin and 100% testable under JVM JUnit without Android stubs.
 * 极简零依赖标准 JSON 解析与序列化工具，保证核心解析逻辑在纯 JVM 单测下完全可测。
 */
object MiniJson {

    fun parse(text: String): Any? {
        val parser = Parser(text)
        val value = parser.parseValue()
        parser.skipWhitespace()
        if (!parser.isAtEnd()) {
            throw IllegalArgumentException("Unexpected trailing character at index ${parser.index}")
        }
        return value
    }

    @Suppress("UNCHECKED_CAST")
    fun parseObject(text: String): Map<String, Any?>? {
        return runCatching { parse(text) as? Map<String, Any?> }.getOrNull()
    }

    @Suppress("UNCHECKED_CAST")
    fun parseArray(text: String): List<Any?>? {
        return runCatching { parse(text) as? List<Any?> }.getOrNull()
    }

    fun encode(value: Any?): String {
        val sb = StringBuilder()
        writeValue(value, sb, 0)
        return sb.toString()
    }

    fun Map<String, Any?>.stringOrNull(vararg keys: String): String? {
        for (key in keys) {
            val v = this[key] ?: entries.firstOrNull { it.key.equals(key, ignoreCase = true) }?.value
            if (v != null) {
                return when (v) {
                    is String -> v
                    is Number, is Boolean -> v.toString()
                    else -> null
                }
            }
        }
        return null
    }

    fun Map<String, Any?>.intOrNull(vararg keys: String): Int? {
        for (key in keys) {
            val v = this[key] ?: entries.firstOrNull { it.key.equals(key, ignoreCase = true) }?.value
            if (v != null) {
                return when (v) {
                    is Number -> v.toInt()
                    is String -> v.trim().toDoubleOrNull()?.toInt()
                    else -> null
                }
            }
        }
        return null
    }

    fun Map<String, Any?>.longOrNull(vararg keys: String): Long? {
        for (key in keys) {
            val v = this[key] ?: entries.firstOrNull { it.key.equals(key, ignoreCase = true) }?.value
            if (v != null) {
                return when (v) {
                    is Number -> v.toLong()
                    is String -> v.trim().toLongOrNull()
                    else -> null
                }
            }
        }
        return null
    }

    fun Map<String, Any?>.booleanOrNull(vararg keys: String): Boolean? {
        for (key in keys) {
            val v = this[key] ?: entries.firstOrNull { it.key.equals(key, ignoreCase = true) }?.value
            if (v != null) {
                return when (v) {
                    is Boolean -> v
                    is Number -> v.toInt() != 0
                    is String -> when (v.trim().lowercase()) {
                        "true", "1", "yes" -> true
                        "false", "0", "no" -> false
                        else -> null
                    }
                    else -> null
                }
            }
        }
        return null
    }

    @Suppress("UNCHECKED_CAST")
    fun Map<String, Any?>.objectOrNull(vararg keys: String): Map<String, Any?>? {
        for (key in keys) {
            val v = this[key] ?: entries.firstOrNull { it.key.equals(key, ignoreCase = true) }?.value
            if (v is Map<*, *>) return v as Map<String, Any?>
        }
        return null
    }

    @Suppress("UNCHECKED_CAST")
    fun Map<String, Any?>.arrayOrNull(vararg keys: String): List<Any?>? {
        for (key in keys) {
            val v = this[key] ?: entries.firstOrNull { it.key.equals(key, ignoreCase = true) }?.value
            if (v is List<*>) return v as List<Any?>
        }
        return null
    }

    private const val MAX_DEPTH = 32

    private fun writeValue(value: Any?, sb: StringBuilder, depth: Int) {
        if (depth > MAX_DEPTH) {
            throw IllegalArgumentException("JSON nesting depth exceeds $MAX_DEPTH")
        }
        when (value) {
            null -> sb.append("null")
            is Boolean -> sb.append(if (value) "true" else "false")
            is Number -> sb.append(value.toString())
            is String -> writeString(value, sb)
            is Map<*, *> -> {
                sb.append('{')
                var first = true
                for ((k, v) in value) {
                    if (!first) sb.append(',')
                    first = false
                    writeString(k.toString(), sb)
                    sb.append(':')
                    writeValue(v, sb, depth + 1)
                }
                sb.append('}')
            }
            is Iterable<*> -> {
                sb.append('[')
                var first = true
                for (item in value) {
                    if (!first) sb.append(',')
                    first = false
                    writeValue(item, sb, depth + 1)
                }
                sb.append(']')
            }
            else -> writeString(value.toString(), sb)
        }
    }

    private fun writeString(s: String, sb: StringBuilder) {
        sb.append('"')
        for (ch in s) {
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> if (ch.code < 0x20) {
                    sb.append(String.format("\\u%04x", ch.code))
                } else {
                    sb.append(ch)
                }
            }
        }
        sb.append('"')
    }

    private class Parser(private val src: String) {
        var index: Int = 0
            private set
        private var depth: Int = 0

        fun isAtEnd(): Boolean = index >= src.length

        fun skipWhitespace() {
            while (index < src.length && src[index].isWhitespace()) {
                index++
            }
        }

        fun parseValue(): Any? {
            skipWhitespace()
            if (isAtEnd()) throw IllegalArgumentException("Unexpected end of JSON")
            return when (src[index]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> expectLiteral("true", true)
                'f' -> expectLiteral("false", false)
                'n' -> expectLiteral("null", null)
                '-', in '0'..'9' -> parseNumber()
                else -> throw IllegalArgumentException("Unexpected char '${src[index]}' at $index")
            }
        }

        private fun parseObject(): Map<String, Any?> {
            if (++depth > MAX_DEPTH) {
                throw IllegalArgumentException("JSON nesting depth exceeds $MAX_DEPTH")
            }
            try {
                index++ // '{'
                val map = LinkedHashMap<String, Any?>()
                skipWhitespace()
                if (peek('}')) {
                    index++
                    return map
                }
                while (true) {
                    skipWhitespace()
                    if (!peek('"')) throw IllegalArgumentException("Expected string key at $index")
                    val key = parseString()
                    skipWhitespace()
                    if (!peek(':')) throw IllegalArgumentException("Expected ':' at $index")
                    index++
                    val value = parseValue()
                    map[key] = value
                    skipWhitespace()
                    when {
                        peek(',') -> index++
                        peek('}') -> {
                            index++
                            return map
                        }
                        else -> throw IllegalArgumentException("Expected ',' or '}' at $index")
                    }
                }
            } finally {
                depth--
            }
        }

        private fun parseArray(): List<Any?> {
            if (++depth > MAX_DEPTH) {
                throw IllegalArgumentException("JSON nesting depth exceeds $MAX_DEPTH")
            }
            try {
                index++ // '['
                val list = ArrayList<Any?>()
                skipWhitespace()
                if (peek(']')) {
                    index++
                    return list
                }
                while (true) {
                    list.add(parseValue())
                    skipWhitespace()
                    when {
                        peek(',') -> index++
                        peek(']') -> {
                            index++
                            return list
                        }
                        else -> throw IllegalArgumentException("Expected ',' or ']' at $index")
                    }
                }
            } finally {
                depth--
            }
        }

        private fun parseString(): String {
            index++ // '"'
            val sb = StringBuilder()
            while (index < src.length) {
                val ch = src[index++]
                when (ch) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (index >= src.length) throw IllegalArgumentException("Unterminated escape")
                        when (val esc = src[index++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (index + 4 > src.length) throw IllegalArgumentException("Invalid unicode escape")
                                val hex = src.substring(index, index + 4)
                                index += 4
                                sb.append(hex.toInt(16).toChar())
                            }
                            else -> throw IllegalArgumentException("Invalid escape '\\$esc'")
                        }
                    }
                    else -> sb.append(ch)
                }
            }
            throw IllegalArgumentException("Unterminated JSON string")
        }

        private fun parseNumber(): Number {
            val start = index
            if (peek('-')) index++
            if (isAtEnd()) throw IllegalArgumentException("Invalid number at $start")
            if (src[index] == '0') {
                index++
            } else if (src[index] in '1'..'9') {
                while (index < src.length && src[index] in '0'..'9') index++
            } else {
                throw IllegalArgumentException("Invalid number at $index")
            }
            var isFloat = false
            if (peek('.')) {
                isFloat = true
                index++
                if (isAtEnd() || src[index] !in '0'..'9') {
                    throw IllegalArgumentException("Invalid fraction at $index")
                }
                while (index < src.length && src[index] in '0'..'9') index++
            }
            if (peek('e') || peek('E')) {
                isFloat = true
                index++
                if (peek('+') || peek('-')) index++
                if (isAtEnd() || src[index] !in '0'..'9') {
                    throw IllegalArgumentException("Invalid exponent at $index")
                }
                while (index < src.length && src[index] in '0'..'9') index++
            }
            val token = src.substring(start, index)
            return if (isFloat) {
                token.toDouble()
            } else {
                token.toLongOrNull() ?: token.toDouble()
            }
        }

        private fun <T> expectLiteral(literal: String, result: T): T {
            if (!src.startsWith(literal, index)) {
                throw IllegalArgumentException("Expected '$literal' at $index")
            }
            index += literal.length
            return result
        }

        private fun peek(expected: Char): Boolean = index < src.length && src[index] == expected
    }
}
