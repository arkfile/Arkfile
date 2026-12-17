package net.arkfile.app.crypto

private val tagSyntax = Regex("^[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*$")

fun parseTagList(input: String): List<String> {
    if (input.trim().isEmpty()) {
        return emptyList()
    }
    val out = mutableListOf<String>()
    for (part in input.split(',')) {
        val tag = part.trim()
        if (tag.isEmpty()) {
            throw IllegalArgumentException("empty tag segment")
        }
        out += tag
    }
    return out
}

fun validateTagSyntax(tag: String, maxLen: Int = ActiveCrypto.fileTags.maxTagLength) {
    if (tag.isEmpty()) {
        throw IllegalArgumentException("tag is empty")
    }
    val limit = if (maxLen <= 0) ActiveCrypto.fileTags.maxTagLength else maxLen
    if (tag.utf8().size > limit) {
        throw IllegalArgumentException("tag exceeds max length $limit")
    }
    if (tag.any { it == ' ' || it == '\t' || it == '\n' || it == '\r' }) {
        throw IllegalArgumentException("tag contains whitespace")
    }
    if (tag.startsWith("-")) {
        throw IllegalArgumentException("tag cannot start with a dash")
    }
    if (tag.endsWith("-")) {
        throw IllegalArgumentException("tag cannot end with a dash")
    }
    if (tag.contains("--")) {
        throw IllegalArgumentException("tag cannot contain consecutive dashes")
    }
    for (ch in tag) {
        val ok = ch in 'A'..'Z' || ch in 'a'..'z' || ch in '0'..'9' || ch == '-'
        if (!ok) {
            throw IllegalArgumentException("tag contains invalid characters (use A-Z, a-z, 0-9, and single dashes between segments)")
        }
    }
    if (!tagSyntax.matches(tag)) {
        throw IllegalArgumentException("tag has invalid syntax (use alphanumeric segments separated by single dashes)")
    }
}

fun maxTagsPerFileError(): IllegalArgumentException {
    return IllegalArgumentException("${ActiveCrypto.fileTags.maxTagsPerFile} tags maximum")
}

fun canonicalizeTags(tags: List<String>): List<String> {
    val maxTags = ActiveCrypto.fileTags.maxTagsPerFile
    if (tags.size > maxTags) {
        throw maxTagsPerFileError()
    }
    val seen = HashSet<String>()
    val out = mutableListOf<String>()
    for (tag in tags) {
        validateTagSyntax(tag, ActiveCrypto.fileTags.maxTagLength)
        val key = tag.lowercase()
        if (!seen.add(key)) {
            continue
        }
        out += tag
    }
    if (out.size > maxTags) {
        throw maxTagsPerFileError()
    }
    return out
}

fun parseAndCanonicalizeTags(input: String): List<String> {
    return canonicalizeTags(parseTagList(input))
}

fun serializeTags(tags: List<String>): String = tags.joinToString(",")

fun parseFilterTags(input: String): List<String> {
    val seen = HashSet<String>()
    val out = mutableListOf<String>()
    for (tag in parseTagList(input)) {
        validateTagSyntax(tag, ActiveCrypto.fileTags.maxTagLength)
        if (!seen.add(tag.lowercase())) {
            continue
        }
        out += tag
    }
    val maxQuery = ActiveCrypto.fileTags.maxTagsPerFilterQuery
    if (out.size > maxQuery) {
        throw IllegalArgumentException("too many filter tags: max $maxQuery")
    }
    return out
}

fun fileHasAllTags(fileTags: List<String>, queryTags: List<String>): Boolean {
    if (queryTags.isEmpty()) {
        return true
    }
    val set = fileTags.map { it.lowercase() }.toHashSet()
    return queryTags.all { set.contains(it.lowercase()) }
}

fun tagPresent(tags: List<String>, tag: String): Boolean {
    val key = tag.lowercase()
    return tags.any { it.lowercase() == key }
}

fun addTags(tags: List<String>, toAdd: List<String>): List<String> {
    val maxTags = ActiveCrypto.fileTags.maxTagsPerFile
    val out = tags.toMutableList()
    for (tag in toAdd) {
        validateTagSyntax(tag, ActiveCrypto.fileTags.maxTagLength)
        if (tagPresent(out, tag)) {
            continue
        }
        if (out.size >= maxTags) {
            throw maxTagsPerFileError()
        }
        out += tag
    }
    return out
}

fun addTag(tags: List<String>, tag: String): List<String> = addTags(tags, listOf(tag))

fun parseAndAddTags(existing: List<String>, input: String): List<String> {
    val parsed = parseTagList(input)
    if (parsed.isEmpty()) {
        throw IllegalArgumentException("tag is empty")
    }
    return addTags(existing, parsed)
}

fun removeTag(tags: List<String>, tag: String): List<String> {
    val key = tag.lowercase()
    val out = mutableListOf<String>()
    var removed = false
    for (current in tags) {
        if (!removed && current.lowercase() == key) {
            removed = true
            continue
        }
        out += current
    }
    return out
}

fun replaceTag(tags: List<String>, oldTag: String, newTag: String): List<String> {
    validateTagSyntax(newTag, ActiveCrypto.fileTags.maxTagLength)
    val oldKey = oldTag.lowercase()
    val newKey = newTag.lowercase()
    val index = tags.indexOfFirst { it.lowercase() == oldKey }
    if (index < 0) {
        throw IllegalArgumentException("tag not found")
    }
    if (oldKey != newKey) {
        for (i in tags.indices) {
            if (i != index && tags[i].lowercase() == newKey) {
                throw IllegalArgumentException("replacement collides with existing tag")
            }
        }
    }
    val out = tags.toMutableList()
    out[index] = newTag
    return out
}
