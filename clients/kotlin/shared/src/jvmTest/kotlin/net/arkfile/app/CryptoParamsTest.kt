package net.arkfile.app

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import net.arkfile.app.crypto.CryptoFloors
import net.arkfile.app.crypto.addTag
import net.arkfile.app.crypto.fileHasAllTags
import net.arkfile.app.crypto.parseAndAddTags
import net.arkfile.app.crypto.parseAndCanonicalizeTags
import net.arkfile.app.crypto.parseFilterTags
import net.arkfile.app.crypto.removeTag
import net.arkfile.app.crypto.replaceTag
import net.arkfile.app.crypto.serializeTags
import net.arkfile.app.crypto.validateTagSyntax

class CryptoParamsTest {
    private val json = Json { ignoreUnknownKeys = true }
    private val repo = File(System.getProperty("arkfile.repo"))

    @Test
    fun loadedParamsMatchTheRepoFiles() {
        val argon = json.parseToJsonElement(repo.resolve("crypto/argon2id-params.json").readText()).jsonObject
        assertEquals(argon.int("memoryCostKiB"), CryptoFloors.argon2.memoryCostKiB)
        assertEquals(argon.int("timeCost"), CryptoFloors.argon2.timeCost)
        assertEquals(argon.int("parallelism"), CryptoFloors.argon2.parallelism)
        assertEquals(argon.int("keyLength"), CryptoFloors.argon2.keyLength)
        assertEquals(argon.primitive("variant"), CryptoFloors.argon2.variant)
        assertEquals("argon2id", CryptoFloors.argon2.shareAlgorithm)

        val passwords = json.parseToJsonElement(repo.resolve("crypto/password-requirements.json").readText()).jsonObject
        assertEquals(passwords.int("minAccountPasswordLength"), CryptoFloors.passwords.minAccountPasswordLength)
        assertEquals(passwords.int("minCustomPasswordLength"), CryptoFloors.passwords.minCustomPasswordLength)
        assertEquals(passwords.int("minSharePasswordLength"), CryptoFloors.passwords.minSharePasswordLength)
        assertEquals(passwords.int("maxPasswordLength"), CryptoFloors.passwords.maxPasswordLength)
        assertEquals(passwords.int("minCharacterClassesRequired"), CryptoFloors.passwords.minCharacterClassesRequired)
        assertEquals(passwords.primitive("specialCharacters"), CryptoFloors.passwords.specialCharacters)

        val chunk = json.parseToJsonElement(repo.resolve("crypto/chunking-params.json").readText()).jsonObject
        val envelope = chunk.getValue("envelope").jsonObject
        val keyTypes = envelope.getValue("keyTypes").jsonObject
        val aes = chunk.getValue("aesGcm").jsonObject
        assertEquals(chunk.int("plaintextChunkSizeBytes"), CryptoFloors.chunking.plaintextChunkSizeBytes)
        assertEquals(envelope.int("version"), CryptoFloors.chunking.envelopeVersion)
        assertEquals(envelope.int("headerSizeBytes"), CryptoFloors.chunking.headerSizeBytes)
        assertEquals(envelope.int("saltSizeBytes"), CryptoFloors.chunking.saltSizeBytes)
        assertEquals(envelope.int("kdfProfile"), CryptoFloors.chunking.kdfProfile)
        assertEquals(keyTypes.int("account"), CryptoFloors.chunking.accountKeyType)
        assertEquals(keyTypes.int("custom"), CryptoFloors.chunking.customKeyType)
        assertEquals(aes.int("nonceSizeBytes"), CryptoFloors.chunking.aes.nonceSizeBytes)
        assertEquals(aes.int("tagSizeBytes"), CryptoFloors.chunking.aes.tagSizeBytes)
        assertEquals(aes.int("keySizeBytes"), CryptoFloors.chunking.aes.keySizeBytes)
        assertEquals(
            CryptoFloors.chunking.aes.nonceSizeBytes + CryptoFloors.chunking.aes.tagSizeBytes,
            CryptoFloors.chunking.aes.overheadBytes,
        )

        val tags = json.parseToJsonElement(repo.resolve("crypto/file-tags-params.json").readText()).jsonObject
        assertEquals(tags.int("maxTagsPerFile"), CryptoFloors.fileTags.maxTagsPerFile)
        assertEquals(tags.int("maxTagLength"), CryptoFloors.fileTags.maxTagLength)
        assertEquals(tags.int("maxTagsPerFilterQuery"), CryptoFloors.fileTags.maxTagsPerFilterQuery)
    }

    @Test
    fun tagRulesUseTheLoadedLimits() {
        assertEquals("Food,activity,FUN", serializeTags(parseAndCanonicalizeTags(" Food ,activity,FUN,food ")))
        val tooMany = (1..CryptoFloors.fileTags.maxTagsPerFile + 1).joinToString(", ") { "tag$it" }
        val over = assertFailsWith<IllegalArgumentException> { parseAndCanonicalizeTags(tooMany) }
        assertEquals("${CryptoFloors.fileTags.maxTagsPerFile} tags maximum", over.message)
        val atLimit = (1..CryptoFloors.fileTags.maxTagsPerFile).joinToString(", ") { "tag$it" }
        assertEquals(CryptoFloors.fileTags.maxTagsPerFile, parseAndCanonicalizeTags(atLimit).size)

        validateTagSyntax("ab-cd")
        val tooLong = "a".repeat(CryptoFloors.fileTags.maxTagLength + 1)
        val length = assertFailsWith<IllegalArgumentException> { validateTagSyntax(tooLong) }
        assertEquals("tag exceeds max length ${CryptoFloors.fileTags.maxTagLength}", length.message)
        assertFailsWith<IllegalArgumentException> { validateTagSyntax("ab cd") }
        assertFailsWith<IllegalArgumentException> { validateTagSyntax("-abc") }
        assertFailsWith<IllegalArgumentException> { parseAndAddTags(emptyList(), "apple banana") }

        val added = parseAndAddTags(listOf("Food"), " activity , FUN ,food ")
        assertEquals("Food,activity,FUN", serializeTags(added))
        val full = (1..CryptoFloors.fileTags.maxTagsPerFile).map { "t$it" }
        val capped = assertFailsWith<IllegalArgumentException> { addTag(full, "extra") }
        assertEquals("${CryptoFloors.fileTags.maxTagsPerFile} tags maximum", capped.message)

        val query = (1..CryptoFloors.fileTags.maxTagsPerFilterQuery + 1).joinToString(",") { "q$it" }
        val wide = assertFailsWith<IllegalArgumentException> { parseFilterTags(query) }
        assertEquals("too many filter tags: max ${CryptoFloors.fileTags.maxTagsPerFilterQuery}", wide.message)
        assertTrue(fileHasAllTags(listOf("Food", "FUN"), listOf("fun")))

        val replaced = replaceTag(removeTag(added, "activity"), "Food", "Meal")
        assertEquals(listOf("Meal", "FUN"), replaced)
    }

    private fun kotlinx.serialization.json.JsonObject.int(name: String) =
        getValue(name).jsonPrimitive.int

    private fun kotlinx.serialization.json.JsonObject.primitive(name: String) =
        getValue(name).jsonPrimitive.content
}
