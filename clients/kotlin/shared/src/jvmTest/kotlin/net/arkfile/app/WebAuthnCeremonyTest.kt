package net.arkfile.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import net.arkfile.app.crypto.webAuthnClientData
import net.arkfile.app.crypto.webAuthnLabelError
import net.arkfile.app.crypto.webAuthnNoneAttestation
import net.arkfile.app.crypto.webAuthnOrigin

class WebAuthnCeremonyTest {
    @Test
    fun clientDataMatchesTheCliJsonShape() {
        val raw = webAuthnClientData("webauthn.create", "challenge-b64", "https://localhost:8443")
        assertEquals(
            """{"challenge":"challenge-b64","origin":"https://localhost:8443","type":"webauthn.create"}""",
            raw.decodeToString(),
        )
        assertEquals("https://localhost:8443", webAuthnOrigin("https://localhost:8443/"))
    }

    @Test
    fun noneAttestationUsesCanonicalCbor() {
        val raw = webAuthnNoneAttestation(byteArrayOf(0x01, 0x02))
        val expected = byteArrayOf(
            0xa3.toByte(),
            0x63, 'f'.code.toByte(), 'm'.code.toByte(), 't'.code.toByte(),
            0x64, 'n'.code.toByte(), 'o'.code.toByte(), 'n'.code.toByte(), 'e'.code.toByte(),
            0x67, 'a'.code.toByte(), 't'.code.toByte(), 't'.code.toByte(), 'S'.code.toByte(), 't'.code.toByte(), 'm'.code.toByte(), 't'.code.toByte(),
            0xa0.toByte(),
            0x68, 'a'.code.toByte(), 'u'.code.toByte(), 't'.code.toByte(), 'h'.code.toByte(), 'D'.code.toByte(), 'a'.code.toByte(), 't'.code.toByte(), 'a'.code.toByte(),
            0x42, 0x01, 0x02,
        )
        assertTrue(raw.contentEquals(expected))
    }

    @Test
    fun labelRulesMatchTheWebsite() {
        assertNull(webAuthnLabelError("  "))
        assertNull(webAuthnLabelError("Desk Nitrokey"))
        assertEquals("Label must be at most 64 characters.", webAuthnLabelError("a".repeat(65)))
        assertEquals("Label must use ASCII printable characters only.", webAuthnLabelError("café"))
    }
}
