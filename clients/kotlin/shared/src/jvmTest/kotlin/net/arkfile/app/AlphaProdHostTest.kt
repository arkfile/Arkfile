package net.arkfile.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import net.arkfile.app.http.AlphaGuards
import net.arkfile.app.http.ArkfileHttp

class AlphaProdHostTest {
    @Test
    fun alphaBlocksProductionArkfileNetAndKeepsTestAndSelfHost() {
        assertTrue(AlphaGuards.BLOCK_PRODUCTION_HOST)
        assertTrue(AlphaGuards.isProductionHost("arkfile.net"))
        assertTrue(AlphaGuards.isProductionHost("WWW.ARKFILE.NET"))
        assertTrue(AlphaGuards.isProductionHost("arkfile.net."))
        assertFalse(AlphaGuards.isProductionHost("test.arkfile.net"))
        assertFalse(AlphaGuards.isProductionHost("localhost"))
        assertFalse(AlphaGuards.isProductionHost("127.0.0.1"))
        assertFalse(AlphaGuards.isProductionHost("vault.example"))
        val blocked = assertFailsWith<IllegalArgumentException> { ArkfileHttp("https://arkfile.net") }
        assertEquals(AlphaGuards.PRODUCTION_BLOCK_MESSAGE, blocked.message)
        assertFailsWith<IllegalArgumentException> { ArkfileHttp("https://www.arkfile.net") }
        AlphaGuards.refuseProduction("test.arkfile.net")
        AlphaGuards.refuseProduction("localhost")
        AlphaGuards.refuseProduction("vault.example")
    }
}
