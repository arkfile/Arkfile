package net.arkfile.app

import kotlin.test.Test
import kotlin.test.assertEquals
import net.arkfile.app.ui.ALPHA_WARNING_TEXT

class AlphaWarningTest {
    @Test
    fun alphaWarningUsesTheRequiredSentence() {
        assertEquals(
            "This is an Alpha release. Please do not store or access sensitive data via this app!",
            ALPHA_WARNING_TEXT,
        )
    }
}
