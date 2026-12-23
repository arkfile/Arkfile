package net.arkfile.app

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import net.arkfile.app.account.describeInvoiceStatus
import net.arkfile.app.account.isFinalInvoiceStatus

class InvoiceStatusTest {
    @Test
    fun finalStatusesMatchTheWebsite() {
        assertTrue(isFinalInvoiceStatus("paid"))
        assertTrue(isFinalInvoiceStatus("expired"))
        assertTrue(isFinalInvoiceStatus("failed"))
        assertFalse(isFinalInvoiceStatus("pending"))
        assertFalse(isFinalInvoiceStatus("confirming"))
    }

    @Test
    fun pendingInvoiceSaysTheWindowUpdatesAutomatically() {
        val text = describeInvoiceStatus("inv-1", "pending")
        assertTrue(text.contains("updates automatically"))
        assertTrue(describeInvoiceStatus("inv-1", "paid").contains("credited"))
    }
}
