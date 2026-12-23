package net.arkfile.app.account

import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import net.arkfile.app.auth.SecurityKeyBegin
import net.arkfile.app.auth.TotpSetup
import net.arkfile.app.http.ArkfileHttp
import net.arkfile.app.http.string

data class FactorRow(val id: String, val type: String, val label: String, val created: String)

data class ContactRow(val type: String, val value: String, val label: String)

data class ContactDraft(val name: String, val notes: String, val rows: List<ContactRow>, val present: Boolean)

data class PlanChoice(val id: String, val label: String)

data class BillingDesk(
    val summary: String,
    val plans: List<PlanChoice>,
    val paymentsEnabled: Boolean,
)

class AccountDesk(private val http: ArkfileHttp) {
    suspend fun factors(): List<FactorRow> {
        val body = ArkfileHttp.unwrap(http.get("/api/mfa/status", authenticated = true))
        val rows = body["credentials"] as? JsonArray ?: return emptyList()
        return rows.mapNotNull { element ->
            val obj = element as? JsonObject ?: return@mapNotNull null
            val id = obj.string("credential_id").orEmpty()
            if (id.isEmpty()) {
                null
            } else {
                FactorRow(
                    id = id,
                    type = obj.string("method_type").orEmpty(),
                    label = obj.string("label").orEmpty(),
                    created = obj.string("created_at").orEmpty(),
                )
            }
        }
    }

    suspend fun beginAddTotp(): TotpSetup {
        val body = ArkfileHttp.unwrap(http.post("/api/mfa/credentials/totp/add", buildJsonObject {}, authenticated = true))
        val codes = body["backup_codes"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty()
        return TotpSetup(
            secret = body.string("secret").orEmpty(),
            manualEntry = body.string("manual_entry").orEmpty(),
            qrCodeImage = body.string("qr_code_image").orEmpty(),
            backupCodes = codes,
        )
    }

    suspend fun finishAddTotp(code: String) {
        http.post(
            "/api/mfa/verify",
            buildJsonObject { put("code", JsonPrimitive(code.trim())) },
            authenticated = true,
        )
    }

    suspend fun beginAddSecurityKey(): SecurityKeyBegin {
        val body = ArkfileHttp.unwrap(http.post(
            "/api/mfa/credentials/webauthn/register/begin",
            buildJsonObject {},
            authenticated = true,
        ))
        val options = body["options"]?.jsonObject ?: throw IllegalStateException("Security key setup did not return options")
        val codes = body["backup_codes"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty()
        return SecurityKeyBegin(
            options = options,
            credentialId = body.string("credential_id").orEmpty(),
            backupCodes = codes,
            resume = (body["resume"] as? JsonPrimitive)?.booleanOrNull == true,
        )
    }

    suspend fun finishAddSecurityKey(credential: JsonObject, label: String) {
        http.post(
            "/api/mfa/credentials/webauthn/register/finish",
            buildJsonObject {
                put("credential", credential)
                if (label.isNotBlank()) {
                    put("label", JsonPrimitive(label))
                }
            },
            authenticated = true,
        )
    }

    suspend fun removeFactor(credentialId: String) {
        http.delete("/api/mfa/credentials/$credentialId")
    }

    suspend fun regenerateBackupCodes(): List<String> {
        val body = ArkfileHttp.unwrap(http.post("/api/mfa/backup-codes/regenerate", buildJsonObject {}, authenticated = true))
        return body["backup_codes"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty()
    }

    suspend fun cryptoMetadata(): String {
        val body = ArkfileHttp.unwrap(http.get("/api/auth/crypto-metadata", authenticated = true))
        val profile = body.string("account_kdf_profile").orEmpty()
        val salt = body.string("account_kdf_salt").orEmpty()
        return "Account Key profile $profile. Public salt $salt. The salt is not a secret. The Account Key stays on this device."
    }

    suspend fun loadContact(): ContactDraft {
        val body = ArkfileHttp.unwrap(http.get("/api/user/contact-info", authenticated = true))
        val present = (body["has_contact_info"] as? JsonPrimitive)?.booleanOrNull == true
        val info = body["contact_info"] as? JsonObject
        if (!present || info == null) {
            return ContactDraft("", "", listOf(ContactRow("email", "", "")), false)
        }
        val rows = (info["contacts"] as? JsonArray)?.mapNotNull { element ->
            val obj = element as? JsonObject ?: return@mapNotNull null
            ContactRow(
                type = obj.string("type").orEmpty().ifEmpty { "email" },
                value = obj.string("value").orEmpty(),
                label = obj.string("label").orEmpty(),
            )
        }.orEmpty().ifEmpty { listOf(ContactRow("email", "", "")) }
        return ContactDraft(info.string("display_name").orEmpty(), info.string("notes").orEmpty(), rows, true)
    }

    suspend fun saveContact(name: String, notes: String, rows: List<ContactRow>) {
        http.put(
            "/api/user/contact-info",
            buildJsonObject {
                put("display_name", JsonPrimitive(name.trim()))
                put("notes", JsonPrimitive(notes))
                put("contacts", buildJsonArray {
                    rows.filter { it.value.isNotBlank() }.forEach { row ->
                        add(buildJsonObject {
                            put("type", JsonPrimitive(row.type.trim().ifEmpty { "email" }))
                            put("value", JsonPrimitive(row.value.trim()))
                            if (row.type.trim() == "other" && row.label.isNotBlank()) {
                                put("label", JsonPrimitive(row.label.trim()))
                            }
                        })
                    }
                })
            },
        )
    }

    suspend fun deleteContact() {
        http.delete("/api/user/contact-info")
    }

    suspend fun loadBilling(): BillingDesk {
        val lines = mutableListOf<String>()
        val credits = http.get("/api/credits", authenticated = true)
        val balance = credits.string("formatted_balance").orEmpty()
        if (balance.isNotEmpty()) {
            lines += "Balance: $balance"
        }
        val usage = credits["current_usage"] as? JsonObject
        val rate = usage?.string("rate_human").orEmpty()
        if (rate.isNotEmpty()) {
            lines += "Rate: $rate"
        }
        val mode = credits.string("billing_mode").orEmpty()
        if (mode.isNotEmpty()) {
            lines += "Billing mode: $mode"
        }
        val payments = credits["payments"] as? JsonObject
        val paymentsEnabled = (payments?.get("enabled") as? JsonPrimitive)?.booleanOrNull == true
        val min = payments?.string("min_top_up").orEmpty()
        val max = payments?.string("max_top_up").orEmpty()
        if (paymentsEnabled && min.isNotEmpty()) {
            lines += "Card or crypto top-up range: $min to $max USD"
        }
        val oob = try {
            http.get("/api/oob-payments", authenticated = false)
        } catch (_: Exception) {
            null
        }
        if (oob != null && (oob["configured"] as? JsonPrimitive)?.booleanOrNull == true) {
            val paynym = oob.string("paynym").orEmpty()
            val code = oob.string("paynym_payment_code").orEmpty()
            val monero = oob.string("monero_address").orEmpty()
            lines += "Manual top-up is arranged with the operator. PayNym: $paynym. Payment code: $code. Monero: $monero."
        }
        val plans = mutableListOf<PlanChoice>()
        try {
            val listed = http.get("/api/subscriptions/plans", authenticated = true)
            val rows = listed["plans"] as? JsonArray ?: ArkfileHttp.unwrap(listed)["plans"] as? JsonArray
            rows?.forEach { element ->
                val obj = element as? JsonObject ?: return@forEach
                val id = obj.string("plan_id").orEmpty()
                if (id.isNotEmpty()) {
                    val name = obj.string("name").orEmpty().ifEmpty { id }
                    val cents = obj.string("price_usd_cents").orEmpty()
                    plans += PlanChoice(id, if (cents.isEmpty()) name else "$name ($cents cents)")
                }
            }
            val mine = ArkfileHttp.unwrap(http.get("/api/subscriptions/me", authenticated = true))
            val sub = mine["subscription"] as? JsonObject
            if (sub == null) {
                lines += "No paid subscription on this account."
            } else {
                lines += "Subscription: ${sub.string("plan_name").orEmpty()} (${sub.string("status").orEmpty()}), renews ${sub.string("current_period_end").orEmpty()}."
            }
        } catch (err: Exception) {
            lines += err.message ?: "Subscriptions are not available on this server."
        }
        return BillingDesk(lines.joinToString("\n"), plans, paymentsEnabled)
    }

    suspend fun startCheckout(planId: String): String {
        val body = ArkfileHttp.unwrap(http.post(
            "/api/subscriptions/checkout",
            buildJsonObject { put("plan_id", JsonPrimitive(planId)) },
            authenticated = true,
        ))
        return body.string("checkout_url").orEmpty()
    }

    suspend fun startPortal(): String {
        val body = ArkfileHttp.unwrap(http.post("/api/subscriptions/portal", buildJsonObject {}, authenticated = true))
        return body.string("portal_url").orEmpty()
    }

    suspend fun createInvoice(amountUsd: String): Pair<String, String> {
        val body = ArkfileHttp.unwrap(http.post(
            "/api/billing/invoice",
            buildJsonObject { put("amount_usd", JsonPrimitive(amountUsd.trim())) },
            authenticated = true,
        ))
        return (body.string("invoice_id").orEmpty()) to (body.string("checkout_url").orEmpty())
    }

    suspend fun invoiceStatus(invoiceId: String): String {
        return describeInvoiceStatus(invoiceId, invoiceState(invoiceId))
    }

    suspend fun invoiceState(invoiceId: String): String {
        val body = ArkfileHttp.unwrap(http.get("/api/billing/invoice/$invoiceId", authenticated = true))
        return body.string("status").orEmpty()
    }
}

fun isFinalInvoiceStatus(status: String): Boolean {
    return status == "paid" || status == "expired" || status == "failed"
}

fun describeInvoiceStatus(invoiceId: String, status: String): String {
    val detail = when (status) {
        "pending" -> "Waiting for payment. Complete the payment on the payment page. This window updates automatically."
        "confirming" -> "Payment detected. Waiting for network confirmation. This can take from a few minutes to about an hour. Your balance is credited automatically once the payment is confirmed."
        "paid" -> "Payment confirmed. Your balance has been credited."
        "expired" -> "This invoice expired before a payment was confirmed. No balance was credited. If you sent a payment after the invoice expired, contact the administrator."
        "failed" -> "This invoice failed or was refunded. No balance was credited."
        else -> "Checking payment status..."
    }
    return "Invoice $invoiceId is $status. $detail"
}
