package net.arkfile.app.http

object AlphaGuards {
    const val BLOCK_PRODUCTION_HOST = true
    const val PRODUCTION_BLOCK_MESSAGE =
        "This alpha client cannot connect to arkfile.net. Use a local server, test.arkfile.net, or another self-hosted instance."

    fun isProductionHost(host: String): Boolean {
        val name = host.trim().trimEnd('.').lowercase()
        if (name.isEmpty() || name == "test.arkfile.net") {
            return false
        }
        return name == "arkfile.net" || name.endsWith(".arkfile.net")
    }

    fun refuseProduction(host: String) {
        if (BLOCK_PRODUCTION_HOST && isProductionHost(host)) {
            throw IllegalArgumentException(PRODUCTION_BLOCK_MESSAGE)
        }
    }
}
