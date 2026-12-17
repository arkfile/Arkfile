package net.arkfile.app.crypto

data class PasswordCheck(
    val meetsRequirement: Boolean,
    val reasons: List<String>,
)

fun validatePassword(password: String, minLength: Int, maxLength: Int, minClasses: Int, specialChars: String): PasswordCheck {
    val length = password.utf8().size
    if (maxLength > 0 && length > maxLength) {
        return PasswordCheck(false, listOf("Password too long: $length characters (maximum $maxLength)"))
    }
    var hasUpper = false
    var hasLower = false
    var hasNumber = false
    var hasSpecial = false
    var index = 0
    while (index < password.length) {
        val code = password.codePointAt(index)
        index += Character.charCount(code)
        when {
            code in 'A'.code..'Z'.code -> hasUpper = true
            code in 'a'.code..'z'.code -> hasLower = true
            code in '0'.code..'9'.code -> hasNumber = true
            specialChars.contains(Character.toChars(code).concatToString()) -> hasSpecial = true
        }
    }
    var classCount = 0
    if (hasUpper) classCount += 1
    if (hasLower) classCount += 1
    if (hasNumber) classCount += 1
    if (hasSpecial) classCount += 1
    val reasons = mutableListOf<String>()
    if (length < minLength) {
        reasons += "Add ${minLength - length} more characters (currently $length/$minLength)"
    }
    if (classCount < minClasses) {
        val missing = mutableListOf<String>()
        if (!hasUpper) missing += "uppercase (A-Z)"
        if (!hasLower) missing += "lowercase (a-z)"
        if (!hasNumber) missing += "number (0-9)"
        if (!hasSpecial) missing += "special character"
        reasons += "Need $minClasses character classes, have $classCount"
        if (missing.isNotEmpty()) {
            reasons += "Missing: ${missing.joinToString(", ")}"
        }
    }
    return PasswordCheck(reasons.isEmpty(), reasons)
}

fun validateCustomPassword(password: String): PasswordCheck {
    val rules = ActiveCrypto.passwords
    return validatePassword(
        password,
        rules.minCustomPasswordLength,
        rules.maxPasswordLength,
        rules.minCharacterClassesRequired,
        rules.specialCharacters,
    )
}

fun validateSharePassword(password: String): PasswordCheck {
    val rules = ActiveCrypto.passwords
    return validatePassword(
        password,
        rules.minSharePasswordLength,
        rules.maxPasswordLength,
        rules.minCharacterClassesRequired,
        rules.specialCharacters,
    )
}

fun validateAccountPassword(password: String): PasswordCheck {
    val rules = ActiveCrypto.passwords
    return validatePassword(
        password,
        rules.minAccountPasswordLength,
        rules.maxPasswordLength,
        rules.minCharacterClassesRequired,
        rules.specialCharacters,
    )
}

private val usernamePattern = Regex("^[a-z0-9_\\-.,]{10,50}$")
private const val USERNAME_SYMBOLS = "._-,"

fun validateUsername(username: String): String? {
    if (username.isEmpty()) {
        return "username cannot be empty"
    }
    val length = username.utf8().size
    if (length < 10) {
        return "username must be at least 10 characters"
    }
    if (length > 50) {
        return "username must be at most 50 characters"
    }
    for (ch in username) {
        val ok = ch in 'a'..'z' || ch in '0'..'9' || ch == '_' || ch == '-' || ch == '.' || ch == ','
        if (!ok) {
            return "username can only contain lowercase letters, digits, and . _ - ,"
        }
    }
    if (!usernamePattern.matches(username)) {
        return "username can only contain lowercase letters, digits, and . _ - ,"
    }
    val edges = listOf('.', ',', '-', '_')
    if (edges.any { username.startsWith(it) || username.endsWith(it) }) {
        return "username cannot start or end with . _ - ,"
    }
    for (i in 0 until username.length - 1) {
        if (USERNAME_SYMBOLS.contains(username[i]) && USERNAME_SYMBOLS.contains(username[i + 1])) {
            return "username cannot contain consecutive special characters"
        }
    }
    return null
}
