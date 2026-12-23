package net.arkfile.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import net.arkfile.app.http.ArkfileHttp

private data class SitePage(
    val title: String,
    val intro: String,
    val sections: List<SiteSection>,
)

private data class SiteSection(val heading: String, val paragraphs: List<String>)

@Composable
fun DocumentPane(
    serverUrl: String,
    path: String,
    onBack: () -> Unit,
    onOpenPage: (String) -> Unit,
) {
    var page by remember(serverUrl, path) { mutableStateOf<SitePage?>(null) }
    var failed by remember(serverUrl, path) { mutableStateOf(false) }
    LaunchedEffect(serverUrl, path) {
        failed = false
        page = null
        page = try {
            val html = withContext(Dispatchers.IO) {
                ArkfileHttp(serverUrl.trim()).getOctet("/$path", authenticated = false).toString(Charsets.UTF_8)
            }
            parseSitePage(html)
        } catch (_: Exception) {
            failed = true
            null
        }
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(Depth1)
            .navigationBarsPadding()
            .imePadding()
            .verticalScroll(rememberScrollState()),
    ) {
        Column(
            modifier = Modifier
                .widthIn(max = 740.dp)
                .fillMaxWidth()
                .padding(start = 24.dp, end = 24.dp, bottom = 40.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp),
        ) {
            Column(Modifier.padding(top = 8.dp, bottom = 8.dp).clickable(onClick = onBack)) {
                Text("Arkfile", color = Biolum, fontSize = 28.sp, fontWeight = FontWeight.Bold)
                Text("Private File Vault", color = Foam2, fontSize = 14.sp)
            }
            if (failed) {
                Text("Could not load this page from the server.", color = Coral)
            } else if (page == null) {
                Text("Loading...", color = Phosphor)
            } else {
                Text(page!!.title, color = Salt, fontSize = 28.sp, fontWeight = FontWeight.Bold)
                if (page!!.intro.isNotEmpty()) {
                    Text(
                        page!!.intro,
                        color = Foam2,
                        fontSize = 15.sp,
                        lineHeight = 22.sp,
                        modifier = Modifier.padding(bottom = 8.dp),
                    )
                }
                page!!.sections.forEach { section ->
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(
                            section.heading,
                            color = Salt,
                            fontSize = 18.sp,
                            fontWeight = FontWeight.Bold,
                            lineHeight = 24.sp,
                            modifier = Modifier.padding(start = 12.dp),
                        )
                        section.paragraphs.forEach { paragraph ->
                            Text(paragraph, color = Foam1.copy(alpha = 0.86f), fontSize = 15.sp, lineHeight = 24.sp)
                        }
                    }
                }
            }
            Text(
                "← Back to Arkfile",
                color = Foam1,
                fontSize = 14.sp,
                textDecoration = TextDecoration.Underline,
                modifier = Modifier.padding(top = 8.dp).clickable(onClick = onBack),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                relatedPages(path).forEach { (label, target) ->
                    Text(
                        label,
                        color = Foam1,
                        fontSize = 14.sp,
                        textDecoration = TextDecoration.Underline,
                        modifier = Modifier.clickable { onOpenPage(target) },
                    )
                }
            }
        }
    }
}

private fun relatedPages(path: String): List<Pair<String, String>> = when (path) {
    "faq.html" -> listOf("Terms and Conditions" to "terms.html", "Privacy Policy" to "privacy.html")
    "privacy.html" -> listOf("Terms and Conditions" to "terms.html", "FAQ" to "faq.html")
    else -> listOf("Privacy Policy" to "privacy.html", "FAQ" to "faq.html")
}

private fun parseSitePage(html: String): SitePage {
    val title = firstTag(html, "h1") ?: "Arkfile"
    val intro = Regex("""<p class="faq-intro">(.*?)</p>""", RegexOption.DOT_MATCHES_ALL)
        .find(html)
        ?.let { decodeHtml(it.groupValues[1]) }
        .orEmpty()
    val sections = Regex("""<section class="faq-section">(.*?)</section>""", RegexOption.DOT_MATCHES_ALL)
        .findAll(html)
        .map { match ->
            val body = match.groupValues[1]
            val heading = Regex("""<h2[^>]*>(.*?)</h2>""", RegexOption.DOT_MATCHES_ALL)
                .find(body)
                ?.let { decodeHtml(it.groupValues[1]) }
                .orEmpty()
            val paragraphs = Regex("""<p>(.*?)</p>""", RegexOption.DOT_MATCHES_ALL)
                .findAll(body)
                .map { decodeHtml(it.groupValues[1]) }
                .filter { it.isNotEmpty() }
                .toList()
            SiteSection(heading, paragraphs)
        }
        .filter { it.heading.isNotEmpty() }
        .toList()
    return SitePage(title, intro, sections)
}

private fun firstTag(html: String, tag: String): String? {
    return Regex("""<$tag[^>]*>(.*?)</$tag>""", RegexOption.DOT_MATCHES_ALL)
        .find(html)
        ?.let { decodeHtml(it.groupValues[1]) }
}

private fun decodeHtml(raw: String): String {
    val noTags = raw.replace(Regex("<[^>]+>"), " ")
    return noTags
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
        .replace(Regex("\\s+"), " ")
        .trim()
}
