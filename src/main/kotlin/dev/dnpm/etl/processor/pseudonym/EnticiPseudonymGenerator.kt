package dev.dnpm.etl.processor.pseudonym

import dev.dnpm.etl.processor.config.AppFhirConfig
import dev.dnpm.etl.processor.config.EnticiConfigProperties
import org.hl7.fhir.r4.model.CodeType
import org.hl7.fhir.r4.model.Identifier
import org.hl7.fhir.r4.model.Parameters
import org.hl7.fhir.r4.model.PrimitiveType
import org.hl7.fhir.r4.model.Type
import org.slf4j.LoggerFactory
import org.springframework.core.retry.RetryTemplate
import org.springframework.http.HttpEntity
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.MediaType
import org.springframework.web.client.HttpClientErrorException
import org.springframework.web.client.RestTemplate
import org.springframework.web.client.postForObject
import org.springframework.web.util.UriComponentsBuilder
import java.net.URI
import java.net.URLEncoder
import java.time.Clock
import java.time.Instant
import kotlin.text.Charsets.UTF_8

/**
 * Pseudonymisierung über Entici (Trustcenter psn-service).
 *
 * Holt per OAuth2 Client Credentials ein Access Token (z.B. von Keycloak), cached es bis kurz vor Ablauf
 * und ruft damit `<uri>/$pseudonymize` mit einer FHIR-Parameters-Ressource auf.
 */
class EnticiPseudonymGenerator(
    private val configProperties: EnticiConfigProperties,
    private val retryTemplate: RetryTemplate,
    private val restTemplate: RestTemplate,
    appFhirConfig: AppFhirConfig,
    private val clock: Clock = Clock.systemUTC(),
) : Generator {
    private val logger = LoggerFactory.getLogger(EnticiPseudonymGenerator::class.java)
    private val fhirContext = appFhirConfig.fhirContext()
    private val tanFallbackGenerator = AnonymizingGenerator()

    private val pseudonymizeUri: URI =
        UriComponentsBuilder
            .fromUriString(required(configProperties.uri, "uri"))
            .pathSegment("\$pseudonymize")
            .build()
            .toUri()
    private val patientIdentifierSystem = required(configProperties.patientIdentifierSystem, "patient-identifier-system")
    private val tokenEndpoint = required(configProperties.tokenEndpoint, "token-endpoint")
    private val clientId = required(configProperties.clientId, "client-id")
    private val clientSecret = required(configProperties.clientSecret, "client-secret")

    @Volatile
    private var cachedToken: AccessToken? = null

    init {
        logger.warn(
            "Entici bietet keine Vorgangsnummern (genomDE TAN) an - es werden zufällige TANs erzeugt, " +
                "die keinem Patienten zugeordnet werden können.",
        )
    }

    override fun generate(id: String): String =
        execute {
            retryTemplate.execute { requestPseudonym(id) }
                ?: throw PseudonymRequestFailed("No pseudonym returned from Entici")
        }

    override fun generateGenomDeTan(id: String): String = tanFallbackGenerator.generateGenomDeTan(id)

    private fun requestPseudonym(id: String): String =
        try {
            postPseudonymize(id, accessToken())
        } catch (e: HttpClientErrorException.Unauthorized) {
            // Token evtl. vorzeitig ungültig geworden - einmal mit neuem Token versuchen
            logger.debug("Entici rejected access token, requesting a new one", e)
            invalidateToken()
            postPseudonymize(id, accessToken())
        }

    private fun postPseudonymize(
        id: String,
        token: String,
    ): String {
        val requestBody =
            Parameters().apply {
                addParameter()
                    .setName("identifier")
                    .setValue(Identifier().setSystem(patientIdentifierSystem).setValue(id))
                addParameter()
                    .setName("resourceType")
                    .setValue(CodeType(configProperties.resourceType))
            }

        val headers =
            HttpHeaders().apply {
                contentType = FHIR_JSON
                accept = listOf(FHIR_JSON, MediaType.APPLICATION_JSON)
                setBearerAuth(token)
            }

        val response =
            restTemplate.exchange(
                pseudonymizeUri,
                HttpMethod.POST,
                HttpEntity(fhirContext.newJsonParser().encodeResourceToString(requestBody), headers),
                String::class.java,
            )

        val body =
            response.body?.takeIf { it.isNotBlank() }
                ?: throw PseudonymRequestFailed("Empty response from Entici")

        val result = fhirContext.newJsonParser().parseResource(Parameters::class.java, body)
        return GpasPseudonymGenerator.sanitizeValue(extractPseudonym(result, id, patientIdentifierSystem))
    }

    private fun accessToken(): String {
        cachedToken?.takeIf { it.isValidAt(clock.instant()) }?.let { return it.value }

        synchronized(this) {
            cachedToken?.takeIf { it.isValidAt(clock.instant()) }?.let { return it.value }
            val token = fetchToken()
            cachedToken = token
            return token.value
        }
    }

    private fun invalidateToken() {
        cachedToken = null
    }

    private fun fetchToken(): AccessToken {
        val form =
            buildMap {
                put("grant_type", "client_credentials")
                put("client_id", clientId)
                put("client_secret", clientSecret)
                configProperties.scope?.takeIf { it.isNotBlank() }?.let { put("scope", it) }
            }.entries.joinToString("&") { (key, value) -> "${encode(key)}=${encode(value)}" }

        val headers =
            HttpHeaders().apply {
                contentType = MediaType.APPLICATION_FORM_URLENCODED
                accept = listOf(MediaType.APPLICATION_JSON)
            }

        val response =
            try {
                restTemplate.postForObject<Map<String, Any?>>(tokenEndpoint, HttpEntity(form, headers))
            } catch (e: HttpClientErrorException) {
                throw PseudonymRequestFailed(
                    "Entici: Token-Anfrage abgelehnt (${e.statusCode}) - Client-ID/Secret/Realm prüfen",
                    e,
                )
            }

        val accessToken =
            (response?.get("access_token") as? String)?.takeIf { it.isNotBlank() }
                ?: throw PseudonymRequestFailed("Entici: Kein access_token in der Token-Antwort")
        val expiresIn = (response?.get("expires_in") as? Number)?.toLong() ?: DEFAULT_EXPIRES_IN_SECONDS
        // etwas vor Ablauf erneuern, damit das Token nicht während eines Requests abläuft
        val safetyMargin = minOf(TOKEN_REFRESH_MARGIN_SECONDS, expiresIn / 2)

        return AccessToken(accessToken, clock.instant().plusSeconds(expiresIn - safetyMargin))
    }

    private fun <T> execute(action: () -> T): T =
        try {
            action()
        } catch (e: PseudonymRequestFailed) {
            throw e
        } catch (e: Exception) {
            val cause = e.cause as? PseudonymRequestFailed
            if (null != cause) throw cause
            throw PseudonymRequestFailed("Entici request failed: ${e.message}", e)
        }

    companion object {
        private val FHIR_JSON = MediaType.parseMediaType("application/fhir+json")
        private const val DEFAULT_EXPIRES_IN_SECONDS = 60L
        private const val TOKEN_REFRESH_MARGIN_SECONDS = 30L

        private fun required(
            value: String?,
            name: String,
        ): String =
            value?.takeIf { it.isNotBlank() }
                ?: throw IllegalArgumentException("Entici: '${EnticiConfigProperties.NAME}.$name' must be configured")

        private fun encode(value: String): String = URLEncoder.encode(value, UTF_8)

        /**
         * Sucht das Pseudonym in der Entici-Antwort:
         * 1. Parameter (oder Part) mit Namen `pseudonym`
         * 2. sonst der erste Identifier, dessen System nicht das System der Original-ID ist
         *
         * Der Originalwert wird nie als Pseudonym zurückgegeben.
         */
        internal fun extractPseudonym(
            result: Parameters,
            originalValue: String,
            originalSystem: String,
        ): String {
            val candidates = result.parameter.flatMap { listOf(it) + it.part }

            val named =
                candidates
                    .filter { it.name.equals("pseudonym", ignoreCase = true) }
                    .mapNotNull { valueAsString(it.value) }
                    .firstOrNull { it.isNotBlank() && it != originalValue }
            if (null != named) return named

            val identifier =
                candidates
                    .mapNotNull { it.value as? Identifier }
                    .firstOrNull { it.system != originalSystem && !it.value.isNullOrBlank() && it.value != originalValue }
                    ?.value
            if (null != identifier) return identifier

            throw PseudonymRequestFailed("No pseudonym found in Entici response")
        }

        private fun valueAsString(value: Type?): String? =
            when (value) {
                is Identifier -> value.value
                is PrimitiveType<*> -> value.valueAsString
                else -> null
            }
    }
}

private data class AccessToken(
    val value: String,
    val expiresAt: Instant,
) {
    fun isValidAt(now: Instant): Boolean = now.isBefore(expiresAt)
}
