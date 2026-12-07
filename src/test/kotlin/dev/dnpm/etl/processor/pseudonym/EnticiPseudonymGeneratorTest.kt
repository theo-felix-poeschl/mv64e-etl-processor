package dev.dnpm.etl.processor.pseudonym

import dev.dnpm.etl.processor.config.AppFhirConfig
import dev.dnpm.etl.processor.config.EnticiConfigProperties
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.hl7.fhir.r4.model.Identifier
import org.hl7.fhir.r4.model.Parameters
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.springframework.core.retry.RetryPolicy
import org.springframework.core.retry.RetryTemplate
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.test.web.client.ExpectedCount
import org.springframework.test.web.client.MockRestServiceServer
import org.springframework.test.web.client.match.MockRestRequestMatchers.content
import org.springframework.test.web.client.match.MockRestRequestMatchers.header
import org.springframework.test.web.client.match.MockRestRequestMatchers.jsonPath
import org.springframework.test.web.client.match.MockRestRequestMatchers.method
import org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo
import org.springframework.test.web.client.response.MockRestResponseCreators.withStatus
import org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess
import org.springframework.web.client.RestTemplate

class EnticiPseudonymGeneratorTest {
    private lateinit var mockRestServiceServer: MockRestServiceServer
    private lateinit var generator: EnticiPseudonymGenerator

    private val configProperties =
        EnticiConfigProperties(
            uri = "https://trustcenter.example/entitylist/psn-service",
            patientIdentifierSystem = "urn:fdc:example.de:sap",
            tokenEndpoint = "https://keycloak.example/auth/realms/trustcenter/protocol/openid-connect/token",
            clientId = "etl-processor",
            clientSecret = "s3cr+t&x",
        )

    @BeforeEach
    fun setup() {
        val restTemplate = RestTemplate()
        val retryTemplate = RetryTemplate(RetryPolicy.builder().maxRetries(0).build())

        this.mockRestServiceServer = MockRestServiceServer.createServer(restTemplate)
        this.generator = EnticiPseudonymGenerator(configProperties, retryTemplate, restTemplate, AppFhirConfig())
    }

    private fun expectToken(
        token: String,
        count: ExpectedCount = ExpectedCount.once(),
    ) {
        mockRestServiceServer
            .expect(count, requestTo(configProperties.tokenEndpoint!!))
            .andExpect(method(HttpMethod.POST))
            .andExpect(header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED_VALUE))
            .andExpect(
                content().string(
                    "grant_type=client_credentials&client_id=etl-processor&client_secret=s3cr%2Bt%26x",
                ),
            ).andRespond(
                withSuccess(
                    """{"access_token":"$token","expires_in":300,"token_type":"Bearer"}""",
                    MediaType.APPLICATION_JSON,
                ),
            )
    }

    private fun expectPseudonymize(
        token: String,
        pseudonym: String,
    ) {
        mockRestServiceServer
            .expect(requestTo("https://trustcenter.example/entitylist/psn-service/\$pseudonymize"))
            .andExpect(method(HttpMethod.POST))
            .andExpect(header(HttpHeaders.AUTHORIZATION, "Bearer $token"))
            .andExpect(jsonPath("$.resourceType").value("Parameters"))
            .andExpect(jsonPath("$.parameter[0].name").value("identifier"))
            .andExpect(jsonPath("$.parameter[0].valueIdentifier.system").value("urn:fdc:example.de:sap"))
            .andExpect(jsonPath("$.parameter[0].valueIdentifier.value").value("31001"))
            .andExpect(jsonPath("$.parameter[1].name").value("resourceType"))
            .andExpect(jsonPath("$.parameter[1].valueCode").value("Patient"))
            .andRespond(
                withSuccess(
                    """
                    {
                      "resourceType": "Parameters",
                      "parameter": [
                        {
                          "name": "pseudonym",
                          "valueIdentifier": { "system": "urn:trustcenter:psn", "value": "$pseudonym" }
                        }
                      ]
                    }
                    """.trimIndent(),
                    MediaType.parseMediaType("application/fhir+json"),
                ),
            )
    }

    @Test
    fun shouldRequestTokenAndPseudonym() {
        expectToken("token-1")
        expectPseudonymize("token-1", "PSN-4711")

        assertThat(generator.generate("31001")).isEqualTo("PSN-4711")
        mockRestServiceServer.verify()
    }

    @Test
    fun shouldReuseCachedToken() {
        expectToken("token-1", ExpectedCount.once())
        expectPseudonymize("token-1", "PSN-1")
        expectPseudonymize("token-1", "PSN-2")

        assertThat(generator.generate("31001")).isEqualTo("PSN-1")
        assertThat(generator.generate("31001")).isEqualTo("PSN-2")
        mockRestServiceServer.verify()
    }

    @Test
    fun shouldRefreshTokenOnUnauthorized() {
        expectToken("old-token")
        mockRestServiceServer
            .expect(requestTo("https://trustcenter.example/entitylist/psn-service/\$pseudonymize"))
            .andExpect(header(HttpHeaders.AUTHORIZATION, "Bearer old-token"))
            .andRespond(withStatus(HttpStatus.UNAUTHORIZED))
        expectToken("new-token")
        expectPseudonymize("new-token", "PSN-4711")

        assertThat(generator.generate("31001")).isEqualTo("PSN-4711")
        mockRestServiceServer.verify()
    }

    @Test
    fun shouldFailOnRejectedClientCredentials() {
        mockRestServiceServer
            .expect(requestTo(configProperties.tokenEndpoint!!))
            .andRespond(
                withStatus(HttpStatus.UNAUTHORIZED)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body("""{"error":"invalid_client"}"""),
            )

        assertThatThrownBy { generator.generate("31001") }
            .isInstanceOf(PseudonymRequestFailed::class.java)
    }

    @Test
    fun shouldNotAcceptMissingConfiguration() {
        assertThatThrownBy {
            EnticiPseudonymGenerator(
                configProperties.copy(clientSecret = null),
                RetryTemplate(RetryPolicy.builder().maxRetries(0).build()),
                RestTemplate(),
                AppFhirConfig(),
            )
        }.isInstanceOf(IllegalArgumentException::class.java)
    }

    @Test
    fun shouldExtractIdentifierWithOtherSystemAsFallback() {
        val response =
            Parameters().apply {
                addParameter().setName("identifier").setValue(Identifier().setSystem("urn:fdc:example.de:sap").setValue("31001"))
                addParameter().setName("result").setValue(Identifier().setSystem("urn:trustcenter:psn").setValue("PSN-XYZ"))
            }

        assertThat(EnticiPseudonymGenerator.extractPseudonym(response, "31001", "urn:fdc:example.de:sap"))
            .isEqualTo("PSN-XYZ")
    }

    @Test
    fun shouldNeverReturnOriginalValue() {
        val response =
            Parameters().apply {
                addParameter().setName("identifier").setValue(Identifier().setSystem("urn:fdc:example.de:sap").setValue("31001"))
            }

        assertThatThrownBy { EnticiPseudonymGenerator.extractPseudonym(response, "31001", "urn:fdc:example.de:sap") }
            .isInstanceOf(PseudonymRequestFailed::class.java)
    }

    @Test
    fun shouldGenerateRandomGenomDeTan() {
        val tan1 = generator.generateGenomDeTan("31001")
        val tan2 = generator.generateGenomDeTan("31001")

        assertThat(tan1).hasSize(64).isNotEqualTo(tan2)
    }
}
