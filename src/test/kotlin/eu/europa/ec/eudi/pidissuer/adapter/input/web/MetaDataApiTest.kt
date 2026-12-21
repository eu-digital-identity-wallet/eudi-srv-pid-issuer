/*
 * Copyright (c) 2023-2026 European Commission
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package eu.europa.ec.eudi.pidissuer.adapter.input.web

import eu.europa.ec.eudi.pidissuer.PidIssuerApplicationTest
import eu.europa.ec.eudi.pidissuer.adapter.out.json.jsonSupport
import eu.europa.ec.eudi.pidissuer.expectNoContentSecurityPolicy
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import org.junit.jupiter.api.assertInstanceOf
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.context.ApplicationContext
import org.springframework.http.MediaType
import org.springframework.test.context.TestPropertySource
import org.springframework.test.web.reactive.server.WebTestClient
import org.springframework.test.web.reactive.server.expectBody
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

@PidIssuerApplicationTest
@TestPropertySource(
    properties = [
        """issuer.learningCredential.embeddedDisclosurePolicy={"policy_uri":"https://issuer.example.com/edp/lc/v1","policy":"none"}""",
    ],
)
internal class MetaDataApiTest {
    @Autowired
    private lateinit var applicationContext: ApplicationContext

    private fun client(): WebTestClient =
        WebTestClient
            .bindToApplicationContext(applicationContext)
            .configureClient()
            .build()

    private val applicationJwt = MediaType("application", "jwt")

    @Test
    fun `returns signed credential issuer metadata when accept header is ANY`() =
        runTest {
            client()
                .get()
                .uri { it.path(MetaDataApi.WELL_KNOWN_OPENID_CREDENTIAL_ISSUER).build() }
                .accept(MediaType.ALL)
                .exchange()
                .expectNoContentSecurityPolicy()
                .expectStatus()
                .isOk()
                .expectHeader()
                .contentType(applicationJwt)
                .expectBody<String>()
        }

    @Test
    fun `returns signed credential issuer metadata when accept header is empty`() =
        runTest {
            client()
                .get()
                .uri { it.path(MetaDataApi.WELL_KNOWN_OPENID_CREDENTIAL_ISSUER).build() }
                .exchange()
                .expectNoContentSecurityPolicy()
                .expectStatus()
                .isOk()
                .expectHeader()
                .contentType(applicationJwt)
                .expectBody<String>()
        }

    @Test
    fun `returns signed credential issuer metadata when accept header is JWT`() =
        runTest {
            client()
                .get()
                .uri { it.path(MetaDataApi.WELL_KNOWN_OPENID_CREDENTIAL_ISSUER).build() }
                .accept(applicationJwt)
                .exchange()
                .expectNoContentSecurityPolicy()
                .expectStatus()
                .isOk()
                .expectHeader()
                .contentType(applicationJwt)
                .expectBody<String>()
        }

    @Test
    fun `returns unsigned credential issuer metadata when accept header is Json`() =
        runTest {
            client()
                .get()
                .uri { it.path(MetaDataApi.WELL_KNOWN_OPENID_CREDENTIAL_ISSUER).build() }
                .accept(MediaType.APPLICATION_JSON)
                .exchange()
                .expectNoContentSecurityPolicy()
                .expectHeader()
                .contentType(MediaType.APPLICATION_JSON)
                .expectBody<String>()
        }

    private fun WebTestClient.getCredentialConfigurationsSupported(): JsonObject {
        val body =
            get()
                .uri { it.path(MetaDataApi.WELL_KNOWN_OPENID_CREDENTIAL_ISSUER).build() }
                .accept(MediaType.APPLICATION_JSON)
                .exchange()
                .expectNoContentSecurityPolicy()
                .expectStatus()
                .isOk()
                .expectHeader()
                .contentType(MediaType.APPLICATION_JSON)
                .expectBody<String>()
                .returnResult()
                .responseBody
                .orEmpty()

        val credentialIssuerMetaData = jsonSupport.decodeFromString<JsonObject>(body)
        return assertInstanceOf<JsonObject>(credentialIssuerMetaData["credential_configurations_supported"])
    }

    @Test
    fun `unsigned metadata includes embedded_disclosure_policy when configured`() =
        runTest {
            val learningCredentialConfigurationSupport = client().getCredentialConfigurationsSupported()[LEARNING_CREDENTIAL]
            assertInstanceOf<JsonObject>(learningCredentialConfigurationSupport)
            assertEquals(learningCredentialEdp, learningCredentialConfigurationSupport.jsonObject["embedded_disclosure_policy"])
        }

    @Test
    fun `unsigned metadata omits embedded_disclosure_policy  when not configured`() =
        runTest {
            val pidCredentialConfigurationSupport = client().getCredentialConfigurationsSupported()[PID_SD_JWT_VC]
            assertInstanceOf<JsonObject>(pidCredentialConfigurationSupport)

            assertNull(pidCredentialConfigurationSupport["embedded_disclosure_policy"])
        }

    private companion object {
        const val PID_SD_JWT_VC = "eu.europa.ec.eudi.pid_vc_sd_jwt"
        const val LEARNING_CREDENTIAL = "urn:eu.europa.ec.eudi:learning:credential:1:dc+sd-jwt-compact"

        val learningCredentialEdp =
            buildJsonObject {
                put("policy_uri", "https://issuer.example.com/edp/lc/v1")
                put("policy", "none")
            }
    }
}
