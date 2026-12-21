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
package eu.europa.ec.eudi.pidissuer.port.input

import arrow.core.nonEmptySetOf
import arrow.core.raise.Raise
import arrow.core.toNonEmptyListOrNull
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.util.Base64
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import eu.europa.ec.eudi.pidissuer.domain.*
import eu.europa.ec.eudi.pidissuer.port.out.attestation.AttestationIssuer
import eu.europa.ec.eudi.pidissuer.port.out.jose.GenerateSignedMetadata
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.toJavaInstant

class GetCredentialIssuerMetaDataTest {
    private val msoMdocConfigurationId = "eu.europa.ec.eudi.pidissuer.mdl.v1"
    private val sdJwtVcConfigurationId = "eu.europa.ec.eudi.pidissuer.pid.v1"

    private val embeddedDisclosurePolicy =
        buildJsonObject {
            put("policy_uri", "https://issuer.example.com/edp/mdl/v1")
            put("policy", "none")
        }

    private fun msoMdocConfiguration(embeddedDisclosurePolicy: EmbeddedDisclosurePolicy? = null): MsoMdocCredentialConfiguration =
        MsoMdocCredentialConfiguration(
            id = CredentialConfigurationId(msoMdocConfigurationId),
            scope = Scope("eu.europa.ec.eudi.pidissuer.mdl"),
            deviceBinding = DeviceBinding.Required.ts3(preferredKeyStorageStatusPeriod = PreferredKeyStorageStatusPeriod(31.days)),
            category = AttestationCategory.Pid,
            validity = 31.days,
            embeddedDisclosurePolicy = embeddedDisclosurePolicy,
            docType = "org.iso.18013.5.1.mdl",
            credentialSigningAlgorithmsSupported = null,
        )

    private fun sdJwtVcConfiguration(embeddedDisclosurePolicy: EmbeddedDisclosurePolicy? = null): SdJwtVcCredentialConfiguration =
        SdJwtVcCredentialConfiguration(
            id = CredentialConfigurationId(sdJwtVcConfigurationId),
            scope = Scope("eu.europa.ec.eudi.pidissuer.pid"),
            display = emptyList(),
            deviceBinding = DeviceBinding.Required.ts3(preferredKeyStorageStatusPeriod = PreferredKeyStorageStatusPeriod(31.days)),
            category = AttestationCategory.Pid,
            validity = 31.days,
            embeddedDisclosurePolicy = embeddedDisclosurePolicy,
            type = SdJwtVcType("eu.europa.ec.eudi.pid"),
            credentialSigningAlgorithmsSupported = nonEmptySetOf(JWSAlgorithm.ES256),
            publicKey = ECKeyGenerator(Curve.P_256).generate(),
            claims = emptyList(),
        )

    private fun attestationIssuer(configuration: CredentialConfiguration): AttestationIssuer =
        object : AttestationIssuer {
            override val configuration: CredentialConfiguration = configuration

            context(raise: Raise<IssueCredentialError>, authorizationContext: AuthorizationContext)
            override suspend fun invoke(request: AuthorizedCredentialRequest): CredentialResponse =
                throw UnsupportedOperationException("not used")
        }

    private fun unsignedCredentialConfigurations(configurations: List<CredentialConfiguration>): JsonObject {
        val credentialIssuerMetaData =
            CredentialIssuerMetaData(
                id = checkNotNull(HttpsUrl.of("https://issuer.example.com")),
                authorizationServers = emptyList(),
                credentialEndPoint = checkNotNull(HttpsUrl.of("https://issuer.example.com/credential")),
                batchCredentialIssuance = BatchCredentialIssuance.NotSupported,
                credentialRequestEncryption = CredentialRequestEncryption.NotSupported,
                credentialResponseEncryption = CredentialResponseEncryption.NotSupported,
                attestationIssuers = checkNotNull(configurations.toNonEmptyListOrNull()).map(::attestationIssuer),
                preferredClientStatusPeriod = PreferredClientStatusPeriod(31.days),
                registrationCertificate = registrationCertificate,
            )
        val generateSignedMetadata = GenerateSignedMetadata { error("not used") }
        return GetCredentialIssuerMetaData(credentialIssuerMetaData, generateSignedMetadata).unsigned().credentialConfigurationsSupported
    }

    companion object {
        private val registrationCertificate: Wrprc = buildRegistrationCertificate()

        private fun buildRegistrationCertificate(): Wrprc {
            val ecKey = ECKeyGenerator(Curve.P_256).generate()
            val keyPair = ecKey.toKeyPair()
            val now = Clock.System.now()
            val subject = X500Name("CN=eudi-pid-issuer-test")
            val certificateHolder =
                JcaX509v3CertificateBuilder(
                    subject,
                    BigInteger.ONE,
                    Date.from((now - 1.days).toJavaInstant()),
                    Date.from((now + 365.days).toJavaInstant()),
                    subject,
                    keyPair.public,
                ).build(JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.private))
            val certificate = JcaX509CertificateConverter().getCertificate(certificateHolder)
            val jwt =
                SignedJWT(
                    JWSHeader
                        .Builder(JWSAlgorithm.ES256)
                        .type(JOSEObjectType(ETSI119475.WALLET_RELYING_PARTY_REGISTRATION_CERTIFICATE_TYPE))
                        .x509CertChain(listOf(Base64.encode(certificate.encoded)))
                        .build(),
                    JWTClaimsSet.Builder().build(),
                )
            jwt.sign(ECDSASigner(ecKey))
            return Wrprc.tryParse(jwt.serialize())
        }
    }

    @Test
    fun `mso_mdoc credential configuration without embedded disclosure policy omits embedded_disclosure_policy`() {
        val json = unsignedCredentialConfigurations(listOf(msoMdocConfiguration()))[msoMdocConfigurationId]!!.jsonObject

        assertEquals(MSO_MDOC_FORMAT.value, json["format"]?.jsonPrimitive?.content)
        assertNull(json["embedded_disclosure_policy"])
    }

    @Test
    fun `mso_mdoc credential configuration with embedded disclosure policy sets embedded_disclosure_policy`() {
        val json =
            unsignedCredentialConfigurations(
                listOf(msoMdocConfiguration(embeddedDisclosurePolicy)),
            )[msoMdocConfigurationId]!!.jsonObject

        assertEquals(MSO_MDOC_FORMAT.value, json["format"]?.jsonPrimitive?.content)
        assertEquals(embeddedDisclosurePolicy, json["embedded_disclosure_policy"])
    }

    @Test
    fun `sd_jwt_vc credential configuration without embedded disclosure policy omits embedded_disclosure_policy`() {
        val json = unsignedCredentialConfigurations(listOf(sdJwtVcConfiguration()))[sdJwtVcConfigurationId]!!.jsonObject

        assertEquals(SD_JWT_VC_FORMAT.value, json["format"]?.jsonPrimitive?.content)
        assertNull(json["embedded_disclosure_policy"])
    }

    @Test
    fun `sd_jwt_vc credential configuration with embedded disclosure policy sets embedded_disclosure_policy`() {
        val json =
            unsignedCredentialConfigurations(
                listOf(sdJwtVcConfiguration(embeddedDisclosurePolicy)),
            )[sdJwtVcConfigurationId]!!.jsonObject

        assertEquals(SD_JWT_VC_FORMAT.value, json["format"]?.jsonPrimitive?.content)
        assertEquals(embeddedDisclosurePolicy, json["embedded_disclosure_policy"])
    }
}
