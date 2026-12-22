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
package eu.europa.ec.eudi.pidissuer

import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import org.springframework.mock.env.MockEnvironment
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class IssuerEnvironmentExtensionsTest {
    @Nested
    inner class EmbeddedDisclosurePolicyTest {
        private val prefix = "issuer.mdl"

        @Test
        fun `returns null when no embedded disclosure policy is configured`() {
            val env = MockEnvironment()
            assertNull(env.embeddedDisclosurePolicy(prefix))
        }

        @Test
        fun `deserializes the configured embedded disclosure policy as a JsonObject`() {
            val env =
                MockEnvironment().withProperty(
                    "$prefix.embeddedDisclosurePolicy",
                    """{"policy_uri":"https://issuer.example.com/edp/mdl/v1","policy":"none"}""",
                )
            val expected =
                buildJsonObject {
                    put("policy_uri", "https://issuer.example.com/edp/mdl/v1")
                    put("policy", "none")
                }
            assertEquals(expected, env.embeddedDisclosurePolicy(prefix))
        }

        @Test
        fun `fails when the configured embedded disclosure policy is not valid JSON`() {
            val env = MockEnvironment().withProperty("$prefix.embeddedDisclosurePolicy", """{"policy_uri": """)
            assertFailsWith<IllegalStateException> { env.embeddedDisclosurePolicy(prefix) }
        }

        @Test
        fun `fails when the configured embedded disclosure policy is not a JSON object`() {
            val env = MockEnvironment().withProperty("$prefix.embeddedDisclosurePolicy", """["none"]""")
            assertFailsWith<IllegalStateException> { env.embeddedDisclosurePolicy(prefix) }
        }

        @Test
        fun `fails when the configured embedded disclosure policy is null`() {
            val env = MockEnvironment().withProperty("$prefix.embeddedDisclosurePolicy", "null")
            assertFailsWith<IllegalStateException> { env.embeddedDisclosurePolicy(prefix) }
        }
    }
}
