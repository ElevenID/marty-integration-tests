package com.elevenid.marty.wallet

import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import eu.europa.ec.eudi.openid4vci.CredentialIssuanceError.AccessTokenRequestFailed
import java.net.URI
import java.security.Signature
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class WalletIssuanceServiceTest {
    @Test
    fun `token exchange diagnostics preserve route class and rejection without private material`() {
        val inputs = listOf(
            Triple("/v1/issuance/token?code=private", "invalid_grant", "issuance-path-invalid-grant"),
            Triple(
                "/realms/private/protocol/openid-connect/token",
                "Token request failed with 404 Not Found",
                "federation-path-http-404",
            ),
            Triple("/unrecognized/private", "private_error", "other-path-unclassified"),
            Triple(
                "/v1/issuance/token/additional",
                "Token request failed with 503 Service Unavailable",
                "other-path-http-server-error",
            ),
        )
        for ((path, error, expected) in inputs) {
            val actual = WalletIssuanceService.tokenExchangeDiagnostic(
                URI("https://private.example$path"),
                AccessTokenRequestFailed(error, "private description"),
            )
            assertEquals("token-exchange-$expected", actual)
        }
    }

    @Test
    fun `holder proof callback returns JCA DER ECDSA signature`() {
        val key = ECKeyGenerator(Curve.P_256).generate()
        val payload = "current-eudi-holder-proof".encodeToByteArray()

        val signature = WalletIssuanceService.derEncodedEcdsaSignature(key, payload)

        assertTrue(signature.isNotEmpty())
        assertTrue(signature.first() == 0x30.toByte(), "ECDSA signature is not a DER sequence")
        assertTrue(
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(key.toECPublicKey())
                update(payload)
                verify(signature)
            },
        )
        assertFalse(
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(key.toECPublicKey())
                update("tampered".encodeToByteArray())
                verify(signature)
            },
        )
    }
}
