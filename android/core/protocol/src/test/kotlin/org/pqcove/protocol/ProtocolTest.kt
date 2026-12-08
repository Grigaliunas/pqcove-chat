package org.pqcove.protocol

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class ProtocolTest {
    @Test fun canonicalJsonMatchesPythonRules() {
        val value = buildJsonObject { put("z", "žinutė"); put("a", 2); put("nested", buildJsonObject { put("b", true); put("a", "x") }) }
        assertEquals("{\"a\":2,\"nested\":{\"a\":\"x\",\"b\":true},\"z\":\"žinutė\"}", CanonicalJson.encode(value).decodeToString())
    }
    @Test fun fragmentedFrameRoundTrips() {
        val frame = buildJsonObject { put("type", "pqcove.ping.v1"); put("timestamp", "2026-07-12T12:00:00Z") }
        val out = ByteArrayOutputStream(); Frames.write(out, frame)
        val fragmented = object : ByteArrayInputStream(out.toByteArray()) { override fun read(b: ByteArray, off: Int, len: Int) = super.read(b, off, minOf(1, len)) }
        assertEquals(frame, Frames.read(fragmented))
    }
    @Test fun identityDerivationIsStable() {
        assertEquals("pqc1-Rfch5z1A0aYjoXHQx4M", ProtocolCrypto.peerId(byteArrayOf(1,2,3), byteArrayOf(4,5,6)))
        assertTrue(ProtocolCrypto.fingerprint(byteArrayOf(1), byteArrayOf(2)).startsWith("SHA256:"))
    }
    /** Same inputs and expected outputs as test_session_derivation_matches_shared_vectors in the Python client. */
    @Test fun sessionDerivationMatchesPythonVectors() {
        val transcript = ProtocolCrypto.sha256("pqcove test transcript".toByteArray())
        val sasReveal = ByteArray(32) { 7 }
        val m = ProtocolCrypto.deriveSession(
            "pqc1-BBBBBBBBBBBBBBBBBBB", "pqc1-AAAAAAAAAAAAAAAAAAA",
            ByteArray(32) { it.toByte() }, ByteArray(32) { (it + 32).toByte() }, transcript, sasReveal
        )
        assertEquals("sess_PBhokg7O-aZqm-_teki1zg", m.sessionId)
        assertEquals("088-013-254", m.pairingPin)
        assertEquals("pqc1-AAAAAAAAAAAAAAAAAAA", m.lowPeerId)
        assertEquals("5bf3523014bd710af6ef55337b337c04ee1c8836ac9021772d6bc860b17fad6a", m.keyLowToHigh.hex())
        assertEquals("4eb9d65edb1b90564f4a1bcd38b20fab3b562adda4a1643dd3ec3a4d02a2712f", m.keyHighToLow.hex())
        assertEquals("4cfbe691", m.nonceLowToHigh.hex())
        assertEquals("6a7a927e", m.nonceHighToLow.hex())
        assertEquals("ee33a7fae3e9fac02b3cf609f0c576870453520e8340f9b7f1ed1b50f27f67ef", m.initiatorConfirmKey.hex())
        assertEquals("9e3ad30f9f224af60c7e2bf5f07c1a3ea6f2fa05e47b3ff25754b1b7e84f236a", ProtocolCrypto.sasCommitment(sasReveal).hex())
        assertEquals("a0d81d9fa25fbca34355fda0663d74b701f5af3ec0f7f51304bda9bb3c98728f", ProtocolCrypto.keyConfirmationTag(m.initiatorConfirmKey, transcript, sasReveal).hex())
    }
    @Test fun controlFrameMatchesPythonVector() {
        val bob = "pqc1-BBBBBBBBBBBBBBBBBBB"; val alice = "pqc1-AAAAAAAAAAAAAAAAAAA"
        val m = ProtocolCrypto.deriveSession(bob, alice, ByteArray(32) { it.toByte() }, ByteArray(32) { (it + 32).toByte() },
            ProtocolCrypto.sha256("pqcove test transcript".toByteArray()), ByteArray(32) { 7 })
        val ping = "pqcove.ping.v1"
        val frame = ProtocolCrypto.sealControl(ping, m.sessionId, bob, alice, 1, m.keyHighToLow, m.nonceHighToLow,
            buildJsonObject { put("timestamp", "2026-07-12T12:00:00Z") })
        assertEquals(setOf("type", "session_id", "counter", "ciphertext"), frame.keys)
        assertEquals(
            "b2c83336847be3a89a3ef5131a2c558561ecf1b0f2e052749bc7e236312b89256ffb2155fb505f9ba1c4c220cc70059563126d00346abf7cbfae505974b4832fc29f725b2b11e4f7e4cb17cf",
            Base64Url.decode(frame["ciphertext"]!!.jsonPrimitive.content).hex()
        )
        val payload = ProtocolCrypto.openControl(frame, m.sessionId, bob, alice, 0, m.keyHighToLow, m.nonceHighToLow)
        assertEquals("2026-07-12T12:00:00Z", payload["timestamp"]!!.jsonPrimitive.content)
        // Replay, relabelling, the old unauthenticated shape, and the wrong direction key all fail.
        assertFails { ProtocolCrypto.openControl(frame, m.sessionId, bob, alice, 1, m.keyHighToLow, m.nonceHighToLow) }
        assertFails { ProtocolCrypto.openControl(JsonObject(frame + ("type" to JsonPrimitive("pqcove.pong.v1"))), m.sessionId, bob, alice, 0, m.keyHighToLow, m.nonceHighToLow) }
        assertFails { ProtocolCrypto.openControl(buildJsonObject { put("type", "pqcove.pong.v1"); put("timestamp", "now") }, m.sessionId, bob, alice, 0, m.keyHighToLow, m.nonceHighToLow) }
        assertFails { ProtocolCrypto.openControl(frame, m.sessionId, bob, alice, 0, m.keyLowToHigh, m.nonceLowToHigh) }
    }
    private fun ByteArray.hex() = joinToString("") { "%02x".format(it) }
    @Test fun endpointForms() {
        assertEquals(WifiEndpoint("192.168.1.30", 7443), EndpointParser.parse("192.168.1.30"))
        assertEquals(WifiEndpoint("2001:db8::30", 7443), EndpointParser.parse("[2001:db8::30]:7443"))
        assertFails { EndpointParser.parse("host :7443") }
    }
    private fun assertFails(block: () -> Unit) { try { block(); fail("Expected failure") } catch (_: Exception) {} }
}
