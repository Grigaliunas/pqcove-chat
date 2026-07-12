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
    @Test fun endpointForms() {
        assertEquals(WifiEndpoint("192.168.1.30", 7443), EndpointParser.parse("192.168.1.30"))
        assertEquals(WifiEndpoint("2001:db8::30", 7443), EndpointParser.parse("[2001:db8::30]:7443"))
        assertFails { EndpointParser.parse("host :7443") }
    }
    private fun assertFails(block: () -> Unit) { try { block(); fail("Expected failure") } catch (_: Exception) {} }
}
