package org.pqcove.protocol

import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.IDN
import java.net.Inet6Address
import java.net.InetAddress
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.serialization.json.*

object PqcoveProtocol {
    const val VERSION = "1.1"
    const val LABEL = "pqcove/1.1"
    const val DEFAULT_PORT = 7443
    const val MAX_FRAME_SIZE = 2 * 1024 * 1024
    const val MAX_MESSAGE_BODY = 64 * 1024
    const val SAS_REVEAL_SIZE = 32
    const val SUITE = "X25519+ML-KEM-768/Ed25519+ML-DSA-65/AES-256-GCM"
    val types = setOf(
        "pqcove.hello_init.v1", "pqcove.hello_resp.v1", "pqcove.hello_confirm.v1", "pqcove.msg.v1",
        "pqcove.ack.v1", "pqcove.ping.v1", "pqcove.pong.v1",
        "pqcove.error.v1", "pqcove.plaintext_message.v1"
    )
}

class ProtocolException(message: String, cause: Throwable? = null) : Exception(message, cause)

object CanonicalJson {
    private val parser = Json { isLenient = false; allowSpecialFloatingPointValues = false }

    fun encode(element: JsonElement): ByteArray = buildString { appendCanonical(element) }.toByteArray(Charsets.UTF_8)

    fun parse(bytes: ByteArray): JsonObject {
        val text = bytes.toString(Charsets.UTF_8)
        if (!text.toByteArray(Charsets.UTF_8).contentEquals(bytes)) throw ProtocolException("Invalid UTF-8")
        return try { parser.parseToJsonElement(text).jsonObject }
        catch (e: Exception) { throw ProtocolException("Frame is not a JSON object", e) }
    }

    private fun StringBuilder.appendCanonical(value: JsonElement) {
        when (value) {
            is JsonObject -> value.entries.sortedBy { it.key }.joinTo(this, prefix = "{", postfix = "}", separator = ",") {
                buildString { append(Json.encodeToString(JsonPrimitive(it.key))); append(':'); appendCanonical(it.value) }
            }
            is JsonArray -> value.joinTo(this, prefix = "[", postfix = "]", separator = ",") { buildString { appendCanonical(it) } }
            is JsonPrimitive -> {
                if (!value.isString && value.booleanOrNull == null && (value.content.contains('.') || value.content.contains('e', true)))
                    throw ProtocolException("Floating-point values are forbidden")
                append(Json.encodeToString(value))
            }
            JsonNull -> append("null")
        }
    }
}

object Base64Url {
    fun encode(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    fun decode(value: String): ByteArray {
        if (!Regex("^[A-Za-z0-9_-]*$").matches(value)) throw ProtocolException("Malformed base64url")
        return try { Base64.getUrlDecoder().decode(value + "=".repeat((4 - value.length % 4) % 4)) }
        catch (e: IllegalArgumentException) { throw ProtocolException("Malformed base64url", e) }
    }
}

object Frames {
    fun write(output: OutputStream, frame: JsonObject) {
        validate(frame)
        val payload = CanonicalJson.encode(frame)
        if (payload.isEmpty() || payload.size > PqcoveProtocol.MAX_FRAME_SIZE) throw ProtocolException("Invalid frame size")
        output.write(ByteBuffer.allocate(4).putInt(payload.size).array())
        output.write(payload)
        output.flush()
    }

    fun read(input: InputStream): JsonObject {
        val header = input.readExactly(4)
        val length = ByteBuffer.wrap(header).int
        if (length <= 0 || length > PqcoveProtocol.MAX_FRAME_SIZE) throw ProtocolException("Invalid frame size: $length")
        return CanonicalJson.parse(input.readExactly(length)).also(::validate)
    }

    private fun validate(frame: JsonObject) {
        val type = frame["type"]?.jsonPrimitive?.contentOrNull
        if (type !in PqcoveProtocol.types) throw ProtocolException("Unsupported message type: $type")
    }

    private fun InputStream.readExactly(length: Int): ByteArray {
        val result = ByteArray(length); var offset = 0
        while (offset < length) {
            val count = read(result, offset, length - offset)
            if (count < 0) throw EOFException("EOF inside frame")
            offset += count
        }
        return result
    }
}

data class SessionMaterial(
    val sessionId: String, val pairingPin: String, val lowPeerId: String, val highPeerId: String,
    val keyLowToHigh: ByteArray, val keyHighToLow: ByteArray,
    val nonceLowToHigh: ByteArray, val nonceHighToLow: ByteArray,
    val initiatorConfirmKey: ByteArray
)

object ProtocolCrypto {
    fun sha256(input: ByteArray) = MessageDigest.getInstance("SHA-256").digest(input)
    fun peerId(ed25519Public: ByteArray, mlDsaPublic: ByteArray) = "pqc1-" + Base64Url.encode(
        sha256("pqcove-peer-id".toByteArray() + ed25519Public + mlDsaPublic).copyOf(14)
    )
    fun fingerprint(ed25519Public: ByteArray, mlDsaPublic: ByteArray): String = "SHA256:" +
        sha256(ed25519Public + mlDsaPublic).joinToString("") { "%02X".format(it) }.chunked(4).joinToString("-")

    fun hkdf(ikm: ByteArray, salt: ByteArray?, info: ByteArray, length: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(salt ?: ByteArray(32), "HmacSHA256"))
        val prk = mac.doFinal(ikm); val result = ByteArray(length); var t = ByteArray(0); var offset = 0; var counter = 1
        while (offset < length) {
            mac.init(SecretKeySpec(prk, "HmacSHA256")); mac.update(t); mac.update(info); mac.update(counter.toByte()); t = mac.doFinal()
            val copy = minOf(t.size, length - offset); t.copyInto(result, offset, 0, copy); offset += copy; counter++
        }
        prk.fill(0); t.fill(0); return result
    }

    private fun label(suffix: String) = "${PqcoveProtocol.LABEL}/$suffix".toByteArray(Charsets.UTF_8)
    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key, "HmacSHA256")); doFinal(data) }

    /** Commitment the initiator sends in HELLO_INIT and opens in HELLO_CONFIRM. */
    fun sasCommitment(sasReveal: ByteArray): ByteArray {
        require(sasReveal.size == PqcoveProtocol.SAS_REVEAL_SIZE)
        return sha256(label("sas-commitment") + sasReveal)
    }

    /** MAC proving the initiator holds the session secrets for this transcript. */
    fun keyConfirmationTag(confirmKey: ByteArray, transcript: ByteArray, sasReveal: ByteArray): ByteArray =
        hmacSha256(confirmKey, label("hello-confirm") + transcript + sasReveal)

    /**
     * Must stay byte-identical to `derive_session_material` in the Python client; the shared
     * vectors in ProtocolTest and tests/test_session_derivation.py pin both sides.
     * The pairing PIN mixes in [sasReveal], which the initiator commits to in HELLO_INIT and
     * discloses only after HELLO_RESP, so neither side can choose a message with the PIN in view.
     */
    fun deriveSession(local: String, remote: String, xSecret: ByteArray, kemSecret: ByteArray, transcript: ByteArray, sasReveal: ByteArray): SessionMaterial {
        require(transcript.size == 32 && sasReveal.size == PqcoveProtocol.SAS_REVEAL_SIZE)
        val low = minOf(local, remote); val high = maxOf(local, remote)
        val master = hkdf(xSecret + kemSecret, transcript, label("session-master"), 32)
        fun derive(kind: String, from: String, to: String, size: Int) = hkdf(master, null, label("$kind/$from->$to"), size)
        val sid = sha256(label("session-id") + transcript + low.toByteArray() + high.toByteArray())
        val pinHash = sha256(label("pairing-pin") + transcript + sasReveal + low.toByteArray() + high.toByteArray())
        val number = java.lang.Long.remainderUnsigned(ByteBuffer.wrap(pinHash, 0, 8).long, 1_000_000_000L)
        val digits = number.toString().padStart(9, '0')
        return SessionMaterial("sess_" + Base64Url.encode(sid.copyOf(16)), "${digits.take(3)}-${digits.substring(3,6)}-${digits.takeLast(3)}", low, high,
            derive("aead", low, high, 32), derive("aead", high, low, 32), derive("nonce", low, high, 4), derive("nonce", high, low, 4),
            hkdf(master, null, label("confirm/initiator"), 32)).also { master.fill(0) }
    }

    fun nonce(prefix: ByteArray, counter: Long): ByteArray {
        require(prefix.size == 4 && counter > 0)
        return prefix + ByteBuffer.allocate(8).putLong(counter).array()
    }
    fun encrypt(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray = cipher(Cipher.ENCRYPT_MODE, key, nonce, plaintext, aad)
    fun decrypt(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, aad: ByteArray): ByteArray = cipher(Cipher.DECRYPT_MODE, key, nonce, ciphertext, aad)

    val controlTypes = setOf("pqcove.ack.v1", "pqcove.ping.v1", "pqcove.pong.v1")

    /** AAD of a sealed ACK, PING or PONG. The "type" member keeps it apart from the chat AAD. */
    fun controlAad(type: String, sessionId: String, sender: String, recipient: String, counter: Long): ByteArray {
        require(type in controlTypes)
        return CanonicalJson.encode(buildJsonObject {
            put("protocol", PqcoveProtocol.LABEL); put("type", type); put("session_id", sessionId)
            put("sender_peer_id", sender); put("recipient_peer_id", recipient); put("counter", counter)
        })
    }

    /**
     * Seals a control frame; mirrors `encrypt_control_frame` in the Python client. [counter] is the
     * sender's next send counter, shared with chat frames, and must be advanced by the caller.
     */
    fun sealControl(type: String, sessionId: String, sender: String, recipient: String, counter: Long,
                    key: ByteArray, noncePrefix: ByteArray, payload: JsonObject): JsonObject {
        val plaintext = CanonicalJson.encode(JsonObject(payload + ("type" to JsonPrimitive(type))))
        val sealed = encrypt(key, nonce(noncePrefix, counter), plaintext, controlAad(type, sessionId, sender, recipient, counter))
        return buildJsonObject { put("type", type); put("session_id", sessionId); put("counter", counter); put("ciphertext", Base64Url.encode(sealed)) }
    }

    /**
     * Authenticates a received control frame and returns its payload. [highestSeen] is the highest
     * counter accepted so far in this direction; the caller stores the frame's counter on success.
     */
    fun openControl(frame: JsonObject, sessionId: String, sender: String, recipient: String, highestSeen: Long,
                    key: ByteArray, noncePrefix: ByteArray): JsonObject {
        if (frame.keys != setOf("type", "session_id", "counter", "ciphertext")) throw ProtocolException("Control frame is not authenticated")
        val type = (frame["type"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        if (type == null || type !in controlTypes) throw ProtocolException("Expected control frame")
        if ((frame["session_id"] as? JsonPrimitive)?.takeIf { it.isString }?.content != sessionId) throw ProtocolException("Control frame session mismatch")
        val counter = (frame["counter"] as? JsonPrimitive)?.takeUnless { it.isString }?.content?.toLongOrNull()
        if (counter == null || counter <= highestSeen) throw ProtocolException("Replayed or decreasing control frame counter")
        val sealed = Base64Url.decode((frame["ciphertext"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: throw ProtocolException("Malformed control frame"))
        val payload = try { CanonicalJson.parse(decrypt(key, nonce(noncePrefix, counter), sealed, controlAad(type, sessionId, sender, recipient, counter))) }
        catch (e: java.security.GeneralSecurityException) { throw ProtocolException("Control frame failed authentication", e) }
        if ((payload["type"] as? JsonPrimitive)?.content != type) throw ProtocolException("Control frame payload type mismatch")
        return payload
    }

    private fun cipher(mode: Int, key: ByteArray, nonce: ByteArray, data: ByteArray, aad: ByteArray): ByteArray =
        Cipher.getInstance("AES/GCM/NoPadding").run { init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce)); updateAAD(aad); doFinal(data) }
}

data class WifiEndpoint(val host: String, val port: Int = PqcoveProtocol.DEFAULT_PORT)

object EndpointParser {
    private val hostname = Regex("^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$" )
    fun parse(raw: String, separatePort: Int? = null): WifiEndpoint {
        if (raw != raw.trim() || raw.any { it.isISOControl() }) throw ProtocolException("Whitespace and control characters are forbidden")
        var host: String; var port = separatePort ?: PqcoveProtocol.DEFAULT_PORT
        if (raw.startsWith("[")) {
            val end = raw.indexOf(']'); if (end < 2) throw ProtocolException("Invalid bracketed IPv6")
            host = raw.substring(1, end); if (end + 1 < raw.length) { if (raw[end + 1] != ':') throw ProtocolException("Invalid endpoint"); port = raw.substring(end + 2).toIntOrNull() ?: throw ProtocolException("Invalid port") }
        } else if (raw.count { it == ':' } == 1) {
            val split = raw.split(':'); host = split[0]; port = split[1].toIntOrNull() ?: throw ProtocolException("Invalid port")
        } else host = raw
        if (port !in 1..65535) throw ProtocolException("Port out of range")
        val address = runCatching { if (host.contains(':') || Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$").matches(host)) InetAddress.getByName(host.substringBefore('%')) else null }.getOrNull()
        if (host.contains(':') && address !is Inet6Address) throw ProtocolException("Invalid IPv6")
        if (address == null && !hostname.matches(IDN.toASCII(host))) throw ProtocolException("Invalid hostname")
        return WifiEndpoint(host, port)
    }
}
