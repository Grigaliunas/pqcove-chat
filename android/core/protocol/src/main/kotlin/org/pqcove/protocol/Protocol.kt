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
    const val VERSION = "1.0"
    const val LABEL = "pqcove/1.0"
    const val DEFAULT_PORT = 7443
    const val MAX_FRAME_SIZE = 2 * 1024 * 1024
    const val MAX_MESSAGE_BODY = 64 * 1024
    const val SUITE = "X25519+ML-KEM-768/Ed25519+ML-DSA-65/AES-256-GCM"
    val types = setOf(
        "pqcove.hello_init.v1", "pqcove.hello_resp.v1", "pqcove.msg.v1",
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
    val nonceLowToHigh: ByteArray, val nonceHighToLow: ByteArray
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

    fun deriveSession(local: String, remote: String, xSecret: ByteArray, kemSecret: ByteArray, transcript: ByteArray): SessionMaterial {
        val low = minOf(local, remote); val high = maxOf(local, remote)
        val master = hkdf(xSecret + kemSecret, transcript, "$PqcoveProtocol.LABEL/session-master".toByteArray(), 32)
        fun derive(kind: String, from: String, to: String, size: Int) = hkdf(master, null, "${PqcoveProtocol.LABEL}/$kind/$from->$to".toByteArray(), size)
        val sid = sha256("pqcove/1.0/session-id".toByteArray() + transcript + low.toByteArray() + high.toByteArray())
        val pinHash = sha256("pqcove/1.0/pairing-pin".toByteArray() + transcript + low.toByteArray() + high.toByteArray())
        val number = java.lang.Long.remainderUnsigned(ByteBuffer.wrap(pinHash, 0, 8).long, 1_000_000_000L)
        val digits = number.toString().padStart(9, '0')
        return SessionMaterial("sess_" + Base64Url.encode(sid.copyOf(16)), "${digits.take(3)}-${digits.substring(3,6)}-${digits.takeLast(3)}", low, high,
            derive("aead", low, high, 32), derive("aead", high, low, 32), derive("nonce", low, high, 4), derive("nonce", high, low, 4)).also { master.fill(0) }
    }

    fun nonce(prefix: ByteArray, counter: Long): ByteArray {
        require(prefix.size == 4 && counter > 0)
        return prefix + ByteBuffer.allocate(8).putLong(counter).array()
    }
    fun encrypt(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray = cipher(Cipher.ENCRYPT_MODE, key, nonce, plaintext, aad)
    fun decrypt(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, aad: ByteArray): ByteArray = cipher(Cipher.DECRYPT_MODE, key, nonce, ciphertext, aad)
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
