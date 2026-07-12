package org.pqcove.chat.storage

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class SecureIdentityStore(private val context: Context) {
    private val alias = "pqcove.identity.wrap.v1"
    private val prefs = context.getSharedPreferences("identity_envelopes", Context.MODE_PRIVATE)
    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(alias, null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT).setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
        }.generateKey()
    }
    fun putPrivateEnvelope(name: String, secret: ByteArray) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key()) }
        val encrypted = cipher.doFinal(secret); val envelope = cipher.iv + encrypted
        prefs.edit().putString(name, android.util.Base64.encodeToString(envelope, android.util.Base64.NO_WRAP)).apply(); secret.fill(0)
    }
    fun getPrivateEnvelope(name: String): ByteArray? = prefs.getString(name, null)?.let {
        val envelope = android.util.Base64.decode(it, android.util.Base64.NO_WRAP); val iv = envelope.copyOfRange(0, 12)
        Cipher.getInstance("AES/GCM/NoPadding").run { init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, iv)); doFinal(envelope, 12, envelope.size - 12) }
    }
}
