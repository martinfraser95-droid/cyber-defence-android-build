package shop.cyberdefence.agent;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import com.wireguard.crypto.Key;
import com.wireguard.crypto.KeyPair;

import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

final class WireGuardKeyStore {
    private static final String ALIAS = "cyber_defence_wireguard_key_v1";
    private static final String PREFS = "vpn_secure_config";
    private WireGuardKeyStore() {}

    private static SecretKey getOrCreateEncryptionKey() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (store.containsAlias(ALIAS)) return (SecretKey) store.getKey(ALIAS, null);
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(
                ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build());
        return generator.generateKey();
    }

    static synchronized KeyPair loadOrCreate(Context context) throws Exception {
        String privateKey = loadPrivateKey(context);
        if (privateKey != null) return new KeyPair(Key.fromBase64(privateKey));
        KeyPair generated = new KeyPair();
        savePrivateKey(context, generated.getPrivateKey().toBase64());
        return generated;
    }

    private static String loadPrivateKey(Context context) throws Exception {
        SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        String iv = prefs.getString("iv", null);
        String ciphertext = prefs.getString("ciphertext", null);
        if (iv == null || ciphertext == null) return null;
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateEncryptionKey(),
                new GCMParameterSpec(128, Base64.decode(iv, Base64.NO_WRAP)));
        String value = new String(cipher.doFinal(Base64.decode(ciphertext, Base64.NO_WRAP)),
                java.nio.charset.StandardCharsets.UTF_8);
        Key.fromBase64(value);
        return value;
    }

    private static void savePrivateKey(Context context, String privateKey) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateEncryptionKey());
        byte[] encrypted = cipher.doFinal(privateKey.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        boolean saved = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putString("iv", Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP))
                .putString("ciphertext", Base64.encodeToString(encrypted, Base64.NO_WRAP))
                .commit();
        if (!saved) throw new java.io.IOException("Could not securely save the VPN key.");
    }

    static synchronized void delete(Context context) throws Exception {
        boolean cleared = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().commit();
        if (!cleared) throw new java.io.IOException("Could not clear the saved VPN key.");
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (store.containsAlias(ALIAS)) store.deleteEntry(ALIAS);
    }
}
