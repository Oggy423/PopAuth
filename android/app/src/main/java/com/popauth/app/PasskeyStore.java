package com.popauth.app;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Stores passkeys on the device.
 *
 * - index.json: site, user name and date for each passkey, so the system can list them without a prompt
 * - keys/&lt;id&gt;.bin: the full record including the private key, encrypted with AES-256-GCM using a key
 *   that lives in the Android Keystore and never leaves it.
 * The app asks for fingerprint or screen lock before every use of a private key (see PasskeyActivity).
 */
final class PasskeyStore {
    private static final String KEY_ALIAS = "popauth_passkeys_v1";
    private static final Pattern SAFE_ID = Pattern.compile("^[A-Za-z0-9_-]{16,128}$");

    static final class Meta {
        final String id;
        final String rpId;
        final String rpName;
        final String userName;
        final String displayName;
        final long created;

        Meta(JSONObject o) {
            id = o.optString("id");
            rpId = o.optString("rpId");
            rpName = o.optString("rpName");
            userName = o.optString("userName");
            displayName = o.optString("displayName");
            created = o.optLong("created");
        }

        JSONObject toJson() {
            try {
                return new JSONObject()
                        .put("id", id).put("rpId", rpId).put("rpName", rpName)
                        .put("userName", userName).put("displayName", displayName).put("created", created);
            } catch (Exception e) {
                return new JSONObject();
            }
        }
    }

    private final File keysDir;
    private final File indexFile;

    PasskeyStore(Context context) {
        File dir = new File(context.getFilesDir(), "passkeys");
        keysDir = new File(dir, "keys");
        indexFile = new File(dir, "index.json");
        //noinspection ResultOfMethodCallIgnored
        keysDir.mkdirs();
    }

    static boolean isSafeId(String id) {
        return id != null && SAFE_ID.matcher(id).matches();
    }

    synchronized List<Meta> list() {
        List<Meta> out = new ArrayList<>();
        try {
            JSONArray arr = new JSONArray(readText(indexFile));
            for (int i = 0; i < arr.length(); i++) out.add(new Meta(arr.getJSONObject(i)));
        } catch (Exception ignored) {
            // no index yet, or unreadable: treat as empty
        }
        return out;
    }

    synchronized List<Meta> forRp(String rpId) {
        List<Meta> out = new ArrayList<>();
        for (Meta m : list()) if (m.rpId.equals(rpId)) out.add(m);
        return out;
    }

    synchronized Meta find(String id) {
        for (Meta m : list()) if (m.id.equals(id)) return m;
        return null;
    }

    /** Saves a record produced by the Rust engine. */
    synchronized void add(JSONObject record) throws Exception {
        String id = record.getString("id");
        if (!isSafeId(id)) throw new IllegalArgumentException("Bad passkey id");
        writeAtomic(new File(keysDir, id + ".bin"), encrypt(id, record.toString()));
        List<Meta> all = list();
        JSONArray arr = new JSONArray();
        for (Meta m : all) arr.put(m.toJson());
        arr.put(new Meta(record).toJson()); // Meta only reads the public fields
        writeAtomic(indexFile, arr.toString().getBytes(StandardCharsets.UTF_8));
    }

    /** Decrypts a record including its private key. Call only after the user has authenticated. */
    synchronized JSONObject load(String id) throws Exception {
        if (!isSafeId(id)) throw new IllegalArgumentException("Bad passkey id");
        return new JSONObject(decrypt(id, readBytes(new File(keysDir, id + ".bin"))));
    }

    private static final Pattern B64URL = Pattern.compile("^[A-Za-z0-9_-]+$");

    /** Every passkey including its private key, for backups and sync. The app only calls this while it is unlocked. */
    synchronized JSONArray exportAll() throws Exception {
        JSONArray out = new JSONArray();
        for (Meta m : list()) {
            try {
                out.put(load(m.id));
            } catch (Exception ignored) {
                // a damaged file is skipped, the others are still exported
            }
        }
        return out;
    }

    /** Adds passkeys that are not on this phone yet. Returns how many were added. Bad records are skipped. */
    synchronized int importAll(JSONArray records) {
        int added = 0;
        for (int i = 0; i < records.length(); i++) {
            try {
                JSONObject r = records.getJSONObject(i);
                String id = r.optString("id");
                String rpId = r.optString("rpId");
                String userId = r.optString("userId");
                String key = r.optString("privateKey");
                if (!isSafeId(id) || find(id) != null) continue;
                if (rpId.isEmpty() || rpId.length() > 255) continue;
                if (!B64URL.matcher(userId).matches() || userId.length() > 200) continue;
                if (!B64URL.matcher(key).matches() || key.length() > 200) continue;
                JSONObject clean = new JSONObject()
                        .put("id", id).put("rpId", rpId)
                        .put("rpName", cut(r.optString("rpName"), 200))
                        .put("userId", userId)
                        .put("userName", cut(r.optString("userName"), 200))
                        .put("displayName", cut(r.optString("displayName"), 200))
                        .put("privateKey", key)
                        .put("created", r.optLong("created"));
                add(clean);
                added++;
            } catch (Exception ignored) {
            }
        }
        return added;
    }

    private static String cut(String s, int max) {
        return s.length() > max ? s.substring(0, max) : s;
    }

    synchronized void remove(String id) {
        if (!isSafeId(id)) return;
        try {
            JSONArray arr = new JSONArray();
            for (Meta m : list()) if (!m.id.equals(id)) arr.put(m.toJson());
            writeAtomic(indexFile, arr.toString().getBytes(StandardCharsets.UTF_8));
        } catch (Exception ignored) {
        }
        //noinspection ResultOfMethodCallIgnored
        new File(keysDir, id + ".bin").delete();
    }

    // ---------------------------------------------------------------- crypto

    private SecretKey key() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(KEY_ALIAS)) {
            return (SecretKey) ks.getKey(KEY_ALIAS, null);
        }
        KeyGenerator gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        gen.init(new KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build());
        return gen.generateKey();
    }

    private byte[] encrypt(String id, String plain) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key());
        c.updateAAD(id.getBytes(StandardCharsets.UTF_8)); // ties the blob to its passkey id
        byte[] iv = c.getIV();
        byte[] ct = c.doFinal(plain.getBytes(StandardCharsets.UTF_8));
        byte[] out = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, out, 0, iv.length);
        System.arraycopy(ct, 0, out, iv.length, ct.length);
        return out;
    }

    private String decrypt(String id, byte[] blob) throws Exception {
        if (blob.length < 13 + 16) throw new IllegalStateException("The stored passkey is damaged");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, blob, 0, 12));
        c.updateAAD(id.getBytes(StandardCharsets.UTF_8));
        return new String(c.doFinal(blob, 12, blob.length - 12), StandardCharsets.UTF_8);
    }

    // ---------------------------------------------------------------- files

    private static byte[] readBytes(File f) throws Exception {
        try (FileInputStream in = new FileInputStream(f)) {
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            return out.toByteArray();
        }
    }

    private static String readText(File f) throws Exception {
        return new String(readBytes(f), StandardCharsets.UTF_8);
    }

    private static void writeAtomic(File target, byte[] data) throws Exception {
        File tmp = new File(target.getParentFile(), target.getName() + ".tmp");
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(data);
            out.getFD().sync();
        }
        if (!tmp.renameTo(target)) {
            //noinspection ResultOfMethodCallIgnored
            target.delete();
            if (!tmp.renameTo(target)) throw new java.io.IOException("Could not save");
        }
    }
}
