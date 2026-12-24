import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.apache.cordova.CallbackContext;
import org.apache.cordova.CordovaPlugin;
import org.apache.cordova.PluginResult;
import org.json.JSONArray;
import org.json.JSONObject;
import com.transferchain.aes.AES;

public final class AESTests {
    private static final ExecutorService POOL = Executors.newFixedThreadPool(2);
    private static int checks;

    private static CallbackContext call(CordovaPlugin plugin, String action, JSONArray args) throws Exception {
        plugin.cordova = () -> POOL;
        CallbackContext callback = new CallbackContext();
        if (!plugin.execute(action, args, callback)) throw new AssertionError("Unexpected action rejection");
        if (!callback.done.await(45, TimeUnit.SECONDS)) throw new AssertionError("Native call timeout");
        // The production guard is released in finally after the callback.
        POOL.submit(() -> {}).get();
        return callback;
    }

    private static Object success(CordovaPlugin plugin, String action, JSONArray args) throws Exception {
        CallbackContext callback = call(plugin, action, args);
        if (callback.failure != null) throw new AssertionError(callback.failure.toString());
        return callback.result instanceof PluginResult ? ((PluginResult) callback.result).value : callback.result;
    }

    private static void rejected(CordovaPlugin plugin, String action, JSONArray args, String code) throws Exception {
        CallbackContext callback = call(plugin, action, args);
        if (callback.result != null) throw new AssertionError("Rejected operation released output");
        if (!(callback.failure instanceof JSONObject) ||
                !((JSONObject) callback.failure).getString("code").equals(code) ||
                ((JSONObject) callback.failure).getString("message").isBlank()) {
            throw new AssertionError("Expected " + code + ", received " + callback.failure);
        }
        checks++;
    }

    private static String binary(byte[] value) { return Base64.getEncoder().encodeToString(value); }
    private static String hex(byte[] value) { return HexFormat.of().formatHex(value); }
    private static byte[] bytes(String value) { return HexFormat.of().parseHex(value); }
    private static void equal(Object actual, Object expected) {
        if (!actual.equals(expected)) throw new AssertionError("Vector mismatch: " + actual + " != " + expected);
        checks++;
    }
    private static JSONArray aes(String mode, byte[] key, byte[] data, byte[] iv, byte[] aad, byte[] tag) {
        return new JSONArray().put(new JSONObject().put("mode", mode)).put(binary(key)).put(binary(data))
            .put(iv == null ? JSONObject.NULL : binary(iv))
            .put(aad == null ? JSONObject.NULL : binary(aad))
            .put(tag == null ? JSONObject.NULL : binary(tag));
    }
    @SuppressWarnings("unchecked")
    private static List<PluginResult> encrypted(String mode, byte[] key, byte[] data, byte[] iv, byte[] aad) throws Exception {
        return (List<PluginResult>) success(new AES(), "encrypt", aes(mode, key, data, iv, aad, null));
    }
    private static byte[] part(List<PluginResult> result, int index) { return (byte[]) result.get(index).value; }

    private static void aes() throws Exception {
        byte[] zeroKey = new byte[16], zeroIv = new byte[12];
        List<PluginResult> gcm = encrypted("GCM", zeroKey, new byte[16], zeroIv, null);
        equal(hex(part(gcm, 2)), "0388dace60b6a392f328c2b971b2fe78");
        equal(hex(part(gcm, 3)), "ab6e47d42cec13bdf53a67b21257bddf");
        List<PluginResult> empty = encrypted("GCM", zeroKey, new byte[0], zeroIv, null);
        equal(part(empty, 2).length, 0);
        equal(hex(part(empty, 3)), "58e2fccefa7e3061367f1d57a4e7455a");
        byte[] key = bytes("2b7e151628aed2a6abf7158809cf4f3c");
        byte[] iv = bytes("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        byte[] data = bytes("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        List<PluginResult> ctr = encrypted("CTR", key, data, iv, null);
        equal(hex(part(ctr, 2)), "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff");
        equal(ctr.get(3).value == null, true);
        for (String mode : new String[] {"GCM", "CTR"}) {
            for (int size : new int[] {16, 24, 32}) {
                byte[] k = new byte[size], message = "unaligned 🔑".getBytes(StandardCharsets.UTF_8);
                byte[] aad = mode.equals("GCM") ? new byte[] {1, 2, 3} : null;
                List<PluginResult> result = encrypted(mode, k, message, null, aad);
                byte[] decoded = (byte[]) success(new AES(), "decrypt",
                    aes(mode, k, part(result, 2), part(result, 1), aad, mode.equals("GCM") ? part(result, 3) : null));
                equal(hex(decoded), hex(message));
                List<PluginResult> other = encrypted(mode, k, message, null, aad);
                equal(Arrays.equals(part(result, 1), part(other, 1)), false);
                if (mode.equals("GCM")) {
                    byte[] tag = part(result, 3).clone(); tag[0] ^= 1;
                    rejected(new AES(), "decrypt", aes(mode, k, part(result, 2), part(result, 1), aad, tag), "AUTHENTICATION_FAILED");
                    rejected(new AES(), "decrypt", aes(mode, k, part(result, 2), part(result, 1), new byte[] {9}, part(result, 3)), "AUTHENTICATION_FAILED");
                    byte[] altered = part(result, 2).clone(); altered[0] ^= 1;
                    rejected(new AES(), "decrypt", aes(mode, k, altered, part(result, 1), aad, part(result, 3)), "AUTHENTICATION_FAILED");
                }
            }
        }
        rejected(new AES(), "encrypt", aes("CBC", key, data, iv, null, null), "INVALID_ARGUMENT");
        rejected(new AES(), "encrypt", aes("GCM", new byte[17], data, zeroIv, null, null), "INVALID_ARGUMENT");
        rejected(new AES(), "encrypt", aes("CTR", key, data, iv, new byte[0], null), "INVALID_ARGUMENT");
        rejected(new AES(), "decrypt", aes("GCM", zeroKey, new byte[0], zeroIv, null, null), "INVALID_ARGUMENT");
        byte[] last = new byte[16]; Arrays.fill(last, (byte) 255);
        rejected(new AES(), "encrypt", aes("CTR", key, new byte[17], last, null, null), "INVALID_ARGUMENT");
        equal(part(encrypted("CTR", key, new byte[16], last, null), 2).length, 16);
    }

    private static String begin(AES plugin) throws Exception {
        return (String) success(plugin, "open", new JSONArray());
    }

    private static String create(AES plugin, String transaction, byte[] key, byte[] keyHmac, String operation) throws Exception {
        return (String) success(plugin, "create", new JSONArray().put(new JSONObject()
                .put("transactionID", transaction).put("operation", operation)).put(binary(key)).put(binary(keyHmac)));
    }

    private static void update(AES plugin, String id, byte[] data, int chunkSize) throws Exception {
        for (int offset = 0; offset < data.length; offset += chunkSize) {
            success(plugin, "update", new JSONArray().put(id).put(binary(Arrays.copyOfRange(data, offset, Math.min(data.length, offset + chunkSize)))));
        }
    }

    private static Path finish(AES plugin, String id) throws Exception {
        return Path.of(java.net.URI.create((String) success(plugin, "finalize", new JSONArray().put(id))));
    }

    private static void authenticatedCTR() throws Exception {
        AES plugin = new AES();
        JSONArray vectors = new JSONArray(Files.readString(Path.of(System.getProperty("pluginTestRoot", "."), "tests/fixtures/aes-ctr-hmac-vectors.json")));
        for (int index = 0; index < vectors.length(); index++) {
            JSONObject vector = vectors.getJSONObject(index);
            for (int chunk : new int[] {1, 16, 17, 63, 64, 65, 16384}) {
                String transaction = begin(plugin);
                String id = create(plugin, transaction, bytes(vector.getString("key")), bytes(vector.getString("keyHmac")), "decrypt");
                update(plugin, id, bytes(vector.getString("envelope")), chunk);
                Path output = finish(plugin, id);
                equal(hex(Files.readAllBytes(output)), vector.getString("data"));
                success(plugin, "rollback", new JSONArray().put(transaction));
                equal(Files.exists(output), false);
            }
        }
        byte[] key = new byte[32], keyHmac = new byte[64];
        Arrays.fill(key, (byte) 0x5A);
        Arrays.fill(keyHmac, (byte) 0xA5);
        for (int length : new int[] {0, 1, 15, 16, 17, 16319, 16320, 16321, 16384, 16385, 1048576, 2097153}) {
            byte[] plain = new byte[length]; Arrays.fill(plain, (byte) 0xA5);
            String transaction = begin(plugin);
            String id = create(plugin, transaction, key, keyHmac, "encrypt");
            update(plugin, id, plain, 7919);
            Path sealed = finish(plugin, id);
            byte[] envelope = Files.readAllBytes(sealed);
            equal(envelope.length, length + 81);
            equal(envelope[0], (byte) 1);
            String decrypt = create(plugin, transaction, key, keyHmac, "decrypt");
            update(plugin, decrypt, envelope, 8179);
            Path output = finish(plugin, decrypt);
            equal(Arrays.equals(Files.readAllBytes(output), plain), true);
            success(plugin, "commit", new JSONArray().put(transaction));
            equal(Files.exists(output), true);
            Files.delete(output); Files.delete(sealed);
            rejected(plugin, "update", new JSONArray().put(id).put(binary(new byte[0])), "NOT_FOUND");
        }
        JSONObject vector = vectors.getJSONObject(2);
        byte[] envelope = bytes(vector.getString("envelope"));
        for (int position = 0; position < envelope.length; position++) {
            String transaction = begin(plugin);
            String id = create(plugin, transaction, bytes(vector.getString("key")), bytes(vector.getString("keyHmac")), "decrypt");
            byte[] altered = envelope.clone(); altered[position] ^= 1;
            if (position == 0) {
                rejected(plugin, "update", new JSONArray().put(id).put(binary(altered)), "INVALID_ARGUMENT");
            } else {
                update(plugin, id, altered, 7);
                rejected(plugin, "finalize", new JSONArray().put(id), "AUTHENTICATION_FAILED");
            }
            rejected(plugin, "commit", new JSONArray().put(transaction), "NOT_FOUND");
        }
        for (int length = 0; length < envelope.length; length++) {
            String transaction = begin(plugin);
            String id = create(plugin, transaction, bytes(vector.getString("key")), bytes(vector.getString("keyHmac")), "decrypt");
            update(plugin, id, Arrays.copyOf(envelope, length), 13);
            rejected(plugin, "finalize", new JSONArray().put(id), length < 81 ? "INVALID_ARGUMENT" : "AUTHENTICATION_FAILED");
        }
        String transaction = begin(plugin);
        String id = create(plugin, transaction, key, keyHmac, "encrypt");
        Path completed = finish(plugin, id);
        String unfinished = create(plugin, transaction, key, keyHmac, "encrypt");
        rejected(plugin, "update", new JSONArray().put(unfinished).put(binary(new byte[1048577])), "INVALID_ARGUMENT");
        equal(Files.exists(completed), false);
        transaction = begin(plugin);
        id = create(plugin, transaction, key, keyHmac, "encrypt");
        java.lang.reflect.Field sessionField = AES.class.getDeclaredField("sessions");
        sessionField.setAccessible(true);
        Object session = ((java.util.Map<?, ?>) sessionField.get(plugin)).get(id);
        java.lang.reflect.Field keyField = session.getClass().getDeclaredField("key");
        keyField.setAccessible(true);
        byte[] ownedKey = (byte[]) keyField.get(session);
        equal(ownedKey[0], (byte) 0x5A);
        success(plugin, "abort", new JSONArray().put(id));
        equal(Arrays.equals(ownedKey, new byte[ownedKey.length]), true);
        equal(key[0], (byte) 0x5A);
        success(plugin, "commit", new JSONArray().put(transaction));
        transaction = begin(plugin);
        id = create(plugin, transaction, key, keyHmac, "encrypt");
        rejected(plugin, "commit", new JSONArray().put(transaction), "INVALID_ARGUMENT");
        rejected(plugin, "finalize", new JSONArray().put(id), "NOT_FOUND");
        Path directory = Path.of(".build-cache/crypto/session-files/transferchain-aes");
        try (var entries = Files.list(directory)) { equal(entries.count(), 0L); }
    }

    private static JSONArray memoryArgs(byte[] key, byte[] mac, byte[] envelope) {
        return new JSONArray().put(binary(key)).put(binary(mac)).put(binary(envelope));
    }

    private static void authenticatedMemory() throws Exception {
        byte[] key = new byte[32], macKey = new byte[32], iv = new byte[16];
        Arrays.fill(key, (byte) 3); Arrays.fill(macKey, (byte) 4);
        for (int size : new int[] {0, 1, 15, 16, 17, 16384, 65536}) {
            byte[] data = new byte[size]; Arrays.fill(data, (byte) 7);
            javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/CTR/NoPadding");
            cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, new javax.crypto.spec.SecretKeySpec(key, "AES"), new javax.crypto.spec.IvParameterSpec(iv));
            byte[] ciphertext = cipher.doFinal(data), envelope = new byte[size + 81];
            envelope[0] = 1; System.arraycopy(iv, 0, envelope, 1, 16);
            System.arraycopy(ciphertext, 0, envelope, 17, size);
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA512");
            mac.init(new javax.crypto.spec.SecretKeySpec(macKey, "HmacSHA512"));
            mac.update(envelope, 1, size + 16);
            System.arraycopy(mac.doFinal(), 0, envelope, size + 17, 64);
            equal(hex((byte[]) success(new AES(), "decryptBytes", memoryArgs(key, macKey, envelope))), hex(data));
            for (int index : new int[] {1, 16, envelope.length - 1}) {
                byte[] changed = envelope.clone(); changed[index] ^= 1;
                rejected(new AES(), "decryptBytes", memoryArgs(key, macKey, changed), "AUTHENTICATION_FAILED");
            }
            byte[] changed = envelope.clone(); changed[0] = 2;
            rejected(new AES(), "decryptBytes", memoryArgs(key, macKey, changed), "INVALID_ARGUMENT");
            byte[] wrongKey = macKey.clone(); wrongKey[0] ^= 1;
            rejected(new AES(), "decryptBytes", memoryArgs(key, wrongKey, envelope), "AUTHENTICATION_FAILED");
        }
        rejected(new AES(), "decryptBytes", new JSONArray(), "INVALID_ARGUMENT");
        rejected(new AES(), "decryptBytes", memoryArgs(new byte[31], macKey, new byte[81]), "INVALID_ARGUMENT");
        rejected(new AES(), "decryptBytes", memoryArgs(key, new byte[33], new byte[81]), "INVALID_ARGUMENT");
        rejected(new AES(), "decryptBytes", memoryArgs(key, macKey, new byte[80]), "INVALID_ARGUMENT");
        rejected(new AES(), "decryptBytes", memoryArgs(key, macKey, new byte[65536 + 82]), "INVALID_ARGUMENT");
        rejected(new AES(), "decryptBytes", new JSONArray().put(4).put(binary(macKey)).put(binary(new byte[81])), "INVALID_ARGUMENT");
    }

    private static byte[] memory(AES plugin, String action, byte[] key, byte[] mac, byte[] data) throws Exception {
        return (byte[]) success(plugin, action, memoryArgs(key, mac, data));
    }

    private static void memoryReferenceAndAdversarial() throws Exception {
        Path fixtures = Path.of(System.getProperty("pluginTestRoot", "."), "tests/fixtures/aes-ctr-hmac-memory-vectors.json");
        JSONArray vectors = new JSONArray(Files.readString(fixtures));
        AES plugin = new AES();
        for (int i = 0; i < vectors.length(); i++) {
            JSONObject v = vectors.getJSONObject(i);
            equal(hex(memory(plugin, "decryptBytes", bytes(v.getString("key")), bytes(v.getString("keyHmac")), bytes(v.getString("envelope")))), v.getString("data"));
        }
        JSONObject v = vectors.getJSONObject(4);
        byte[] key = bytes(v.getString("key")), mac = bytes(v.getString("keyHmac")), envelope = bytes(v.getString("envelope"));
        for (int index = 0; index < envelope.length; index++) {
            for (int bit = 0; bit < 8; bit++) {
                byte[] changed = envelope.clone(); changed[index] ^= 1 << bit;
                rejected(plugin, "decryptBytes", memoryArgs(key, mac, changed), index == 0 ? "INVALID_ARGUMENT" : "AUTHENTICATION_FAILED");
                Arrays.fill(changed, (byte) 0);
            }
        }
        for (int size = 0; size < envelope.length; size++) {
            rejected(plugin, "decryptBytes", memoryArgs(key, mac, Arrays.copyOf(envelope, size)), size < 81 ? "INVALID_ARGUMENT" : "AUTHENTICATION_FAILED");
        }
        for (int extra : new int[] {1, 16, 64, 65}) {
            rejected(plugin, "decryptBytes", memoryArgs(key, mac, Arrays.copyOf(envelope, envelope.length + extra)), "AUTHENTICATION_FAILED");
        }
        for (int version = 0; version < 256; version++) {
            if (version == 1) continue;
            byte[] changed = envelope.clone(); changed[0] = (byte) version;
            rejected(plugin, "decryptBytes", memoryArgs(key, mac, changed), "INVALID_ARGUMENT");
        }
        for (int index = 0; index < 32; index++) {
            byte[] wrong = mac.clone(); wrong[index] ^= 1;
            rejected(plugin, "decryptBytes", memoryArgs(key, wrong, envelope), "AUTHENTICATION_FAILED");
        }
        for (String action : new String[] {"encryptBytes", "decryptBytes"}) {
            byte[] data = action.equals("encryptBytes") ? new byte[0] : envelope;
            for (int length : new int[] {0, 1, 16, 24, 31, 33, 64}) {
                rejected(plugin, action, memoryArgs(new byte[length], mac, data), "INVALID_ARGUMENT");
                rejected(plugin, action, memoryArgs(key, new byte[length], data), "INVALID_ARGUMENT");
            }
            rejected(plugin, action, memoryArgs(key, mac, data).put("extra"), "INVALID_ARGUMENT");
            rejected(plugin, action, new JSONArray().put(JSONObject.NULL).put(binary(mac)).put(binary(data)), "INVALID_ARGUMENT");
        }
        rejected(plugin, "encryptBytes", memoryArgs(key, mac, new byte[65537]), "INVALID_ARGUMENT");

        // A valid MAC does not authorize CTR counter wrap.
        byte[] wrapping = new byte[98]; wrapping[0] = 1; Arrays.fill(wrapping, 1, 17, (byte) 255);
        javax.crypto.Mac auth = javax.crypto.Mac.getInstance("HmacSHA512");
        auth.init(new javax.crypto.spec.SecretKeySpec(mac, "HmacSHA512"));
        auth.update(wrapping, 1, wrapping.length - 65);
        System.arraycopy(auth.doFinal(), 0, wrapping, wrapping.length - 64, 64);
        rejected(plugin, "decryptBytes", memoryArgs(key, mac, wrapping), "INVALID_ARGUMENT");

        java.util.Set<String> ivs = new java.util.HashSet<>();
        for (int i = 0; i < 32; i++) {
            byte[] encoded = memory(plugin, "encryptBytes", key, mac, new byte[] {7});
            if (!ivs.add(hex(Arrays.copyOfRange(encoded, 1, 17)))) throw new AssertionError("Repeated native IV");
            equal(encoded[0], (byte) 1);
            equal(encoded.length, 82);
            equal(hex(memory(plugin, "decryptBytes", key, mac, encoded)), "07");
            Arrays.fill(encoded, (byte) 0);
        }
        for (int size : new int[] {0, 1, 15, 16, 17, 63, 64, 65, 16383, 16384, 16385, 65535, 65536}) {
            byte[] data = new byte[size]; for (int i = 0; i < size; i++) data[i] = (byte) (i * 37 + 19);
            byte[] encoded = memory(plugin, "encryptBytes", key, mac, data);
            // Memory encryption -> independently implemented streaming decryption.
            String transaction = begin(plugin), id = create(plugin, transaction, key, mac, "decrypt");
            update(plugin, id, encoded, 17);
            Path output = finish(plugin, id);
            equal(hex(Files.readAllBytes(output)), hex(data));
            success(plugin, "rollback", new JSONArray().put(transaction));
            equal(Files.exists(output), false);
            // Streaming encryption -> memory decryption.
            transaction = begin(plugin); id = create(plugin, transaction, key, mac, "encrypt");
            update(plugin, id, data, 16384);
            output = finish(plugin, id);
            equal(hex(memory(plugin, "decryptBytes", key, mac, Files.readAllBytes(output))), hex(data));
            success(plugin, "rollback", new JSONArray().put(transaction));
            equal(Files.exists(output), false);
            Arrays.fill(data, (byte) 0); Arrays.fill(encoded, (byte) 0);
        }

        // Same native plugin, concurrent independent calls: output/IV/key isolation.
        CallbackContext[] callbacks = new CallbackContext[16];
        plugin.cordova = () -> POOL;
        for (int i = 0; i < callbacks.length; i++) {
            callbacks[i] = new CallbackContext();
            plugin.execute("encryptBytes", memoryArgs(key, mac, new byte[] {(byte) i}), callbacks[i]);
        }
        for (int i = 0; i < callbacks.length; i++) {
            if (!callbacks[i].done.await(45, TimeUnit.SECONDS)) throw new AssertionError("Native memory concurrency timeout");
            if (callbacks[i].failure != null) throw new AssertionError("Native concurrent memory failure");
            byte[] encoded = (byte[]) ((PluginResult) callbacks[i].result).value;
            equal(hex(memory(plugin, "decryptBytes", key, mac, encoded)), hex(new byte[] {(byte) i}));
            Arrays.fill(encoded, (byte) 0);
        }
        Arrays.fill(key, (byte) 0); Arrays.fill(mac, (byte) 0); Arrays.fill(envelope, (byte) 0);
    }

    private static JSONArray recordArgs(int profile, byte[] secret, byte[] info, byte[] data) {
        return new JSONArray().put(new JSONObject().put("profile", profile)).put(binary(secret))
            .put(binary(info)).put(binary(data));
    }

    // Composite database record: independent Node HKDF-SHA256 + AES-256-GCM vectors (fixed
    // salt 01..10, nonce a0..ab) must open, and sealRecord output must open and keep the
    // envelope layout. Errors keep the codes of the separate HKDF/GCM actions.
    private static void compositeRecord() throws Exception {
        byte[] secret = "synthetic secret fixture".getBytes(StandardCharsets.UTF_8);
        byte[] plain = "synthetic record fixture 🔐".getBytes(StandardCharsets.UTF_8);
        String[] infos = {
            "TransferChain Pass/database-record/mnemonic/hkdf-sha256/v1",
            "TransferChain Pass/database-record/user-identity-two/hkdf-sha256/v1"
        };
        String[] vectors = {
            "AgEAAAAAAQIDBAUGBwgJCgsMDQ4PEKChoqOkpaanqKmqq8r3ljrS0SVwNtMqB//Ihq/nA4dOq8t7aTHkfe+NcNnQr4wrUdpuRA7iLuBl2A==",
            "AwEAAAAAAQIDBAUGBwgJCgsMDQ4PEKChoqOkpaanqKmqq+5+TGNHljbtS5dgVu1X91eJZrrS7mgzFeWcTdiOmoehuOTfxsIQqqajyQqQHg=="
        };
        for (int index = 0; index < 2; index++) {
            int profile = index + 2;
            byte[] info = infos[index].getBytes(StandardCharsets.UTF_8);
            byte[] vector = Base64.getDecoder().decode(vectors[index]);
            equal(hex((byte[]) success(new AES(), "openRecord", recordArgs(profile, secret, info, vector))), hex(plain));
            byte[] sealed = (byte[]) success(new AES(), "sealRecord", recordArgs(profile, secret, info, plain));
            equal(sealed.length, plain.length + 50);
            equal(Arrays.toString(Arrays.copyOf(sealed, 6)), Arrays.toString(new byte[] {(byte) profile, 1, 0, 0, 0, 0}));
            equal(hex((byte[]) success(new AES(), "openRecord", recordArgs(profile, secret, info, sealed))), hex(plain));
            equal(Arrays.equals(sealed, (byte[]) success(new AES(), "sealRecord", recordArgs(profile, secret, info, plain))), false);
            byte[] changed = vector.clone(); changed[changed.length - 1] ^= 1;
            rejected(new AES(), "openRecord", recordArgs(profile, secret, info, changed), "AUTHENTICATION_FAILED");
            rejected(new AES(), "openRecord", recordArgs(profile, "wrong".getBytes(StandardCharsets.UTF_8), info, vector), "AUTHENTICATION_FAILED");
            rejected(new AES(), "openRecord", recordArgs(profile, secret, info, Arrays.copyOf(vector, vector.length - 1)), "AUTHENTICATION_FAILED");
            rejected(new AES(), "openRecord", recordArgs(profile, secret, info, Arrays.copyOf(vector, 49)), "INVALID_ARGUMENT");
            changed = vector.clone(); changed[1] = 2;
            rejected(new AES(), "openRecord", recordArgs(profile, secret, info, changed), "INVALID_ARGUMENT");
            changed = vector.clone(); changed[0] = (byte) (profile == 2 ? 3 : 2);
            rejected(new AES(), "openRecord", recordArgs(profile, secret, info, changed), "INVALID_ARGUMENT");
        }
        byte[] info = new byte[1];
        rejected(new AES(), "sealRecord", recordArgs(1, secret, info, plain), "INVALID_ARGUMENT");
        rejected(new AES(), "sealRecord", recordArgs(2, new byte[0], info, plain), "INVALID_ARGUMENT");
        rejected(new AES(), "sealRecord", recordArgs(2, secret, info, new byte[1048577]), "INVALID_ARGUMENT");
        rejected(new AES(), "sealRecord", new JSONArray(), "INVALID_ARGUMENT");
        success(new AES(), "sealRecord", recordArgs(2, secret, info, new byte[0]));
    }

    public static void main(String[] args) throws Exception {
        try {
            aes(); authenticatedCTR(); authenticatedMemory(); memoryReferenceAndAdversarial(); compositeRecord();
            System.out.println("PASS: " + checks + " checks");
        } finally { POOL.shutdownNow(); }
    }
}
