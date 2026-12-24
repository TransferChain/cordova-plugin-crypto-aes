package com.transferchain.aestests;

import android.content.Context;
import android.content.Intent;
import android.util.Base64;
import androidx.appcompat.app.AppCompatActivity;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import com.transferchain.aes.AES;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.apache.cordova.CallbackContext;
import org.apache.cordova.CordovaInterface;
import org.apache.cordova.CordovaPlugin;
import org.apache.cordova.CordovaPreferences;
import org.apache.cordova.PluginResult;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import static org.junit.Assert.*;

/** Synthetic inputs only; exercises real Cordova decoding and Android providers. */
@RunWith(AndroidJUnit4.class)
public class AESMemoryPluginTest {
    private ExecutorService pool;
    private AES plugin;

    @Before public void setUp() {
        pool = Executors.newFixedThreadPool(2);
        plugin = new AES();
        plugin.privateInitialize("AES", new TestCordova(pool), null, new CordovaPreferences());
    }

    @After public void tearDown() throws Exception {
        // onDestroy admits cleanup work to the same pool; close admission last.
        plugin.onDestroy();
        pool.shutdown();
        assertTrue("Native work did not finish", pool.awaitTermination(60, TimeUnit.SECONDS));
    }

    private static JSONArray args(byte[] key, byte[] mac, byte[] input) {
        return new JSONArray().put(Base64.encodeToString(key, Base64.NO_WRAP))
            .put(Base64.encodeToString(mac, Base64.NO_WRAP))
            .put(Base64.encodeToString(input, Base64.NO_WRAP));
    }

    private PluginResult call(String action, JSONArray args) throws Exception {
        Capture callback = new Capture();
        assertTrue("Action missing", plugin.execute(action, args, callback));
        assertTrue("Native callback timed out", callback.done.await(60, TimeUnit.SECONDS));
        assertEquals("Callback count", 1, callback.count);
        return callback.result;
    }

    private byte[] ok(String action, byte[] key, byte[] mac, byte[] input) throws Exception {
        PluginResult result = call(action, args(key, mac, input));
        assertEquals("Native operation rejected", PluginResult.Status.OK.ordinal(), result.getStatus());
        assertEquals(PluginResult.MESSAGE_TYPE_ARRAYBUFFER, result.getMessageType());
        return Base64.decode(result.getMessage(), Base64.DEFAULT);
    }

    private void rejects(String action, JSONArray args, String code) throws Exception {
        PluginResult result = call(action, args);
        assertEquals("Rejected operation released output", PluginResult.Status.ERROR.ordinal(), result.getStatus());
        assertEquals(PluginResult.MESSAGE_TYPE_JSON, result.getMessageType());
        assertEquals(code, new JSONObject(result.getMessage()).getString("code"));
    }

    private static byte[] unhex(String value) {
        byte[] out = new byte[value.length() / 2];
        for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
        return out;
    }

    @Test public void decryptsIndependentGoReferenceVectors() throws Exception {
        JSONArray vectors;
        try (java.io.InputStream stream = InstrumentationRegistry.getInstrumentation().getContext()
                .getAssets().open("aes-ctr-hmac-memory-vectors.json");
             java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream()) {
            byte[] chunk = new byte[4096];
            for (int count; (count = stream.read(chunk)) != -1;) buffer.write(chunk, 0, count);
            vectors = new JSONArray(buffer.toString("UTF-8"));
        }
        assertEquals(9, vectors.length());
        for (int i = 0; i < vectors.length(); i++) {
            JSONObject vector = vectors.getJSONObject(i);
            byte[] key = unhex(vector.getString("key")), mac = unhex(vector.getString("keyHmac"));
            byte[] envelope = unhex(vector.getString("envelope")), expected = unhex(vector.getString("data")), plain = null;
            try {
                plain = ok("decryptBytes", key, mac, envelope);
                assertArrayEquals("Independent vector mismatch", expected, plain);
            } finally {
                Arrays.fill(key, (byte) 0); Arrays.fill(mac, (byte) 0);
                Arrays.fill(envelope, (byte) 0); Arrays.fill(expected, (byte) 0);
                if (plain != null) Arrays.fill(plain, (byte) 0);
            }
        }
    }

    @Test public void roundtripsAllBlockAndMemoryBoundaries() throws Exception {
        byte[] key = new byte[32], mac = new byte[32];
        Arrays.fill(key, (byte) 3);
        Arrays.fill(mac, (byte) 7);
        try {
            for (int length : new int[] {0, 1, 15, 16, 17, 63, 64, 65, 16383, 16384, 16385, 65535, 65536}) {
                byte[] input = new byte[length], encrypted = null, plain = null;
                for (int i = 0; i < length; i++) input[i] = (byte) (i * 31);
                try {
                    encrypted = ok("encryptBytes", key, mac, input);
                    assertEquals(length + 81, encrypted.length);
                    assertEquals(1, encrypted[0]);
                    plain = ok("decryptBytes", key, mac, encrypted);
                    assertArrayEquals("Roundtrip mismatch", input, plain);
                } finally {
                    Arrays.fill(input, (byte) 0);
                    if (encrypted != null) Arrays.fill(encrypted, (byte) 0);
                    if (plain != null) Arrays.fill(plain, (byte) 0);
                }
            }
        } finally { Arrays.fill(key, (byte) 0); Arrays.fill(mac, (byte) 0); }
    }

    @Test public void rejectsEveryTamperedBitAndTruncatedPrefix() throws Exception {
        byte[] key = new byte[32], mac = new byte[32];
        byte[] envelope = ok("encryptBytes", key, mac, new byte[17]);
        try {
            for (int offset = 0; offset < envelope.length; offset++) {
                for (int bit = 0; bit < 8; bit++) {
                    envelope[offset] ^= (byte) (1 << bit);
                    try {
                        rejects("decryptBytes", args(key, mac, envelope),
                            offset == 0 ? "INVALID_ARGUMENT" : "AUTHENTICATION_FAILED");
                    } finally { envelope[offset] ^= (byte) (1 << bit); }
                }
            }
            for (int length = 0; length < envelope.length; length++) {
                byte[] truncated = Arrays.copyOf(envelope, length);
                try { rejects("decryptBytes", args(key, mac, truncated),
                    length < 81 ? "INVALID_ARGUMENT" : "AUTHENTICATION_FAILED"); }
                finally { Arrays.fill(truncated, (byte) 0); }
            }
            mac[0] = 1;
            rejects("decryptBytes", args(key, mac, envelope), "AUTHENTICATION_FAILED");
        } finally {
            Arrays.fill(key, (byte) 0); Arrays.fill(mac, (byte) 0); Arrays.fill(envelope, (byte) 0);
        }
    }

    @Test public void directNativeCallsRejectInvalidTypesCountsAndSizes() throws Exception {
        byte[] key = new byte[32];
        rejects("encryptBytes", args(new byte[31], key, new byte[0]), "INVALID_ARGUMENT");
        rejects("encryptBytes", args(key, new byte[33], new byte[0]), "INVALID_ARGUMENT");
        rejects("encryptBytes", args(key, key, new byte[65537]), "INVALID_ARGUMENT");
        rejects("decryptBytes", args(key, key, new byte[65618]), "INVALID_ARGUMENT");
        rejects("encryptBytes", new JSONArray(), "INVALID_ARGUMENT");
        rejects("encryptBytes", args(key, key, new byte[0]).put(0), "INVALID_ARGUMENT");
        rejects("encryptBytes", new JSONArray().put(42).put("AA==").put("AA=="), "INVALID_ARGUMENT");
        rejects("decryptBytes", new JSONArray().put(JSONObject.NULL).put("AA==").put("AA=="), "INVALID_ARGUMENT");
    }

    @Test public void concurrentCallsHaveIndependentOutputsAndFreshIvs() throws Exception {
        ExecutorService callers = Executors.newFixedThreadPool(4);
        List<Future<byte[]>> jobs = new ArrayList<>();
        List<byte[]> outputs = new ArrayList<>();
        try {
            for (int i = 0; i < 16; i++) {
                final int marker = i;
                jobs.add(callers.submit(() -> {
                    byte[] key = new byte[32], mac = new byte[32], input = new byte[17], plain = null, encrypted = null;
                    boolean transferred = false;
                    Arrays.fill(input, (byte) marker);
                    try {
                        encrypted = ok("encryptBytes", key, mac, input);
                        plain = ok("decryptBytes", key, mac, encrypted);
                        assertArrayEquals("Concurrent output mismatch", input, plain);
                        transferred = true;
                        return encrypted;
                    } finally {
                        Arrays.fill(key, (byte) 0); Arrays.fill(mac, (byte) 0); Arrays.fill(input, (byte) 0);
                        if (plain != null) Arrays.fill(plain, (byte) 0);
                        if (!transferred && encrypted != null) Arrays.fill(encrypted, (byte) 0);
                    }
                }));
            }
            for (Future<byte[]> job : jobs) outputs.add(job.get(60, TimeUnit.SECONDS));
            for (int i = 0; i < outputs.size(); i++) {
                for (int j = 0; j < i; j++) assertFalse("Repeated IV",
                    Arrays.equals(Arrays.copyOfRange(outputs.get(i), 1, 17), Arrays.copyOfRange(outputs.get(j), 1, 17)));
            }
        } finally {
            callers.shutdown();
            assertTrue("Callers did not finish", callers.awaitTermination(60, TimeUnit.SECONDS));
            // Include completed results even when an earlier Future failed.
            for (Future<byte[]> job : jobs) if (job.isDone() && !job.isCancelled()) {
                try { Arrays.fill(job.get(), (byte) 0); } catch (java.util.concurrent.ExecutionException ignored) { }
            }
            for (byte[] output : outputs) Arrays.fill(output, (byte) 0);
        }
    }

    private static class Capture extends CallbackContext {
        final CountDownLatch done = new CountDownLatch(1);
        volatile PluginResult result;
        volatile int count;
        Capture() { super("synthetic-aes-test", null); }
        @Override public synchronized void sendPluginResult(PluginResult value) {
            result = value; count++; done.countDown();
        }
    }

    private static class TestCordova implements CordovaInterface {
        final ExecutorService executor;
        TestCordova(ExecutorService executor) { this.executor = executor; }
        @Override public ExecutorService getThreadPool() { return executor; }
        @Override public Context getContext() { return InstrumentationRegistry.getInstrumentation().getTargetContext(); }
        @Override public AppCompatActivity getActivity() { return null; }
        @Override public void startActivityForResult(CordovaPlugin plugin, Intent intent, int code) { throw new UnsupportedOperationException(); }
        @Override public void setActivityResultCallback(CordovaPlugin plugin) { throw new UnsupportedOperationException(); }
        @Override public Object onMessage(String id, Object data) { return null; }
        @Override public void requestPermission(CordovaPlugin plugin, int code, String permission) { throw new UnsupportedOperationException(); }
        @Override public void requestPermissions(CordovaPlugin plugin, int code, String[] permissions) { throw new UnsupportedOperationException(); }
        @Override public boolean hasPermission(String permission) { return true; }
    }
}
