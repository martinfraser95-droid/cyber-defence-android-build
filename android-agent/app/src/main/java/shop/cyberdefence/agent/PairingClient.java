package shop.cyberdefence.agent;

import android.content.Context;
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;

final class PairingClient {
    private PairingClient() {}

    static String redeem(Context context, String code) throws Exception {
        HttpURLConnection connection = (HttpURLConnection) new URL(
                BuildConfig.SUPABASE_URL + "/functions/v1/redeem-device-pairing").openConnection();
        try {
            connection.setRequestMethod("POST");
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(12000);
            connection.setReadTimeout(12000);
            connection.setUseCaches(false);
            connection.setDoInput(true);
            connection.setDoOutput(true);
            connection.setRequestProperty("Content-Type", "application/json");
            connection.setRequestProperty("apikey", BuildConfig.SUPABASE_PUBLISHABLE_KEY);
            JSONObject request = new JSONObject().put("code", code);
            try (OutputStream out = connection.getOutputStream()) {
                out.write(request.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                out.flush();
            }
            int responseCode = connection.getResponseCode();
            InputStream stream = responseCode >= 200 && responseCode < 300
                    ? connection.getInputStream() : connection.getErrorStream();
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            if (stream != null) {
                try (InputStream input = stream) {
                    byte[] buffer = new byte[1024];
                    int count;
                    while ((count = input.read(buffer)) > 0) bytes.write(buffer, 0, count);
                }
            }
            JSONObject response = new JSONObject(bytes.toString("UTF-8"));
            if (responseCode < 200 || responseCode >= 300 || !response.optBoolean("connected", false)) {
                throw new java.io.IOException("The secure setup link could not be used.");
            }
            String key = response.optString("sensor_key", "");
            if (!key.matches("cdef_[a-f0-9]{64}")) {
                throw new java.io.IOException("The secure setup response was incomplete.");
            }
            return key;
        } finally {
            connection.disconnect();
        }
    }
}
