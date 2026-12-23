package shop.cyberdefence.agent;

import android.content.Context;

import com.wireguard.crypto.Key;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

final class VPNPeerClient {
    private VPNPeerClient() {}

    static String provision(String sensorKey, String clientPublicKey, String clientPrivateKey) throws Exception {
        Key.fromBase64(clientPublicKey);
        Key.fromBase64(clientPrivateKey);

        JSONObject request = new JSONObject().put("public_key", clientPublicKey);
        JSONObject response = post("/vpn-peer-provision", sensorKey, request);
        if (!response.optBoolean("ready", false)) throw new java.io.IOException("VPN service is still being set up. Your phone security check-in remains connected. Try again later.");

        JSONObject vpn = response.optJSONObject("vpn");
        if (vpn == null) throw new java.io.IOException("VPN configuration is incomplete.");

        String serverPublicKey = vpn.optString("server_public_key", "");
        Key.fromBase64(serverPublicKey);
        String endpointHost = vpn.optString("endpoint_host", "");
        int endpointPort = vpn.optInt("endpoint_port", 0);
        if (!validEndpoint(endpointHost, endpointPort)) throw new java.io.IOException("VPN endpoint is invalid.");

        List<String> addresses = readStrings(vpn.optJSONArray("client_addresses"), 2, 2);
        boolean hasIPv4 = false, hasIPv6 = false;
        for (String address : addresses) {
            if (address.endsWith("/32") && isCIDR(address, true)) hasIPv4 = true;
            if (address.endsWith("/128") && isCIDR(address, false)) hasIPv6 = true;
        }
        if (!hasIPv4 || !hasIPv6) throw new java.io.IOException("VPN device addresses are incomplete.");

        List<String> allowedIPs = readStrings(vpn.optJSONArray("allowed_ips"), 2, 8);
        if (!allowedIPs.contains("0.0.0.0/0") || !allowedIPs.contains("::/0")) {
            throw new java.io.IOException("VPN routes are incomplete.");
        }
        for (String route : allowedIPs) if (!isCIDR(route, null)) throw new java.io.IOException("VPN route is invalid.");

        List<String> dnsServers = readStrings(vpn.optJSONArray("dns_servers"), 1, 4);
        for (String dns : dnsServers) if (!isIPAddress(dns)) throw new java.io.IOException("VPN DNS settings are invalid.");

        int mtu = vpn.optInt("mtu", 0);
        int keepalive = vpn.optInt("persistent_keepalive", 25);
        if (mtu < 1280 || mtu > 9000 || keepalive < 0 || keepalive > 65535) {
            throw new java.io.IOException("VPN connection settings are invalid.");
        }

        String endpoint = endpointHost.contains(":")
                ? "[" + endpointHost + "]:" + endpointPort
                : endpointHost + ":" + endpointPort;

        StringBuilder config = new StringBuilder();
        config.append("[Interface]\n")
                .append("PrivateKey = ").append(clientPrivateKey).append('\n')
                .append("Address = ").append(String.join(", ", addresses)).append('\n')
                .append("DNS = ").append(String.join(", ", dnsServers)).append('\n')
                .append("MTU = ").append(mtu).append("\n\n")
                .append("[Peer]\n")
                .append("PublicKey = ").append(serverPublicKey).append('\n')
                .append("Endpoint = ").append(endpoint).append('\n')
                .append("AllowedIPs = ").append(String.join(", ", allowedIPs)).append('\n')
                .append("PersistentKeepalive = ").append(keepalive).append('\n');
        return config.toString();
    }

    static boolean revoke(String sensorKey) throws Exception {
        JSONObject response = post("/vpn-peer-revoke", sensorKey, new JSONObject());
        return response.optBoolean("revoked", false);
    }

    private static JSONObject post(String function, String sensorKey, JSONObject body) throws Exception {
        HttpURLConnection connection = (HttpURLConnection) new URL(
                BuildConfig.SUPABASE_URL + "/functions/v1" + function).openConnection();
        try {
            connection.setRequestMethod("POST");
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(10000);
            connection.setReadTimeout(12000);
            connection.setUseCaches(false);
            connection.setDoInput(true);
            connection.setDoOutput(true);
            connection.setRequestProperty("Content-Type", "application/json");
            connection.setRequestProperty("apikey", BuildConfig.SUPABASE_PUBLISHABLE_KEY);
            connection.setRequestProperty("Authorization", "Bearer " + sensorKey);
            try (OutputStream output = connection.getOutputStream()) {
                output.write(body.toString().getBytes(StandardCharsets.UTF_8));
                output.flush();
            }
            int code = connection.getResponseCode();
            InputStream stream = code >= 200 && code < 300
                    ? connection.getInputStream() : connection.getErrorStream();
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            if (stream != null) {
                try (InputStream input = stream) {
                    byte[] buffer = new byte[1024];
                    int count;
                    while ((count = input.read(buffer)) > 0) {
                        if (bytes.size() + count > 8192) throw new java.io.IOException("VPN response too large.");
                        bytes.write(buffer, 0, count);
                    }
                }
            }
            JSONObject response = new JSONObject(bytes.toString("UTF-8"));
            if (code < 200 || code >= 300) {
                if (code == 409) throw new java.io.IOException("A different VPN key is already registered for this phone.");
                throw new java.io.IOException(requestFailureMessage(code));
            }
            return response;
        } finally {
            connection.disconnect();
        }
    }

    static String requestFailureMessage(int code) {
        if (code == 401 || code == 403) {
            return "Your device connection needs refreshing. Reconnect this phone from the dashboard.";
        }
        if (code == 429) {
            return "VPN setup is busy. Wait a moment and try again.";
        }
        if (code == 502 || code == 504) {
            return "The VPN gateway is temporarily unavailable. Your phone security check-in remains connected. Try again shortly.";
        }
        if (code == 503) {
            return "VPN service is still being set up. Your phone security check-in remains connected. Try again later.";
        }
        return "VPN service could not complete the request.";
    }

    private static List<String> readStrings(JSONArray values, int minimum, int maximum) throws Exception {
        if (values == null || values.length() < minimum || values.length() > maximum) {
            throw new java.io.IOException("VPN configuration list is invalid.");
        }
        List<String> result = new ArrayList<>();
        for (int i = 0; i < values.length(); i++) {
            Object value = values.get(i);
            if (!(value instanceof String) || ((String) value).isEmpty()) {
                throw new java.io.IOException("VPN configuration list is invalid.");
            }
            result.add((String) value);
        }
        return result;
    }

    private static boolean validEndpoint(String host, int port) {
        if (host == null || host.isEmpty() || host.length() > 253 || port < 1 || port > 65535) return false;
        if (host.contains(":")) {
            try { return InetAddress.getByName(host) instanceof Inet6Address; }
            catch (Exception ignored) { return false; }
        }
        if (isIPv4(host)) return true;
        if (!host.matches("[A-Za-z0-9.-]+")) return false;
        String[] labels = host.split("\\.", -1);
        if (labels.length < 2) return false;
        for (String label : labels) {
            if (label.isEmpty() || label.length() > 63 || label.startsWith("-") || label.endsWith("-")) return false;
        }
        return true;
    }

    private static boolean isIPv4(String value) {
        if (value == null || !value.matches("[0-9.]+")) return false;
        try { return InetAddress.getByName(value) instanceof Inet4Address; }
        catch (Exception ignored) { return false; }
    }

    private static boolean isIPAddress(String value) {
        return isIPv4(value) || (value != null && value.contains(":") && validIPv6(value));
    }

    private static boolean validIPv6(String value) {
        if (!value.matches("[0-9A-Fa-f:]+") || value.contains(":::")) return false;
        try { return InetAddress.getByName(value) instanceof Inet6Address; }
        catch (Exception ignored) { return false; }
    }

    private static boolean isCIDR(String value, Boolean requireIPv4) {
        String[] parts = value.split("/", -1);
        if (parts.length != 2) return false;
        try {
            int prefix = Integer.parseInt(parts[1]);
            if (isIPv4(parts[0])) return (requireIPv4 == null || requireIPv4) && prefix >= 0 && prefix <= 32;
            if (isIPAddress(parts[0]) && parts[0].contains(":")) return (requireIPv4 == null || !requireIPv4) && prefix >= 0 && prefix <= 128;
        } catch (NumberFormatException ignored) { return false; }
        return false;
    }
}
