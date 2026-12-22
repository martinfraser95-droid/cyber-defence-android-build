package shop.cyberdefence.agent;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;

import java.net.Inet4Address;
import java.net.Inet6Address;

import com.wireguard.android.backend.Backend;
import com.wireguard.android.backend.GoBackend;
import com.wireguard.android.backend.Tunnel;
import com.wireguard.config.Config;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

final class VPNController {
    private static final String TUNNEL_NAME = "cyberdefence";
    private static volatile GoBackend backend;

    private static final Tunnel TUNNEL = new Tunnel() {
        @Override public String getName() { return TUNNEL_NAME; }
        @Override public void onStateChange(State newState) { }
    };

    private VPNController() {}

    private static Backend backend(Context context) {
        GoBackend current = backend;
        if (current != null) return current;
        synchronized (VPNController.class) {
            if (backend == null) backend = new GoBackend(context.getApplicationContext());
            return backend;
        }
    }

    static void connect(Context context, String configText) throws Exception {
        Config config = Config.parse(new ByteArrayInputStream(configText.getBytes(StandardCharsets.UTF_8)));
        backend(context).setState(TUNNEL, Tunnel.State.UP, config);
    }

    static void disconnect(Context context) throws Exception {
        backend(context).setState(TUNNEL, Tunnel.State.DOWN, null);
    }

    static boolean isAlwaysOn(Context context) throws Exception {
        return backend(context).isAlwaysOn();
    }

    static boolean isLockdownEnabled(Context context) throws Exception {
        return backend(context).isLockdownEnabled();
    }

    static boolean isConnected(Context context) throws Exception {
        if (backend(context).getState(TUNNEL) != Tunnel.State.UP) return false;
        ConnectivityManager connectivity = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (connectivity == null) return false;
        Network activeNetwork = connectivity.getActiveNetwork();
        if (activeNetwork == null) return false;
        NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(activeNetwork);
        if (capabilities == null || !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return false;
        LinkProperties properties = connectivity.getLinkProperties(activeNetwork);
        if (properties == null || properties.getDnsServers().isEmpty()) return false;
        boolean hasIPv4Default = false;
        boolean hasIPv6Default = false;
        for (RouteInfo route : properties.getRoutes()) {
            if (route.getDestination().getPrefixLength() != 0) continue;
            if (route.getDestination().getAddress() instanceof Inet4Address) hasIPv4Default = true;
            if (route.getDestination().getAddress() instanceof Inet6Address) hasIPv6Default = true;
        }
        return hasIPv4Default && hasIPv6Default;
    }
}
