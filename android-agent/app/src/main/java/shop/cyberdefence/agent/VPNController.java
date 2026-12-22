package shop.cyberdefence.agent;

import android.content.Context;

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

    static boolean isConnected(Context context) throws Exception {
        return backend(context).getState(TUNNEL) == Tunnel.State.UP;
    }
}
