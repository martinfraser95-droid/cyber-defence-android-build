package shop.cyberdefence.agent;

import android.app.Activity;
import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Intent;
import android.net.Uri;
import android.net.VpnService;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

public class MainActivity extends Activity {
    private TextView status;
    private Button changeKey;
    private Button openDashboard;
    private Button runCheck;
    private Button connectVpn;
    private Button disconnectVpn;
    private Button removeVpn;
    private TextView vpnStatus;
    private TextView lockdownStatus;
    private Button lockdownSettings;
    private boolean checking = false;
    private boolean vpnBusy = false;
    private static final int VPN_PERMISSION_REQUEST = 7202;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(28, 36, 28, 28);

        TextView title = new TextView(this);
        title.setText("Cyber Defence AI\nPhone security check");
        title.setTextSize(24);
        root.addView(title);

        TextView detail = new TextView(this);
        detail.setText("Connect this phone to your Cyber Defence AI account. Setup is saved securely on this phone. The check reads Android security settings and details for up to 40 apps shown in your launcher. It does not read your messages, photos, personal files or passwords. This is a basic security check, not a full antivirus scan.");
        detail.setTextSize(15);
        root.addView(detail);

        openDashboard = new Button(this);
        openDashboard.setText("Open dashboard to connect");
        root.addView(openDashboard);

        changeKey = new Button(this);
        changeKey.setText("Reconnect from dashboard");
        root.addView(changeKey);

        runCheck = new Button(this);
        runCheck.setText("Check this phone");
        root.addView(runCheck);

        vpnStatus = new TextView(this);
        vpnStatus.setTextSize(14);
        vpnStatus.setText("VPN not connected.");
        root.addView(vpnStatus);

        lockdownStatus = new TextView(this);
        lockdownStatus.setTextSize(14);
        lockdownStatus.setText("VPN leak protection is not enabled.");
        root.addView(lockdownStatus);

        lockdownSettings = new Button(this);
        lockdownSettings.setText("Open VPN leak-protection settings");
        root.addView(lockdownSettings);

        connectVpn = new Button(this);
        connectVpn.setText("Connect VPN");
        root.addView(connectVpn);

        disconnectVpn = new Button(this);
        disconnectVpn.setText("Disconnect VPN");
        disconnectVpn.setVisibility(View.GONE);
        root.addView(disconnectVpn);

        removeVpn = new Button(this);
        removeVpn.setText("Remove VPN profile");
        removeVpn.setVisibility(View.GONE);
        root.addView(removeVpn);

        status = new TextView(this);
        status.setTextSize(14);
        root.addView(status);

        // Keep controls reachable on smaller phones and when display text wraps.
        android.widget.ScrollView scroll = new android.widget.ScrollView(this);
        scroll.setFillViewport(true);
        scroll.addView(root);
        setContentView(scroll);

        openDashboard.setOnClickListener(v -> {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("https://cyberdefenceai.shop")));
            } catch (Exception e) {
                status.setText("Open your CyberDefence AI dashboard in your browser, then choose Add device.");
            }
        });

        changeKey.setOnClickListener(v -> {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("https://cyberdefenceai.shop")));
            } catch (Exception e) {
                status.setText("Open your dashboard in your browser and choose Reconnect beside this phone.");
            }
        });

        runCheck.setOnClickListener(v -> runDeviceCheck());
        lockdownSettings.setOnClickListener(v -> {
            try {
                startActivity(new Intent(android.provider.Settings.ACTION_VPN_SETTINGS));
            } catch (Exception e) {
                lockdownStatus.setText("Open Android Settings, then Network and internet, then VPN, to enable Always-on VPN and Block connections without VPN.");
            }
        });
        connectVpn.setOnClickListener(v -> requestVpnPermission());
        disconnectVpn.setOnClickListener(v -> disconnectVpn());
        removeVpn.setOnClickListener(v -> removeVpnProfile());

        changeKey.setVisibility(View.GONE);
        openDashboard.setVisibility(View.VISIBLE);

        if (!handlePairingLink(getIntent())) {
            try {
                if (SensorKeyStore.load(this) != null) {

                    changeKey.setVisibility(View.VISIBLE);
                    openDashboard.setVisibility(View.GONE);
                    status.setText("Saved connection found. Checking this phone automatically...");
                    showVpnControls(true);
                    refreshVpnStatus();
                    runDeviceCheck();
                } else {
                    changeKey.setVisibility(View.GONE);
                    openDashboard.setVisibility(View.VISIBLE);
                    boolean accessRevoked = getSharedPreferences("agent_event_state", MODE_PRIVATE)
                            .getBoolean("credential_revoked", false);
                    status.setText(accessRevoked
                            ? "This phone's account access was revoked. Open your dashboard to connect it again."
                            : "To connect this phone, open your dashboard and choose Add device. Then tap Open app and connect phone.");
                    showVpnControls(false);
                }
            } catch (Exception e) {

                changeKey.setVisibility(View.GONE);
                openDashboard.setVisibility(View.VISIBLE);
                status.setText("We couldn't read the saved setup. Open your dashboard and create a new connection link.");
            }
        }
    }

    @Override protected void onResume() {
        super.onResume();
        boolean accessRevoked = getSharedPreferences("agent_event_state", MODE_PRIVATE)
                .getBoolean("credential_revoked", false);
        if (hasSensorKeyCredential() || accessRevoked) refreshVpnStatus();
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handlePairingLink(intent);
    }

    private boolean handlePairingLink(Intent intent) {
        Uri uri = intent == null ? null : intent.getData();
        if (uri == null || !"cyberdefenceai".equals(uri.getScheme())) return false;
        if ("check".equals(uri.getHost())) {
            status.setText("Starting a fresh security check for this phone...");
            runDeviceCheck();
            return true;
        }
        if (!"pair".equals(uri.getHost())) return false;
        String code = uri.getQueryParameter("code");
        if (code == null || !code.matches("pair_[a-f0-9]{64}")) {
            status.setText("That connection link is incomplete. Create a new one from your dashboard.");
            return true;
        }

        changeKey.setVisibility(View.GONE);
        openDashboard.setVisibility(View.GONE);
        runCheck.setEnabled(false);
        status.setText("Connecting this phone securely...");
        new Thread(() -> {
            try {
                String sensorKey = PairingClient.redeem(this, code);
                SensorKeyStore.save(this, sensorKey);
                getSharedPreferences("agent_event_state", MODE_PRIVATE).edit().remove("credential_revoked").remove("vpn_peer_removal_pending").commit();
                runOnUiThread(() -> {
                    runCheck.setEnabled(true);
                    changeKey.setVisibility(View.VISIBLE);
                    status.setText("Connection set up. Checking this phone now...");
                    showVpnControls(true);
                    refreshVpnStatus();
                    runDeviceCheck();
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    runCheck.setEnabled(true);
                    openDashboard.setVisibility(View.VISIBLE);
                    status.setText("This connection link has expired or could not be used. Open your dashboard and create a fresh connection link.");
                });
            }
        }).start();
        return true;
    }


    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == VPN_PERMISSION_REQUEST) {
            if (resultCode == RESULT_OK) connectVpnNow();
            else vpnStatus.setText("VPN permission was not approved. Your device check-in remains connected.");
        }
    }

    private void showVpnControls(boolean linked) {
        if (connectVpn == null) return;
        boolean accessRevoked = getSharedPreferences("agent_event_state", MODE_PRIVATE)
                .getBoolean("credential_revoked", false);
        connectVpn.setVisibility(linked && !accessRevoked ? View.VISIBLE : View.GONE);
        disconnectVpn.setVisibility(View.GONE);
        removeVpn.setVisibility(linked && hasRegisteredVpnPeer() ? View.VISIBLE : View.GONE);
        boolean peerRegistered = linked && hasRegisteredVpnPeer() && !accessRevoked;
        lockdownStatus.setVisibility(peerRegistered ? View.VISIBLE : View.GONE);
        lockdownSettings.setVisibility(peerRegistered ? View.VISIBLE : View.GONE);
    }

    private void requestVpnPermission() {
        if (vpnBusy) return;
        try {
            String sensorKey = SensorKeyStore.load(this);
            if (sensorKey == null || sensorKey.isEmpty()) {
                vpnStatus.setText("Connect this phone to your dashboard before setting up VPN.");
                return;
            }
            Intent permission = VpnService.prepare(this);
            if (permission != null) startActivityForResult(permission, VPN_PERMISSION_REQUEST);
            else connectVpnNow();
        } catch (Exception e) {
            vpnStatus.setText("The saved device setup could not be read. Reconnect this phone from your dashboard.");
        }
    }

    private void connectVpnNow() {
        if (vpnBusy) return;
        vpnBusy = true;
        connectVpn.setEnabled(false);
        vpnStatus.setText("Setting up the secure VPN connection...");
        new Thread(() -> {
            try {
                String sensorKey = SensorKeyStore.load(this);
                if (sensorKey == null || sensorKey.isEmpty()) throw new java.io.IOException("Device setup is missing.");
                com.wireguard.crypto.KeyPair keyPair = WireGuardKeyStore.loadOrCreate(this);
                String config = VPNPeerClient.provision(
                        sensorKey,
                        keyPair.getPublicKey().toBase64(),
                        keyPair.getPrivateKey().toBase64()
                );
                getSharedPreferences("vpn_secure_config", MODE_PRIVATE).edit().putBoolean("peer_registered", true).apply();
                VPNController.connect(this, config);
                boolean connected = VPNController.isConnected(this);
                runOnUiThread(() -> {
                    vpnBusy = false;
                    connectVpn.setEnabled(true);
                    if (connected) {
                        vpnStatus.setText("VPN connected. Android confirms the WireGuard tunnel is running.");
                        connectVpn.setVisibility(View.GONE);
                        disconnectVpn.setVisibility(View.VISIBLE);
                    } else {
                        vpnStatus.setText("Android accepted the VPN setup request. Waiting for the tunnel to report connected.");
                    }
                    refreshVpnStatus();
                    scheduleVpnStatusRefresh();
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    vpnBusy = false;
                    connectVpn.setEnabled(true);
                    String message = e.getMessage();
                    boolean peerConflict = message != null && message.contains("different VPN key");
                    boolean setupPending = message != null && message.startsWith("VPN service is still being set up.");
                    boolean reconnectNeeded = message != null && message.startsWith("Your device connection needs refreshing.");
                    if (peerConflict) {
                        getSharedPreferences("vpn_secure_config", MODE_PRIVATE).edit().putBoolean("peer_registered", true).apply();
                    }
                    vpnStatus.setText(peerConflict
                            ? "A previous VPN key is registered. Remove the old VPN profile, then connect again."
                            : setupPending || reconnectNeeded
                                ? message
                                : "VPN could not connect. Check your internet and try again. Your device check-in is unchanged.");
                    removeVpn.setVisibility(hasRegisteredVpnPeer() ? View.VISIBLE : View.GONE);
                });
            }
        }).start();
    }

    private void disconnectVpn() {
        if (vpnBusy) return;
        vpnBusy = true;
        disconnectVpn.setEnabled(false);
        vpnStatus.setText("Disconnecting VPN...");
        new Thread(() -> {
            try {
                VPNController.disconnect(this);
                runOnUiThread(() -> {
                    vpnBusy = false;
                    disconnectVpn.setEnabled(true);
                    vpnStatus.setText("VPN disconnected. Your device check-in remains active.");
                    disconnectVpn.setVisibility(View.GONE);
                    connectVpn.setVisibility(View.VISIBLE);
                    refreshVpnStatus();
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    vpnBusy = false;
                    disconnectVpn.setEnabled(true);
                    vpnStatus.setText("Android could not confirm that the VPN stopped. Check VPN settings.");
                });
            }
        }).start();
    }

    private void removeVpnProfile() {
        if (vpnBusy) return;
        try {
            boolean alwaysOn = VPNController.isAlwaysOn(this);
            boolean lockdown = VPNController.isLockdownEnabled(this);
            if (alwaysOn || lockdown) {
                vpnStatus.setText(lockdown
                        ? "Turn off Always-on VPN and Block connections without VPN in Android VPN settings before removing this profile, otherwise Android may block all internet traffic."
                        : "Turn off Always-on VPN in Android VPN settings before removing this profile.");
                startActivity(new Intent(android.provider.Settings.ACTION_VPN_SETTINGS));
                return;
            }
        } catch (Exception e) {
            vpnStatus.setText("Android VPN safety settings could not be checked. Open VPN settings and turn off Always-on VPN and lockdown before removing this profile.");
            return;
        }
        vpnBusy = true;
        removeVpn.setEnabled(false);
        vpnStatus.setText("Removing this phone's VPN profile...");
        new Thread(() -> {
            final String sensorKey;
            try {
                sensorKey = SensorKeyStore.load(this);
                if (sensorKey == null || sensorKey.isEmpty()) throw new java.io.IOException("Saved device setup is missing.");
            } catch (Exception e) {
                runOnUiThread(() -> {
                    vpnBusy = false;
                    removeVpn.setEnabled(true);
                    vpnStatus.setText("The saved device setup could not be read. Reconnect this phone before removing its VPN profile.");
                });
                return;
            }

            try {
                if (!VPNPeerClient.revoke(sensorKey)) {
                    runOnUiThread(() -> {
                        vpnBusy = false;
                        removeVpn.setEnabled(true);
                        vpnStatus.setText("The VPN server did not confirm peer removal. The saved VPN key was kept so you can retry safely.");
                    });
                    return;
                }
            } catch (Exception e) {
                runOnUiThread(() -> {
                    vpnBusy = false;
                    removeVpn.setEnabled(true);
                    vpnStatus.setText("The VPN server could not be reached. The saved VPN profile and private key were kept.");
                });
                return;
            }

            try {
                VPNController.disconnect(this);
            } catch (Exception e) {
                runOnUiThread(() -> {
                    vpnBusy = false;
                    removeVpn.setEnabled(true);
                    vpnStatus.setText("The VPN server removed this phone, but Android did not confirm the local tunnel stopped. Keep the profile so cleanup can be retried.");
                });
                return;
            }

            try {
                WireGuardKeyStore.delete(this);
            } catch (Exception e) {
                runOnUiThread(() -> {
                    vpnBusy = false;
                    removeVpn.setEnabled(true);
                    vpnStatus.setText("The VPN server removed this phone and the tunnel stopped, but Android could not delete the saved private key. Retry cleanup.");
                });
                return;
            }

            boolean credentialRevoked = getSharedPreferences("agent_event_state", MODE_PRIVATE)
                    .getBoolean("credential_revoked", false);
            if (credentialRevoked) {
                try {
                    SensorKeyStore.delete(this);
                } catch (Exception e) {
                    runOnUiThread(() -> {
                        vpnBusy = false;
                        removeVpn.setEnabled(true);
                        vpnStatus.setText("The VPN peer was removed, but Android could not clear the revoked device credential. Retry cleanup.");
                    });
                    return;
                }
            }

            getSharedPreferences("vpn_secure_config", MODE_PRIVATE).edit().putBoolean("peer_registered", false).apply();
            if (credentialRevoked) {
                getSharedPreferences("agent_event_state", MODE_PRIVATE).edit().putBoolean("vpn_peer_removal_pending", false).commit();
            }
            runOnUiThread(() -> {
                vpnBusy = false;
                removeVpn.setEnabled(true);
                vpnStatus.setText(credentialRevoked
                        ? "Account access was revoked. The VPN profile and saved device credential were removed. Open your dashboard to reconnect."
                        : "VPN profile removed from this phone and its gateway peer was revoked.");
                if (credentialRevoked) {
                    openDashboard.setVisibility(View.VISIBLE);
                    changeKey.setVisibility(View.GONE);
                    lockdownStatus.setVisibility(View.GONE);
                    lockdownSettings.setVisibility(View.GONE);
                }
                disconnectVpn.setVisibility(View.GONE);
                connectVpn.setVisibility(credentialRevoked ? View.GONE : View.VISIBLE);
                removeVpn.setVisibility(View.GONE);
            });
        }).start();
    }

    private boolean hasRegisteredVpnPeer() {
        return getSharedPreferences("vpn_secure_config", MODE_PRIVATE).getBoolean("peer_registered", false);
    }

    private void scheduleVpnStatusRefresh() {
        Handler handler = new Handler(Looper.getMainLooper());
        handler.postDelayed(this::refreshVpnStatus, 1000);
        handler.postDelayed(this::refreshVpnStatus, 3000);
        handler.postDelayed(this::refreshVpnStatus, 6000);
    }

    private void refreshVpnStatus() {
        if (vpnStatus == null) return;
        new Thread(() -> {
            try {
                boolean connected = VPNController.isConnected(this);
                boolean alwaysOn = VPNController.isAlwaysOn(this);
                boolean lockdown = VPNController.isLockdownEnabled(this);
                boolean accessRevoked = getSharedPreferences("agent_event_state", MODE_PRIVATE)
                        .getBoolean("credential_revoked", false);
                runOnUiThread(() -> {
                    vpnStatus.setText(connected
                            ? "VPN connected. Android confirms the WireGuard tunnel is running."
                            : "VPN not connected.");
                    lockdownStatus.setText(accessRevoked && lockdown
                            ? "Android lockdown is active. If this device's VPN was revoked, turn off Block connections without VPN in Android settings to restore internet access."
                            : lockdown
                                ? "Leak protection is enabled. Android will block internet traffic if this VPN stops."
                                : alwaysOn
                                    ? "Always-on VPN is enabled. Turn on Block connections without VPN to stop traffic bypass."
                                    : "VPN leak protection is off. Enable Always-on VPN and Block connections without VPN in Android settings.");
                    boolean peerRegistered = hasRegisteredVpnPeer();
                    boolean showLockdownHelp = (peerRegistered && !accessRevoked) || (accessRevoked && lockdown);
                    connectVpn.setVisibility(!accessRevoked && !connected ? View.VISIBLE : View.GONE);
                    disconnectVpn.setVisibility(connected ? View.VISIBLE : View.GONE);
                    removeVpn.setVisibility(peerRegistered ? View.VISIBLE : View.GONE);
                    lockdownSettings.setVisibility(showLockdownHelp ? View.VISIBLE : View.GONE);
                    lockdownStatus.setVisibility(showLockdownHelp ? View.VISIBLE : View.GONE);
                });
            } catch (Exception e) {
                runOnUiThread(() -> vpnStatus.setText("VPN status is not available yet."));
            }
        }).start();
    }

    private boolean hasSensorKeyCredential() {
        try {
            String token = SensorKeyStore.load(this);
            return token != null && !token.isEmpty();
        } catch (Exception e) {
            return false;
        }
    }

    private void runDeviceCheck() {
        if (checking) return;
        final String savedKey;
        try {
            savedKey = SensorKeyStore.load(this);
            if (savedKey == null || savedKey.isEmpty()) {

                openDashboard.setVisibility(View.VISIBLE);
                status.setText("This phone isn't connected yet. Open your dashboard and choose Add device to connect it.");
                return;
            }
        } catch (Exception e) {

            openDashboard.setVisibility(View.VISIBLE);
            status.setText("We couldn't read the saved setup. Open your dashboard and create a new connection link.");
            return;
        }

        checking = true;
        runCheck.setEnabled(false);
        runCheck.setText("Checking...");
        boolean backgroundScheduled = schedule();
        status.setText("Checking this phone's security settings and securely connecting...");
        new Thread(() -> {
            boolean ok = SecurityWorker.run(getApplicationContext());
            runOnUiThread(() -> {
                checking = false;
                runCheck.setEnabled(true);
                runCheck.setText("Check this phone");
                if (ok && backgroundScheduled) {
                    status.setText("Connected. Your device check was securely reported and automatic background checks are scheduled. Refresh the dashboard to see the latest results.");
                } else if (ok) {
                    status.setText("Connected and checked. Automatic background checks could not be scheduled, so open this app and check again later. Refresh the dashboard to see the latest results.");
                } else if (getSharedPreferences("agent_event_state", MODE_PRIVATE).getBoolean("credential_revoked", false)) {
                    openDashboard.setVisibility(View.VISIBLE);
                    changeKey.setVisibility(View.GONE);
                    if (getSharedPreferences("agent_event_state", MODE_PRIVATE).getBoolean("vpn_peer_removal_pending", false)) {
                        status.setText("This phone's account access was revoked. Its VPN has been stopped locally, but server removal is still pending. Keep this app installed and tap Remove VPN profile to retry.");
                        connectVpn.setVisibility(View.GONE);
                        disconnectVpn.setVisibility(View.GONE);
                        removeVpn.setVisibility(hasRegisteredVpnPeer() ? View.VISIBLE : View.GONE);
                        lockdownStatus.setVisibility(View.GONE);
                        lockdownSettings.setVisibility(View.GONE);
                    } else {
                        status.setText("This phone's account access was revoked. Its VPN peer and saved keys were removed. Open your dashboard to connect it again.");
                        showVpnControls(false);
                    }
                } else if (SecurityWorker.wasHeartbeatSaved()) {
                    status.setText("Connected. The latest device check reached your dashboard, but one follow-up security report did not finish. Open the dashboard to confirm the latest device status, then try again.");
                } else {
                    status.setText("We couldn't connect this phone. Check your internet and try again. Your setup has been kept.");
                }
            });
        }).start();
    }

    private boolean schedule() {
        try {
            JobScheduler scheduler = (JobScheduler) getSystemService(JOB_SCHEDULER_SERVICE);
            if (scheduler == null) return false;
            JobInfo job = new JobInfo.Builder(7101, new ComponentName(this, AgentJobService.class))
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPeriodic(15 * 60 * 1000L)
                    .build();
            return scheduler.schedule(job) == JobScheduler.RESULT_SUCCESS;
        } catch (RuntimeException e) {
            // A scheduler failure must not crash the foreground device check.
            return false;
        }
    }
}