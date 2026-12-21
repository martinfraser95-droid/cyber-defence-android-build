package shop.cyberdefence.agent;

import android.app.Activity;
import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

public class MainActivity extends Activity {
    private TextView status;
    private EditText keyInput;
    private Button save;
    private Button changeKey;
    private Button openDashboard;
    private Button runCheck;
    private boolean checking = false;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(28, 36, 28, 28);

        TextView title = new TextView(this);
        title.setText("Cyber Defence AI\nPhone protection");
        title.setTextSize(24);
        root.addView(title);

        TextView detail = new TextView(this);
        detail.setText("Connect this phone to your Cyber Defence AI account. Setup is saved securely on this phone. The app checks Android security settings and sends limited app details to your dashboard. This is a basic security check, not a full antivirus scan.");
        detail.setTextSize(15);
        root.addView(detail);

        keyInput = new EditText(this);
        keyInput.setHint("Connection code (only if needed)");
        keyInput.setSingleLine(true);
        // Treat the sensor key as a credential: mask it on screen while still allowing paste.
        keyInput.setInputType(android.text.InputType.TYPE_CLASS_TEXT |
                android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        keyInput.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        root.addView(keyInput);

        save = new Button(this);
        save.setText("Connect this phone");
        root.addView(save);

        openDashboard = new Button(this);
        openDashboard.setText("Open dashboard to connect");
        root.addView(openDashboard);

        changeKey = new Button(this);
        changeKey.setText("Fix connection");
        root.addView(changeKey);

        runCheck = new Button(this);
        runCheck.setText("Check this phone");
        root.addView(runCheck);

        status = new TextView(this);
        status.setTextSize(14);
        root.addView(status);

        // Keep controls reachable on smaller phones and when display text wraps.
        android.widget.ScrollView scroll = new android.widget.ScrollView(this);
        scroll.setFillViewport(true);
        scroll.addView(root);
        setContentView(scroll);

        save.setOnClickListener(v -> {
            String key = keyInput.getText().toString().trim();
            if (!key.startsWith("cdef_") || key.length() < 60) {
                status.setText("That setup code looks incomplete. Copy it again from your dashboard and try again.");
                keyInput.setVisibility(View.VISIBLE);
                return;
            }
            try {
                SensorKeyStore.save(this, key);
                keyInput.setText("");
                keyInput.setVisibility(View.GONE);
                save.setVisibility(View.GONE);
                changeKey.setVisibility(View.VISIBLE);
                openDashboard.setVisibility(View.GONE);
                status.setText("Setup saved. Connecting this phone now...");
                runDeviceCheck();
            } catch (Exception e) {
                status.setText("Could not securely save setup: " + e.getClass().getSimpleName());
            }
        });

        openDashboard.setOnClickListener(v -> {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("https://cyber-defence-console-frasermartin122-1704.vercel.app")));
            } catch (Exception e) {
                status.setText("Open your CyberDefence AI dashboard in your browser, then choose Add device.");
            }
        });

        changeKey.setOnClickListener(v -> {
            keyInput.setVisibility(View.VISIBLE);
            save.setVisibility(View.VISIBLE);
            openDashboard.setVisibility(View.GONE);
            keyInput.requestFocus();
            status.setText("Manual setup is only needed if the secure dashboard link cannot open the app.");
        });

        runCheck.setOnClickListener(v -> runDeviceCheck());

        keyInput.setVisibility(View.GONE);
        save.setVisibility(View.GONE);
        changeKey.setVisibility(View.GONE);
        openDashboard.setVisibility(View.VISIBLE);

        if (!handlePairingLink(getIntent())) {
            try {
                if (SensorKeyStore.load(this) != null) {
                    keyInput.setVisibility(View.GONE);
                    save.setVisibility(View.GONE);
                    changeKey.setVisibility(View.VISIBLE);
                    openDashboard.setVisibility(View.GONE);
                    status.setText("Saved connection found. Checking this phone automatically...");
                    runDeviceCheck();
                } else {
                    changeKey.setVisibility(View.GONE);
                    openDashboard.setVisibility(View.VISIBLE);
                    status.setText("To connect this phone, open your dashboard and choose Add device. Then tap Open app and connect phone.");
                }
            } catch (Exception e) {
                keyInput.setVisibility(View.GONE);
                save.setVisibility(View.GONE);
                changeKey.setVisibility(View.GONE);
                openDashboard.setVisibility(View.VISIBLE);
                status.setText("We couldn't read the saved setup. Open your dashboard and create a new connection link.");
            }
        }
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
        keyInput.setVisibility(View.GONE);
        save.setVisibility(View.GONE);
        changeKey.setVisibility(View.GONE);
        openDashboard.setVisibility(View.GONE);
        runCheck.setEnabled(false);
        status.setText("Connecting this phone securely...");
        new Thread(() -> {
            try {
                String sensorKey = PairingClient.redeem(this, code);
                SensorKeyStore.save(this, sensorKey);
                runOnUiThread(() -> {
                    runCheck.setEnabled(true);
                    changeKey.setVisibility(View.VISIBLE);
                    status.setText("Connection set up. Checking this phone now...");
                    runDeviceCheck();
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    runCheck.setEnabled(true);
                    keyInput.setVisibility(View.VISIBLE);
                    save.setVisibility(View.VISIBLE);
                    status.setText("This connection link has expired or could not be used. Create a fresh link from your dashboard and tap it again.");
                });
            }
        }).start();
        return true;
    }

    private void runDeviceCheck() {
        if (checking) return;
        final String savedKey;
        try {
            savedKey = SensorKeyStore.load(this);
            if (savedKey == null || savedKey.isEmpty()) {
                keyInput.setVisibility(View.GONE);
                save.setVisibility(View.GONE);
                openDashboard.setVisibility(View.VISIBLE);
                status.setText("This phone isn't connected yet. Open your dashboard and choose Add device to connect it.");
                return;
            }
        } catch (Exception e) {
            keyInput.setVisibility(View.GONE);
            save.setVisibility(View.GONE);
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
                } else if (SecurityWorker.wasHeartbeatSaved()) {
                    status.setText("Connected. The latest device check reached your dashboard, but one follow-up security report did not finish. Open the dashboard to confirm the latest device status, then try again.");
                } else {
                    status.setText("We couldn't connect this phone. Check your internet and try again. Your setup has been kept.");
                }
            });
        }).start();
    }

    private boolean schedule() {
        JobScheduler scheduler = (JobScheduler) getSystemService(JOB_SCHEDULER_SERVICE);
        if (scheduler == null) return false;
        JobInfo job = new JobInfo.Builder(7101, new ComponentName(this, AgentJobService.class))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPeriodic(15 * 60 * 1000L)
                .build();
        return scheduler.schedule(job) == JobScheduler.RESULT_SUCCESS;
    }
}