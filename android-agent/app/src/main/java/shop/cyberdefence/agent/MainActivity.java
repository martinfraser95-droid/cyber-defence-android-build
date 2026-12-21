package shop.cyberdefence.agent;

import android.app.Activity;
import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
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
    private Button runCheck;
    private boolean checking = false;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(28, 36, 28, 28);

        TextView title = new TextView(this);
        title.setText("Cyber Defence AI\nAndroid device agent");
        title.setTextSize(24);
        root.addView(title);

        TextView detail = new TextView(this);
        detail.setText("Connect this phone using the one-time sensor key from your Cyber Defence dashboard. The key is encrypted on this device. The agent sends device security settings and limited details about apps shown in your launcher (app name, package, version, installer and signing fingerprint) to your account dashboard. This is a security posture check, not a full antivirus scan.");
        detail.setTextSize(15);
        root.addView(detail);

        keyInput = new EditText(this);
        keyInput.setHint("Paste one-time sensor key");
        keyInput.setSingleLine(true);
        // Treat the sensor key as a credential: mask it on screen while still allowing paste.
        keyInput.setInputType(android.text.InputType.TYPE_CLASS_TEXT |
                android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        keyInput.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        root.addView(keyInput);

        save = new Button(this);
        save.setText("Save and connect device");
        root.addView(save);

        changeKey = new Button(this);
        changeKey.setText("Change connection key");
        root.addView(changeKey);

        runCheck = new Button(this);
        runCheck.setText("Connect and check device");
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
                status.setText("That key does not look complete. Copy the full one-time key from your dashboard and try again.");
                keyInput.setVisibility(View.VISIBLE);
                return;
            }
            try {
                SensorKeyStore.save(this, key);
                keyInput.setText("");
                keyInput.setVisibility(View.GONE);
                save.setVisibility(View.GONE);
                changeKey.setVisibility(View.VISIBLE);
                status.setText("Connection key saved securely. Connecting and checking this phone now...");
                runDeviceCheck();
            } catch (Exception e) {
                status.setText("Could not securely save the key: " + e.getClass().getSimpleName());
            }
        });

        changeKey.setOnClickListener(v -> {
            keyInput.setVisibility(View.VISIBLE);
            save.setVisibility(View.VISIBLE);
            keyInput.requestFocus();
            status.setText("Paste a new one-time key from your dashboard, then select Save and connect device.");
        });

        runCheck.setOnClickListener(v -> runDeviceCheck());

        try {
            if (SensorKeyStore.load(this) != null) {
                keyInput.setVisibility(View.GONE);
                save.setVisibility(View.GONE);
                changeKey.setVisibility(View.VISIBLE);
                status.setText("Saved connection found. Checking this phone automatically...");
                // Reconnect on app launch; the button remains available for a manual retry.
                root.post(this::runDeviceCheck);
            } else {
                changeKey.setVisibility(View.GONE);
                status.setText("Connect this phone with the one-time key from your dashboard.");
            }
        } catch (Exception e) {
            keyInput.setVisibility(View.VISIBLE);
            save.setVisibility(View.VISIBLE);
            changeKey.setVisibility(View.GONE);
            status.setText("The saved key cannot be read. Paste a new key from your dashboard.");
        }
    }

    private void runDeviceCheck() {
        if (checking) return;
        final String savedKey;
        try {
            savedKey = SensorKeyStore.load(this);
            if (savedKey == null || savedKey.isEmpty()) {
                keyInput.setVisibility(View.VISIBLE);
                save.setVisibility(View.VISIBLE);
                status.setText("This phone is not connected yet. Paste the one-time key from your dashboard first.");
                return;
            }
        } catch (Exception e) {
            keyInput.setVisibility(View.VISIBLE);
            save.setVisibility(View.VISIBLE);
            status.setText("The saved connection key cannot be read. Paste a new key from your dashboard.");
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
                runCheck.setText("Connect and check device");
                if (ok && backgroundScheduled) {
                    status.setText("Connected. Your device check was securely reported and automatic background checks are scheduled. Refresh the dashboard to see the latest results.");
                } else if (ok) {
                    status.setText("Connected and checked. Automatic background checks could not be scheduled, so open this app and check again later. Refresh the dashboard to see the latest results.");
                } else if (SecurityWorker.wasHeartbeatSaved()) {
                    status.setText("Connected. The latest device check reached your dashboard, but one follow-up security report did not finish. Open the dashboard to confirm the latest device status, then try again.");
                } else {
                    status.setText("We couldn't connect this phone. Check your internet and try again. Your saved connection key has been kept.");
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