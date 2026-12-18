package com.matepad.root;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.ComponentName;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.util.concurrent.Executor;
import java.util.concurrent.Executors;

public class MainActivity extends Activity implements IReporter {

    private static final String TAG = "MatePadRoot";
    private static final String KERNELSU_PACKAGE = "me.weishu.kernelsu";
    private static final String KERNELSU_ACTIVITY = "me.weishu.kernelsu.ui.MainActivity";
    private static final String PREFS_NAME = "matepadroot";
    private static final String KEY_AUTO_SOFT_REBOOT = "auto_soft_reboot";
    private static final int MENU_SETTINGS = 1;

    private Button btnRun;
    private ScrollView outputScroll;
    private TextView outputView;
    private final Handler mMain = new Handler(Looper.getMainLooper());
    private final Executor mExec = Executors.newSingleThreadExecutor();

    @Override
    public void report(String msg) {
        Log.i(TAG, msg.trim());
        mMain.post(() -> {
            outputView.append(msg);
            outputScroll.post(() -> outputScroll.fullScroll(View.FOCUS_DOWN));
        });
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        getActionBar().setSubtitle("HUAWEI MatePad 12 X (BKY-W09)");

        btnRun = findViewById(R.id.btnRun);
        outputScroll = findViewById(R.id.outputScroll);
        outputView = findViewById(R.id.outputView);

        btnRun.setOnClickListener(v -> {
            btnRun.setEnabled(false);
            outputView.setText("");
            mExec.execute(this::runExploit);
        });

        if (!maybeAutoStart(getIntent())) {
            report("Ready. Press Run MatePadRoot to start the exploit.\n");
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        maybeAutoStart(intent);
    }

    private boolean maybeAutoStart(Intent intent) {
        if (intent == null || !intent.getBooleanExtra("auto_start", false)) {
            return false;
        }
        intent.removeExtra("auto_start");
        if (btnRun == null || !btnRun.isEnabled()) {
            return false;
        }
        btnRun.setEnabled(false);
        outputView.setText("");
        mExec.execute(this::runExploit);
        return true;
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        MenuItem settings = menu.add(Menu.NONE, MENU_SETTINGS, Menu.NONE,
                getString(R.string.settings));
        settings.setShowAsAction(MenuItem.SHOW_AS_ACTION_IF_ROOM);
        return true;
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == MENU_SETTINGS) {
            showSettingsDialog();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private void showSettingsDialog() {
        SharedPreferences prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
        boolean checked = prefs.getBoolean(KEY_AUTO_SOFT_REBOOT, true);

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(24);
        layout.setPadding(pad, dp(8), pad, 0);

        CheckBox autoSoftReboot = new CheckBox(this);
        autoSoftReboot.setText(R.string.auto_soft_reboot);
        autoSoftReboot.setChecked(checked);
        autoSoftReboot.setOnCheckedChangeListener((buttonView, isChecked) -> {
            prefs.edit().putBoolean(KEY_AUTO_SOFT_REBOOT, isChecked).apply();
            report("[*] KernelSU auto soft reboot: "
                    + (isChecked ? "enabled" : "disabled") + "\n");
        });

        TextView summary = new TextView(this);
        summary.setText(R.string.auto_soft_reboot_summary);
        summary.setTextSize(13);
        summary.setPadding(0, dp(4), 0, 0);

        layout.addView(autoSoftReboot);
        layout.addView(summary);

        new AlertDialog.Builder(this)
                .setTitle(R.string.settings_title)
                .setView(layout)
                .setPositiveButton(R.string.close, null)
                .show();
    }

    private void runExploit() {
        try {
            int rc = ExploitRunner.run(this, this);
            if (rc == 0 || rc == 10) {
                report("\nMatePadRoot: SUCCESS\n");
                if (rc == 10) {
                    report("[*] KernelSU soft reboot triggered; waiting for userspace restart\n");
                    mMain.post(() -> Toast.makeText(this,
                            getString(R.string.toast_success_soft_reboot),
                            Toast.LENGTH_LONG).show());
                } else {
                    mMain.post(() -> {
                        Toast.makeText(this, getString(R.string.toast_success),
                                Toast.LENGTH_LONG).show();
                        openKernelSU();
                    });
                }
            } else {
                String msg = rc == 2 ? "MatePadRoot: Error - setup failed"
                        : "MatePadRoot: Error - failed to patch files";
                report("\n" + msg + "\n");
                int toastRes = rc == 2 ? R.string.toast_error_setup : R.string.toast_error_patch;
                mMain.post(() -> Toast.makeText(this, getString(toastRes),
                        Toast.LENGTH_LONG).show());
            }
        } catch (Exception e) {
            Log.e(TAG, "exploit exception", e);
            report("\nexception: " + e + "\n");
        } finally {
            mMain.post(() -> btnRun.setEnabled(true));
        }
    }

    private void openKernelSU() {
        Intent intent = new Intent();
        intent.setComponent(new ComponentName(KERNELSU_PACKAGE, KERNELSU_ACTIVITY));
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED);
        try {
            startActivity(intent);
            report("[*] KernelSU Manager launched\n");
            return;
        } catch (ActivityNotFoundException ignored) {
            // Fall back to the package's launcher activity below.
        }
        Intent launch = getPackageManager().getLaunchIntentForPackage(KERNELSU_PACKAGE);
        if (launch != null) {
            launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED);
            try {
                startActivity(launch);
                report("[*] KernelSU Manager launched\n");
                return;
            } catch (ActivityNotFoundException ignored) {
                // Fall through to the error message.
            }
        }
        report("[!] KernelSU Manager (" + KERNELSU_PACKAGE + ") is not installed\n");
        Toast.makeText(this, R.string.toast_ksu_not_installed, Toast.LENGTH_LONG).show();
    }
}
