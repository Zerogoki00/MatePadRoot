package com.matepad.root;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ComponentName;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.util.concurrent.Executor;
import java.util.concurrent.Executors;

public class MainActivity extends Activity implements IReporter {

    private static final String TAG = "MatePadRoot";
    private static final String KERNELSU_PACKAGE = "me.weishu.kernelsu";
    private static final String KERNELSU_ACTIVITY = "me.weishu.kernelsu.ui.MainActivity";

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

        mExec.execute(this::runExploit);
    }

    private void runExploit() {
        try {
            int rc = ExploitRunner.run(this, this);
            if (rc == 0) {
                report("\nMatePadRoot: SUCCESS\n");
                mMain.post(() -> {
                    Toast.makeText(this, "MatePadRoot: SUCCESS", Toast.LENGTH_LONG).show();
                    openKernelSU();
                });
            } else {
                String msg = rc == 2 ? "MatePadRoot: Error - setup failed"
                        : "MatePadRoot: Error - failed to patch files";
                report("\n" + msg + "\n");
                mMain.post(() -> Toast.makeText(this, msg, Toast.LENGTH_LONG).show());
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
        Toast.makeText(this, "KernelSU Manager is not installed", Toast.LENGTH_LONG).show();
    }
}
