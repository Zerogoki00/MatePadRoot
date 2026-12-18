package com.matepad.root;

import android.app.Activity;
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

    private static final String SHELL_HELP =
            "\n=== MatePadRoot shell connection ===\n"
            + "Log output (host) : adb logcat -s MatePadRoot\n"
            + "On-demand shell   : adb forward tcp:31339 tcp:31339 && nc 127.0.0.1 31339\n"
            + "Command server    : adb forward tcp:31337 tcp:31337 (ID, READ, WRITE, LS, SHELL)\n"
            + "Auto reverse shell: host listener on tcp/31340 (device connects to 192.0.2.10:31340)\n"
            + "Root domain       : u:r:dumpstate:s0 (uid=0)\n";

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
            String msg = rc == 0 ? "MatePadRoot: SUCCESS"
                    : rc == 2 ? "MatePadRoot: Error - setup failed"
                    : "MatePadRoot: Error - failed to patch files";
            mMain.post(() -> Toast.makeText(this, msg, Toast.LENGTH_LONG).show());
        } catch (Exception e) {
            Log.e(TAG, "exploit exception", e);
            report("\nexception: " + e + "\n");
        } finally {
            report(SHELL_HELP);
            mMain.post(() -> btnRun.setEnabled(true));
        }
    }
}
