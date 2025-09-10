package fixed.mitigation.project;

import android.os.Bundle;
import android.widget.TextView;

import androidx.activity.EdgeToEdge;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import android.util.Log;

public class Home extends AppCompatActivity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        if (SecurityUtils.detectFridaPort()) {
            Log.e("Security", "Frida detected! Exiting immediately...");
            SecurityUtils.hardKill();
            return;
        }
        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_home);
//        runAllSecurityChecks();
//        Port();
        Thread watchdogThread = new Thread(SecurityUtils::watchdogLoop);
        watchdogThread.setPriority(Thread.MAX_PRIORITY);
        watchdogThread.start();

        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.main), (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });

        TextView textToPatch;
        textToPatch = findViewById(R.id.textView);





    }

//    private boolean Port()
//    {
//        if (SecurityUtils.detectFridaPort()) {
//            android.util.Log.e("Security", "Frida detected, shutting down...");
//
//            android.os.Process.killProcess(android.os.Process.myPid());
//
//            return true;
//        }
//
//        return false;
//
//
//    }




//    private void startwatchdognative() {
//        new Thread(() -> {
//            SecurityUtils.watchdogLoop();
//        }).start();
//    }



//    private boolean runAllSecurityChecks() {
//        boolean isSecure = true;
//
//        if (!SecurityUtils.validateMemoryNative()) {
//            System.out.println("Memory validation failed!");
//            isSecure = false;
//        }
//
//        if (SecurityUtils.detectFridaAdvanced()) {
//            System.out.println("Frida detected!");
//            isSecure = false;
//        }
//
//        if (SecurityUtils.detectEmulator()) {
//            System.out.println("Emulator detected!");
//            isSecure = false;
//        }
//
//        if (SecurityUtils.detectNetworkThreats()) {
//            System.out.println("Network threats detected!");
//            isSecure = false;
//        }
//
//        if (SecurityUtils.checkEnvironmentEntropy()) {
//            System.out.println("Suspicious environment detected!");
//            isSecure = false;
//        }
//
//        if (!SecurityUtils.verifyIntegrity()) {
//            System.out.println("Runtime integrity compromised!");
//            isSecure = false;
//        }
//
//        if (SecurityUtils.comprehensiveValidation()) {
//            System.out.println("Comprehensive validation detected threats!");
//            isSecure = false;
//        }
//
//        if (!isSecure) {
//            android.util.Log.e("Security", "Security checks failed, shutting down...");
//            android.os.Process.killProcess(android.os.Process.myPid());
//        }
//
//
//        return isSecure;
//    }


}