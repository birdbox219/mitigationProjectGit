package fixed.mitigation.project;

import android.content.Intent;
import android.os.Bundle;
import android.widget.Toast;

import androidx.activity.EdgeToEdge;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import java.io.BufferedReader;
import java.io.FileReader;
import android.util.Log;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;






public class SplashActivity extends AppCompatActivity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        try {
            ApplicationInfo appInfo = getPackageManager()
                    .getApplicationInfo(getPackageName(), 0);
            String apkPath = appInfo.sourceDir;

            String hash = SecGuard.checkApkHash(apkPath);
            Log.i("SecGuard", "APK SHA256: " + hash);

        } catch (PackageManager.NameNotFoundException e) {
            e.printStackTrace();
        }
        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_splash);
//        startwatchdognative();
        if(detectHooking())
        {

            Log.e("Security Check","Hooking Detected ! activating order 66");
            finishAffinity(); // closes all activities in the task
            android.os.Process.killProcess(android.os.Process.myPid());
            System.exit(1);

            return;
        }
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.main), (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });
        if(canIStart()) {
            load_Home();
        }
        else {
            Toast.makeText(this,"Can't Start",Toast.LENGTH_SHORT).show();
        }
    }

    public void load_Home (){
        Intent intent = new Intent(this,Home.class);
        startActivity(intent);
    }
    public boolean canIStart(){
        return false;


                              //
    }


    private boolean detectHooking() {

        try {
            Class.forName("de.robv.android.xposed.XposedBridge");
            Log.e("Security Check", "Xposed class found!");
            return true; // Xposed is active
        } catch (ClassNotFoundException e) {
            // Not found, safe
        }


        String[] suspiciousLibs = {"frida", "xposed", "substrate"};
        try {
            BufferedReader reader = new BufferedReader(new FileReader("/proc/self/maps"));
            String line;
            while ((line = reader.readLine()) != null) {
                for (String suspect : suspiciousLibs) {
                    if (line.toLowerCase().contains(suspect)) {
                        Log.e("Security Check", "Suspicious library detected: " + suspect);
                        reader.close();
                        return true;
                    }
                }
            }
            reader.close();
        } catch (Exception e) {
            Log.e("Security Check", "Error reading /proc/self/maps: " + e.getMessage());
        }

        Log.e("Security Check", "No suspicious hooks found.");
        return false;
    }

//    private void startwatchdognative() {
//        new Thread(() -> {
//            SecurityUtils.watchdogLoop();
//        }).start();
//    }

}




