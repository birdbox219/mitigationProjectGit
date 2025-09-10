package fixed.mitigation.project;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.util.Log;


public class SecGuard {

    static {
        System.loadLibrary("native2-lib");
    }

    public static native String checkApkHash(String apkPath);



    }
