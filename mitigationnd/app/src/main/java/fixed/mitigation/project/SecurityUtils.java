package fixed.mitigation.project;

public class SecurityUtils {

    static {
        System.loadLibrary("native-lib");

//        System.loadLibrary("native2-lib");
    }
    public static native boolean detectFridaPort();
    public static native void watchdogLoop();

    public static native void hardKill();
//    public static native boolean validateMemoryNative();
//    public static native boolean detectFridaAdvanced();
//    public static native boolean detectEmulator();
//    public static native boolean detectNetworkThreats();
//    public static native boolean checkEnvironmentEntropy();
//    public static native boolean verifyIntegrity();
//    public static native boolean comprehensiveValidation();


}
