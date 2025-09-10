//#include <jni.h>
//#include <sys/socket.h>
//#include <arpa/inet.h>
//#include <unistd.h>
//#include <thread>
//#include <chrono>
//#include <random>
//
//extern "C"
//JNIEXPORT jboolean JNICALL
//Java_fixed_mitigation_project_SecurityUtils_detectFridaPort(
//        JNIEnv *env,
//        jclass /* this */) {
//
//    int ports[] = {27042, 27043};
//    for (int port : ports) {
//        int sock = socket(AF_INET, SOCK_STREAM, 0);
//        if (sock < 0) continue;
//
//        sockaddr_in addr{};
//        addr.sin_family = AF_INET;
//        addr.sin_port = htons(port);
//        addr.sin_addr.s_addr = inet_addr("127.0.0.1");
//
//        int result = connect(sock, (struct sockaddr*)&addr, sizeof(addr));
//        close(sock);
//
//        if (result == 0) {
//            return JNI_TRUE;
//        }
//    }
//    return JNI_FALSE;
//
//
//
//
//}




//All modification done under ME mahmoud elsayed :)


#include <jni.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <thread>
#include <chrono>
#include <random>
#include <cstdlib> // for _exit
#include <android/log.h>

// Internal helper (not JNI)
//static bool detectFridaPortNative() {
//    int ports[] = {27042, 27043};
//    for (int port : ports) {
//        int sock = socket(AF_INET, SOCK_STREAM, 0);
//        if (sock < 0) continue;
//
//        sockaddr_in addr{};
//        addr.sin_family = AF_INET;
//        addr.sin_port = htons(port);
//        addr.sin_addr.s_addr = inet_addr("127.0.0.1");
//
//        int result = connect(sock, (struct sockaddr*)&addr, sizeof(addr));
//        close(sock);
//
//        if (result == 0) {
//            return true;
//        }
//    }
//    return false;
//}
//
//// Helper: random delay between min and max ms
//static int randomDelayMs(int minMs, int maxMs) {
//    std::random_device rd;
//    std::mt19937 gen(rd());
//    std::uniform_int_distribution<> distr(minMs, maxMs);
//    return distr(gen);
//}
//
//// JNI wrapper for detectFridaPort
//extern "C"
//JNIEXPORT jboolean JNICALL
//Java_fixed_mitigation_project_SecurityUtils_detectFridaPort(
//        JNIEnv *env,
//        jclass /* this */) {
//    return detectFridaPortNative() ? JNI_TRUE : JNI_FALSE;
//}
//
//// JNI watchdog loop
//extern "C"
//JNIEXPORT void JNICALL
//Java_fixed_mitigation_project_SecurityUtils_watchdogLoop(
//        JNIEnv *env,
//        jclass /* this */) {
//    while (true) {
//        if (detectFridaPortNative()) {
//            __android_log_print(ANDROID_LOG_ERROR, "Security", "Frida port detected! Killing process...");
//
//            _exit(0);
//        }
//
//
//        int delay = randomDelayMs(1000, 6000);
//        std::this_thread::sleep_for(std::chrono::milliseconds(delay));
//    }
//}



#include <jni.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <sys/syscall.h>
#include <csignal>
#include <random>
#include <thread>
#include <chrono>
#include <android/log.h>

#define LOG_TAG "Security"

// ----------------- Frida Port Detection -----------------
static bool detectFridaPortNative() {
    int ports[] = {27042, 27043}; // default Frida ports
    for (int port : ports) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) continue;

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = inet_addr("127.0.0.1");

        int result = connect(sock, (struct sockaddr*)&addr, sizeof(addr));
        close(sock);

        if (result == 0) {
            return true; // Frida port is open
        }
    }
    return false;
}

// ----------------- Random Delay Helper -----------------
static int randomDelayMs(int minMs, int maxMs) {
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> distr(minMs, maxMs);
    return distr(gen);
}

// ----------------- Hard Kill Function -----------------
static void hardKillNow() {
    // 🔥 Multiple termination methods to resist hooks
    syscall(SYS_exit, 1);        // direct system call
    _exit(1);                    // libc exit
    abort();                     // crash
    kill(getpid(), SIGKILL);     // force kill
}

// ----------------- JNI Bindings -----------------

// Frida port detection wrapper
extern "C"
JNIEXPORT jboolean JNICALL
Java_fixed_mitigation_project_SecurityUtils_detectFridaPort(
        JNIEnv *env,
        jclass clazz) {
    return detectFridaPortNative() ? JNI_TRUE : JNI_FALSE;
}

// Watchdog loop (runs in background thread)
extern "C"
JNIEXPORT void JNICALL
Java_fixed_mitigation_project_SecurityUtils_watchdogLoop(
        JNIEnv *env,
        jclass clazz) {
    while (true) {
        if (detectFridaPortNative()) {
            __android_log_print(ANDROID_LOG_ERROR, LOG_TAG,
                                "Frida port detected! Killing process...");
            hardKillNow();
        }

        int delay = randomDelayMs(1000, 6000);
        std::this_thread::sleep_for(std::chrono::milliseconds(delay));
    }
}

// Hard kill trigger (explicit call from Java)
extern "C"
JNIEXPORT void JNICALL
Java_fixed_mitigation_project_SecurityUtils_hardKill(
        JNIEnv *env,
        jclass clazz) {
    __android_log_print(ANDROID_LOG_ERROR, LOG_TAG,
                        "Hard kill invoked from Java");
    hardKillNow();
}


