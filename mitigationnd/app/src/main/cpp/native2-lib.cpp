//#include <jni.h>
//#include <sys/socket.h>
//#include <arpa/inet.h>
//#include <unistd.h>
//#include <cstdio>
//#include <cstring>
//#include <sys/stat.h>
//#include <dirent.h>
//#include <dlfcn.h>
//#include <link.h>
//#include <sys/ptrace.h>
//#include <csignal>
//#include <sys/prctl.h>
//#include <pthread.h>
//#include <ctime>
//#include <cstdlib>
//#include <strings.h>   // strcasestr
//#include <cctype>      // tolower
//#include <cstdint>     // uintptr_t
//
//// ---------- forward declarations of internal helpers ----------
//static jboolean checkProcessList();
//static jboolean analyzeMemoryMaps();
//static jboolean checkSuspiciousFiles();
//static jboolean validateDynamicLinking();
//static jboolean scanSuspiciousPorts();
//static jboolean performTimingAnalysis();
//static jboolean detectNetworkThreats_impl();
//static jboolean checkEnvironmentEntropy_impl();
//static void*     detection_thread(void*);
//
//// Anti-debugging signal handler
//static void anti_debug_handler(int sig) { _exit(1); }
//
//// Function pointer obfuscation (currently unused but kept)
//static void* (*real_dlopen)(const char*, int) = nullptr;
//static int hook_counter = 0;
//
//// Enhanced threat detection patterns
//static const char* library_threats[] = {
//        "frida","xposed","substrate","cydia","magisk","riru","zygisk","lsposed",
//        "edxposed","taichi","virtualapp","parallel","dualspace","epic","gameguardian",
//        "cheat","hook","inject","bypass","crack","patch","mod"
//};
//static const char* process_threats[] = {
//        "frida-server","gdb","lldb","strace","ltrace","tcpdump",
//        "wireshark","charles","burp","mitmproxy","proxyman"
//};
//static const char* suspicious_paths[] = {
//        "/data/local/tmp/frida-server",
//        "/system/bin/su","/system/xbin/su","/sbin/su",
//        "/system/app/Superuser.apk","/system/app/SuperSU.apk",
//        "/data/data/eu.chainfire.supersu","/data/data/com.noshufou.android.su"
//};
//
//// -------------------- JNI: validateMemoryNative --------------------
//extern "C" JNIEXPORT jboolean JNICALL
//Java_fixed_mitigation_project_SecurityUtils_validateMemoryNative(JNIEnv*, jclass ) {
//    signal(SIGTRAP, anti_debug_handler);
//    signal(SIGILL,  anti_debug_handler);
//
//    if (ptrace(PTRACE_TRACEME, 0, 1, 0) == -1) return JNI_FALSE;  // already traced
//    if (!checkProcessList())      return JNI_FALSE;
//    if (!analyzeMemoryMaps())     return JNI_FALSE;
//    if (!checkSuspiciousFiles())  return JNI_FALSE;
//    if (!validateDynamicLinking())return JNI_FALSE;
//    if (!scanSuspiciousPorts())   return JNI_FALSE;
//    if (!performTimingAnalysis()) return JNI_FALSE;
//
//    return JNI_TRUE;
//}
//
//// -------------------- internal helpers --------------------
//static jboolean checkProcessList() {
//    FILE* fp = fopen("/proc/self/stat", "r");
//    if (!fp) return JNI_FALSE;
//
//    char comm[256];
//    int pid, ppid;
//    if (fscanf(fp, "%d %255s %*c %d", &pid, comm, &ppid) != 3) {
//        fclose(fp);
//        return JNI_FALSE;
//    }
//    fclose(fp);
//
//    char parent_path[256];
//    snprintf(parent_path, sizeof(parent_path), "/proc/%d/comm", ppid);
//    fp = fopen(parent_path, "r");
//    if (fp) {
//        char parent_comm[256];
//        if (fgets(parent_comm, sizeof(parent_comm), fp)) {
//            for (const char* threat : process_threats) {
//                if (strcasestr(parent_comm, threat)) {
//                    fclose(fp);
//                    return JNI_FALSE;
//                }
//            }
//        }
//        fclose(fp);
//    }
//    return JNI_TRUE;
//}
//
//static jboolean analyzeMemoryMaps() {
//    FILE* fp = fopen("/proc/self/maps", "r");
//    if (!fp) return JNI_FALSE;
//
//    char line[1024];
//    int suspicious_count = 0;
//
//    while (fgets(line, sizeof(line), fp)) {
//        char lower_line[1024];
//        size_t i = 0;
//        for (; line[i] && i < sizeof(lower_line) - 1; ++i) lower_line[i] = (char)tolower(line[i]);
//        lower_line[i] = '\0';
//
//        for (const char* threat : library_threats) {
//            if (strstr(lower_line, threat)) {
//                if (++suspicious_count > 2) { fclose(fp); return JNI_FALSE; }
//            }
//        }
//
//        if (strstr(line, " rwx") || strstr(line, "rwxp")) {
//            if (strstr(lower_line, "/dev/") || strstr(lower_line, "/tmp/")) {
//                fclose(fp);
//                return JNI_FALSE;
//            }
//        }
//    }
//    fclose(fp);
//    return JNI_TRUE;
//}
//
//static jboolean checkSuspiciousFiles() {
//    for (const char* path : suspicious_paths) {
//        struct stat st{};
//        if (stat(path, &st) == 0) return JNI_FALSE;
//    }
//
//    FILE* fp = fopen("/system/build.prop", "r");
//    if (fp) {
//        char line[256];
//        while (fgets(line, sizeof(line), fp)) {
//            if (strstr(line, "ro.build.selinux=0") ||
//                strstr(line, "ro.debuggable=1")   ||
//                strstr(line, "ro.secure=0")) {
//                fclose(fp);
//                return JNI_FALSE;
//            }
//        }
//        fclose(fp);
//    }
//    return JNI_TRUE;
//}
//
//static jboolean validateDynamicLinking() {
//    void* libc_handle = dlopen("libc.so", RTLD_LAZY);
//    if (!libc_handle) return JNI_FALSE;
//
//    void* original_dlopen = dlsym(libc_handle, "dlopen");
//    void* current_dlopen  = dlsym(RTLD_DEFAULT, "dlopen");
//    dlclose(libc_handle);
//
//    std::uintptr_t diff = (std::uintptr_t)current_dlopen - (std::uintptr_t)original_dlopen;
//    if (diff > 0x1000u || (std::intptr_t)diff < 0) return JNI_FALSE;
//    return JNI_TRUE;
//}
//
//static jboolean scanSuspiciousPorts() {
//    int ports[] = {27042,27043,8080,8888,9001,23946,23947};
//    for (int port : ports) {
//        int sock = socket(AF_INET, SOCK_STREAM, 0);
//        if (sock < 0) continue;
//
//        sockaddr_in addr{};
//        addr.sin_family = AF_INET;
//        addr.sin_port   = htons(port);
//        addr.sin_addr.s_addr = inet_addr("127.0.0.1");
//
//        if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) == 0) {
//            close(sock);
//            return JNI_FALSE;
//        }
//        close(sock);
//    }
//    return JNI_TRUE;
//}
//
//static jboolean performTimingAnalysis() {
//    timespec start{}, end{};
//    clock_gettime(CLOCK_MONOTONIC, &start);
//
//    volatile long result = 0;
//    for (int i = 0; i < 100000; ++i) result += i * i;
//
//    clock_gettime(CLOCK_MONOTONIC, &end);
//    long diff_ms = (end.tv_sec - start.tv_sec) * 1000 +
//                   (end.tv_nsec - start.tv_nsec) / 1000000;
//
//    if (diff_ms < 1 || diff_ms > 1000) return JNI_FALSE;
//    return JNI_TRUE;
//}
//
//// -------------------- JNI: detectFridaAdvanced --------------------
//extern "C" JNIEXPORT jboolean JNICALL
//Java_fixed_mitigation_project_SecurityUtils_detectFridaAdvanced(JNIEnv*, jclass) {
//    int frida_ports[] = {27042, 27043};
//    for (int port : frida_ports) {
//        int sock = socket(AF_INET, SOCK_STREAM, 0);
//        if (sock >= 0) {
//            sockaddr_in addr{};
//            addr.sin_family = AF_INET;
//            addr.sin_port   = htons(port);
//            addr.sin_addr.s_addr = inet_addr("127.0.0.1");
//            if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) == 0) {
//                close(sock);
//                return JNI_TRUE;
//            }
//            close(sock);
//        }
//    }
//
//    const char* frida_files[] = {
//            "/data/local/tmp/frida-server",
//            "/data/local/tmp/re.frida.server",
//            "/sdcard/frida-server",
//            "/system/bin/frida-server"
//    };
//    for (const char* file : frida_files) if (access(file, F_OK) == 0) return JNI_TRUE;
//
//    FILE* fp = fopen("/proc/self/maps", "r");
//    if (fp) {
//        char line[512];
//        while (fgets(line, sizeof(line), fp)) {
//            if (strcasestr(line, "frida") || strcasestr(line, "gum-js") || strcasestr(line, "libgadget")) {
//                fclose(fp);
//                return JNI_TRUE;
//            }
//        }
//        fclose(fp);
//    }
//    if (getenv("FRIDA_TRACE") || getenv("FRIDA_OPTIONS")) return JNI_TRUE;
//
//    return JNI_FALSE;
//}
//
//// -------------------- JNI + internal: emulator / network / entropy --------------------
//extern "C" JNIEXPORT jboolean JNICALL
//Java_fixed_mitigation_project_SecurityUtils_detectEmulator(JNIEnv*, jclass) {
//    FILE* fp = fopen("/proc/cpuinfo", "r");
//    if (fp) {
//        char line[256];
//        while (fgets(line, sizeof(line), fp)) {
//            if (strcasestr(line, "goldfish") || strcasestr(line, "ranchu") ||
//                strcasestr(line, "vbox")     || strcasestr(line, "qemu")) {
//                fclose(fp);
//                return JNI_TRUE;
//            }
//        }
//        fclose(fp);
//    }
//    const char* emulator_files[] = {
//            "/system/lib/libc_malloc_debug_qemu.so",
//            "/sys/qemu_trace","/system/bin/qemu-props",
//            "/dev/qemu_pipe","/dev/vboxguest","/dev/vboxuser"
//    };
//    for (const char* f : emulator_files) if (access(f, F_OK) == 0) return JNI_TRUE;
//    return JNI_FALSE;
//}
//
//static jboolean detectNetworkThreats_impl() {
//    FILE* fp = fopen("/proc/net/tcp", "r");
//    if (!fp) return JNI_FALSE;
//
//    char line[256];
//    fgets(line, sizeof(line), fp); // header
//    while (fgets(line, sizeof(line), fp)) {
//        unsigned int la, lp, ra, rp, st;
//        if (sscanf(line, "%*d: %X:%X %X:%X %X", &la, &lp, &ra, &rp, &st) == 5) {
//            if ((la == 0x0100007F || ra == 0x0100007F) &&
//                (lp == 27042 || lp == 27043 || lp == 8080 ||
//                 rp == 27042 || rp == 27043 || rp == 8080)) {
//                fclose(fp);
//                return JNI_TRUE;
//            }
//        }
//    }
//    fclose(fp);
//    return JNI_FALSE;
//}
//
//extern "C" JNIEXPORT jboolean JNICALL
//Java_fixed_mitigation_project_SecurityUtils_detectNetworkThreats(JNIEnv*, jclass) {
//    return detectNetworkThreats_impl();
//}
//
//static jboolean checkEnvironmentEntropy_impl() {
//    FILE* fp = fopen("/proc/uptime", "r");
//    if (fp) {
//        double uptime = 0.0;
//        if (fscanf(fp, "%lf", &uptime) == 1) {
//            if (uptime < 60.0) { fclose(fp); return JNI_TRUE; }
//        }
//        fclose(fp);
//    }
//
//    fp = fopen("/proc/meminfo", "r");
//    if (fp) {
//        char line[256];
//        while (fgets(line, sizeof(line), fp)) {
//            if (strstr(line, "MemTotal:")) {
//                long mem_kb;
//                if (sscanf(line, "MemTotal: %ld kB", &mem_kb) == 1) {
//                    long mem_mb = mem_kb / 1024;
//                    if (mem_mb == 512 || mem_mb == 1024 || mem_mb == 2048) {
//                        fclose(fp);
//                        return JNI_TRUE;
//                    }
//                }
//                break;
//            }
//        }
//        fclose(fp);
//    }
//
//    fp = fopen("/proc/cpuinfo", "r");
//    if (fp) {
//        char line[256];
//        int cpu_count = 0;
//        while (fgets(line, sizeof(line), fp)) if (strstr(line, "processor")) ++cpu_count;
//        fclose(fp);
//        if (cpu_count == 1) return JNI_TRUE;
//    }
//    return JNI_FALSE;
//}
//
//extern "C" JNIEXPORT jboolean JNICALL
//Java_fixed_mitigation_project_SecurityUtils_checkEnvironmentEntropy(JNIEnv*, jclass) {
//    return checkEnvironmentEntropy_impl();
//}
//
//// -------------------- runtime integrity --------------------
//extern "C" JNIEXPORT jboolean JNICALL
//Java_fixed_mitigation_project_SecurityUtils_verifyIntegrity(JNIEnv*, jclass) {
//    void* libc = dlopen("libc.so", RTLD_LAZY);
//    if (!libc) return JNI_FALSE;
//
//    void* orig_fopen   = dlsym(libc, "fopen");
//    void* orig_open    = dlsym(libc, "open");
//    void* orig_connect = dlsym(libc, "connect");
//    dlclose(libc);
//
//    void* curr_fopen   = dlsym(RTLD_DEFAULT, "fopen");
//    void* curr_open    = dlsym(RTLD_DEFAULT, "open");
//    void* curr_connect = dlsym(RTLD_DEFAULT, "connect");
//
//    auto bigdiff = [](void* a, void* b) {
//        std::uintptr_t d = (std::uintptr_t)a - (std::uintptr_t)b;
//        return (d > 0x10000u) || ((std::intptr_t)d < 0);
//    };
//    if (bigdiff(curr_fopen,   orig_fopen)   ||
//        bigdiff(curr_open,    orig_open)    ||
//        bigdiff(curr_connect, orig_connect)) return JNI_FALSE;
//
//    FILE* fp = fopen("/proc/self/maps", "r");
//    if (!fp) return JNI_FALSE;
//
//    char line[512];
//    int rwx_count = 0;
//    while (fgets(line, sizeof(line), fp)) {
//        if (strstr(line, " rwx")) {
//            if (++rwx_count > 5) { fclose(fp); return JNI_FALSE; }
//        }
//        if (strstr(line, " r-x") && strstr(line, "[anon:")) {
//            fclose(fp); return JNI_FALSE;
//        }
//    }
//    fclose(fp);
//    return JNI_TRUE;
//}
//
//// -------------------- background monitor + comprehensive --------------------
//static void* detection_thread(void* arg) {
//    int* result = (int*)arg;
//    while (*result == 0) {
//        FILE* fp = fopen("/proc/self/maps", "r");
//        if (fp) {
//            char line[512];
//            while (fgets(line, sizeof(line), fp)) {
//                for (const char* threat : library_threats) {
//                    if (strcasestr(line, threat)) {
//                        *result = 1;
//                        fclose(fp);
//                        return nullptr;
//                    }
//                }
//            }
//            fclose(fp);
//        }
//        usleep(500000); // 500 ms
//    }
//    return nullptr;
//}
//
//extern "C" JNIEXPORT jboolean JNICALL
//Java_fixed_mitigation_project_SecurityUtils_comprehensiveValidation(JNIEnv*, jclass) {
//    // Run all checks sequentially - threads add complexity with little benefit
//    // for security checks that need to be fast anyway
//
//    if (!checkProcessList()) return JNI_TRUE;
//    if (!analyzeMemoryMaps()) return JNI_TRUE;
//    if (!checkSuspiciousFiles()) return JNI_TRUE;
//    if (!validateDynamicLinking()) return JNI_TRUE;
//    if (detectNetworkThreats_impl()) return JNI_TRUE;
//    if (checkEnvironmentEntropy_impl()) return JNI_TRUE;
//
//    // Additional quick memory map check
//    FILE* fp = fopen("/proc/self/maps", "r");
//    if (fp) {
//        char line[512];
//        while (fgets(line, sizeof(line), fp)) {
//            for (const char* threat : library_threats) {
//                if (strcasestr(line, threat)) {
//                    fclose(fp);
//                    return JNI_TRUE;
//                }
//            }
//        }
//        fclose(fp);
//    }
//
//    return JNI_FALSE;
//}


#include <jni.h>
#include <string>
#include <fstream>
#include <vector>
#include <android/log.h>
#include <unistd.h>

#define LOG_TAG "SecGuard"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

// ===== SHA256 IMPLEMENTATION =====
#include <cstring>
#include <stdint.h>

typedef struct {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t buffer[64];
} SHA256_CTX;

#define ROTRIGHT(a,b) (((a) >> (b)) | ((a) << (32-(b))))
#define CH(x,y,z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROTRIGHT(x,2) ^ ROTRIGHT(x,13) ^ ROTRIGHT(x,22))
#define EP1(x) (ROTRIGHT(x,6) ^ ROTRIGHT(x,11) ^ ROTRIGHT(x,25))
#define SIG0(x) (ROTRIGHT(x,7) ^ ROTRIGHT(x,18) ^ ((x) >> 3))
#define SIG1(x) (ROTRIGHT(x,17) ^ ROTRIGHT(x,19) ^ ((x) >> 10))

static const uint32_t k[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

void sha256_transform(SHA256_CTX *ctx, const uint8_t data[]) {
    uint32_t a,b,c,d,e,f,g,h,i,j,t1,t2,m[64];
    for (i=0,j=0; i < 16; ++i, j+=4)
        m[i] = (data[j]<<24)|(data[j+1]<<16)|(data[j+2]<<8)|(data[j+3]);
    for ( ; i < 64; ++i)
        m[i] = SIG1(m[i-2])+m[i-7]+SIG0(m[i-15])+m[i-16];
    a=ctx->state[0]; b=ctx->state[1]; c=ctx->state[2]; d=ctx->state[3];
    e=ctx->state[4]; f=ctx->state[5]; g=ctx->state[6]; h=ctx->state[7];
    for (i=0;i<64;++i){
        t1=h+EP1(e)+CH(e,f,g)+k[i]+m[i]; t2=EP0(a)+MAJ(a,b,c);
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    ctx->state[0]+=a; ctx->state[1]+=b; ctx->state[2]+=c; ctx->state[3]+=d;
    ctx->state[4]+=e; ctx->state[5]+=f; ctx->state[6]+=g; ctx->state[7]+=h;
}

void sha256_init(SHA256_CTX *ctx){
    ctx->bitcount=0;
    ctx->state[0]=0x6a09e667; ctx->state[1]=0xbb67ae85;
    ctx->state[2]=0x3c6ef372; ctx->state[3]=0xa54ff53a;
    ctx->state[4]=0x510e527f; ctx->state[5]=0x9b05688c;
    ctx->state[6]=0x1f83d9ab; ctx->state[7]=0x5be0cd19;
}

void sha256_update(SHA256_CTX *ctx, const uint8_t data[], size_t len){
    size_t i=0, index=(ctx->bitcount>>3)%64;
    ctx->bitcount += (uint64_t)len<<3;
    size_t partLen=64-index;
    if(len>=partLen){
        memcpy(&ctx->buffer[index],data,partLen);
        sha256_transform(ctx,ctx->buffer);
        for(i=partLen;i+63<len;i+=64)
            sha256_transform(ctx,&data[i]);
        index=0;
    } else i=0;
    memcpy(&ctx->buffer[index],&data[i],len-i);
}

void sha256_final(SHA256_CTX *ctx, uint8_t hash[]){
    uint8_t bits[8]; for(int i=0;i<8;i++) bits[i]=(ctx->bitcount>>(56-8*i))&0xff;
    size_t index=(ctx->bitcount>>3)%64; size_t padLen=(index<56)?(56-index):(120-index);
    static const uint8_t PADDING[64]={0x80};
    sha256_update(ctx,PADDING,padLen); sha256_update(ctx,bits,8);
    for(int i=0;i<8;i++){ hash[i*4]=(ctx->state[i]>>24)&0xff; hash[i*4+1]=(ctx->state[i]>>16)&0xff;
        hash[i*4+2]=(ctx->state[i]>>8)&0xff; hash[i*4+3]=ctx->state[i]&0xff; }
}

std::string sha256_file(const char *path) {
    std::ifstream file(path,std::ios::binary);
    if(!file.is_open()) return "";
    SHA256_CTX ctx; sha256_init(&ctx);
    char buf[1024]; while(file.good()){file.read(buf,sizeof(buf)); sha256_update(&ctx,(uint8_t*)buf,file.gcount());}
    uint8_t hash[32]; sha256_final(&ctx,hash);
    std::string out; char tmp[3]; for(int i=0;i<32;i++){sprintf(tmp,"%02x",hash[i]); out+=tmp;} return out;
}

// JNI Entry
extern "C"
JNIEXPORT jstring JNICALL
Java_fixed_mitigation_project_SecGuard_checkApkHash(JNIEnv* env,jclass,jstring apkPath) {
    const char* path=env->GetStringUTFChars(apkPath,nullptr);
    std::string hash=sha256_file(path);
    env->ReleaseStringUTFChars(apkPath,path);
    return env->NewStringUTF(hash.c_str());
}







/* ============================================================================
 * 5) src/main/java/com/example/secguard/SecGuardNative.java
 * ============================================================================ */
