#include <android/log.h>
#include <jni.h>
#include <pthread.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <zygisk.hpp>
#include <cstdio>
#include <cstring>
#include <unistd.h>

#define LOG_TAG "AirFPSZygisk"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

static const char *TARGET_PKG = "air.FPS.MOBILE.fpsMProduct";

struct prop_info;

static int (*orig_property_get)(const char *, char *) = nullptr;
static const prop_info *(*orig_property_find)(const char *) = nullptr;
static bool target_process = false;

static int fake_property_get(const char *name, char *value) {
    if (target_process && name != nullptr &&
        (strcmp(name, "service.adb.root") == 0 ||
         strcmp(name, "ro.debuggable") == 0)) {
        if (value != nullptr) {
            value[0] = '0';
            value[1] = '\0';
        }
        return 1;
    }
    if (orig_property_get != nullptr)
        return orig_property_get(name, value);
    return 0;
}

static const prop_info *fake_property_find(const char *name) {
    if (target_process && name != nullptr &&
        (strcmp(name, "service.adb.root") == 0 ||
         strcmp(name, "ro.debuggable") == 0)) {
        return nullptr;
    }
    if (orig_property_find != nullptr)
        return orig_property_find(name);
    return nullptr;
}

class AirFpsZygisk : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        this->api = api;
        this->env = env;
        LOGI("onLoad");
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        if (args == nullptr || args->nice_name == nullptr || env == nullptr)
            return;
        const char *name = env->GetStringUTFChars(args->nice_name, nullptr);
        if (name != nullptr) {
            target_process = strcmp(name, TARGET_PKG) == 0;
            LOGI("preAppSpecialize package=%s target=%d", name,
                 target_process ? 1 : 0);
            env->ReleaseStringUTFChars(args->nice_name, name);
        }
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        LOGI("postAppSpecialize target=%d", target_process ? 1 : 0);
        if (!target_process || api == nullptr) return;
        pthread_t thread;
        if (pthread_create(&thread, nullptr, hook_thread, this) == 0)
            pthread_detach(thread);
    }

private:
    zygisk::Api *api = nullptr;
    JNIEnv *env = nullptr;

    static void *hook_thread(void *arg) {
        auto *self = static_cast<AirFpsZygisk *>(arg);
        LOGI("hook thread started");
        for (int i = 0; i < 300; ++i) {
            if (self->hook_lib("/proc/self/maps", "libtersafe2.so")) {
                LOGI("libtersafe2 hook installed after %d tries", i);
                return nullptr;
            }
            usleep(100000);
        }
        LOGI("libtersafe2 not found within 30 seconds");
        return nullptr;
    }

    bool hook_lib(const char *maps_path, const char *needle) {
        FILE *f = fopen(maps_path, "r");
        if (f == nullptr) return false;

        char line[1024];
        bool found = false;
        while (fgets(line, sizeof(line), f) != nullptr) {
            unsigned long start, end, offset, inode;
            char perms[8], path[512];
            unsigned int major, minor;
            if (sscanf(line, "%lx-%lx %7s %lx %x:%x %lu %511s",
                       &start, &end, perms, &offset, &major, &minor,
                       &inode, path) != 8) {
                continue;
            }
            if (strstr(path, needle) == nullptr) continue;

            dev_t dev = makedev(major, minor);
            api->pltHookRegister(dev, (ino_t)inode, "__system_property_get",
                                 reinterpret_cast<void *>(fake_property_get),
                                 reinterpret_cast<void **>(&orig_property_get));
            api->pltHookRegister(dev, (ino_t)inode, "__system_property_find",
                                 reinterpret_cast<void *>(fake_property_find),
                                 reinterpret_cast<void **>(&orig_property_find));
            bool ok = api->pltHookCommit();
            LOGI("hook %s dev=%u:%u ino=%lu commit=%d", needle, major, minor,
                 inode, ok ? 1 : 0);
            found = true;
            break;
        }
        fclose(f);
        return found;
    }
};

REGISTER_ZYGISK_MODULE(AirFpsZygisk)
