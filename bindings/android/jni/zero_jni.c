#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../../../crates/ffi/include/zero.h"

static JavaVM *g_jvm = NULL;

typedef struct AndroidCallbackCtx {
    jobject callback_obj; /* GlobalRef to ProtectCallback */
    jmethodID protect_mid;
} AndroidCallbackCtx;

typedef struct AndroidHandleBox {
    ZeroHandle *handle;
    AndroidCallbackCtx *ctx;
} AndroidHandleBox;

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    g_jvm = vm;
    return JNI_VERSION_1_6;
}

static int32_t android_protect_fd(int32_t fd, void *user_data) {
    AndroidCallbackCtx *ctx = (AndroidCallbackCtx *)user_data;
    if (ctx == NULL || ctx->callback_obj == NULL || g_jvm == NULL) {
        return -1;
    }

    JNIEnv *env = NULL;
    int detach_needed = 0;
    jint status = (*g_jvm)->GetEnv(g_jvm, (void **)&env, JNI_VERSION_1_6);
    if (status == JNI_EDETACHED) {
        if ((*g_jvm)->AttachCurrentThread(g_jvm, &env, NULL) != JNI_OK) {
            return -1;
        }
        detach_needed = 1;
    } else if (status != JNI_OK) {
        return -1;
    }

    jboolean ok = (*env)->CallBooleanMethod(env, ctx->callback_obj, ctx->protect_mid, (jint)fd);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        ok = JNI_FALSE;
    }

    if (detach_needed) {
        (*g_jvm)->DetachCurrentThread(g_jvm);
    }
    return ok == JNI_TRUE ? 0 : -1;
}

static jstring cstr_to_jstring_and_free(JNIEnv *env, char *owned) {
    if (owned == NULL) {
        return NULL;
    }
    jstring result = (*env)->NewStringUTF(env, owned);
    zero_free_string(owned);
    return result;
}

JNIEXPORT jint JNICALL Java_net_zerode_core_ZeroCore_nativeAbiVersion(
    JNIEnv *env,
    jclass cls
) {
    (void)env;
    (void)cls;
    return (jint)zero_abi_version();
}

JNIEXPORT jstring JNICALL Java_net_zerode_core_ZeroCore_nativeVersion(
    JNIEnv *env,
    jclass cls
) {
    (void)cls;
    const char *ver = zero_version();
    return ver != NULL ? (*env)->NewStringUTF(env, ver) : NULL;
}

JNIEXPORT jstring JNICALL Java_net_zerode_core_ZeroCore_nativeLastError(
    JNIEnv *env,
    jclass cls
) {
    (void)cls;
    const char *err = zero_last_error();
    return err != NULL ? (*env)->NewStringUTF(env, err) : NULL;
}

JNIEXPORT jint JNICALL Java_net_zerode_core_ZeroCore_nativeValidateConfigJson(
    JNIEnv *env,
    jclass cls,
    jstring configJson
) {
    (void)cls;
    if (configJson == NULL) {
        return -1;
    }
    const char *raw = (*env)->GetStringUTFChars(env, configJson, NULL);
    if (raw == NULL) {
        return -1;
    }
    int32_t rc = zero_validate_config_json(raw);
    (*env)->ReleaseStringUTFChars(env, configJson, raw);
    return (jint)rc;
}

JNIEXPORT jlong JNICALL Java_net_zerode_core_ZeroCore_nativeStartWithOptions(
    JNIEnv *env,
    jclass cls,
    jstring optionsJson,
    jobject protectCallback
) {
    (void)cls;
    if (optionsJson == NULL) {
        return 0;
    }

    AndroidCallbackCtx *ctx = NULL;
    ZeroHostCallbacks callbacks;
    memset(&callbacks, 0, sizeof(callbacks));
    const ZeroHostCallbacks *callbacks_ptr = NULL;

    if (protectCallback != NULL) {
        jclass cb_cls = (*env)->GetObjectClass(env, protectCallback);
        jmethodID mid = (*env)->GetMethodID(env, cb_cls, "protect", "(I)Z");
        (*env)->DeleteLocalRef(env, cb_cls);
        if (mid == NULL) {
            return 0;
        }
        ctx = (AndroidCallbackCtx *)calloc(1, sizeof(AndroidCallbackCtx));
        if (ctx == NULL) {
            return 0;
        }
        ctx->callback_obj = (*env)->NewGlobalRef(env, protectCallback);
        ctx->protect_mid = mid;
        callbacks.protect_fd = android_protect_fd;
        callbacks.user_data = ctx;
        callbacks_ptr = &callbacks;
    }

    const char *raw = (*env)->GetStringUTFChars(env, optionsJson, NULL);
    if (raw == NULL) {
        if (ctx != NULL) {
            (*env)->DeleteGlobalRef(env, ctx->callback_obj);
            free(ctx);
        }
        return 0;
    }

    ZeroHandle *handle = zero_start_with_options(raw, callbacks_ptr);
    (*env)->ReleaseStringUTFChars(env, optionsJson, raw);

    if (handle == NULL) {
        if (ctx != NULL) {
            (*env)->DeleteGlobalRef(env, ctx->callback_obj);
            free(ctx);
        }
        return 0;
    }

    AndroidHandleBox *box = (AndroidHandleBox *)calloc(1, sizeof(AndroidHandleBox));
    if (box == NULL) {
        zero_shutdown(handle);
        if (ctx != NULL) {
            (*env)->DeleteGlobalRef(env, ctx->callback_obj);
            free(ctx);
        }
        return 0;
    }
    box->handle = handle;
    box->ctx = ctx;
    return (jlong)(uintptr_t)box;
}

JNIEXPORT void JNICALL Java_net_zerode_core_ZeroCore_nativeShutdown(
    JNIEnv *env,
    jobject thiz,
    jlong handlePtr
) {
    (void)env;
    (void)thiz;
    if (handlePtr == 0) {
        return;
    }
    AndroidHandleBox *box = (AndroidHandleBox *)(uintptr_t)handlePtr;
    zero_shutdown(box->handle);
    if (box->ctx != NULL) {
        if (box->ctx->callback_obj != NULL) {
            (*env)->DeleteGlobalRef(env, box->ctx->callback_obj);
        }
        free(box->ctx);
    }
    free(box);
}

JNIEXPORT jstring JNICALL Java_net_zerode_core_ZeroCore_nativeQuery(
    JNIEnv *env,
    jobject thiz,
    jlong handlePtr,
    jstring requestJson
) {
    (void)thiz;
    if (handlePtr == 0 || requestJson == NULL) {
        return NULL;
    }
    AndroidHandleBox *box = (AndroidHandleBox *)(uintptr_t)handlePtr;
    const char *raw = (*env)->GetStringUTFChars(env, requestJson, NULL);
    if (raw == NULL) {
        return NULL;
    }
    char *resp = zero_query(box->handle, raw);
    (*env)->ReleaseStringUTFChars(env, requestJson, raw);
    return cstr_to_jstring_and_free(env, resp);
}

JNIEXPORT jstring JNICALL Java_net_zerode_core_ZeroCore_nativeExecute(
    JNIEnv *env,
    jobject thiz,
    jlong handlePtr,
    jstring commandJson
) {
    (void)thiz;
    if (handlePtr == 0 || commandJson == NULL) {
        return NULL;
    }
    AndroidHandleBox *box = (AndroidHandleBox *)(uintptr_t)handlePtr;
    const char *raw = (*env)->GetStringUTFChars(env, commandJson, NULL);
    if (raw == NULL) {
        return NULL;
    }
    char *resp = zero_execute(box->handle, raw);
    (*env)->ReleaseStringUTFChars(env, commandJson, raw);
    return cstr_to_jstring_and_free(env, resp);
}

JNIEXPORT jint JNICALL Java_net_zerode_core_ZeroCore_nativeReloadConfigJson(
    JNIEnv *env,
    jobject thiz,
    jlong handlePtr,
    jstring configJson,
    jlong timeoutMs
) {
    (void)thiz;
    if (handlePtr == 0 || configJson == NULL) {
        return -1;
    }
    AndroidHandleBox *box = (AndroidHandleBox *)(uintptr_t)handlePtr;
    const char *raw = (*env)->GetStringUTFChars(env, configJson, NULL);
    if (raw == NULL) {
        return -1;
    }
    int32_t rc = zero_reload_config_json(box->handle, raw, (uint64_t)timeoutMs);
    (*env)->ReleaseStringUTFChars(env, configJson, raw);
    return (jint)rc;
}

JNIEXPORT jlong JNICALL Java_net_zerode_core_ZeroCore_nativeNotifyNetworkChange(
    JNIEnv *env,
    jobject thiz,
    jlong handlePtr,
    jstring networkJson
) {
    (void)thiz;
    if (handlePtr == 0) {
        return -1;
    }
    AndroidHandleBox *box = (AndroidHandleBox *)(uintptr_t)handlePtr;
    const char *raw = NULL;
    if (networkJson != NULL) {
        raw = (*env)->GetStringUTFChars(env, networkJson, NULL);
        if (raw == NULL) {
            /* Pending Java exception: never notify with default arguments. */
            return -1;
        }
    }
    int64_t gen = zero_notify_network_change(box->handle, raw);
    if (raw != NULL) {
        (*env)->ReleaseStringUTFChars(env, networkJson, raw);
    }
    return (jlong)gen;
}

JNIEXPORT jint JNICALL Java_net_zerode_core_ZeroCore_nativeSetSystemDns(
    JNIEnv *env,
    jobject thiz,
    jlong handlePtr,
    jstring dnsServersJson
) {
    (void)thiz;
    if (handlePtr == 0) {
        return -1;
    }
    AndroidHandleBox *box = (AndroidHandleBox *)(uintptr_t)handlePtr;
    if (dnsServersJson == NULL) {
        return (jint)zero_set_system_dns(box->handle, NULL);
    }
    const char *raw = (*env)->GetStringUTFChars(env, dnsServersJson, NULL);
    if (raw == NULL) {
        /*
         * GetStringUTFChars already raised a Java exception (typically
         * OutOfMemoryError). Leave it pending: the JVM throws it at this
         * native call site, so never call zero_set_system_dns(NULL) here and
         * never ExceptionClear() it into a fake success that clears DNS.
         */
        return -1;
    }
    int32_t rc = zero_set_system_dns(box->handle, raw);
    (*env)->ReleaseStringUTFChars(env, dnsServersJson, raw);
    return (jint)rc;
}

JNIEXPORT jstring JNICALL Java_net_zerode_core_ZeroCore_nativeTrimMemory(
    JNIEnv *env,
    jobject thiz,
    jlong handlePtr
) {
    (void)thiz;
    if (handlePtr == 0) {
        return NULL;
    }
    AndroidHandleBox *box = (AndroidHandleBox *)(uintptr_t)handlePtr;
    return cstr_to_jstring_and_free(env, zero_trim_memory(box->handle));
}

JNIEXPORT jint JNICALL Java_net_zerode_core_ZeroCore_nativeTunAttachFd(
    JNIEnv *env,
    jobject thiz,
    jlong handlePtr,
    jint fd,
    jstring tunOptionsJson
) {
    (void)thiz;
    if (handlePtr == 0) {
        return -1;
    }
    AndroidHandleBox *box = (AndroidHandleBox *)(uintptr_t)handlePtr;
    const char *raw = NULL;
    if (tunOptionsJson != NULL) {
        raw = (*env)->GetStringUTFChars(env, tunOptionsJson, NULL);
        if (raw == NULL) {
            /* Pending Java exception: never attach with default options. */
            return -1;
        }
    }
    int32_t rc = zero_tun_attach_fd(box->handle, (int32_t)fd, raw);
    if (raw != NULL) {
        (*env)->ReleaseStringUTFChars(env, tunOptionsJson, raw);
    }
    return (jint)rc;
}

JNIEXPORT jint JNICALL Java_net_zerode_core_ZeroCore_nativeTunStop(
    JNIEnv *env,
    jobject thiz,
    jlong handlePtr
) {
    (void)env;
    (void)thiz;
    if (handlePtr == 0) {
        return -1;
    }
    AndroidHandleBox *box = (AndroidHandleBox *)(uintptr_t)handlePtr;
    return (jint)zero_tun_stop(box->handle);
}
