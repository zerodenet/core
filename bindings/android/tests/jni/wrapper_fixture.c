/*
 * JNI stub for the Zero Android wrapper concurrency fixture.
 *
 * It replaces libzero_ffi/libzero_jni so `ZeroCore` (bindings/android/kotlin/...)
 * can be exercised on a plain JVM: no device, no Rust, no Android runtime.
 *
 * The stub blocks inside `nativeQuery` on a real pthread latch (not a sleep),
 * so the caller has an explicit, deterministic suspension point to observe
 * close() ordering. It also records call counts and timestamps so the driver
 * can assert ordering and "shutdown exactly once" without timing guesses.
 */
#include <errno.h>
#include <jni.h>
#include <pthread.h>
#include <stdint.h>
#include <time.h>

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cond = PTHREAD_COND_INITIALIZER;

static int g_latch_armed = 0;
static int g_latch_released = 0;
static int g_latched_query_entered = 0;
static int g_query_calls = 0;
static int g_shutdown_calls = 0;
static long long g_last_query_exit_ns = 0;
static long long g_last_shutdown_ns = 0;
static long long g_next_handle = 40;

static long long now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000000LL + (long long)ts.tv_nsec;
}

/* ---- ZeroCore natives ---------------------------------------------------- */

JNIEXPORT jint JNICALL Java_net_zerode_core_ZeroCore_nativeAbiVersion(JNIEnv *env, jclass cls) {
    (void)env;
    (void)cls;
    return 3;
}

JNIEXPORT jlong JNICALL Java_net_zerode_core_ZeroCore_nativeStartWithOptions(
    JNIEnv *env, jclass cls, jstring options, jobject protect_callback) {
    (void)env;
    (void)cls;
    (void)options;
    (void)protect_callback;
    pthread_mutex_lock(&g_lock);
    long long handle = g_next_handle++;
    pthread_mutex_unlock(&g_lock);
    return (jlong)handle;
}

JNIEXPORT jstring JNICALL Java_net_zerode_core_ZeroCore_nativeQuery(
    JNIEnv *env, jobject thiz, jlong handle, jstring request) {
    (void)thiz;
    (void)request;
    (void)handle;
    int latched = 0;
    pthread_mutex_lock(&g_lock);
    g_query_calls += 1;
    if (g_latch_armed && !g_latched_query_entered) {
        g_latched_query_entered = 1;
        latched = 1;
        pthread_cond_broadcast(&g_cond);
        while (!g_latch_released) {
            pthread_cond_wait(&g_cond, &g_lock);
        }
    }
    pthread_mutex_unlock(&g_lock);
    if (latched) {
        pthread_mutex_lock(&g_lock);
        g_last_query_exit_ns = now_ns();
        pthread_mutex_unlock(&g_lock);
    }
    return (*env)->NewStringUTF(env, "{}");
}

JNIEXPORT void JNICALL Java_net_zerode_core_ZeroCore_nativeShutdown(
    JNIEnv *env, jobject thiz, jlong handle) {
    (void)env;
    (void)thiz;
    (void)handle;
    pthread_mutex_lock(&g_lock);
    g_shutdown_calls += 1;
    g_last_shutdown_ns = now_ns();
    pthread_mutex_unlock(&g_lock);
}

JNIEXPORT jstring JNICALL Java_net_zerode_core_ZeroCore_nativeLastError(JNIEnv *env, jclass cls) {
    (void)env;
    (void)cls;
    return NULL;
}

/* ---- FixtureControl natives --------------------------------------------- */

JNIEXPORT void JNICALL Java_fixture_FixtureControl_armLatch(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    pthread_mutex_lock(&g_lock);
    g_latch_armed = 1;
    g_latch_released = 0;
    g_latched_query_entered = 0;
    pthread_mutex_unlock(&g_lock);
}

JNIEXPORT void JNICALL Java_fixture_FixtureControl_releaseLatch(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    pthread_mutex_lock(&g_lock);
    g_latch_released = 1;
    pthread_cond_broadcast(&g_cond);
    pthread_mutex_unlock(&g_lock);
}

JNIEXPORT jboolean JNICALL Java_fixture_FixtureControl_awaitQueryEntered(
    JNIEnv *env, jobject thiz, jlong timeout_ms) {
    (void)env;
    (void)thiz;
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += (time_t)(timeout_ms / 1000);
    deadline.tv_nsec += (long)((timeout_ms % 1000) * 1000000L);
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec += 1;
        deadline.tv_nsec -= 1000000000L;
    }
    jboolean entered = JNI_FALSE;
    pthread_mutex_lock(&g_lock);
    while (!g_latched_query_entered) {
        if (pthread_cond_timedwait(&g_cond, &g_lock, &deadline) == ETIMEDOUT) {
            break;
        }
    }
    entered = g_latched_query_entered ? JNI_TRUE : JNI_FALSE;
    pthread_mutex_unlock(&g_lock);
    return entered;
}

JNIEXPORT jint JNICALL Java_fixture_FixtureControl_queryCalls(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    pthread_mutex_lock(&g_lock);
    jint calls = g_query_calls;
    pthread_mutex_unlock(&g_lock);
    return calls;
}

JNIEXPORT jint JNICALL Java_fixture_FixtureControl_shutdownCalls(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    pthread_mutex_lock(&g_lock);
    jint calls = g_shutdown_calls;
    pthread_mutex_unlock(&g_lock);
    return calls;
}

JNIEXPORT jlong JNICALL Java_fixture_FixtureControl_lastQueryExitNanos(
    JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    pthread_mutex_lock(&g_lock);
    jlong at = (jlong)g_last_query_exit_ns;
    pthread_mutex_unlock(&g_lock);
    return at;
}

JNIEXPORT jlong JNICALL Java_fixture_FixtureControl_lastShutdownNanos(
    JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    pthread_mutex_lock(&g_lock);
    jlong at = (jlong)g_last_shutdown_ns;
    pthread_mutex_unlock(&g_lock);
    return at;
}