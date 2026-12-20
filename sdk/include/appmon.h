/*
 * appmon.h - Lightweight process telemetry + anomaly detection SDK.
 *
 * Linux:   reads /proc/[pid]/stat, /proc/[pid]/status, /proc/[pid]/fd
 * Windows: GetProcessMemoryInfo / GetProcessTimes / GetProcessHandleCount
 *
 * Thread-safe: every public call on a monitor handle takes an internal lock.
 */
#ifndef APPMON_H
#define APPMON_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
#  ifdef APPMON_BUILD
#    define APPMON_API __declspec(dllexport)
#  else
#    define APPMON_API __declspec(dllimport)
#  endif
#else
#  define APPMON_API __attribute__((visibility("default")))
#endif

#define APPMON_VERSION      "1.0.0"
#define APPMON_TS_LEN       40
#define APPMON_MSG_LEN      192
#define APPMON_MAX_WINDOW   256

enum {
    APPMON_OK           =  0,
    APPMON_ERR_ARG      = -1,
    APPMON_ERR_NOPROC   = -2,
    APPMON_ERR_IO       = -3,
    APPMON_ERR_NOMEM    = -4,
    APPMON_ERR_EXITED   = -5,
    APPMON_ERR_LAUNCH   = -6,
    APPMON_ERR_TRACK_FULL = -7,
    APPMON_ERR_TRACK_DUPLICATE = -8,
    APPMON_ERR_NOT_TRACKED = -9
};

enum {
    APPMON_ANOM_NONE          = 0,
    APPMON_ANOM_MEMORY_SPIKE  = 1,  /* sudden RSS jump (Z-score)             */
    APPMON_ANOM_MEMORY_GROWTH = 2,  /* sustained monotonic RSS growth (leak) */
    APPMON_ANOM_CPU_SPIKE     = 3   /* CPU Z-score spike above floor         */
};

typedef struct appmon_config {
    int32_t window_size;        /* rolling window length (8..256)            default 30   */
    int32_t min_samples;        /* samples required before Z-score is armed  default 10   */
    int32_t growth_samples;     /* consecutive samples examined for leaks    default 8    */
    int32_t cooldown_samples;   /* suppress repeat anomaly of same type      default 10   */
    double  zscore_threshold;   /* Z at/above which a spike is flagged       default 3.0  */
    double  min_rss_std_mb;     /* std-dev floor for RSS                     default 0.25 */
    double  min_cpu_std_pct;    /* std-dev floor for CPU                     default 2.0  */
    double  spike_min_delta_mb; /* min absolute jump over mean for spike     default 8.0  */
    double  growth_min_mb;      /* min total growth for leak flag            default 24.0 */
    double  cpu_spike_min_pct;  /* min absolute CPU% for a CPU spike         default 60.0 */
} appmon_config_t;

typedef struct appmon_metrics {
    char     timestamp[APPMON_TS_LEN]; /* ISO-8601 UTC, microsecond precision */
    int64_t  unix_time_ns;
    int32_t  pid;
    int32_t  num_threads;
    int32_t  num_handles;              /* -1 if unavailable */
    int32_t  reserved;
    double   rss_mb;
    double   vms_mb;
    double   cpu_percent;              /* since previous sample; may exceed 100 */
} appmon_metrics_t;

typedef struct appmon_anomaly {
    char     timestamp[APPMON_TS_LEN];
    int32_t  type;                     /* APPMON_ANOM_*                       */
    int32_t  severity;                 /* 1 = warning, 2 = critical           */
    int32_t  pid;
    int32_t  reserved;
    double   value;
    double   baseline_mean;
    double   baseline_std;
    double   zscore;
    char     message[APPMON_MSG_LEN];
} appmon_anomaly_t;

typedef struct appmon_monitor appmon_monitor_t;

APPMON_API void appmon_config_defaults(appmon_config_t *cfg);
APPMON_API appmon_monitor_t *init_monitor(const appmon_config_t *cfg);
APPMON_API int attach_pid(appmon_monitor_t *m, int pid);
APPMON_API int launch_process(appmon_monitor_t *m, const char *path,
                              const char *const argv[]);
APPMON_API int appmon_get_pid(appmon_monitor_t *m);
APPMON_API int collect_metrics(appmon_monitor_t *m, appmon_metrics_t *out);
APPMON_API int get_anomalies(appmon_monitor_t *m, appmon_anomaly_t *out, int max);
APPMON_API int export_json_snapshot(appmon_monitor_t *m, char *buf, size_t buflen);
/* Capture this calling thread's stack; this does not inspect a remote process. */
APPMON_API size_t appmon_capture_call_stack(void **frames, size_t capacity, size_t skip);
/* Opt-in bookkeeping for allocations explicitly registered by the embedding program. */
APPMON_API int appmon_track_allocation(appmon_monitor_t *m, const void *address, size_t size);
APPMON_API int appmon_untrack_allocation(appmon_monitor_t *m, const void *address);
APPMON_API int appmon_get_allocation_stats(appmon_monitor_t *m, uint64_t *live_count,
                                           uint64_t *live_bytes, uint64_t *peak_bytes);
APPMON_API void stop_monitor(appmon_monitor_t *m, int kill_child);

APPMON_API const char *appmon_strerror(int code);
APPMON_API const char *appmon_anomaly_name(int type);
APPMON_API const char *appmon_version(void);

/* ABI guards: language bridges compare these with their own struct sizes. */
APPMON_API int appmon_sizeof_config(void);
APPMON_API int appmon_sizeof_metrics(void);
APPMON_API int appmon_sizeof_anomaly(void);

#ifdef __cplusplus
}
#endif
#endif /* APPMON_H */
