/*
 * example_app.c - third-party consumer of libappmon (includes only appmon.h).
 *
 * Usage:
 *   example_app --self                       monitor ourselves; we inject a leak
 *   example_app --pid <PID>                  attach to a running process
 *   example_app --launch -- <cmd> [args...]  spawn + monitor a child
 * Options: --samples N (40)  --interval-ms MS (250)  --expect-anomaly (CI mode)
 */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#  define _POSIX_C_SOURCE 200809L
#endif
#include "appmon.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#  include <windows.h>
#  include <process.h>
#  define SLEEP_MS(ms) Sleep((DWORD)(ms))
#  define GETPID()     _getpid()
#else
#  include <time.h>
#  include <unistd.h>
static void sleep_ms(int ms)
{
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}
#  define SLEEP_MS(ms) sleep_ms(ms)
#  define GETPID()     getpid()
#endif

#define LEAK_START_TICK 14
#define LEAK_CHUNK_MB   12
#define MAX_LEAKS       64

static void usage(const char *argv0)
{
    fprintf(stderr,
        "usage: %s [--self | --pid PID | --launch -- CMD [ARGS...]]\n"
        "          [--samples N] [--interval-ms MS] [--expect-anomaly]\n", argv0);
}

int main(int argc, char **argv)
{
    enum { MODE_SELF, MODE_PID, MODE_LAUNCH } mode = MODE_SELF;
    int   pid = 0, samples = 40, interval_ms = 250, expect_anomaly = 0;
    char **child_argv = NULL;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--self")) {
            mode = MODE_SELF;
        } else if (!strcmp(argv[i], "--pid") && i + 1 < argc) {
            mode = MODE_PID; pid = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--samples") && i + 1 < argc) {
            samples = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--interval-ms") && i + 1 < argc) {
            interval_ms = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--expect-anomaly")) {
            expect_anomaly = 1;
        } else if (!strcmp(argv[i], "--launch")) {
            mode = MODE_LAUNCH;
        } else if (!strcmp(argv[i], "--")) {
            child_argv = &argv[i + 1];
            break;
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (samples < 1 || interval_ms < 1 ||
        (mode == MODE_LAUNCH && (!child_argv || !child_argv[0])) ||
        (mode == MODE_PID && pid <= 0)) {
        usage(argv[0]);
        return 2;
    }

    printf("appmon SDK %s\n", appmon_version());

    appmon_config_t cfg;
    appmon_config_defaults(&cfg);
    appmon_monitor_t *mon = init_monitor(&cfg);
    if (!mon) { fprintf(stderr, "init_monitor failed\n"); return 1; }

    int rc;
    if (mode == MODE_SELF)        rc = attach_pid(mon, (int)GETPID());
    else if (mode == MODE_PID)    rc = attach_pid(mon, pid);
    else                          rc = launch_process(mon, child_argv[0],
                                                      (const char *const *)child_argv);
    if (rc != APPMON_OK) {
        fprintf(stderr, "attach/launch failed: %s\n", appmon_strerror(rc));
        stop_monitor(mon, 0);
        return 1;
    }
    printf("monitoring pid %d (%d samples @ %d ms)\n", appmon_get_pid(mon), samples, interval_ms);

    char  *leaks[MAX_LEAKS];
    int    n_leaks = 0, total_anoms = 0, exit_code = 0;
    volatile char sink = 0;

    for (int tick = 0; tick < samples; tick++) {
        if (mode == MODE_SELF && tick >= LEAK_START_TICK && n_leaks < MAX_LEAKS) {
            size_t sz = (size_t)LEAK_CHUNK_MB * 1024u * 1024u;
            char *p = (char *)malloc(sz);
            if (p) { memset(p, 0xA5, sz); sink ^= p[sz / 2]; leaks[n_leaks++] = p; }
        }

        appmon_metrics_t met;
        rc = collect_metrics(mon, &met);
        if (rc == APPMON_ERR_EXITED) { printf("target exited\n"); break; }
        if (rc != APPMON_OK) {
            fprintf(stderr, "collect_metrics: %s\n", appmon_strerror(rc));
            exit_code = 1;
            break;
        }
        printf("%s pid=%d rss=%.1fMB vms=%.1fMB cpu=%.1f%% thr=%d handles=%d\n",
               met.timestamp, met.pid, met.rss_mb, met.vms_mb,
               met.cpu_percent, met.num_threads, met.num_handles);

        appmon_anomaly_t an[8];
        int n = get_anomalies(mon, an, 8);
        for (int k = 0; k < n; k++) {
            printf("  !! [%s sev=%d] %s\n",
                   appmon_anomaly_name(an[k].type), an[k].severity, an[k].message);
            total_anoms++;
        }
        SLEEP_MS(interval_ms);
    }

    static char json[8192];
    int len = export_json_snapshot(mon, json, sizeof json);
    printf("\n--- JSON snapshot (%d bytes) ---\n%s\n", len, json);

    stop_monitor(mon, 1);
    for (int i = 0; i < n_leaks; i++) free(leaks[i]);
    (void)sink;

    printf("anomalies observed: %d\n", total_anoms);
    if (expect_anomaly && total_anoms == 0) {
        fprintf(stderr, "expected at least one anomaly, saw none\n");
        return 1;
    }
    return exit_code;
}
