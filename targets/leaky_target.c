/*
 * leaky_target.c - synthetic workload with an unbounded cache (memory leak).
 *
 *   leaky_target [--start-after-s S] [--chunk-mb MB] [--interval-ms MS] [--max-mb MB]
 *
 * Healthy for S seconds, then leaks MB every interval (capped at --max-mb so a
 * demo can never exhaust the machine). If APPMON_RESTARTED=1 is set in the
 * environment it never leaks: this simulates a restart with the faulty cache
 * configuration rolled back, so the demo's "restart" remediation visibly works.
 * Logs go to stdout/stderr so the agent's log-inspection tool has evidence.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <signal.h>

#if defined(_WIN32)
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>
#else
#  include <signal.h>
#endif

static volatile sig_atomic_t g_stop = 0;
static void on_term(int sig) { (void)sig; g_stop = 1; }

static void sleep_ms(int ms)
{
#if defined(_WIN32)
    Sleep((DWORD)ms);
#else
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
#endif
}

#if defined(_WIN32)
static BOOL WINAPI on_console_control(DWORD signal)
{
    if (signal == CTRL_C_EVENT || signal == CTRL_BREAK_EVENT || signal == CTRL_CLOSE_EVENT)
        g_stop = 1;
    return TRUE;
}
#endif

int main(int argc, char **argv)
{
    int start_after_s = 6, chunk_mb = 12, interval_ms = 500, max_mb = 800;
    for (int i = 1; i + 1 < argc; i += 2) {
        if      (!strcmp(argv[i], "--start-after-s")) start_after_s = atoi(argv[i + 1]);
        else if (!strcmp(argv[i], "--chunk-mb"))      chunk_mb      = atoi(argv[i + 1]);
        else if (!strcmp(argv[i], "--interval-ms"))   interval_ms   = atoi(argv[i + 1]);
        else if (!strcmp(argv[i], "--max-mb"))        max_mb        = atoi(argv[i + 1]);
    }
    if (chunk_mb < 1) chunk_mb = 1;
    if (interval_ms < 10) interval_ms = 10;

    const char *rs = getenv("APPMON_RESTARTED");
    int healthy = (rs && *rs == '1');

#if defined(_WIN32)
    SetConsoleCtrlHandler(on_console_control, TRUE);
#else
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_term;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
#endif
    setvbuf(stdout, NULL, _IOLBF, 0);
    setvbuf(stderr, NULL, _IOLBF, 0);

    size_t base = 8u * 1024u * 1024u;
    char *baseline = (char *)malloc(base);
    if (baseline) memset(baseline, 1, base);

    printf("[boot] order-service v2.3.1 started; session_cache.ttl=%s\n",
           healthy ? "300s (restored)" : "inf");
    if (healthy) printf("[boot] restarted with safe cache config - leak disabled\n");

    char **cache = (char **)calloc((size_t)(max_mb / chunk_mb + 2), sizeof *cache);
    int entries = 0, ticks = 0, total_mb = 0;
    long elapsed_ms = 0;

    while (!g_stop) {
        sleep_ms(interval_ms);
        elapsed_ms += interval_ms;
        ticks++;
        if (!healthy && cache && elapsed_ms >= (long)start_after_s * 1000L) {
            if (total_mb + chunk_mb <= max_mb) {
                char *p = (char *)malloc((size_t)chunk_mb * 1024u * 1024u);
                if (p) {
                    memset(p, 0x5A, (size_t)chunk_mb * 1024u * 1024u);
                    cache[entries++] = p;
                    total_mb += chunk_mb;
                    printf("cache_insert: session_cache entries=%d resident_cache=%dMB (no eviction policy)\n",
                           entries, total_mb);
                    if (entries % 3 == 0)
                        fprintf(stderr, "WARN session_cache: eviction disabled, ttl=inf, hit_ratio=0.02\n");
                }
            }
        } else if (ticks % 4 == 0) {
            printf("[ok] heartbeat tick=%d healthy\n", ticks);
        }
    }

    printf("[shutdown] SIGTERM received, flushing and exiting\n");
    for (int i = 0; i < entries; i++) free(cache[i]);
    free(cache);
    free(baseline);
    return 0;
}
