/*
 * appmon.c - implementation of the appmon telemetry SDK.
 */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#  define _POSIX_C_SOURCE 200809L
#endif
#ifndef APPMON_BUILD
#  define APPMON_BUILD 1
#endif

#include "appmon.h"

#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>
#  include <psapi.h>
#  include <tlhelp32.h>
#elif defined(__linux__)
#  include <execinfo.h>
#endif

#if defined(_WIN32)
typedef CRITICAL_SECTION am_lock_t;
#  define AM_LOCK_INIT(l)    InitializeCriticalSection(l)
#  define AM_LOCK_DESTROY(l) DeleteCriticalSection(l)
#  define AM_LOCK(l)         EnterCriticalSection(l)
#  define AM_UNLOCK(l)       LeaveCriticalSection(l)
#elif defined(__linux__)
#  include <dirent.h>
#  include <errno.h>
#  include <fcntl.h>
#  include <pthread.h>
#  include <signal.h>
#  include <sys/types.h>
#  include <sys/wait.h>
#  include <unistd.h>
typedef pthread_mutex_t am_lock_t;
#  define AM_LOCK_INIT(l)    pthread_mutex_init((l), NULL)
#  define AM_LOCK_DESTROY(l) pthread_mutex_destroy(l)
#  define AM_LOCK(l)         pthread_mutex_lock(l)
#  define AM_UNLOCK(l)       pthread_mutex_unlock(l)
#else
#  error "appmon supports Linux and Windows only"
#endif

#define QUEUE_LEN   64
#define RECENT_LEN  16
#define TRACKED_ALLOCS 1024
#define MB          (1024.0 * 1024.0)

/* ---- rolling window ----------------------------------------------------- */
typedef struct {
    double v[APPMON_MAX_WINDOW];
    int    head;
    int    count;
    int    cap;
} ring_t;

static void ring_push(ring_t *r, double x)
{
    r->v[r->head] = x;
    r->head = (r->head + 1) % r->cap;
    if (r->count < r->cap) r->count++;
}

static double ring_at(const ring_t *r, int i)
{
    return r->v[(r->head - r->count + i + r->cap) % r->cap];
}

static void ring_stats(const ring_t *r, double *mean, double *sd)
{
    double sum = 0.0, sq = 0.0;
    if (r->count == 0) { *mean = 0.0; *sd = 0.0; return; }
    for (int i = 0; i < r->count; i++) sum += ring_at(r, i);
    *mean = sum / r->count;
    for (int i = 0; i < r->count; i++) {
        double d = ring_at(r, i) - *mean;
        sq += d * d;
    }
    *sd = sqrt(sq / r->count);
}

typedef struct {
    const void *address;
    size_t size;
} tracked_allocation_t;

/* ---- monitor state ------------------------------------------------------ */
struct appmon_monitor {
    appmon_config_t  cfg;
    am_lock_t        lock;

    int              attached;
    int              exited;
    int              owns_child;
    int              child_reaped;
    int              pid;
#if defined(_WIN32)
    HANDLE           hproc;
#endif

    ring_t           rss;
    ring_t           cpu;
    int              have_prev;
    double           prev_cpu_s;
    double           prev_wall_s;

    int              have_last;
    appmon_metrics_t last;

    appmon_anomaly_t queue[QUEUE_LEN];
    int              q_head, q_count;
    appmon_anomaly_t recent[RECENT_LEN];
    int              r_head, r_count;

    uint64_t         samples_total;
    uint64_t         anomalies_total;
    int              cooldown[4];
    tracked_allocation_t tracked[TRACKED_ALLOCS];
    uint64_t         tracked_count;
    uint64_t         tracked_bytes;
    uint64_t         tracked_peak_bytes;
};

typedef struct {
    double rss_mb, vms_mb, cpu_seconds;
    int    threads, handles;
} sample_t;

/* ---- time helpers ------------------------------------------------------- */
static void now_realtime(int64_t *sec, long *nsec)
{
#if defined(_WIN32)
    FILETIME ft; ULARGE_INTEGER u;
    GetSystemTimePreciseAsFileTime(&ft);
    /* cppcheck-suppress unreadVariable */
    u.LowPart = ft.dwLowDateTime; u.HighPart = ft.dwHighDateTime;
    uint64_t t = u.QuadPart - 116444736000000000ULL;
    *sec  = (int64_t)(t / 10000000ULL);
    *nsec = (long)((t % 10000000ULL) * 100ULL);
#else
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    *sec = (int64_t)ts.tv_sec;
    *nsec = ts.tv_nsec;
#endif
}

static double now_monotonic(void)
{
#if defined(_WIN32)
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart / (double)f.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
#endif
}

static void format_iso8601(int64_t sec, long nsec, char *out, size_t cap)
{
    time_t t = (time_t)sec;
    struct tm tmv;
    char base[32];
#if defined(_WIN32)
    gmtime_s(&tmv, &t);
#else
    gmtime_r(&t, &tmv);
#endif
    strftime(base, sizeof base, "%Y-%m-%dT%H:%M:%S", &tmv);
    snprintf(out, cap, "%s.%06dZ", base, (int)(nsec / 1000));
}

/* ---- platform samplers -------------------------------------------------- */
#if defined(__linux__)

static int read_text_file(const char *path, char *buf, size_t cap)
{
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    size_t n = fread(buf, 1, cap - 1, f);
    buf[n] = '\0';
    fclose(f);
    return (int)n;
}

static int sample_platform(const struct appmon_monitor *m, sample_t *s)
{
    char path[64], buf[4096];
    const char *p;

    snprintf(path, sizeof path, "/proc/%d/status", m->pid);
    if (read_text_file(path, buf, sizeof buf) < 0) return APPMON_ERR_EXITED;

    p = strstr(buf, "State:");
    if (p) {
        p += 6;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == 'Z' || *p == 'X') return APPMON_ERR_EXITED;
    }
    s->rss_mb = 0.0; s->vms_mb = 0.0; s->threads = 0;
    double kb = 0.0;
    if ((p = strstr(buf, "VmRSS:")) && sscanf(p + 6, "%lf", &kb) == 1)  s->rss_mb = kb / 1024.0;
    kb = 0.0;
    if ((p = strstr(buf, "VmSize:")) && sscanf(p + 7, "%lf", &kb) == 1) s->vms_mb = kb / 1024.0;
    int thr = 0;
    if ((p = strstr(buf, "Threads:")) && sscanf(p + 8, "%d", &thr) == 1) s->threads = thr;

    snprintf(path, sizeof path, "/proc/%d/stat", m->pid);
    if (read_text_file(path, buf, sizeof buf) < 0) return APPMON_ERR_EXITED;
    const char *rp = strrchr(buf, ')');
    if (!rp) return APPMON_ERR_IO;
    unsigned long ut = 0, st = 0;
    if (sscanf(rp + 1, " %*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %lu %lu",
               &ut, &st) != 2)
        return APPMON_ERR_IO;
    long hz = sysconf(_SC_CLK_TCK);
    if (hz <= 0) hz = 100;
    s->cpu_seconds = (double)(ut + st) / (double)hz;

    s->handles = -1;
    snprintf(path, sizeof path, "/proc/%d/fd", m->pid);
    DIR *d = opendir(path);
    if (d) {
        int cnt = 0;
        const struct dirent *e;
        while ((e = readdir(d)) != NULL)
            if (e->d_name[0] != '.') cnt++;
        closedir(d);
        s->handles = cnt;
    }
    return APPMON_OK;
}

#else /* _WIN32 */

static int count_threads(DWORD pid)
{
    int n = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32 pe;
    pe.dwSize = sizeof pe;
    if (Process32First(snap, &pe)) {
        do {
            if (pe.th32ProcessID == pid) { n = (int)pe.cntThreads; break; }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return n;
}

static int sample_platform(const struct appmon_monitor *m, sample_t *s)
{
    DWORD code = 0;
    if (!GetExitCodeProcess(m->hproc, &code)) return APPMON_ERR_IO;
    if (code != STILL_ACTIVE) return APPMON_ERR_EXITED;

    PROCESS_MEMORY_COUNTERS_EX pmc;
    ZeroMemory(&pmc, sizeof pmc);
    pmc.cb = sizeof pmc;
    if (!GetProcessMemoryInfo(m->hproc, (PROCESS_MEMORY_COUNTERS *)&pmc, sizeof pmc))
        return APPMON_ERR_IO;
    s->rss_mb = (double)pmc.WorkingSetSize / MB;
    s->vms_mb = (double)pmc.PrivateUsage / MB;

    FILETIME c, e, k, u;
    if (!GetProcessTimes(m->hproc, &c, &e, &k, &u)) return APPMON_ERR_IO;
    ULARGE_INTEGER ku, uu;
    /* cppcheck-suppress unreadVariable */
    ku.LowPart = k.dwLowDateTime; ku.HighPart = k.dwHighDateTime;
    /* cppcheck-suppress unreadVariable */
    uu.LowPart = u.dwLowDateTime; uu.HighPart = u.dwHighDateTime;
    s->cpu_seconds = (double)(ku.QuadPart + uu.QuadPart) / 1e7;

    DWORD hc = 0;
    s->handles = GetProcessHandleCount(m->hproc, &hc) ? (int)hc : -1;
    s->threads = count_threads((DWORD)m->pid);
    return APPMON_OK;
}

#endif

/* ---- anomaly engine ----------------------------------------------------- */
static void emit(struct appmon_monitor *m, int type, int severity,
                 const appmon_metrics_t *cur, double value, double mean,
                 double sd, double z, const char *fmt, ...)
{
    appmon_anomaly_t a;
    va_list ap;

    memset(&a, 0, sizeof a);
    memcpy(a.timestamp, cur->timestamp, sizeof a.timestamp);
    a.type = type;
    a.severity = severity;
    a.pid = cur->pid;
    a.value = value;
    a.baseline_mean = mean;
    a.baseline_std = sd;
    a.zscore = z;
    va_start(ap, fmt);
    vsnprintf(a.message, sizeof a.message, fmt, ap);
    va_end(ap);

    if (m->q_count == QUEUE_LEN) {
        m->q_head = (m->q_head + 1) % QUEUE_LEN;
        m->q_count--;
    }
    m->queue[(m->q_head + m->q_count) % QUEUE_LEN] = a;
    m->q_count++;

    m->recent[m->r_head] = a;
    m->r_head = (m->r_head + 1) % RECENT_LEN;
    if (m->r_count < RECENT_LEN) m->r_count++;

    m->anomalies_total++;
    m->cooldown[type] = m->cfg.cooldown_samples;
}

/* Runs BEFORE the current sample is pushed so the baseline excludes it. */
static void detect(struct appmon_monitor *m, const appmon_metrics_t *cur)
{
    const appmon_config_t *c = &m->cfg;
    double mean, sd, eff, z, delta;

    for (int t = 0; t < 4; t++)
        if (m->cooldown[t] > 0) m->cooldown[t]--;

    if (m->rss.count >= c->min_samples && m->cooldown[APPMON_ANOM_MEMORY_SPIKE] == 0) {
        ring_stats(&m->rss, &mean, &sd);
        eff   = sd < c->min_rss_std_mb ? c->min_rss_std_mb : sd;
        delta = cur->rss_mb - mean;
        z     = delta / eff;
        if (z >= c->zscore_threshold && delta >= c->spike_min_delta_mb)
            emit(m, APPMON_ANOM_MEMORY_SPIKE, z >= 2.0 * c->zscore_threshold ? 2 : 1,
                 cur, cur->rss_mb, mean, sd, z,
                 "Memory spike: RSS %.1f MB vs rolling mean %.1f MB (+%.1f MB, z=%.1f)",
                 cur->rss_mb, mean, delta, z);
    }

    if (m->cpu.count >= c->min_samples && m->cooldown[APPMON_ANOM_CPU_SPIKE] == 0) {
        ring_stats(&m->cpu, &mean, &sd);
        eff   = sd < c->min_cpu_std_pct ? c->min_cpu_std_pct : sd;
        delta = cur->cpu_percent - mean;
        z     = delta / eff;
        if (z >= c->zscore_threshold && cur->cpu_percent >= c->cpu_spike_min_pct)
            emit(m, APPMON_ANOM_CPU_SPIKE, cur->cpu_percent >= 90.0 ? 2 : 1,
                 cur, cur->cpu_percent, mean, sd, z,
                 "CPU spike: %.1f%% vs rolling mean %.1f%% (z=%.1f)",
                 cur->cpu_percent, mean, z);
    }

    int n = c->growth_samples;
    if (m->rss.count >= n - 1 && m->cooldown[APPMON_ANOM_MEMORY_GROWTH] == 0) {
        int base = m->rss.count - (n - 1);
        double first = ring_at(&m->rss, base), prev = first;
        int rises = 0, ok = 1;
        for (int i = base + 1; i <= m->rss.count && ok; i++) {
            double v = (i < m->rss.count) ? ring_at(&m->rss, i) : cur->rss_mb;
            if (v - prev > 0.05)      rises++;
            else if (prev - v > 0.5)  ok = 0;
            prev = v;
        }
        double total = cur->rss_mb - first;
        int need = (3 * (n - 1) + 3) / 4;
        if (ok && rises >= need && total >= c->growth_min_mb)
            emit(m, APPMON_ANOM_MEMORY_GROWTH, total >= 2.0 * c->growth_min_mb ? 2 : 1,
                 cur, total, first, 0.0, 0.0,
                 "Sustained RSS growth: +%.1f MB over %d samples (%d rising), now %.1f MB",
                 total, n, rises, cur->rss_mb);
    }
}

/* ---- JSON builder ------------------------------------------------------- */
typedef struct { char *buf; size_t cap; size_t len; } jb_t;

static void jb_printf(jb_t *j, const char *fmt, ...)
{
    va_list ap;
    char  *dst  = (j->len < j->cap) ? j->buf + j->len : NULL;
    size_t room = (j->len < j->cap) ? j->cap - j->len : 0;
    va_start(ap, fmt);
    int n = vsnprintf(dst, room, fmt, ap);
    va_end(ap);
    if (n > 0) j->len += (size_t)n;
}

static void jb_putc(jb_t *j, char c)
{
    if (j->len + 1 < j->cap) j->buf[j->len] = c;
    j->len++;
}

static void jb_str(jb_t *j, const char *s)
{
    jb_putc(j, '"');
    for (; *s; s++) {
        unsigned char ch = (unsigned char)*s;
        if (ch == '"' || ch == '\\') { jb_putc(j, '\\'); jb_putc(j, (char)ch); }
        else if (ch < 0x20)          { jb_printf(j, "\\u%04x", ch); }
        else                         { jb_putc(j, (char)ch); }
    }
    jb_putc(j, '"');
}

static void jb_anomaly(jb_t *j, const appmon_anomaly_t *a)
{
    jb_printf(j, "{\"timestamp\":"); jb_str(j, a->timestamp);
    jb_printf(j, ",\"type\":"); jb_str(j, appmon_anomaly_name(a->type));
    jb_printf(j, ",\"severity\":%d,\"pid\":%d,\"value\":%.3f,"
                 "\"baseline_mean\":%.3f,\"baseline_std\":%.3f,\"zscore\":%.2f,\"message\":",
              a->severity, a->pid, a->value, a->baseline_mean, a->baseline_std, a->zscore);
    jb_str(j, a->message);
    jb_putc(j, '}');
}

/* ---- lifecycle helpers -------------------------------------------------- */
static void reset_state(struct appmon_monitor *m)
{
    m->rss.head = m->rss.count = 0;
    m->cpu.head = m->cpu.count = 0;
    m->have_prev = m->have_last = 0;
    m->prev_cpu_s = m->prev_wall_s = 0.0;
    m->q_head = m->q_count = 0;
    m->r_head = m->r_count = 0;
    m->samples_total = m->anomalies_total = 0;
    memset(m->cooldown, 0, sizeof m->cooldown);
    memset(m->tracked, 0, sizeof m->tracked);
    m->tracked_count = m->tracked_bytes = m->tracked_peak_bytes = 0;
    m->exited = 0;
    m->child_reaped = 0;
}

static void release_target(struct appmon_monitor *m)
{
#if defined(_WIN32)
    if (m->hproc) { CloseHandle(m->hproc); m->hproc = NULL; }
#else
    if (m->owns_child && !m->child_reaped) {
        int st;
        waitpid(m->pid, &st, WNOHANG);
    }
#endif
    m->attached = 0;
    m->owns_child = 0;
    m->pid = 0;
}

static int attach_locked(struct appmon_monitor *m, int pid)
{
    if (pid <= 0) return APPMON_ERR_ARG;
#if defined(_WIN32)
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, (DWORD)pid);
    if (!h) h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
    if (!h) return APPMON_ERR_NOPROC;
    release_target(m);
    m->hproc = h;
#else
    if (kill((pid_t)pid, 0) != 0 && errno != EPERM) return APPMON_ERR_NOPROC;
    release_target(m);
#endif
    reset_state(m);
    m->pid = pid;
    m->attached = 1;
    return APPMON_OK;
}

/* ---- public API --------------------------------------------------------- */
APPMON_API void appmon_config_defaults(appmon_config_t *cfg)
{
    if (!cfg) return;
    cfg->window_size        = 30;
    cfg->min_samples        = 10;
    cfg->growth_samples     = 8;
    cfg->cooldown_samples   = 10;
    cfg->zscore_threshold   = 3.0;
    cfg->min_rss_std_mb     = 0.25;
    cfg->min_cpu_std_pct    = 2.0;
    cfg->spike_min_delta_mb = 8.0;
    cfg->growth_min_mb      = 24.0;
    cfg->cpu_spike_min_pct  = 60.0;
}

APPMON_API appmon_monitor_t *init_monitor(const appmon_config_t *cfg)
{
    struct appmon_monitor *m = (struct appmon_monitor *)calloc(1, sizeof *m);
    if (!m) return NULL;

    if (cfg) m->cfg = *cfg; else appmon_config_defaults(&m->cfg);
    appmon_config_t *c = &m->cfg;
    if (c->window_size < 8)                  c->window_size = 8;
    if (c->window_size > APPMON_MAX_WINDOW)  c->window_size = APPMON_MAX_WINDOW;
    if (c->min_samples < 3)                  c->min_samples = 3;
    if (c->min_samples > c->window_size)     c->min_samples = c->window_size;
    if (c->growth_samples < 3)               c->growth_samples = 3;
    if (c->growth_samples > c->window_size)  c->growth_samples = c->window_size;
    if (c->cooldown_samples < 0)             c->cooldown_samples = 0;
    if (c->zscore_threshold <= 0.0)          c->zscore_threshold = 3.0;
    if (c->min_rss_std_mb <= 0.0)            c->min_rss_std_mb = 0.25;
    if (c->min_cpu_std_pct <= 0.0)           c->min_cpu_std_pct = 2.0;

    m->rss.cap = c->window_size;
    m->cpu.cap = c->window_size;
    AM_LOCK_INIT(&m->lock);
    return m;
}

APPMON_API int attach_pid(appmon_monitor_t *m, int pid)
{
    if (!m) return APPMON_ERR_ARG;
    AM_LOCK(&m->lock);
    int rc = attach_locked(m, pid);
    AM_UNLOCK(&m->lock);
    return rc;
}

APPMON_API int launch_process(appmon_monitor_t *m, const char *path,
                              const char *const argv[])
{
    if (!m || !path || !*path) return APPMON_ERR_ARG;
    int rc;
    AM_LOCK(&m->lock);

#if defined(_WIN32)
    const char *fallback[2] = { path, NULL };
    const char *const *av = argv ? argv : fallback;
    size_t need = 1;
    for (int i = 0; av[i]; i++) need += strlen(av[i]) * 2 + 4;
    char *cmd = (char *)malloc(need);
    if (!cmd) { AM_UNLOCK(&m->lock); return APPMON_ERR_NOMEM; }
    cmd[0] = '\0';
    for (int i = 0; av[i]; i++) {
        if (i) strcat(cmd, " ");
        strcat(cmd, "\"");
        for (const char *q = av[i]; *q; q++) {
            if (*q == '"') strcat(cmd, "\\");
            strncat(cmd, q, 1);
        }
        strcat(cmd, "\"");
    }
    STARTUPINFOA si; PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof si); si.cb = sizeof si;
    ZeroMemory(&pi, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    free(cmd);
    if (!ok) { AM_UNLOCK(&m->lock); return APPMON_ERR_LAUNCH; }
    CloseHandle(pi.hThread);
    release_target(m);
    reset_state(m);
    m->hproc = pi.hProcess;
    m->pid = (int)pi.dwProcessId;
    m->attached = 1;
    m->owns_child = 1;
    rc = APPMON_OK;
#else
    int ep[2];
    if (pipe(ep) != 0) { AM_UNLOCK(&m->lock); return APPMON_ERR_LAUNCH; }
    fcntl(ep[1], F_SETFD, FD_CLOEXEC);
    pid_t pid = fork();
    if (pid < 0) {
        close(ep[0]); close(ep[1]);
        AM_UNLOCK(&m->lock);
        return APPMON_ERR_LAUNCH;
    }
    if (pid == 0) {
        const char *fallback[2] = { path, NULL };
        const char *const *av = argv ? argv : fallback;
        close(ep[0]);
        execvp(path, (char *const *)av);
        int e = errno;
        ssize_t w = write(ep[1], &e, sizeof e);
        (void)w;
        _exit(127);
    }
    close(ep[1]);
    int child_errno = 0;
    ssize_t r;
    do { r = read(ep[0], &child_errno, sizeof child_errno); } while (r < 0 && errno == EINTR);
    close(ep[0]);
    if (r > 0) {
        int st;
        waitpid(pid, &st, 0);
        AM_UNLOCK(&m->lock);
        return APPMON_ERR_LAUNCH;
    }
    rc = attach_locked(m, (int)pid);
    if (rc == APPMON_OK) m->owns_child = 1;
#endif
    AM_UNLOCK(&m->lock);
    return rc;
}

APPMON_API int appmon_get_pid(appmon_monitor_t *m)
{
    if (!m) return 0;
    AM_LOCK(&m->lock);
    int pid = m->attached ? m->pid : 0;
    AM_UNLOCK(&m->lock);
    return pid;
}

static int collect_locked(struct appmon_monitor *m, appmon_metrics_t *out)
{
    if (!m->attached) return m->exited ? APPMON_ERR_EXITED : APPMON_ERR_NOPROC;

#if defined(__linux__)
    if (m->owns_child && !m->child_reaped) {
        int st;
        if (waitpid((pid_t)m->pid, &st, WNOHANG) == (pid_t)m->pid) {
            m->child_reaped = 1;
            m->attached = 0;
            m->exited = 1;
            return APPMON_ERR_EXITED;
        }
    }
#endif

    sample_t s;
    memset(&s, 0, sizeof s);
    int rc = sample_platform(m, &s);
    if (rc == APPMON_ERR_EXITED) { m->attached = 0; m->exited = 1; return rc; }
    if (rc != APPMON_OK) return rc;

    double wall = now_monotonic(), cpu = 0.0;
    if (m->have_prev) {
        double dw = wall - m->prev_wall_s;
        double dc = s.cpu_seconds - m->prev_cpu_s;
        if (dw < 0.05) {
            cpu = m->have_last ? m->last.cpu_percent : 0.0;
        } else {
            if (dc >= 0.0) cpu = 100.0 * dc / dw;
            m->prev_wall_s = wall;
            m->prev_cpu_s  = s.cpu_seconds;
        }
    } else {
        m->prev_wall_s = wall;
        m->prev_cpu_s  = s.cpu_seconds;
        m->have_prev   = 1;
    }

    int64_t sec; long nsec;
    now_realtime(&sec, &nsec);
    appmon_metrics_t cur;
    memset(&cur, 0, sizeof cur);
    format_iso8601(sec, nsec, cur.timestamp, sizeof cur.timestamp);
    cur.unix_time_ns = sec * 1000000000LL + nsec;
    cur.pid          = m->pid;
    cur.num_threads  = s.threads;
    cur.num_handles  = s.handles;
    cur.rss_mb       = s.rss_mb;
    cur.vms_mb       = s.vms_mb;
    cur.cpu_percent  = cpu;

    detect(m, &cur);
    ring_push(&m->rss, cur.rss_mb);
    ring_push(&m->cpu, cur.cpu_percent);
    m->samples_total++;
    m->last = cur;
    m->have_last = 1;
    *out = cur;
    return APPMON_OK;
}

APPMON_API int collect_metrics(appmon_monitor_t *m, appmon_metrics_t *out)
{
    if (!m || !out) return APPMON_ERR_ARG;
    AM_LOCK(&m->lock);
    int rc = collect_locked(m, out);
    AM_UNLOCK(&m->lock);
    return rc;
}

APPMON_API int get_anomalies(appmon_monitor_t *m, appmon_anomaly_t *out, int max)
{
    if (!m || !out || max <= 0) return 0;
    AM_LOCK(&m->lock);
    int n = 0;
    while (n < max && m->q_count > 0) {
        out[n++] = m->queue[m->q_head];
        m->q_head = (m->q_head + 1) % QUEUE_LEN;
        m->q_count--;
    }
    AM_UNLOCK(&m->lock);
    return n;
}

APPMON_API size_t appmon_capture_call_stack(void **frames, size_t capacity, size_t skip)
{
    if (!frames || capacity == 0) return 0;
#if defined(_WIN32)
    if (skip > 0xfffffffeu) return 0;
    ULONG count = (ULONG)(capacity > 62 ? 62 : capacity);
    return (size_t)CaptureStackBackTrace((ULONG)skip + 1, count, frames, NULL);
#elif defined(__linux__)
    if (skip >= 63) return 0;
    void *captured[64];
    size_t requested = capacity > 64 - skip - 1 ? 64 : capacity + skip + 1;
    int count = backtrace(captured, (int)requested);
    size_t first = skip + 1;
    if (first >= (size_t)count) return 0;
    size_t available = (size_t)count - first;
    if (available > capacity) available = capacity;
    memcpy(frames, captured + first, available * sizeof *frames);
    return available;
#else
    (void)skip;
    return 0;
#endif
}

APPMON_API int appmon_track_allocation(appmon_monitor_t *m, const void *address, size_t size)
{
    if (!m || !address || size == 0) return APPMON_ERR_ARG;
    AM_LOCK(&m->lock);
    size_t free_slot = TRACKED_ALLOCS;
    for (size_t i = 0; i < TRACKED_ALLOCS; i++) {
        if (m->tracked[i].address == address) {
            AM_UNLOCK(&m->lock);
            return APPMON_ERR_TRACK_DUPLICATE;
        }
        if (!m->tracked[i].address && free_slot == TRACKED_ALLOCS) free_slot = i;
    }
    if (free_slot == TRACKED_ALLOCS) {
        AM_UNLOCK(&m->lock);
        return APPMON_ERR_TRACK_FULL;
    }
    if ((uint64_t)size > UINT64_MAX - m->tracked_bytes) {
        AM_UNLOCK(&m->lock);
        return APPMON_ERR_ARG;
    }
    m->tracked[free_slot].address = address;
    m->tracked[free_slot].size = size;
    m->tracked_count++;
    m->tracked_bytes += (uint64_t)size;
    if (m->tracked_bytes > m->tracked_peak_bytes)
        m->tracked_peak_bytes = m->tracked_bytes;
    AM_UNLOCK(&m->lock);
    return APPMON_OK;
}

APPMON_API int appmon_untrack_allocation(appmon_monitor_t *m, const void *address)
{
    if (!m || !address) return APPMON_ERR_ARG;
    AM_LOCK(&m->lock);
    for (size_t i = 0; i < TRACKED_ALLOCS; i++) {
        if (m->tracked[i].address == address) {
            m->tracked_bytes -= (uint64_t)m->tracked[i].size;
            m->tracked_count--;
            memset(&m->tracked[i], 0, sizeof m->tracked[i]);
            AM_UNLOCK(&m->lock);
            return APPMON_OK;
        }
    }
    AM_UNLOCK(&m->lock);
    return APPMON_ERR_NOT_TRACKED;
}

APPMON_API int appmon_get_allocation_stats(appmon_monitor_t *m, uint64_t *live_count,
                                           uint64_t *live_bytes, uint64_t *peak_bytes)
{
    if (!m || !live_count || !live_bytes || !peak_bytes) return APPMON_ERR_ARG;
    AM_LOCK(&m->lock);
    *live_count = m->tracked_count;
    *live_bytes = m->tracked_bytes;
    *peak_bytes = m->tracked_peak_bytes;
    AM_UNLOCK(&m->lock);
    return APPMON_OK;
}

APPMON_API int export_json_snapshot(appmon_monitor_t *m, char *buf, size_t buflen)
{
    if (!m || (!buf && buflen > 0)) return APPMON_ERR_ARG;
    jb_t j = { buf, buflen, 0 };

    AM_LOCK(&m->lock);
    double rm = 0, rs = 0, cm = 0, cs = 0;
    ring_stats(&m->rss, &rm, &rs);
    ring_stats(&m->cpu, &cm, &cs);

    jb_printf(&j, "{\"sdk_version\":"); jb_str(&j, APPMON_VERSION);
    jb_printf(&j, ",\"pid\":%d,\"attached\":%s,\"target_exited\":%s,\"samples\":%llu,",
              m->pid, m->attached ? "true" : "false", m->exited ? "true" : "false",
              (unsigned long long)m->samples_total);

    if (m->have_last) {
        const appmon_metrics_t *l = &m->last;
        jb_printf(&j, "\"timestamp\":"); jb_str(&j, l->timestamp);
        jb_printf(&j, ",\"metrics\":{\"timestamp\":"); jb_str(&j, l->timestamp);
        jb_printf(&j, ",\"rss_mb\":%.3f,\"vms_mb\":%.3f,\"cpu_percent\":%.2f,"
                      "\"threads\":%d,\"handles\":%d},",
                  l->rss_mb, l->vms_mb, l->cpu_percent, l->num_threads, l->num_handles);
    } else {
        jb_printf(&j, "\"timestamp\":null,\"metrics\":null,");
    }

    jb_printf(&j, "\"allocation_tracking\":{\"live_count\":%llu,\"live_bytes\":%llu,"
                  "\"peak_bytes\":%llu},",
              (unsigned long long)m->tracked_count,
              (unsigned long long)m->tracked_bytes,
              (unsigned long long)m->tracked_peak_bytes);
    jb_printf(&j, "\"baseline\":{\"window\":%d,\"rss_mean_mb\":%.3f,\"rss_std_mb\":%.3f,"
                  "\"cpu_mean_pct\":%.2f,\"cpu_std_pct\":%.2f},",
              m->rss.count, rm, rs, cm, cs);
    jb_printf(&j, "\"anomalies_total\":%llu,\"recent_anomalies\":[",
              (unsigned long long)m->anomalies_total);
    for (int i = 0; i < m->r_count; i++) {
        int idx = (m->r_head - m->r_count + i + RECENT_LEN) % RECENT_LEN;
        if (i) jb_putc(&j, ',');
        jb_anomaly(&j, &m->recent[idx]);
    }
    jb_printf(&j, "]}");
    AM_UNLOCK(&m->lock);

    if (j.cap > 0) j.buf[j.len < j.cap ? j.len : j.cap - 1] = '\0';
    return (int)j.len;
}

APPMON_API void stop_monitor(appmon_monitor_t *m, int kill_child)
{
    if (!m) return;
    AM_LOCK(&m->lock);
    if (m->owns_child && kill_child && m->attached) {
#if defined(_WIN32)
        TerminateProcess(m->hproc, 1);
        WaitForSingleObject(m->hproc, 2000);
#else
        if (!m->child_reaped) {
            int st;
            kill((pid_t)m->pid, SIGKILL);
            waitpid((pid_t)m->pid, &st, 0);
            m->child_reaped = 1;
        }
#endif
    }
    release_target(m);
    AM_UNLOCK(&m->lock);
    AM_LOCK_DESTROY(&m->lock);
    free(m);
}

APPMON_API const char *appmon_strerror(int code)
{
    switch (code) {
    case APPMON_OK:          return "ok";
    case APPMON_ERR_ARG:     return "invalid argument";
    case APPMON_ERR_NOPROC:  return "no such process / not attached";
    case APPMON_ERR_IO:      return "failed to read process information";
    case APPMON_ERR_NOMEM:   return "out of memory";
    case APPMON_ERR_EXITED:  return "target process exited";
    case APPMON_ERR_LAUNCH:  return "failed to launch process";
    case APPMON_ERR_TRACK_FULL: return "allocation tracking table is full";
    case APPMON_ERR_TRACK_DUPLICATE: return "allocation address is already tracked";
    case APPMON_ERR_NOT_TRACKED: return "allocation address is not tracked";
    default:                 return "unknown error";
    }
}

APPMON_API const char *appmon_anomaly_name(int type)
{
    switch (type) {
    case APPMON_ANOM_MEMORY_SPIKE:  return "memory_spike";
    case APPMON_ANOM_MEMORY_GROWTH: return "memory_growth";
    case APPMON_ANOM_CPU_SPIKE:     return "cpu_spike";
    default:                        return "none";
    }
}

APPMON_API const char *appmon_version(void) { return APPMON_VERSION; }
APPMON_API int appmon_sizeof_config(void)   { return (int)sizeof(appmon_config_t); }
APPMON_API int appmon_sizeof_metrics(void)  { return (int)sizeof(appmon_metrics_t); }
APPMON_API int appmon_sizeof_anomaly(void)  { return (int)sizeof(appmon_anomaly_t); }
