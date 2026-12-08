/*
 * wirehook.c - independent LD_PRELOAD observer for lab-04.elf.
 *
 * Interposes read/write/fork in the simulated belt processes and logs the
 * same 4-byte wire words and PID/fork identities that the ptrace tracer
 * records, but through a completely different mechanism (symbol interposition
 * vs. syscall ptrace). Used for same-run cross-instrument reconciliation.
 *
 * Build: gcc -O2 -fPIC -shared -o wirehook.so wirehook.c -ldl
 * Run:   WIREHOOK_LOG=/path/hook.txt LD_PRELOAD=/path/wirehook.so ./lab-04.elf edge
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <unistd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/types.h>

static FILE *g_hf;

__attribute__((constructor))
static void wirehook_init(void)
{
    const char *p = getenv("WIREHOOK_LOG");
    g_hf = fopen(p ? p : "/tmp/wirehook.log", "a");
    if (g_hf) {
        setvbuf(g_hf, NULL, _IOLBF, 0);
        /* Do not let this instrumentation fd leak across an execve (the
         * tracer itself is also preloaded and later execs the target). */
        fcntl(fileno(g_hf), F_SETFD, FD_CLOEXEC);
        fprintf(g_hf, "HOOK_START pid=%d ppid=%d preload=wirehook\n",
                (int)getpid(), (int)getppid());
    }
}

static void log_word(const char *op, int fd, ssize_t ret, const void *buf)
{
    if (!g_hf)
        return;
    if (ret == 4) {
        uint32_t w = 0;
        memcpy(&w, buf, 4);
        fprintf(g_hf, "HOOK_WIRE %s pid=%d fd=%d ret=%zd word=%u\n",
                op, (int)getpid(), fd, ret, w);
    } else {
        fprintf(g_hf, "HOOK_WIRE %s pid=%d fd=%d ret=%zd\n",
                op, (int)getpid(), fd, ret);
    }
}

ssize_t write(int fd, const void *buf, size_t count)
{
    static ssize_t (*real_write)(int, const void *, size_t) = NULL;
    if (!real_write)
        real_write = dlsym(RTLD_NEXT, "write");
    ssize_t r = real_write(fd, buf, count);
    if (count == 4 && r == 4)
        log_word("WRITE", fd, r, buf);
    return r;
}

ssize_t read(int fd, void *buf, size_t count)
{
    static ssize_t (*real_read)(int, void *, size_t) = NULL;
    if (!real_read)
        real_read = dlsym(RTLD_NEXT, "read");
    ssize_t r = real_read(fd, buf, count);
    if (count == 4)
        log_word("READ", fd, r, buf);
    return r;
}

pid_t fork(void)
{
    static pid_t (*real_fork)(void) = NULL;
    if (!real_fork)
        real_fork = dlsym(RTLD_NEXT, "fork");
    pid_t p = real_fork();
    if (g_hf) {
        if (p == 0)
            fprintf(g_hf, "HOOK_FORK child_pid=%d parent_pid=%d\n",
                    (int)getpid(), (int)getppid());
        else
            fprintf(g_hf, "HOOK_FORK parent_pid=%d child_pid=%d\n",
                    (int)getpid(), (int)p);
    }
    return p;
}
