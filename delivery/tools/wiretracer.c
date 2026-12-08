/*
 * wiretracer.c - evidence tracer for lab-04.elf (two simulated conveyor belts).
 *
 * Ptrace-based, self-contained (no strace dependency). For every traced process
 * (the lab-04 parent = station 1, and its forked child = station 2) it records:
 *   - process/fork lifecycle and exit/wait status,
 *   - pipe(2) fd pairs,
 *   - every 4-byte read/write word on the wire pipes (both endpoints),
 *   - every call to emit() at 0x401610 by breakpoint, decoding the
 *     struct observation { station, phase, local_id, run_epoch, action, sample }.
 *
 * Usage: wiretracer <logfile> -- <program> [args...]
 *
 * The log is a line-oriented evidence file. Every line is flushed immediately.
 * Build: gcc -O2 -Wall -Wextra -o wiretracer wiretracer.c
 */
#define _GNU_SOURCE
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/types.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <signal.h>

#define BP_ADDR       0x401610UL  /* emit() entry in the ET_EXEC lab-04.elf */
#define BP_FILE_OFF   0x1610UL    /* file offset of that byte (vaddr-0x400000) */
#define MAX_TRACEES   64
#define OPT_FLAGS     (PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK | PTRACE_O_TRACEEXEC)

struct tracee {
    pid_t  pid;
    int    used;
    int    opts_set;
    int    bp_done;        /* install attempt made */
    int    bp_armed;      /* 0xcc currently sits at BP_ADDR */
    unsigned char bp_orig; /* pristine first byte of emit */
    int    stepping;      /* single-step over the restored bp byte */
    int    in_syscall;     /* 0 = entry stop expected, 1 = exit stop */
    long   nr;
    /* read() pending */
    int    read_pending;
    unsigned long read_buf;
    long   read_fd;
    long   read_count;
    /* pipe() pending */
    int    pipe_pending;
    unsigned long pipe_arr;
    long   pipe_nr;
    /* wait4() pending */
    int    wait_pending;
    unsigned long wait_stat;
    long   wait_pid;
};

static FILE *g_log;
static long  g_seq;
static struct timespec g_t0;
static unsigned char g_pristine_bp = 0x66; /* fallback: emit's first byte */

static double now_mono(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)(ts.tv_sec - g_t0.tv_sec) +
           (double)(ts.tv_nsec - g_t0.tv_nsec) / 1e9;
}

static void ev(const char *kind, pid_t pid, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(g_log, "EV %ld %.6f %d %s ", g_seq++, now_mono(), (int)pid, kind);
    vfprintf(g_log, fmt, ap);
    fputc('\n', g_log);
    va_end(ap);
    fflush(g_log);
}

static void resume_syscall(pid_t pid)
{
    /* PTRACE_SYSCALL (not CONT) is what makes the kernel report the next
     * syscall entry/exit stop; that is the whole wire trace. */
    if (ptrace(PTRACE_SYSCALL, pid, 0, 0) < 0)
        ev("RESUMEERR", pid, "PTRACE_SYSCALL errno=%d", errno);
}

static struct tracee *state_for(pid_t pid, int create)
{
    static struct tracee states[MAX_TRACEES];
    struct tracee *free_slot = NULL;
    for (int i = 0; i < MAX_TRACEES; i++) {
        if (states[i].used && states[i].pid == pid)
            return &states[i];
        if (!states[i].used && !free_slot)
            free_slot = &states[i];
    }
    if (create && free_slot) {
        memset(free_slot, 0, sizeof(*free_slot));
        free_slot->used = 1;
        free_slot->pid = pid;
        free_slot->bp_orig = g_pristine_bp;
        return free_slot;
    }
    return NULL;
}

static int peek_bytes(pid_t pid, unsigned long addr, unsigned char *out, int n)
{
    for (int off = 0; off < n; off += 8) {
        errno = 0;
        long w = ptrace(PTRACE_PEEKDATA, pid, (void *)(addr + (unsigned long)off), 0);
        if (w == -1 && errno != 0)
            return -1;
        int chunk = n - off;
        if (chunk > 8)
            chunk = 8;
        memcpy(out + off, &w, (size_t)chunk);
    }
    return 0;
}

static void to_hex(const unsigned char *b, int n, char *out, int outsz)
{
    static const char hx[] = "0123456789abcdef";
    int p = 0;
    for (int i = 0; i < n && p + 3 < outsz; i++) {
        out[p++] = hx[b[i] >> 4];
        out[p++] = hx[b[i] & 0xf];
    }
    out[p] = 0;
}

static void install_bp(struct tracee *t)
{
    errno = 0;
    long w = ptrace(PTRACE_PEEKDATA, t->pid, (void *)BP_ADDR, 0);
    if (w == -1 && errno != 0) {
        ev("BPERR", t->pid, "op=install ptrace_peek errno=%d", errno);
        return;
    }
    unsigned char b0 = (unsigned char)(w & 0xffL);
    if (b0 == 0xCC) {
        /* Fork copied the patched text page from the parent. */
        t->bp_orig = g_pristine_bp;
        t->bp_armed = 1;
        ev("BP", t->pid, "op=inherited addr=0x%lx orig=0x%02x",
           (unsigned long)BP_ADDR, (unsigned)t->bp_orig);
        return;
    }
    t->bp_orig = b0;
    long patched = (w & ~0xffL) | 0xCCL;
    if (ptrace(PTRACE_POKEDATA, t->pid, (void *)BP_ADDR, (void *)patched) < 0) {
        ev("BPERR", t->pid, "op=poke errno=%d", errno);
        return;
    }
    t->bp_armed = 1;
    ev("BP", t->pid, "op=install addr=0x%lx orig=0x%02x",
       (unsigned long)BP_ADDR, (unsigned)b0);
}

static void rearm_bp(struct tracee *t, struct user_regs_struct *regs)
{
    errno = 0;
    long w = ptrace(PTRACE_PEEKDATA, t->pid, (void *)BP_ADDR, 0);
    if (w == -1 && errno != 0) {
        ev("BPERR", t->pid, "op=rearm peek errno=%d", errno);
    } else {
        long patched = (w & ~0xffL) | 0xCCL;
        if (ptrace(PTRACE_POKEDATA, t->pid, (void *)BP_ADDR, (void *)patched) < 0)
            ev("BPERR", t->pid, "op=rearm poke errno=%d", errno);
        t->bp_armed = 1;
    }
    regs->eflags &= ~(unsigned long)0x100; /* clear TF */
    if (ptrace(PTRACE_SETREGS, t->pid, 0, regs) < 0)
        ev("BPERR", t->pid, "op=setregs errno=%d", errno);
    t->stepping = 0;
}

/* Breakpoint hit at emit entry: regs hold the six uint32 arguments. */
static void on_emit_hit(struct tracee *t, struct user_regs_struct *regs)
{
    ev("EMIT", t->pid,
       "station=%llu phase=%llu id=%llu epoch=%llu action=%llu sample=%llu",
       (unsigned long long)(regs->rdi & 0xffffffffULL),
       (unsigned long long)(regs->rsi & 0xffffffffULL),
       (unsigned long long)(regs->rdx & 0xffffffffULL),
       (unsigned long long)(regs->rcx & 0xffffffffULL),
       (unsigned long long)(regs->r8  & 0xffffffffULL),
       (unsigned long long)(regs->r9  & 0xffffffffULL));

    /* Restore the original first byte, rewind rip, single-step it, re-arm. */
    errno = 0;
    long w = ptrace(PTRACE_PEEKDATA, t->pid, (void *)BP_ADDR, 0);
    if (w != -1 || errno == 0) {
        long restored = (w & ~0xffL) | (long)t->bp_orig;
        if (ptrace(PTRACE_POKEDATA, t->pid, (void *)BP_ADDR, (void *)restored) < 0)
            ev("BPERR", t->pid, "op=restore poke errno=%d", errno);
    }
    regs->rip = BP_ADDR;
    regs->eflags |= 0x100UL; /* TF: one-instruction single step */
    if (ptrace(PTRACE_SETREGS, t->pid, 0, regs) < 0)
        ev("BPERR", t->pid, "op=hit setregs errno=%d", errno);
    t->bp_armed = 0;
    t->stepping = 1;
    if (ptrace(PTRACE_CONT, t->pid, 0, 0) < 0)
        ev("BPERR", t->pid, "op=step cont errno=%d", errno);
}

static void handle_syscall_stop(struct tracee *t, struct user_regs_struct *r)
{
    if (!t->in_syscall) {
        /* ---- syscall entry ---- */
        t->in_syscall = 1;
        t->nr = (long)r->orig_rax;
        switch (t->nr) {
        case 0: /* read */
            t->read_pending = 1;
            t->read_buf = r->rsi;
            t->read_fd = (long)r->rdi;
            t->read_count = (long)r->rdx;
            ev("READ_IN", t->pid, "fd=%lld buf=0x%llx len=%lld",
               t->read_fd, (unsigned long long)r->rsi, t->read_count);
            break;
        case 1: { /* write: buffer is already populated at entry */
            unsigned char buf[32];
            int n = (r->rdx > 16) ? 16 : (int)r->rdx;
            char hex[65];
            if (n > 0 && peek_bytes(t->pid, r->rsi, buf, n) == 0) {
                to_hex(buf, n, hex, sizeof(hex));
                if (r->rdx == 4) {
                    uint32_t word = 0;
                    memcpy(&word, buf, 4);
                    ev("WRITE", t->pid, "fd=%lld len=%lld word=%u hex=%s",
                       (long)r->rdi, (long)r->rdx, word, hex);
                } else {
                    ev("WRITE", t->pid, "fd=%lld len=%lld hex=%s",
                       (long)r->rdi, (long)r->rdx, hex);
                }
            } else {
                ev("WRITE", t->pid, "fd=%lld len=%lld hex=?",
                   (long)r->rdi, (long)r->rdx);
            }
            break;
        }
        case 22:  /* pipe */
        case 293: /* pipe2 */
            t->pipe_pending = 1;
            t->pipe_arr = r->rdi;
            t->pipe_nr = t->nr;
            break;
        case 60:  /* exit */
            ev("EXIT", t->pid, "code=%lld", (long)r->rdi);
            break;
        case 231: /* exit_group */
            ev("EXIT_GROUP", t->pid, "code=%lld", (long)r->rdi);
            break;
        case 61: /* wait4 */
            t->wait_pending = 1;
            t->wait_pid = (long)r->rdi;
            t->wait_stat = r->rsi;
            ev("WAIT_IN", t->pid, "waited=%lld options=%lld",
               (long)r->rdi, (long)r->rdx);
            break;
        default:
            break;
        }
        resume_syscall(t->pid);
    } else {
        /* ---- syscall exit ---- */
        t->in_syscall = 0;
        long ret = (long)r->rax;
        if (t->read_pending) {
            t->read_pending = 0;
            if (ret >= 0 && ret <= 16) {
                unsigned char buf[16];
                char hex[33];
                if (peek_bytes(t->pid, t->read_buf, buf, (int)ret) == 0) {
                    to_hex(buf, (int)ret, hex, sizeof(hex));
                    if (ret == 4) {
                        uint32_t word = 0;
                        memcpy(&word, buf, 4);
                        ev("READ_OUT", t->pid, "fd=%lld ret=%ld word=%u hex=%s",
                           t->read_fd, ret, word, hex);
                    } else {
                        ev("READ_OUT", t->pid, "fd=%lld ret=%ld hex=%s",
                           t->read_fd, ret, hex);
                    }
                } else {
                    ev("READ_OUT", t->pid, "fd=%lld ret=%ld hex=?",
                       t->read_fd, ret);
                }
            } else {
                ev("READ_OUT", t->pid, "fd=%lld ret=%ld", t->read_fd, ret);
            }
        } else if (t->pipe_pending) {
            t->pipe_pending = 0;
            unsigned int fds[2] = {0, 0};
            if (peek_bytes(t->pid, t->pipe_arr, (unsigned char *)fds, 8) == 0)
                ev("PIPE", t->pid, "nr=%ld rfd=%u wfd=%u ret=%ld",
                   t->pipe_nr, fds[0], fds[1], ret);
            else
                ev("PIPE", t->pid, "nr=%ld ret=%ld", t->pipe_nr, ret);
        } else if (t->wait_pending) {
            t->wait_pending = 0;
            if (t->wait_stat) {
                unsigned int st = 0;
                if (peek_bytes(t->pid, t->wait_stat, (unsigned char *)&st, 4) == 0)
                    ev("WAIT_OUT", t->pid, "waited=%ld status=0x%08x",
                       t->wait_pid, st);
                else
                    ev("WAIT_OUT", t->pid, "waited=%ld ret=%ld",
                       t->wait_pid, ret);
            } else {
                ev("WAIT_OUT", t->pid, "waited=%ld ret=%ld",
                   t->wait_pid, ret);
            }
        }
        resume_syscall(t->pid);
    }
}

int main(int argc, char **argv)
{
    if (argc < 4 || strcmp(argv[2], "--") != 0) {
        fprintf(stderr, "usage: %s <logfile> -- <program> [args...]\n", argv[0]);
        return 2;
    }
    const char *logpath = argv[1];
    char **targv = &argv[3];
    const char *target = targv[0];

    int tfd = open(target, O_RDONLY);
    if (tfd >= 0) {
        unsigned char b = 0;
        if (pread(tfd, &b, 1, (off_t)BP_FILE_OFF) == 1)
            g_pristine_bp = b;
        close(tfd);
    }

    g_log = fopen(logpath, "w");
    if (!g_log) {
        fprintf(stderr, "wiretracer: cannot open %s: %s\n", logpath, strerror(errno));
        return 2;
    }
    if (fcntl(fileno(g_log), F_SETFD, FD_CLOEXEC) < 0) { /* not inherited by target */ }
    clock_gettime(CLOCK_MONOTONIC, &g_t0);

    fprintf(g_log, "# wiretracer evidence v1 (ptrace wire+emit capture)\n");
    fprintf(g_log, "# target: %s\n", target);
    fprintf(g_log, "# argv:");
    for (char **a = targv; *a; a++)
        fprintf(g_log, " %s", *a);
    fputc('\n', g_log);
    fprintf(g_log, "# bp_addr: 0x%lx bp_pristine_byte: 0x%02x\n",
            (unsigned long)BP_ADDR, (unsigned)g_pristine_bp);
    fprintf(g_log, "# tracer_pid: %d\n", (int)getpid());
    fflush(g_log);

    pid_t root = fork();
    if (root < 0) {
        fprintf(stderr, "wiretracer: fork failed: %s\n", strerror(errno));
        fclose(g_log);
        return 2;
    }
    if (root == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        execv(target, targv);
        fprintf(stderr, "wiretracer: execv %s failed: %s\n", target, strerror(errno));
        _exit(127);
    }

    ev("TRACER_START", root, "target=%s", target);

    for (;;) {
        int status = 0;
        pid_t w = waitpid(-1, &status, __WALL);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            ev("WAITERR", 0, "waitpid errno=%d (%s)", errno, strerror(errno));
            break;
        }
        struct tracee *t = state_for(w, 1);

        if (WIFEXITED(status)) {
            ev("PROC_EXIT", w, "code=%d", WEXITSTATUS(status));
            if (w == root) {
                /* Drain any already-queued exit events of the forked belt. */
                for (;;) {
                    int st2 = 0;
                    pid_t w2 = waitpid(-1, &st2, WNOHANG | __WALL);
                    if (w2 <= 0)
                        break;
                    if (WIFEXITED(st2))
                        ev("PROC_EXIT", w2, "code=%d (drained)", WEXITSTATUS(st2));
                    else if (WIFSIGNALED(st2))
                        ev("PROC_SIGNAL", w2, "sig=%d (drained)", WTERMSIG(st2));
                }
                break;
            }
            continue;
        }
        if (WIFSIGNALED(status)) {
            ev("PROC_SIGNAL", w, "sig=%d", WTERMSIG(status));
            continue;
        }
        if (!WIFSTOPPED(status))
            continue;

        int sig = WSTOPSIG(status);
        unsigned pevent = (unsigned)((unsigned)status >> 16) & 0xffffu;

        struct user_regs_struct regs;
        int have_regs = (ptrace(PTRACE_GETREGS, w, 0, &regs) == 0);

        if (pevent == PTRACE_EVENT_FORK) {
            unsigned long child = 0;
            ptrace(PTRACE_GETEVENTMSG, w, 0, &child);
            ev("FORK", w, "child=%lu", child);
            state_for((pid_t)child, 1);
            /* The parent event stop is resumed here; the child reports its
             * own initial stop and is configured there. */
            resume_syscall(w);
            continue;
        }
        if (pevent == PTRACE_EVENT_EXEC) {
            ev("EXEC_EVENT", w, "");
            resume_syscall(w);
            continue;
        }
        if (pevent != 0) {
            ev("PTRACE_EVENT", w, "event=%u", pevent);
            resume_syscall(w);
            continue;
        }

        /* Breakpoint hit at emit entry. */
        if (have_regs && sig == SIGTRAP && regs.rip == BP_ADDR + 1 && t->bp_armed) {
            on_emit_hit(t, &regs);
            continue;
        }
        /* Completion of the single step over the restored bp byte. */
        if (t->stepping && sig == SIGTRAP) {
            rearm_bp(t, &regs);
            resume_syscall(w);
            continue;
        }
        /* Syscall entry/exit (TRACESYSGOOD gives SIGTRAP|0x80). */
        if (sig == (SIGTRAP | 0x80)) {
            if (!have_regs) {
                ev("REGERR", w, "GETREGS failed errno=%d", errno);
                resume_syscall(w);
                continue;
            }
            handle_syscall_stop(t, &regs);
            continue;
        }

        /* Any other stop (initial SIGTRAP/SIGSTOP, etc.): configure and arm. */
        if (!t->opts_set) {
            if (ptrace(PTRACE_SETOPTIONS, w, 0, (void *)OPT_FLAGS) == 0)
                t->opts_set = 1;
            else
                ev("OPTERR", w, "SETOPTIONS errno=%d", errno);
        }
        if (!t->bp_done) {
            install_bp(t);
            t->bp_done = 1;
        }
        resume_syscall(w);
    }

    ev("TRACER_DONE", 0, "events=%ld root_pid=%d", g_seq, (int)root);
    fclose(g_log);
    return 0;
}
