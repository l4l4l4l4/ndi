#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

/*
 * Usage:
 *   ndi-tomoyo-exec [--wait] <fd-or-path> <domain> -- <cmd> [args...]
 *
 * Writes <domain> to TOMOYO self_domain (passed either as an already-open
 * numeric FD when inside bwrap, or as /sys/kernel/security/tomoyo/self_domain),
 * verifies the transition succeeded (fail-closed), closes the FD, and execs.
 *
 * With --wait, sets PR_SET_CHILD_SUBREAPER, forks <cmd>, and waits until all
 * descendant processes exit (ECHILD). This keeps bwrap --unshare-pid alive for
 * launchers that daemonize/background the real app and exit (e.g. Ghidra).
 */
static volatile sig_atomic_t g_child_pid = -1;

static void forward_signal(int sig)
{
    int saved = errno;
    if (getpid() == 2) {
        /* Inside bwrap --unshare-pid, PID 2 is the sandbox root: signal all
         * remaining processes in the PID namespace (except PID 1 and self). */
        kill(-1, sig);
    } else if (g_child_pid > 0) {
        kill((pid_t)g_child_pid, sig);
    }
    errno = saved;
}

static int open_self_domain(const char *arg)
{
    if (arg[0] == '/')
        return open(arg, O_RDWR | O_CLOEXEC);
    char *end = NULL;
    errno = 0;
    long fd = strtol(arg, &end, 10);
    if (errno || !end || *end || fd < 3 || fd > INT_MAX) {
        errno = EINVAL;
        return -1;
    }
    return (int)fd;
}

static int run_subreaper(char **cmd)
{
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) < 0)
        perror("ndi-tomoyo-exec: prctl(PR_SET_CHILD_SUBREAPER)");

    sigset_t mask, oldmask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGHUP);
    sigaddset(&mask, SIGQUIT);
    sigprocmask(SIG_BLOCK, &mask, &oldmask);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = forward_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    sigaction(SIGQUIT, &sa, NULL);

    pid_t pid = fork();
    if (pid < 0) {
        perror("ndi-tomoyo-exec: fork");
        return 1;
    }
    if (pid == 0) {
        signal(SIGTERM, SIG_DFL);
        signal(SIGINT, SIG_DFL);
        signal(SIGHUP, SIG_DFL);
        signal(SIGQUIT, SIG_DFL);
        sigprocmask(SIG_SETMASK, &oldmask, NULL);
        execvp(cmd[0], cmd);
        perror("ndi-tomoyo-exec: execvp");
        _exit(127);
    }

    g_child_pid = pid;
    sigprocmask(SIG_SETMASK, &oldmask, NULL);

    int child_exit = 0;
    int saw_child = 0;
    for (;;) {
        int status = 0;
        pid_t r = waitpid(-1, &status, 0);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            if (errno == ECHILD)
                break;
            perror("ndi-tomoyo-exec: waitpid");
            return 1;
        }
        if (r == pid) {
            saw_child = 1;
            if (WIFEXITED(status))
                child_exit = WEXITSTATUS(status);
            else if (WIFSIGNALED(status))
                child_exit = 128 + WTERMSIG(status);
        }
    }
    return saw_child ? child_exit : 0;
}

int main(int argc, char **argv)
{
    int wait_children = 0;
    int argi = 1;
    if (argi < argc && strcmp(argv[argi], "--wait") == 0) {
        wait_children = 1;
        argi++;
    }
    if (argc - argi < 4 || strcmp(argv[argi + 2], "--") != 0 ||
        !argv[argi + 1][0] || !argv[argi + 3][0]) {
        fputs("ndi-tomoyo-exec: usage: ndi-tomoyo-exec [--wait] <fd|path> <domain> -- <cmd> [args...]\n", stderr);
        return 1;
    }
    int fd = open_self_domain(argv[argi]);
    if (fd < 0) {
        perror("ndi-tomoyo-exec: open self_domain");
        return 1;
    }
    const char *domain = argv[argi + 1];
    size_t len = strlen(domain);
    if (len >= 4096) {
        fputs("ndi-tomoyo-exec: domain too long\n", stderr);
        return 1;
    }
    ssize_t w;
    do {
        w = write(fd, domain, len);
    } while (w < 0 && errno == EINTR);
    if (w != (ssize_t)len) {
        fprintf(stderr, "ndi-tomoyo-exec: transition to '%s' failed: %s\n",
                domain, w < 0 ? strerror(errno) : "short write");
        return 1;
    }

    char actual[4096];
    size_t used = 0;
    while (used < sizeof(actual)) {
        ssize_t n = read(fd, actual + used, sizeof(actual) - used);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            perror("ndi-tomoyo-exec: read self_domain");
            return 1;
        }
        if (n == 0)
            break;
        used += (size_t)n;
    }
    if (used != len || memcmp(actual, domain, len) != 0) {
        fprintf(stderr, "ndi-tomoyo-exec: domain mismatch (expected '%s', got '%.*s')\n",
                domain, (int)used, actual);
        return 1;
    }
    close(fd);
    char **cmd = &argv[argi + 3];
    if (wait_children)
        return run_subreaper(cmd);
    execvp(cmd[0], cmd);
    perror("ndi-tomoyo-exec: execvp");
    return 127;
}
