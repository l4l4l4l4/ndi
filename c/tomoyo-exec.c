#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * Usage:
 *   ndi-tomoyo-exec <fd-or-path> <domain> -- <cmd> [args...]
 *
 * Writes <domain> to TOMOYO self_domain (passed either as an already-open
 * numeric FD when inside bwrap, or as /sys/kernel/security/tomoyo/self_domain),
 * verifies the transition succeeded (fail-closed), closes the FD, and execs.
 */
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

int main(int argc, char **argv)
{
    if (argc < 5 || strcmp(argv[3], "--") != 0 || !argv[2][0] || !argv[4][0]) {
        fputs("ndi-tomoyo-exec: usage: ndi-tomoyo-exec <fd|path> <domain> -- <cmd> [args...]\n", stderr);
        return 1;
    }
    int fd = open_self_domain(argv[1]);
    if (fd < 0) {
        perror("ndi-tomoyo-exec: open self_domain");
        return 1;
    }
    const char *domain = argv[2];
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
    execvp(argv[4], &argv[4]);
    perror("ndi-tomoyo-exec: execvp");
    return 127;
}
