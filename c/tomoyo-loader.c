#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#ifndef TOMOYO_POLICY_DIR
#error "TOMOYO_POLICY_DIR must be defined"
#endif

#ifndef SECURITYFS_MAGIC
#define SECURITYFS_MAGIC 0x73636673
#endif

#define TOMOYO_DIR "/sys/kernel/security/tomoyo"

static void fail(const char *what)
{
    int saved = errno;
    dprintf(STDERR_FILENO, "ndi-tomoyo-loader: %s: %s\n", what, strerror(saved));
    _exit(1);
}

static void ensure_fs(const char *target, const char *type, unsigned long magic)
{
    struct statfs fs;
    if (mkdir(target, 0755) < 0 && errno != EEXIST)
        fail(target);
    if (statfs(target, &fs) == 0 && (unsigned long)fs.f_type == magic)
        return;
    if (mount(type, target, type, MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0)
        fail(target);
}

static void load_file(int dirfd, const char *name)
{
    char dst[128], buf[4096];
    int in, out;
    ssize_t n;

    snprintf(dst, sizeof(dst), TOMOYO_DIR "/%s", name);
    in = openat(dirfd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (in < 0)
        fail(name);
    out = open(dst, O_WRONLY | O_CLOEXEC);
    if (out < 0)
        fail(dst);
    while ((n = read(in, buf, sizeof(buf))) != 0) {
        if (n < 0) {
            if (errno == EINTR)
                continue;
            fail(name);
        }
        const char *p = buf;
        size_t rem = (size_t)n;
        while (rem) {
            ssize_t w = write(out, p, rem);
            if (w < 0 && errno == EINTR)
                continue;
            if (w <= 0)
                fail(dst);
            p += w;
            rem -= (size_t)w;
        }
    }
    close(out);
    close(in);
}

int main(void)
{
    static const char *const files[] = {
        "profile", "exception_policy", "domain_policy", "manager"
    };
    ensure_fs("/sys", "sysfs", SYSFS_MAGIC);
    ensure_fs("/sys/kernel/security", "securityfs", SECURITYFS_MAGIC);
    int dirfd = open(TOMOYO_POLICY_DIR, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dirfd < 0)
        fail(TOMOYO_POLICY_DIR);
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++)
        load_file(dirfd, files[i]);
    close(dirfd);
    return 0;
}
