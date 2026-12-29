// Linux adapter for the upstream OpenSSL command-line entry point.
// The parent owns the SQLite connection. No vault key or host paths cross
// this socket. See src/engine.rs for the other end of the protocol.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <netdb.h>
#include <sys/ioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

extern int ac_openssl_main(int argc, char **argv);
static const int channel = 3;
static FILE *terminal;
static int piped;

enum operation {
    INPUT, OPEN, STAT, RENAME, UNLINK, LIST, PROMPT, LINK, RESOLVE, TCP, UDP, READLINK
};
struct request {
    int32_t op, flags;
    uint32_t len, len2;
};
struct response {
    int32_t error, mode;
    int64_t size, modified, ino;
};
_Static_assert(sizeof(struct request) == 16 && sizeof(struct response) == 32, "IPC layout");
_Static_assert(sizeof(struct stat) == sizeof(struct stat64), "64-bit stat required");

static void receive(void *data, size_t len) {
    unsigned char *p = data;
    while (len) {
        ssize_t n = read(channel, p, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) _exit(125);
        p += n;
        len -= n;
    }
}

static void transmit(const void *data, size_t len) {
    const unsigned char *p = data;
    while (len) {
        ssize_t n = write(channel, p, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) _exit(125);
        p += n;
        len -= n;
    }
}

// A successful open is followed by a single SCM_RIGHTS descriptor. Even a
// file named /proc/self/fd/3 is just a string in the virtual namespace.
static int receive_fd(void) {
    char byte;
    struct iovec iov = { &byte, 1 };
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int))];
    } control;
    struct msghdr msg = {
        .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control.buf, .msg_controllen = sizeof(control.buf)
    };
    if (recvmsg(channel, &msg, MSG_CMSG_CLOEXEC) != 1) _exit(125);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS ||
        cmsg->cmsg_len != CMSG_LEN(sizeof(int))) _exit(125);
    int fd;
    memcpy(&fd, CMSG_DATA(cmsg), sizeof(fd));
    return fd;
}

static int call(enum operation op, int flags, const char *a, const char *b,
                struct response *result) {
    size_t n = strlen(a), m = strlen(b);
    if (n > 4096 || m > 4096) { errno = ENAMETOOLONG; return -1; }
    struct request req = { op, flags, n, m };
    transmit(&req, sizeof(req));
    transmit(a, n);
    transmit(b, m);
    struct response res;
    receive(&res, sizeof(res));
    if (res.error) { errno = res.error; return -1; }
    if (result) *result = res;
    if (op == OPEN || op == INPUT || op == LIST || op == TCP || op == UDP || op == READLINK)
        return receive_fd();
    return 0;
}

// Neither the resolver nor socket creation is available via a raw syscall.
// The host can approve a single OpenSSL invocation and hand over IP sockets.
// AF_UNIX, raw sockets and the host filesystem remain unavailable.
int ac_socket(int domain, int type, int protocol) {
    if (domain != AF_INET && domain != AF_INET6) { errno = EAFNOSUPPORT; return -1; }
    type &= ~(SOCK_CLOEXEC | SOCK_NONBLOCK);
    if (type == SOCK_STREAM && (!protocol || protocol == IPPROTO_TCP))
        return call(TCP, domain, "", "", NULL);
    if (type == SOCK_DGRAM && (!protocol || protocol == IPPROTO_UDP))
        return call(UDP, domain, "", "", NULL);
    errno = EPROTONOSUPPORT;
    return -1;
}

int ac_getaddrinfo(const char *host, const char *service, const struct addrinfo *hints,
                   struct addrinfo **out) {
    struct addrinfo hint = {0};
    if (hints) hint = *hints;
    struct response answer;
    if (call(RESOLVE, hint.ai_family, host ? host : "", service ? service : "", &answer) < 0)
        return EAI_NONAME;
    char addresses[4097];
    if (answer.size < 0 || answer.size > 4096) _exit(125);
    receive(addresses, answer.size);
    addresses[answer.size] = 0;
    hint.ai_flags &= ~AI_ADDRCONFIG;
    hint.ai_flags |= AI_NUMERICHOST | AI_NUMERICSERV;
    if (service && !strcmp(service, "https")) service = "443";
    if (service && !strcmp(service, "http")) service = "80";
    if (!host) return getaddrinfo(NULL, service, &hint, out);

    // Construct libc-owned lists so OpenSSL can use normal freeaddrinfo().
    struct addrinfo **tail = out;
    *out = NULL;
    char *state = NULL;
    int error = EAI_NONAME;
    for (char *ip = strtok_r(addresses, "\n", &state); ip; ip = strtok_r(NULL, "\n", &state)) {
        struct addrinfo *part = NULL;
        error = getaddrinfo(ip, service, &hint, &part);
        if (!error) {
            *tail = part;
            while (*tail) tail = &(*tail)->ai_next;
        }
    }
    return *out ? 0 : error;
}

int ac_open(const char *name, int flags, ...) {
    return call(OPEN, flags, name, "", NULL);
}

FILE *ac_fopen(const char *name, const char *mode) {
    int flags;
    switch (*mode) {
        case 'r': flags = O_RDONLY; break;
        case 'w': flags = O_WRONLY | O_CREAT | O_TRUNC; break;
        case 'a': flags = O_WRONLY | O_CREAT | O_APPEND; break;
        default: errno = EINVAL; return NULL;
    }
    if (strchr(mode, '+')) flags = (flags & ~O_ACCMODE) | O_RDWR;
    if (strchr(mode, 'x')) flags |= O_EXCL;
    int tty = !strcmp(name, "/dev/tty");
    int fd = tty ? dup(*mode == 'r' ? 0 : 2) : ac_open(name, flags);
    if (fd < 0) return NULL;
    FILE *file = fdopen(fd, mode);
    if (!file) close(fd);
    if (tty && *mode == 'r') terminal = file;
    return file;
}

int ac_fclose(FILE *file) {
    if (terminal == file) terminal = NULL;
    return fclose(file);
}

char *ac_fgets(char *buf, int len, FILE *file) {
    if (file != terminal && (file != stdin || piped)) return fgets(buf, len, file);
    fflush(NULL);
    struct response res;
    if (len < 2) return NULL;
    int capacity = len > 8192 ? 8190 : len - 2;
    if (call(PROMPT, (capacity << 1) | (file == terminal), "", "", &res) < 0) return NULL;
    if (res.size < 0 || res.size > 8192) _exit(125);
    if (res.size > len - 2) _exit(125);
    receive(buf, res.size);
    buf[res.size] = '\n';
    buf[res.size + 1] = 0;
    return buf;
}

static int virtual_stat(const char *path, struct stat *st, int flags) {
    struct response res;
    if (call(STAT, flags, path, "", &res) < 0) return -1;
    memset(st, 0, sizeof(*st));
    st->st_mode = res.mode;
    st->st_size = res.size;
    st->st_mtime = st->st_ctime = st->st_atime = res.modified;
    st->st_ino = res.ino;
    st->st_nlink = 1;
    return 0;
}
int ac_stat(const char *path, struct stat *st) { return virtual_stat(path, st, 0); }
int ac_lstat(const char *path, struct stat *st) { return virtual_stat(path, st, AT_SYMLINK_NOFOLLOW); }

int ac_access(const char *path, int mode) {
    return call(STAT, mode, path, "", NULL);
}
int ac_chmod(const char *path, mode_t mode) {
    (void)mode; // The vault has a single owner, all files are private.
    return ac_access(path, F_OK);
}
int ac_rename(const char *old, const char *new_path) {
    return call(RENAME, 0, old, new_path, NULL);
}
int ac_unlink(const char *name) {
    return call(UNLINK, 0, name, "", NULL);
}
int ac_symlink(const char *target, const char *name) {
    // Only sibling references inside the virtual tree are permitted.
    return call(LINK, 0, target, name, NULL);
}
ssize_t ac_readlink(const char *path, char *buf, size_t len) {
    int fd = call(READLINK, 0, path, "", NULL);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, len);
    close(fd);
    return n;
}

struct virtual_dir { FILE *list; struct dirent entry; };
DIR *ac_opendir(const char *path) {
    int fd = call(LIST, 0, path, "", NULL);
    if (fd < 0) return NULL;
    struct virtual_dir *dir = calloc(1, sizeof(*dir));
    if (!dir || !(dir->list = fdopen(fd, "r"))) {
        close(fd);
        free(dir);
        return NULL;
    }
    return (DIR *)dir;
}
struct dirent *ac_readdir(DIR *handle) {
    struct virtual_dir *dir = (struct virtual_dir *)handle;
    char line[sizeof(dir->entry.d_name) + 1];
    if (!fgets(line, sizeof(line), dir->list)) return NULL;
    size_t n = strcspn(line, "\n");
    if (n >= sizeof(dir->entry.d_name)) { errno = EOVERFLOW; return NULL; }
    memcpy(dir->entry.d_name, line, n);
    dir->entry.d_name[n] = 0;
    dir->entry.d_ino++;
    return &dir->entry;
}
int ac_closedir(DIR *handle) {
    struct virtual_dir *dir = (struct virtual_dir *)handle;
    int ret = fclose(dir->list);
    free(dir);
    return ret;
}

#if defined(__x86_64__)
#define ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define ARCH AUDIT_ARCH_AARCH64
#endif
#define ALLOW(name) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##name, 0, 1), \
                    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

// Fail closed if a future provider tries to bypass the libc adapters. A fresh
// worker is single-threaded. No open/openat, socket, exec, clone or ptrace.
static int isolate(void) {
    struct sock_filter rules[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        ALLOW(read), ALLOW(write), ALLOW(readv), ALLOW(writev), ALLOW(close),
        ALLOW(lseek), ALLOW(fstat), ALLOW(dup), ALLOW(dup3), ALLOW(fcntl),
        ALLOW(connect), ALLOW(bind), ALLOW(listen), ALLOW(accept), ALLOW(accept4),
        ALLOW(getsockopt), ALLOW(setsockopt), ALLOW(getsockname), ALLOW(getpeername),
        ALLOW(shutdown), ALLOW(sendto), ALLOW(recvfrom), ALLOW(sendmmsg), ALLOW(recvmmsg),
        ALLOW(pselect6), ALLOW(ppoll),
#ifdef SYS_select
        ALLOW(select),
#endif
#ifdef SYS_poll
        ALLOW(poll),
#endif
        ALLOW(recvmsg), ALLOW(mmap), ALLOW(munmap), ALLOW(mprotect), ALLOW(brk),
        ALLOW(mremap), ALLOW(madvise), ALLOW(mlock), ALLOW(munlock),
        ALLOW(futex), ALLOW(getpid), ALLOW(gettid), ALLOW(getrandom),
        ALLOW(gettimeofday), ALLOW(clock_gettime), ALLOW(clock_nanosleep),
        ALLOW(times), ALLOW(uname), ALLOW(getrusage), ALLOW(sched_getaffinity),
        ALLOW(rt_sigaction), ALLOW(rt_sigreturn), ALLOW(rt_sigprocmask),
        ALLOW(sigaltstack), ALLOW(setitimer), ALLOW(exit_group), ALLOW(exit),
#ifdef SYS_alarm
        ALLOW(alarm),
#endif
        // OpenSSL uses these two ioctl requests on the brokered sockets.
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_ioctl, 0, 5),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, FIONBIO, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, FIONREAD, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        // glibc implements fstat(fd) as newfstatat(fd, "", ..., AT_EMPTY_PATH).
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_newfstatat, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[3])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AT_EMPTY_PATH, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)
    };
    struct sock_fprog prog = { .len = sizeof(rules) / sizeof(*rules), .filter = rules };
    struct rlimit size = { 16 * 1024 * 1024, 16 * 1024 * 1024 };
    struct rlimit memory = { 768 * 1024 * 1024, 768 * 1024 * 1024 };
    return setrlimit(RLIMIT_FSIZE, &size) || setrlimit(RLIMIT_AS, &memory) ||
        prctl(PR_SET_DUMPABLE, 0) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

int ac_worker(void) {
    if (dup2(0, channel) < 0 || close_range(4, ~0u, 0) != 0 ||
        prctl(PR_SET_PDEATHSIG, SIGKILL) || isolate()) return 126;
    struct response init;
    int input = call(INPUT, 0, "", "", &init);
    if (input < 0 || dup3(input, 0, 0) < 0) return 125;
    close(input);
    piped = init.mode;
    if (init.size <= 0 || init.size > 65536) return 125;
    char args[65536], *argv[1026] = {"openssl"};
    receive(args, init.size);
    if (args[init.size - 1]) return 125;
    int argc = 1;
    for (size_t off = 0; off < (size_t)init.size; off += strlen(args + off) + 1) {
        if (argc > 1024) return 125;
        argv[argc++] = args + off;
    }
    int result = ac_openssl_main(argc, argv);
    explicit_bzero(args, sizeof(args));
    if (fflush(NULL) != 0 && !result) return 125;
    return result;
}

// The supported LP64 targets use the same ABI for both spellings.
extern __typeof__(ac_open) ac_open64 __attribute__((alias("ac_open")));
extern __typeof__(ac_fopen) ac_fopen64 __attribute__((alias("ac_fopen")));
extern __typeof__(ac_stat) ac_stat64 __attribute__((alias("ac_stat")));
extern __typeof__(ac_lstat) ac_lstat64 __attribute__((alias("ac_lstat")));
