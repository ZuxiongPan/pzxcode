#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <limits.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "dconf.h"
#include "dcomp_info.h"

#define PAD_MAX          4000
#define INTERVAL_MS_MIN  10
#define IO_TIMEOUT_SEC   3

struct options {
    int count;              // -n, packets to send
    int pad_size;           // -s, random payload bytes per packet
    int interval_ms;        // -i, gap between two packets, 0 means as fast
    const char *target;     // -t
    const char *data;       // -d
};

static int seed;

static void usage(const char *me)
{
    fprintf(stderr,
        "usage: %s [-c <command>] [-t <target>]\n"
        "          [-n <count> [-s <bytes>] [-i <ms>]\n"
        "  -c <command>  command handed to the target -t\n"
        "  -t <target>   component the request is routed to (default \"%s\")\n"
        "  -n <count>    packets sent over one connection (default 1)\n"
        "  -s <bytes>    random payload carried by every packet (0..%d)\n"
        "  -i <ms>       gap between two packets of a -n run, at least %d ms\n",
        me, SOCK_PROTO_DEBUG_TARGET, PAD_MAX, INTERVAL_MS_MIN);
}

static bool parse_int(const char *text, int *out)
{
    char *end = NULL;
    long val = 0;

    errno = 0;
    val = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || val < INT_MIN || val > INT_MAX)
    {
        return false;
    }

    *out = (int)val;

    return true;
}

static int uds_connect(const char *path)
{
    struct sockaddr_un addr;
    struct timeval tv;
    socklen_t addrlen;
    size_t path_len = strlen(path);
    int fd;

    if (path_len >= sizeof(addr.sun_path))
    {
        printf("socket path too long: %zu >= %zu\n",
            path_len, sizeof(addr.sun_path));
        return Fail;
    }

    fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0)
    {
        perror("socket(AF_UNIX, SOCK_SEQPACKET)");
        return Fail;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, path_len + 1);
    addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + path_len + 1);

    if (connect(fd, (struct sockaddr *)&addr, addrlen) < 0)
    {
        printf("connect(%s): %s\n", path, strerror(errno));
        printf("  check: is armd running? is UDS_PATH correct? "
                        "do you have write permission on the socket?\n");
        close(fd);
        return Fail;
    }

    /* The daemon may legitimately produce no reply at all; never wait forever.
     * In batch mode a single timeout must not abort the run, recv_record()
     * reports it and the loop moves on. */
    tv.tv_sec = IO_TIMEOUT_SEC;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    return fd;
}

static int recv_record(int fd, char *buf, size_t cap)
{
    for (;;)
    {
        /* MSG_TRUNC returns the real record length even if it does not fit. */
        ssize_t n = recv(fd, buf, cap, MSG_TRUNC);

        if (n < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK)
            {
                return 0;
            }
            return -1;
        }
        if (n == 0)
        {
            return -1;
        }
        if ((size_t)n > cap)
        {
            return -1;
        }

        return (int)n;
    }
}

int send_once(int fd, const char *target, const char *data)
{
    int ret = Success;
    char buf[LINUX_PAGE_SIZE] = { 0 };

    snprintf(buf, sizeof(buf), "{\"target\":\"%s\",\"data\":\"%s\"}", target, data);
    ret = send(fd, buf, strlen(buf) + 1, MSG_NOSIGNAL);
    if (ret < 0)
    {
        printf("send(%s): %s\n", buf, strerror(errno));
        return Fail;
    }
    memset(buf, 0, sizeof(buf));
    ret = recv_record(fd, buf, sizeof(buf));
    if (ret < 0)
    {
        printf("recv failed: %s\n", strerror(errno));
    }
    else
    {
        printf("got reply: %s\n", buf);
    }

    return ret;
}

static inline void generate_random_bytes(char *buf, int buflen)
{
    const char *altchrs = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-*/=~!@#$%^&()_[]{}|;:,.<>?";
    const int altlen = (int)strlen(altchrs);
    for (int i = 0; i < buflen; i++)
    {
        buf[i] = altchrs[seed % altlen];
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
    }
    buf[buflen - 1] = '\0';

    return ;
}

int send_batch(int fd, const struct options *opt)
{
    int ret = Success;
    char buf[LINUX_PAGE_SIZE] = { 0 };
    char randdata[PAD_MAX] = { 0 };
    int send_cnt = 0;

    for (int i = 0; i < opt->count; i++)
    {
        usleep(opt->interval_ms * 1000);
        memset(buf, 0, sizeof(buf));
        generate_random_bytes(randdata, opt->pad_size > PAD_MAX ? PAD_MAX : opt->pad_size);
        snprintf(buf, sizeof(buf), "{\"target\":\"%s\",\"data\":\"%s\"}", opt->target, randdata);
        printf("[send] %d: %s\n", i, buf);
        ret = send(fd, buf, strlen(buf) + 1, MSG_NOSIGNAL);
        if (ret < 0)
        {
            printf("send(%d) failed: %s\n", i, strerror(errno));
            continue;
        }
        send_cnt++;
    }

    return ret;
}

int main(int argc, char **argv)
{
    struct options opt = {
        .count = 1, .pad_size = 0, .interval_ms = 0,
        .target = SOCK_PROTO_DEBUG_TARGET, .data = "test"
    };
    int ch = 0;
    int fd = -1;
    int ret = Success;
    seed = getpid();

    while ((ch = getopt(argc, argv, "d:c:t:n:s:i:h")) != -1)
    {
        switch (ch)
        {
        case 'd':
            opt.data = optarg;
            break;
        case 't':
            opt.target = optarg;
            break;
        case 'n':
            if (!parse_int(optarg, &opt.count))
            {
                printf("-n needs an integer, got \"%s\"\n", optarg);
                return Fail;
            }
            break;
        case 's':
            if (!parse_int(optarg, &opt.pad_size))
            {
                printf("-s needs an integer, got \"%s\"\n", optarg);
                return Fail;
            }
            break;
        case 'i':
            if (!parse_int(optarg, &opt.interval_ms))
            {
                printf("-i needs an integer, got \"%s\"\n", optarg);
                return Fail;
            }
            break;
        case 'h':
            usage(argv[0]);
            return Success;
        case '?':
        default:
            usage(argv[0]);
            return Fail;
        }
    }

    if (opt.count < 1)
    {
        printf("-n must be at least 1\n");
        return Fail;
    }
    if (opt.pad_size < 0 || opt.pad_size > PAD_MAX)
    {
        printf("-s must be between 0 and %d\n", PAD_MAX);
        return Fail;
    }
    if (opt.interval_ms < 0)
    {
        printf("-i must not be negative\n");
        return Fail;
    }
    if (opt.interval_ms > 0 && opt.interval_ms < INTERVAL_MS_MIN)
    {
        printf("note: -i raised to the %d ms minimum\n", INTERVAL_MS_MIN);
        opt.interval_ms = INTERVAL_MS_MIN;
    }
    if (opt.interval_ms > 0 && opt.count < 2)
    {
        // a single packet has no interval to keep
        opt.interval_ms = 0;
    }

    fd = uds_connect(UDS_PATH);
    if (fd < 0)
    {
        return Fail;
    }

    if (opt.count == 1)
    {
        ret = send_once(fd, opt.target, opt.data);
    }
    else
    {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        ret = send_batch(fd, &opt);
    }
    close(fd);

    return ret;
}
