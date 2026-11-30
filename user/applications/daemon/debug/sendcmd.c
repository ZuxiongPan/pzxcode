#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "dconf.h"
#include "dcomp_info.h"
#include "channel/sock_proto.h"

#define IO_TIMEOUT_SEC  3
#define REQ_MAX         LINUX_PAGE_SIZE
#define PAD_MAX         4000
// keep at most this many round trips: percentiles do not need every sample,
// and an unbounded array would be the only place this tool allocates per run
#define RTT_KEEP_MAX    65536L

struct opt {
    int count;
    int window;
    int pad;
    bool quiet;
    bool wait;
    const char *target;
    const char *cmd;
};

static double now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    {
        return 0.0;
    }

    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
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

    /* The server may legitimately produce no reply at all; never wait forever.
     * In batch mode a single timeout must not abort the run, recv_reply()
     * reports it and the loop moves on. */
    tv.tv_sec = IO_TIMEOUT_SEC;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    return fd;
}

/* Build the request in one pass. cJSON is deliberately avoided here: the
 * point of a benchmark is to measure the server, and paying for a full
 * serialiser per request would measure this tool instead.
 *
 * tag_seq appends " <seq>" to the command, but only in batch mode. A single
 * shot must send the command string exactly as the user typed it: the
 * dispatcher matches "info" with strcmp, so "info 0" would be rejected as an
 * unknown command. The sequence number is a benchmark tag, not part of the
 * command grammar, so it has no business appearing there. */
static int build_request(char *buf, size_t cap, const char *target,
    const char *cmd, long seq, int pad, bool tag_seq)
{
    int n = 0;
    size_t used = 0;

    if (tag_seq)
    {
        n = snprintf(buf, cap, "{\"target\":\"%s\",\"command\":\"%s %ld\"",
            target, cmd, seq);
    }
    else
    {
        n = snprintf(buf, cap, "{\"target\":\"%s\",\"command\":\"%s\"",
            target, cmd);
    }
    if (n < 0 || (size_t)n >= cap)
    {
        return Fail;
    }
    used = (size_t)n;

    if (pad > 0)
    {
        n = snprintf(buf + used, cap - used, ",\"pad\":\"");
        if (n < 0 || (size_t)n >= cap - used)
        {
            return Fail;
        }
        used += (size_t)n;

        for (int i = 0; i < pad; i++)
        {
            if (used + 2 >= cap)
            {
                return Fail;
            }
            buf[used++] = (char)('a' + (i % 26));
        }

        buf[used++] = '"';
    }

    if (used + 2 >= cap)
    {
        return Fail;
    }
    buf[used++] = '}';
    buf[used] = '\0';

    return (int)used;
}

/* Replies may be text ("armd: ...") or binary; keep the output safe. */
static void dump_reply(const char *buf, size_t len)
{
    for (size_t i = 0; i < len; i++)
    {
        unsigned char c = (unsigned char)buf[i];

        if (c == '\n')      printf("\\n");
        else if (c == '\r') printf("\\r");
        else if (c == '\t') printf("\\t");
        else if (c >= 0x20 && c < 0x7f) putchar(c);
        else printf("\\x%02x", c);
    }
}

/* A dropped or unroutable request still gets an answer: the daemon replies
 * {"result":"error","reason":...}. Counting that as a success would hide the
 * exact failure a benchmark is supposed to expose, so the reply has to be
 * inspected. The record is length delimited and not nul terminated. */
static bool reply_is_error(const char *buf, size_t len)
{
    static const char key[] = "\"result\"";
    size_t klen = sizeof(key) - 1;

    for (size_t i = 0; i + klen <= len; i++)
    {
        size_t j = 0;

        if (memcmp(buf + i, key, klen) != 0)
        {
            continue;
        }

        j = i + klen;
        while (j < len && (buf[j] == ' ' || buf[j] == '\t'))
        {
            j++;
        }
        if (j >= len || buf[j] != ':')
        {
            return false;
        }
        j++;
        while (j < len && (buf[j] == ' ' || buf[j] == '\t'))
        {
            j++;
        }

        return (j + 7U <= len) && (memcmp(buf + j, "\"error\"", 7) == 0);
    }

    return false;
}

/* return: > 0 record length, 0 timeout, < 0 send/recv error or peer gone */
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

static int cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a;
    double y = *(const double *)b;

    if (x < y)
    {
        return -1;
    }

    return (x > y) ? 1 : 0;
}

static void usage(const char *me)
{
    fprintf(stderr,
        "usage: %s [-d] [-r] [-t target -c command]\n"
        "          [-n count] [-p window] [-s bytes] [-q]\n"
        "  -r            wait for the reply (implied by -n > 1)\n"
        "  -d            dump the daemon status, answered on the receiving\n"
        "                socket channel without being routed\n"
        "  -t  <target>  target component name (default 'debug')\n"
        "  -c  <command> command string sent to the target\n"
        "  -n  <count>   total requests, batch mode prints a summary (default 1)\n"
        "  -p  <window>  requests kept in flight per connection (default 1)\n"
        "  -s  <bytes>   pad the request to roughly this size (max %d)\n"
        "  -q            do not dump the reply\n",
        me, PAD_MAX);
}

static int run_single(int fd, const struct opt *opt, char *req, size_t cap,
    char *rbuf, size_t rcap)
{
    int len = build_request(req, cap, opt->target, opt->cmd, 0, opt->pad,
        false);
    int n = 0;

    if (len <= 0)
    {
        printf("request does not fit in %zu bytes, lower -s\n", cap);
        return Fail;
    }

    if (!opt->quiet)
    {
        printf("-> %s: \"%s\" (%d bytes, 1 SEQPACKET record)\n",
            UDS_PATH, req, len);
    }

    if (send(fd, req, (size_t)len, MSG_NOSIGNAL) != (ssize_t)len)
    {
        printf("send: %s\n", strerror(errno));
        return Fail;
    }

    if (!opt->wait)
    {
        return Success;
    }

    n = recv_record(fd, rbuf, rcap);
    if (n == 0)
    {
        printf("(no response within %ds)\n", IO_TIMEOUT_SEC);
        return Fail;
    }
    if (n < 0)
    {
        printf("(server closed the connection without a reply)\n");
        return Fail;
    }

    if (!opt->quiet)
    {
        printf("<- %d bytes: ", n);
        dump_reply(rbuf, (size_t)n);
        putchar('\n');
    }

    if (reply_is_error(rbuf, (size_t)n))
    {
        printf("(server rejected the request, see reason above)\n");
        return Fail;
    }

    return Success;
}

static int run_batch(int fd, const struct opt *opt, char *req, size_t cap,
    char *rbuf, size_t rcap)
{
    long total = opt->count;
    long ok = 0, bad = 0, err = 0, timeout = 0;
    long seq = 0, inflight = 0, rtt_n = 0;
    size_t rtt_cap = (size_t)(total < RTT_KEEP_MAX ? total : RTT_KEEP_MAX);
    double *rtts = NULL;
    double *sent = NULL;
    double t0 = 0.0, elapsed = 0.0;
    int ret = Success;

    rtts = calloc(rtt_cap == 0 ? 1 : rtt_cap, sizeof(double));
    sent = calloc((size_t)opt->window, sizeof(double));
    if (rtts == NULL || sent == NULL)
    {
        printf("out of memory\n");
        ret = Fail;
        goto out;
    }

    t0 = now_ms();

    while (inflight > 0 || seq < total)
    {
        // fill the window first: keep the pipe busy instead of waiting for
        // each reply, which is what separates throughput from round trip time
        while (inflight < opt->window && seq < total)
        {
            int len = build_request(req, cap, opt->target, opt->cmd, seq,
                opt->pad, true);

            if (len <= 0)
            {
                printf("request does not fit in %zu bytes, lower -s\n", cap);
                err += total - seq;
                seq = total;
                ret = Fail;
                break;
            }

            if (send(fd, req, (size_t)len, MSG_NOSIGNAL) != (ssize_t)len)
            {
                printf("send: %s\n", strerror(errno));
                err += total - ok - bad - timeout;
                ret = Fail;
                goto out;
            }

            sent[inflight] = now_ms();
            inflight++;
            seq++;
        }

        if (inflight == 0)
        {
            break;
        }

        int n = recv_record(fd, rbuf, rcap);

        if (n > 0)
        {
            double d = now_ms() - sent[0];

            if (inflight > 1)
            {
                memmove(sent, sent + 1, (size_t)(inflight - 1) * sizeof(double));
            }
            inflight--;

            // an error reply means the request never reached the handler, so it
            // must not pollute the latency samples of the successful ones
            if (reply_is_error(rbuf, (size_t)n))
            {
                bad++;
            }
            else
            {
                ok++;

                if (rtt_n < (long)rtt_cap)
                {
                    rtts[rtt_n++] = d;
                }
            }
        }
        else if (n == 0)
        {
            // a timed out record means the request was dropped somewhere: the
            // server logs it, a client can only count it
            if (inflight > 1)
            {
                memmove(sent, sent + 1, (size_t)(inflight - 1) * sizeof(double));
            }
            inflight--;
            timeout++;
        }
        else
        {
            printf("(connection lost after %ld replies)\n", ok + bad);
            err += total - ok - bad - timeout;
            ret = Fail;
            goto out;
        }
    }

out:
    elapsed = (now_ms() - t0) / 1000.0;

    if (rtt_n > 1)
    {
        qsort(rtts, (size_t)rtt_n, sizeof(double), cmp_double);
    }

    // ok and bad are reported apart on purpose: the daemon answers a dropped
    // request with an error record, and a single "ok" number would make a
    // saturated run look healthy
    printf("test: ok=%ld bad=%ld timeout=%ld err=%ld\n",
        ok, bad, timeout, err);
    printf("time: %.3fs  thr=%.0f msg/s (ok %.0f msg/s)\n", elapsed,
        elapsed > 0.0 ? (double)(ok + bad) / elapsed : 0.0,
        elapsed > 0.0 ? (double)ok / elapsed : 0.0);

    if (bad > 0)
    {
        printf("warn: %ld of %ld replies were server side rejections\n",
            bad, ok + bad);
        ret = Fail;
    }

    if (rtt_n > 0)
    {
        double sum = 0.0;
        long p50 = (long)((double)rtt_n * 0.50);
        long p99 = (long)((double)rtt_n * 0.99);

        if (p50 >= rtt_n)
        {
            p50 = rtt_n - 1;
        }
        if (p99 >= rtt_n)
        {
            p99 = rtt_n - 1;
        }

        for (long i = 0; i < rtt_n; i++)
        {
            sum += rtts[i];
        }

        printf("lat:  min=%.2f avg=%.2f p50=%.2f p99=%.2f max=%.2f ms\n",
            rtts[0], sum / (double)rtt_n, rtts[p50], rtts[p99],
            rtts[rtt_n - 1]);
    }

    free(rtts);
    free(sent);

    return ret;
}

int main(int argc, char **argv)
{
    struct opt opt = {
        .count = 1, .window = 1, .pad = 0, .quiet = false, .wait = false,
        .target = SOCK_PROTO_DEBUG_TARGET, .cmd = NULL
    };
    int ch = 0;
    int fd = -1;
    int ret = Success;
    char req[REQ_MAX];
    char rbuf[REQ_MAX + 1];

    while ((ch = getopt(argc, argv, "rdt:c:n:p:s:qh")) != -1)
    {
        switch (ch)
        {
        case 'r':
            opt.wait = true;
            break;
        case 'd':
            // ask the receiving channel to dump the daemon status, no route
            opt.target = SOCK_PROTO_DEBUG_TARGET;
            break;
        case 't':
            opt.target = optarg;
            break;
        case 'c':
            opt.cmd = optarg;
            break;
        case 'n':
            opt.count = atoi(optarg);
            break;
        case 'p':
            opt.window = atoi(optarg);
            break;
        case 's':
            opt.pad = atoi(optarg);
            break;
        case 'q':
            opt.quiet = true;
            break;
        case '?':
        case 'h':
        default:
            usage(argv[0]);
            return Fail;
        }
    }

    if (opt.cmd == NULL)
    {
        opt.cmd = "ping";
    }
    if (opt.count < 1)
    {
        printf("-n must be at least 1\n");
        return Fail;
    }
    if (opt.window < 1)
    {
        opt.window = 1;
    }
    if (opt.window > opt.count)
    {
        opt.window = opt.count;
    }
    if (opt.pad < 0)
    {
        opt.pad = 0;
    }
    if (opt.pad > PAD_MAX)
    {
        printf("-s must not exceed %d bytes\n", PAD_MAX);
        return Fail;
    }
    if (strchr(opt.target, '"') != NULL || strchr(opt.cmd, '"') != NULL)
    {
        printf("target and command must not contain a double quote\n");
        return Fail;
    }

    // a batch is only meaningful if replies are collected: without them there
    // is no way to tell "processed" from "dropped", and the socket buffer
    // would simply fill up and block the sender
    if (opt.count > 1)
    {
        opt.wait = true;
    }

    fd = uds_connect(UDS_PATH);
    if (fd < 0)
    {
        return Fail;
    }

    if (opt.count == 1)
    {
        ret = run_single(fd, &opt, req, sizeof(req), rbuf, sizeof(rbuf));
    }
    else
    {
        if (!opt.quiet)
        {
            printf("bench: %d requests, window %d, pad %d, target %s\n",
                opt.count, opt.window, opt.pad, opt.target);
        }
        ret = run_batch(fd, &opt, req, sizeof(req), rbuf, sizeof(rbuf));
    }

    close(fd);

    return ret;
}
