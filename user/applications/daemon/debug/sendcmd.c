/*
 * sendcmd -- drive the daemon over its unix domain socket.
 *
 * Two jobs on one connection:
 *
 *   debug (-d): hand a single command to the debug target. "info" makes the
 *               daemon dump its runtime status on its own stdout, any other
 *               string is printed verbatim by the daemon. That is the cheapest
 *               way to see that a request arrived and what it carried.
 *
 *   load  (-n): send <count> packets over one connection, each carrying a
 *               fresh random payload of -s bytes, optionally paced by -T.
 *
 * -r decides whether the reply is printed. A load run does not need it, and
 * every read is a syscall this tool would otherwise charge to the measurement,
 * so it stays off by default. Replies are still collected, never ignored: in a
 * load run the socket has to be drained or the daemon blocks on its send and
 * the run throttles itself (see run_batch()), and a single call waits for its
 * ack because the daemon drops a request whose socket closed first (see
 * run_once()).
 *
 * Wire format, one SEQPACKET record per request:
 *   {"target":"<name>","command":"<cmd>"[,"pad":"<random>"]}
 */
#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <time.h>
#include <unistd.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "dconf.h"
#include "dcomp_info.h"

#define IO_TIMEOUT_SEC   3
// how long a call without -r still waits for the ack before giving up: the
// daemon reclaims the mailbox of a client whose peer closed, so a request
// still queued at that moment would be dropped with its socket
#define ACK_GRACE_MS     200
// the daemon rejects a record larger than one page, so must this tool
#define REQ_MAX          LINUX_PAGE_SIZE
#define PAD_MAX          4000
// a shorter gap would measure this tool's scheduler, not the daemon's pace
#define INTERVAL_MS_MIN  10
// keep at most this many round trips: percentiles do not need every sample,
// and an unbounded array would be the only thing allocated per run
#define RTT_KEEP_MAX     65536L

struct opt {
    int count;              // -n, packets to send
    int pad;                // -s, random payload bytes per packet
    int interval_ms;        // -T, gap between two packets, 0 means as fast
    bool wait;              // -r, read the reply of every packet
    const char *target;     // -t
    const char *cmd;        // -d
};

/* The record is assembled once; only the random payload is rewritten per
 * packet. cJSON is deliberately avoided here: the point of a benchmark is to
 * measure the daemon, and paying for a full serialiser per request would
 * measure this tool instead. Keeping the buffer also means a -n run costs one
 * random fill plus one send() per packet, nothing else. */
struct packet {
    char buf[REQ_MAX];
    size_t len;             // bytes to send, excluding the nul terminator
    size_t pad_off;         // offset of the first random byte, 0 when no pad
    size_t pad_len;         // random bytes to refresh before each send
};

static unsigned long long rng_state;

static double now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    {
        return 0.0;
    }

    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

/* xorshift64, seeded once per run: the payload only has to differ between
 * packets, it does not have to be unpredictable. getrandom() per packet would
 * add a syscall to every measurement. */
static void rng_seed(void)
{
    struct timespec ts;

    (void)clock_gettime(CLOCK_REALTIME, &ts);
    rng_state = (unsigned long long)ts.tv_nsec
        ^ ((unsigned long long)ts.tv_sec << 20)
        ^ ((unsigned long long)getpid() << 40);
    if (rng_state == 0)
    {
        rng_state = 88172645463325252ULL;
    }

    return ;
}

static unsigned int rng_next(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;

    return (unsigned int)(rng_state >> 32);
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

/* Build the record once. The payload area is filled with a placeholder here
 * and refreshed by packet_refill() before every send. */
static int packet_build(struct packet *pkt, const char *target,
    const char *cmd, int pad)
{
    size_t used = 0;
    int n = 0;

    pkt->pad_off = 0;
    pkt->pad_len = 0;

    n = snprintf(pkt->buf, sizeof(pkt->buf), "{\"target\":\"%s\",\"command\":\"%s\"",
        target, cmd);
    if (n < 0 || (size_t)n >= sizeof(pkt->buf))
    {
        return Fail;
    }
    used = (size_t)n;

    if (pad > 0)
    {
        n = snprintf(pkt->buf + used, sizeof(pkt->buf) - used, ",\"pad\":\"");
        if (n < 0 || (size_t)n >= sizeof(pkt->buf) - used)
        {
            return Fail;
        }
        used += (size_t)n;

        // payload, then the closing quote, '}' and the nul terminator
        if (used + (size_t)pad + 3 > sizeof(pkt->buf))
        {
            return Fail;
        }
        pkt->pad_off = used;
        pkt->pad_len = (size_t)pad;
        memset(pkt->buf + used, 'a', (size_t)pad);
        used += (size_t)pad;
        pkt->buf[used++] = '"';
    }

    if (used + 2 > sizeof(pkt->buf))
    {
        return Fail;
    }
    pkt->buf[used++] = '}';
    pkt->buf[used] = '\0';
    pkt->len = used;

    return Success;
}

static void packet_refill(struct packet *pkt)
{
    // printable only, and no quote or backslash: the payload lands inside a
    // json string that the daemon parses, escaping it per packet would cost
    // more than drawing from a safe alphabet
    static const char alphabet[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    for (size_t i = 0; i < pkt->pad_len; i++)
    {
        pkt->buf[pkt->pad_off + i] = alphabet[rng_next() % (sizeof(alphabet) - 1)];
    }

    return ;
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

/* Throw away whatever the daemon already answered. Without this a fire and
 * forget run fills the receive queue of the socket, the daemon blocks in
 * send(), stops reading, and the sender ends up measuring its own back
 * pressure instead of the daemon. return: >= 0 records dropped, -1 peer gone */
static long drain_replies(int fd, char *buf, size_t cap)
{
    long n = 0;

    for (;;)
    {
        ssize_t r = recv(fd, buf, cap, MSG_DONTWAIT | MSG_TRUNC);

        if (r > 0)
        {
            n++;
            continue;
        }
        if (r < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK)
            {
                return n;
            }
            return -1;
        }

        // r == 0: the daemon closed its end
        return -1;
    }
}

/* Wait for the socket to become readable, bounded. */
static bool wait_readable(int fd, int ms)
{
    struct pollfd pfd;

    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;

    for (;;)
    {
        int ret = poll(&pfd, 1, ms);

        if (ret < 0 && errno == EINTR)
        {
            continue;
        }

        return ret > 0;
    }
}

static void sleep_ms(double ms)
{
    struct timespec ts;

    if (ms <= 0.0)
    {
        return ;
    }

    ts.tv_sec = (time_t)(ms / 1000.0);
    ts.tv_nsec = (long)((ms - (double)ts.tv_sec * 1000.0) * 1000000.0);
    if (ts.tv_nsec >= 1000000000L)
    {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000L;
    }

    while (nanosleep(&ts, &ts) < 0 && errno == EINTR)
    {
        ;
    }

    return ;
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

/* target and command are pasted into a json string as is, so a quote or a
 * backslash would change the document the daemon parses */
static bool text_is_sendable(const char *text)
{
    for (const unsigned char *p = (const unsigned char *)text; *p != '\0'; p++)
    {
        if (*p < 0x20 || *p == 0x7f || *p == '"' || *p == '\\')
        {
            return false;
        }
    }

    return true;
}

static void usage(const char *me)
{
    fprintf(stderr,
        "usage: %s [-r] [-d <command>] [-t <target>]\n"
        "          [-n <count> [-s <bytes>] [-T <ms>]]\n"
        "  -r            wait for the daemon reply and print it\n"
        "  -d <command>  command handed to the debug target: \"info\" dumps\n"
        "                the daemon status, any other string is printed by\n"
        "                the daemon as is\n"
        "  -t <target>   component the request is routed to (default \"%s\")\n"
        "  -n <count>    packets sent over one connection (default 1)\n"
        "  -s <bytes>    random payload carried by every packet (0..%d)\n"
        "  -T <ms>       gap between two packets of a -n run, at least %d\n",
        me, SOCK_PROTO_DEBUG_TARGET, PAD_MAX, INTERVAL_MS_MIN);
}

static int run_once(int fd, const struct opt *opt, struct packet *pkt,
    char *rbuf, size_t rcap)
{
    int n = 0;

    printf("-> %s target=%s command=\"%s\" %zu bytes\n",
        UDS_PATH, opt->target, opt->cmd, pkt->len);

    if (send(fd, pkt->buf, pkt->len, MSG_NOSIGNAL) != (ssize_t)pkt->len)
    {
        printf("send: %s\n", strerror(errno));
        return Fail;
    }

    if (!opt->wait)
    {
        /* -r is about seeing the reply, not about delivery: the ack is still
         * collected here, because the daemon reclaims the mailbox of a client
         * whose peer closed and would drop a request that is still queued when
         * this socket goes away. The wait is bounded, a daemon that answers
         * nothing must not block the caller. */
        if (wait_readable(fd, ACK_GRACE_MS))
        {
            (void)recv_record(fd, rbuf, rcap);
        }
        printf("(sent, reply not printed)\n");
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

    printf("<- %d bytes: ", n);
    dump_reply(rbuf, (size_t)n);
    putchar('\n');

    if (reply_is_error(rbuf, (size_t)n))
    {
        printf("(server rejected the request, see reason above)\n");
        return Fail;
    }

    return Success;
}

static int run_batch(int fd, const struct opt *opt, struct packet *pkt,
    char *rbuf, size_t rcap)
{
    long total = opt->count;
    long sent = 0, ok = 0, bad = 0, timeout = 0, lost = 0, rtt_n = 0;
    size_t rtt_cap = (size_t)(total < RTT_KEEP_MAX ? total : RTT_KEEP_MAX);
    double *rtts = NULL;
    double t0 = 0.0, elapsed = 0.0;
    int ret = Success;

    rtts = calloc(rtt_cap == 0 ? 1 : rtt_cap, sizeof(double));
    if (rtts == NULL)
    {
        printf("out of memory\n");
        return Fail;
    }

    printf("bench: %d packets, payload %d bytes, target %s, gap %d ms\n",
        opt->count, opt->pad, opt->target, opt->interval_ms);

    t0 = now_ms();

    for (long i = 0; i < total; i++)
    {
        double sent_at = 0.0;

        packet_refill(pkt);

        if (send(fd, pkt->buf, pkt->len, MSG_NOSIGNAL) != (ssize_t)pkt->len)
        {
            printf("send failed on packet %ld: %s\n", i + 1, strerror(errno));
            lost += total - i;
            ret = Fail;
            break;
        }
        sent++;
        sent_at = now_ms();

        if (opt->wait)
        {
            int n = recv_record(fd, rbuf, rcap);

            if (n > 0)
            {
                double d = now_ms() - sent_at;

                // an error reply means the request never reached the handler,
                // so it must not pollute the latency samples of the others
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
                // a timed out record was dropped somewhere: the daemon logs it,
                // a client can only count it
                timeout++;
            }
            else
            {
                printf("connection lost after %ld packets\n", sent);
                lost += total - sent;
                ret = Fail;
                break;
            }
        }
        else if (drain_replies(fd, rbuf, rcap) < 0)
        {
            printf("connection lost after %ld packets\n", sent);
            lost += total - sent;
            ret = Fail;
            break;
        }

        if (opt->interval_ms > 0 && i + 1 < total)
        {
            // measured from the moment the packet left, so the gap stays the
            // configured one instead of drifting with the daemon's latency
            sleep_ms((double)opt->interval_ms - (now_ms() - sent_at));
        }
    }

    elapsed = (now_ms() - t0) / 1000.0;

    if (rtt_n > 1)
    {
        qsort(rtts, (size_t)rtt_n, sizeof(double), cmp_double);
    }

    // ok and bad are reported apart on purpose: the daemon answers a dropped
    // request with an error record, and a single "ok" number would make a
    // saturated run look healthy
    if (opt->wait)
    {
        printf("test: sent=%ld ok=%ld bad=%ld timeout=%ld lost=%ld\n",
            sent, ok, bad, timeout, lost);
    }
    else
    {
        printf("test: sent=%ld lost=%ld (replies not read, use -r to count them)\n",
            sent, lost);
    }

    printf("time: %.3fs  thr=%.0f pkt/s\n", elapsed,
        elapsed > 0.0 ? (double)sent / elapsed : 0.0);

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

    return ret;
}

int main(int argc, char **argv)
{
    struct opt opt = {
        .count = 1, .pad = 0, .interval_ms = 0, .wait = false,
        .target = SOCK_PROTO_DEBUG_TARGET, .cmd = "ping"
    };
    struct packet pkt;
    char rbuf[REQ_MAX + 1];
    int ch = 0;
    int fd = -1;
    int ret = Success;

    while ((ch = getopt(argc, argv, "rd:t:n:s:T:h")) != -1)
    {
        switch (ch)
        {
        case 'r':
            opt.wait = true;
            break;
        case 'd':
            opt.cmd = optarg;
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
            if (!parse_int(optarg, &opt.pad))
            {
                printf("-s needs an integer, got \"%s\"\n", optarg);
                return Fail;
            }
            break;
        case 'T':
            if (!parse_int(optarg, &opt.interval_ms))
            {
                printf("-T needs an integer, got \"%s\"\n", optarg);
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
    if (opt.pad < 0 || opt.pad > PAD_MAX)
    {
        printf("-s must be between 0 and %d\n", PAD_MAX);
        return Fail;
    }
    if (opt.interval_ms < 0)
    {
        printf("-T must not be negative\n");
        return Fail;
    }
    if (opt.interval_ms > 0 && opt.interval_ms < INTERVAL_MS_MIN)
    {
        printf("note: -T raised to the %d ms minimum\n", INTERVAL_MS_MIN);
        opt.interval_ms = INTERVAL_MS_MIN;
    }
    if (opt.interval_ms > 0 && opt.count < 2)
    {
        // a single packet has no interval to keep
        opt.interval_ms = 0;
    }
    if (!text_is_sendable(opt.target) || !text_is_sendable(opt.cmd))
    {
        printf("target and command must be printable text without quote or backslash\n");
        return Fail;
    }

    if (packet_build(&pkt, opt.target, opt.cmd, opt.pad) != Success)
    {
        printf("request does not fit in %zu bytes, lower -s\n", sizeof(pkt.buf));
        return Fail;
    }

    rng_seed();
    packet_refill(&pkt);

    fd = uds_connect(UDS_PATH);
    if (fd < 0)
    {
        return Fail;
    }

    if (opt.count == 1)
    {
        ret = run_once(fd, &opt, &pkt, rbuf, sizeof(rbuf));
    }
    else
    {
        ret = run_batch(fd, &opt, &pkt, rbuf, sizeof(rbuf));
    }

    close(fd);

    return ret;
}
