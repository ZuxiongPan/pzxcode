#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <linux/input.h>

#include "dlog.h"
#include "dconf.h"
#include "dmsgid.h"
#include "dextension.h"
#include "dcomp_info.h"
#include "core/dcontext.h"
#include "core/dchannel.h"
#include "core/dworker.h"
#include "core/dfuncalls.h"

#ifndef input_event_sec
#define input_event_sec time.tv_sec
#define input_event_usec time.tv_usec
#endif

// one read takes up to the same batch evtest uses (64 input_event records),
// and a single wakeup drains at most this many batches so a noisy device
// cannot keep the epoll thread busy forever
#define INPUT_EVENT_BATCH 64U
#define INPUT_READ_BATCHES 8U

// one frame (all events up to and including EV_SYN/SYN_REPORT) is posted as a
// single task, so a key press and its SYN_REPORT are delivered atomically and
// a burst of events costs one queue slot instead of one per record. a frame
// longer than this is cut into chunks flagged INPUT_FRAME_FLAG_MORE
#define INPUT_FRAME_MAX_EVENTS 32U
#define INPUT_FRAME_FLAG_MORE 0x1U

// event timestamps come from the device's input clock. the default is
// CLOCK_REALTIME, which jumps whenever the wall clock is stepped (e.g. synced
// from the FPGA right after boot), breaking ordering and duration math.
// CLOCK_MONOTONIC keeps every event on one timeline
#define INPUT_EVENT_CLOCKID CLOCK_MONOTONIC

struct input_frame {
    unsigned int count;
    unsigned int flags;
    struct input_event events[INPUT_FRAME_MAX_EVENTS];
};
#define INPUT_FRAME_HDR_SIZE ((unsigned int)offsetof(struct input_frame, events))

// key state kept as a bitset so SYN_DROPPED can be answered by asking the
// device which keys are held (EVIOCGKEY) and synthesising the difference
#define INPUT_KEY_BITS (KEY_MAX + 1U)
#define INPUT_KEY_WORD_BITS (8U * sizeof(unsigned long))
#define INPUT_KEY_WORDS \
    ((INPUT_KEY_BITS + INPUT_KEY_WORD_BITS - 1U) / INPUT_KEY_WORD_BITS)

static struct dchannel ch_input;

// epoll thread private: events read but not yet ending at SYN_REPORT, and the
// key state last delivered to the worker for SYN_DROPPED resync
static struct input_frame ch_input_frame;
static unsigned long ch_input_key_map[INPUT_KEY_WORDS];
// clock the device actually reports in, used to stamp resynced events alike
static clockid_t ch_input_clock = CLOCK_REALTIME;

static inline unsigned int input_frame_size(unsigned int count)
{
    return INPUT_FRAME_HDR_SIZE + count * (unsigned int)sizeof(struct input_event);
}

static inline bool input_key_pressed(const unsigned long *map, unsigned int code)
{
    return (map[code / INPUT_KEY_WORD_BITS] >> (code % INPUT_KEY_WORD_BITS)) & 1UL;
}

static inline void input_key_mark(unsigned long *map, unsigned int code, bool pressed)
{
    unsigned long mask = 1UL << (code % INPUT_KEY_WORD_BITS);
    unsigned long *word = &map[code / INPUT_KEY_WORD_BITS];

    if (pressed)
    {
        *word |= mask;
    }
    else
    {
        *word &= ~mask;
    }
}

static inline void input_event_fill_now(struct input_event *ev,
    const struct timespec *ts)
{
    memset(ev, 0, sizeof(*ev));
    ev->input_event_sec = ts->tv_sec;
    ev->input_event_usec = ts->tv_nsec / 1000L;
}

static inline const char* input_syn_name(unsigned int code)
{
    switch (code)
    {
        case SYN_REPORT:
            return "SYN_REPORT";
        case SYN_CONFIG:
            return "SYN_CONFIG";
        case SYN_MT_REPORT:
            return "SYN_MT_REPORT";
        case SYN_DROPPED:
            return "SYN_DROPPED";
        default:
            return "SYN_UNKNOWN";
    }
}

/* runs on a worker: the frame was read and posted by the epoll thread,
 * printing happens here, the epoll loop stays read-and-post only */
static int ch_input_event_handler(const struct dcomp *comp, unsigned int srcid,
    unsigned int data_size, const char *data)
{
    unsigned int count = 0;
    unsigned int flags = 0;

    UNUSED(srcid);

    if (unlikely(data == NULL || data_size < INPUT_FRAME_HDR_SIZE))
    {
        derror("[%s] invalid input frame message, size[%u]\n", comp->name, data_size);
        return Fail;
    }

    memcpy(&count, data, sizeof(count));
    memcpy(&flags, data + sizeof(count), sizeof(flags));

    if (unlikely(count == 0 || count > INPUT_FRAME_MAX_EVENTS ||
            data_size != input_frame_size(count)))
    {
        derror("[%s] malformed input frame, count[%u], size[%u]\n",
            comp->name, count, data_size);
        return Fail;
    }

    if (unlikely(flags & ~INPUT_FRAME_FLAG_MORE))
    {
        derror("[%s] unknown input frame flags[0x%x]\n", comp->name, flags);
    }

    for (unsigned int i = 0; i < count; i++)
    {
        struct input_event ev;
        unsigned int type = 0;
        unsigned int code = 0;

        memcpy(&ev, data + INPUT_FRAME_HDR_SIZE + i * sizeof(ev), sizeof(ev));
        type = ev.type;
        code = ev.code;

        printf("Event: time %ld.%06ld, ", (long)ev.input_event_sec,
            (long)ev.input_event_usec);

        if (type == EV_SYN)
        {
            printf("%s\n", input_syn_name(code));
        }
        else
        {
            printf("type %d , code %d , value %d\n", type, code, ev.value);
        }
    }

    return Success;
}

static const struct msg_handler input_handlers[] = {
    { .name = "event", .msgid = MSGID_INPUT_EVENT, .func = ch_input_event_handler },
};

static int ch_input_frame_push(struct dchannel *chnl, const struct input_event *ev);
static int ch_input_resync_keys(struct dchannel *chnl);

// post whatever is buffered as one task. called with count > 0 or count == 0
// where 0 is a cheap no-op. on failure the buffer is dropped, the caller only
// gets the status for the log
static int ch_input_frame_flush(struct dchannel *chnl, unsigned int flags)
{
    unsigned int count = ch_input_frame.count;
    unsigned int size = 0;
    int ret = Success;

    if (count == 0)
    {
        return Success;
    }

    ch_input_frame.flags = flags;
    ch_input_frame.count = count;
    size = input_frame_size(count);

    // post to our own mailbox instead of printing in place: the event loop
    // stays read-and-post only and the decode runs on a worker, the source id
    // is ourselves because nothing answers an input event
    ret = task_enqueue_by_id(chnl->comp.dcompid, chnl->comp.dcompid,
        MSGID_INPUT_EVENT, size, (const char *)&ch_input_frame);
    if (unlikely(ret != Success))
    {
        derror("[%s] task queue rejected input frame of %u events\n",
            chnl->comp.name, count);
    }

    ch_input_frame.count = 0;
    ch_input_frame.flags = 0;

    return ret;
}

/* SYN_DROPPED means the kernel dropped events from this client's buffer, so
 * the key state we tracked from the stream can no longer be trusted. read the
 * real state with EVIOCGKEY and emit the difference as normal EV_KEY events,
 * the same way libevdev recommends handling SYN_DROPPED */
static int ch_input_resync_keys(struct dchannel *chnl)
{
    unsigned long old[INPUT_KEY_WORDS];
    unsigned long now[INPUT_KEY_WORDS];
    struct input_event ev;
    struct timespec ts;
    unsigned int changed = 0;

    memset(now, 0, sizeof(now));
    if (unlikely(ioctl(chnl->fd, EVIOCGKEY(sizeof(now)), now) < 0))
    {
        derror("[%s] EVIOCGKEY failed, key state not resynced, errno: %d\n",
            chnl->comp.name, errno);
        // keep draining: the next frames are still valid on their own
        return Success;
    }

    if (unlikely(clock_gettime(ch_input_clock, &ts) != 0))
    {
        derror("[%s] clock_gettime failed, key state not resynced, errno: %d\n",
            chnl->comp.name, errno);
        return Fail;
    }

    memcpy(old, ch_input_key_map, sizeof(old));
    // adopt the device state first: the synthetic pushes below update the same
    // bits to the same values and must not confuse the comparison
    memcpy(ch_input_key_map, now, sizeof(now));

    for (unsigned int code = 0; code <= KEY_MAX; code++)
    {
        bool was = input_key_pressed(old, code);
        bool is = input_key_pressed(now, code);

        if (was == is)
        {
            continue;
        }

        input_event_fill_now(&ev, &ts);
        ev.type = EV_KEY;
        ev.code = (unsigned short)code;
        ev.value = is ? 1 : 0;

        if (unlikely(ch_input_frame_push(chnl, &ev) != Success))
        {
            return Fail;
        }
        changed++;
    }

    if (changed > 0)
    {
        input_event_fill_now(&ev, &ts);
        ev.type = EV_SYN;
        ev.code = SYN_REPORT;
        ev.value = 0;

        if (unlikely(ch_input_frame_push(chnl, &ev) != Success))
        {
            return Fail;
        }
    }

    dprint("[%s] key state resynced after SYN_DROPPED, %u key(s) changed\n",
        chnl->comp.name, changed);

    return Success;
}

// buffer one raw event and hand over the frame once SYN_REPORT arrives
static int ch_input_frame_push(struct dchannel *chnl, const struct input_event *ev)
{
    bool frame_end = (ev->type == EV_SYN && ev->code == SYN_REPORT);
    bool dropped = (ev->type == EV_SYN && ev->code == SYN_DROPPED);

    if (unlikely(ch_input_frame.count >= INPUT_FRAME_MAX_EVENTS))
    {
        // a frame longer than one task: cut a chunk, the rest follows in the
        // next task and stays ordered because the component is serial
        if (unlikely(ch_input_frame_flush(chnl, INPUT_FRAME_FLAG_MORE) != Success))
        {
            return Fail;
        }
    }

    ch_input_frame.events[ch_input_frame.count++] = *ev;

    // track keys as they pass so a later SYN_DROPPED has a reference state
    if (ev->type == EV_KEY && ev->code <= KEY_MAX)
    {
        input_key_mark(ch_input_key_map, ev->code, ev->value != 0);
    }

    if (frame_end)
    {
        return ch_input_frame_flush(chnl, 0);
    }

    if (dropped)
    {
        // the pending partial frame is broken by the overflow: deliver it with
        // the marker so the log shows what arrived, then resync key state
        if (unlikely(ch_input_frame_flush(chnl, 0) != Success))
        {
            return Fail;
        }

        derror("[%s] SYN_DROPPED received, the input queue lost events\n",
            chnl->comp.name);
        return ch_input_resync_keys(chnl);
    }

    return Success;
}

static int ch_input_read_from_out(struct dchannel *chnl)
{
    struct input_event ev[INPUT_EVENT_BATCH];
    unsigned int batch = 0;

    while (batch < INPUT_READ_BATCHES)
    {
        ssize_t rd = 0;
        size_t count = 0;

        rd = read(chnl->fd, ev, sizeof(ev));
        if (rd < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK)
            {
                // the queue is drained, this is the normal way out
                break;
            }

            derror("[%s] read failed, errno: %d\n", chnl->comp.name, errno);
            return Fail;
        }

        if (rd == 0)
        {
            // an evdev node does not signal EOF, treat it like a drained queue
            break;
        }

        batch++;
        if (unlikely(rd % (ssize_t)sizeof(struct input_event) != 0))
        {
            derror("[%s] short read of %zd bytes, dropping the partial record\n",
                chnl->comp.name, rd);
        }

        count = (size_t)rd / sizeof(struct input_event);
        for (size_t i = 0; i < count; i++)
        {
            if (unlikely(ch_input_frame_push(chnl, &ev[i]) != Success))
            {
                return Fail;
            }
        }

        // a short read means the device queue was drained in this batch
        if ((size_t)rd < sizeof(ev))
        {
            break;
        }
    }

    // hand over a trailing frame that has no SYN_REPORT yet (driver quirk or
    // the batch budget ran out) so its events still print promptly; the flag
    // tells a later consumer that the frame continues in the next task
    if (ch_input_frame.count > 0)
    {
        return ch_input_frame_flush(chnl, INPUT_FRAME_FLAG_MORE);
    }

    return Success;
}

static void ch_input_state_reset(void)
{
    memset(&ch_input_frame, 0, sizeof(ch_input_frame));
    memset(ch_input_key_map, 0, sizeof(ch_input_key_map));
    ch_input_clock = CLOCK_REALTIME;
}

static void ch_input_hangup(struct dchannel *chnl)
{
    derror("[%s] device hangup, dropping the channel\n", chnl->comp.name);

    dchannel_unregister(chnl);
    if (chnl->fd >= 0)
    {
        close(chnl->fd);
        chnl->fd = -1;
    }

    ch_input_state_reset();

    // the component is out of the id table now, so anything still parked in its
    // mailbox can never be delivered and would hold its pool slot for good
    worker_comp_purge(&chnl->comp);

    return ;
}

static int ch_input_init(void)
{
    int ret = Success;
    int clk = INPUT_EVENT_CLOCKID;
    const char *clock_name = "monotonic";

    memset(&ch_input, 0, sizeof(ch_input));
    // a channel that never opened a device must not close fd 0 on exit
    ch_input.fd = -1;
    ch_input_state_reset();

    dcomp_init(&ch_input.comp, ChInputName, ChInputId);
    dcomp_set_handlers(&ch_input.comp, ARRAY_SIZE(input_handlers), input_handlers);
    ch_input.read_from_out = ch_input_read_from_out;
    ch_input.on_hangup = ch_input_hangup;

    // nonblocking matters: level triggered epoll fires while bytes are readable,
    // and the drain loop must end in EAGAIN instead of sleeping in read
    ch_input.fd = open(INPUT_EVENT_DEVICE, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (unlikely(ch_input.fd < 0))
    {
        derror("[%s] open %s failed, errno: %d\n", ChInputName,
            INPUT_EVENT_DEVICE, errno);
        return Fail;
    }

    // select the monotonic input clock before anything is queued so event
    // timestamps never jump when the wall clock is stepped. failing to set it
    // is not fatal, the device just keeps its default CLOCK_REALTIME
    if (unlikely(ioctl(ch_input.fd, EVIOCSCLOCKID, &clk) < 0))
    {
        derror("[%s] EVIOCSCLOCKID failed, event time keeps device default, errno: %d\n",
            ChInputName, errno);
        clock_name = "realtime(default)";
    }
    else
    {
        ch_input_clock = (clockid_t)clk;
    }

    ret = dchannel_register(EPOLLIN, &ch_input);
    if (unlikely(ret != Success))
    {
        derror("[%s] channel register failed\n", ChInputName);
        close(ch_input.fd);
        ch_input.fd = -1;
        return Fail;
    }

    dprint("[%s] info: dev[%s], fd[%d], id[%u], clock[%s]\n", ChInputName,
        INPUT_EVENT_DEVICE, ch_input.fd, ch_input.comp.dcompid, clock_name);

    return Success;
}

static void ch_input_exit(void)
{
    if (ch_input.fd >= 0)
    {
        dchannel_unregister(&ch_input);
        close(ch_input.fd);
        ch_input.fd = -1;
    }

    ch_input_state_reset();

    dprint("[%s] exit\n", ChInputName);
    return ;
}

DCOMP_INIT_NORMPRIO(ch_input_init);
DCOMP_EXIT_NORMPRIO(ch_input_exit);
