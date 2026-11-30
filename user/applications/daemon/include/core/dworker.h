#ifndef _DWORKER_H_
#define _DWORKER_H_

#include <stdint.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <pthread.h>

#include "dconf.h"

struct dcomp;

#define SMALL_POOL_SLOT_SIZE 256U
#define MEDIUM_POOL_SLOT_SIZE 1024U
#define LARGE_POOL_SLOT_SIZE 4096U

// task queue allocation policy small:medium:large = 1:2:1
#define SMALL_POOL_SIZE (TASK_QUEUE_SIZE / 4)
#define MEDIUM_POOL_SIZE (TASK_QUEUE_SIZE / 2)
#define LARGE_POOL_SIZE (TASK_QUEUE_SIZE / 4)

#define SMALL_POOL_SLOTS (SMALL_POOL_SIZE / SMALL_POOL_SLOT_SIZE)
#define MEDIUM_POOL_SLOTS (MEDIUM_POOL_SIZE / MEDIUM_POOL_SLOT_SIZE)
#define LARGE_POOL_SLOTS (LARGE_POOL_SIZE / LARGE_POOL_SLOT_SIZE)

#define BITMAP_BITS 1024U    // max bit size of bitmap
#define BITMAP_UNIT_BITS 32U // storage unit of bitmap
#define BITMAP_UNIT_FULL 0xffffffffU

#define BITMAP_MAXSIZE (BITMAP_BITS / BITMAP_UNIT_BITS)

enum {
    SmallPool = 0,
    MediumPool = 1,
    LargePool = 2,
    PoolMax = 3
};

struct dtask {
    unsigned int id; // task id
    unsigned int slot_idx;     // task index in pool memory
    struct dtask *next; // next task in queue
    // task info
    unsigned int srcid; // source component id of task
    unsigned int dstid; // destination component id of task
    unsigned int msgid; // message id of task
    unsigned int data_size; // data size of task
    char data[];    // flexible array member
};

struct dtask_pool {
    char *base;              // pool memory base address
    unsigned int slot_size; // slot size (256/1024/4096)
    unsigned int slots;     // this pool has slots number
    unsigned int bitmap_size;   // real bitmap size (slots / BITMAP_UNIT_BITS)
    uint32_t bitmap[BITMAP_MAXSIZE];    // bitmap
};

struct dtask_queue {
    struct dtask_pool pools[PoolMax]; // small:medium:large pool
    struct dtask *head;   // the first task will be dealt
    struct dtask *tail;     // the last task will be dealt
    unsigned int count; // task count on the ready list, mailboxes excluded
    unsigned int mb_pending; // task count parked in component mailboxes
    unsigned int total; // the total enqueue task count
    unsigned int drop;  // the dropped task count
    pthread_mutex_t lock;
    pthread_cond_t cond;
};

struct dworker {
    pthread_t tid;
    bool valid;
};

struct dworker_mgr {
    bool initialized;
    bool stopped;
    atomic_bool stop;   // set before broadcasting, workers/monitor exit on it
    struct dtask_queue queue;
    // dedicated condvar for the monitor thread, it must not share queue.cond:
    // pthread_cond_signal() wakes exactly one waiter and the monitor could
    // steal the wakeup that a worker was supposed to get
    pthread_cond_t monitor_cond;
    pthread_mutex_t monitor_lock;
    struct dworker workers[WORKER_MAXNUM];
    // for monitoring workers, there will add saving feature when workers are all blocked
    struct dworker monitor;
    atomic_uchar busy_cnt;
};

int worker_mgr_init(void);
// stop and join all worker/monitor threads, task memory is kept alive
void worker_mgr_stop(void);
void worker_mgr_destroy(void);
int task_enqueue_by_id(unsigned int srcid, unsigned int dstid, unsigned int msgid,
    unsigned int data_size, const char *data);
int task_enqueue_by_name(unsigned int srcid, const char *dst_name, unsigned int msgid,
    unsigned int data_size, const char *data);
unsigned int worker_total(void);

// true when no worker owns the component and nothing is parked in its mailbox.
// a component slot may only be reinitialised for a new owner while it is idle,
// otherwise the previous owner's handler and the new one would run at once
bool worker_comp_idle(const struct dcomp *comp);
// drop whatever is parked in the mailbox and release the pool slots. called
// when a component is about to be reused by a different owner: those tasks can
// no longer be delivered and nobody would ever recycle their slots
void worker_comp_purge(struct dcomp *comp);

void dworker_info(void);

#endif
