#ifndef _DCONTEXT_H_
#define _DCONTEXT_H_

#include <stdbool.h>
#include <stdatomic.h>
#include <pthread.h>

#include "dconf.h"
#include "dextension.h"

// forward declaration
struct dworker_mgr;
struct dcomp;
struct dtask;

/*
 * ---------- scheduling contract ----------
 * 1. handlers of one dcomp run one at a time. at most one worker owns a
 *    component, so same-component messages are handled strictly in enqueue
 *    order, while different components still run in parallel.
 * 2. a handler therefore needs no lock to protect its own state from being
 *    modified concurrently. it does still need one for objects shared with
 *    the epoll thread, where channel read_from_out() runs.
 * 3. a handler must not block for long (> 10ms as a rule of thumb). it holds
 *    the whole component, so everything queued behind it waits as well; split
 *    slow work into "start + completion callback" instead of doing it inline.
 * 4. a message a handler posts to its own component lands in its own mailbox
 *    and is picked up by the same run-to-completion loop. chained self-posting
 *    must converge in a bounded number of steps, or the component never yields
 *    the worker it holds.
 */
struct msg_handler {
    const char *name;
    unsigned int msgid;
    int (*func)(const struct dcomp *self, unsigned int srcid,
        unsigned int data_size, const char *data);
};

// this is the daemon-component definition
struct dcomp {
    unsigned int dcompid;   // dynamic set
    const char *name;   // fixed set
    unsigned int handle_num;
    const struct msg_handler *handlers;
    struct lnode id_node;

    // ---- scheduler state, touched with worker_mgr.queue.lock held. the one
    //      exception is the reset in dcomp_init(): it runs after the slot has
    //      been unlinked from the id table, so no worker can find it any more
    // tasks parked here while the component was busy. they are only relinked,
    // their pool slot stays reserved, so ownership never splits
    struct dtask *mb_head;
    struct dtask *mb_tail;
    unsigned int mb_count;  // mailbox depth, used by the monitor and the limit
    bool busy;              // true while a worker is draining this component
};

struct htable {
    struct lnode list[COMPREC_HTABLE_SIZE];
    pthread_rwlock_t rwlock;
};

// this is the daemon-context definition
struct dctx {
    atomic_bool status;
    // current next_dynamic_id only modified in main thread
    // which means there is no cross-thread race condition
    // when worker need to create a new dynamic component, change this type to atomic_uint
    unsigned int next_dynamic_id;
    int epfd;
    int wakefd;     // eventfd used to break out of epoll_wait from any thread
    struct htable id_tb;
};

struct dctx* dctx_instance(void);
void dctx_init(void);
void dctx_destroy(void);
void start_dctx_evloop(void);
void stop_dctx_evloop(void);
// builds a component, or rebuilds one whose slot has been handed back.
// the slot must be unlinked from the id table and drained beforehand: a slot
// that is still owned by a worker is refused, the caller must then not use it
int dcomp_init(struct dcomp *comp, const char *name, unsigned int id);
int dcomp_record_add(struct dcomp *comp);
void dcomp_record_del(struct dcomp *comp);
/* NOTE: the lookup runs under the table read lock, but the returned pointer is
 * used after the lock is released. The caller must guarantee the component
 * outlives the use (all current components are static, keep it that way). */
const struct dcomp* find_dcomp_by_id(unsigned int id);
const struct dcomp* find_dcomp_by_name(const char *name);

static inline void dcomp_set_handlers(struct dcomp *comp, unsigned int num,
    const struct msg_handler *handlers)
{
    comp->handle_num = num;
    comp->handlers = handlers;
}

void dctx_info(void);

#endif
