#include <string.h>
#include <stdbool.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>

#include "dlog.h"
#include "dconf.h"
#include "dcomp_info.h"
#include "core/dchannel.h"
#include "core/dworker.h"
#include "core/dcontext.h"

static struct dctx g_ctx;

struct dctx* dctx_instance(void)
{
    return &g_ctx;
}

static inline void dctx_init_check(int judge)
{
    if (unlikely(judge))
    {
        earlylog("daemon context init failed, exit process\n");
        atomic_store(&g_ctx.status, false);
        dctx_destroy();
        exit(EXIT_FAILURE);
    }
}

void dctx_init(void)
{
    int ret = Success;
    struct epoll_event ev;

    memset(&g_ctx, 0, sizeof(struct dctx));
    g_ctx.epfd = -1;
    g_ctx.wakefd = -1;

    atomic_init(&g_ctx.status, false);
    atomic_init(&g_ctx.next_dynamic_id, DCOMPID_DYNAMIC_START);
    pthread_rwlock_init(&g_ctx.id_tb.rwlock, NULL);
    for (unsigned int i = 0; i < COMPREC_HTABLE_SIZE; i++)
    {
        lnode_init(&g_ctx.id_tb.list[i]);
    }

    g_ctx.epfd = epoll_create1(EPOLL_CLOEXEC);
    dctx_init_check(g_ctx.epfd < 0);

    // this eventfd is used to wake epoll_wait up from main thread
    g_ctx.wakefd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    dctx_init_check(g_ctx.wakefd < 0);

    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    // the wake up fd is not a channel, this is the only fd listened with out channel info
    ev.data.ptr = NULL;
    ret = epoll_ctl(g_ctx.epfd, EPOLL_CTL_ADD, g_ctx.wakefd, &ev);
    dctx_init_check(ret != 0);

    atomic_store(&g_ctx.status, true);
    ret = worker_mgr_init();
    dctx_init_check(ret != Success);
    
    dprint("context init success\n");
    return ;
}

void start_dctx_evloop(void)
{
    int nfds = 0;
    struct epoll_event events[EPOLL_EVENTS];

    while (atomic_load(&g_ctx.status))
    {
        nfds = epoll_wait(g_ctx.epfd, events, EPOLL_EVENTS, -1);
        if (nfds < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            derror("epoll_wait failed, errno: %d\n", errno);
            break;
        }
        if (nfds == 0)
        {
            continue;
        }
        
        for (int i = 0; i < nfds; i++)
        {
            struct dchannel *ch = (struct dchannel *)events[i].data.ptr;

            if (ch == NULL)
            {
                // wakeup sentinel: drain the counter and re-check status
                uint64_t cnt = 0;
                (void)!read(g_ctx.wakefd, &cnt, sizeof(cnt));
                continue;
            }

            // read first: a peer that closed right after sending still has its
            // last message pending, and a channel learns about the EOF here
            if ((events[i].events & EPOLLIN) && ch->read_from_out != NULL)
            {
                if (ch->read_from_out(ch) != Success)
                {
                    ddebug("channel[%s] read_from_out failed\n",
                        ch->comp.name == NULL ? "no name" : ch->comp.name);
                }
            }

            if (events[i].events & (EPOLLERR | EPOLLHUP))
            {
                // a peer closing normally raises EPOLLIN|EPOLLHUP too, at this
                // point the channel has already seen the EOF and released
                // itself, so the hook must tolerate being called twice.
                // level triggered: a channel that does not drop its fd would
                // fire on every wakeup, so it has to leave epoll in any case.
                if (ch->on_hangup != NULL)
                {
                    ddebug("channel[%s] hangup, events: 0x%x\n",
                        ch->comp.name == NULL ? "no name" : ch->comp.name,
                        events[i].events);
                    ch->on_hangup(ch);
                }
                else
                {
                    derror("channel[%s] error/hangup without hook, dropping it, events: 0x%x\n",
                        ch->comp.name == NULL ? "no name" : ch->comp.name,
                        events[i].events);
                    dchannel_unregister(ch);
                }
            }
        }
    }
}

void dctx_destroy(void)
{
    worker_mgr_destroy();

    if (g_ctx.wakefd >= 0)
    {
        close(g_ctx.wakefd);
        g_ctx.wakefd = -1;
    }

    if (g_ctx.epfd >= 0)
    {
        close(g_ctx.epfd);
        g_ctx.epfd = -1;
    }

    pthread_rwlock_destroy(&g_ctx.id_tb.rwlock);

    return ;
}

void stop_dctx_evloop(void)
{
    uint64_t one = 1;

    atomic_store(&g_ctx.status, false);

    // epoll_wait may be blocked in another thread, kick it out immediately
    if (g_ctx.wakefd >= 0)
    {
        (void)!write(g_ctx.wakefd, &one, sizeof(one));
    }
}

// DJB2 hash function
static inline unsigned int str_to_key(const char *str)
{
    unsigned int key = 5381;
    for (const char *p = str; *p; p++)
    {
        // char may be signed, a negative value would be sign-extended here
        key = ((key << 5) + key) + (unsigned int)(unsigned char)(*p);
    }
    return key;
}

int dcomp_init(struct dcomp *comp, const char *name, unsigned int id)
{
    if (comp == NULL || name == NULL)
    {
        derror("component/name is invalid\n");
        return Fail;
    }

    // the owner's release() is supposed to drain the mailbox before it unlinks
    // the component from the id table. anything still parked here means that
    // step was skipped: report it under the OLD name, then reclaim as a last
    // resort. silently reclaiming would hide the bug until the pool runs dry
    if (comp->mb_head != NULL)
    {
        derror("component[%s] reused with %u tasks still parked\n",
            comp->name != NULL ? comp->name : "?", comp->mb_count);
        worker_comp_purge(comp);
    }

    // a task a worker already claimed has left the mailbox, so the purge above
    // cannot reach it. refuse the reuse instead of resetting underneath it:
    // losing this slot until that worker returns beats letting a second worker
    // in and breaking one-handler-at-a-time
    if (comp->busy)
    {
        derror("component[%s] reinitialised while busy, slot refused\n",
            comp->name != NULL ? comp->name : "?");
        return Fail;
    }

    if (id == DCOMPID_RESERVED)
    {
        comp->dcompid = atomic_fetch_add(&g_ctx.next_dynamic_id, 1);
    }
    else
    {
        comp->dcompid = id;
    }

    if (unlikely(comp->dcompid == DCOMPID_RESERVED))
    {
        // next_id wrapped around, ids must stay unique inside the record table
        derror("component id space exhausted, name[%s]\n", name);
    }
    comp->name = name;

    // no lock here, and two separate reasons make that safe:
    // 1. a fresh component is built before dcomp_record_add(), so no worker can
    //    find it yet and nobody outside this thread holds the pointer
    // 2. a reused slot must have been unlinked (dcomp_record_del) by its owner
    //    and pre-screened with worker_comp_idle(), so the only field another
    //    thread can still be touching is busy, and it does so exactly once, on
    //    the way out of a handler that has already returned
    // note that "not in the id table" only shields the discovery path, not
    // ownership: it stops new claims, it does not retract a pointer a worker
    // already holds. the day a second reuser appears without those two
    // guarantees, replace this with a locked verify-and-reset instead of
    // relying on the contract
    comp->mb_head = NULL;
    comp->mb_tail = NULL;
    comp->mb_count = 0;
    comp->busy = false;
    lnode_init(&comp->id_node);

    return Success;
}

int dcomp_record_add(struct dcomp *comp)
{
    if (unlikely(comp == NULL || comp->name == NULL))
    {
        derror("component is invalid\n");
        return Fail;
    }

    unsigned int idx = 0;

    pthread_rwlock_wrlock(&g_ctx.id_tb.rwlock);
    idx = comp->dcompid % COMPREC_HTABLE_SIZE;
    list_add_tail(&comp->id_node, &g_ctx.id_tb.list[idx]);
    pthread_rwlock_unlock(&g_ctx.id_tb.rwlock);

    return Success;
}

void dcomp_record_del(struct dcomp *comp)
{
    if (unlikely(comp == NULL || comp->name == NULL))
    {
        derror("component is invalid\n");
        return ;
    }

    pthread_rwlock_wrlock(&g_ctx.id_tb.rwlock);
    list_del(&comp->id_node);
    pthread_rwlock_unlock(&g_ctx.id_tb.rwlock);

    return ;
}

const struct dcomp* find_dcomp_by_id(unsigned int compid)
{
    unsigned int idx = compid % COMPREC_HTABLE_SIZE;
    struct dcomp *tmp = NULL, *comp = NULL;
    struct lnode *node = NULL;
    pthread_rwlock_rdlock(&g_ctx.id_tb.rwlock);
    for (node = g_ctx.id_tb.list[idx].next; node != &g_ctx.id_tb.list[idx]; node = node->next)
    {
        tmp = container_of(node, struct dcomp, id_node);
        if (tmp->dcompid == compid)
        {
            comp = tmp;
            break;
        }
    }
    pthread_rwlock_unlock(&g_ctx.id_tb.rwlock);

    return comp;
}

const struct dcomp* find_dcomp_by_name(const char *name)
{
    unsigned int id = find_fix_dcompid(name);
    const struct dcomp *comp = NULL;

    if (id != DCOMPID_RESERVED)
    {
        comp = find_dcomp_by_id(id);
    }

    return comp;
}

void dctx_info(void)
{
    int bytes = 0;
    struct dcomp *comp = NULL;
    struct lnode *node = NULL;
    char buf[LINUX_PAGE_SIZE];

    bytes += snprintf(buf + bytes, sizeof(buf) - bytes, "----------[Context]----------\nid\thandlers\tname\n");
    pthread_rwlock_rdlock(&g_ctx.id_tb.rwlock);
    for (unsigned int i = 0; i < COMPREC_HTABLE_SIZE; i++)
    {
        for (node = g_ctx.id_tb.list[i].next; node != &g_ctx.id_tb.list[i]; node = node->next)
        {
            comp = container_of(node, struct dcomp, id_node);
            bytes += snprintf(buf + bytes, sizeof(buf) - bytes, "%u\t%u\t\t%s\n",
                comp->dcompid, comp->handle_num, comp->name);
        }
    }
    pthread_rwlock_unlock(&g_ctx.id_tb.rwlock);
    printf("%s", buf);

    return ;
}
