#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <stdbool.h>

#include "dlog.h"
#include "dconf.h"
#include "dmsgid.h"
#include "dcomp_info.h"
#include "dextension.h"
#include "core/dcontext.h"
#include "core/dworker.h"
#include "core/dsync.h"
#include "channel/chnl_api.h"
#include "channel/sock_proto.h"
#include "lib/cJSON.h"

/* everything the daemon can say about itself. printed by the component that
 * received the request: with no dispatcher module left there is nothing to
 * forward a status query to, and nothing is sent back either, the dump ends up
 * on this process' stdout */
static void dump_status(void)
{
    dctx_info();
    dworker_info();
    dtimer_info();
    dsync_info();

    return ;
}

/* answer the caller instead of printing to our own stdout: a client that waits
 * for a reply must never be left hanging just because the target was wrong.
 * the reply goes through the same component the request came from, so the
 * message id is the one that component subscribed to */
static void reply_error(unsigned int dstid, unsigned int reply_msgid,
    const char *reason)
{
    char buf[160];
    int len = 0;

    len = snprintf(buf, sizeof(buf), "{\"result\":\"error\",\"reason\":\"%s\"}",
        reason);
    if (unlikely(len < 0 || (size_t)len >= sizeof(buf)))
    {
        derror("failed to format error reply\n");
        return ;
    }

    if (unlikely(task_enqueue_by_id(dstid, dstid, reply_msgid,
        (unsigned int)len, buf) != Success))
    {
        derror("failed to queue error reply for[%u]\n", dstid);
    }

    return ;
}

/* a component only makes sense as a routing target if it consumes socket input,
 * and only if it is a fixed component. every uds (and later tcp) client is
 * registered as a dynamic component that carries this very handler, so letting
 * a request target one of them would re-enter the decoder on a component that
 * is already busy and keep posting to itself instead of ever converging */
static bool comp_accepts_socket_input(const struct dcomp *comp)
{
    if (comp->dcompid >= DCOMPID_DYNAMIC_START)
    {
        return false;
    }

    for (unsigned int i = 0; i < comp->handle_num; i++)
    {
        if (comp->handlers[i].msgid == MSGID_INPUT_SOCKET)
        {
            return true;
        }
    }

    return false;
}

int sock_proto_handle_input(unsigned int srcid, unsigned int reply_msgid,
    unsigned int data_size, const char *data)
{
    cJSON *root = NULL;
    cJSON *obj = NULL;
    const char *target = NULL;
    const struct dcomp *dst = NULL;

    if (unlikely(data_size == 0 || data == NULL))
    {
        derror("invalid input data, size[%u], data[%p]\n", data_size, data);
        return -EINVAL;
    }

    // the request is a length delimited record copied into a pool slot whose
    // tail still holds the previous task, so it carries no nul terminator and
    // must be parsed with its length
    root = cJSON_ParseWithLength(data, data_size);
    if (root == NULL)
    {
        derror("invalid input data, size[%u], data[%p]\n", data_size, data);
        return -EINVAL;
    }

    obj = cJSON_GetObjectItem(root, "target");
    if (obj == NULL || obj->valuestring == NULL)
    {
        derror("missing target field, size[%u]\n", data_size);
        cJSON_Delete(root);
        reply_error(srcid, reply_msgid, "missing target");
        return -EINVAL;
    }
    target = obj->valuestring;

    /* answered on this very component instead of being routed: the channel that
     * received it already holds everything needed, and nothing goes back to the
     * caller, the dump lands in this process' stdout */
    if (strcmp(target, SOCK_PROTO_DEBUG_TARGET) == 0)
    {
        dump_status();
        cJSON_Delete(root);
        return Success;
    }

    /* ---- generic route: hand the untouched payload to the named component
     * ---- this layer only resolves the name, it never interprets the command
     * ---- of someone else's protocol */
    dst = find_dcomp_by_name(target);

    if (dst == NULL || dst->dcompid == DCOMPID_RESERVED)
    {
        derror("unknown target[%s], request dropped\n", target);
        cJSON_Delete(root);
        reply_error(srcid, reply_msgid, "unknown target");
        return Fail;
    }

    if (!comp_accepts_socket_input(dst))
    {
        derror("target[%s] can not take socket input\n", target);
        cJSON_Delete(root);
        reply_error(srcid, reply_msgid, "target not routable");
        return Fail;
    }

    cJSON_Delete(root);

    /* srcid is passed through untouched: whoever answers needs it to reach the
     * client that asked, that is the component this request came from */
    if (unlikely(task_enqueue_by_id(srcid, dst->dcompid, MSGID_INPUT_SOCKET,
        data_size, data) != Success))
    {
        derror("route to[%s] failed, %u bytes dropped\n", dst->name, data_size);
        reply_error(srcid, reply_msgid, "target queue full");
        return Fail;
    }

    return Success;
}
