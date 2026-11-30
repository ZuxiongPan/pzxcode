#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <stdbool.h>

#include "proto.h"
#include "dlog.h"
#include "dcomp_info.h"
#include "dmsgid.h"
#include "core/dcontext.h"
#include "core/dworker.h"
#include "core/dsync.h"
#include "channel/chnl_api.h"
#include "lib/cJSON.h"

struct str_action {
    const char *name;
    void (*func)(const char *str);
};

static void handle_command(const char *cmd)
{
    if (strcmp(cmd, "info") == 0)
    {
        dctx_info();
        dworker_info();
        dtimer_info();
        dsync_info();
    }
    else
    {
        derror("invalid command, cmd[%s]\n", cmd);
    }

    return ;
}

static void handle_result(const char *res)
{
    UNUSED(res);
    dprint("result: %s\n", res);

    return ;
}

static const struct str_action str_actions[] = {
    { "command", handle_command },
    { "result", handle_result },
    { NULL, NULL }
};

/* answer the caller instead of printing to our own stdout: a client that waits
 * for a reply must never be left hanging just because the target was wrong */
static void reply_text(unsigned int dstid, const char *reason)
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

    if (unlikely(task_enqueue_by_id(ModDispatcherId, dstid,
        MSGID_UDS_RESPONSE, (unsigned int)len, buf) != Success))
    {
        derror("failed to queue error reply for[%u]\n", dstid);
    }

    return ;
}

/* a component only makes sense as a routing target if it consumes socket
 * input; otherwise the task would be dequeued and dropped inside the worker */
static bool comp_accepts_socket_input(const struct dcomp *comp)
{
    for (unsigned int i = 0; i < comp->handle_num; i++)
    {
        if (comp->handlers[i].msgid == MSGID_INPUT_SOCKET)
        {
            return true;
        }
    }

    return false;
}

int msg_socket_input_handler(const struct dcomp *comp, uint32_t srcid,
    unsigned int data_size, const char *data)
{
    UNUSED(comp);
    cJSON *root = NULL;
    cJSON *obj = NULL;
    const char *target = NULL;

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
        reply_text(srcid, "missing target");
        return -EINVAL;
    }
    target = obj->valuestring;

    if (strcmp(target, ModDispatcherName) == 0)
    {
        for (int i = 0; str_actions[i].name != NULL; i++)
        {
            obj = cJSON_GetObjectItem(root, str_actions[i].name);
            if (obj != NULL && obj->valuestring != NULL)
            {
                str_actions[i].func(obj->valuestring);
                break;
            }
        }

        cJSON_Delete(root);
        return Success;
    }

    /* ---- generic route: hand the untouched payload to the named component
     * ---- the dispatcher only looks up the name, it never interprets the
     * command of someone else's protocol */
    const struct dcomp *dst = find_dcomp_by_name(target);

    if (dst == NULL || dst->dcompid == DCOMPID_RESERVED)
    {
        derror("unknown target[%s], request dropped\n", target);
        cJSON_Delete(root);
        reply_text(srcid, "unknown target");
        return Fail;
    }

    if (dst->dcompid == ModDispatcherId || !comp_accepts_socket_input(dst))
    {
        derror("target[%s] can not take socket input\n", target);
        cJSON_Delete(root);
        reply_text(srcid, "target not routable");
        return Fail;
    }

    cJSON_Delete(root);

    /* srcid is passed through untouched: whoever answers needs it to reach the
     * uds client that asked, and the dispatcher is not part of that answer */
    if (unlikely(task_enqueue_by_id(srcid, dst->dcompid, MSGID_INPUT_SOCKET,
        data_size, data) != Success))
    {
        derror("route to[%s] failed, %u bytes dropped\n", dst->name, data_size);
        reply_text(srcid, "target queue full");
        return Fail;
    }

    return Success;
}
