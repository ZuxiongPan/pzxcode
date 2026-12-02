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

static void dump_status(void)
{
    dctx_info();
    dworker_info();
    dtimer_info();
    dsync_info();

    return ;
}

static void reply_error(unsigned int dstid, unsigned int reply_msgid, const char *reason)
{
    char buf[160];
    int len = 0;

    len = snprintf(buf, sizeof(buf), "{\"result\":\"error\",\"reason\":\"%s\"}", reason);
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

static void reply_ok(unsigned int dstid, unsigned int reply_msgid)
{
    static const char ack[] = "{\"result\":\"ok\"}";

    if (unlikely(task_enqueue_by_id(dstid, dstid, reply_msgid,
        (unsigned int)(sizeof(ack) - 1), ack) != Success))
    {
        derror("failed to queue ack for[%u]\n", dstid);
    }

    return ;
}

int sock_proto_handle_input(unsigned int srcid, unsigned int reply_msgid,
    unsigned int data_size, const char *data)
{
    cJSON *root = NULL;
    cJSON *obj = NULL, *data_item = NULL;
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

    data_item = cJSON_GetObjectItem(root, "data");
    if (!data_item || !cJSON_IsString(data_item) || data_item->valuestring == NULL)
    {
        derror("missing data field for target[%s]\n", target);
        cJSON_Delete(root);
        reply_error(srcid, reply_msgid, "missing data");
        return -EINVAL;
    }

    if (strcmp(target, SOCK_PROTO_DEBUG_TARGET) == 0)
    {
        if (strcmp(data_item->valuestring, "info") == 0)
        {
            dump_status();
        }
        else
        {
            dprint("unrealized debug data[%s]\n", data_item->valuestring);
        }

        cJSON_Delete(root);
        reply_ok(srcid, reply_msgid);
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

    if (unlikely(task_enqueue_by_id(srcid, dst->dcompid, MSGID_INPUT_SOCKET,
        strlen(data_item->valuestring) + 1, data_item->valuestring) != Success))
    {
        derror("route to[%s] failed, %u bytes dropped\n", dst->name, data_size);
        reply_error(srcid, reply_msgid, "task queue full");
        cJSON_Delete(root);
        return Fail;
    }

    cJSON_Delete(root);
    return Success;
}
