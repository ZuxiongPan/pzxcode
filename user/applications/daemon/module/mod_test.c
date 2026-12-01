#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <ctype.h>

#include "dlog.h"
#include "dconf.h"
#include "dmsgid.h"
#include "dextension.h"
#include "dcomp_info.h"
#include "core/dcontext.h"
#include "core/dfuncalls.h"
#include "core/dworker.h"
#include "lib/cJSON.h"

/*
 * module.test -- the routing target for `sendcmd -n`.
 *
 * It exists only so a benchmark has something to hit that is neither the
 * dispatcher nor a product module. By design it does almost nothing: it
 * answers every request with a pong carrying the payload size it received,
 * which is how a client confirms that -s actually reached the daemon.
 *
 * It deliberately does NOT log per request. A printf per packet costs more
 * than the packet itself (the serial console measured 3x slower than a log
 * file), so a per-request print would turn the benchmark into a measurement
 * of stdout. The size is reported once per distinct value instead, which is
 * enough to see a size sweep without flooding the console.
 */

static struct dcomp testmod;

// last size reported, so a sweep prints one line per distinct payload size
static unsigned int test_last_size;
static unsigned int test_total;

static int msg_test_input_sock_handler(const struct dcomp *comp, unsigned int srcid,
    unsigned int data_size, const char *data)
{
    char reply[96];
    unsigned int seq = 0;
    int len = 0;

    if (unlikely(data == NULL || data_size == 0))
    {
        derror("test: empty request\n");
        return -EINVAL;
    }

    test_total++;

    if (data_size != test_last_size)
    {
        dprint("[%s] request size %u bytes\n", comp->name, data_size);
        test_last_size = data_size;
    }

    // the record is length delimited and its pool slot still holds the tail of
    // the previous task, so it is not nul terminated: parse by length
    cJSON *root = cJSON_ParseWithLength(data, data_size);
    if (root != NULL)
    {
        cJSON *cmd = cJSON_GetObjectItem(root, "command");

        if (cmd != NULL && cmd->valuestring != NULL)
        {
            // "ping 42" -> 42; anything without digits stays seq 0
            const char *p = cmd->valuestring;

            while (*p != '\0' && (*p < '0' || *p > '9'))
            {
                p++;
            }
            if (*p != '\0')
            {
                seq = (unsigned int)strtoul(p, NULL, 10);
            }
        }
        cJSON_Delete(root);
    }

    len = snprintf(reply, sizeof(reply),
        "{\"result\":\"pong\",\"seq\":%u,\"recv\":%u}", seq, data_size);
    if (unlikely(len < 0 || (size_t)len >= sizeof(reply)))
    {
        derror("test: reply does not fit\n");
        return Fail;
    }

    // the request carried the uds client as srcid; it becomes our dstid so the
    // reply reaches the socket that asked
    if (unlikely(task_enqueue_by_id(comp->dcompid, srcid, MSGID_UDS_RESPONSE,
        (unsigned int)len, reply) != Success))
    {
        derror("test: reply enqueue failed\n");
        return Fail;
    }

    return Success;
}

static int msg_test_input_genl_handler(const struct dcomp *comp, unsigned int srcid,
    unsigned int data_size, const char *data)
{
    UNUSED(comp);
    UNUSED(srcid);
    static int cnt = 0;

    if (NULL != data && data_size > 0)
    {
        char buf[data_size];
        for (unsigned int i = 0; i < data_size; i++)
        {
            if (!isprint(data[i]))
            {
                buf[i] = '.';
            }
            else
            {
                buf[i] = data[i];
            }
        }
        buf[data_size - 1] = '\0';
        dprint("genl request: [%s], cnt %d\n", buf, cnt);
    }
    cnt++;

    return Success;
}

static const struct msg_handler handlers[] = {
    { .name = "socket_input", .msgid = MSGID_INPUT_SOCKET, .func = msg_test_input_sock_handler },
    { .name = "genl_input", .msgid = MSGID_GENL_ACT_TEST, .func = msg_test_input_genl_handler },
};

static int testmod_init(void)
{
    int ret = Success;

    memset(&testmod, 0, sizeof(testmod));
    dcomp_init(&testmod, ModTestName, ModTestId);
    dcomp_set_handlers(&testmod, ARRAY_SIZE(handlers), handlers);

    ret = dcomp_record_add(&testmod);
    if (unlikely(ret != Success))
    {
        derror("failed to add module[%s] to record\n", ModTestName);
        return ret;
    }

    dprint("[%s] init success, id[%u]\n", testmod.name, testmod.dcompid);
    return ret;
}

static void testmod_exit(void)
{
    dcomp_record_del(&testmod);
    dprint("[%s] exit, handled %u requests\n", testmod.name, test_total);

    return ;
}

DCOMP_INIT_NORMPRIO(testmod_init);
DCOMP_EXIT_NORMPRIO(testmod_exit);
