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

static struct dcomp testmod;

static int msg_test_input_sock_handler(const struct dcomp *comp, unsigned int srcid,
    unsigned int data_size, const char *data)
{
    const char *reply = "{\"result\":\"received\"}";
    static int total = 0;

    if (unlikely(data == NULL || data_size == 0))
    {
        derror("socket receive an empty request\n");
        return -EINVAL;
    }

    total++;
    dprint("socket receive [%s], total %u\n", data, total);

    if (unlikely(task_enqueue_by_id(comp->dcompid, srcid, MSGID_SOCKET_RESPONSE,
        sizeof(reply), reply) != Success))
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

    if (unlikely(data == NULL || data_size == 0))
    {
        derror("genl receive an empty request\n");
        return -EINVAL;
    }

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
    cnt++;
    dprint("genl receive [%s], cnt %d\n", buf, cnt);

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
    dprint("[%s] exit\n", testmod.name);

    return ;
}

DCOMP_INIT_NORMPRIO(testmod_init);
DCOMP_EXIT_NORMPRIO(testmod_exit);
