#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdbool.h>
#include <ctype.h>
#include <time.h>
#include <unistd.h>

#include "dlog.h"
#include "dconf.h"
#include "dmsgid.h"
#include "dextension.h"
#include "dcomp_info.h"
#include "core/dcontext.h"
#include "core/dfuncalls.h"
#include "core/dworker.h"
#include "lib/cJSON.h"

#define IO_CHUNK_SIZE       (2 * 1024 * 1024)
#define IO_MB_IN2_MAX           60U
#define PATH_LEN                64

#define IO_RAND_SRC        "/dev/urandom"
#define IO_DEF_OUTFILE         "/var/test.out"

static struct dcomp testmod;
static char io_outfile[PATH_LEN] = IO_DEF_OUTFILE;

static uint64_t now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);

    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

// DJB2 over an explicit length, so a payload does not have to be nul
// terminated and an embedded nul cannot silently shorten the hash
static unsigned int payload_hash(const char *data, unsigned int len)
{
    unsigned int key = 5381;
    unsigned int i = 0;

    for (i = 0; i < len; i++)
    {
        // char may be signed, a negative value would be sign-extended here
        key = ((key << 5) + key) + (unsigned int)(unsigned char)data[i];
    }

    return key;
}

static int io_run(int mb_in2)
{
    int ret = 0, i = 0;
    char *buf = calloc(1, IO_CHUNK_SIZE);
    if (unlikely(buf == NULL))
    {
        derror("test: malloc failed\n");
        return ret;
    }

    int sfd = open(IO_RAND_SRC, O_RDONLY);
    if (unlikely(sfd < 0))
    {
        derror("test: open %s failed, errno: %d\n", IO_RAND_SRC, errno);
        free(buf);
        return ret;
    }

    int dfd = open(io_outfile, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (unlikely(dfd < 0))
    {
        derror("test: open %s failed, errno: %d\n", io_outfile, errno);
        close(sfd);
        free(buf);
        return ret;
    }

    for (i = 0; i < mb_in2; i++)
    {
        ret = read(sfd, buf, IO_CHUNK_SIZE);
        if (unlikely(ret < 0))
        {
            derror("test: read from %s failed, errno: %d\n", IO_RAND_SRC, errno);
            fsync(dfd);
            close(sfd);
            close(dfd);
            free(buf);
            return ret;
        }
        lseek(dfd, 0, SEEK_SET);
        ret = write(dfd, buf, ret);
        if (unlikely(ret < 0))
        {
            derror("test: write to %s failed, errno: %d\n", io_outfile, errno);
            fsync(dfd);
            close(sfd);
            close(dfd);
            free(buf);
            return ret;
        }
    }

    ret = i;
    fsync(dfd);
    free(buf);
    close(dfd);
    close(sfd);
    return ret;
}

static int msg_test_input_sock_handler(const struct dcomp *comp, unsigned int srcid,
    unsigned int data_size, const char *data)
{
    static unsigned int total = 0;
    char reply[192];
    unsigned int len = 0;
    unsigned int hash = 0;
    int mb_in2 = 0;
    int rlen = 0;
    int ret = 0;

    if (unlikely(data == NULL || data_size == 0))
    {
        derror("test: socket receive an empty request\n");
        return -EINVAL;
    }

    // sock_proto appends a nul, and only the bytes before it are the payload
    len = data_size;
    if (data[len - 1U] == '\0')
    {
        len--;
    }
    if (unlikely(len == 0U))
    {
        derror("test: socket receive an empty payload\n");
        return -EINVAL;
    }

    hash = payload_hash(data, len);
    mb_in2 = hash % IO_MB_IN2_MAX + 1;

    uint64_t start = now_ns();
    ret = io_run(mb_in2);
    uint64_t end = now_ns();

    if (unlikely(ret != mb_in2))
    {
        rlen = snprintf(reply, sizeof(reply),
            "{\"reply\":\"io failed\",\"written\":\"%dMB\",\"time\":\"%llums\",\"hash\":\"0x%08x\"}",
            ret * 2, (end - start) / 1000000ULL, hash);
        if (unlikely(rlen < 0 || (size_t)rlen >= sizeof(reply)))
        {
            derror("test: reply overflow\n");
            return Fail;
        }
    }
    else
    {
        total++;
        rlen = snprintf(reply, sizeof(reply),
            "{\"reply\":\"io success\",\"written\":\"%dMB\",\"time\":\"%llums\",\"hash\":\"0x%08x\"}",
            ret * 2, (end - start) / 1000000ULL, hash);
        if (unlikely(rlen < 0 || (size_t)rlen >= sizeof(reply)))
        {
            derror("test: reply overflow\n");
            return Fail;
        }
    }

    if (unlikely(task_enqueue_by_id(comp->dcompid, srcid, MSGID_SOCKET_RESPONSE,
        (unsigned int)rlen + 1U, reply) != Success))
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
        if (!isprint((unsigned char)data[i]))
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

static int msg_test_input_memblk_reg_handler(const struct dcomp *comp, unsigned int srcid,
    unsigned int data_size, const char *data)
{
    UNUSED(comp);
    UNUSED(srcid);

    if (unlikely(data == NULL || data_size == 0))
    {
        derror("memblk_reg receive an empty request\n");
        return -EINVAL;
    }

    snprintf(io_outfile, sizeof(io_outfile), "%s/test.out", data);
    dprint("test: output file switched to %s\n", io_outfile);

    return Success;
}

static int msg_test_input_memblk_remove_handler(const struct dcomp *comp, unsigned int srcid,
    unsigned int data_size, const char *data)
{
    UNUSED(comp);
    UNUSED(srcid);

    if (unlikely(data == NULL || data_size == 0))
    {
        derror("memblk_del receive an empty request\n");
        return -EINVAL;
    }

    // compare on the prefix only: strstr would also match a mount point that
    // happens to appear in the middle of the path
    if (strncmp(io_outfile, data, data_size) == 0)
    {
        snprintf(io_outfile, sizeof(io_outfile), "%s", IO_DEF_OUTFILE);
    }

    return Success;
}

static const struct msg_handler handlers[] = {
    { .name = "socket_input", .msgid = MSGID_INPUT_SOCKET, .func = msg_test_input_sock_handler },
    { .name = "genl_input", .msgid = MSGID_GENL_ACT_TEST, .func = msg_test_input_genl_handler },
    { .name = "memblk_reg", .msgid = MSGID_TEST_INNER_MSG1, .func = msg_test_input_memblk_reg_handler },
    { .name = "memblk_del", .msgid = MSGID_TEST_INNER_MSG2, .func = msg_test_input_memblk_remove_handler },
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
