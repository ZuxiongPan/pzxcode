/*
 * memblk: a reserved-memory backed block device with transparent AES-XTS
 * encryption.
 *
 * The block layer logic is the original blk-mq based memblk driver, the
 * crypto part is ported from the former memblkenc driver:
 *   - one XTS data unit per 512 byte sector, the tweak is the sector number
 *   - backing memory always holds ciphertext, reads are decrypted in place
 *   - writes encrypt in place, push the ciphertext out, then restore the
 *     caller's buffer so the page cache never sees transformed data
 */
#include <linux/module.h>
#include <linux/blkdev.h>
#include <linux/blk-mq.h>
#include <linux/platform_device.h>
#include <linux/of_address.h>
#include <linux/of_reserved_mem.h>
#include <linux/scatterlist.h>
#include <linux/crypto.h>
#include <linux/unaligned.h>
#include <crypto/skcipher.h>
#include "kernel/pzxktools.h"
#include "common/uk_netlink.h"

#define MEMBLK_DEVICE_NAME  "memblk"
#define MEMBLK_QUEUE_DEPTH  128
#define MEMBLK_HW_QUEUES    1

#define MEMBLK_CIPHER       "xts(aes)"
#define MEMBLK_KEY_SIZE     32
#define MEMBLK_AES_BLOCK    16
/* one XTS data unit per logical sector, so the tweak is the sector number */
#define MEMBLK_CRYPT_UNIT   SECTOR_SIZE

static const u8 memblk_key[MEMBLK_KEY_SIZE] = "0123456789abcdef0123456789abcdef";

struct memblk_device {
    void __iomem *vaddr;
    resource_size_t phyaddr;
    resource_size_t memsize;
    int major;
    struct gendisk *disk;
    struct blk_mq_tag_set tag_set;
    struct crypto_skcipher *tfm;
};

static struct memblk_device *memblk = NULL;

static int memblk_crypt(struct skcipher_request *req, struct crypto_wait *wait,
                        void *buf, size_t len, sector_t unit, bool encrypt)
{
    struct scatterlist sg;
    u8 tweak[MEMBLK_AES_BLOCK];
    int ret = 0;

    /* XTS tweak is the data unit index as a 128 bit little endian value */
    memset(tweak, 0, sizeof(tweak));
    put_unaligned_le64((u64)unit, tweak);

    sg_init_one(&sg, buf, len);
    skcipher_request_set_callback(req, CRYPTO_TFM_REQ_MAY_BACKLOG,
                        crypto_req_done, wait);
    skcipher_request_set_crypt(req, &sg, &sg, len, tweak);

    ret = encrypt ? crypto_skcipher_encrypt(req) : crypto_skcipher_decrypt(req);

    return crypto_wait_req(ret, wait);
}

/*
 * Move one crypt unit between the caller's buffer and the backing memory.
 * Return 0 on success, negative error code otherwise.
 */
static int memblk_transfer(struct memblk_device *mbd, struct skcipher_request *req,
                           struct crypto_wait *wait, void *buf, size_t len,
                           size_t offset, bool write)
{
    sector_t unit = offset >> SECTOR_SHIFT;
    int ret = 0;

    if (!write)
    {
        memcpy_fromio(buf, mbd->vaddr + offset, len);
        return memblk_crypt(req, wait, buf, len, unit, false);
    }

    ret = memblk_crypt(req, wait, buf, len, unit, true);
    if (ret < 0)
    {
        return ret;
    }

    memcpy_toio(mbd->vaddr + offset, buf, len);

    /* give the plaintext back to the block layer */
    return memblk_crypt(req, wait, buf, len, unit, false);
}

static blk_status_t memblk_queue_rq(struct blk_mq_hw_ctx *hctx,
                                    const struct blk_mq_queue_data *bd)
{
    struct request *rq = bd->rq;
    struct memblk_device *mbd = rq->q->queuedata;
    struct skcipher_request *crypt_req = NULL;
    struct bio_vec bvec;
    struct req_iterator iter;
    size_t offset = blk_rq_pos(rq) << SECTOR_SHIFT;
    bool write = (rq_data_dir(rq) == WRITE);
    blk_status_t ret = BLK_STS_OK;

    DECLARE_CRYPTO_WAIT(wait);

    switch(req_op(rq))
    {
    case REQ_OP_READ:
    case REQ_OP_WRITE:
        break;
    case REQ_OP_FLUSH:
        blk_mq_start_request(rq);
        blk_mq_end_request(rq, BLK_STS_OK);
        return BLK_STS_OK;
    default:
        blk_mq_start_request(rq);
        blk_mq_end_request(rq, BLK_STS_NOTSUPP);
        return BLK_STS_OK;
    }

    /* one skcipher request serves all crypto units of this request */
    crypt_req = skcipher_request_alloc(mbd->tfm, GFP_ATOMIC);
    if(NULL == crypt_req)
    {
        /* do not fail the I/O on a transient allocation failure */
        return BLK_STS_RESOURCE;
    }

    blk_mq_start_request(rq);

    rq_for_each_segment(bvec, rq, iter)
    {
        void *addr = bvec_kmap_local(&bvec);
        void *curr_addr = addr;
        size_t bvec_len = bvec.bv_len;

        while(bvec_len > 0)
        {
            size_t chunk_len = min_t(size_t, bvec_len, MEMBLK_CRYPT_UNIT);

            if(unlikely(offset + chunk_len > mbd->memsize))
            {
                ret = BLK_STS_IOERR;
                break;
            }

            if(memblk_transfer(mbd, crypt_req, &wait, curr_addr,
                               chunk_len, offset, write) < 0)
            {
                pr_err("memblk: crypt failed at sector %llu\n",
                       (unsigned long long)(offset >> SECTOR_SHIFT));
                ret = BLK_STS_IOERR;
                break;
            }

            curr_addr += chunk_len;
            bvec_len -= chunk_len;
            offset += chunk_len;
        }

        kunmap_local(addr);

        if(BLK_STS_OK != ret)
        {
            break;
        }
    }

    skcipher_request_free(crypt_req);
    blk_mq_end_request(rq, ret);

    return BLK_STS_OK;
}

static const struct blk_mq_ops memblk_mq_ops = {
    .queue_rq = memblk_queue_rq,
};

const struct block_device_operations memdisk_fops = {
    .owner = THIS_MODULE,
};

static int memblk_probe(struct platform_device *pdev)
{
    int ret = 0;
    struct device_node *memblk_node = pdev->dev.of_node;
    struct device_node *rsvmem = NULL;
    struct resource res;
    struct queue_limits lim;

    blk_set_stacking_limits(&lim);
    lim.logical_block_size = SECTOR_SIZE;
    lim.physical_block_size = PAGE_SIZE;
    memblk = devm_kzalloc(&pdev->dev, sizeof(struct memblk_device), GFP_KERNEL);
    if(NULL == memblk)
    {
        pr_err("alloc memory block device failed\n");
        return -ENOMEM;
    }

    rsvmem = of_parse_phandle(memblk_node, "memory-region", 0);
    if(NULL == rsvmem)
    {
        pr_err("get reserved memory node for memory block device failed\n");
        return -ENODEV;
    }

    ret = of_address_to_resource(rsvmem, 0, &res);
    of_node_put(rsvmem);

    if(ret < 0)
    {
        pr_err("get reserved memory for memory device failed\n");
        return ret;
    }

    memblk->phyaddr = res.start;
    memblk->memsize = resource_size(&res);
    memblk->vaddr = devm_ioremap(&pdev->dev, memblk->phyaddr, memblk->memsize);
    if(NULL == memblk->vaddr)
    {
        pr_err("ioremap for memory block device failed\n");
        return -ENOMEM;
    }

    memblk->tfm = crypto_alloc_skcipher(MEMBLK_CIPHER, 0, 0);
    if(IS_ERR(memblk->tfm))
    {
        pr_err("alloc %s cipher for %s failed\n", MEMBLK_CIPHER, MEMBLK_DEVICE_NAME);
        return PTR_ERR(memblk->tfm);
    }

    ret = crypto_skcipher_setkey(memblk->tfm, memblk_key, MEMBLK_KEY_SIZE);
    if(ret < 0)
    {
        pr_err("set aes key for %s failed\n", MEMBLK_DEVICE_NAME);
        crypto_free_skcipher(memblk->tfm);
        memblk->tfm = NULL;
        return ret;
    }

    memblk->major = register_blkdev(0, MEMBLK_DEVICE_NAME);
    if(memblk->major < 0)
    {
        pr_err("register %s block device failed\n", MEMBLK_DEVICE_NAME);
        crypto_free_skcipher(memblk->tfm);
        memblk->tfm = NULL;
        return -ENODEV;
    }

    memblk->tag_set.ops = &memblk_mq_ops;
    memblk->tag_set.nr_hw_queues = MEMBLK_HW_QUEUES;
    memblk->tag_set.queue_depth = MEMBLK_QUEUE_DEPTH;
    memblk->tag_set.numa_node = NUMA_NO_NODE;

    ret = blk_mq_alloc_tag_set(&memblk->tag_set);
    if(ret < 0)
    {
        pr_err("alloc tag set for %s failed\n", MEMBLK_DEVICE_NAME);
        unregister_blkdev(memblk->major, MEMBLK_DEVICE_NAME);
        crypto_free_skcipher(memblk->tfm);
        memblk->tfm = NULL;
        return ret;
    }

    memblk->disk = blk_mq_alloc_disk(&memblk->tag_set, &lim, memblk);
    if(IS_ERR(memblk->disk))
    {
        pr_err("failed to allocate disk for %s\n", MEMBLK_DEVICE_NAME);
        ret = PTR_ERR(memblk->disk);
        blk_mq_free_tag_set(&memblk->tag_set);
        unregister_blkdev(memblk->major, MEMBLK_DEVICE_NAME);
        crypto_free_skcipher(memblk->tfm);
        memblk->tfm = NULL;
        return ret;
    }

    memblk->disk->major = memblk->major;
    memblk->disk->first_minor = 0;
    memblk->disk->minors = 1;
    memblk->disk->fops = &memdisk_fops;
    memblk->disk->private_data = memblk;
    snprintf(memblk->disk->disk_name, DISK_NAME_LEN, MEMBLK_DEVICE_NAME);
    
    set_capacity(memblk->disk, memblk->memsize >> SECTOR_SHIFT);

    ret = add_disk(memblk->disk);
    if(ret < 0)
    {
        pr_err("add %s disk failed\n", MEMBLK_DEVICE_NAME);
        put_disk(memblk->disk);
        blk_mq_free_tag_set(&memblk->tag_set);
        unregister_blkdev(memblk->major, MEMBLK_DEVICE_NAME);
        crypto_free_skcipher(memblk->tfm);
        memblk->tfm = NULL;
    }

    pr_info("memblk init ret = %d, block device start address 0x%llx, cipher %s\n",
            ret, (unsigned long long)memblk->vaddr, MEMBLK_CIPHER);
    genl_async_send(USER_MEMBLK_MODNAME, ACT_ADD, MEMBLK_DEVICE_NAME, sizeof(MEMBLK_DEVICE_NAME));

    return ret;
}

static void memblk_remove(struct platform_device *pdev)
{
    genl_async_send(USER_MEMBLK_MODNAME, ACT_REMOVE, MEMBLK_DEVICE_NAME, sizeof(MEMBLK_DEVICE_NAME));
    del_gendisk(memblk->disk);
    put_disk(memblk->disk);
    blk_mq_free_tag_set(&memblk->tag_set);
    unregister_blkdev(memblk->major, MEMBLK_DEVICE_NAME);
    crypto_free_skcipher(memblk->tfm);
    memblk->tfm = NULL;
    pr_info("memory block disk released\n");

    return ;
}

static const struct of_device_id memblk_ids[] = {
    { .compatible = "pzx,memblk" },
    { }
};

static struct platform_driver memblk_drv = {
    .probe = memblk_probe,
    .remove = memblk_remove,
    .driver = {
        .name = "memblk",
        .of_match_table = memblk_ids,
    },
};

module_platform_driver(memblk_drv);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("pzx, pzxiong9865@gmail.com");
MODULE_DESCRIPTION("a memory block driver with AES-XTS encryption");
