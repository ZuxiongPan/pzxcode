#include "qemu/osdep.h"
#include "qemu/units.h"
#include "qemu/timer.h"
#include "qemu/log.h"
#include "qemu/notify.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "qobject/qlist.h"
#include "hw/boards.h"
#include "hw/qdev-clock.h"
#include "hw/arm/boot.h"
#include "hw/sd/sd.h"
#include "hw/char/pl011.h"
#include "hw/ssi/ssi.h"
#include "hw/loader.h"
#include "hw/sysbus.h"
#include "hw/irq.h"
#include "hw/qdev-properties.h"
#include "migration/vmstate.h"
#include "target/arm/cpu.h"
#include "hw/arm/bsa.h"
#include "system/runstate.h"
#include "system/system.h"
#include "system/blockdev.h"
#include "system/block-backend.h"
#include "hw/arm/machines-qom.h"
#include "hw/intc/arm_gicv3.h"
#include "hw/intc/arm_gicv3_common.h"
#include "net/net.h"

#include <errno.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

//#define pzxdebug(fmt, ...) qemu_log("[pzx] " fmt, ##__VA_ARGS__)
#define pzxdebug(fmt, ...)

#define MAX_CPUS 4
#define SPI0_SOCK_PATH "/tmp/spi0.sock"
#define UDS_TIMEOUT_VAL 3000

#define TYPE_PZX_MACHINE MACHINE_TYPE_NAME("pzx")
OBJECT_DECLARE_SIMPLE_TYPE(PzxMachineState, PZX_MACHINE)

// debug data structure
enum {
    BTN_ENTER = 0,
    BTN_ESCAPE,
    BTN_MAX,
};

typedef struct {
    qemu_irq gpio[BTN_MAX];
    uint32_t pressed;   // bit mask
    QEMUTimer *timer;
} btn_info;

// machine state
struct PzxMachineState {
    MachineState parent;

    ARMCPU *cpu[MAX_CPUS];
    DeviceState *gic;
    Clock *refclk24m;
    MemoryRegion mrom;  // store bootcode
    MemoryRegion sram;
    MemoryRegion dram;

    // gpio button
    btn_info btn;
};

// self-defined device state
#define TYPE_PZX_SYSCTL "pzx-sysctl"
OBJECT_DECLARE_SIMPLE_TYPE(PzxSysctlState, PZX_SYSCTL)

struct PzxSysctlState {
    SysBusDevice parent;
    MemoryRegion iomem;
};

// SPI proxy device (forwards SPI bus traffic to external Python process)
#define TYPE_PZX_SPI_PROXY "pzx-spi-proxy"
OBJECT_DECLARE_SIMPLE_TYPE(PzxSpiProxyState, PZX_SPI_PROXY)

#define PZX_SPI_PROXY_SOF       0xA5
#define PZX_SPI_PROXY_RSP_SOF   0x5A
#define PZX_SPI_PROXY_OP_CS     0x01
#define PZX_SPI_PROXY_OP_XFER   0x02
#define PZX_SPI_PROXY_OP_TRIM   0x04

/*
 * Batch transfer parameters.
 *
 * A synchronous socket round-trip per SPI byte starves the guest: writing
 * one page means >2000 round-trips and a multi-millisecond stall on every
 * page, which shows up as "hrtimer: interrupt took ..." warnings.  Instead:
 *
 *  - Commands that never drive MISO (write enable, program load, page read,
 *    block erase, ...) are buffered here and answered with 0xFF immediately,
 *    then flushed to the model as one burst when the buffer fills up or
 *    when CS is deasserted.
 *  - READ FROM CACHE streams are fetched ahead in PZX_SPI_READ_CHUNK blocks
 *    (one whole page cache) using speculative dummy bytes; the bytes the
 *    master never clocks are dropped again with OP_TRIM right before CS is
 *    deasserted, so the model's per-transaction TX/RX log stays byte-exact.
 *  - GET FEATURE (0x0F) is merged into one round-trip per status poll.
 *
 * Batching matters because every synchronous wait blocks the QEMU vCPU (and
 * therefore guest interrupt delivery) for as long as the Python model takes
 * to answer: one wait per page instead of thousands keeps the guest smooth.
 */
#define PZX_SPI_BATCH_MAX       4096
#define PZX_SPI_READ_CHUNK      2112  /* whole page cache (2048 + 64 OOB) */

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

/* How the current CS transaction is handled on the wire. */
enum {
    PZX_TXN_DIRECT = 0,   /* one round-trip per byte (READ ID, ...) */
    PZX_TXN_BATCH_FF,     /* MISO is always 0xFF, buffer MOSI bytes */
    PZX_TXN_CACHE_READ,   /* READ FROM CACHE: stream with read-ahead */
    PZX_TXN_GET_FEATURE,  /* 0x0F: cmd + reg glued together, one reply */
};

struct PzxSpiProxyState {
    SSIPeripheral parent_obj;

    int listen_fd;
    int client_fd;
    bool cs_active;
    Notifier exit_notifier;

    /* per-CS-transaction batching state */
    int      txn_mode;
    uint8_t  txn_cmd;
    uint32_t txn_bytes;
    uint8_t  tx_buf[PZX_SPI_BATCH_MAX];
    size_t   tx_len;
    uint8_t  rx_buf[PZX_SPI_READ_CHUNK];
    size_t   rx_len;
    size_t   rx_pos;
    uint8_t  feature_rx;  /* cached GET FEATURE data byte */

    /* scratch buffers for one batched round-trip (no stack bloat) */
    uint8_t  req_buf[PZX_SPI_BATCH_MAX * 3];
    uint8_t  rsp_buf[PZX_SPI_BATCH_MAX * 2];
    uint8_t  miso_buf[PZX_SPI_BATCH_MAX];
};

/*
 * Commands that never return data on MISO: the flash only latches
 * command/address/data-in and keeps MISO high (0xFF).  Returning 0xFF
 * locally and forwarding the bytes later is indistinguishable from a
 * byte-by-byte exchange, and matches what the Python model returns for
 * every byte of these transactions.
 */
static bool pzx_spi_proxy_is_write_cmd(uint8_t cmd)
{
    switch (cmd) {
    case 0x06: /* WRITE ENABLE */
    case 0x04: /* WRITE DISABLE */
    case 0xFF: /* RESET */
    case 0x1F: /* SET FEATURE */
    case 0x13: /* PAGE READ */
    case 0x10: /* PROGRAM EXECUTE */
    case 0xD8: /* BLOCK ERASE */
    case 0x02: /* PROGRAM LOAD */
    case 0x84: /* PROGRAM LOAD RANDOM */
        return true;
    default:
        return false;
    }
}

static void pzx_spi_proxy_exit_cleanup(Notifier *notifier, void *data)
{
    unlink(SPI0_SOCK_PATH);
}

enum {
    ID_MROM = 0,
    ID_SRAM,
    ID_UART0,
    ID_UART1,
    ID_SD,
    ID_SYSCTL,
    ID_VIRTIO_NET,
    ID_GPIO,
    ID_SPI0,
    ID_GIC_DIST,
    ID_GIC_REDIST,
    ID_DRAM,
};

#define IRQ_GPIO 0
#define IRQ_VIRTIO_NET 1
#define IRQ_SD 2
#define IRQ_SPI0 3
#define IRQ_UART0 16
#define IRQ_UART1 17

static const MemMapEntry pzx_memmap[] = {
    [ID_MROM] = { 0x00000000, 0x00080000 },
    [ID_SRAM] = { 0x00100000, 0x00200000 },
    [ID_UART0] = { 0x00400000, 0x00001000 },
    [ID_UART1] = { 0x00401000, 0x00001000 },
    [ID_SD] = { 0x00500000, 0x0001000 },
    [ID_SYSCTL] = { 0x00600000, 0x00001000 },
    [ID_VIRTIO_NET] = { 0x00700000, 0x00000200 },
    [ID_GPIO] = { 0x00800000, 0x00001000 },
    [ID_SPI0] = { 0x00900000, 0x00001000 },
    [ID_GIC_DIST] = { 0x01000000, 0x00010000 },
    [ID_GIC_REDIST] = { 0x01040000, 0x00080000 },
    [ID_DRAM] = { 0x80000000, 0x08000000 },
};

extern const unsigned char bootcode[];
extern const int bootcode_size;

// self-defined devices realization

// sysctl device
static uint64_t pzx_sysctl_read(void *opaque, hwaddr addr, unsigned size)
{
    return 0xffffffffffffffff;
}

static void pzx_sysctl_write(void *opaque, hwaddr addr, uint64_t value, unsigned size)
{
    switch (addr)
    {
        case 0x0:
            // whatever value is written to this register, we just reset the system
            qemu_system_reset_request(SHUTDOWN_CAUSE_GUEST_RESET);
            break;
        default:
            break;
    }

    return ;
}

static const MemoryRegionOps pzx_sysctl_ops = {
    .read = pzx_sysctl_read,
    .write = pzx_sysctl_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
};

static void pzx_sysctl_init(Object *obj)
{
    PzxSysctlState *state = PZX_SYSCTL(obj);
    SysBusDevice *dev = SYS_BUS_DEVICE(obj);

    memory_region_init_io(&state->iomem, obj, &pzx_sysctl_ops,
            state, "pzx-sysctl", 0x1000);
    sysbus_init_mmio(dev, &state->iomem);
}

// pzx-spi-proxy device
static bool pzx_spi_proxy_write_all(int fd, const uint8_t *buf, size_t len)
{
    size_t done = 0;

    while (done < len)
    {
        ssize_t ret = send(fd, buf + done, len - done, MSG_NOSIGNAL);

        if (ret < 0 && errno == EINTR)
        {
            continue;
        }
        if (ret <= 0)
        {
            return false;
        }
        done += ret;
    }

    return true;
}

static bool pzx_spi_proxy_read_all(int fd, uint8_t *buf, size_t len)
{
    size_t done = 0;

    while (done < len)
    {
        ssize_t ret = recv(fd, buf + done, len - done, 0);

        if (ret < 0 && errno == EINTR)
        {
            continue;
        }

        if (ret <= 0)
        {
            return false;
        }
        done += ret;
    }

    return true;
}

static void pzx_spi_proxy_drop_client(PzxSpiProxyState *s, const char *reason)
{
    if (s->client_fd >= 0)
    {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "pzx-spi-proxy: closing Python connection: %s\n",
                      reason);
        close(s->client_fd);
        s->client_fd = -1;
    }
}

static bool pzx_spi_proxy_send_cs(PzxSpiProxyState *s)
{
    uint8_t frame[3] = {
        PZX_SPI_PROXY_SOF,
        PZX_SPI_PROXY_OP_CS,
        s->cs_active ? 0x00 : 0x01,
    };

    if (s->client_fd < 0)
    {
        return false;
    }

    if (!pzx_spi_proxy_write_all(s->client_fd, frame, sizeof(frame)))
    {
        pzx_spi_proxy_drop_client(s, "failed to send CS event");
        return false;
    }

    return true;
}

/*
 * Wait for a Python client on the listening socket and accept it.
 * timeout_ms < 0 means wait forever.
 */
static bool pzx_spi_proxy_accept_client(PzxSpiProxyState *s, int timeout_ms)
{
    struct pollfd pfd = {
        .fd = s->listen_fd,
        .events = POLLIN,
    };
    struct timeval tv = { 0 };
    int ret;
    int fd;

    do
    {
        ret = poll(&pfd, 1, timeout_ms);
    } while (ret < 0 && errno == EINTR);

    if (ret == 0)
    {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "pzx-spi-proxy: no Python client connected to %s "
                      "within %d ms\n",
                      SPI0_SOCK_PATH, timeout_ms);
        return false;
    }
    if (ret < 0 || !(pfd.revents & POLLIN))
    {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "pzx-spi-proxy: poll() on listening socket failed: %s\n",
                      ret < 0 ? strerror(errno) : "unexpected poll event");
        return false;
    }

    do
    {
        fd = accept(s->listen_fd, NULL, NULL);
    } while (fd < 0 && errno == EINTR);

    if (fd < 0)
    {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "pzx-spi-proxy: accept() failed: %s\n",
                      strerror(errno));
        return false;
    }

    tv.tv_sec = UDS_TIMEOUT_VAL / 1000;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0)
    {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "pzx-spi-proxy: cannot set socket timeout: %s\n",
                      strerror(errno));
        close(fd);
        return false;
    }

    s->client_fd = fd;
    qemu_log("pzx-spi-proxy: Python client connected\n");

    if (!pzx_spi_proxy_send_cs(s))
    {
        return false;
    }

    return true;
}

static bool pzx_spi_proxy_ensure_client(PzxSpiProxyState *s)
{
    if (s->client_fd >= 0)
    {
        return true;
    }

    return pzx_spi_proxy_accept_client(s, UDS_TIMEOUT_VAL);
}

/*
 * Send a burst of MOSI bytes to the Python model in one round-trip and
 * collect the MISO bytes.  The wire format is unchanged: the burst is a
 * run of ordinary 3-byte XFER frames followed by the matching run of
 * 2-byte responses; only the number of socket syscalls / Python wake-ups
 * shrinks from n to one.  On any error the client is dropped and the
 * caller answers 0xFF.
 */
static bool pzx_spi_proxy_xfer_batch(PzxSpiProxyState *s,
                                     const uint8_t *mosi, uint8_t *miso,
                                     size_t n)
{
    uint8_t *req = s->req_buf;
    uint8_t *rsp = s->rsp_buf;
    size_t i;

    if (n == 0)
    {
        return true;
    }
    g_assert(n <= PZX_SPI_BATCH_MAX);

    for (i = 0; i < n; i++)
    {
        req[i * 3 + 0] = PZX_SPI_PROXY_SOF;
        req[i * 3 + 1] = PZX_SPI_PROXY_OP_XFER;
        req[i * 3 + 2] = mosi[i];
    }

    if (!pzx_spi_proxy_ensure_client(s))
    {
        return false;
    }

    if (!pzx_spi_proxy_write_all(s->client_fd, req, n * 3) ||
        !pzx_spi_proxy_read_all(s->client_fd, rsp, n * 2))
    {
        pzx_spi_proxy_drop_client(s, "SPI batch transfer I/O failed");
        return false;
    }

    for (i = 0; i < n; i++)
    {
        if (rsp[i * 2] != PZX_SPI_PROXY_RSP_SOF)
        {
            qemu_log_mask(LOG_GUEST_ERROR,
                          "pzx-spi-proxy: invalid response header 0x%02x\n",
                          rsp[i * 2]);
            pzx_spi_proxy_drop_client(s, "invalid response header");
            return false;
        }
        if (miso)
        {
            miso[i] = rsp[i * 2 + 1];
        }
    }

    return true;
}

/* Push buffered MOSI bytes to the model as one burst. */
static bool pzx_spi_proxy_flush_tx(PzxSpiProxyState *s)
{
    bool ok;

    if (s->tx_len == 0)
    {
        return true;
    }
    if (!pzx_spi_proxy_ensure_client(s))
    {
        s->tx_len = 0;
        return false;
    }
    ok = pzx_spi_proxy_xfer_batch(s, s->tx_buf, NULL, s->tx_len);
    s->tx_len = 0;
    return ok;
}

/*
 * Drop the trailing bytes of a READ FROM CACHE read-ahead that the master
 * never clocked, so the model's per-transaction TX/RX log stays exactly
 * what was on the wire.
 */
static void pzx_spi_proxy_send_trim(PzxSpiProxyState *s, size_t count)
{
    while (count > 0 && s->client_fd >= 0)
    {
        uint8_t frame[3] = {
            PZX_SPI_PROXY_SOF,
            PZX_SPI_PROXY_OP_TRIM,
            count > 255 ? 255 : (uint8_t)count,
        };

        if (!pzx_spi_proxy_write_all(s->client_fd, frame, sizeof(frame)))
        {
            pzx_spi_proxy_drop_client(s, "failed to send trim");
            return;
        }
        count -= frame[2];
    }
}

static void pzx_spi_proxy_reset_txn(PzxSpiProxyState *s)
{
    s->txn_mode = PZX_TXN_DIRECT;
    s->txn_cmd = 0;
    s->txn_bytes = 0;
    s->tx_len = 0;
    s->rx_len = 0;
    s->rx_pos = 0;
    s->feature_rx = 0xff;
}

/*
 * Start the data phase of READ FROM CACHE: send the command/column/dummy
 * bytes still sitting in tx_buf together with a read-ahead chunk of
 * speculative dummy bytes, all in one round-trip.  The dummy value is
 * 0x00, which is also what the Linux spi-pl022 driver clocks out while
 * reading.
 */
static void pzx_spi_proxy_cache_refill(PzxSpiProxyState *s)
{
    size_t hlen = s->tx_len;
    size_t total = hlen + PZX_SPI_READ_CHUNK;

    s->rx_len = 0;
    s->rx_pos = 0;

    g_assert(total <= PZX_SPI_BATCH_MAX);
    memset(s->tx_buf + hlen, 0x00, PZX_SPI_READ_CHUNK);

    if (!pzx_spi_proxy_xfer_batch(s, s->tx_buf, s->miso_buf, total))
    {
        s->tx_len = 0;
        return;
    }

    s->tx_len = 0;
    memcpy(s->rx_buf, s->miso_buf + hlen, PZX_SPI_READ_CHUNK);
    s->rx_len = PZX_SPI_READ_CHUNK;
    s->rx_pos = 0;
}

static void pzx_spi_proxy_realize(SSIPeripheral *ssidev, Error **errp)
{
    PzxSpiProxyState *s = PZX_SPI_PROXY(ssidev);
    struct sockaddr_un addr = { 0 };
    int fd;

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
    {
        error_setg_errno(errp, errno,
                         "pzx-spi-proxy: socket() failed");
        return;
    }

    addr.sun_family = AF_UNIX;
    g_strlcpy(addr.sun_path, SPI0_SOCK_PATH, sizeof(addr.sun_path));

    if (unlink(SPI0_SOCK_PATH) < 0 && errno != ENOENT)
    {
        error_setg_errno(errp, errno,
                         "pzx-spi-proxy: unlink(%s) failed",
                         SPI0_SOCK_PATH);
        close(fd);
        return;
    }

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
    {
        error_setg_errno(errp, errno,
                         "pzx-spi-proxy: bind(%s) failed",
                         SPI0_SOCK_PATH);
        close(fd);
        return;
    }
    if (listen(fd, 1) < 0)
    {
        error_setg_errno(errp, errno,
                         "pzx-spi-proxy: listen() failed");
        close(fd);
        unlink(SPI0_SOCK_PATH);
        return;
    }

    s->listen_fd = fd;
    qemu_add_exit_notifier(&s->exit_notifier);

    /*
     * Block machine initialization until the external Python SPI device
     * model is up and connected, so the guest never starts before the
     * emulated SPI NAND is ready.
     */
    qemu_log("pzx-spi-proxy: waiting for Python client on %s ...\n",
             SPI0_SOCK_PATH);
    if (!pzx_spi_proxy_accept_client(s, -1))
    {
        error_setg(errp, "pzx-spi-proxy: failed to accept Python client");
        close(fd);
        s->listen_fd = -1;
        unlink(SPI0_SOCK_PATH);
        return;
    }
}

static int pzx_spi_proxy_set_cs(SSIPeripheral *ssidev, bool cs_level)
{
    PzxSpiProxyState *s = PZX_SPI_PROXY(ssidev);
    bool asserted = !cs_level;

    if (asserted)
    {
        pzx_spi_proxy_reset_txn(s);
        s->cs_active = true;
        if (s->client_fd >= 0)
        {
            pzx_spi_proxy_send_cs(s);
        }
        return 0;
    }

    /* CS deasserted: finish the transaction in order. */
    if (s->client_fd < 0)
    {
        s->cs_active = false;
        pzx_spi_proxy_reset_txn(s);
        return 0;
    }

    /* 1. bytes the model has not seen yet (buffered write/control bytes) */
    pzx_spi_proxy_flush_tx(s);

    /* 2. bytes we prefetched but the master never clocked */
    if (s->rx_len > s->rx_pos)
    {
        pzx_spi_proxy_send_trim(s, s->rx_len - s->rx_pos);
    }

    /* 3. close the transaction (the model logs the TX/RX dump here) */
    s->cs_active = false;
    pzx_spi_proxy_send_cs(s);
    pzx_spi_proxy_reset_txn(s);

    return 0;
}

static uint32_t pzx_spi_proxy_transfer(SSIPeripheral *ssidev, uint32_t value)
{
    PzxSpiProxyState *s = PZX_SPI_PROXY(ssidev);
    uint8_t mosi = value & 0xff;
    uint32_t idx;

    if (!s->cs_active)
    {
        /* Not selected: the model ignores these bytes and answers 0xFF. */
        return 0xff;
    }

    idx = s->txn_bytes;

    if (idx == 0)
    {
        s->txn_cmd = mosi;
        if (pzx_spi_proxy_is_write_cmd(mosi))
        {
            s->txn_mode = PZX_TXN_BATCH_FF;
        }
        else if (mosi == 0x0B || mosi == 0x03)
        {
            s->txn_mode = PZX_TXN_CACHE_READ;
        }
        else if (mosi == 0x0F)
        {
            s->txn_mode = PZX_TXN_GET_FEATURE;
        }
        else
        {
            s->txn_mode = PZX_TXN_DIRECT;
        }
    }
    s->txn_bytes = idx + 1;

    switch (s->txn_mode)
    {
    case PZX_TXN_BATCH_FF:
        /* MISO stays 0xFF; the model receives these bytes at flush time. */
        s->tx_buf[s->tx_len++] = mosi;
        if (s->tx_len == PZX_SPI_BATCH_MAX)
        {
            pzx_spi_proxy_flush_tx(s);
        }
        return 0xff;

    case PZX_TXN_CACHE_READ:
    {
        /* 0x0B: cmd + 2-byte column + 1 dummy; 0x03: cmd + 2-byte column */
        uint32_t hdr = (s->txn_cmd == 0x0B) ? 4 : 3;

        if (idx < hdr)
        {
            s->tx_buf[s->tx_len++] = mosi;
            return 0xff;
        }
        if (s->rx_pos == s->rx_len)
        {
            pzx_spi_proxy_cache_refill(s);
            if (s->rx_len == 0)
            {
                return 0xff;
            }
        }
        return s->rx_buf[s->rx_pos++];
    }

    case PZX_TXN_GET_FEATURE:
    {
        /* 0x0F cmd, 1-byte register address, then the value: MISO is 0xFF
         * for the first two bytes (the model answers the reg address with
         * 0xFF and repeats the register value for any further clock). */
        if (idx < 2)
        {
            s->tx_buf[s->tx_len++] = mosi;
            return 0xff;
        }
        if (idx == 2)
        {
            uint8_t rx[3];

            s->tx_buf[s->tx_len++] = mosi;
            g_assert(s->tx_len == 3);
            if (pzx_spi_proxy_xfer_batch(s, s->tx_buf, rx, 3))
            {
                s->feature_rx = rx[2];
            }
            s->tx_len = 0;
            return s->feature_rx;
        }
        return s->feature_rx;
    }

    case PZX_TXN_DIRECT:
    default:
    {
        uint8_t rx = 0xff;

        pzx_spi_proxy_xfer_batch(s, &mosi, &rx, 1);
        return rx;
    }
    }
}

static void pzx_spi_proxy_unrealize(DeviceState *dev)
{
    PzxSpiProxyState *s = PZX_SPI_PROXY(dev);

    pzx_spi_proxy_drop_client(s, "device unrealized");
    if (s->listen_fd >= 0)
    {
        close(s->listen_fd);
        s->listen_fd = -1;
    }

    unlink(SPI0_SOCK_PATH);
}

static void pzx_spi_proxy_instance_init(Object *obj)
{
    PzxSpiProxyState *s = PZX_SPI_PROXY(obj);

    s->listen_fd = -1;
    s->client_fd = -1;
    s->cs_active = false;
    s->exit_notifier.notify = pzx_spi_proxy_exit_cleanup;
    pzx_spi_proxy_reset_txn(s);
}

static void pzx_spi_proxy_class_init(ObjectClass *klass, const void *data)
{
    SSIPeripheralClass *ssc = SSI_PERIPHERAL_CLASS(klass);
    DeviceClass *dc = DEVICE_CLASS(klass);

    ssc->realize = pzx_spi_proxy_realize;
    ssc->set_cs = pzx_spi_proxy_set_cs;
    ssc->transfer = pzx_spi_proxy_transfer;
    ssc->cs_polarity = SSI_CS_LOW;

    dc->unrealize = pzx_spi_proxy_unrealize;
}

static const TypeInfo pzx_spi_proxy_type_info = {
    .name = TYPE_PZX_SPI_PROXY,
    .parent = TYPE_SSI_PERIPHERAL,
    .instance_size = sizeof(PzxSpiProxyState),
    .instance_init = pzx_spi_proxy_instance_init,
    .class_init = pzx_spi_proxy_class_init,
};

// qemu gpio button code
static void pzx_btn_release_cb(void *opaque)
{
    PzxMachineState *state = opaque;

    pzxdebug("[time out: mask=%u, pressed=%u]\n", state->btn.pressed, state->btn.pressed);
    if (state->btn.pressed == 0)
    {
        return ;
    }

    state->btn.pressed = 0;
    for (int i = 0; i < BTN_MAX; i++)
    {
        qemu_set_irq(state->btn.gpio[i], 1);
    }
}

static void pzx_set_btn_press_ms(Object *obj, const char *val, Error **errp)
{
    //val format: mask@duration
    PzxMachineState *state = PZX_MACHINE(obj);
    unsigned int mask;
    unsigned int duration;

    if (state->btn.pressed || !state->btn.timer)
    {
        error_setg(errp, "pzx: is pressing or timer is not initialized");
        return ;
    }

    if (val == NULL)
    {
        error_setg(errp, "pzx: invalid command");
        return ;
    }

    int ret = sscanf(val, "%u@%u", &mask, &duration);
    if (ret != 2 || duration < 10 || duration > 10000)
    {
        error_setg(errp, "pzx: invalid command");
        return ;
    }

    pzxdebug("[btn press: mask=%u, duration=%u]\n", mask, duration);
    timer_del(state->btn.timer);
    state->btn.pressed = mask;
    for (int i = 0; i < BTN_MAX; i++)
    {
        int level = (mask & (1 << i)) ? 0x0 : 0x1;
        pzxdebug("[btn press: btn=%d, level=%d]\n", i, level);
        qemu_set_irq(state->btn.gpio[i], level);
    }
    timer_mod(state->btn.timer, qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + duration);
}

// board code
static void pzx_machine_init(MachineState *machine)
{
    PzxMachineState *state = PZX_MACHINE(machine);
    MemoryRegion *sysmem = get_system_memory();
    int i = 0;

    while (i < machine->smp.cpus)
    {
        Object *cpuobj = object_new(ARM_CPU_TYPE_NAME("cortex-a53"));
        object_property_set_int(cpuobj, "mp-affinity", i, &error_fatal);
        object_property_set_bool(cpuobj, "start-powered-off", i != 0, &error_fatal);
        object_property_set_int(cpuobj, "psci-conduit", QEMU_PSCI_CONDUIT_SMC, &error_fatal);
        CPU(cpuobj)->cpu_index = i;
        state->cpu[i] = ARM_CPU(cpuobj);
        qdev_realize(DEVICE(state->cpu[i]), NULL, &error_fatal);
        i++;
    }

    memory_region_init_rom(&state->mrom, NULL, "pzx.mrom",
            pzx_memmap[ID_MROM].size, &error_fatal);
    memory_region_add_subregion(sysmem, pzx_memmap[ID_MROM].base, &state->mrom);

    memory_region_init_ram(&state->sram, NULL, "pzx.sram",
            pzx_memmap[ID_SRAM].size, &error_fatal);
    memory_region_add_subregion(sysmem, pzx_memmap[ID_SRAM].base, &state->sram);

    memory_region_init_ram(&state->dram, NULL, "pzx.dram",
            pzx_memmap[ID_DRAM].size, &error_fatal);
    memory_region_add_subregion(sysmem, pzx_memmap[ID_DRAM].base, &state->dram);

    state->gic = qdev_new(TYPE_ARM_GICV3);
    uint32_t redist0_capacity = pzx_memmap[ID_GIC_REDIST].size / GICV3_REDIST_SIZE;
    uint32_t redist0_count = MIN(machine->smp.cpus, redist0_capacity);
    QList *redist_list = qlist_new();
    qlist_append_int(redist_list, redist0_count);
    qdev_prop_set_uint32(state->gic, "revision", 3);
    qdev_prop_set_uint32(state->gic, "num-cpu", machine->smp.cpus);
    qdev_prop_set_uint32(state->gic, "num-irq", 32 + 64);
    qdev_prop_set_array(state->gic, "redist-region-count", redist_list);
    sysbus_realize_and_unref(SYS_BUS_DEVICE(state->gic), &error_fatal);
    sysbus_mmio_map(SYS_BUS_DEVICE(state->gic), 0, pzx_memmap[ID_GIC_DIST].base);
    sysbus_mmio_map(SYS_BUS_DEVICE(state->gic), 1, pzx_memmap[ID_GIC_REDIST].base);

    state->refclk24m = clock_new(OBJECT(machine), "refclk24m");
    clock_set_hz(state->refclk24m, 24000000);

    // connect cpu to gic
    const int timer_irq[] = {
        [GTIMER_PHYS] = ARCH_TIMER_NS_EL1_IRQ,
        [GTIMER_VIRT] = ARCH_TIMER_VIRT_IRQ,
        [GTIMER_HYP]  = ARCH_TIMER_NS_EL2_IRQ,
        [GTIMER_SEC]  = ARCH_TIMER_S_EL1_IRQ,
        [GTIMER_HYPVIRT] = ARCH_TIMER_NS_EL2_VIRT_IRQ,
        [GTIMER_S_EL2_PHYS] = ARCH_TIMER_S_EL2_IRQ,
        [GTIMER_S_EL2_VIRT] = ARCH_TIMER_S_EL2_VIRT_IRQ,
    };

    for (i = 0; i < machine->smp.cpus; i++)
    {
        DeviceState *cpudev = DEVICE(state->cpu[i]);
        int ppi_base = 64 + i * 32;
        for (unsigned irq = 0; irq < ARRAY_SIZE(timer_irq); irq++)
        {
            qdev_connect_gpio_out(cpudev, irq, qdev_get_gpio_in(state->gic, ppi_base + timer_irq[irq]));
        }
        sysbus_connect_irq(SYS_BUS_DEVICE(state->gic), i + 0 * machine->smp.cpus, qdev_get_gpio_in(cpudev, ARM_CPU_IRQ));
        sysbus_connect_irq(SYS_BUS_DEVICE(state->gic), i + 1 * machine->smp.cpus, qdev_get_gpio_in(cpudev, ARM_CPU_FIQ));
        sysbus_connect_irq(SYS_BUS_DEVICE(state->gic), i + 2 * machine->smp.cpus, qdev_get_gpio_in(cpudev, ARM_CPU_VIRQ));
        sysbus_connect_irq(SYS_BUS_DEVICE(state->gic), i + 3 * machine->smp.cpus, qdev_get_gpio_in(cpudev, ARM_CPU_VFIQ));
    }

    DeviceState *pl011_0 = qdev_new(TYPE_PL011);
    qdev_prop_set_chr(pl011_0, "chardev", serial_hd(0));
    qdev_connect_clock_in(pl011_0, "clk", state->refclk24m);
    sysbus_realize_and_unref(SYS_BUS_DEVICE(pl011_0), &error_fatal);
    sysbus_mmio_map(SYS_BUS_DEVICE(pl011_0), 0, pzx_memmap[ID_UART0].base);
    sysbus_connect_irq(SYS_BUS_DEVICE(pl011_0), 0, qdev_get_gpio_in(state->gic, IRQ_UART0));

    DeviceState *pl011_1 = qdev_new(TYPE_PL011);
    qdev_prop_set_chr(pl011_1, "chardev", serial_hd(1));
    qdev_connect_clock_in(pl011_1, "clk", state->refclk24m);
    sysbus_realize_and_unref(SYS_BUS_DEVICE(pl011_1), &error_fatal);
    sysbus_mmio_map(SYS_BUS_DEVICE(pl011_1), 0, pzx_memmap[ID_UART1].base);
    sysbus_connect_irq(SYS_BUS_DEVICE(pl011_1), 0, qdev_get_gpio_in(state->gic, IRQ_UART1));

    DeviceState *sdhost = qdev_new("pl181");
    sysbus_realize_and_unref(SYS_BUS_DEVICE(sdhost), &error_fatal);
    sysbus_mmio_map(SYS_BUS_DEVICE(sdhost), 0, pzx_memmap[ID_SD].base);
    sysbus_connect_irq(SYS_BUS_DEVICE(sdhost), 0, qdev_get_gpio_in(state->gic, IRQ_SD));
    DriveInfo *drvinfo = drive_get(IF_SD, 0, 0);
    if (drvinfo)
    {
        DeviceState *sdcard = qdev_new(TYPE_SD_CARD);
        qdev_prop_set_drive_err(sdcard, "drive", blk_by_legacy_dinfo(drvinfo), &error_fatal);
        qdev_realize_and_unref(sdcard, qdev_get_child_bus(sdhost, "sd-bus"), &error_fatal);
    }

    DeviceState *sysctl = qdev_new(TYPE_PZX_SYSCTL);
    sysbus_realize_and_unref(SYS_BUS_DEVICE(sysctl), &error_fatal);
    sysbus_mmio_map(SYS_BUS_DEVICE(sysctl), 0, pzx_memmap[ID_SYSCTL].base);

    DeviceState *net_dev = qdev_new("virtio-mmio");
    sysbus_realize_and_unref(SYS_BUS_DEVICE(net_dev), &error_fatal);
    sysbus_mmio_map(SYS_BUS_DEVICE(net_dev), 0, pzx_memmap[ID_VIRTIO_NET].base);
    sysbus_connect_irq(SYS_BUS_DEVICE(net_dev), 0, qdev_get_gpio_in(state->gic, IRQ_VIRTIO_NET));

    DeviceState *gpio = qdev_new("pl061");
    qdev_prop_set_uint32(gpio, "pullups", 0xff);
    qdev_prop_set_uint32(gpio, "pulldowns", 0x00);
    sysbus_realize_and_unref(SYS_BUS_DEVICE(gpio), &error_fatal);
    sysbus_mmio_map(SYS_BUS_DEVICE(gpio), 0, pzx_memmap[ID_GPIO].base);
    sysbus_connect_irq(SYS_BUS_DEVICE(gpio), 0, qdev_get_gpio_in(state->gic, IRQ_GPIO));

    // SPI controller + pzx-spi-proxy peripheral
    DeviceState *spi_dev = qdev_new("pl022");
    sysbus_realize_and_unref(SYS_BUS_DEVICE(spi_dev), &error_fatal);
    sysbus_mmio_map(SYS_BUS_DEVICE(spi_dev), 0, pzx_memmap[ID_SPI0].base);
    sysbus_connect_irq(SYS_BUS_DEVICE(spi_dev), 0, qdev_get_gpio_in(state->gic, IRQ_SPI0));

    BusState *spi_bus = qdev_get_child_bus(spi_dev, "ssi");
    DeviceState *spi_proxy = qdev_new(TYPE_PZX_SPI_PROXY);
    qdev_realize(spi_proxy, spi_bus, &error_fatal);
    qdev_connect_gpio_out(gpio, 2, qdev_get_gpio_in_named(spi_proxy, SSI_GPIO_CS, 0));
    object_unref(OBJECT(spi_proxy));

    // set debug code gpio button
    for (i = 0; i < BTN_MAX; i++)
    {
        state->btn.gpio[i] = qdev_get_gpio_in(gpio, i);
        qemu_set_irq(state->btn.gpio[i], 1);
    }
    state->btn.timer = timer_new_ms(QEMU_CLOCK_REALTIME, pzx_btn_release_cb, state);
    state->btn.pressed = 0;

    rom_add_blob_fixed("bootcode", bootcode, bootcode_size, pzx_memmap[ID_MROM].base);
}

static void pzx_machine_finalize(Object *obj)
{
    PzxMachineState *state = PZX_MACHINE(obj);

    if (state->btn.timer)
    {
        timer_del(state->btn.timer);
        timer_free(state->btn.timer);
        state->btn.timer = NULL;
    }
    unlink(SPI0_SOCK_PATH);
}

static void pzx_machine_class_init(ObjectClass *oc, const void *data)
{
    MachineClass *mc = MACHINE_CLASS(oc);

    mc->desc = "pzx.arm64.machine";
    mc->init = pzx_machine_init;
    mc->min_cpus = 1;
    mc->max_cpus = MAX_CPUS;
    mc->default_cpus = 2;

// debug code
    object_class_property_add_str(oc, "btn_press", NULL, pzx_set_btn_press_ms);
}

static const TypeInfo pzx_sysctl_type_info = {
    .name = TYPE_PZX_SYSCTL,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(PzxSysctlState),
    .instance_init = pzx_sysctl_init,
};

static const TypeInfo pzx_machine_type_info = {
    .name = TYPE_PZX_MACHINE,
    .parent = TYPE_MACHINE,
    .instance_size = sizeof(PzxMachineState),
    .instance_finalize = pzx_machine_finalize,
    .class_init = pzx_machine_class_init,
    .interfaces = arm_aarch64_machine_interfaces,
};

static void pzx_machine_register_type(void)
{
    type_register_static(&pzx_sysctl_type_info);
    type_register_static(&pzx_spi_proxy_type_info);
    type_register_static(&pzx_machine_type_info);
}
type_init(pzx_machine_register_type)

const unsigned char bootcode[] = {
  0xdf, 0x4f, 0x03, 0xd5, 0xe0, 0x02, 0x00, 0x58, 0x1f, 0x00, 0x00, 0x91,
  0xe0, 0x02, 0x00, 0x58, 0x01, 0x03, 0x00, 0x58, 0x1f, 0x00, 0x01, 0xeb,
  0x6a, 0x00, 0x00, 0x54, 0x1f, 0x84, 0x00, 0xf8, 0xfd, 0xff, 0xff, 0x17,
  0xa0, 0x02, 0x00, 0x58, 0xc1, 0x02, 0x00, 0x58, 0xe2, 0x02, 0x00, 0x58,
  0x3f, 0x00, 0x02, 0xeb, 0x8a, 0x00, 0x00, 0x54, 0x03, 0x84, 0x40, 0xf8,
  0x23, 0x84, 0x00, 0xf8, 0xfc, 0xff, 0xff, 0x17, 0x13, 0x00, 0x00, 0x94,
  0x1f, 0x75, 0x08, 0xd5, 0x9f, 0x37, 0x03, 0xd5, 0xdf, 0x3f, 0x03, 0xd5,
  0x00, 0x00, 0x1f, 0xd6, 0x5f, 0x20, 0x03, 0xd5, 0xff, 0xff, 0xff, 0x17,
  0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x50, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x90, 0x00, 0xc0, 0x11, 0x91, 0xfd, 0x7b, 0xbf, 0xa9,
  0xfd, 0x03, 0x00, 0x91, 0x14, 0x00, 0x00, 0x94, 0x37, 0x00, 0x00, 0x94,
  0x00, 0x00, 0x00, 0x90, 0x00, 0x00, 0x12, 0x91, 0x10, 0x00, 0x00, 0x94,
  0x00, 0x02, 0xa0, 0x52, 0xfd, 0x7b, 0xc1, 0xa8, 0xc0, 0x03, 0x5f, 0xd6,
  0x02, 0x03, 0x80, 0xd2, 0x02, 0x08, 0xa0, 0xf2, 0x00, 0x1c, 0x00, 0x12,
  0x41, 0x00, 0x40, 0xb9, 0xa1, 0x00, 0x28, 0x36, 0x1f, 0x20, 0x03, 0xd5,
  0x1f, 0x20, 0x03, 0xd5, 0x41, 0x00, 0x40, 0xb9, 0xc1, 0xff, 0x2f, 0x37,
  0x01, 0x08, 0xa0, 0xd2, 0x20, 0x00, 0x00, 0xb9, 0xc0, 0x03, 0x5f, 0xd6,
  0x03, 0x00, 0x40, 0x39, 0xe3, 0x01, 0x00, 0x34, 0x02, 0x03, 0x80, 0xd2,
  0x02, 0x08, 0xa0, 0xf2, 0x04, 0x08, 0xa0, 0xd2, 0x1f, 0x20, 0x03, 0xd5,
  0x41, 0x00, 0x40, 0xb9, 0x00, 0x04, 0x00, 0x91, 0xa1, 0x00, 0x28, 0x36,
  0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0x41, 0x00, 0x40, 0xb9,
  0xc1, 0xff, 0x2f, 0x37, 0x83, 0x00, 0x00, 0xb9, 0x03, 0x00, 0x40, 0x39,
  0xe3, 0xfe, 0xff, 0x35, 0xc0, 0x03, 0x5f, 0xd6, 0x1f, 0x20, 0x03, 0xd5,
  0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0x03, 0x01, 0x80, 0xd2,
  0x03, 0x0a, 0xa0, 0xf2, 0x04, 0x00, 0x16, 0x32, 0x5f, 0x00, 0x00, 0x71,
  0x61, 0x44, 0x00, 0xb8, 0x02, 0x88, 0x80, 0x52, 0x00, 0x00, 0x02, 0x2a,
  0xe1, 0x03, 0x03, 0xaa, 0x00, 0x10, 0x84, 0x1a, 0x20, 0x84, 0x02, 0xb8,
  0x20, 0x00, 0x40, 0xb9, 0xe0, 0xff, 0x5f, 0x37, 0xc0, 0x03, 0x5f, 0xd6,
  0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5,
  0x02, 0x00, 0x00, 0x90, 0x42, 0x60, 0x10, 0x91, 0x01, 0x03, 0x80, 0xd2,
  0x01, 0x08, 0xa0, 0xf2, 0x23, 0x09, 0x80, 0x52, 0x04, 0x08, 0xa0, 0xd2,
  0x20, 0x00, 0x40, 0xb9, 0x42, 0x04, 0x00, 0x91, 0xa0, 0x00, 0x28, 0x36,
  0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0x20, 0x00, 0x40, 0xb9,
  0xc0, 0xff, 0x2f, 0x37, 0x83, 0x00, 0x00, 0xb9, 0x43, 0x00, 0x40, 0x39,
  0xe3, 0xfe, 0xff, 0x35, 0x00, 0x0a, 0xa0, 0xd2, 0xe2, 0x17, 0x80, 0x52,
  0xe3, 0x3f, 0x80, 0x52, 0x01, 0xd0, 0x00, 0x91, 0x02, 0x00, 0x00, 0xb9,
  0x02, 0x80, 0x80, 0x52, 0x03, 0x04, 0x00, 0xb9, 0x1f, 0x08, 0x00, 0xb9,
  0x02, 0x0c, 0x00, 0xb9, 0x1f, 0x20, 0x03, 0xd5, 0x20, 0x00, 0x40, 0xb9,
  0xe0, 0xff, 0x5f, 0x37, 0x00, 0x01, 0x80, 0xd2, 0x00, 0x0a, 0xa0, 0xf2,
  0x43, 0x35, 0x80, 0x52, 0x02, 0xb0, 0x00, 0x91, 0x23, 0x40, 0x1d, 0xb8,
  0x01, 0x89, 0x80, 0x52, 0x01, 0x04, 0x00, 0xb9, 0x1f, 0x20, 0x03, 0xd5,
  0x40, 0x00, 0x40, 0xb9, 0xe0, 0xff, 0x5f, 0x37, 0x02, 0x01, 0x80, 0xd2,
  0x02, 0x0a, 0xa0, 0xf2, 0x43, 0x10, 0x00, 0x91, 0x40, 0xb0, 0x00, 0x91,
  0x44, 0x30, 0x00, 0x91, 0x06, 0x00, 0x90, 0x52, 0xe6, 0x3f, 0xaa, 0x72,
  0xe7, 0x8e, 0x80, 0x52, 0x25, 0x8d, 0x80, 0x52, 0x1f, 0x20, 0x03, 0xd5,
  0x5f, 0x00, 0x00, 0xb9, 0x67, 0x00, 0x00, 0xb9, 0x01, 0x00, 0x40, 0xb9,
  0xe1, 0xff, 0x5f, 0x37, 0x46, 0x00, 0x00, 0xb9, 0x65, 0x00, 0x00, 0xb9,
  0x01, 0x00, 0x40, 0xb9, 0xe1, 0xff, 0x5f, 0x37, 0x81, 0x00, 0x40, 0xb9,
  0xe1, 0xfe, 0xff, 0x36, 0x9f, 0x40, 0x1f, 0xb8, 0x40, 0x88, 0x80, 0x52,
  0x82, 0x06, 0x80, 0xd2, 0x02, 0x0a, 0xa0, 0xf2, 0x80, 0x80, 0x1f, 0xb8,
  0x1f, 0x20, 0x03, 0xd5, 0x40, 0x00, 0x40, 0xb9, 0xe0, 0xff, 0x5f, 0x37,
  0x00, 0x01, 0x80, 0xd2, 0x00, 0x0a, 0xa0, 0xf2, 0x01, 0xb0, 0x00, 0x91,
  0x5f, 0x40, 0x1d, 0xb8, 0x62, 0x88, 0x80, 0x52, 0x02, 0x04, 0x00, 0xb9,
  0x20, 0x00, 0x40, 0xb9, 0xe0, 0xff, 0x5f, 0x37, 0x22, 0x00, 0x5e, 0xb8,
  0x80, 0x02, 0x80, 0xd2, 0x00, 0x0a, 0xa0, 0xf2, 0x01, 0x80, 0x00, 0x91,
  0x42, 0x3c, 0x10, 0x12, 0xe3, 0x88, 0x80, 0x52, 0x02, 0x40, 0x1f, 0xb8,
  0x03, 0x80, 0x1f, 0xb8, 0x20, 0x00, 0x40, 0xb9, 0xe0, 0xff, 0x5f, 0x37,
  0x00, 0x01, 0x80, 0xd2, 0x00, 0x0a, 0xa0, 0xf2, 0x03, 0x40, 0x80, 0x52,
  0x02, 0xb0, 0x00, 0x91, 0x23, 0x40, 0x1d, 0xb8, 0x01, 0x8a, 0x80, 0x52,
  0x01, 0x04, 0x00, 0xb9, 0x1f, 0x20, 0x03, 0xd5, 0x40, 0x00, 0x40, 0xb9,
  0xe0, 0xff, 0x5f, 0x37, 0x02, 0x00, 0x00, 0x90, 0x42, 0xa0, 0x10, 0x91,
  0x01, 0x03, 0x80, 0xd2, 0x01, 0x08, 0xa0, 0xf2, 0x83, 0x09, 0x80, 0x52,
  0x04, 0x08, 0xa0, 0xd2, 0x20, 0x00, 0x40, 0xb9, 0x42, 0x04, 0x00, 0x91,
  0xa0, 0x00, 0x28, 0x36, 0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5,
  0x20, 0x00, 0x40, 0xb9, 0xc0, 0xff, 0x2f, 0x37, 0x83, 0x00, 0x00, 0xb9,
  0x43, 0x00, 0x40, 0x39, 0xe3, 0xfe, 0xff, 0x35, 0x80, 0x04, 0x80, 0xd2,
  0x00, 0x0a, 0xa0, 0xf2, 0x01, 0x00, 0x80, 0x12, 0x02, 0x00, 0x82, 0x52,
  0x01, 0x00, 0x00, 0xb9, 0x63, 0x12, 0x80, 0x52, 0x02, 0x04, 0x00, 0xb9,
  0x01, 0x40, 0x00, 0x91, 0x03, 0x08, 0x00, 0xb9, 0x42, 0x8a, 0x80, 0x52,
  0x1f, 0x40, 0x1e, 0xb8, 0x02, 0x80, 0x1e, 0xb8, 0x20, 0x00, 0x40, 0xb9,
  0xe0, 0xff, 0x5f, 0x37, 0x83, 0x06, 0x80, 0xd2, 0x03, 0x0a, 0xa0, 0xf2,
  0x64, 0x30, 0x01, 0x91, 0x02, 0x02, 0xa0, 0xd2, 0x60, 0x00, 0x40, 0xb9,
  0xa0, 0x00, 0x98, 0x36, 0x81, 0x06, 0x80, 0xd2, 0x01, 0x0a, 0xa0, 0xf2,
  0x20, 0x00, 0x40, 0xb9, 0xe0, 0xff, 0x9f, 0x37, 0xe0, 0x03, 0x02, 0xaa,
  0x81, 0x00, 0x40, 0xb9, 0x01, 0x44, 0x00, 0xb8, 0x1f, 0x04, 0x44, 0xf1,
  0x21, 0x03, 0x00, 0x54, 0x01, 0x01, 0x80, 0xd2, 0x01, 0x0a, 0xa0, 0xf2,
  0x80, 0x89, 0x80, 0x52, 0x3f, 0x44, 0x00, 0xb8, 0x20, 0x84, 0x02, 0xb8,
  0x20, 0x00, 0x40, 0xb9, 0xe0, 0xff, 0x5f, 0x37, 0x02, 0x00, 0x00, 0x90,
  0x42, 0x40, 0x11, 0x91, 0x01, 0x03, 0x80, 0xd2, 0x01, 0x08, 0xa0, 0xf2,
  0x63, 0x08, 0x80, 0x52, 0x04, 0x08, 0xa0, 0xd2, 0x20, 0x00, 0x40, 0xb9,
  0x42, 0x04, 0x00, 0x91, 0xa0, 0x00, 0x28, 0x36, 0x1f, 0x20, 0x03, 0xd5,
  0x1f, 0x20, 0x03, 0xd5, 0x20, 0x00, 0x40, 0xb9, 0xc0, 0xff, 0x2f, 0x37,
  0x83, 0x00, 0x00, 0xb9, 0x43, 0x00, 0x40, 0x39, 0xe3, 0xfe, 0xff, 0x35,
  0xc0, 0x03, 0x5f, 0xd6, 0xe2, 0x03, 0x00, 0xaa, 0xdc, 0xff, 0xff, 0x17,
  0x00, 0x00, 0x00, 0x00, 0x49, 0x6e, 0x69, 0x74, 0x20, 0x53, 0x44, 0x2e,
  0x2e, 0x2e, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4c, 0x6f, 0x61, 0x64,
  0x69, 0x6e, 0x67, 0x20, 0x63, 0x6f, 0x64, 0x65, 0x20, 0x66, 0x72, 0x6f,
  0x6d, 0x20, 0x73, 0x64, 0x20, 0x74, 0x6f, 0x20, 0x73, 0x72, 0x61, 0x6d,
  0x2e, 0x2e, 0x2e, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x43, 0x6f, 0x64, 0x65, 0x20, 0x6c, 0x6f, 0x61, 0x64, 0x65, 0x64, 0x20,
  0x74, 0x6f, 0x20, 0x73, 0x72, 0x61, 0x6d, 0x20, 0x73, 0x75, 0x63, 0x63,
  0x65, 0x73, 0x73, 0x2e, 0x0a, 0x00, 0x00, 0x00, 0x42, 0x6f, 0x6f, 0x74,
  0x20, 0x4d, 0x52, 0x4f, 0x4d, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x53, 0x74, 0x61, 0x72, 0x74, 0x20, 0x52, 0x75, 0x6e, 0x20, 0x4c, 0x6f,
  0x61, 0x64, 0x65, 0x72, 0x2e, 0x2e, 0x2e, 0x0a, 0x00, 0x00, 0x00, 0x00,
  0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x7a, 0x52, 0x00,
  0x04, 0x78, 0x1e, 0x01, 0x1b, 0x0c, 0x1f, 0x00, 0x10, 0x00, 0x00, 0x00,
  0x18, 0x00, 0x00, 0x00, 0x0c, 0xfc, 0xff, 0xff, 0x30, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00,
  0x28, 0xfc, 0xff, 0xff, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x10, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x64, 0xfc, 0xff, 0xff,
  0x34, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00,
  0x54, 0x00, 0x00, 0x00, 0x90, 0xfc, 0xff, 0xff, 0x94, 0x02, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x68, 0x00, 0x00, 0x00,
  0x8c, 0xfb, 0xff, 0xff, 0x30, 0x00, 0x00, 0x00, 0x00, 0x43, 0x0e, 0x10,
  0x9d, 0x02, 0x9e, 0x01, 0x48, 0xde, 0xdd, 0x0e, 0x00, 0x00, 0x00, 0x00,
  0x01, 0x1b, 0x03, 0x3b, 0x78, 0xff, 0xff, 0xff, 0x05, 0x00, 0x00, 0x00,
  0x74, 0xfb, 0xff, 0xff, 0xe0, 0xff, 0xff, 0xff, 0xa4, 0xfb, 0xff, 0xff,
  0x90, 0xff, 0xff, 0xff, 0xd4, 0xfb, 0xff, 0xff, 0xa4, 0xff, 0xff, 0xff,
  0x24, 0xfc, 0xff, 0xff, 0xb8, 0xff, 0xff, 0xff, 0x64, 0xfc, 0xff, 0xff,
  0xcc, 0xff, 0xff, 0xff
};
const int bootcode_size = sizeof(bootcode);