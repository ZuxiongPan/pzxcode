// SPDX-License-Identifier: GPL-2.0
/*
 * PZX FPGA UART serdev driver
 *
 * Protocol:
 *   Frame: SOF(0x02) | LEN | PAYLOAD | EOF(0x03)
 *
 * Commands:
 *   VERSION      -> PZX-FPGA-V2.0
 *   TIME         -> TS:<unix_timestamp>
 *   TEMPERATURE  -> TEMP:<signed integer>
 *
 * Temperature is queried on demand when /proc/fpga is read.
 */

#include <linux/module.h>
#include <linux/of.h>
#include <linux/serdev.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/delay.h>
#include <linux/workqueue.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/timekeeping.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/errno.h>
#include <linux/completion.h>
#include <linux/jiffies.h>
#include <linux/slab.h>

#define FPGA_BUFSIZE             32
#define FPGA_BAUDRATE            115200

#define FPGA_SOF                 0x02
#define FPGA_EOF                 0x03

#define FPGA_TEMP_MIN            (-40)
#define FPGA_TEMP_MAX            120
#define FPGA_TEMP_TIMEOUT_MS     2000

#define FPGA_VERSION_MAX         32

enum uart_fpga_cmd {
	CMD_INVALID = 0,
	CMD_VERSION,
	CMD_TIME,
	CMD_TEMPERATURE,
	CMD_MAX,
};

struct fpga_cmd {
	const char *name;
	u8 total_len;
	u8 content[FPGA_BUFSIZE];
};

enum recv_stat {
	STAT_WAIT_SOF = 0,
	STAT_WAIT_LEN,
	STAT_WAIT_PAYLOAD,
	STAT_WAIT_EOF,
};

struct uart_fpga {
	struct serdev_device *serdev;

	/* Serial TX serialization. */
	struct mutex tx_mutex;

	/* Serialize request/wait/response transactions. */
	struct mutex temperature_req_mutex;

	/* Protect data shared between RX callback, workqueue and proc. */
	spinlock_t data_lock;

	/* RX parser state; accessed by the serdev receive callback. */
	enum recv_stat stat;
	u8 rx_len;
	u8 rx_buf[FPGA_BUFSIZE];
	u8 rx_cnt;

	char version[FPGA_VERSION_MAX];

	int temperature;
	bool temperature_valid;
	bool temperature_pending;
	bool stopping;

	s64 pending_timestamp;

	/* Time handling must run outside the serial RX callback. */
	struct work_struct time_work;

	/* Wakes the proc reader when the temperature response arrives. */
	struct completion temperature_done;

	struct proc_dir_entry *proc_entry;
};

static const struct fpga_cmd fpga_cmd_list[CMD_MAX] = {
	[CMD_VERSION] = {
		.name = "VERSION",
		.total_len = 10,
		.content = {
			FPGA_SOF, 0x07,
			'V', 'E', 'R', 'S', 'I', 'O', 'N',
			FPGA_EOF
		},
	},
	[CMD_TIME] = {
		.name = "TIME",
		.total_len = 7,
		.content = {
			FPGA_SOF, 0x04,
			'T', 'I', 'M', 'E',
			FPGA_EOF
		},
	},
	[CMD_TEMPERATURE] = {
		.name = "TEMPERATURE",
		.total_len = 14,
		.content = {
			FPGA_SOF, 0x0B,
			'T', 'E', 'M', 'P', 'E', 'R',
			'A', 'T', 'U', 'R', 'E',
			FPGA_EOF
		},
	},
};

/*
 * This function may sleep because serdev_device_write() may block.
 * Call it only from a sleepable context, never from receive_buf().
 */
static int uart_fpga_send_cmd(struct uart_fpga *fpga,
			      enum uart_fpga_cmd cmd)
{
	const struct fpga_cmd *entry;
	ssize_t written;

	if (cmd <= CMD_INVALID || cmd >= CMD_MAX)
		return -EINVAL;

	entry = &fpga_cmd_list[cmd];

	dev_dbg(&fpga->serdev->dev, "TX %s (%u bytes): %*ph\n",
		entry->name, entry->total_len,
		(int)entry->total_len, entry->content);

	mutex_lock(&fpga->tx_mutex);
	written = serdev_device_write(fpga->serdev,
				      entry->content,
				      entry->total_len,
				      msecs_to_jiffies(1000));
	mutex_unlock(&fpga->tx_mutex);

	if (written < 0) {
		dev_err(&fpga->serdev->dev,
			"Failed to send command %s: %zd\n",
			entry->name, written);
		return written;
	}

	if (written != entry->total_len) {
		dev_err(&fpga->serdev->dev,
			"Short write for %s: %zd/%u bytes\n",
			entry->name, written, entry->total_len);
		return -EIO;
	}

	dev_dbg(&fpga->serdev->dev, "Sent command %s\n", entry->name);
	return 0;
}

static void uart_fpga_time_work(struct work_struct *work)
{
	struct uart_fpga *fpga =
		container_of(work, struct uart_fpga, time_work);
	struct timespec64 ts;
	unsigned long flags;
	s64 timestamp;
	bool stopping;

	spin_lock_irqsave(&fpga->data_lock, flags);
	timestamp = fpga->pending_timestamp;
	stopping = fpga->stopping;
	spin_unlock_irqrestore(&fpga->data_lock, flags);

	if (stopping || timestamp <= 0)
		return;

	ts.tv_sec = timestamp;
	ts.tv_nsec = 0;

	/*
	 * NOTE:
	 * do_settimeofday64() must be exported by the target kernel for this
	 * driver to be loadable as an external module. Check Module.symvers.
	 * If it is not exported, move system-time setting to a userspace
	 * service (clock_settime()) and expose the timestamp to userspace.
	 */
	if (do_settimeofday64(&ts)) {
		dev_err(&fpga->serdev->dev,
			"Failed to set system time: timestamp=%lld\n",
			(long long)timestamp);
		return;
	}

	dev_info(&fpga->serdev->dev,
		 "System time synchronized from FPGA: %lld\n",
		 (long long)timestamp);
}

static void uart_fpga_handle_payload(struct uart_fpga *fpga,
				      const u8 *payload, u8 len)
{
	unsigned long flags;
	bool notify_temperature = false;
	bool schedule_time = false;
	bool stopping;
	int temperature;
	s64 timestamp;
	int ret;

	if (!len)
		return;

	/* The RX parser has already appended a NUL byte after payload[len - 1]. */
	if (len >= 6 && !memcmp(payload, "TEMP:", 5)) {
		ret = kstrtoint((const char *)payload + 5, 10, &temperature);
		if (ret) {
			dev_warn(&fpga->serdev->dev,
				 "Invalid temperature payload\n");
			return;
		}

		if (temperature < FPGA_TEMP_MIN ||
		    temperature > FPGA_TEMP_MAX) {
			dev_warn(&fpga->serdev->dev,
				 "Temperature out of range: %d\n",
				 temperature);
			return;
		}

		spin_lock_irqsave(&fpga->data_lock, flags);
		stopping = fpga->stopping;
		if (!stopping) {
			fpga->temperature = temperature;
			fpga->temperature_valid = true;

			if (fpga->temperature_pending) {
				fpga->temperature_pending = false;
				notify_temperature = true;
			}
		}
		spin_unlock_irqrestore(&fpga->data_lock, flags);

		if (notify_temperature) {
			dev_info(&fpga->serdev->dev,
				 "FPGA temperature: %d Celsius\n", temperature);
			complete(&fpga->temperature_done);
		}
		return;
	}

	if (len > 3 && !memcmp(payload, "TS:", 3)) {
		ret = kstrtoll((const char *)payload + 3, 10, &timestamp);
		if (ret || timestamp <= 0) {
			dev_warn(&fpga->serdev->dev,
				 "Invalid timestamp payload\n");
			return;
		}

		spin_lock_irqsave(&fpga->data_lock, flags);
		if (!fpga->stopping) {
			fpga->pending_timestamp = timestamp;
			schedule_time = true;
		}
		spin_unlock_irqrestore(&fpga->data_lock, flags);

		if (schedule_time)
			schedule_work(&fpga->time_work);
		return;
	}

	/* Treat any other non-empty payload as the FPGA version string. */
	if (len >= FPGA_VERSION_MAX) {
		dev_warn(&fpga->serdev->dev,
			 "Version payload too long: %u\n", len);
		return;
	}

	spin_lock_irqsave(&fpga->data_lock, flags);
	if (!fpga->stopping) {
		memcpy(fpga->version, payload, len);
		fpga->version[len] = '\0';
	}
	spin_unlock_irqrestore(&fpga->data_lock, flags);

	dev_info(&fpga->serdev->dev, "FPGA version: %.*s\n",
		 len, (const char *)payload);
}

/*
 * RX callback context:
 * - Do not take mutexes.
 * - Do not call serdev_device_write().
 * - Do not wait for a completion.
 * - Frame parsing and short payload validation are performed here.
 * - Potentially sleepable time synchronization is deferred to time_work.
 */
static size_t uart_fpga_receive(struct serdev_device *serdev,
				const u8 *buf, size_t len)
{
	struct uart_fpga *fpga = serdev_device_get_drvdata(serdev);
	size_t i;

	for (i = 0; i < len; i++) {
		u8 ch = buf[i];

		switch (fpga->stat) {
		case STAT_WAIT_SOF:
			if (ch == FPGA_SOF)
				fpga->stat = STAT_WAIT_LEN;
			break;

		case STAT_WAIT_LEN:
			fpga->rx_len = ch;
			fpga->rx_cnt = 0;

			if (fpga->rx_len > 0 &&
			    fpga->rx_len < sizeof(fpga->rx_buf)) {
				fpga->stat = STAT_WAIT_PAYLOAD;
			} else {
				/* Reuse this byte as a possible new SOF. */
				fpga->stat = (ch == FPGA_SOF) ?
					STAT_WAIT_LEN : STAT_WAIT_SOF;
			}
			break;

		case STAT_WAIT_PAYLOAD:
			fpga->rx_buf[fpga->rx_cnt++] = ch;
			if (fpga->rx_cnt >= fpga->rx_len)
				fpga->stat = STAT_WAIT_EOF;
			break;

		case STAT_WAIT_EOF:
			if (ch == FPGA_EOF) {
				fpga->rx_buf[fpga->rx_len] = '\0';
				uart_fpga_handle_payload(fpga,
							 fpga->rx_buf,
							 fpga->rx_len);
				fpga->stat = STAT_WAIT_SOF;
			} else {
				dev_warn(&serdev->dev,
					 "Invalid frame terminator: 0x%02x\n",
					 ch);
				/* Do not lose a possible next frame start. */
				fpga->stat = (ch == FPGA_SOF) ?
					STAT_WAIT_LEN : STAT_WAIT_SOF;
			}
			break;

		default:
			fpga->stat = STAT_WAIT_SOF;
			break;
		}
	}

	return len;
}

/*
 * serdev_device_write() requires this callback to be present.  The serial
 * controller calls it when it can accept more TX data; forwarding the event
 * wakes the synchronous writer inside the serdev core.
 */
static void uart_fpga_write_wakeup(struct serdev_device *serdev)
{
	serdev_device_write_wakeup(serdev);
}

static const struct serdev_device_ops uart_fpga_ops = {
	.receive_buf  = uart_fpga_receive,
	.write_wakeup = uart_fpga_write_wakeup,
};

/*
 * Send one temperature request and wait for its matching response.
 *
 * The protocol has no transaction ID. temperature_req_mutex therefore
 * ensures that this driver has at most one outstanding temperature request.
 */
static int uart_fpga_get_temperature(struct uart_fpga *fpga, int *temperature)
{
	unsigned long flags;
	unsigned long waited;
	bool pending;
	int ret;

	if (!temperature)
		return -EINVAL;

	mutex_lock(&fpga->temperature_req_mutex);

	/* A previous response must not satisfy this request. */
	reinit_completion(&fpga->temperature_done);

	spin_lock_irqsave(&fpga->data_lock, flags);
	if (fpga->stopping) {
		spin_unlock_irqrestore(&fpga->data_lock, flags);
		ret = -ESHUTDOWN;
		goto out_unlock;
	}

	fpga->temperature_pending = true;
	spin_unlock_irqrestore(&fpga->data_lock, flags);

	ret = uart_fpga_send_cmd(fpga, CMD_TEMPERATURE);
	if (ret) {
		spin_lock_irqsave(&fpga->data_lock, flags);
		fpga->temperature_pending = false;
		spin_unlock_irqrestore(&fpga->data_lock, flags);
		goto out_unlock;
	}

	waited = wait_for_completion_timeout(
		&fpga->temperature_done,
		msecs_to_jiffies(FPGA_TEMP_TIMEOUT_MS));

	/*
	 * Resolve the timeout/response race under data_lock:
	 * if receive_buf() already cleared temperature_pending, the response
	 * arrived at the timeout boundary and should be accepted.
	 */
	spin_lock_irqsave(&fpga->data_lock, flags);
	pending = fpga->temperature_pending;

	if (!waited && pending) {
		fpga->temperature_pending = false;
		ret = -ETIMEDOUT;
	} else if (fpga->stopping) {
		ret = -ESHUTDOWN;
	} else if (fpga->temperature_valid) {
		*temperature = fpga->temperature;
		ret = 0;
	} else {
		ret = -EIO;
	}
	spin_unlock_irqrestore(&fpga->data_lock, flags);

out_unlock:
	mutex_unlock(&fpga->temperature_req_mutex);
	return ret;
}

static int uart_fpga_proc_show(struct seq_file *m, void *v)
{
	struct uart_fpga *fpga = m->private;
	unsigned long flags;
	char version[FPGA_VERSION_MAX];
	int temperature;
	int ret;

	spin_lock_irqsave(&fpga->data_lock, flags);
	strscpy(version, fpga->version, sizeof(version));
	spin_unlock_irqrestore(&fpga->data_lock, flags);

	seq_printf(m, "FPGA Version: %s\n",
		   version[0] ? version : "Unknown");

	/* Every proc read triggers a fresh FPGA temperature request. */
	ret = uart_fpga_get_temperature(fpga, &temperature);
	if (!ret) {
		seq_printf(m, "Temperature: %d Celsius\n", temperature);
	} else if (ret == -ETIMEDOUT) {
		seq_puts(m, "Temperature: Timeout\n");
	} else {
		seq_printf(m, "Temperature: Error (%d)\n", ret);
	}

	return 0;
}

static int uart_fpga_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, uart_fpga_proc_show, pde_data(inode));
}

static const struct proc_ops uart_fpga_proc_ops = {
	.proc_open = uart_fpga_proc_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

static int uart_fpga_probe(struct serdev_device *serdev)
{
	struct uart_fpga *fpga;
	unsigned int actual_baud;
	int ret;
	int cmd_ret;

	fpga = devm_kzalloc(&serdev->dev, sizeof(*fpga), GFP_KERNEL);
	if (!fpga)
		return -ENOMEM;

	fpga->serdev = serdev;
	fpga->stat = STAT_WAIT_SOF;
	strscpy(fpga->version, "Unknown", sizeof(fpga->version));

	mutex_init(&fpga->tx_mutex);
	mutex_init(&fpga->temperature_req_mutex);
	spin_lock_init(&fpga->data_lock);
	INIT_WORK(&fpga->time_work, uart_fpga_time_work);
	init_completion(&fpga->temperature_done);

	serdev_device_set_drvdata(serdev, fpga);
	serdev_device_set_client_ops(serdev, &uart_fpga_ops);

	ret = serdev_device_open(serdev);
	if (ret) {
		dev_err(&serdev->dev, "Failed to open serdev: %d\n", ret);
		return ret;
	}

	actual_baud = serdev_device_set_baudrate(serdev, FPGA_BAUDRATE);
	serdev_device_set_flow_control(serdev, false);

	if (actual_baud != FPGA_BAUDRATE)
		dev_warn(&serdev->dev,
			 "Requested baud %u, actual baud %u\n",
			 FPGA_BAUDRATE, actual_baud);

	/*
	 * FPGA is guaranteed to be ready before this driver is loaded,
	 * so initialization commands are sent directly from probe().
	 */
	cmd_ret = uart_fpga_send_cmd(fpga, CMD_VERSION);
	if (cmd_ret)
		dev_warn(&serdev->dev,
			 "Failed to request FPGA version: %d\n", cmd_ret);

	msleep(50);

	cmd_ret = uart_fpga_send_cmd(fpga, CMD_TIME);
	if (cmd_ret)
		dev_warn(&serdev->dev,
			 "Failed to request FPGA time: %d\n", cmd_ret);

	fpga->proc_entry = proc_create_data("fpga", 0444, NULL,
					    &uart_fpga_proc_ops, fpga);
	if (!fpga->proc_entry) {
		ret = -ENOMEM;
		goto err_close;
	}

	dev_info(&serdev->dev,
		 "FPGA serdev driver bound successfully\n");
	return 0;

err_close:
	serdev_device_close(serdev);
	cancel_work_sync(&fpga->time_work);
	return ret;
}

static void uart_fpga_remove(struct serdev_device *serdev)
{
	struct uart_fpga *fpga = serdev_device_get_drvdata(serdev);
	unsigned long flags;

	/*
	 * Stop new requests and wake a reader if one is waiting.
	 * proc_remove() then removes the entry and synchronizes with active
	 * proc operations before devm memory can be released.
	 */
	spin_lock_irqsave(&fpga->data_lock, flags);
	fpga->stopping = true;
	fpga->temperature_pending = false;
	spin_unlock_irqrestore(&fpga->data_lock, flags);

	complete_all(&fpga->temperature_done);

	if (fpga->proc_entry) {
		proc_remove(fpga->proc_entry);
		fpga->proc_entry = NULL;
	}

	serdev_device_close(serdev);
	cancel_work_sync(&fpga->time_work);

	dev_info(&serdev->dev, "FPGA serdev driver removed\n");
}

static const struct of_device_id uart_fpga_of_match[] = {
	{ .compatible = "pzx,uart-fpga" },
	{ }
};
MODULE_DEVICE_TABLE(of, uart_fpga_of_match);

static struct serdev_device_driver uart_fpga_driver = {
	.driver = {
		.name = "uart_fpga",
		.of_match_table = uart_fpga_of_match,
	},
	.probe = uart_fpga_probe,
	.remove = uart_fpga_remove,
};

module_serdev_device_driver(uart_fpga_driver);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("PZX FPGA UART serdev driver with on-demand temperature query");
MODULE_AUTHOR("PZX");
