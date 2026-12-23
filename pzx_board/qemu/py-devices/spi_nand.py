#!/usr/bin/env python3
"""Minimal SPI NAND model (Winbond W25N01GV) for the QEMU pzx SPI proxy.

Frame format between QEMU (pzx_board/qemu/pzx.c) and this process:
    request : [0xA5, op, value]
    response: [0x5A, rx]
    op 0x01 (CS)  : value 0x00 -> CS asserted, 0x01 -> CS deasserted
    op 0x02 (XFER): one MOSI byte -> one MISO byte
    op 0x04 (TRIM): value N -> drop the last N bytes of the current
                    transaction's TX/RX log.  The QEMU proxy reads
                    READ FROM CACHE ahead in chunks with speculative dummy
                    bytes and trims whatever the master did not clock
                    before deasserting CS, so logs stay byte-exact.

Storage backend
---------------
A 128MB image file with the real W25N01GV geometry:
    1024 blocks x 64 pages x (2048 data + 64 OOB)
Page-interleaved layout:
    offset of page p = p * 2112
    cache[0:2048]    -> page data (column address 0x0000..0x07FF)
    cache[2048:2112] -> OOB area  (column address 0x0800..0x083F)

Implemented commands
--------------------
0x06 WRITE ENABLE / 0x04 WRITE DISABLE
0xFF RESET
0x9F READ ID
0x0F GET FEATURE / 0x1F SET FEATURE
0x13 PAGE READ             (row addr 3B -> load page into cache)
0x03 / 0x0B READ FROM CACHE (col addr 2B [+ 1 dummy for 0x0B] -> stream cache)
0x02 PROGRAM LOAD          (col addr 2B + data -> write cache)
0x84 PROGRAM LOAD RANDOM   (col addr 2B + data -> write cache; this is
                            what spinand's dirmap write actually sends:
                            update_cache_variants uses reset=false -> 0x84)
0x10 PROGRAM EXECUTE       (row addr 3B -> write cache back to image)
0xD8 BLOCK ERASE           (row addr 3B -> fill 128KB block with 0xFF)

Address widths follow the kernel's include/linux/mtd/spinand.h:
row commands (0x13 / 0x10 / 0xD8) carry a 3-byte row address, while
column commands (0x02 / 0x03 / 0x0B) carry a 2-byte column address.

Notes
-----
- The 2112-byte page cache behaves like the real chip's cache register:
  PAGE READ loads it, READ FROM CACHE reads it, PROGRAM LOAD modifies it and
  PROGRAM EXECUTE / BLOCK ERASE write it back. It survives across CS
  transactions; WRITE ENABLE is required for PROGRAM LOAD / EXECUTE / ERASE
  and is auto-cleared after a program or erase.
- The status register is always ready (OIP = 0); operations complete
  synchronously inside the proxy round-trip.
- Feature registers (BLOCK_LOCK / CFG / STATUS) live in RAM only and are
  reset to power-up defaults on 0xFF, like the real chip.
- Debug output is off by default. Enable with --verbose / -v or the
  environment variable SPI_NAND_VERBOSE=1.
"""
from __future__ import annotations

import argparse
import gc
import mmap
import os
import queue
import re
import socket
import threading
import time

SOCKET_PATH = os.environ.get("SPI0_SOCK_PATH", "/tmp/spi0.sock")
SOF = 0xA5
RSP_SOF = 0x5A
OP_CS = 0x01
OP_XFER = 0x02
OP_TRIM = 0x04

# first op byte that is not a plain XFER, used to find XFER run ends at C speed
_NON_XFER = re.compile(rb"[^\x02]")

# ---- geometry: W25N01GV (1Gbit, 2K+64) -------------------------------------
PAGE_SIZE = 2048
OOB_SIZE = 64
PAGE_STRIDE = PAGE_SIZE + OOB_SIZE
PAGES_PER_BLOCK = 64
BLOCK_STRIDE = PAGE_STRIDE * PAGES_PER_BLOCK
BLOCK_COUNT = 1024
TOTAL_PAGES = PAGES_PER_BLOCK * BLOCK_COUNT
IMAGE_SIZE = TOTAL_PAGES * PAGE_STRIDE

DEFAULT_IMAGE = os.path.expanduser("~/aarch64/spinand.img")

FF_PAGE = b"\xff" * PAGE_STRIDE
FF_BLOCK = b"\xff" * BLOCK_STRIDE

# ---- SPI NAND command set --------------------------------------------------
CMD_WRITE_ENABLE = 0x06
CMD_WRITE_DISABLE = 0x04
CMD_RESET = 0xFF
CMD_READ_ID = 0x9F
CMD_GET_FEATURE = 0x0F
CMD_SET_FEATURE = 0x1F
CMD_PAGE_READ = 0x13
CMD_READ_CACHE = 0x03
CMD_READ_CACHE_FAST = 0x0B
CMD_PROG_LOAD = 0x02
CMD_PROG_LOAD_RANDOM = 0x84
CMD_PROG_EXECUTE = 0x10
CMD_BLOCK_ERASE = 0xD8

# Feature register addresses
REG_BLOCK_LOCK = 0xA0
REG_CFG = 0xB0
REG_STATUS = 0xC0

# Winbond W25N01GV: manufacturer 0xEF, device 0xAA, 0x21
READ_ID_BYTES = (0xEF, 0xAA, 0x21, 0xFF, 0xFF)

# Address phases: row commands use 3 bytes (kernel's SPINAND_*_OP with
# SPI_MEM_OP_ADDR(3, ...)), column commands use 2 bytes.
ROW_ADDR_LEN = 3
COL_ADDR_LEN = 2


def ensure_image(path):
    """Create a blank (all 0xFF) image if it does not exist yet."""
    if os.path.exists(path):
        return
    print(f"spi_nand: image not found, creating blank image: {path}", flush=True)
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    with open(path, "wb") as f:
        for _ in range(BLOCK_COUNT):
            f.write(FF_BLOCK)


class SpiNandModel:
    def __init__(self, image_path=None, verbose=False):
        self.verbose = verbose
        self.image_path = image_path or DEFAULT_IMAGE
        ensure_image(self.image_path)
        size = os.path.getsize(self.image_path)
        if size != IMAGE_SIZE:
            raise SystemExit(
                f"spi_nand: bad image size for {self.image_path}: {size} "
                f"(expected {IMAGE_SIZE})")
        self.fd = os.open(self.image_path, os.O_RDWR)
        try:
            self.image = mmap.mmap(self.fd, 0, access=mmap.ACCESS_WRITE)
        except Exception:
            os.close(self.fd)
            raise

        self.cache = bytearray(FF_PAGE)
        self.reset_registers()
        self.start_transaction()

    def close(self):
        """Flush the shared mapping and release the image resources."""
        try:
            self.image.flush()
        finally:
            try:
                self.image.close()
            finally:
                os.close(self.fd)

    # ---- chip state --------------------------------------------------------
    def reset_registers(self):
        self.feature = {
            REG_BLOCK_LOCK: 0x00,   # all blocks unlocked
            REG_CFG: 0x10,          # ECC enabled after power-up
            REG_STATUS: 0x00,       # OIP (BUSY, bit0) = 0: ready
        }
        self.write_enabled = False

    def start_transaction(self):
        """Called on every CS edge: drop the per-transaction command state.

        The page cache and feature registers survive across transactions,
        just like the real chip.
        """
        self.cmd = None
        self.tx_index = 0
        self.addr = bytearray()
        self.col = None

    # ---- per-byte state machine -------------------------------------------
    def transfer(self, mosi):
        """Handle one SPI byte, return the byte clocked out on MISO."""
        if self.cmd is None:
            self.cmd = mosi
            self.on_command(mosi)
            return 0xFF
        idx = self.tx_index
        self.tx_index += 1
        return self.on_byte(mosi, idx)

    def on_command(self, cmd):
        if cmd == CMD_WRITE_ENABLE:
            self.write_enabled = True
        elif cmd == CMD_WRITE_DISABLE:
            self.write_enabled = False
        elif cmd == CMD_RESET:
            self.reset_registers()

    def collect_addr(self, mosi, idx, nbytes, action):
        """Collect an N-byte address (MSB first), then run action(addr)."""
        if idx < nbytes:
            self.addr.append(mosi)
            if len(self.addr) == nbytes:
                action(int.from_bytes(self.addr, "big"))
        return 0xFF

    def on_byte(self, mosi, idx):
        cmd = self.cmd

        if cmd == CMD_READ_ID:
            # 0x9F: cmd, dummy byte(s), then ID bytes.
            # Linux tries 0-addr/0-dummy first, then 1-addr, and matches
            # Winbond only with OPCODE_DUMMY (cmd + 1 dummy + data), where
            # data must start with EF AA 21.
            stream = (0xFF,) + READ_ID_BYTES
            return stream[idx] if idx < len(stream) else 0xFF

        if cmd == CMD_GET_FEATURE:
            # 0x0F: cmd, 1-byte register address, 1-byte data out
            if idx == 0:
                self.reg_addr = mosi
                return 0xFF
            return self.feature.get(self.reg_addr, 0xFF)

        if cmd == CMD_SET_FEATURE:
            # 0x1F: cmd, 1-byte register address, 1-byte data in
            if idx == 0:
                self.reg_addr = mosi
            elif idx == 1:
                self.feature[self.reg_addr] = mosi
            return 0xFF

        if cmd == CMD_PAGE_READ:
            # 0x13: cmd, 3-byte row (page) address
            return self.collect_addr(mosi, idx, ROW_ADDR_LEN, self.page_read)

        if cmd == CMD_PROG_EXECUTE:
            # 0x10: cmd, 3-byte row (page) address
            return self.collect_addr(mosi, idx, ROW_ADDR_LEN, self.program_execute)

        if cmd == CMD_BLOCK_ERASE:
            # 0xD8: cmd, 3-byte row (page) address
            return self.collect_addr(mosi, idx, ROW_ADDR_LEN, self.block_erase)

        if cmd in (CMD_READ_CACHE, CMD_READ_CACHE_FAST):
            # 0x03: cmd, 2-byte column address, data out
            # 0x0B: cmd, 2-byte column address, 1 dummy byte, data out
            dummy = 1 if cmd == CMD_READ_CACHE_FAST else 0
            addr_len = COL_ADDR_LEN
            if idx < addr_len:
                self.addr.append(mosi)
                return 0xFF
            if idx < addr_len + dummy:
                return 0xFF
            if self.col is None:
                self.col = int.from_bytes(self.addr, "big")
            pos = self.col + (idx - addr_len - dummy)
            if pos < PAGE_STRIDE:
                return self.cache[pos]
            return 0xFF

        if cmd in (CMD_PROG_LOAD, CMD_PROG_LOAD_RANDOM):
            # 0x02 program load / 0x84 random program load:
            # cmd, 2-byte column address, data in. Real chips ignore this
            # unless WRITE ENABLE was issued first. Linux's spinand driver
            # writes through a dirmap built from update_cache_variants,
            # which uses 0x84 (reset=false), so both must behave the same.
            if idx < COL_ADDR_LEN:
                self.addr.append(mosi)
                if len(self.addr) == COL_ADDR_LEN:
                    self.col = int.from_bytes(self.addr, "big")
                return 0xFF
            pos = self.col + (idx - COL_ADDR_LEN)
            if self.write_enabled and pos < PAGE_STRIDE:
                self.cache[pos] = mosi
            return 0xFF

        return 0xFF

    # ---- batch entry point -------------------------------------------------
    def transfer_many(self, data) -> bytes:
        """Handle a run of consecutive SPI bytes, return the MISO bytes.

        Identical semantics to calling transfer() once per byte, but the
        long data phases (program load / read from cache) are sliced in
        bulk with C-level bytearray operations.  The per-byte Python
        dispatch costs several microseconds per byte, which over a 2112
        byte page adds up to several milliseconds per page.
        """
        n = len(data)
        if n == 0:
            return b""
        out = bytearray(n)
        i = 0
        while i < n:
            if self.cmd is None:
                self.cmd = data[i]
                self.on_command(self.cmd)
                out[i] = 0xFF
                i += 1
                continue

            cmd = self.cmd
            idx = self.tx_index

            if cmd in (CMD_PROG_LOAD, CMD_PROG_LOAD_RANDOM):
                if idx < COL_ADDR_LEN:
                    self.addr.append(data[i])
                    if len(self.addr) == COL_ADDR_LEN:
                        self.col = int.from_bytes(self.addr, "big")
                    self.tx_index = idx + 1
                    out[i] = 0xFF
                    i += 1
                    continue
                pos = self.col + (idx - COL_ADDR_LEN)
                k = n - i
                if self.write_enabled and pos < PAGE_STRIDE:
                    m = min(k, PAGE_STRIDE - pos)
                    self.cache[pos:pos + m] = data[i:i + m]
                self.tx_index = idx + k
                out[i:] = b"\xff" * k
                break

            if cmd in (CMD_READ_CACHE, CMD_READ_CACHE_FAST):
                dummy = 1 if cmd == CMD_READ_CACHE_FAST else 0
                base = COL_ADDR_LEN + dummy
                if idx < base:
                    if idx < COL_ADDR_LEN:
                        self.addr.append(data[i])
                    self.tx_index = idx + 1
                    out[i] = 0xFF
                    i += 1
                    continue
                if self.col is None:
                    self.col = int.from_bytes(self.addr, "big")
                pos = self.col + (idx - base)
                k = n - i
                m = max(0, min(k, PAGE_STRIDE - pos))
                if m:
                    out[i:i + m] = self.cache[pos:pos + m]
                if m < k:
                    out[i + m:i + k] = b"\xff" * (k - m)
                self.tx_index = idx + k
                break

            # Short control/status commands: per-byte path is fine.
            while i < n:
                out[i] = self.transfer(data[i])
                i += 1

        return bytes(out)

    # ---- cache <-> image operations ---------------------------------------
    def page_read(self, row):
        """0x13: load page `row` (data + OOB) into the cache."""
        if row < TOTAL_PAGES:
            offset = row * PAGE_STRIDE
            self.cache[:] = self.image[offset:offset + PAGE_STRIDE]
        else:
            self.cache[:] = FF_PAGE

    def program_execute(self, row):
        """0x10: write the cache back to page `row` (needs WRITE ENABLE)."""
        if self.write_enabled and row < TOTAL_PAGES:
            offset = row * PAGE_STRIDE
            self.image[offset:offset + PAGE_STRIDE] = self.cache
        self.write_enabled = False

    def block_erase(self, row):
        """0xD8: erase the 128KB block containing page `row` (needs WEL)."""
        if self.write_enabled:
            block = row // PAGES_PER_BLOCK
            if block < BLOCK_COUNT:
                offset = block * BLOCK_STRIDE
                self.image[offset:offset + BLOCK_STRIDE] = FF_BLOCK
        self.write_enabled = False


def recv_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("QEMU disconnected")
        data.extend(chunk)
    return bytes(data)


def connect_retry() -> socket.socket:
    while True:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.connect(SOCKET_PATH)
            print(f"connected to QEMU SPI proxy: {SOCKET_PATH}", flush=True)
            return sock
        except (FileNotFoundError, ConnectionRefusedError):
            sock.close()
            time.sleep(0.25)


class AsyncLog:
    """Format and print verbose transaction dumps off the SPI hot path.

    A 2112-byte page dump is ~13KB of hex text.  Writing that straight to
    a terminal from the socket loop can block for tens of milliseconds;
    during that time QEMU's vCPU is stuck waiting for the SPI proxy, which
    is exactly what made the guest log "hrtimer: interrupt took ..."
    warnings.  A single writer thread keeps the output order and the log
    content identical while the socket loop keeps serving bytes.
    """

    def __init__(self, enabled: bool):
        self.enabled = enabled
        self._queue: "queue.Queue" = queue.Queue()
        self._thread = None
        if enabled:
            self._thread = threading.Thread(target=self._run,
                                            name="spi-nand-log")
            self._thread.start()

    def _run(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                return
            kind, tx, rx = item
            try:
                if kind == "assert":
                    print("CS asserted", flush=True)
                elif tx:
                    # bytes.hex(' ').upper() is C speed; the old per-byte
                    # f-string join took ~1.5ms per 2KB dump and competed
                    # with the SPI loop for the GIL.
                    tx_hex = tx.hex(" ").upper()
                    rx_hex = rx.hex(" ").upper()
                    print(f"CS deasserted | TX[{len(tx)}]: {tx_hex} "
                          f"| RX[{len(rx)}]: {rx_hex}", flush=True)
                else:
                    print("CS deasserted", flush=True)
            except OSError:
                # Terminal went away; keep draining silently so the SPI
                # loop never blocks on logging.
                continue

    def _put(self, item) -> None:
        if self._thread is not None and self._thread.is_alive():
            self._queue.put(item)

    def cs_asserted(self) -> None:
        if self.enabled:
            self._put(("assert", None, None))

    def cs_deasserted(self, tx: bytearray, rx: bytearray) -> None:
        if self.enabled:
            self._put(("deassert", bytes(tx), bytes(rx)))

    def close(self) -> None:
        if self._thread is not None:
            self._queue.put(None)
            self._thread.join()


def serve(sock: socket.socket, model: SpiNandModel, log: AsyncLog) -> None:
    """Process the 3-byte request stream in chunks.

    Every request frame is exactly 3 bytes, so a recv() chunk always
    contains whole frames (or a tail carried over to the next chunk).
    Runs of consecutive XFER frames are extracted with a strided slice
    and handed to model.transfer_many() in one call, and all MISO replies
    for one chunk go out in one sendall(); together with the QEMU-side
    batch transfer this takes the per-byte Python work out of the path.
    """
    inbox = bytearray()
    selected = False
    tx_bytes = bytearray()
    rx_bytes = bytearray()
    reply = bytearray()
    rsp_byte = bytes((RSP_SOF,))

    while True:
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError("QEMU disconnected")
        inbox.extend(chunk)

        pos = 0
        end = len(inbox)
        while end - pos >= 3:
            if inbox[pos] != SOF:
                raise ValueError(f"bad request SOF: 0x{inbox[pos]:02x}")
            op = inbox[pos + 1]

            if op == OP_XFER:
                # Find the end of the run of consecutive XFER frames with
                # C-level slicing/regex instead of a per-frame Python loop.
                end_aligned = end - (end - pos) % 3
                ops = inbox[pos + 1:end_aligned:3]
                m = _NON_XFER.search(ops)
                run = m.start() if m else len(ops)
                q = pos + 3 * run
                if inbox[pos:q:3].count(SOF) != run:
                    raise ValueError("bad request SOF inside XFER run")
                vals = inbox[pos + 2:q:3]
                if selected:
                    rx = model.transfer_many(vals)
                    if log.enabled:
                        tx_bytes.extend(vals)
                        rx_bytes.extend(rx)
                else:
                    rx = b"\xff" * len(vals)
                n = len(rx)
                blob = bytearray(2 * n)
                blob[0::2] = rsp_byte * n
                blob[1::2] = rx
                reply.extend(blob)
                pos = q
                continue

            value = inbox[pos + 2]
            pos += 3

            if op == OP_CS:
                selected = (value == 0)
                model.start_transaction()
                if selected:
                    tx_bytes.clear()
                    rx_bytes.clear()
                    log.cs_asserted()
                else:
                    log.cs_deasserted(tx_bytes, rx_bytes)
            elif op == OP_TRIM:
                # QEMU read ahead more bytes than the master clocked.
                if value:
                    n = min(value, len(tx_bytes))
                    del tx_bytes[-n:]
                    del rx_bytes[-n:]
            else:
                raise ValueError(f"unknown operation: 0x{op:02x}")

        if pos:
            del inbox[:pos]
        if reply:
            sock.sendall(reply)
            reply.clear()


def main() -> None:
    parser = argparse.ArgumentParser(description="SPI NAND model (W25N01GV)")
    parser.add_argument("image", nargs="?",
                        default=os.environ.get("NAND_IMG", DEFAULT_IMAGE),
                        help="128MB NAND image (default: %(default)s)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        default=os.environ.get("SPI_NAND_VERBOSE") == "1",
                        help="dump every CS transaction (TX/RX)")
    args = parser.parse_args()

    # The server loop only allocates byte buffers (no reference cycles);
    # disabling cyclic GC avoids rare collection pauses that would
    # otherwise show up as guest interrupt latency spikes.
    gc.disable()

    model = SpiNandModel(args.image, verbose=args.verbose)
    print(f"spi_nand: image {model.image_path} "
          f"({IMAGE_SIZE} bytes, 1024 blocks x 64 pages x 2112B)", flush=True)

    log = AsyncLog(args.verbose)
    try:
        with connect_retry() as sock:
            try:
                serve(sock, model, log)
            except ConnectionError:
                pass
    finally:
        log.close()
        model.close()


if __name__ == "__main__":
    main()
