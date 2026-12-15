#!/usr/bin/env python3
"""Minimal SPI NAND model (Winbond W25N01GV) for the QEMU pzx SPI proxy.

Frame format between QEMU (pzx_board/qemu/pzx.c) and this process:
    request : [0xA5, op, value]
    response: [0x5A, rx]
    op 0x01 (CS)  : value 0x00 -> CS asserted, 0x01 -> CS deasserted
    op 0x02 (XFER): one MOSI byte -> one MISO byte
"""

import socket
import time

SOCKET_PATH = "/tmp/spi0.sock"
SOF = 0xA5
RSP_SOF = 0x5A
OP_CS = 0x01
OP_XFER = 0x02

# SPI NAND command set
CMD_RESET = 0xFF
CMD_READ_ID = 0x9F
CMD_GET_FEATURE = 0x0F
CMD_SET_FEATURE = 0x1F
CMD_WRITE_ENABLE = 0x06
CMD_WRITE_DISABLE = 0x04

# Feature register addresses
REG_BLOCK_LOCK = 0xA0
REG_CFG = 0xB0
REG_STATUS = 0xC0
STATUS_BUSY = 0x01

# Winbond W25N01GV: manufacturer 0xEF, device 0xAA, 0x21
READ_ID_BYTES = (0xEF, 0xAA, 0x21, 0xFF, 0xFF)


class SpiNandModel:
    def __init__(self):
        self.reset_registers()
        self.start_transaction()

    def reset_registers(self):
        self.feature = {
            REG_BLOCK_LOCK: 0x00,   # all blocks unlocked
            REG_CFG: 0x10,          # ECC enabled after power-up
            REG_STATUS: 0x00,       # OIP (BUSY, bit0) = 0: ready
        }
        self.write_enabled = False

    def start_transaction(self):
        self.cmd = None
        self.byte_count = 0
        self.reg_addr = REG_STATUS

    def transfer(self, mosi):
        """Handle one SPI byte, return the byte clocked out on MISO."""
        if self.byte_count == 0:
            self.byte_count = 1
            self.cmd = mosi
            self.on_command(mosi)
            return 0xFF

        self.byte_count += 1
        return self.on_data_byte(mosi)

    def on_command(self, cmd):
        if cmd == CMD_RESET:
            self.reset_registers()
        elif cmd == CMD_WRITE_ENABLE:
            self.write_enabled = True
        elif cmd == CMD_WRITE_DISABLE:
            self.write_enabled = False

    def on_data_byte(self, mosi):
        cmd = self.cmd
        pos = self.byte_count - 2   # index of bytes after the command byte

        if cmd == CMD_READ_ID:
            # 0x9F: cmd, one dummy byte, then ID bytes.
            # The dummy byte is required: Linux tries 0-addr/0-dummy first,
            # then 1-addr, and matches Winbond only with OPCODE_DUMMY
            # (cmd + 1 dummy + data), where data must start with EF AA 21.
            stream = (0xFF,) + READ_ID_BYTES
            return stream[pos] if pos < len(stream) else 0xFF

        if cmd == CMD_GET_FEATURE:
            # 0x0F: cmd, 1-byte register address, 1-byte data out
            if pos == 0:
                self.reg_addr = mosi
                return 0xFF
            return self.feature.get(self.reg_addr, 0xFF)

        if cmd == CMD_SET_FEATURE:
            # 0x1F: cmd, 1-byte register address, 1-byte data in
            if pos == 0:
                self.reg_addr = mosi
            elif pos == 1:
                self.feature[self.reg_addr] = mosi
            return 0xFF

        return 0xFF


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


def main() -> None:
    model = SpiNandModel()

    with connect_retry() as sock:
        selected = False
        tx_bytes = bytearray()
        rx_bytes = bytearray()

        while True:
            frame = recv_exact(sock, 3)
            if frame[0] != SOF:
                raise ValueError(f"bad request SOF: 0x{frame[0]:02x}")

            op, value = frame[1], frame[2]
            if op == OP_CS:
                selected = (value == 0)
                model.start_transaction()
                if selected:
                    tx_bytes.clear()
                    rx_bytes.clear()
                    print("CS asserted", flush=True)
                else:
                    if tx_bytes:
                        tx = " ".join(f"{b:02X}" for b in tx_bytes)
                        rx = " ".join(f"{b:02X}" for b in rx_bytes)
                        print(f"CS deasserted | TX[{len(tx_bytes)}]: {tx} "
                              f"| RX[{len(rx_bytes)}]: {rx}", flush=True)
                    else:
                        print("CS deasserted", flush=True)
                continue

            if op != OP_XFER:
                raise ValueError(f"unknown operation: 0x{op:02x}")

            if not selected:
                rx = 0xFF
            else:
                rx = model.transfer(value)
                tx_bytes.append(value)
                rx_bytes.append(rx)

            sock.sendall(bytes((RSP_SOF, rx)))


if __name__ == "__main__":
    main()
