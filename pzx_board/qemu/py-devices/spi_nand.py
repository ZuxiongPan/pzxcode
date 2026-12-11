#!/usr/bin/env python3

import socket
import time

SOCKET_PATH = "/tmp/pzx-spi-nand.sock"
SOF = 0xA5
RSP_SOF = 0x5A
OP_CS = 0x01
OP_XFER = 0x02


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
            print(f"connected to QEMU SPI proxy: {SOCKET_PATH}")
            return sock
        except (FileNotFoundError, ConnectionRefusedError):
            sock.close()
            time.sleep(0.25)


def main() -> None:
    with connect_retry() as sock:
        selected = False
        id_stream = bytes((0xEF, 0xAA, 0x21))
        id_index = 0
        command = None
        command_bytes = bytearray()

        while True:
            frame = recv_exact(sock, 3)
            if frame[0] != SOF:
                raise ValueError(f"bad request SOF: 0x{frame[0]:02x}")

            op, value = frame[1], frame[2]
            if op == OP_CS:
                selected = (value == 0)
                print("CS asserted" if selected else "CS deasserted")
                if not selected:
                    command = None
                    command_bytes.clear()
                    id_index = 0
                continue

            if op != OP_XFER:
                raise ValueError(f"unknown operation: 0x{op:02x}")
            if not selected:
                rx = 0xFF
            elif command is None:
                command = value
                command_bytes.append(value)
                rx = 0xFF
                if command == 0x9F:
                    id_index = 0
                print(f"SPI command: 0x{command:02X}")
            elif command == 0x9F:
                rx = id_stream[id_index] if id_index < len(id_stream) else 0xFF
                id_index += 1
            else:
                command_bytes.append(value)
                rx = 0xFF

            sock.sendall(bytes((RSP_SOF, rx)))


if __name__ == "__main__":
    main()

