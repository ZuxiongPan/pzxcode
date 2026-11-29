
#!/usr/bin/env python3
import random
import socket
import time
import traceback

SOCKET_PATH = "/tmp/uart_fpga.sock"

SOF = 0x02
EOF = 0x03

MAX_PAYLOAD = 250

FPGA_VERSION = "PZX-FPGA-V2.0"


def dump_data(tag, data):
    """Print raw data in HEX and ASCII formats."""
    hex_data = " ".join(f"{b:02X}" for b in data)
    ascii_data = "".join(
        chr(b) if 32 <= b <= 126 else "."
        for b in data
    )

    print(f"{tag} len={len(data)}")
    print(f"    HEX  : {hex_data}")
    print(f"    ASCII: {ascii_data}")


def make_frame(payload):
    """Build SOF + LEN + PAYLOAD + EOF."""
    if not payload or len(payload) > MAX_PAYLOAD:
        raise ValueError(f"Invalid payload length: {len(payload)}")

    return bytes([SOF, len(payload)]) + payload + bytes([EOF])


def parse_frames(rx_buffer):
    """Extract complete frames from the receive buffer."""
    frames = []

    while True:
        try:
            sof_pos = rx_buffer.index(SOF)
        except ValueError:
            rx_buffer.clear()
            break

        if sof_pos > 0:
            garbage = bytes(rx_buffer[:sof_pos])
            print("[!] Discarding invalid data")
            dump_data("[GARBAGE]", garbage)
            del rx_buffer[:sof_pos]

        if len(rx_buffer) < 2:
            break

        length = rx_buffer[1]

        if length == 0 or length > MAX_PAYLOAD:
            print(f"[!] Invalid payload length: {length}")
            del rx_buffer[0]
            continue

        total_len = 1 + 1 + length + 1

        if len(rx_buffer) < total_len:
            break

        if rx_buffer[total_len - 1] != EOF:
            print("[!] Invalid frame terminator. Resynchronizing")
            dump_data("[BAD FRAME]", bytes(rx_buffer[:total_len]))
            del rx_buffer[0]
            continue

        frame = bytes(rx_buffer[:total_len])
        payload = frame[2:2 + length]

        del rx_buffer[:total_len]
        frames.append((frame, payload))

    return frames


def handle_command(payload):
    """Handle FPGA commands and generate responses."""
    try:
        command = payload.decode("ascii")
    except UnicodeDecodeError:
        command = ""

    print(f"[<] Received command: {command!r}")

    if command == "VERSION":
        response = FPGA_VERSION.encode("ascii")

    elif command == "TIME":
        response = f"TS:{int(time.time())}".encode("ascii")

    elif command == "TEMPERATURE":
        temperature = random.randint(-40, 120)
        response = f"TEMP:{temperature}".encode("ascii")
        print(f"[*] Generated temperature: {temperature} C")

    else:
        response = b"UNKNOWN_CMD"

    return response


def send_response(sock, payload):
    """Send a framed response."""
    frame = make_frame(payload)

    print("[>] Sending response")
    dump_data("[TX FRAME]", frame)

    sock.sendall(frame)

    print("[+] Response sent successfully")


def main():
    print("[*] Starting UART FPGA simulator")
    print(f"[*] Socket path: {SOCKET_PATH}")
    print(f"[*] FPGA version: {FPGA_VERSION}")
    print("[*] Temperature range: -40 to 120 C")
    print("[*] Temperature mode: request-response")

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)

    try:
        print("[*] Connecting to QEMU...")
        sock.connect(SOCKET_PATH)

        print("[+] Connected to QEMU")
        print("[*] Waiting for UART commands")

        sock.settimeout(1.0)
        rx_buffer = bytearray()

        while True:
            try:
                chunk = sock.recv(1024)

                if not chunk:
                    print("[!] QEMU disconnected")
                    break

                print("\n========== UART RX ==========")
                dump_data("[RX RAW]", chunk)

                rx_buffer.extend(chunk)

                frames = parse_frames(rx_buffer)

                for frame, payload in frames:
                    print("[+] Valid frame received")
                    dump_data("[RX FRAME]", frame)
                    dump_data("[RX PAYLOAD]", payload)

                    response = handle_command(payload)
                    send_response(sock, response)

            except socket.timeout:
                continue

            except KeyboardInterrupt:
                print("\n[*] Interrupted by user")
                break

            except Exception:
                print("[!] Communication error")
                traceback.print_exc()
                break

    except FileNotFoundError:
        print(f"[!] Socket does not exist: {SOCKET_PATH}")
        print("[!] Start QEMU first")

    except ConnectionRefusedError:
        print("[!] QEMU socket connection refused")

    except Exception:
        print("[!] Connection error")
        traceback.print_exc()

    finally:
        sock.close()
        print("[*] FPGA simulator stopped")


if __name__ == "__main__":
    main()
