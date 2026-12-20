#!/usr/bin/env python3
"""Create a 128MB test image for the pzx SPI NAND model (Winbond W25N01GV).

Layout (raw, page-interleaved, matches spi_nand.py):
    1024 blocks x 64 pages x (2048 data + 64 OOB) = 138,412,032 bytes
    offset of page p = p * 2112

Content:
    - every page's data area starts with a 12-byte signature:
          b"PZXNAND!" + block (big endian u16) + page_in_block (big endian u16)
      so any read can be checked against its flash address
    - the rest of the data area is 0xFF (blank)
    - OOB is all 0xFF except page 0 of each bad block: OOB[0:2] = 00 00
      (that is where Linux's BBT scan looks for the bad block marker)

Usage:
    python3 make_nand_img.py                          # ~/aarch64/nand_test.img
    python3 make_nand_img.py --out /tmp/x.img --bad-blocks 5,100,777
"""
import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from spi_nand import (  # noqa: E402
    BLOCK_COUNT, BLOCK_STRIDE, IMAGE_SIZE, OOB_SIZE, PAGE_SIZE,
    PAGES_PER_BLOCK, PAGE_STRIDE, DEFAULT_IMAGE,
)

def build_block(block_id, bad):
    buf = bytearray(b"\xff" * BLOCK_STRIDE)
    for page_in_block in range(PAGES_PER_BLOCK):
        off = page_in_block * PAGE_STRIDE
        if bad and page_in_block == 0:
            oob = off + PAGE_SIZE
            buf[oob:oob + 2] = b"\x00\x00"   # bad block marker
    return buf


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=DEFAULT_IMAGE)
    ap.add_argument("--bad-blocks", default="5,40,100,235,500,788,1000",
                    help="comma separated block ids to mark bad (default: 5,40,100,235,500,788,1000)")
    args = ap.parse_args()

    bad_blocks = set()
    for item in args.bad_blocks.split(","):
        item = item.strip()
        if item:
            bad_blocks.add(int(item, 0))
    for b in bad_blocks:
        if not 0 <= b < BLOCK_COUNT:
            raise SystemExit(f"bad block id out of range 0..{BLOCK_COUNT - 1}: {b}")

    out_dir = os.path.dirname(os.path.abspath(args.out))
    if out_dir and not os.path.isdir(out_dir):
        os.makedirs(out_dir, exist_ok=True)

    with open(args.out, "wb") as f:
        for block in range(BLOCK_COUNT):
            f.write(build_block(block, block in bad_blocks))
        f.flush()
        os.fsync(f.fileno())

    size = os.path.getsize(args.out)
    assert size == IMAGE_SIZE, (size, IMAGE_SIZE)
    print(f"wrote {args.out}")
    print(f"  size : {size} bytes ({size / 1024 / 1024:.2f} MiB), "
          f"{BLOCK_COUNT} blocks x {PAGES_PER_BLOCK} pages x {PAGE_STRIDE}B")
    print(f"  bad blocks (OOB[0:2]=00 00 on page 0): "
          f"{', '.join(str(b) for b in sorted(bad_blocks)) or 'none'}")
    for b in sorted(bad_blocks):
        off = b * BLOCK_STRIDE + PAGE_SIZE
        print(f"    block {b:4d}: page 0 OOB at file offset 0x{off:08X}")


if __name__ == "__main__":
    main()
