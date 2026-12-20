#!/bin/bash

python3 fpga.py &
python3 spi_nand.py -v &
