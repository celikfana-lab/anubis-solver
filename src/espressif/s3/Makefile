# Anubis sha256 solver for the ESP32-S3 (ESP-IDF).
#
#   . /path/to/esp-idf/export.sh
#   make hosttest       # the core checks on this PC, no board needed
#   make                # idf.py build
#   make flash          # idf.py -p /dev/ttyUSB0 flash
#   make monitor        # idf.py -p /dev/ttyUSB0 monitor
#   make flash-monitor  # build, flash and monitor in one go
#
# UART0 is the DevKitC-1 USB-UART bridge on GPIO43/44 at 115200 8N1. The same
# port carries commands and logs; the line prefixes tell them apart.
HOSTCC ?= cc
PORT ?= /dev/ttyUSB0
BAUD ?= 460800

.PHONY: all build set-target hosttest flash monitor flash-monitor size menuconfig erase clean

all: build

build:
	@command -v idf.py >/dev/null 2>&1 || { \
		echo "idf.py is not in PATH. Source ESP-IDF first, e.g."; \
		echo "  . /path/to/esp-idf/export.sh"; \
		exit 1; \
	}
	idf.py build

set-target:
	idf.py set-target esp32s3

hosttest:
	@mkdir -p build-host
	$(HOSTCC) -O2 -std=c11 -Wall -Wextra -I main \
		main/anubis_core.c main/sha256_soft.c test_host.c \
		-o build-host/test_host
	./build-host/test_host

flash:
	idf.py -p $(PORT) -b $(BAUD) flash

monitor:
	idf.py -p $(PORT) monitor

flash-monitor:
	idf.py -p $(PORT) -b $(BAUD) flash monitor

size:
	idf.py size

menuconfig:
	idf.py menuconfig

erase:
	idf.py -p $(PORT) erase-flash

clean:
	-idf.py fullclean >/dev/null 2>&1
	rm -rf build-host
