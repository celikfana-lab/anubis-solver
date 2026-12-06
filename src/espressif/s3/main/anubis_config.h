/* anubis_config.h - board and protocol defaults for the ESP32-S3 port.
 *
 * Everything here can be overridden from the build (for example
 * `idf.py build -DANUBIS_UART_PORT=1` does not work for C macros, so edit this
 * file or add a target_compile_definitions line in main/CMakeLists.txt).
 *
 * Default is the ESP32-S3-DevKitC-1: UART0 is the USB-UART bridge on
 * GPIO43/GPIO44, and the same port carries both the line protocol and the
 * logs. Set ANUBIS_UART_PORT to 1 or 2 to move the protocol to another UART.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#define ANUBIS_VERSION "1.0.0"

/* UART used for the command protocol and the logs.
 *
 * On boot the firmware uses the native USB Serial/JTAG CDC-ACM port when the
 * board is connected through its USB port (the ESP32-S3-DevKitC-1's "USB"
 * connector), because that is the only host link on many boards. Otherwise it
 * falls back to the UART below. Set ANUBIS_FORCE_UART to 1 to always use the
 * hardware UART, even when native USB is connected.
 */
#ifndef ANUBIS_FORCE_UART
#define ANUBIS_FORCE_UART 0
#endif

#ifndef ANUBIS_UART_PORT
#define ANUBIS_UART_PORT 0
#endif

#ifndef ANUBIS_UART_BAUD
#define ANUBIS_UART_BAUD 115200
#endif

/* Default pins by UART. These are the ESP32-S3-DevKitC-1 defaults for UART0
 * and the usual free pins for UART1/UART2; override if your wiring differs. */
#ifndef ANUBIS_UART_TX
#if ANUBIS_UART_PORT == 0
#define ANUBIS_UART_TX 43
#elif ANUBIS_UART_PORT == 1
#define ANUBIS_UART_TX 17
#else
#define ANUBIS_UART_TX 16
#endif
#endif

#ifndef ANUBIS_UART_RX
#if ANUBIS_UART_PORT == 0
#define ANUBIS_UART_RX 44
#elif ANUBIS_UART_PORT == 1
#define ANUBIS_UART_RX 18
#else
#define ANUBIS_UART_RX 15
#endif
#endif

/* Print a progress line once a second. */
#ifndef ANUBIS_PROGRESS_MS
#define ANUBIS_PROGRESS_MS 1000
#endif

/* Nonces hashed between stop/progress checks and scheduler yields. */
#ifndef ANUBIS_SCAN_BATCH
#define ANUBIS_SCAN_BATCH 4096
#endif

/* The scan task yields at least this often so the task watchdog is happy. */
#ifndef ANUBIS_YIELD_MS
#define ANUBIS_YIELD_MS 100
#endif

/* Longest raw challenge that still fits one SHA-256 block with a 4-byte
 * nonce: raw + 4 + 0x80 + length <= 64, so raw <= 51. */
#define ANUBIS_MAX_RAW 51

/* Anubis sha256 difficulty is a count of leading zero bits. The nonce is
 * uint32, so 1..32 is the useful range. */
#define ANUBIS_MAX_BITS 32
