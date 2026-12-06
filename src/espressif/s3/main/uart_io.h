/* uart_io.h - the host line transport (USB Serial/JTAG or UART) and writer.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#include <stddef.h>

/* Configure the port from anubis_config.h and install the driver. */
int uart_io_init(void);

/* One complete line, newline appended. Safe from multiple tasks. */
void uart_line(const char *fmt, ...);

/* Blocking read of one newline-terminated line; returns its length. */
int uart_read_line(char *buf, size_t n);

const char *uart_port_name(void);
int uart_port_number(void);
