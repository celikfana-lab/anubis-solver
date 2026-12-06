/* uart_io.c - host link: native USB Serial/JTAG or a hardware UART.
 *
 * On the ESP32-S3-DevKitC-1 there are two USB connectors: the USB-UART bridge
 * on UART0 (GPIO43/44) and the native USB Serial/JTAG CDC-ACM port. A board is
 * often connected through only one of them. This file picks the native USB
 * port when it is connected, otherwise UART0, and speaks the same line
 * protocol on either. Set ANUBIS_FORCE_UART=1 to ignore native USB.
 *
 * Every line is prefixed by the caller with a token the host can filter on
 * (LOG, SOLVED, PASS, ERR, ...); the writer is serialized with a mutex because
 * the scan task and the command task both print.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include "uart_io.h"

#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "driver/uart.h"
#include "driver/usb_serial_jtag.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#include "anubis_config.h"

#define ANUBIS_UART_BUF 4096

static SemaphoreHandle_t s_tx_lock;
static uart_port_t s_port;
static bool s_usb;

int uart_port_number(void) {
    return s_usb ? -1 : (int)ANUBIS_UART_PORT;
}

const char *uart_port_name(void) {
    static const char *names[] = {"UART0", "UART1", "UART2"};
    int n = ANUBIS_UART_PORT;

    if (s_usb) {
        return "USB-Serial/JTAG";
    }
    return (n >= 0 && n < 3) ? names[n] : "UART?";
}

static int transport_write(const void *buf, size_t len) {
    if (s_usb) {
        return usb_serial_jtag_write_bytes(buf, len, portMAX_DELAY);
    }
    return uart_write_bytes(s_port, buf, len);
}

static int transport_read_byte(uint8_t *c) {
    if (s_usb) {
        return usb_serial_jtag_read_bytes(c, 1, portMAX_DELAY);
    }
    return uart_read_bytes(s_port, c, 1, portMAX_DELAY);
}

static int init_usb(void) {
    usb_serial_jtag_driver_config_t cfg = USB_SERIAL_JTAG_DRIVER_CONFIG_DEFAULT();
    esp_err_t err;

    cfg.tx_buffer_size = ANUBIS_UART_BUF;
    cfg.rx_buffer_size = ANUBIS_UART_BUF;
    err = usb_serial_jtag_driver_install(&cfg);
    if (err != ESP_OK) {
        return -1;
    }
    s_usb = true;
    return 0;
}

static int init_uart(void) {
    uart_config_t cfg = {
        .baud_rate = ANUBIS_UART_BAUD,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };
    esp_err_t err;

    s_port = (uart_port_t)ANUBIS_UART_PORT;
    err = uart_param_config(s_port, &cfg);
    if (err != ESP_OK) {
        return -1;
    }
    err = uart_set_pin(s_port, ANUBIS_UART_TX, ANUBIS_UART_RX,
                       UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);
    if (err != ESP_OK) {
        return -1;
    }
    err = uart_driver_install(s_port, ANUBIS_UART_BUF, ANUBIS_UART_BUF, 0, NULL,
                              0);
    if (err != ESP_OK) {
        return -1;
    }
    s_usb = false;
    return 0;
}

int uart_io_init(void) {
    s_tx_lock = xSemaphoreCreateMutex();
    if (s_tx_lock == NULL) {
        return -1;
    }

#if !ANUBIS_FORCE_UART
    if (usb_serial_jtag_is_connected() && init_usb() == 0) {
        return 0;
    }
#endif
    return init_uart();
}

void uart_line(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    int len;

    va_start(ap, fmt);
    len = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (len < 0) {
        return;
    }
    if (len > (int)sizeof buf - 2) {
        len = (int)sizeof buf - 2;
    }
    buf[len++] = '\n';
    buf[len] = '\0';

    if (s_tx_lock != NULL) {
        xSemaphoreTake(s_tx_lock, portMAX_DELAY);
    }
    transport_write(buf, (size_t)len);
    if (s_tx_lock != NULL) {
        xSemaphoreGive(s_tx_lock);
    }
}

int uart_read_line(char *buf, size_t n) {
    size_t i = 0;

    if (n == 0) {
        return 0;
    }
    for (;;) {
        uint8_t c;

        if (transport_read_byte(&c) != 1) {
            continue;
        }
        if (c == '\r') {
            continue;
        }
        if (c == '\n') {
            break;
        }
        if (c == '\b' || c == 0x7f) {
            if (i > 0) {
                i--;
            }
            continue;
        }
        if (i + 1 < n) {
            buf[i++] = (char)c;
        }
    }
    buf[i] = '\0';
    return (int)i;
}
