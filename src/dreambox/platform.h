/* platform.h - the small Linux/DM500 surface the solver uses.
 *
 * No libc: the target is a static ELF32 big-endian PowerPC executable linked
 * with -nostdlib. syscall wrappers, the vulcanfb mmap, the Enigma stop/restore
 * and the TCP server all live in platform.c.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#include <stdint.h>
#include <stddef.h>

uint32_t platform_ms(void);
void platform_sleep_ms(unsigned ms);

/* Open /dev/fb0, read its geometry, mmap the visible pixels. Returns 0 on
 * success. The returned pitch is in bytes. */
int platform_fb_init(uint8_t **fb, int *width, int *height, int *pitch);
void platform_fb_close(void);
void platform_set_palette(void);

/* Stop the Gemini/Enigma GUI (write .dont_restart_enigma, kill enigma and
 * gdaemon) and restore it (remove the marker) when this program exits. */
void platform_stop_enigma(void);
void platform_restore_enigma(void);

/* TCP server. Port is in host order. Returns -1 on failure. */
int platform_tcp_listen(int port);
int platform_tcp_accept(int listen_fd);
int platform_tcp_send(int fd, const void *buf, int len);

/* Read readiness for up to two descriptors. returns bit 0 for a, bit 1 for b;
 * -1 is ignored. Timeout is milliseconds. */
int platform_poll_read(int a, int b, int timeout_ms);

/* stdin/socket read; the caller closes the descriptor. */
long platform_read(int fd, void *buf, size_t cap);
void platform_close(int fd);
void platform_exit(int code);
