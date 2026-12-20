/* platform.c - raw Linux/PowerPC syscalls and the DM500 hardware glue.
 *
 * The target kernel is Linux 2.6.9 on an IBM STB02500 (PowerPC 405). There is
 * no usable cross libc here: the image ships glibc 2.3, but this binary is a
 * static freestanding build. The few libc routines we need live in
 * minilib.c, and everything else is a syscall.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include "platform.h"

#include <stdint.h>
#include <stddef.h>

#include "palette.h"
#include "minilib.h"

/* Linux/PowerPC 32-bit syscall numbers (arch/powerpc/kernel/syscalls). */
#define NR_exit         1
#define NR_read         3
#define NR_write        4
#define NR_open         5
#define NR_close        6
#define NR_unlink       10
#define NR_kill         37
#define NR_ioctl        54
#define NR_gettimeofday 78
#define NR_mmap         90
#define NR_munmap       91
#define NR_socketcall   102
#define NR_getdents     141
#define NR_poll         167

/* PPC open/flags. */
#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR   2
#define O_CREAT  0x40
#define O_TRUNC  0x200

/* fbdev ioctls, stable ABI since 2.6. */
#define FBIOGET_VSCREENINFO 0x4600
#define FBIOGET_FSCREENINFO 0x4602
#define FBIOPUTCMAP         0x4605

#define PROT_READ   1
#define PROT_WRITE  2
#define MAP_SHARED  1

#define AF_INET     2
#define SOCK_STREAM 1
#define MSG_NOSIGNAL 0x4000

#define SYS_SOCKET  1
#define SYS_BIND    2
#define SYS_LISTEN  4
#define SYS_ACCEPT  5
#define SYS_SEND    9

#define POLLIN      1
#define SIGKILL     9

struct timeval32 {
    int32_t tv_sec;
    int32_t tv_usec;
};

struct fb_bitfield {
    uint32_t offset;
    uint32_t length;
    uint32_t msb_right;
};

struct fb_var_screeninfo {
    uint32_t xres;
    uint32_t yres;
    uint32_t xres_virtual;
    uint32_t yres_virtual;
    uint32_t xoffset;
    uint32_t yoffset;
    uint32_t bits_per_pixel;
    uint32_t grayscale;
    struct fb_bitfield red;
    struct fb_bitfield green;
    struct fb_bitfield blue;
    struct fb_bitfield transp;
    uint32_t nonstd;
    uint32_t activate;
    uint32_t height;
    uint32_t width;
    uint32_t accel_flags;
    uint32_t pixclock;
    uint32_t left_margin;
    uint32_t right_margin;
    uint32_t upper_margin;
    uint32_t lower_margin;
    uint32_t hsync_len;
    uint32_t vsync_len;
    uint32_t sync;
    uint32_t vmode;
    uint32_t rotate;
    uint32_t reserved[5];
};

struct fb_fix_screeninfo {
    char id[16];
    uint32_t smem_start;
    uint32_t smem_len;
    uint32_t type;
    uint32_t type_aux;
    uint32_t visual;
    uint16_t xpanstep;
    uint16_t ypanstep;
    uint16_t ywrapstep;
    uint32_t line_length;
    uint32_t mmio_start;
    uint32_t mmio_len;
    uint32_t accel;
    uint16_t reserved[3];
};

struct fb_cmap {
    uint32_t start;
    uint32_t len;
    uint16_t *red;
    uint16_t *green;
    uint16_t *blue;
    uint16_t *transp;
};

struct sockaddr_in {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t sin_zero[8];
};

struct pollfd {
    int fd;
    short events;
    short revents;
};

struct linux_dirent {
    uint32_t d_ino;
    uint32_t d_off;
    uint16_t d_reclen;
    char d_name[1];
};

static int fb_fd = -1;
static uint8_t *fb_map;
static uint32_t fb_map_len;
static volatile int have_palette;

/* One raw syscall. The kernel clobbers r0 as well as the argument registers,
 * so both r0 and r3-r12 must be declared as modified/inputs to the compiler.
 * Getting this wrong is subtle: the first write after an ioctl can silently
 * use a stale r0 and write nothing. */
static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long r0 __asm__("r0") = n;
    register long r3 __asm__("r3") = a;
    register long r4 __asm__("r4") = b;
    register long r5 __asm__("r5") = c;
    register long r6 __asm__("r6") = d;
    register long r7 __asm__("r7") = e;
    register long r8 __asm__("r8") = f;

    __asm__ volatile("sc"
                     : "+r"(r3), "+r"(r0), "+r"(r4), "+r"(r5), "+r"(r6),
                       "+r"(r7), "+r"(r8)
                     :
                     : "r9", "r10", "r11", "r12", "cr0", "memory");
    return r3;
}

static int dr_open(const char *path, int flags, int mode) {
    return (int)sc(NR_open, (long)path, flags, mode, 0, 0, 0);
}

static long dr_read(int fd, void *buf, size_t n) {
    return sc(NR_read, fd, (long)buf, (long)n, 0, 0, 0);
}

long platform_read(int fd, void *buf, size_t n) {
    return dr_read(fd, buf, n);
}

void platform_close(int fd) {
    if (fd >= 0) {
        (void)sc(NR_close, fd, 0, 0, 0, 0, 0);
    }
}

void platform_exit(int code) {
    (void)sc(NR_exit, code, 0, 0, 0, 0, 0);
    for (;;) {
    }
}

uint32_t platform_ms(void) {
    struct timeval32 tv;
    uint64_t ms;

    tv.tv_sec = 0;
    tv.tv_usec = 0;
    (void)sc(NR_gettimeofday, (long)&tv, 0, 0, 0, 0, 0);
    ms = (uint64_t)(uint32_t)tv.tv_sec * 1000ULL +
         (uint64_t)((uint32_t)tv.tv_usec / 1000u);
    return (uint32_t)ms;
}

void platform_sleep_ms(unsigned ms) {
    (void)sc(NR_poll, 0, 0, (long)ms, 0, 0, 0);
}

int platform_poll_read(int a, int b, int timeout_ms) {
    struct pollfd p[2];
    long rc;
    int out = 0;

    p[0].fd = a;
    p[0].events = POLLIN;
    p[0].revents = 0;
    p[1].fd = b;
    p[1].events = POLLIN;
    p[1].revents = 0;
    rc = sc(NR_poll, (long)p, 2, timeout_ms, 0, 0, 0);
    if (rc <= 0) {
        return 0;
    }
    if (a >= 0 && (p[0].revents & POLLIN)) {
        out |= 1;
    }
    if (b >= 0 && (p[1].revents & POLLIN)) {
        out |= 2;
    }
    return out;
}

/* ------------------------------------------------------------------ */
/* Framebuffer                                                         */
/* ------------------------------------------------------------------ */

int platform_fb_init(uint8_t **fb, int *width, int *height, int *pitch) {
    struct fb_var_screeninfo vi;
    struct fb_fix_screeninfo fi;
    unsigned long len;
    long map;

    fb_fd = dr_open("/dev/fb0", O_RDWR, 0);
    if (fb_fd < 0) {
        return -1;
    }
    memset(&vi, 0, sizeof vi);
    memset(&fi, 0, sizeof fi);
    if (sc(NR_ioctl, fb_fd, FBIOGET_VSCREENINFO, (long)&vi, 0, 0, 0) < 0) {
        return -1;
    }
    if (sc(NR_ioctl, fb_fd, FBIOGET_FSCREENINFO, (long)&fi, 0, 0, 0) < 0) {
        return -1;
    }
    if (vi.xres == 0 || vi.yres == 0 || fi.line_length == 0) {
        return -1;
    }
    len = (unsigned long)fi.line_length * vi.yres;
    map = sc(NR_mmap, 0, (long)len, PROT_READ | PROT_WRITE, MAP_SHARED, fb_fd, 0);
    if (map < 0) {
        return -1;
    }
    fb_map = (uint8_t *)map;
    fb_map_len = (uint32_t)len;
    *fb = fb_map;
    *width = (int)vi.xres;
    *height = (int)vi.yres;
    *pitch = (int)fi.line_length;
    return 0;
}

void platform_set_palette(void) {
    uint16_t r[16], g[16], b[16];
    struct fb_cmap cm;
    int i;

    if (fb_fd < 0 || have_palette) {
        return;
    }
    for (i = 0; i < 16; i++) {
        r[i] = (uint16_t)(anubis_palette[i][0] * 257u);
        g[i] = (uint16_t)(anubis_palette[i][1] * 257u);
        b[i] = (uint16_t)(anubis_palette[i][2] * 257u);
    }
    cm.start = 0;
    cm.len = 16;
    cm.red = r;
    cm.green = g;
    cm.blue = b;
    cm.transp = 0;
    /* Some vulcanfb builds answer 0 but leave the hardware/default cmap
     * alone. The UI only uses indices that also have EGA fallbacks. */
    (void)sc(NR_ioctl, fb_fd, FBIOPUTCMAP, (long)&cm, 0, 0, 0);
    have_palette = 1;
}

void platform_fb_close(void) {
    if (fb_map != 0) {
        (void)sc(NR_munmap, (long)fb_map, (long)fb_map_len, 0, 0, 0, 0);
        fb_map = 0;
    }
    if (fb_fd >= 0) {
        (void)sc(NR_close, fb_fd, 0, 0, 0, 0, 0);
        fb_fd = -1;
    }
}

/* ------------------------------------------------------------------ */
/* Enigma stop/restore                                                 */
/* ------------------------------------------------------------------ */

static int parse_pid(const char *s) {
    int v = 0;

    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (*s - '0');
        s++;
    }
    return v;
}

static int contains(const char *hay, const char *needle) {
    size_t nl = strlen(needle);
    size_t i;

    if (nl == 0) {
        return 1;
    }
    for (i = 0; hay[i] != '\0'; i++) {
        if (strncmp(hay + i, needle, nl) == 0) {
            return 1;
        }
    }
    return 0;
}

static void kill_by_name(const char *name) {
    char dirbuf[1024];
    char path[64];
    char cmd[128];
    int fd, n, off;

    fd = dr_open("/proc", O_RDONLY, 0);
    if (fd < 0) {
        return;
    }
    for (;;) {
        n = (int)sc(NR_getdents, fd, (long)dirbuf, sizeof dirbuf, 0, 0, 0);
        if (n <= 0) {
            break;
        }
        off = 0;
        while (off < n) {
            struct linux_dirent *d = (struct linux_dirent *)(dirbuf + off);
            char *dn = d->d_name;

            if (d->d_reclen == 0) {
                break;
            }
            if (dn[0] >= '0' && dn[0] <= '9') {
                int pid = parse_pid(dn);
                int pfd;
                int i = 0;

                path[0] = '/';
                path[1] = 'p';
                path[2] = 'r';
                path[3] = 'o';
                path[4] = 'c';
                path[5] = '/';
                /* decimal pid */
                {
                    char tmp[12];
                    int k = 0;

                    if (pid == 0) {
                        tmp[k++] = '0';
                    }
                    while (pid > 0) {
                        tmp[k++] = (char)('0' + (pid % 10));
                        pid /= 10;
                    }
                    while (k > 0) {
                        path[6 + i++] = tmp[--k];
                    }
                }
                {
                    static const char suffix[] = "/cmdline";
                    int k;

                    for (k = 0; suffix[k] != '\0'; k++) {
                        path[6 + i + k] = suffix[k];
                    }
                    path[6 + i + k] = '\0';
                }
                pfd = dr_open(path, O_RDONLY, 0);
                if (pfd >= 0) {
                    int cn = (int)dr_read(pfd, cmd, sizeof cmd - 1);

                    (void)sc(NR_close, pfd, 0, 0, 0, 0, 0);
                    if (cn > 0) {
                        cmd[cn] = '\0';
                        if (contains(cmd, name)) {
                            (void)sc(NR_kill, parse_pid(dn), SIGKILL, 0, 0, 0, 0);
                        }
                    }
                }
            }
            off += d->d_reclen;
        }
    }
    (void)sc(NR_close, fd, 0, 0, 0, 0, 0);
}

void platform_stop_enigma(void) {
    int fd = dr_open("/var/etc/.dont_restart_enigma",
                     O_WRONLY | O_CREAT | O_TRUNC, 0644);

    if (fd >= 0) {
        (void)sc(NR_close, fd, 0, 0, 0, 0, 0);
    }
    kill_by_name("enigma");
    kill_by_name("gdaemon");
    platform_sleep_ms(80);
    kill_by_name("enigma");
    kill_by_name("gdaemon");
}

void platform_restore_enigma(void) {
    (void)sc(NR_unlink, (long)"/var/etc/.dont_restart_enigma", 0, 0, 0, 0, 0);
}

/* ------------------------------------------------------------------ */
/* TCP                                                                 */
/* ------------------------------------------------------------------ */

static long socketcall(int call, unsigned long *args) {
    return sc(NR_socketcall, call, (long)args, 0, 0, 0, 0);
}

int platform_tcp_listen(int port) {
    unsigned long args[3];
    struct sockaddr_in sa;
    int fd;
    long rc;

    args[0] = AF_INET;
    args[1] = SOCK_STREAM;
    args[2] = 0;
    rc = socketcall(SYS_SOCKET, args);
    if (rc < 0) {
        return -1;
    }
    fd = (int)rc;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    /* The DM500 is big-endian: a host-order uint16 is already in network
     * byte order, so htons() is the identity here. */
    sa.sin_port = (uint16_t)port;
    sa.sin_addr = 0;
    args[0] = (unsigned long)fd;
    args[1] = (unsigned long)&sa;
    args[2] = sizeof sa;
    rc = socketcall(SYS_BIND, args);
    if (rc < 0) {
        (void)sc(NR_close, fd, 0, 0, 0, 0, 0);
        return -1;
    }
    args[0] = (unsigned long)fd;
    args[1] = 4;
    args[2] = 0;
    rc = socketcall(SYS_LISTEN, args);
    if (rc < 0) {
        (void)sc(NR_close, fd, 0, 0, 0, 0, 0);
        return -1;
    }
    return fd;
}

int platform_tcp_accept(int listen_fd) {
    unsigned long args[3];

    args[0] = (unsigned long)listen_fd;
    args[1] = 0;
    args[2] = 0;
    return (int)socketcall(SYS_ACCEPT, args);
}

int platform_tcp_send(int fd, const void *buf, int len) {
    unsigned long args[4];

    args[0] = (unsigned long)fd;
    args[1] = (unsigned long)buf;
    args[2] = (unsigned long)len;
    args[3] = MSG_NOSIGNAL;
    return (int)socketcall(SYS_SEND, args);
}
