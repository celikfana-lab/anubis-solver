// vchip_main.cpp — Verilator host for the virtual PCIe Anubis chip.
//
// Two modes:
//
//   vchip --selftest
//       Reset the RTL, write a challenge and nonce through BAR0, start the
//       SHA-256 job, poll STATUS, and print the tag.  This exercises the same
//       AXI4-Lite path the guest driver uses, without QEMU.
//
//   vchip --socket /tmp/anubis.sock
//       Expose the RTL as a vfio-user PCI device.  QEMU attaches with
//           -device vfio-user-pci,socket=/tmp/anubis.sock
//       and the guest sees a normal PCI function (1b36:0a0b) whose BAR0 is
//       this Verilog register file.  Each BAR access is applied to the RTL
//       and followed by a slice of simulation time, so polling registers makes
//       the engines advance.
#include "Vanubis_vchip.h"
#include "verilated.h"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include <libvfio-user.h>

// ---- BAR0 contract (kept in sync with card/linux/anubis_pci.h) -------------
#define ANUBIS_ID        0xA0B15C01u
#define REG_ID           0x000
#define REG_CTRL         0x004
#define REG_STATUS       0x008
#define REG_NONCE_LO     0x00C
#define REG_NONCE_HI     0x010
#define REG_CH_LEN       0x014
#define REG_CH_DATA      0x018
#define REG_CH_INDEX     0x01C
#define REG_DIFF         0x020
#define REG_HASHES       0x024
#define REG_HIT_NONCE_LO 0x028
#define REG_HIT_NONCE_HI 0x02C
#define REG_RESULT(i)    (0x040 + 4 * (i))

#define CTRL_START  0x1u
#define STATUS_DONE 0x2u

#define BAR_SIZE 0x200

static Vanubis_vchip *g_top;
static uint64_t g_cycles;
static unsigned g_slice = 5000;   // simulation cycles granted per BAR access

static const char *g_sock;

static void tick()
{
    g_top->clk = 1;
    g_top->eval();
    g_top->clk = 0;
    g_top->eval();
    g_cycles++;
}

static void run_cycles(unsigned n)
{
    for (unsigned i = 0; i < n; i++)
        tick();
}

static void reset_chip()
{
    g_top->rst_n = 0;
    g_top->s_axil_awvalid = 0;
    g_top->s_axil_wvalid  = 0;
    g_top->s_axil_bready  = 0;
    g_top->s_axil_arvalid = 0;
    g_top->s_axil_rready  = 0;
    run_cycles(16);
    g_top->rst_n = 1;
    run_cycles(16);
}

// ---- AXI4-Lite BAR0 transactions -----------------------------------------
static void axi_write(uint32_t addr, uint32_t data)
{
    /* Drain a response left over from the previous transaction. */
    if (g_top->s_axil_bvalid) {
        g_top->s_axil_bready = 1;
        for (int i = 0; i < 16 && g_top->s_axil_bvalid; i++)
            tick();
    }

    g_top->s_axil_awaddr  = addr;
    g_top->s_axil_awvalid = 1;
    g_top->s_axil_wdata   = data;
    g_top->s_axil_wvalid  = 1;
    g_top->s_axil_bready  = 1;

    for (int i = 0; i < 256 && !g_top->s_axil_bvalid; i++)
        tick();

    g_top->s_axil_awvalid = 0;
    g_top->s_axil_wvalid  = 0;
    for (int i = 0; i < 16 && g_top->s_axil_bvalid; i++)
        tick();
    g_top->s_axil_bready = 0;
    tick();
    run_cycles(4);
}

static uint32_t axi_read(uint32_t addr)
{
    if (g_top->s_axil_rvalid) {
        g_top->s_axil_rready = 1;
        for (int i = 0; i < 16 && g_top->s_axil_rvalid; i++)
            tick();
    }

    g_top->s_axil_araddr  = addr;
    g_top->s_axil_arvalid = 1;
    g_top->s_axil_rready  = 1;

    uint32_t data = 0xDEAD0000u;
    for (int i = 0; i < 256; i++) {
        tick();
        if (g_top->s_axil_rvalid) {
            data = g_top->s_axil_rdata;
            break;
        }
    }
    g_top->s_axil_arvalid = 0;
    for (int i = 0; i < 16 && g_top->s_axil_rvalid; i++)
        tick();
    g_top->s_axil_rready = 0;
    tick();
    run_cycles(4);
    return data;
}

static uint32_t bar_read32(uint32_t off)
{
    uint32_t v = axi_read(off & ~3u);
    run_cycles(g_slice);
    return v;
}

static void bar_write32(uint32_t off, uint32_t v)
{
    axi_write(off & ~3u, v);
    run_cycles(g_slice);
}

// ---- vfio-user BAR0 callback ---------------------------------------------
static ssize_t bar0_access(vfu_ctx_t *ctx, char * const buf, size_t count,
                           loff_t offset, const bool is_write)
{
    (void)ctx;
    if (offset + count > BAR_SIZE) {
        errno = EINVAL;
        return -1;
    }

    for (size_t i = 0; i < count; i += 4) {
        uint32_t word_off = (uint32_t)((offset + i) & ~3u);
        uint32_t shift    = (uint32_t)((offset + i) & 3u);
        size_t   n        = count - i < 4 ? count - i : 4;

        if (is_write) {
            uint32_t old = (n == 4) ? 0 : axi_read(word_off);
            uint32_t w = old;
            memcpy((char *)&w + shift, buf + i, n);
            axi_write(word_off, w);
            /* no time slice on writes: program load is 2048 MMIO writes and
             * must not cost 2048 * 5000 simulated cycles.  Reads are where a
             * polling driver buys execution time. */
        } else {
            uint32_t v = axi_read(word_off);
            memcpy(buf + i, (char *)&v + shift, n);
            run_cycles(g_slice);
        }
    }
    return count;
}

static void dma_register(vfu_ctx_t *ctx, vfu_dma_info_t *info)
{
    (void)ctx; (void)info;
}
static void dma_unregister(vfu_ctx_t *ctx, vfu_dma_info_t *info)
{
    (void)ctx; (void)info;
}

static void log_cb(vfu_ctx_t *ctx, int level, const char *msg)
{
    (void)ctx;
    if (level <= LOG_ERR)
        fprintf(stderr, "anubis-vchip: %s\n", msg);
}

static int run_vfio(const char *sock)
{
    unlink(sock);

    vfu_ctx_t *ctx = vfu_create_ctx(VFU_TRANS_SOCK, sock, 0, NULL,
                                    VFU_DEV_TYPE_PCI);
    if (!ctx) {
        perror("vfu_create_ctx");
        return 1;
    }
    vfu_setup_log(ctx, log_cb, LOG_ERR);

    if (vfu_pci_init(ctx, VFU_PCI_TYPE_CONVENTIONAL,
                     PCI_HEADER_TYPE_NORMAL, 1) < 0) {
        perror("vfu_pci_init");
        return 1;
    }
    vfu_pci_set_id(ctx, 0x1B36, 0x0A0B, 0x0000, 0x0000);
    vfu_pci_set_class(ctx, 0xFF, 0x00, 0x00);

    if (vfu_setup_region(ctx, VFU_PCI_DEV_BAR0_REGION_IDX, BAR_SIZE,
                         bar0_access, VFU_REGION_FLAG_RW | VFU_REGION_FLAG_MEM,
                         NULL, 0, -1, 0) < 0) {
        perror("vfu_setup_region");
        return 1;
    }
    if (vfu_setup_device_nr_irqs(ctx, VFU_DEV_INTX_IRQ, 1) < 0) {
        perror("vfu_setup_device_nr_irqs");
        return 1;
    }
    if (vfu_setup_device_dma(ctx, LIBVFIO_USER_MAX_DMA_REGIONS,
                             dma_register, dma_unregister) < 0) {
        perror("vfu_setup_device_dma");
        return 1;
    }
    if (vfu_realize_ctx(ctx) < 0) {
        perror("vfu_realize_ctx");
        return 1;
    }

    fprintf(stderr, "anubis-vchip: RTL up, PCI 1b36:0a0b, BAR0 %#x bytes, "
            "socket %s\n", BAR_SIZE, sock);

    for (;;) {
        if (vfu_attach_ctx(ctx) < 0) {
            if (errno == EINTR)
                continue;
            perror("vfu_attach_ctx");
            break;
        }
        fprintf(stderr, "anubis-vchip: guest attached\n");

        for (;;) {
            int ret = vfu_run_ctx(ctx);
            if (ret == 0)
                continue;
            if (errno == EINTR)
                continue;
            if (errno == ENOTCONN) {
                fprintf(stderr, "anubis-vchip: guest detached\n");
                break;
            }
            perror("vfu_run_ctx");
            vfu_destroy_ctx(ctx);
            return 1;
        }
    }
    vfu_destroy_ctx(ctx);
    return 0;
}

// ---- host side self-test --------------------------------------------------
static int selftest()
{
    static const char msg[] = "hello anubis";
    const uint64_t nonce = 0x0123456789ABCDEFULL;

    reset_chip();

    uint32_t id = axi_read(REG_ID);
    printf("ID       %08x\n", id);
    if (id != ANUBIS_ID) {
        fprintf(stderr, "FAIL: bad ID\n");
        return 1;
    }

    axi_write(REG_CH_LEN, sizeof(msg) - 1);
    axi_write(REG_CH_INDEX, 0);
    for (size_t i = 0; i < sizeof(msg) - 1; i += 4) {
        uint32_t w = 0;
        memcpy(&w, msg + i, (sizeof(msg) - 1 - i) < 4 ? (sizeof(msg) - 1 - i) : 4);
        axi_write(REG_CH_DATA, w);
    }
    axi_write(REG_NONCE_LO, (uint32_t)nonce);
    axi_write(REG_NONCE_HI, (uint32_t)(nonce >> 32));
    axi_write(REG_DIFF, 0);
    axi_write(REG_CTRL, CTRL_START);

    uint32_t status = 0;
    for (int i = 0; i < 100000; i++) {
        status = axi_read(REG_STATUS);
        if (status & STATUS_DONE)
            break;
        run_cycles(2000);
    }
    if (!(status & STATUS_DONE)) {
        fprintf(stderr, "FAIL: timeout, status=%08x\n", status);
        return 1;
    }

    uint8_t tag[32];
    for (int i = 0; i < 8; i++) {
        uint32_t w = axi_read(REG_RESULT(i));
        tag[4*i + 0] = w & 0xff;
        tag[4*i + 1] = (w >> 8) & 0xff;
        tag[4*i + 2] = (w >> 16) & 0xff;
        tag[4*i + 3] = (w >> 24) & 0xff;
    }

    printf("TAG      ");
    for (int i = 0; i < 32; i++)
        printf("%02x", tag[i]);
    printf("\n");
    printf("EXPECT   2793cb961005ddab986fb8cc103078be7e6ef02acd26623c1a9b601fd0962c44\n");
    printf("CYCLES   %llu\n", (unsigned long long)g_cycles);

    bool ok = true;
    static const uint8_t expect[32] = {
        0x27,0x93,0xcb,0x96,0x10,0x05,0xdd,0xab,
        0x98,0x6f,0xb8,0xcc,0x10,0x30,0x78,0xbe,
        0x7e,0x6e,0xf0,0x2a,0xcd,0x26,0x62,0x3c,
        0x1a,0x9b,0x60,0x1f,0xd0,0x96,0x2c,0x44
    };
    for (int i = 0; i < 32; i++)
        if (tag[i] != expect[i]) ok = false;
    printf("%s\n", ok ? "PASS: RTL BAR0 self-test" : "FAIL: tag mismatch");
    return ok ? 0 : 1;
}

static void usage(const char *p)
{
    fprintf(stderr,
        "usage: %s --selftest\n"
        "       %s --socket PATH [--slice CYCLES]\n", p, p);
}

int main(int argc, char **argv)
{
    bool do_selftest = false;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--selftest")) {
            do_selftest = true;
        } else if (!strcmp(argv[i], "--socket") && i + 1 < argc) {
            g_sock = argv[++i];
        } else if (!strcmp(argv[i], "--slice") && i + 1 < argc) {
            g_slice = (unsigned)strtoul(argv[++i], NULL, 0);
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    Verilated::commandArgs(1, argv);
    g_top = new Vanubis_vchip;
    reset_chip();

    int rc;
    if (g_sock) {
        rc = run_vfio(g_sock);
    } else if (do_selftest) {
        rc = selftest();
    } else {
        usage(argv[0]);
        rc = 2;
    }

    delete g_top;
    return rc;
}
