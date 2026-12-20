/* test_ui.c - render the three DM500 screens to PPM on the host.
 *
 * This is the preview that lets the layout be checked without a TV:
 * make preview && convert preview-ready.ppm preview-ready.png
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "palette.h"
#include "ui.h"

#define W 720
#define H 576

static uint8_t fb[W * H];

static void write_ppm(const char *path) {
    FILE *f = fopen(path, "wb");
    int y, x;

    if (f == 0) {
        perror(path);
        return;
    }
    fprintf(f, "P6\n%d %d\n255\n", W, H);
    for (y = 0; y < H; y++) {
        for (x = 0; x < W; x++) {
            unsigned idx = fb[y * W + x];

            if (idx >= 16) {
                idx = 0;
            }
            fwrite(anubis_palette[idx], 1, 3, f);
        }
    }
    fclose(f);
}

int main(void) {
    static const uint8_t digest[32] = {
        0x00, 0x06, 0x2e, 0x31, 0xd8, 0x34, 0xe9, 0x6a,
        0x68, 0xe8, 0x09, 0x5f, 0x4f, 0xfb, 0x2d, 0xc2,
        0xaa, 0x07, 0xaa, 0x92, 0xeb, 0xee, 0xf2, 0x33,
        0x11, 0x0f, 0x9b, 0x17, 0x6f, 0x3a, 0x2e, 0xee
    };

    ui_attach(fb, W, H, W);

    ui_ready(8765);
    write_ppm("preview-ready.ppm");

    ui_solving(24, 0x0009fc00u, "ps1-demo");
    ui_solving_update(24, 0x0009fc00u, 654336ULL, 3800, 3800, 170, 4243,
                      0, 3);
    write_ppm("preview-solving.ppm");

    ui_done(12, 1206, digest, 1207, 1234, 978, "ps1-demo");
    write_ppm("preview-solved.ppm");

    puts("wrote preview-ready.ppm, preview-solving.ppm, preview-solved.ppm");
    return 0;
}
