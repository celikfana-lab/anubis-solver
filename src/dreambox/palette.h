/* palette.h - the 16 EGA-compatible entries used by the DM500 UI.
 *
 * vulcanfb is an 8bpp pseudocolor framebuffer. The kernel's default cmap has
 * the standard 16 EGA colours in entries 0..15; this port asks the driver to
 * replace them with these PS1-inspired values. Some 2.6.9 vulcanfb builds
 * ignore the colormap update, so every index used here also has a sensible
 * EGA fallback: 0/1/4/7/8/10/11/14/15 are black, blue, red, light grey, dark
 * grey, green, cyan, yellow and white in the default palette.
 *
 * Part of anubis-solver; MIT, see LICENSE.
 */
#pragma once

#define UI_BG 0
#define UI_HEADER 1
#define UI_FOOTER 4
#define UI_LIGHT 7
#define UI_TRACK 8
#define UI_GREEN 10
#define UI_CYAN 11
#define UI_YELLOW 14
#define UI_WHITE 15

static const unsigned char anubis_palette[16][3] = {
    { 8, 6, 18 },     /* 0  background: near-black navy */
    { 42, 28, 92 },   /* 1  header: deep purple */
    { 0, 150, 0 },    /* 2  green */
    { 0, 170, 170 },  /* 3  cyan */
    { 225, 70, 110 }, /* 4  footer: pink-red */
    { 170, 0, 170 },  /* 5  magenta */
    { 170, 85, 0 },   /* 6  brown */
    { 190, 195, 215 },/* 7  light grey */
    { 60, 66, 96 },   /* 8  progress track */
    { 80, 120, 255 }, /* 9  bright blue */
    { 70, 210, 120 }, /* 10 green status */
    { 80, 225, 210 }, /* 11 teal progress fill */
    { 255, 90, 90 },  /* 12 bright red */
    { 255, 90, 220 }, /* 13 bright magenta */
    { 255, 220, 80 }, /* 14 yellow */
    { 240, 242, 255 } /* 15 white text */
};
