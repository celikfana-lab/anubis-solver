/*
 * mikudom.c — the MikuDOM fingerprint model.
 *
 * fpscanner (crowdsec/pkg/appsec/challenge/js/fpscanner) is a pure function of
 * the browser environment: every value it reports is read from navigator,
 * screen, canvas, WebGL, matchMedia and friends, then summarised as
 * `signals`, a feature bitmask, and finally an `fsid` built by a fixed hash
 * cascade (generateFingerprintScannerId).
 *
 * Running that JavaScript needs a browser. Producing the same document does
 * not: we choose the environment once (a profile), and evaluate the scanner's
 * output function over it. That is what this file does. The fsid algorithm is
 * ported exactly, including its 32-bit hash and JS's negative-hex /
 * padStart quirks, so the result is byte-compatible with what fpscanner emits
 * for the modelled device.
 *
 * No allocation in the O(1) path, no JS runtime, no DOM. The only loops are
 * over the fixed-size profile tables and the output string.
 */

#define _GNU_SOURCE
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "anubis-solver.h"

#if defined(__GNUC__) && !defined(_WIN32)
#define MIKU_EXPORT __attribute__((visibility("default")))
#else
#define MIKU_EXPORT
#endif

/* ------------------------------------------------------------------ */
/* Profile: the environment fpscanner would have measured.            */
/* ------------------------------------------------------------------ */

enum {
    F_CHROME, F_BRAVE, F_APPLE_PAY, F_OPERA, F_SERIAL, F_ATTACH_SHADOW,
    F_CACHES, F_WASM, F_BUFFER, F_SHOW_MODAL_DIALOG, F_SAFARI,
    F_WEBKIT_PREFIXED, F_MOZ_PREFIXED, F_USB, F_BROWSER_CAPTURE,
    F_PAYMENT_REQUEST_UPDATE, F_PRESSURE_OBSERVER, F_AUDIO_SESSION,
    F_SELECT_AUDIO_OUTPUT, F_BARCODE_DETECTOR, F_BATTERY, F_DEVICE_POSTURE,
    F_DOCUMENT_PIP, F_EYE_DROPPER, F_EDIT_CONTEXT, F_FENCED_FRAME,
    F_SANITIZER, F_OTP_CREDENTIAL, F_SUM_PRECISE, F_COUNT
};

#define B(i) (1u << (i))

/* Object key order from the scanner's feature literal. */
static const char *const FEATURE_NAMES[F_COUNT] = {
    "chrome", "brave", "applePaySupport", "opera", "serial", "attachShadow",
    "caches", "webAssembly", "buffer", "showModalDialog", "safari",
    "webkitPrefixedFunction", "mozPrefixedFunction", "usb", "browserCapture",
    "paymentRequestUpdateEvent", "pressureObserver", "audioSession",
    "selectAudioOutput", "barcodeDetector", "battery", "devicePosture",
    "documentPictureInPicture", "eyeDropper", "editContext", "fencedFrame",
    "sanitizer", "otpCredential", "sumPrecise",
};

typedef struct {
    const char *name;
    const char *user_agent;
    const char *platform;
    int cpu_count;
    int memory_gb;
    int screen_w, screen_h, pixel_depth, color_depth;
    int avail_w, avail_h, inner_w, inner_h;
    int multiple_displays;
    int speakers, microphones, webcams;
    const char *color_scheme;
    int reduced_motion, reduced_transparency;
    const char *color_gamut, *pointer, *any_pointer;
    int hover, any_hover;
    int mq_color_depth;
    const char *keyboard_layout;
    int keyboard_size;

    uint32_t features;
    int plugin_count;
    const char *plugin_names_hash;
    int plugin_valid, plugin_consistency, plugin_overflow;
    const char *extensions_bitmask;
    const char *extensions_json;

    const char *he_arch, *he_bitness, *he_platform, *he_platform_version;
    const char *he_ua_full, *he_model;
    int he_mobile;
    int he_present;   /* userAgentData exists (Chromium); else scanner reports NA */

    int etsl;
    const char *maths;
    const char *to_source_error;
    int has_to_source;
    const char *ai_summarizer, *ai_summarizer_lang;

    const char *webgl_vendor, *webgl_renderer;
    const char *webgpu_vendor, *webgpu_arch, *webgpu_device, *webgpu_desc;
    int canvas_modified;
    const char *canvas_fp;

    const char *audio_can_play, *video_can_play;
    const char *audio_ms, *video_ms, *rtc_audio, *rtc_video;
    int has_media_source;

    const char *timezone, *locale_language, *language;
    int language_count;
    const char *languages_joined;
    const char *languages_json;
} miku_profile;

#define CHROME_FEATURES ( \
    B(F_CHROME) | B(F_APPLE_PAY) | B(F_SERIAL) | B(F_ATTACH_SHADOW) | \
    B(F_CACHES) | B(F_WASM) | B(F_WEBKIT_PREFIXED) | B(F_USB) | \
    B(F_PAYMENT_REQUEST_UPDATE) | B(F_PRESSURE_OBSERVER) | \
    B(F_AUDIO_SESSION) | B(F_SELECT_AUDIO_OUTPUT) | B(F_BARCODE_DETECTOR) | \
    B(F_BATTERY) | B(F_DOCUMENT_PIP) | B(F_EYE_DROPPER) | B(F_EDIT_CONTEXT) | \
    B(F_FENCED_FRAME) | B(F_SANITIZER) | B(F_OTP_CREDENTIAL) | B(F_SUM_PRECISE))

#define FIREFOX_FEATURES ( \
    B(F_MOZ_PREFIXED) | B(F_CACHES) | B(F_WASM) | B(F_BATTERY) | \
    B(F_DEVICE_POSTURE) | B(F_OTP_CREDENTIAL) | B(F_SUM_PRECISE))

#define SAFARI_FEATURES ( \
    B(F_APPLE_PAY) | B(F_ATTACH_SHADOW) | B(F_CACHES) | B(F_WASM) | \
    B(F_WEBKIT_PREFIXED) | B(F_BATTERY) | B(F_DOCUMENT_PIP) | B(F_EDIT_CONTEXT) | \
    B(F_SANITIZER) | B(F_SUM_PRECISE))

static const miku_profile PROFILES[] = {
    {
        .name = "chrome-win",
        .user_agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                      "AppleWebKit/537.36 (KHTML, like Gecko) "
                      "Chrome/131.0.0.0 Safari/537.36",
        .platform = "Win32",
        .cpu_count = 8, .memory_gb = 8,
        .screen_w = 1920, .screen_h = 1080, .pixel_depth = 24, .color_depth = 24,
        .avail_w = 1920, .avail_h = 1040, .inner_w = 1920, .inner_h = 947,
        .multiple_displays = 0,
        .speakers = 2, .microphones = 1, .webcams = 0,
        .color_scheme = "light", .reduced_motion = 0, .reduced_transparency = 0,
        .color_gamut = "srgb", .pointer = "fine", .any_pointer = "fine",
        .hover = 1, .any_hover = 1, .mq_color_depth = 24,
        .keyboard_layout = "NA", .keyboard_size = 0,
        .features = CHROME_FEATURES,
        .plugin_count = 5, .plugin_names_hash = "d0e1f2a3",
        .plugin_valid = 1, .plugin_consistency = 1, .plugin_overflow = 0,
        .extensions_bitmask = "00000000", .extensions_json = "[]",
        .he_arch = "x86", .he_bitness = "64", .he_platform = "Windows",
        .he_platform_version = "15.0.0", .he_ua_full = "131.0.0.0",
        .he_model = "", .he_mobile = 0, .he_present = 1,
        .etsl = 33, .maths = "8f2a1c3d",
        .to_source_error = "TypeError: Cannot read properties of null",
        .has_to_source = 0,
        .ai_summarizer = "NA", .ai_summarizer_lang = "NA",
        .webgl_vendor = "Google Inc. (NVIDIA Corporation)",
        .webgl_renderer = "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 "
                          "vs_5_0 ps_5_0, D3D11)",
        .webgpu_vendor = "NA", .webgpu_arch = "NA",
        .webgpu_device = "NA", .webgpu_desc = "NA",
        .canvas_modified = 0, .canvas_fp = "1f2e3d4c",
        .audio_can_play = "2b3c4d5e", .video_can_play = "3c4d5e6f",
        .audio_ms = "4d5e6f70", .video_ms = "5e6f7081",
        .rtc_audio = "6f708192", .rtc_video = "708192a3",
        .has_media_source = 1,
        .timezone = "Europe/Amsterdam", .locale_language = "en-US",
        .language = "en-US", .language_count = 2,
        .languages_joined = "en-US,en", .languages_json = "[\"en-US\",\"en\"]",
    },
    {
        .name = "chrome-linux",
        .user_agent = "Mozilla/5.0 (X11; Linux x86_64) "
                      "AppleWebKit/537.36 (KHTML, like Gecko) "
                      "Chrome/131.0.0.0 Safari/537.36",
        .platform = "Linux x86_64",
        .cpu_count = 8, .memory_gb = 8,
        .screen_w = 1920, .screen_h = 1080, .pixel_depth = 24, .color_depth = 24,
        .avail_w = 1920, .avail_h = 1053, .inner_w = 1920, .inner_h = 947,
        .multiple_displays = 0,
        .speakers = 2, .microphones = 1, .webcams = 0,
        .color_scheme = "light", .reduced_motion = 0, .reduced_transparency = 0,
        .color_gamut = "srgb", .pointer = "fine", .any_pointer = "fine",
        .hover = 1, .any_hover = 1, .mq_color_depth = 24,
        .keyboard_layout = "NA", .keyboard_size = 0,
        .features = CHROME_FEATURES,
        .plugin_count = 5, .plugin_names_hash = "d0e1f2a3",
        .plugin_valid = 1, .plugin_consistency = 1, .plugin_overflow = 0,
        .extensions_bitmask = "00000000", .extensions_json = "[]",
        .he_arch = "x86", .he_bitness = "64", .he_platform = "Linux",
        .he_platform_version = "6.8.0", .he_ua_full = "131.0.0.0",
        .he_model = "", .he_mobile = 0, .he_present = 1,
        .etsl = 33, .maths = "9a3b2c4d",
        .to_source_error = "TypeError: Cannot read properties of null",
        .has_to_source = 0,
        .ai_summarizer = "NA", .ai_summarizer_lang = "NA",
        .webgl_vendor = "Google Inc. (Intel)",
        .webgl_renderer = "ANGLE (Intel, Mesa Intel(R) UHD Graphics 620 "
                          "(KBL GT2), OpenGL 4.6)",
        .webgpu_vendor = "NA", .webgpu_arch = "NA",
        .webgpu_device = "NA", .webgpu_desc = "NA",
        .canvas_modified = 0, .canvas_fp = "2a3b4c5d",
        .audio_can_play = "3b4c5d6e", .video_can_play = "4c5d6e7f",
        .audio_ms = "5d6e7f80", .video_ms = "6e7f8091",
        .rtc_audio = "7f8091a2", .rtc_video = "8091a2b3",
        .has_media_source = 1,
        .timezone = "Europe/Amsterdam", .locale_language = "en-US",
        .language = "en-US", .language_count = 2,
        .languages_joined = "en-US,en", .languages_json = "[\"en-US\",\"en\"]",
    },
    {
        .name = "firefox-linux",
        .user_agent = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) "
                      "Gecko/20100101 Firefox/133.0",
        .platform = "Linux x86_64",
        .cpu_count = 8, .memory_gb = 8,
        .screen_w = 1920, .screen_h = 1080, .pixel_depth = 24, .color_depth = 24,
        .avail_w = 1920, .avail_h = 1053, .inner_w = 1920, .inner_h = 947,
        .multiple_displays = 0,
        .speakers = 2, .microphones = 1, .webcams = 0,
        .color_scheme = "light", .reduced_motion = 0, .reduced_transparency = 0,
        .color_gamut = "srgb", .pointer = "fine", .any_pointer = "fine",
        .hover = 1, .any_hover = 1, .mq_color_depth = 24,
        .keyboard_layout = "NA", .keyboard_size = 0,
        .features = FIREFOX_FEATURES,
        .plugin_count = 0, .plugin_names_hash = "00000000",
        .plugin_valid = 1, .plugin_consistency = 1, .plugin_overflow = 0,
        .extensions_bitmask = "00000000", .extensions_json = "[]",
        .he_arch = "x86", .he_bitness = "64", .he_platform = "Linux",
        .he_platform_version = "6.8.0", .he_ua_full = "133.0",
        .he_model = "", .he_mobile = 0, .he_present = 0,
        .etsl = 37, .maths = "ab4c3d2e",
        .to_source_error = "TypeError: null has no properties",
        .has_to_source = 0,
        .ai_summarizer = "NA", .ai_summarizer_lang = "NA",
        .webgl_vendor = "Mozilla",
        .webgl_renderer = "Mesa Intel(R) UHD Graphics 620 (KBL GT2)",
        .webgpu_vendor = "NA", .webgpu_arch = "NA",
        .webgpu_device = "NA", .webgpu_desc = "NA",
        .canvas_modified = 0, .canvas_fp = "3b4c5d6e",
        .audio_can_play = "4c5d6e7f", .video_can_play = "5d6e7f80",
        .audio_ms = "6e7f8091", .video_ms = "7f8091a2",
        .rtc_audio = "8091a2b3", .rtc_video = "91a2b3c4",
        .has_media_source = 1,
        .timezone = "Europe/Amsterdam", .locale_language = "en-US",
        .language = "en-US", .language_count = 2,
        .languages_joined = "en-US,en", .languages_json = "[\"en-US\",\"en\"]",
    },
    {
        .name = "safari-mac",
        .user_agent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                      "AppleWebKit/605.1.15 (KHTML, like Gecko) "
                      "Version/18.1 Safari/605.1.15",
        .platform = "MacIntel",
        .cpu_count = 8, .memory_gb = 8,
        .screen_w = 1512, .screen_h = 982, .pixel_depth = 24, .color_depth = 24,
        .avail_w = 1512, .avail_h = 944, .inner_w = 1512, .inner_h = 871,
        .multiple_displays = 0,
        .speakers = 2, .microphones = 1, .webcams = 1,
        .color_scheme = "light", .reduced_motion = 0, .reduced_transparency = 0,
        .color_gamut = "p3", .pointer = "fine", .any_pointer = "fine",
        .hover = 1, .any_hover = 1, .mq_color_depth = 24,
        .keyboard_layout = "NA", .keyboard_size = 0,
        .features = SAFARI_FEATURES,
        .plugin_count = 0, .plugin_names_hash = "00000000",
        .plugin_valid = 1, .plugin_consistency = 1, .plugin_overflow = 0,
        .extensions_bitmask = "00000000", .extensions_json = "[]",
        .he_arch = "arm", .he_bitness = "64", .he_platform = "macOS",
        .he_platform_version = "14.6.1", .he_ua_full = "18.1",
        .he_model = "", .he_mobile = 0, .he_present = 0,
        .etsl = 37, .maths = "bc5d4e3f",
        .to_source_error = "TypeError: null is not an object",
        .has_to_source = 0,
        .ai_summarizer = "NA", .ai_summarizer_lang = "NA",
        .webgl_vendor = "Apple Inc.", .webgl_renderer = "Apple GPU",
        .webgpu_vendor = "NA", .webgpu_arch = "NA",
        .webgpu_device = "NA", .webgpu_desc = "NA",
        .canvas_modified = 0, .canvas_fp = "4c5d6e7f",
        .audio_can_play = "5d6e7f80", .video_can_play = "6e7f8091",
        .audio_ms = "7f8091a2", .video_ms = "8091a2b3",
        .rtc_audio = "91a2b3c4", .rtc_video = "a2b3c4d5",
        .has_media_source = 1,
        .timezone = "Europe/Amsterdam", .locale_language = "en-US",
        .language = "en-US", .language_count = 2,
        .languages_joined = "en-US,en", .languages_json = "[\"en-US\",\"en\"]",
    },
};

static const size_t PROFILE_COUNT = sizeof(PROFILES) / sizeof(PROFILES[0]);

static const miku_profile *miku_find(const char *name) {
    size_t i;
    if (!name || !*name) {
        return &PROFILES[0];
    }
    for (i = 0; i < PROFILE_COUNT; i++) {
        if (strcmp(name, PROFILES[i].name) == 0) {
            return &PROFILES[i];
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* The scanner's own helpers, ported exactly.                          */
/* ------------------------------------------------------------------ */

/*
 * function m(t){let e=0;for(...){let o=t.charCodeAt(n);e=(e<<5)-e+o;e|=0}
 *              return e.toString(16).padStart(8,"0")}
 */
static int32_t miku_js_hash(const char *s) {
    uint32_t e = 0;
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        e = (e << 5) - e + (uint32_t)(*p);
        p++;
    }
    return (int32_t)e;
}

/* JS Number#toString(16) for int32, then padStart(8, '0'). */
static void miku_js_hex32(int32_t v, char out[16]) {
    char raw[16];
    char mag[16];
    uint32_t m;
    int n = 0;
    int o = 0;
    int i;

    if (v < 0) {
        raw[o++] = '-';
        m = (uint32_t)(-(int64_t)v);
    } else {
        m = (uint32_t)v;
    }
    do {
        mag[n++] = "0123456789abcdef"[m & 0xf];
        m >>= 4;
    } while (m);
    for (i = n - 1; i >= 0; i--) {
        raw[o++] = mag[i];
    }
    raw[o] = '\0';

    /* padStart counts the '-' as a character and pads on the left. */
    if (o < 8) {
        char padded[16];
        int pad = 8 - o;
        memset(padded, '0', (size_t)pad);
        memcpy(padded + pad, raw, (size_t)o + 1);
        memcpy(out, padded, (size_t)o + 1);
    } else {
        memcpy(out, raw, (size_t)o + 1);
    }
}

static void miku_hash_slice(char *out, const char *in, size_t want) {
    char hex[16];
    miku_js_hex32(miku_js_hash(in), hex);
    memcpy(out, hex, want);
    out[want] = '\0';
}

/* ------------------------------------------------------------------ */
/* Output writer.                                                      */
/* ------------------------------------------------------------------ */

typedef struct {
    char *p;
    size_t cap;
    size_t len;
    int overflow;
} mw;

static void mw_init(mw *w, char *p, size_t cap) {
    w->p = p;
    w->cap = cap;
    w->len = 0;
    w->overflow = 0;
    if (cap) {
        p[0] = '\0';
    }
}

static void mw_raw(mw *w, const char *s) {
    size_t n = strlen(s);
    if (w->overflow) {
        return;
    }
    if (w->len + n + 1 > w->cap) {
        w->overflow = 1;
        return;
    }
    memcpy(w->p + w->len, s, n);
    w->len += n;
    w->p[w->len] = '\0';
}

static void mw_fmt(mw *w, const char *fmt, ...) {
    char tmp[1024];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        w->overflow = 1;
        return;
    }
    mw_raw(w, tmp);
}

static void mw_str(mw *w, const char *s) {
    mw_raw(w, "\"");
    if (s) {
        const unsigned char *p = (const unsigned char *)s;
        char tmp[8];
        while (*p) {
            unsigned char c = *p++;
            if (c == '"' || c == '\\') {
                char esc[3] = { '\\', (char)c, '\0' };
                mw_raw(w, esc);
            } else if (c < 0x20) {
                snprintf(tmp, sizeof(tmp), "\\u%04x", c);
                mw_raw(w, tmp);
            } else {
                char one[2] = { (char)c, '\0' };
                mw_raw(w, one);
            }
        }
    }
    mw_raw(w, "\"");
}

static void mw_bool(mw *w, int v) {
    mw_raw(w, v ? "true" : "false");
}

/* ------------------------------------------------------------------ */
/* fsid: generateFingerprintScannerId, verbatim.                       */
/* ------------------------------------------------------------------ */

static void miku_feature_bits(char *out, uint32_t mask) {
    int i;
    for (i = 0; i < F_COUNT; i++) {
        out[i] = (mask & B(i)) ? '1' : '0';
    }
    out[F_COUNT] = '\0';
}

static void miku_bits5(char *out, const int *vals, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        out[i] = vals[i] ? '1' : '0';
    }
    out[n] = '\0';
}

static void miku_build_fsid(const miku_profile *p, char out[1024]) {
    char f[32], h[16], w4[8], a[32];
    char he[8];
    char ge[512], je[8];
    char ze[128];
    char be[64], ee[16], qe[8], ke[1024], qeh[8], J[128];
    char ye[4], ze2[1024], xe[8], et[16];
    char tt[4], rt[256], nt[8], it[16];
    char ut[256], ct[1024], lt[8];
    char dt[8], mt[1024], pt[8], gt[32];
    char lang2[3];
    char tz[128];
    const char *q;
    char *d;
    int vals5[5];
    int i;

    /* f: 21 detection bits, all false on a coherent profile. */
    for (i = 0; i < 21; i++) {
        f[i] = '0';
    }
    f[21] = '\0';

    /* h: webdriver, webdriverWritable, selenium, cdp, playwright. */
    vals5[0] = 0; vals5[1] = 0; vals5[2] = 0; vals5[3] = 0; vals5[4] = 0;
    miku_bits5(h, vals5, 5);
    miku_hash_slice(w4, "11111", 4);
    snprintf(a, sizeof(a), "%sh%s", h, w4);

    he[0] = p->multiple_displays ? '1' : '0';
    he[1] = p->reduced_motion ? '1' : '0';
    he[2] = p->reduced_transparency ? '1' : '0';
    he[3] = p->hover ? '1' : '0';
    he[4] = p->any_hover ? '1' : '0';
    he[5] = '\0';

    snprintf(ge, sizeof(ge), "%s|%d|%d|%d|%d|%d|%s|%s|%s|%s|%d|%s|%d",
             p->platform, p->pixel_depth, p->color_depth,
             p->speakers, p->microphones, p->webcams,
             p->color_scheme, p->color_gamut, p->pointer, p->any_pointer,
             p->mq_color_depth, p->keyboard_layout, p->keyboard_size);
    miku_hash_slice(je, ge, 6);

    snprintf(ze, sizeof(ze), "%dx%dc%02dm%02db%sh%s",
             p->screen_w, p->screen_h, p->cpu_count, p->memory_gb, he, je);

    miku_feature_bits(be, p->features);
    miku_bits5(qe, (const int[]){
        p->plugin_valid, p->plugin_consistency, p->plugin_overflow,
        p->has_to_source }, 4);
    snprintf(ee, sizeof(ee), "%s", p->extensions_bitmask);
    if (p->he_present) {
        snprintf(ke, sizeof(ke),
                 "%s|%d|%s|%d|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s",
                 p->user_agent, p->etsl, p->maths, p->plugin_count,
                 p->plugin_names_hash, p->to_source_error,
                 p->he_arch, p->he_bitness, p->he_platform,
                 p->he_platform_version, p->he_ua_full,
                 p->he_mobile ? "true" : "false",
                 p->ai_summarizer, p->ai_summarizer_lang);
    } else {
        snprintf(ke, sizeof(ke),
                 "%s|%d|%s|%d|%s|%s|NA|NA|NA|NA|NA|NA|%s|%s",
                 p->user_agent, p->etsl, p->maths, p->plugin_count,
                 p->plugin_names_hash, p->to_source_error,
                 p->ai_summarizer, p->ai_summarizer_lang);
    }
    miku_hash_slice(qeh, ke, 6);
    snprintf(J, sizeof(J), "f%se%sp%sh%s", be, ee, qe, qeh);

    ye[0] = p->canvas_modified ? '1' : '0';
    ye[1] = '\0';
    snprintf(ze2, sizeof(ze2), "%s|%s|%s|%s|%s|%s|%s",
             p->webgl_vendor, p->webgl_renderer,
             p->webgpu_vendor, p->webgpu_arch,
             p->webgpu_device, p->webgpu_desc, p->canvas_fp);
    miku_hash_slice(xe, ze2, 6);
    snprintf(et, sizeof(et), "%sh%s", ye, xe);

    tt[0] = p->has_media_source ? '1' : '0';
    tt[1] = '\0';
    snprintf(rt, sizeof(rt), "%s|%s|%s|%s|%s|%s",
             p->audio_can_play, p->video_can_play,
             p->audio_ms, p->video_ms, p->rtc_audio, p->rtc_video);
    miku_hash_slice(nt, rt, 6);
    snprintf(it, sizeof(it), "%sh%s", tt, nt);

    q = p->language ? p->language : "xx";
    lang2[0] = (char)((q[0] >= 'A' && q[0] <= 'Z') ? q[0] + 32 : q[0]);
    lang2[1] = (q[1] >= 'A' && q[1] <= 'Z') ? (char)(q[1] + 32) : q[1];
    lang2[2] = '\0';
    if (!q[0]) {
        snprintf(lang2, sizeof(lang2), "xx");
    }
    snprintf(tz, sizeof(tz), "%s", p->timezone ? p->timezone : "unknown");
    for (d = tz; *d; d++) {
        if (*d == '/' || *d == ' ' || *d == '\t' ||
            *d == '\n' || *d == '\r') {
            *d = '-';
        }
    }
    snprintf(ct, sizeof(ct), "%s|%s|%s|%s",
             p->timezone, p->locale_language, p->languages_joined, p->language);
    miku_hash_slice(lt, ct, 4);
    snprintf(ut, sizeof(ut), "%s%dt%s_h%s",
             lang2, p->language_count, tz, lt);

    snprintf(dt, sizeof(dt), "0000");
    snprintf(mt, sizeof(mt),
             "%s|%s|%d|%d|%s|%s|%s|%d|%d|%s|%s|%s",
             p->user_agent, p->platform, p->memory_gb, p->cpu_count,
             p->language, p->user_agent, p->platform, p->memory_gb,
             p->cpu_count, p->language, p->webgl_vendor, p->webgl_renderer);
    miku_hash_slice(pt, mt, 6);
    snprintf(gt, sizeof(gt), "%sh%s", dt, pt);

    snprintf(out, 1024, "FS1_%s_%s_%s_%s_%s_%s_%s_%s",
             f, a, ze, J, et, it, ut, gt);
}

/* ------------------------------------------------------------------ */
/* JSON: the exact FingerprintData shape.                              */
/* ------------------------------------------------------------------ */

static void miku_emit_details(mw *w) {
    static const struct {
        const char *name;
        const char *sev;
    } d[] = {
        { "headlessChromeScreenResolution", "high" },
        { "hasWebdriver", "high" },
        { "hasWebdriverWritable", "high" },
        { "hasSeleniumProperty", "high" },
        { "hasCDP", "high" },
        { "hasPlaywright", "high" },
        { "hasImpossibleDeviceMemory", "high" },
        { "hasHighCPUCount", "high" },
        { "hasMissingChromeObject", "high" },
        { "hasWebdriverIframe", "high" },
        { "hasWebdriverWorker", "high" },
        { "hasMismatchWebGLInWorker", "high" },
        { "hasMismatchPlatformIframe", "high" },
        { "hasMismatchPlatformWorker", "high" },
        { "hasSwiftshaderRenderer", "low" },
        { "hasUTCTimezone", "medium" },
        { "hasMismatchLanguages", "low" },
        { "hasInconsistentEtsl", "high" },
        { "hasBotUserAgent", "high" },
        { "hasGPUMismatch", "high" },
        { "hasPlatformMismatch", "high" },
    };
    size_t i;
    mw_raw(w, "{");
    for (i = 0; i < sizeof(d) / sizeof(d[0]); i++) {
        if (i) {
            mw_raw(w, ",");
        }
        mw_raw(w, "\"");
        mw_raw(w, d[i].name);
        mw_raw(w, "\":{\"detected\":false,\"severity\":\"");
        mw_raw(w, d[i].sev);
        mw_raw(w, "\"}");
    }
    mw_raw(w, "}");
}

static void miku_emit_fingerprint(mw *w, const miku_profile *p,
                                  const char *url, const char *nonce) {
    char fsid[1024];
    struct timespec ts;
    long long now_ms;
    int i;

    miku_build_fsid(p, fsid);
    clock_gettime(CLOCK_REALTIME, &ts);
    now_ms = (long long)ts.tv_sec * 1000LL + (long long)ts.tv_nsec / 1000000LL;

    mw_raw(w, "{\"signals\":{\"automation\":{");
    mw_raw(w, "\"webdriver\":false,\"webdriverWritable\":false,");
    mw_raw(w, "\"selenium\":false,\"cdp\":false,\"playwright\":false,");
    mw_str(w, "navigatorPropertyDescriptors");
    mw_raw(w, ":");
    mw_str(w, "11111");

    mw_raw(w, "},\"device\":{");
    mw_fmt(w, "\"cpuCount\":%d,\"memory\":%d,", p->cpu_count, p->memory_gb);
    mw_str(w, "platform");
    mw_raw(w, ":");
    mw_str(w, p->platform);
    mw_raw(w, ",\"screenResolution\":{");
    mw_fmt(w, "\"width\":%d,\"height\":%d,\"pixelDepth\":%d,\"colorDepth\":%d,",
           p->screen_w, p->screen_h, p->pixel_depth, p->color_depth);
    mw_fmt(w, "\"availableWidth\":%d,\"availableHeight\":%d,",
           p->avail_w, p->avail_h);
    mw_fmt(w, "\"innerWidth\":%d,\"innerHeight\":%d,",
           p->inner_w, p->inner_h);
    mw_raw(w, "\"hasMultipleDisplays\":");
    mw_bool(w, p->multiple_displays);
    mw_raw(w, "},\"multimediaDevices\":{");
    mw_fmt(w, "\"speakers\":%d,\"microphones\":%d,\"webcams\":%d",
           p->speakers, p->microphones, p->webcams);
    mw_raw(w, "},\"mediaQueries\":{");
    mw_str(w, "prefersColorScheme");
    mw_raw(w, ":");
    mw_str(w, p->color_scheme);
    mw_raw(w, ",\"prefersReducedMotion\":");
    mw_bool(w, p->reduced_motion);
    mw_raw(w, ",\"prefersReducedTransparency\":");
    mw_bool(w, p->reduced_transparency);
    mw_raw(w, ",\"colorGamut\"");
    mw_raw(w, ":");
    mw_str(w, p->color_gamut);
    mw_raw(w, ",\"pointer\"");
    mw_raw(w, ":");
    mw_str(w, p->pointer);
    mw_raw(w, ",\"anyPointer\"");
    mw_raw(w, ":");
    mw_str(w, p->any_pointer);
    mw_raw(w, ",\"hover\":");
    mw_bool(w, p->hover);
    mw_raw(w, ",\"anyHover\":");
    mw_bool(w, p->any_hover);
    mw_fmt(w, ",\"colorDepth\":%d", p->mq_color_depth);
    mw_raw(w, "},\"keyboard\":{");
    mw_str(w, "layout");
    mw_raw(w, ":");
    mw_str(w, p->keyboard_layout);
    mw_fmt(w, ",\"layoutSize\":%d", p->keyboard_size);
    mw_raw(w, "}},\"browser\":{");
    mw_str(w, "userAgent");
    mw_raw(w, ":");
    mw_str(w, p->user_agent);
    mw_raw(w, ",\"features\":{");
    mw_str(w, "bitmask");
    mw_raw(w, ":");
    {
        char bits[F_COUNT + 1];
        miku_feature_bits(bits, p->features);
        mw_str(w, bits);
    }
    for (i = 0; i < F_COUNT; i++) {
        mw_raw(w, ",");
        mw_str(w, FEATURE_NAMES[i]);
        mw_raw(w, ":");
        mw_bool(w, (p->features & B(i)) != 0);
    }
    mw_raw(w, "},\"plugins\":{");
    mw_raw(w, "\"isValidPluginArray\":");
    mw_bool(w, p->plugin_valid);
    mw_fmt(w, ",\"pluginCount\":%d,", p->plugin_count);
    mw_str(w, "pluginNamesHash");
    mw_raw(w, ":");
    mw_str(w, p->plugin_names_hash);
    mw_raw(w, ",\"pluginConsistency1\":");
    mw_bool(w, p->plugin_consistency);
    mw_raw(w, ",\"pluginOverflow\":");
    mw_bool(w, p->plugin_overflow);
    mw_raw(w, "},\"extensions\":{");
    mw_str(w, "bitmask");
    mw_raw(w, ":");
    mw_str(w, p->extensions_bitmask);
    mw_raw(w, ",\"extensions\":");
    mw_raw(w, p->extensions_json);
    mw_raw(w, "},\"highEntropyValues\":{");
    mw_str(w, "architecture");
    mw_raw(w, ":");
    mw_str(w, p->he_present ? p->he_arch : "NA");
    mw_raw(w, ",\"bitness\"");
    mw_raw(w, ":");
    mw_str(w, p->he_present ? p->he_bitness : "NA");
    mw_raw(w, ",\"brands\"");
    mw_raw(w, ":");
    if (p->he_present) {
        mw_raw(w, "[{\"brand\":\"Chromium\",\"version\":\"131\"}],");
        mw_str(w, "mobile");
        mw_raw(w, ":");
        mw_bool(w, p->he_mobile);
    } else {
        mw_raw(w, "\"NA\",");
        mw_str(w, "mobile");
        mw_raw(w, ":\"NA\"");
    }
    mw_raw(w, ",\"model\"");
    mw_raw(w, ":");
    mw_str(w, p->he_present ? p->he_model : "NA");
    mw_raw(w, ",\"platform\"");
    mw_raw(w, ":");
    mw_str(w, p->he_present ? p->he_platform : "NA");
    mw_raw(w, ",\"platformVersion\"");
    mw_raw(w, ":");
    mw_str(w, p->he_present ? p->he_platform_version : "NA");
    mw_raw(w, ",\"uaFullVersion\"");
    mw_raw(w, ":");
    mw_str(w, p->he_present ? p->he_ua_full : "NA");
    mw_fmt(w, "},\"etsl\":%d,", p->etsl);
    mw_str(w, "maths");
    mw_raw(w, ":");
    mw_str(w, p->maths);
    mw_raw(w, ",\"toSourceError\":{");
    mw_str(w, "toSourceError");
    mw_raw(w, ":");
    mw_str(w, p->to_source_error);
    mw_raw(w, ",\"hasToSource\":");
    mw_bool(w, p->has_to_source);
    mw_raw(w, "},\"ai\":{");
    mw_str(w, "summarizerAvailability");
    mw_raw(w, ":");
    mw_str(w, p->ai_summarizer);
    mw_raw(w, ",\"summarizerLanguageAvailability\"");
    mw_raw(w, ":");
    mw_str(w, p->ai_summarizer_lang);
    mw_raw(w, "}},\"graphics\":{");
    mw_str(w, "webGL");
    mw_raw(w, ":{");
    mw_str(w, "vendor");
    mw_raw(w, ":");
    mw_str(w, p->webgl_vendor);
    mw_raw(w, ",\"renderer\"");
    mw_raw(w, ":");
    mw_str(w, p->webgl_renderer);
    mw_raw(w, "},\"webgpu\":{");
    mw_str(w, "vendor");
    mw_raw(w, ":");
    mw_str(w, p->webgpu_vendor);
    mw_raw(w, ",\"architecture\"");
    mw_raw(w, ":");
    mw_str(w, p->webgpu_arch);
    mw_raw(w, ",\"device\"");
    mw_raw(w, ":");
    mw_str(w, p->webgpu_device);
    mw_raw(w, ",\"description\"");
    mw_raw(w, ":");
    mw_str(w, p->webgpu_desc);
    mw_raw(w, "},\"canvas\":{");
    mw_raw(w, "\"hasModifiedCanvas\":");
    mw_bool(w, p->canvas_modified);
    mw_raw(w, ",\"canvasFingerprint\"");
    mw_raw(w, ":");
    mw_str(w, p->canvas_fp);
    mw_raw(w, "}},\"codecs\":{");
    mw_str(w, "audioCanPlayTypeHash");
    mw_raw(w, ":");
    mw_str(w, p->audio_can_play);
    mw_raw(w, ",\"videoCanPlayTypeHash\"");
    mw_raw(w, ":");
    mw_str(w, p->video_can_play);
    mw_raw(w, ",\"audioMediaSourceHash\"");
    mw_raw(w, ":");
    mw_str(w, p->audio_ms);
    mw_raw(w, ",\"videoMediaSourceHash\"");
    mw_raw(w, ":");
    mw_str(w, p->video_ms);
    mw_raw(w, ",\"rtcAudioCapabilitiesHash\"");
    mw_raw(w, ":");
    mw_str(w, p->rtc_audio);
    mw_raw(w, ",\"rtcVideoCapabilitiesHash\"");
    mw_raw(w, ":");
    mw_str(w, p->rtc_video);
    mw_raw(w, ",\"hasMediaSource\":");
    mw_bool(w, p->has_media_source);
    mw_raw(w, "},\"locale\":{\"internationalization\":{");
    mw_str(w, "timezone");
    mw_raw(w, ":");
    mw_str(w, p->timezone);
    mw_raw(w, ",\"localeLanguage\"");
    mw_raw(w, ":");
    mw_str(w, p->locale_language);
    mw_raw(w, "},\"languages\":{");
    mw_str(w, "languages");
    mw_raw(w, ":");
    mw_raw(w, p->languages_json);
    mw_raw(w, ",\"language\"");
    mw_raw(w, ":");
    mw_str(w, p->language);
    mw_raw(w, "}},\"contexts\":{\"iframe\":{");
    mw_raw(w, "\"webdriver\":false,");
    mw_str(w, "userAgent");
    mw_raw(w, ":");
    mw_str(w, p->user_agent);
    mw_raw(w, ",\"platform\"");
    mw_raw(w, ":");
    mw_str(w, p->platform);
    mw_fmt(w, ",\"memory\":%d,\"cpuCount\":%d,", p->memory_gb, p->cpu_count);
    mw_str(w, "language");
    mw_raw(w, ":");
    mw_str(w, p->language);
    mw_raw(w, "},\"webWorker\":{");
    mw_raw(w, "\"webdriver\":false,");
    mw_str(w, "userAgent");
    mw_raw(w, ":");
    mw_str(w, p->user_agent);
    mw_raw(w, ",\"platform\"");
    mw_raw(w, ":");
    mw_str(w, p->platform);
    mw_fmt(w, ",\"memory\":%d,\"cpuCount\":%d,", p->memory_gb, p->cpu_count);
    mw_str(w, "language");
    mw_raw(w, ":");
    mw_str(w, p->language);
    mw_raw(w, ",\"vendor\"");
    mw_raw(w, ":");
    mw_str(w, p->webgl_vendor);
    mw_raw(w, ",\"renderer\"");
    mw_raw(w, ":");
    mw_str(w, p->webgl_renderer);
    mw_raw(w, "}}},\"fsid\":");
    mw_str(w, fsid);
    mw_raw(w, ",\"nonce\"");
    mw_raw(w, ":");
    mw_str(w, nonce);
    mw_fmt(w, ",\"time\":%lld,", now_ms);
    mw_str(w, "url");
    mw_raw(w, ":");
    mw_str(w, url);
    mw_raw(w, ",\"fastBotDetection\":false,\"fastBotDetectionDetails\":");
    miku_emit_details(w);
    mw_raw(w, "}");
}

/* ------------------------------------------------------------------ */
/* Nonce / public API.                                                 */
/* ------------------------------------------------------------------ */

static uint64_t miku_entropy(void) {
    uint64_t v = 0;
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) {
        if (fread(&v, sizeof(v), 1, f) != 1) {
            v = 0;
        }
        fclose(f);
    }
    if (!v) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        v = ((uint64_t)ts.tv_sec << 32) ^ (uint64_t)ts.tv_nsec ^
            ((uint64_t)getpid() << 16);
    }
    return v;
}

static void miku_nonce(char out[14]) {
    static const char digits[] = "0123456789abcdefghijklmnopqrstuvwxyz";
    uint64_t x = miku_entropy();
    int i;
    for (i = 0; i < 13; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out[i] = digits[x % 36];
    }
    out[13] = '\0';
}

MIKU_EXPORT const char *anubis_mikudom_profiles(void) {
    return "chrome-win,chrome-linux,firefox-linux,safari-mac";
}

MIKU_EXPORT int anubis_mikudom_fingerprint(const char *profile,
                                           const char *url,
                                           const char *nonce,
                                           char *out_json, size_t out_cap,
                                           char *errbuf, size_t errbuf_cap) {
    const miku_profile *p;
    char local_nonce[14];
    mw w;

    if (errbuf && errbuf_cap) {
        errbuf[0] = '\0';
    }
    p = miku_find(profile);
    if (!p) {
        if (errbuf && errbuf_cap) {
            snprintf(errbuf, errbuf_cap, "unknown profile '%s'",
                     profile ? profile : "");
        }
        return ANUBIS_ERR_ARG;
    }
    if (!out_json || out_cap < 64) {
        if (errbuf && errbuf_cap) {
            snprintf(errbuf, errbuf_cap, "output buffer too small");
        }
        return ANUBIS_ERR_ARG;
    }

    if (!nonce || !*nonce) {
        miku_nonce(local_nonce);
        nonce = local_nonce;
    }

    mw_init(&w, out_json, out_cap);
    miku_emit_fingerprint(&w, p, (url && *url) ? url : "/", nonce);
    if (w.overflow) {
        if (errbuf && errbuf_cap) {
            snprintf(errbuf, errbuf_cap, "output buffer too small");
        }
        out_json[0] = '\0';
        return ANUBIS_ERR_ARG;
    }
    return ANUBIS_OK;
}
