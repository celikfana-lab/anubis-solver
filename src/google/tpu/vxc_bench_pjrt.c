/* vxc_bench_pjrt.c -- load a serialized executable and time repeated executes.
 * Minimal PJRT harness for benchmarking a patched v5e TensorCore body. */
#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "pjrt_c_api.h"
#include "pjrt_common.h"

static PJRT_Api *api;
static PJRT_Client *client;
static PJRT_Device *device;

static void die_error(PJRT_Error *e, const char *what)
{
    if (e == NULL) return;
    PJRT_Error_Message_Args ma = {0};
    ma.struct_size = sizeof ma;
    ma.error = e;
    api->PJRT_Error_Message(&ma);
    fprintf(stderr, "error: %s: %.*s\n", what, (int)ma.message_size, ma.message);
    exit(1);
}

static void pjrt_open(const char *path)
{
    typedef PJRT_Api *(*get_api_fn)(void);
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    get_api_fn get;
    PJRT_Plugin_Initialize_Args ia = {0};
    PJRT_Client_Create_Args ca = {0};
    PJRT_Client_AddressableDevices_Args da = {0};
    if (h == NULL) { fprintf(stderr, "dlopen(%s): %s\n", path, dlerror()); exit(1); }
    get = (get_api_fn)dlsym(h, "GetPjrtApi");
    if (get == NULL) { fprintf(stderr, "dlsym(GetPjrtApi): %s\n", dlerror()); exit(1); }
    api = get();
    if (api == NULL || api->pjrt_api_version.major_version != PJRT_API_MAJOR) {
        fprintf(stderr, "incompatible PJRT API\n"); exit(1);
    }
    ia.struct_size = sizeof ia;
    die_error(api->PJRT_Plugin_Initialize(&ia), "plugin initialize");
    ca.struct_size = sizeof ca;
    die_error(api->PJRT_Client_Create(&ca), "client create");
    client = ca.client;
    da.struct_size = sizeof da;
    da.client = client;
    die_error(api->PJRT_Client_AddressableDevices(&da), "addressable devices");
    if (da.num_addressable_devices < 1) { fprintf(stderr, "no devices\n"); exit(1); }
    device = da.addressable_devices[0];
}

static PJRT_LoadedExecutable *load_executable(const char *path)
{
    FILE *f = fopen(path, "rb");
    long sz;
    char *data;
    PJRT_Executable_DeserializeAndLoad_Args da = {0};
    if (f == NULL) { fprintf(stderr, "load: %s: %s\n", path, strerror(errno)); exit(1); }
    if (fseek(f, 0, SEEK_END) != 0 || (sz = ftell(f)) <= 0 || fseek(f, 0, SEEK_SET) != 0) {
        fprintf(stderr, "load: %s: %s\n", path, strerror(errno)); exit(1);
    }
    data = malloc((size_t)sz);
    if (data == NULL || fread(data, 1, (size_t)sz, f) != (size_t)sz) {
        fprintf(stderr, "load: %s: short read\n", path); exit(1);
    }
    fclose(f);
    da.struct_size = sizeof da;
    da.client = client;
    da.serialized_executable = data;
    da.serialized_executable_size = (size_t)sz;
    die_error(api->PJRT_Executable_DeserializeAndLoad(&da), "deserialize");
    free(data);
    return da.loaded_executable;
}

static PJRT_Buffer *upload_i32(int32_t value)
{
    PJRT_Event *done = NULL;
    PJRT_Client_BufferFromHostBuffer_Args ba = {0};
    ba.struct_size = sizeof ba;
    ba.client = client;
    ba.data = &value;
    ba.type = PJRT_Buffer_Type_S32;
    ba.dims = NULL;
    ba.num_dims = 0;
    ba.byte_strides = NULL;
    ba.num_byte_strides = 0;
    ba.host_buffer_semantics = PJRT_HostBufferSemantics_kImmutableUntilTransferCompletes;
    ba.device = device;
    die_error(api->PJRT_Client_BufferFromHostBuffer(&ba), "buffer from host");
    done = ba.done_with_host_buffer;
    if (done != NULL) {
        PJRT_Event_Await_Args ea = {0};
        PJRT_Event_Destroy_Args ed = {0};
        ea.struct_size = sizeof ea;
        ea.event = done;
        die_error(api->PJRT_Event_Await(&ea), "host transfer");
        ed.struct_size = sizeof ed;
        ed.event = done;
        api->PJRT_Event_Destroy(&ed);
    }
    return ba.buffer;
}

static void event_await_destroy(PJRT_Event *ev)
{
    if (ev == NULL) return;
    PJRT_Event_Await_Args wa = {0};
    PJRT_Event_Destroy_Args ed = {0};
    wa.struct_size = sizeof wa;
    wa.event = ev;
    die_error(api->PJRT_Event_Await(&wa), "execute wait");
    ed.struct_size = sizeof ed;
    ed.event = ev;
    api->PJRT_Event_Destroy(&ed);
}

static PJRT_Buffer *execute_async(PJRT_LoadedExecutable *ex, PJRT_Buffer *arg,
                                  PJRT_Event **event_out)
{
    PJRT_Buffer *args0[1] = {arg};
    PJRT_Buffer *const *arg_lists[1] = {args0};
    PJRT_Buffer *out0[1] = {NULL};
    PJRT_Buffer **out_lists[1] = {out0};
    PJRT_Event *events[1] = {NULL};
    PJRT_ExecuteOptions opts = {0};
    PJRT_LoadedExecutable_Execute_Args ea = {0};
    opts.struct_size = sizeof opts;
    ea.struct_size = sizeof ea;
    ea.executable = ex;
    ea.options = &opts;
    ea.argument_lists = arg_lists;
    ea.num_devices = 1;
    ea.num_args = 1;
    ea.output_lists = out_lists;
    ea.device_complete_events = events;
    die_error(api->PJRT_LoadedExecutable_Execute(&ea), "execute");
    *event_out = events[0];
    return out0[0];
}

static PJRT_Buffer *execute(PJRT_LoadedExecutable *ex, PJRT_Buffer *arg)
{
    PJRT_Event *ev = NULL;
    PJRT_Buffer *out = execute_async(ex, arg, &ev);
    event_await_destroy(ev);
    return out;
}

static void read_back(PJRT_Buffer *buf, void *dst, size_t bytes)
{
    PJRT_Event *ev = NULL;
    PJRT_Buffer_ToHostBuffer_Args ta = {0};
    ta.struct_size = sizeof ta;
    ta.src = buf;
    ta.dst = dst;
    ta.dst_size = bytes;
    die_error(api->PJRT_Buffer_ToHostBuffer(&ta), "to host");
    ev = ta.event;
    if (ev != NULL) {
        PJRT_Event_Await_Args wa = {0};
        PJRT_Event_Destroy_Args ed = {0};
        wa.struct_size = sizeof wa;
        wa.event = ev;
        die_error(api->PJRT_Event_Await(&wa), "to host wait");
        ed.struct_size = sizeof ed;
        ed.event = ev;
        api->PJRT_Event_Destroy(&ed);
    }
}

static void buffer_destroy(PJRT_Buffer *b)
{
    PJRT_Buffer_Destroy_Args da = {0};
    if (b == NULL) return;
    da.struct_size = sizeof da;
    da.buffer = b;
    api->PJRT_Buffer_Destroy(&da);
}

static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

int main(int argc, char **argv)
{
    const char *lib = NULL, *load = NULL, *dump = NULL;
    long out_bytes = 32768;
    int iters = 1000, warmup = 3, upload_each = 0, json = 0, async_depth = 1;
    int lanes = 1024;
    long long base = 0;
    PJRT_LoadedExecutable *ex;
    uint8_t *out;
    double t0, ms;
    int i;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--lib") && i + 1 < argc) lib = argv[++i];
        else if (!strcmp(argv[i], "--load") && i + 1 < argc) load = argv[++i];
        else if (!strcmp(argv[i], "--dump") && i + 1 < argc) dump = argv[++i];
        else if (!strcmp(argv[i], "--out-bytes") && i + 1 < argc) out_bytes = atol(argv[++i]);
        else if (!strcmp(argv[i], "--iters") && i + 1 < argc) iters = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--warmup") && i + 1 < argc) warmup = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--lanes") && i + 1 < argc) lanes = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--base") && i + 1 < argc) base = strtoll(argv[++i], NULL, 0);
        else if (!strcmp(argv[i], "--upload-each")) upload_each = 1;
        else if (!strcmp(argv[i], "--async-depth") && i + 1 < argc) async_depth = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--json")) json = 1;
        else { fprintf(stderr, "unknown arg %s\n", argv[i]); return 2; }
    }
    if (lib == NULL || load == NULL) {
        fprintf(stderr, "usage: %s --lib LIB --load EXE [--out-bytes N] [--iters N] "
                        "[--warmup N] [--lanes N] [--base B] [--dump FILE] "
                        "[--upload-each] [--async-depth N] [--json]\n", argv[0]);
        return 2;
    }
    pjrt_open(lib);
    ex = load_executable(load);
    out = malloc((size_t)out_bytes);
    if (out == NULL) { fprintf(stderr, "out of memory\n"); return 1; }
    {
        PJRT_Buffer *arg = upload_i32((int32_t)base);
        for (i = 0; i < warmup; i++) {
            PJRT_Buffer *res = execute(ex, arg);
            buffer_destroy(res);
        }
        t0 = now_s();
        if (upload_each) {
            for (i = 0; i < iters; i++) {
                PJRT_Buffer *a2 = upload_i32((int32_t)(base + (long long)i * lanes));
                PJRT_Buffer *res = execute(ex, a2);
                buffer_destroy(a2);
                buffer_destroy(res);
            }
        } else if (async_depth > 1) {
            PJRT_Buffer **outs = calloc((size_t)async_depth, sizeof(*outs));
            PJRT_Event **evs = calloc((size_t)async_depth, sizeof(*evs));
            if (outs == NULL || evs == NULL) { fprintf(stderr, "out of memory\n"); return 1; }
            for (i = 0; i < iters; i++) {
                int slot = i % async_depth;
                if (i >= async_depth) {
                    event_await_destroy(evs[slot]);
                    buffer_destroy(outs[slot]);
                }
                outs[slot] = execute_async(ex, arg, &evs[slot]);
            }
            for (i = 0; i < async_depth && i < iters; i++) {
                int slot = (iters - 1 - i) % async_depth;
                event_await_destroy(evs[slot]);
                buffer_destroy(outs[slot]);
            }
            free(outs);
            free(evs);
        } else {
            for (i = 0; i < iters; i++) {
                PJRT_Buffer *res = execute(ex, arg);
                buffer_destroy(res);
            }
        }
        ms = (now_s() - t0) * 1000.0;
        /* one final run to read the actual output */
        {
            PJRT_Buffer *res = execute(ex, arg);
            read_back(res, out, (size_t)out_bytes);
            buffer_destroy(res);
        }
        buffer_destroy(arg);
    }
    if (dump != NULL) {
        FILE *f = fopen(dump, "wb");
        if (f != NULL) { fwrite(out, 1, (size_t)out_bytes, f); fclose(f); }
    }
    if (json) {
        printf("{\"iters\":%d,\"lanes\":%d,\"out_bytes\":%ld,\"ms\":%.6f,"
               "\"us_per_iter\":%.3f,\"mhash_s\":%.3f,\"async_depth\":%d}\n",
               iters, lanes, out_bytes, ms, ms * 1000.0 / iters,
               (double)iters * lanes / (ms / 1000.0) / 1e6, async_depth);
    } else {
        printf("iters=%d out_bytes=%ld %.3f ms total, %.3f us/iter, %.2f MHash/s (depth=%d)\n",
               iters, out_bytes, ms, ms * 1000.0 / iters,
               (double)iters * lanes / (ms / 1000.0) / 1e6, async_depth);
    }
    free(out);
    {
        PJRT_LoadedExecutable_Destroy_Args ed = {0};
        PJRT_Client_Destroy_Args cd = {0};
        ed.struct_size = sizeof ed;
        ed.executable = ex;
        api->PJRT_LoadedExecutable_Destroy(&ed);
        cd.struct_size = sizeof cd;
        cd.client = client;
        api->PJRT_Client_Destroy(&cd);
    }
    return 0;
}
