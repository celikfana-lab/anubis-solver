/* SPDX-License-Identifier: MIT
 * anubis_nv.h — libcuda-free CUDA driver-API subset for libanubis_solver.
 *
 * Backed by the vendored libmc user-space RM/UVM client and the Turing
 * (SM75) backend.  Only the entry points the PTX/SASS tier calls are
 * provided; no libcuda.so is loaded or needed.
 */
#ifndef ANUBIS_NV_H
#define ANUBIS_NV_H

#include "nvidia/ptx/cuda_min.h"

#ifdef __cplusplus
extern "C" {
#endif

CUresult anubis_nv_cuInit(unsigned int flags);
CUresult anubis_nv_cuDeviceGetCount(int *count);
CUresult anubis_nv_cuDeviceGet(CUdevice *device, int ordinal);
CUresult anubis_nv_cuDeviceGetName(char *name, int len, CUdevice dev);
CUresult anubis_nv_cuDeviceGetAttribute(int *pi, int attrib, CUdevice dev);
CUresult anubis_nv_cuDevicePrimaryCtxRetain(CUcontext *pctx, CUdevice dev);
CUresult anubis_nv_cuCtxSetCurrent(CUcontext ctx);
CUresult anubis_nv_cuCtxSynchronize(void);
CUresult anubis_nv_cuMemAlloc_v2(CUdeviceptr *dptr, size_t bytesize);
CUresult anubis_nv_cuMemFree_v2(CUdeviceptr dptr);
CUresult anubis_nv_cuMemcpyDtoH_v2(void *dstHost, CUdeviceptr srcDevice,
                                   size_t ByteCount);
CUresult anubis_nv_cuMemcpyHtoD_v2(CUdeviceptr dstDevice, const void *srcHost,
                                   size_t ByteCount);
CUresult anubis_nv_cuMemsetD8_v2(CUdeviceptr dstDevice, unsigned char uc,
                                 size_t N);
CUresult anubis_nv_cuModuleLoadData(CUmodule *module, const void *image);
CUresult anubis_nv_cuModuleLoadDataEx(CUmodule *module, const void *image,
                                      unsigned int numOptions,
                                      CUjit_option *options,
                                      void **optionValues);
CUresult anubis_nv_cuModuleGetFunction(CUfunction *hfunc, CUmodule hmod,
                                       const char *name);
CUresult anubis_nv_cuModuleUnload(CUmodule hmod);
CUresult anubis_nv_cuLaunchKernel(CUfunction f,
                                  unsigned int gridDimX, unsigned int gridDimY,
                                  unsigned int gridDimZ, unsigned int blockDimX,
                                  unsigned int blockDimY, unsigned int blockDimZ,
                                  unsigned int sharedMemBytes, void *hStream,
                                  void **kernelParams, void **extra);
CUresult anubis_nv_cuEventCreate(CUevent *phEvent, unsigned int Flags);
CUresult anubis_nv_cuEventRecord(CUevent hEvent, CUstream hStream);
CUresult anubis_nv_cuEventSynchronize(CUevent hEvent);
CUresult anubis_nv_cuEventElapsedTime(float *pMilliseconds, CUevent hStart,
                                      CUevent hEnd);
CUresult anubis_nv_cuEventDestroy_v2(CUevent hEvent);

/* True when the direct NVIDIA runtime initialized on this process. */
int anubis_nv_ready(void);

#ifdef __cplusplus
}
#endif
#endif
