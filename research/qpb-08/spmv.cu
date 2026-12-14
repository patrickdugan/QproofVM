#include <cuda_runtime.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>
using U = unsigned;
using Clock = std::chrono::steady_clock;
#define CHECK(x) do { auto e=(x); if(e!=cudaSuccess){fprintf(stderr,"%s\n",cudaGetErrorString(e));abort();}}while(0)

// Canonical KoalaBear residues. Reduce every product before accumulating.
__global__ void rows(const U *offset, const U *pairs, const U *z, U *out, U n) {
    U r=blockIdx.x*blockDim.x+threadIdx.x;
    if(r>=n) return;
    constexpr U p=2130706433;
    U sum=0;
    for(U i=offset[r]; i<offset[r+1]; ++i){
        sum+=((unsigned long long)pairs[2*i+1]*z[pairs[2*i]])%p;
        if(sum>=p) sum-=p;
    }
    out[r]=sum;
}

extern "C" void spmv(const U *in, U *out, U n, U nnz, U len){
    auto start=Clock::now();
    U *buf;
    size_t bytes=sizeof(U)*(size_t(len)+n);
    CHECK(cudaMalloc(&buf,bytes));
    auto h=Clock::now();
    CHECK(cudaMemcpy(buf,in,len*sizeof(U),cudaMemcpyHostToDevice));
    CHECK(cudaDeviceSynchronize());
    auto k=Clock::now();
    rows<<<(n+255)/256,256>>>(buf,buf+n+1,buf+n+1+2*nnz,buf+len,n);
    CHECK(cudaDeviceSynchronize());
    auto d=Clock::now();
    CHECK(cudaMemcpy(out,buf+len,n*sizeof(U),cudaMemcpyDeviceToHost));
    auto end=Clock::now();
    size_t free,total;
    CHECK(cudaMemGetInfo(&free,&total));
    CHECK(cudaFree(buf));
    auto ms=[](auto a,auto b){return std::chrono::duration<double,std::milli>(b-a).count();};
    fprintf(stderr,"device_bytes=%zu global_used_bytes=%zu alloc_ms=%f h2d_ms=%f kernel_ms=%f d2h_ms=%f\n",
            bytes,total-free,ms(start,h),ms(h,k),ms(k,d),ms(d,end));
}
