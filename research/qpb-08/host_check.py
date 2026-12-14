"""Host functional smoke test only. No CUDA timing or device qualification."""
from pathlib import Path
import subprocess
here = Path(__file__).resolve().parent
header = """
#include <barrier>
#include <thread>
#include <cassert>
#include <vector>
#include <cstdio>
#include <cstdlib>
#define __shared__ static
#define __constant__ const
#define __global__
#define __device__
struct Id { unsigned x; };
thread_local Id threadIdx;
Id blockIdx;
std::barrier gate(64);
#define __syncthreads() gate.arrive_and_wait()
"""
def kernel(file):
    return (here/file).read_text().replace('#include <cuda_runtime.h>', '')
s = kernel('slh.cu').split('int main(')[0]
s += kernel('spmv.cu').split('extern "C"')[0].split('// Canonical')[1].split('\n',1)[1]
s += """
int main(){
    B data[length];
    auto f=fopen("fixtures/dag.bin","rb");assert(f&&fread(data,1,length,f)==length);
    fclose(f);
    for(int pos : {-1,31,62,63,94,1018,1034,4714,length-1}){
        if(pos>=0)data[pos]^=1;
        Job j;prepare(j,data);U diff=123;
        {
            std::vector<std::jthread> threads;
            for(U i=0;i<64;i++)threads.emplace_back([&,i]{threadIdx.x=i;verify(&j,&diff);});
        }
        assert((diff==0)==(pos<0));
        if(pos>=0)data[pos]^=1;
    }
    U p=2130706433,offset[]={0,2,2,4},pairs[]={0,p-1,1,p-2,1,2,0,1},z[]={p-1,p-2},out[3];
    for(U i=0;i<3;i++){threadIdx.x=i; rows(offset,pairs,z,out,3);}
    assert(out[0]==5&&out[1]==0&&out[2]==p-5);
    puts("PASS host only: DAG, eight substitutions, three field rows");
}
"""
Path('host.cpp').write_text(header+s.replace('blockDim.x','256'))
subprocess.run(['g++','-std=c++20','-O2','host.cpp','-lcrypto','-pthread','-o','host'],check=True)
subprocess.run(['./host'],check=True)
