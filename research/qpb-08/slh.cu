// Q10 fixed DAG frame. CPU H_msg, one CUDA block per signature.
#include <cuda_runtime.h>
#include <openssl/sha.h>
#include <cstdio>
#include <cassert>
#include <chrono>
#include <cstring>
#include <vector>
using U=unsigned;
using B=unsigned char;
using T=unsigned long long;
#include "constants.h"
#define CHECK(x) do{auto err=(x); if(err!=cudaSuccess){fprintf(stderr,"%s\n",cudaGetErrorString(err));abort();}}while(0)
struct Job { B pk[32],digest[34],sig[17088]; };
struct Node {B x[16];};
struct State {U x[8];};
__device__ U rot(U x,int n){return (x>>n)|(x<<(32-n));}
__device__ void compress(State& s,const B *b){
    U w[64];
    for(int i=0;i<16;i++,b+=4)
        w[i]=(U(b[0])<<24)|(b[1]<<16)|(b[2]<<8)|b[3];
    for(int i=16;i<64;i++){
        U x=w[i-15],y=w[i-2];
        w[i]=w[i-16]+(rot(x,7)^rot(x,18)^(x>>3))+w[i-7]+(rot(y,17)^rot(y,19)^(y>>10));
    }
    U a=s.x[0],bb=s.x[1],c=s.x[2],d=s.x[3],e=s.x[4],f=s.x[5],g=s.x[6],h=s.x[7];
    for(int i=0;i<64;i++){
        U p=h+(rot(e,6)^rot(e,11)^rot(e,25))+((e&f)^(~e&g))+K[i]+w[i];
        U q=(rot(a,2)^rot(a,13)^rot(a,22))+((a&bb)^(a&c)^(bb&c));
        h=g;g=f;f=e;e=d+p;d=c;c=bb;bb=a;a=p+q;
    }
    U v[]={a,bb,c,d,e,f,g,h};
    for(int i=0;i<8;i++)s.x[i]+=v[i];
}
__device__ Node tweak(State s,U layer,T tree,U kind,U leaf,U a,U b,const B* x,int n){
    B buf[640];
    int size=(22+n+9+63)&~63;
    memset(buf,0,size);
    buf[0]=layer;
    for(int j=0;j<8;j++)buf[8-j]=tree>>(8*j);
    buf[9]=kind;
    for(int j=0;j<4;j++){
        buf[13-j]=leaf>>(8*j);buf[17-j]=a>>(8*j);buf[21-j]=b>>(8*j);
    }
    memcpy(buf+22,x,n);
    buf[22+n]=128;
    int bits=(86+n)*8;
    buf[size-2]=bits>>8;buf[size-1]=bits;
    for(int i=0;i<size;i+=64)compress(s,buf+i);
    Node out;
    for(int j=0;j<16;j++)out.x[j]=s.x[j/4]>>(24-8*(j%4));
    return out;
}
__device__ Node path(State s,Node node,U layer,T tree,U kind,U leaf,U index,const B* auth,int levels){
    for(int h=1;h<=levels;h++,auth+=16){
        Node pair[2];
        pair[index&1]=node;memcpy(pair[1-(index&1)].x,auth,16);index>>=1;
        node=tweak(s,layer,tree,kind,leaf,h,index,(B*)pair,32);
    }
    return node;
}
__global__ void verify(const Job* jobs,U* result){
    const Job& j=jobs[blockIdx.x];
    int i=threadIdx.x;
    __shared__ State mid;
    __shared__ Node nodes[35],root;
    if(!i){
        B prefix[64]={};memcpy(prefix,j.pk,16);
        for(int k=0;k<8;k++)mid.x[k]=IV[k];
        compress(mid,prefix);
    }
    __syncthreads();
    T tree=j.digest[25]&127;
    for(int k=26;k<33;k++)tree=(tree<<8)|j.digest[k];
    U leaf=j.digest[33]&7;
    if(i<33){
        U idx=i;
        for(int k=i*6;k<i*6+6;k++)idx=(idx<<1)|((j.digest[k/8]>>(7-k%8))&1);
        auto sk=j.sig+16+112*i;
        Node n=tweak(mid,0,tree,3,leaf,0,idx,sk,16);
        nodes[i]=path(mid,n,0,tree,3,leaf,idx,sk+16,6);
    }
    __syncthreads();
    if(!i)root=tweak(mid,0,tree,4,leaf,0,0,(B*)nodes,528);
    __syncthreads();
    for(int l=0;l<22;l++){
        auto sig=j.sig+16+112*33+l*608;
        if(i<35){
            int sum=480;
            for(int k=0;k<16;k++)sum-=(root.x[k]&15)+(root.x[k]>>4);
            int start=i<32?(root.x[i/2]>>(i%2?0:4))&15:(sum>>(4*(34-i)))&15;
            Node n;memcpy(n.x,sig+16*i,16);
            for(int step=start;step<15;step++)n=tweak(mid,l,tree,0,leaf,i,step,n.x,16);
            nodes[i]=n;
        }
        __syncthreads();
        if(!i){
            Node n=tweak(mid,l,tree,1,leaf,0,0,(B*)nodes,560);
            root=path(mid,n,l,tree,2,0,leaf,sig+560,3);
        }
        __syncthreads();
        leaf=tree&7;tree>>=3;
    }
    if(!i){
        U diff=0;
        for(int k=0;k<16;k++)diff|=root.x[k]^j.pk[16+k];
        result[blockIdx.x]=diff;
    }
}
constexpr int length=63+31+924+17088;
void prepare(Job& j,const B* frame){
    memcpy(j.pk,frame+31,32);memcpy(j.sig,frame+length-17088,17088);
    B inner[50+31+924]={},mgf[68]={},hash[32];
    memcpy(inner,j.sig,16);memcpy(inner+16,j.pk,32);inner[49]=31;
    memcpy(inner+50,frame+63,955);
    memcpy(mgf,inner,32);SHA256(inner,sizeof inner,mgf+32);
    SHA256(mgf,68,j.digest);mgf[67]=1;SHA256(mgf,68,hash);memcpy(j.digest+32,hash,2);
}
int main(int argc,char**argv){
    assert(argc==2);
    B frame[length];
    auto f=fopen(argv[1],"rb");assert(f&&fread(frame,1,length,f)==length&&fgetc(f)==EOF);fclose(f);
    Job *jobs;U *out;
    CHECK(cudaMalloc(&jobs,32*sizeof(Job)));CHECK(cudaMalloc(&out,32*sizeof(U)));
    std::vector<Job> input(32);
    U diff[32];
    using Clock=std::chrono::steady_clock;
    auto ms=[](auto a,auto b){return std::chrono::duration<double,std::milli>(b-a).count();};
    for(int n=1;n<=32;n*=2)for(int r=-1;r<3;r++){
        auto a=Clock::now();
        for(int i=0;i<n;i++)prepare(input[i],frame);
        if(r<0)input[n-1].sig[17087]^=1;
        auto b=Clock::now();
        CHECK(cudaMemcpy(jobs,input.data(),n*sizeof(Job),cudaMemcpyHostToDevice));
        CHECK(cudaDeviceSynchronize());
        auto c=Clock::now();
        verify<<<n,64>>>(jobs,out);CHECK(cudaDeviceSynchronize());
        auto d=Clock::now();
        CHECK(cudaMemcpy(diff,out,n*sizeof(U),cudaMemcpyDeviceToHost));
        auto e=Clock::now();
        for(int i=0;i<n;i++)assert((diff[i]!=0)==(i==n-1&&r<0));
        size_t avail,total;CHECK(cudaMemGetInfo(&avail,&total));
        if(r>=0)printf("%d,%d,%f,%f,%f,%f,%f,%zu,%zu\n",n,r,ms(a,b),ms(b,c),ms(c,d),ms(d,e),ms(a,e),32*(sizeof(Job)+sizeof(U)),total-avail);
    }
    CHECK(cudaFree(jobs));CHECK(cudaFree(out));
}
