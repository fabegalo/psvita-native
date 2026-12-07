#include <psvn/runtime.hpp>
#include <iostream>
using namespace psvn;
static void check(bool value,const char* reason){if(!value)throw Fault(reason);}
int main(){
    Cpu c;
    check(c.add(0xffffffffu,0,1,true)==0,"ADC wraps");
    check(c.cond(0)&&c.cond(2)&&!c.cond(6),"ADC carry/zero without overflow");
    check(c.add(0x7fffffffu,0,1,true)==0x80000000u,"signed overflow result");
    check(c.cond(4)&&c.cond(6)&&!c.cond(2),"signed overflow flags");
    check(c.add(3,~5u,1,true)==0xfffffffeu&&!c.cond(2),"SUB borrow");
    check(c.add(0,~0xffffffffu,0,true)==0&&!c.cond(2),"SBC wide borrow");
    check(c.shift(0x80000001,0,32,true)==0&&c.cond(2),"LSL 32 carry");
    check(c.shift(0x80000001,1,32,true)==0&&c.cond(2),"LSR 32 carry");
    check(c.shift(0x80000001,2,255,true)==0xffffffffu,"ASR saturates");
    check(c.shift(0x80000001,3,32,true)==0x80000001u&&c.cond(2),"ROR 32 carry");
    c.df(31,1.5);check(c.v[62]==0&&c.v[63]==0x3ff80000u,"D31 independent storage");
    c.sf(1,2.0f);check(c.v[1]==0x40000000u,"single alias bits");
    c.v[0]=0xffffffffu;c.fp_from_int(false,true,1,0);
    check(c.v[1]==0x4f800000u&&(c.fpscr&16),"unsigned integer to float rounding/inexact");
    c.fpscr=0;c.v[0]=0xffffffffu;c.fp_from_int(false,false,1,0);
    check(c.v[1]==0xbf800000u,"signed integer conversion");
    c.sf(0,1.5f);c.fp_convert(true,1,0);check(c.df(1)==1.5,"float/double conversion");
    c.sf(0,1.0f);c.v[1]=0x33800000u;c.fpscr=0;c.fp_binary(0,false,2,0,1);
    check(c.v[2]==0x3f800000u,"VFP ties to even");
    c.fpscr=1u<<22;c.fp_binary(0,false,2,0,1);check(c.v[2]==0x3f800001u,"VFP upward rounding");
    c.fpscr=0;c.df(0,-1.75);c.fp_to_int(true,false,true,3,0);check(c.v[3]==0xffffffffu&&(c.fpscr&16),"VFP signed truncation");
    c.fpscr=0;c.sf(0,1.0f);c.sf(1,2.0f);c.fp_compare(false,0,1);check((c.fpscr>>28)==8,"VFP comparison flags");
    c.v[0]=0x7fc00000u;bool blocked=false;try{c.fp_binary(0,false,2,0,1);}catch(const Fault&){blocked=true;}check(blocked,"unimplemented NaN path must stop");
    Machine m;m.map(0x1000,16,6);m.write(0x1001,0x12345678,4);
    check(m.read(0x1001,4)==0x12345678,"unaligned little-endian memory");
    try{m.map(0x1008,8,6);throw std::runtime_error("overlap accepted");}catch(const Fault&){}
    m.map(0x2000,16,5);blocked=false;
    try{m.write(0x2000,1,4);}catch(const Fault&){blocked=true;}check(blocked,"executable write must stop");
    m.imports.emplace(0x3000,Import{0x3000,1,2,"sceGxmInitialize"});c.r[15]=0x3001;blocked=false;
    try{m.service(c);}catch(const Fault&){blocked=true;}check(blocked,"missing device import must stop");
    m.imports.emplace(0x3010,Import{0x3010,1,3,"sceKernelAllocMemBlock"});
    c.r[15]=0x3011;c.r[14]=0x4001;c.r[1]=0x09408060;c.r[2]=262144;c.r[3]=0;m.service(c);
    check(m.blocks.at(int(c.r[0])).first==0xa0000000u,"separate CDRAM address range");
    c.r[15]=0x3011;c.r[1]=0xdeadbeef;blocked=false;
    try{m.service(c);}catch(const Fault&){blocked=true;}check(blocked,"unknown memory type must stop");
    std::cout<<"CPU flags, bank aliases and memory contracts passed\n";
}
