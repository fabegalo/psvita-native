#include <psvn/runtime.hpp>
#include <iostream>
using namespace psvn;
static void check(bool value,const char* why){if(!value)throw Fault(why);}
int main(){try{
    Machine m;m.map(0x1000,4096,6);m.map(0x10000,8192,6);m.map(0x20000,4096,6);
    Cpu cpu;cpu.r[13]=0x1800;
    auto call=[&](const char* name,std::initializer_list<uint32_t> values){
        unsigned i=0;for(auto value:values){if(i<4)cpu.r[i]=value;else m.write(cpu.r[13]+(i-4)*4,value,4);i++;}
        cpu.r[15]=0x8001;return m.gxm.service(m,cpu,Import{0x8001,0xf76b66bd,1,name});
    };
    check(call("sceGxmInitialize",{0})==0x805b0004,"null initialization parameters");
    m.write(0x1000,1,4);m.write(0x1010,0x40000,4);
    check(call("sceGxmInitialize",{0x1000})==0x805b0003,"retail init rejects VSH-only flags");
    m.write(0x1000,0,4);m.write(0x1004,2,4);m.write(0x100c,257,4);
    check(call("sceGxmInitialize",{0x1000})==0x805b0003,"display callback queue data budget");
    m.write(0x100c,4,4);
    check(call("sceGxmInitialize",{0x1000})==0&&m.gxm.initialized,"actual software GPU initialization");
    auto parameter=m.gxm.parameter_buffer;
    check(parameter==0xa0000000&&m.allocate_cdram(0x40000)==parameter+0x40000,"GPU and kernel share CDRAM budget");
    check(call("sceGxmInitialize",{0})==0x805b0001,"duplicate init precedence");
    check(call("sceGxmMapMemory",{0x10000,8192,3})==0,"source/destination GPU mapping");
    check(call("sceGxmMapMemory",{0x20000,4096,1})==0,"GPU read-only mapping");
    check(call("sceGxmTransferFill",{0xaabbccdd,0x60000,0x10000,1,2,3,2,32,0,0,0})==0,"strided rectangle fill");
    check(m.read(0x10044,4)==0xaabbccdd&&m.read(0x1006c,4)==0xaabbccdd&&m.read(0x10040,4)==0&&m.read(0x10050,4)==0,"fill preserves borders and padding");
    check(call("sceGxmTransferCopy",{3,2,0,0,0,0x60000,0,0x10000,1,2,32,0x60000,0,0x11000,2,1,32,0,0,0})==0,"linear identical-format copy");
    check(m.read(0x11028,4)==0xaabbccdd&&m.read(0x11050,4)==0xaabbccdd&&m.read(0x11024,4)==0,"copy preserves destination offset and row pitch");
    check(call("sceGxmTransferFill",{0x12345678,0x60000,0x11100,0,0,1,2,0xffffffe0,0,0,0})==0,"signed negative transfer stride");
    check(m.read(0x11100,4)==0x12345678&&m.read(0x110e0,4)==0x12345678,"negative stride addresses actual rows");
    auto pixels=m.gxm.pixels;
    check(call("sceGxmTransferFill",{0xffffffff,0x110000,0x10000,0,0,1,1,32,0,0,0})==0x805b0009,"original RAW32 format is copyable but not fillable");
    check(call("sceGxmTransferFill",{0xffffffff,0x60000,0x10000,0,0,1025,1,32,0,0,0})==0x805b0003,"hardware rectangle size bound");
    check(call("sceGxmTransferFill",{0xffffffff,0x60000,0x10001,0,0,1,1,32,0,0,0})==0x805b0005,"pixel alignment error");
    auto blocked=[&](auto body){bool stopped=false;try{body();}catch(const Fault&){stopped=true;}check(stopped,"unsupported GXM effect must stop");};
    blocked([&]{call("sceGxmTransferFill",{0xffffffff,0x60000,0x20000,0,0,1,1,32,0,0,0});});
    blocked([&]{call("sceGxmTransferFill",{0xffffffff,0x60000,0x11ff8,0,0,2,2,32,0,0,0});});
    check(m.read(0x11ff8,4)==0&&m.read(0x10000,4)==0&&m.gxm.pixels==pixels,"bad final row makes no partial pixel writes");
    blocked([&]{call("sceGxmTransferFill",{0xffffffff,0x60000,0x10000,0,0,1,1,32,0,1,0});});
    blocked([&]{call("sceGxmTransferFill",{0xffffffff,0x50000,0x10000,0,0,1,1,32,0,0,0});});
    blocked([&]{call("sceGxmTransferCopy",{1,1,0,0,0,0x60000,0,0x10000,0,0,32,0x60000,0,0x10000,0,0,32,0,0,0});});
    check(call("sceGxmTransferFinish",{})==0&&m.gxm.fills==2&&m.gxm.copies==1&&m.gxm.finishes==1,"completed work has actual counters/fence");
    m.blocks.emplace(7,std::pair<uint32_t,uint32_t>{0x10000,8192});m.imports.emplace(0x9000,Import{0x9000,1,1,"sceKernelFreeMemBlock"});cpu.r[15]=0x9000;cpu.r[0]=7;
    blocked([&]{m.service(cpu);});check(m.blocks.contains(7),"mapped memory cannot become stale through kernel free");
    check(call("sceGxmUnmapMemory",{0x10000})==0,"explicit unmap");
    blocked([&]{call("sceGxmTransferFill",{0xffffffff,0x60000,0x10000,0,0,1,1,32,0,0,0});});
    check(call("sceGxmTerminate",{})==0&&!m.gxm.initialized&&m.gxm.mappings.empty(),"terminate releases software GPU state");
    check(m.allocate_cdram(0x40000)==parameter,"released parameter buffer is reusable by kernel");
    blocked([&]{call("sceGxmCreateContext",{});});
    std::cout<<"Software GXM transfers and shared memory contracts passed\n";
}catch(const std::exception& error){std::cerr<<error.what()<<"\n";return 1;}}
