#include <psvn/runtime.hpp>
#include <iostream>
#include <vector>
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
    m.map(0x30000,0x16000,6);
    check(call("sceGxmMapMemory",{0x30000,0x11000,1})==0,"context rings mapped for GPU reads");
    check(call("sceGxmMapFragmentUsseMemory",{0x41000,4096,0x1210})==0&&m.read(0x1210,4)==0x04000000,"fragment USSE bank offset");
    check(call("sceGxmMapFragmentUsseMemory",{0x42000,4096,0x1210})==0&&m.read(0x1210,4)==0x04001000,"fragment USSE offsets preserve extents");
    check(call("sceGxmMapVertexUsseMemory",{0x43000,4096,0x1210})==0&&m.read(0x1210,4)==0,"vertex and fragment banks are independent");
    check(!m.gxm.mapped(0x41000,4,1),"USSE mappings cannot be used as data mappings");
    blocked([&]{call("sceGxmUnmapVertexUsseMemory",{0x41000});});
    std::array<uint32_t,11> params={0x44000,2048,0x30000,4096,0x31000,32768,0x39000,32768,0x41000,4096,0x04001000};
    for(unsigned i=0;i<params.size();i++)m.write(0x1100+i*4,params[i],4);
    m.write(0x1210,0xcafe0001,4);
    blocked([&]{call("sceGxmCreateContext",{0x1100,0x1210});});
    check(m.read(0x1210,4)==0xcafe0001&&m.gxm.contexts.empty(),"failed context leaves output and ownership intact");
    m.write(0x1128,0x04000000,4);
    check(call("sceGxmCreateContext",{0x1100,0x1210})==0&&m.read(0x1210,4)==0x44000,"caller-owned immediate context");
    check(call("sceGxmUnmapMemory",{0x30000})==0&&call("sceGxmMapMemory",{0x30000,0x11000,1})==0,"idle context rings may be unmapped before destruction");
    check(call("sceGxmUnmapFragmentUsseMemory",{0x41000})==0&&call("sceGxmMapFragmentUsseMemory",{0x41000,4096,0x1214})==0&&m.read(0x1214,4)==0x04000000,"idle fragment ring may be unmapped and remapped");
    check(call("sceGxmSetVertexStream",{0x44000,15,0x10040})==0&&m.read(0x442bc,4)==0x10040,"vertex stream retains guest address");
    check(call("sceGxmSetVertexStream",{0x44000,16,0x10040})==0x805b0003,"stream index limit");
    m.write(0x1204,960,2);m.write(0x1206,544,2);m.write(0x1208,1,2);m.write(0x1210,0xffffffff,4);
    check(call("sceGxmGetRenderTargetMemSize",{0x1200,0x1220})==0&&m.read(0x1220,4)==184320,"3.74 render target footprint");
    check(call("sceGxmCreateRenderTarget",{0x1200,0x1220})==0,"render target owns driver storage");
    auto target=m.read(0x1220,4);
    check(call("sceGxmRenderTargetGetDriverMemBlock",{target,0x1224})==0&&m.read(0x1224,4)==0xffffffff,"internal target reports no caller-owned block");
    check(call("sceGxmColorSurfaceInit",{0x1300,0,0,0,0,32,16,32,0x10000})==0,"linear color surface");
    check(m.read(0x1304,4)==0x10000&&m.read(0x1308,4)==0x10000&&m.read(0x130c,4)==15&&m.read(0x1318,4)==0xf01f,"PBE data, pitch and inclusive clip");
    check(m.read(0x1320,4)==0x03e00090&&m.read(0x1324,4)==0x6c01f00f&&m.read(0x1328,4)==0x10000&&m.read(0x132c,4)==0x80000000,"background texture uses aligned linear layout");
    check(call("sceGxmColorSurfaceInit",{0x1300,0,0,0,0,32,16,64,0x10000})==0&&m.read(0x1324,4)==0xcc01f00f,"background texture preserves explicit stride");
    check(call("sceGxmDepthStencilSurfaceInit",{0x1340,0x1266000,0x11000,64,0x10000,0})==0&&m.read(0x1340,4)==0x1377008&&m.read(0x134c,4)==0x3f800000,"packed tiled S8D24 descriptor and default depth");
    check(call("sceGxmDepthStencilSurfaceInit",{0x1340,0x66000,0x11000,64,0x10000,0})==0x805b0003,"separate stencil storage is required");
    check(call("sceGxmDestroyRenderTarget",{target})==0&&call("sceGxmCreateRenderTarget",{0x1200,0x1220})==0&&m.read(0x1220,4)==target,"released render target memory can be reused");
    check(call("sceGxmDestroyRenderTarget",{target})==0,"release driver memory");
    check(call("sceGxmDestroyContext",{0x44000})==0&&call("sceGxmUnmapFragmentUsseMemory",{0x41000})==0,"destroyed context releases ring");
    check(call("sceGxmTransferFinish",{})==0&&m.gxm.fills==2&&m.gxm.copies==1&&m.gxm.finishes==1,"completed work has actual counters/fence");
    m.blocks.emplace(7,std::pair<uint32_t,uint32_t>{0x10000,8192});m.imports.emplace(0x9000,Import{0x9000,1,1,"sceKernelFreeMemBlock"});cpu.r[15]=0x9000;cpu.r[0]=7;
    blocked([&]{m.service(cpu);});check(m.blocks.contains(7),"mapped memory cannot become stale through kernel free");
    check(call("sceGxmUnmapMemory",{0x10000})==0,"explicit unmap");
    blocked([&]{call("sceGxmTransferFill",{0xffffffff,0x60000,0x10000,0,0,1,1,32,0,0,0});});
    check(call("sceGxmTerminate",{})==0&&!m.gxm.initialized&&m.gxm.mappings.empty(),"terminate releases software GPU state");
    check(m.allocate_cdram(0x40000)==parameter,"released parameter buffer is reusable by kernel");
    check(call("sceGxmCreateContext",{0,0})==0x805b0000,"context requires initialization");
    check(call("sceGxmSyncObjectCreate",{0x1100})==0x805b0000,"sync objects require initialization");
    {
        Machine p;Cpu c;c.r[13]=0x1800;p.map(0x1000,4096,6);p.map(0x40000,0x20000,6);p.map(0x60000,0x4000,6);
        p.write(0x1000,0,4);p.write(0x1004,2,4);p.write(0x100c,4,4);p.write(0x1010,0x40000,4);
        std::vector<uint32_t> allocs,frees;uint32_t bump=0x40000;bool fail=false;
        auto guest=[&](const char* name,std::initializer_list<uint32_t> values){
            unsigned i=0;for(auto value:values)c.r[i++]=value;
            p.imports.insert_or_assign(0x8000,Import{0x8000,0xf76b66bd,1,name});
            c.r[14]=0x5001;c.r[15]=0x8001;p.service(c);
            while(c.r[15]==0x6001||c.r[15]==0x6003){
                check(c.r[14]==Machine::guest_return_address&&c.r[0]==0x77,"guest callback receives user data and HLE return");
                if(c.r[15]==0x6001){allocs.push_back(c.r[1]);c.r[0]=fail?0:bump;if(!fail)bump+=(c.r[1]+7)&~7u;}
                else frees.push_back(c.r[1]);
                c.r[15]=c.r[14];p.dispatch(c,1);
            }
            check(c.r[15]==0x5001&&p.guest_frames.empty(),"service returns to its caller after guest callbacks");
            return c.r[0];
        };
        check(guest("sceGxmInitialize",{0x1000})==0,"patcher machine GPU");
        check(guest("sceGxmSyncObjectCreate",{0x1100})==0&&guest("sceGxmSyncObjectCreate",{0x1104})==0,"sync objects");
        check(p.read(0x1100,4)!=p.read(0x1104,4)&&p.gxm.sync_objects.size()==2,"sync handles are distinct driver objects");
        bool stopped=false;try{p.read(p.read(0x1100,4),4);}catch(const Fault&){stopped=true;}
        check(stopped,"sync object handle is not guest memory");
        stopped=false;try{guest("sceGxmSyncObjectDestroy",{0x1234});}catch(const Fault&){stopped=true;}
        check(stopped&&guest("sceGxmSyncObjectDestroy",{p.read(0x1100,4)})==0,"unknown sync object stops; live one is destroyed");
        std::array<uint32_t,17> params={0x77,0x6001,0x6003,0,0,0x60000,0x1000,0,0,0x61000,0x1000,0x10,0,0,0x62000,0x1000,0x20};
        for(unsigned i=0;i<params.size();i++)p.write(0x1400+i*4,params[i],4);
        check(guest("sceGxmShaderPatcherCreate",{0x1400,0})==0x805b0004,"patcher output required");
        p.write(0x140c,0x6001,4);
        check(guest("sceGxmShaderPatcherCreate",{0x1400,0x1500})==0x805b0003&&allocs.empty(),"buffer callbacks exclude patcher-owned memory");
        p.write(0x140c,0,4);p.write(0x1438,0x61800,4);
        check(guest("sceGxmShaderPatcherCreate",{0x1400,0x1500})==0x805b0003,"overlapping USSE memories");
        p.write(0x1438,0x62000,4);fail=true;
        check(guest("sceGxmShaderPatcherCreate",{0x1400,0x1500})==0x805b0021&&allocs==std::vector<uint32_t>{0xb8},"host allocation failure");
        fail=false;allocs.clear();
        check(guest("sceGxmShaderPatcherCreate",{0x1400,0x1500})==0,"patcher creation");
        uint32_t patcher=p.read(0x1500,4);
        check(patcher==0x40000&&allocs==std::vector<uint32_t>{0xb8,12,12,12},"original object and one node per memory region");
        uint32_t node=p.read(patcher+0x34+16,4);
        check(p.read(node+4,4)==0x60000&&p.read(node+8,4)==0x1000&&p.read(patcher+0x84,4)==0xb8,"buffer heap region and host accounting");
        p.write(0x1600,0x00505847,4);p.write(0x1604,0x0501,2);p.write(0x1608,0x100,4);
        p.write(0x1650,1,4);p.write(0x1654,0,4);p.write(0x1658,2,4);p.write(0x1668,0x20,4);
        p.write(0x1688,0x3f800000,4);p.write(0x168c,0x40000000,4);
        allocs.clear();
        check(guest("sceGxmShaderPatcherRegisterProgram",{patcher,0x1600,0x1504})==0,"program registration");
        uint32_t record=p.read(0x1504,4);
        check(allocs==std::vector<uint32_t>{36,12,12},"record and split heap nodes");
        check(p.read(record+4,4)==0x60000&&p.read(0x60000,4)==0x3f800000&&p.read(0x60004,4)==0x40000000,"literals copied into patcher buffer memory");
        check(p.read(record+8,4)==0x60008&&p.read(record+12,4)==0&&p.read(patcher+0x88,4)==12&&p.read(patcher+0x84,4)==0xb8+36,"buffer tables and accounting");
        check(guest("sceGxmShaderPatcherGetProgramFromId",{record})==0x1600&&guest("sceGxmShaderPatcherGetProgramFromId",{0})==0,"program from ID");
        check(guest("sceGxmShaderPatcherUnregisterProgram",{patcher+4,record})==0x805b0003,"foreign patcher ID");
        {
            // No attributes: 24-byte PDS + 15 + 4*30 host bytes; USSE 16*ceil(8*10/16) + 8*(0+2) + 80-byte tail.
            // A 3.57 SDK process uses the 16-byte USSE layout.
            p.process_param=0x1700;p.write(0x1704,0x32505350,4);p.write(0x1708,1,4);p.write(0x170c,0x03570011,4);
            p.write(0x1800,0,4);p.write(0x1804,0,4);p.write(0x1808,0x1508,4);allocs.clear();
            check(guest("sceGxmShaderPatcherCreateVertexProgram",{patcher,record,0,0})==0&&!allocs.empty()&&allocs.front()==159,"vertex program host object");
            const uint32_t object=p.read(0x1508,4);
            check(p.read(object,4)==0x1600&&p.read(object+28,4)==0x700&&p.read(object+76,4)==159&&p.read(object+80,4)==0x61000&&p.read(object+84,4)==176,"vertex program fields and 16-byte USSE block");
            check(p.read(object+104,4)==1&&p.read(object+108,4)==patcher&&p.read(object+112,4)==record&&p.read(record+16,4)==object,"vertex program linked to its record");
            check(p.read(patcher+0x8c,4)==176,"vertex USSE accounting");
            allocs.clear();p.write(0x1508,0,4);
            check(guest("sceGxmShaderPatcherCreateVertexProgram",{patcher,record,0,0})==0&&allocs.empty()&&p.read(0x1508,4)==object&&p.read(object+104,4)==2,"identical layout shares the object");
            check(guest("sceGxmShaderPatcherUnregisterProgram",{patcher,record})==0x805b000c,"live vertex program keeps the registration");
            check(guest("sceGxmShaderPatcherReleaseVertexProgram",{patcher,object})==0&&p.read(record+16,4)==object,"first release drops a reference");
            frees.clear();
            check(guest("sceGxmShaderPatcherReleaseVertexProgram",{patcher,object})==0&&p.read(record+16,4)==0&&p.read(patcher+0x8c,4)==0,"last release unlinks and restores accounting");
            check(std::find(frees.begin(),frees.end(),object)!=frees.end(),"last release frees the host object");
            check(guest("sceGxmShaderPatcherReleaseVertexProgram",{patcher+4,object})==0x805b0003,"foreign patcher release");
            p.process_param=0;
        }
        p.write(record+16,1,4);
        check(guest("sceGxmShaderPatcherUnregisterProgram",{patcher,record})==0x805b000c,"live derived programs keep the registration");
        check(guest("sceGxmShaderPatcherDestroy",{patcher})==0x805b000c,"patcher with live programs is retained");
        p.write(record+16,0,4);frees.clear();
        check(guest("sceGxmShaderPatcherUnregisterProgram",{patcher,record})==0,"unregistration");
        node=p.read(patcher+0x34+16,4);
        check(frees.size()==3&&frees.back()==record&&p.read(node,4)==0&&p.read(node+4,4)==0x60000&&p.read(node+8,4)==0x1000,"freed buffers coalesce into the original region");
        check(p.read(patcher+0x84,4)==0xb8&&p.read(patcher+0x88,4)==0&&p.read(patcher+0x34+12,4)==0,"accounting and used list restored");
        frees.clear();
        check(guest("sceGxmShaderPatcherDestroy",{patcher})==0&&frees.size()==4&&frees.back()==patcher,"destroy releases heap nodes then the patcher");
    }
    std::cout<<"Software GXM transfers, contexts, surfaces, sync objects, shader patcher and shared memory contracts passed\n";
}catch(const std::exception& error){std::cerr<<error.what()<<"\n";return 1;}}
