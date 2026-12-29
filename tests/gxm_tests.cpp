#include <psvn/runtime.hpp>
#include <algorithm>
#include "../src/kernel_objects.hpp"
#include <iostream>
#include <vector>
using namespace psvn;
namespace psvn {void initialize_process_auth(Machine&,uint64_t);void initialize_process_capability(Machine&,const std::array<uint8_t,32>&);}
static void check(bool value,const char* why){if(!value)throw Fault(why);}
int main(){try{
    Machine m;m.map(0x1000,4096,6);m.map(0x10000,8192,6);m.map(0x20000,4096,6);
    Cpu cpu;cpu.r[13]=0x1800;
    auto call=[&](const char* name,std::initializer_list<uint32_t> values){
        unsigned i=0;for(auto value:values){if(i<4)cpu.r[i]=value;else m.write(cpu.r[13]+(i-4)*4,value,4);i++;}
        cpu.r[15]=0x8001;return m.gxm.service(m,cpu,Import{0x8001,0xf76b66bd,1,name});
    };
    check(!call("sceGxmGetNotificationRegion",{}),"notification region absent before initialization");
    m.write(0x1a14,0x51u,4);
    check(call("sceGxmProgramGetType",{0x1a00})==1&&!call("sceGxmProgramIsDiscardUsed",{0x1a00})&&call("sceGxmProgramIsDepthReplaceUsed",{0x1a00})==1&&
          !call("sceGxmProgramIsSpriteCoordUsed",{0x1a00})&&call("sceGxmProgramIsNativeColorUsed",{0x1a00})==1&&!call("sceGxmProgramIsFragColorUsed",{0x1a00}),
          "program usage queries read single header bits");
    m.write(0x1a14,0,4);
    {
        // F16 uniforms: four components pack halves; one component keeps a word per value.
        m.write(0x1a44,0x411,4);m.write(0x1a48,2,4);m.write(0x1a4c,1,4);
        for(uint32_t i=0;i<16;i++)m.write(0x1b00+4*i,0xaaaaaaaau,4);
        for(auto [at,value]:{std::pair{0x1a80u,0x3f800000u},{0x1a84u,0xc0000000u},{0x1a88u,0x477fe000u},{0x1a8cu,0x3eaaaaabu}})m.write(at,value,4);
        cpu.fpscr=0;
        check(call("sceGxmSetUniformDataF",{0x1b00,0x1a40,1,4,0x1a80})==0&&m.read(0x1b04,2)==0xaaaa&&m.read(0x1b06,2)==0x3c00&&
              m.read(0x1b08,2)==0xc000&&m.read(0x1b0a,2)==0x7bff&&m.read(0x1b0c,2)==0x3555&&m.read(0x1b0e,2)==0xaaaa&&cpu.fpscr==0x10,
              "F16 vectors pack halves after the element offset");
        check(call("sceGxmSetUniformDataF",{0x1b00,0x1a40,5,4,0x1a80})==0x805b0003,"F16 uniform range covers elements times components");
        // Values 1.0, -2.0, 65504 and 1/3 from flat value 1: two components leave the second word of
        // each element alone and three leave the fourth half alone.
        auto halves=[&](uint32_t shape,std::initializer_list<uint32_t> expected){
            m.write(0x1a44,shape,4);
            for(uint32_t i=0;i<16;i++)m.write(0x1b00+4*i,0xaaaaaaaau,4);
            if(call("sceGxmSetUniformDataF",{0x1b00,0x1a40,1,4,0x1a80}))return false;
            uint32_t at=0x1b04;for(auto value:expected){if(m.read(at,2)!=value)return false;at+=2;}
            return true;
        };
        m.write(0x1a48,3,4);
        check(halves(0x211,{0xaaaa,0x3c00,0xaaaa,0xaaaa,0xc000,0x7bff,0xaaaa,0xaaaa,0x3555,0xaaaa}),"F16 vec2 elements use two words each");
        check(halves(0x311,{0xaaaa,0x3c00,0xc000,0xaaaa,0x7bff,0x3555,0xaaaa}),"F16 vec3 elements skip every fourth half");
        m.write(0x1a44,0x111,4);m.write(0x1a48,4,4);m.write(0x1a4c,0,4);
        m.write(0x1a80,0x4788b800u,4);m.write(0x1a84,0x358637bdu,4);cpu.fpscr=0;
        for(uint32_t i=0;i<16;i++)m.write(0x1b00+4*i,0xaaaaaaaau,4);
        check(call("sceGxmSetUniformDataF",{0x1b00,0x1a40,2,2,0x1a80})==0&&m.read(0x1b08,4)==0xaaaa7c00u&&m.read(0x1b0c,4)==0xaaaa0011u&&
              cpu.fpscr==0x1c,"F16 scalars keep one word each; overflow and underflow raise their flags");
        cpu.fpscr=3u<<22;
        check(call("sceGxmSetUniformDataF",{0x1b00,0x1a40,2,1,0x1a80})==0&&m.read(0x1b08,2)==0x7bff,"F16 overflow toward zero keeps the largest finite value");
        cpu.fpscr=0x01000000u;bool stopped=false;
        try{call("sceGxmSetUniformDataF",{0x1b00,0x1a40,0,1,0x1a80});}catch(const Fault&){stopped=true;}
        check(stopped,"F16 uniform conversion stops on unimplemented FPSCR control modes");
        cpu.fpscr=0;
        // F32 vec3: two elements of four words each; values 2-5 skip the padding word 3.
        m.write(0x1a44,0x301,4);m.write(0x1a48,2,4);m.write(0x1a4c,1,4);
        for(uint32_t i=0;i<16;i++)m.write(0x1b00+4*i,0xaaaaaaaau,4);
        for(uint32_t i=0;i<4;i++)m.write(0x1a80+4*i,0x10+i,4);
        check(call("sceGxmSetUniformDataF",{0x1b00,0x1a40,2,4,0x1a80})==0&&m.read(0x1b08,4)==0xaaaaaaaau&&m.read(0x1b0c,4)==0x10&&
              m.read(0x1b10,4)==0xaaaaaaaau&&m.read(0x1b14,4)==0x11&&m.read(0x1b18,4)==0x12&&m.read(0x1b1c,4)==0x13&&
              m.read(0x1b20,4)==0xaaaaaaaau,"F32 vec3 elements use four words and skip the padding word");
        check(call("sceGxmSetUniformDataF",{0x1b00,0x1a40,3,4,0x1a80})==0x805b0003,"F32 vec3 range covers elements times three");
    }
    check(call("sceGxmInitialize",{0})==0x805b0004,"null initialization parameters");
    {
        // A precomputed draw keeps the words sceGxmDraw emits, and its streams in memory of the size its program names.
        constexpr uint32_t program=0x1900,draw=0x1980,memory=0x1a00,streams=0x1a40,context=0x1a80;
        const std::vector<uint8_t> before(m.ptr(program,0x600),m.ptr(program,0x600)+0x600);
        m.write(program+36,0x00200010,4);m.write(program+68,0x0302,2);m.write(program+72,0x40000000,4);m.write(program+100,2,4);
        check(call("sceGxmGetPrecomputedDrawSize",{program})==32&&call("sceGxmPrecomputedDrawInit",{draw,program,memory+4})==0x805b0005&&
              call("sceGxmPrecomputedDrawInit",{draw,program,0})==0x805b0004&&!call("sceGxmPrecomputedDrawInit",{draw,program,memory})&&
              m.read(draw,4)==program&&m.read(draw+4,4)==memory&&m.read(memory+4,4)==0x3d100000,"a precomputed draw starts with unmapped streams");
        m.write(streams,0x5000,4);m.write(streams+4,0x6000,4);
        check(!call("sceGxmPrecomputedDrawSetAllVertexStreams",{draw,streams})&&m.read(memory+4,4)==0x6000&&
              !call("sceGxmPrecomputedDrawSetVertexStream",{draw,1,0x7000})&&m.read(memory,4)==0x5000&&m.read(memory+4,4)==0x7000&&
              call("sceGxmPrecomputedDrawSetVertexStream",{draw,16,0x7000})==0x805b0003&&call("sceGxmPrecomputedDrawSetVertexStream",{draw,0,0})==0x805b0004,"streams of a precomputed draw");
        check(!call("sceGxmPrecomputedDrawSetParamsInstanced",{draw,0x0c000000,0x01000000,0x8000,36,6})&&m.read(draw+20,4)==0x8dc00024&&m.read(draw+24,4)==0x8001&&
              m.read(draw+28,4)==0x11000000&&m.read(draw+32,4)==6&&m.read(draw+36,4)==(0x20000000|memory>>4)&&m.read(draw+40,4)==0x40000101&&
              !call("sceGxmPrecomputedDrawSetParams",{draw,0,0,0x8000,36})&&!m.read(draw+32,4)&&call("sceGxmPrecomputedDrawSetParams",{draw,0,0,0})==0x805b0004,"words of a precomputed draw");
        m.write(context,0,4);m.write(context+0x3d8,0,1);
        check(call("sceGxmPushUserMarker",{context,streams})==0x805b0006&&call("sceGxmSetUserMarker",{context,0})==0x805b0004,"markers belong in a scene");
        m.write(context+0x3d8,1,1);
        check(!call("sceGxmPushUserMarker",{context,streams})&&!call("sceGxmPopUserMarker",{context}),"markers record nothing without a tool");
        m.write(context+0x1c0,0,4);m.write(context+0x214,0,4);cpu.v[0]=0x3f000000;
        check(call("sceGxmSetWClampValue",{context})==context&&m.read(context+0x210,4)==0x3f000000&&m.read(context+0x1c0,4)==0x800&&
              call("sceGxmSetWClampEnable",{context,0x8000})==context&&m.read(context+0x214,4)==0x8000&&m.read(context+0x1c0,4)==0x1800,"W clamp state");
        std::copy(before.begin(),before.end(),m.ptr(program,0x600,true));
    }
    {
        constexpr uint32_t t=0x1900;
        check(!call("sceGxmTextureInitLinear",{t,0x10000,0x5000,8,8,1})&&m.read(t,4)==0x03e00090&&
              m.read(t+4,4)==0x60007007&&m.read(t+8,4)==0x10000&&m.read(t+12,4)==0xd0000000&&
              call("sceGxmTextureGetFormat",{t})==0x5000,"linear U8_1RRR preserves the channel swizzle");
        check(!call("sceGxmTextureInitLinearStrided",{t,0x10000,0x5000,8,8,16})&&
              m.read(t+4,4)==0xc0007007&&call("sceGxmTextureGetFormat",{t})==0x5000,"strided U8_1RRR shares format packing");
        check(!call("sceGxmTextureInitLinear",{t,0x10000,0x0b006000,32,4,1})&&m.read(t,4)==0x03e00090&&
              m.read(t+4,4)==0x6b01f003&&m.read(t+12,4)==0xe0000000&&
              call("sceGxmTextureGetFormat",{t})==0x0b006000,"linear F16_R000 preserves its swizzle");
        check(call("sceGxmTextureInitLinear",{t,0x10002,0x0b006000,32,4,1})==0x805b0005&&
              m.read(t+8,4)==0x10000,"F16 still requires four-byte alignment and rejects before writing");
        check(!call("sceGxmTextureInitLinearStrided",{t,0x10000,0x0b005000,32,4,64})&&
              m.read(t+4,4)==0xcb01f003&&call("sceGxmTextureGetFormat",{t})==0x0b005000,
              "strided F16_1RRR preserves its swizzle");
        check(!call("sceGxmTextureInitTiled",{t,0x10000,0x13000000,960,544,1})&&m.read(t,4)==0x03e00090&&m.read(t+4,4)==0x933bf21f&&m.read(t+12,4)==0x80000000,
              "a tiled texture stores its sizes less one");
        check(call("sceGxmTextureInitTiled",{t,0x10000,0x13000000,960,31,1})==0x805b0003&&call("sceGxmTextureInitTiled",{t,0x10000,0x13000000,64,64,3})==0x805b0003&&
              call("sceGxmTextureInitTiled",{t,0x10000,0x85000000,64,64,1})==0x805b0009,"every tiled level covers a tile and block formats are refused");
        check(!call("sceGxmTextureInitSwizzled",{t,0x10000,0x85001000,256,64,3})&&m.read(t,4)==0x83e40090&&m.read(t+4,4)==0x05080006&&m.read(t+12,4)==0x90000000&&
              !call("sceGxmTextureInitCube",{t,0x10000,0x0c000000,128,128,1})&&m.read(t+4,4)==0x4c070007,"swizzled and cube textures store log2 sizes");
        check(call("sceGxmTextureInitSwizzled",{t,0x10000,0x0c000000,96,64,1})==0x805b0005&&call("sceGxmTextureInitSwizzled",{t,0x10008,0x87000000,64,64,1})==0x805b0005&&
              call("sceGxmTextureInitSwizzled",{t,0x10000,0x90000000,64,64,1})==0x805b0009&&call("sceGxmTextureInitSwizzled",{t,0x10000,0x8c000000,64,64,1})==0x805b0003,
              "swizzled sizes, alignment and formats are validated");
        check(!call("sceGxmTextureSetFormat",{t,0x0e002000})&&m.read(t+4,4)==0x4e070007&&m.read(t+12,4)==0xa0000000&&
              call("sceGxmTextureSetFormat",{t,0x05000000})==0x805b0009,"a new format keeps the texel size");
        check(!call("sceGxmTextureInitSwizzledArbitrary",{t,0x10000,0x0c000000,96,50,1})&&m.read(t+4,4)==0xac05f031&&
              !call("sceGxmTextureInitCubeArbitrary",{t,0x10000,0x0c000000,96,96,1})&&m.read(t+4,4)==0xec05f05f&&
              call("sceGxmTextureInitSwizzledArbitrary",{t,0x10000,0x0c000000,0,50,1})==0x805b0003,"arbitrary textures store their sizes less one");
        check(!call("sceGxmTextureSetLodMin",{t,7})&&(m.read(t+8,4)&3)==1&&(m.read(t+12,4)>>26&3)==3&&call("sceGxmTextureSetLodMin",{t,13})==0x805b0003,"a minimum LOD is split between two words");
        check(!call("sceGxmTextureSetMipmapCount",{t,5})&&call("sceGxmTextureGetMipmapCount",{t})==5&&!call("sceGxmTextureGetStride",{t}),"a mipmap count is stored less one");
        check(!call("sceGxmTextureInitLinearStrided",{t,0x10000,0x0c000000,960,544,3840})&&call("sceGxmTextureGetStride",{t})==3840&&
              call("sceGxmTextureSetLodMin",{t,0})==0x805b0009,"only a strided texture gives its stride");
        check(!call("sceGxmTextureInitLinear",{t,0x10000,0x1b002000,64,2,1})&&m.read(t+4,4)==0x7b03f001&&
              call("sceGxmTextureGetFormat",{t})==0x1b002000,"four-channel F16 format and swizzle");
        check(call("sceGxmTextureInitLinear",{t,0x10004,0x1b002000,64,2,1})==0x805b0005&&
              !call("sceGxmTextureInitLinearStrided",{t,0x10000,0x1b002000,64,2,516}),
              "eight-byte data alignment is distinct from four-byte stride alignment");
        for(unsigned i=0;i<32;i++)if(i!=0x16){
            const uint32_t format=(i<<24)|0x7000;
            check(!call("sceGxmTextureInitLinear",{t,0x10000,format,4,4,1})&&
                  call("sceGxmTextureGetFormat",{t})==format,"linear non-extended format packing");
            check(call("sceGxmTextureInitLinear",{t,0x10004,format,4,4,1})==(i<0x1b?0u:0x805b0005u),
                  "linear format table alignment");
        }
        check(!call("sceGxmTextureInitLinear",{t,0x10000,0x0c001000,8,8,1})&&m.read(t,4)==0x03e00090&&
              m.read(t+4,4)==0x6c007007&&m.read(t+12,4)==0x90000000&&
              call("sceGxmTextureGetFormat",{t})==0x0c001000,"linear U8U8U8U8_ARGB keeps its swizzle");
        check(!call("sceGxmTextureInitLinearStrided",{t,0x10000,0x0c003000,8,8,32})&&m.read(t+4,4)==0xcc007007&&
              m.read(t+12,4)==0xb0000000,"strided U8U8U8U8_BGRA shares format packing");
        check(!call("sceGxmTextureInitLinear",{t,0x10000,0x95000000,8,8,1})&&m.read(t,4)==0x83e00090&&
              m.read(t+4,4)==0x75007007&&m.read(t+12,4)==0x80000000&&
              call("sceGxmTextureGetFormat",{t})==0x95000000,"linear P8 sets the extended format bit");
        check(!call("sceGxmTextureInitLinearStrided",{t,0x10000,0x95000000,8,8,16})&&(m.read(t,4)&0x80000000)&&
              m.read(t+4,4)==0xd5007007,"strided P8 sets the extended format bit");
        check(!call("sceGxmTextureInitLinear",{t,0x10000,0x94000000,8,8,1})&&m.read(t,4)==0x83e00090&&
              m.read(t+4,4)==0x74007007&&!call("sceGxmTextureSetPalette",{t,0x20040}),"linear P4 takes a palette");
        check(!call("sceGxmTextureInitLinear",{t,0x10000,0x90003000,16,8,0})&&m.read(t,4)==0x83fe0090u&&m.read(t+4,4)==0x7000f007u&&m.read(t+12,4)==0xb0000000u&&
              call("sceGxmTextureInitLinearStrided",{t,0x10000,0x90003000,16,8,16})==0x805b0009u&&call("sceGxmTextureInitLinear",{t,0x10000,0x85000000,8,8,1})==0x805b0009u,
              "linear YUV420 textures are described and block formats are refused");
        check(!call("sceGxmTextureInitLinear",{t,0x10000,0x95000000,8,8,1})&&
              call("sceGxmTextureSetPalette",{0,0x20000})==0x805b0004&&
              call("sceGxmTextureSetPalette",{t,0x20020})==0x805b0005&&
              !call("sceGxmTextureSetPalette",{t,0x20040})&&m.read(t+12,4)==0x80000801&&
              call("sceGxmTextureGetPalette",{t})==0x20040,"P8 palette address keeps the control bits");
        {
            bool stopped=false;
            try{call("sceGxmTextureSetPalette",{t,0});}catch(const Fault&){stopped=true;}
            check(stopped&&m.read(t+12,4)==0x80000801,"unpaletted P8 depends on SDK compatibility flags");
        }
        check(call("sceGxmTextureInitLinear",{t,0x10000,0x0c000000,63,17,4})==0,"linear texture");
        const auto before=m.read(t,4);
        check(call("sceGxmTextureSetMipFilter",{0,0})==0x805b0004,"null filter target");
        check(!call("sceGxmTextureSetMipFilter",{t,0x201})&&!call("sceGxmTextureSetMinFilter",{t,5})&&
              !call("sceGxmTextureSetMagFilter",{t,2})&&!call("sceGxmTextureSetLodBias",{t,63}),"texture filters");
        check(m.read(t,4)==((before&~0x07e03e00u)|0x07e02600u)&&m.read(t+8,4)==0x10000,"preserve descriptor fields");
        check(call("sceGxmTextureGetMinFilter",{t})==1&&call("sceGxmTextureGetMagFilter",{t})==2&&
              call("sceGxmTextureGetMipFilter",{t})==0x200&&call("sceGxmTextureGetLodBias",{t})==63,"filter readback");
        check(call("sceGxmTextureGetType",{t})==0x60000000&&call("sceGxmTextureGetFormat",{t})==0x0c000000&&
              call("sceGxmTextureGetWidth",{t})==63&&call("sceGxmTextureGetHeight",{t})==17&&
              call("sceGxmTextureGetMipmapCount",{t})==4,"linear texture metadata");
        check(call("sceGxmTextureSetLodBias",{t,64})==0x805b0003&&
              !call("sceGxmTextureSetMipFilter",{t,1})&&!call("sceGxmTextureGetMipFilter",{t}),"bias range and mip bit");
        check(!call("sceGxmTextureSetUAddrMode",{t,0})&&!call("sceGxmTextureSetVAddrMode",{t,3})&&
              call("sceGxmTextureSetUAddrMode",{t,1})==0x805b0009&&!call("sceGxmTextureGetUAddrMode",{t})&&
              call("sceGxmTextureGetVAddrMode",{t})==3,"independent linear address modes");
        check(!call("sceGxmTextureInitLinearStrided",{t,0x10000,0x0c000000,63,17,256}),"strided texture");
        const auto stride=m.read(t,4);
        check(!call("sceGxmTextureSetUAddrModeSafe",{t,2})&&call("sceGxmTextureGetUAddrModeSafe",{t})==2&&
              call("sceGxmTextureSetVAddrModeSafe",{t,0})==0x805b0009&&m.read(t,4)==stride,"safe strided clamp");
        check(call("sceGxmTextureSetMinFilter",{t,1})==0x805b0009&&call("sceGxmTextureSetMipFilter",{t,0})==0x805b0009&&
              call("sceGxmTextureSetLodBias",{t,64})==0x805b0009&&m.read(t,4)==stride,"stride fields protected");
        check(!call("sceGxmTextureSetMagFilter",{t,1})&&call("sceGxmTextureGetMinFilter",{t})==1&&
              !call("sceGxmTextureGetMipFilter",{t})&&!call("sceGxmTextureGetLodBias",{t})&&
              !call("sceGxmTextureGetMipmapCount",{t}),"strided filter aliases");
        m.write(t+4,0x40050003,4);
        check(call("sceGxmTextureGetWidth",{t})==32&&call("sceGxmTextureGetHeight",{t})==8,"power of two dimensions");
        m.write(t+4,0,4);m.write(t,0x80000000,4);
        check(call("sceGxmTextureSetVAddrMode",{t,4})==0x805b0009,"restricted format");
        m.write(t,0,4);
        check(!call("sceGxmTextureSetVAddrMode",{t,4})&&call("sceGxmTextureGetVAddrMode",{t})==4,"extended address mode");
    }
    m.write(0x1000,1,4);m.write(0x1010,0x40000,4);
    check(call("sceGxmInitialize",{0x1000})==0x805b0003,"retail init rejects VSH-only flags");
    m.write(0x1000,0,4);m.write(0x1004,2,4);m.write(0x100c,257,4);
    check(call("sceGxmInitialize",{0x1000})==0x805b0003,"display callback queue data budget");
    m.write(0x100c,4,4);
    check(!call("sceGxmIsInitializationInternal",{})&&call("sceGxmCheckMemoryInternal",{0x1000,16,1})==0x805b0000u,"the dialog queries an absent GXM");
    check(call("sceGxmInitialize",{0x1000})==0&&m.gxm.initialized,"actual software GPU initialization");
    check(call("sceGxmIsInitializationInternal",{})==1&&call("sceGxmGetDisplayQueueThreadIdInternal",{})==~0u,"the dialog finds GXM without a display queue");
    auto parameter=m.gxm.parameter_buffer;
    const auto notifications=call("sceGxmGetNotificationRegion",{});
    check(notifications&&notifications==m.gxm.notification_buffer+0x20,"driver prefix precedes notification region");
    for(unsigned i=0;i<0x820;i+=4)check(!m.read(notifications-0x20+i,4),"notification allocation starts clear");
    m.write(notifications,0x1234,4);m.write(notifications+0x7fc,0xaabbccdd,4);
    check(parameter==0xa0000000&&m.allocate_cdram(0x40000)==parameter+0x40000,"GPU and kernel share CDRAM budget");
    check(call("sceGxmInitialize",{0})==0x805b0001,"duplicate init precedence");
    check(call("sceGxmVshInitialize",{0})==0x805b0001,"retail and VSH initialization share the same duplicate-state check");
    check(call("sceGxmGetNotificationRegion",{})==notifications&&m.read(notifications,4)==0x1234&&
          m.read(notifications+0x7fc,4)==0xaabbccdd,"repeated queries and rejected init preserve both endpoints");
    m.write(0x1100,notifications+0x7fc,4);m.write(0x1104,0xaabbccdd,4);m.write(0x1108,notifications+0x800,4);
    check(!call("sceGxmNotificationWait",{0x1100})&&call("sceGxmNotificationWait",{0})==0x805b0004&&
          call("sceGxmNotificationWait",{0x1108})==0x805b0003,"notification wait returns at its value and rejects words outside the region");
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
    blocked([&]{call("sceGxmTextureInitLinear",{0x1900,0x10000,0x16000000,8,8,1});});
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
    check(call("sceGxmMapFragmentUsseMemoryInternal",{0x41000,4096,0x1214})==0&&m.read(0x1214,4)==0x09000000&&
          call("sceGxmMapVertexUsseMemoryInternal",{0x41000,4096,0x1214})==0&&m.read(0x1214,4)==0x08000000&&
          call("sceGxmMapFragmentUsseMemoryInternal",{0x41000,4096,0x1214})==0x805b0017&&
          call("sceGxmUnmapFragmentUsseMemoryInternal",{0x41000})==0&&call("sceGxmUnmapVertexUsseMemoryInternal",{0x41000})==0,
          "internal USSE mappings have heaps and banks of their own");
    check(call("sceGxmMapFragmentUsseMemory",{0x43000,4096,0x1214})==0&&call("sceGxmMapMemory",{0x43000,4096,1})==0,"one block is mapped in every GPU heap");
    check(call("sceGxmMapVertexUsseMemory",{0x43000,4096,0x1214})==0x805b0017&&call("sceGxmMapMemory",{0x43000,4096,1})==0x805b0017,"an overlap inside one heap is a driver error");
    check(call("sceGxmUnmapMemory",{0x43000})==0&&call("sceGxmUnmapFragmentUsseMemory",{0x43000})==0,"unmapping selects the mapping of its heap");
    check(!m.gxm.mapped(0x41000,4,1),"USSE mappings cannot be used as data mappings");
    blocked([&]{call("sceGxmUnmapVertexUsseMemory",{0x41000});});
    std::array<uint32_t,11> params={0x44000,2048,0x30000,4096,0x31000,32768,0x39000,32768,0x41000,4096,0x04001000};
    for(unsigned i=0;i<params.size();i++)m.write(0x1100+i*4,params[i],4);
    m.write(0x1210,0xcafe0001,4);
    blocked([&]{call("sceGxmCreateContext",{0x1100,0x1210});});
    check(m.read(0x1210,4)==0xcafe0001&&m.gxm.contexts.empty(),"failed context leaves output and ownership intact");
    m.write(0x1128,0x04000000,4);
    check(call("sceGxmCreateContext",{0x1100,0x1210})==0&&m.read(0x1210,4)==0x44000,"caller-owned immediate context");
    check(m.read(0x441c0,4)==0xdfff&&m.read(0x441c4,4)==0x00c00200&&m.read(0x441d0,4)==0x00c00200&&m.read(0x441cc,4)==0x0e000000&&
          m.read(0x441d8,4)==0x0e000000&&m.read(0x44210,4)==0x3727c5ac&&m.read(0x44214,4)==0x8000,
          "context starts with libgxm's default state: depth LESS_EQUAL with writes, stencil ALWAYS/KEEP");
    // The setter checks below start from cleared state words.
    for(uint32_t at:{0x441c0u,0x441c4u,0x441ccu,0x441d0u,0x441d8u,0x44210u,0x44214u})m.write(at,0,4);
    check(call("sceGxmUnmapMemory",{0x30000})==0&&call("sceGxmMapMemory",{0x30000,0x11000,1})==0,"idle context rings may be unmapped before destruction");
    check(call("sceGxmUnmapFragmentUsseMemory",{0x41000})==0&&call("sceGxmMapFragmentUsseMemory",{0x41000,4096,0x1214})==0&&m.read(0x1214,4)==0x04000000,"idle fragment ring may be unmapped and remapped");
    check(call("sceGxmSetVertexStream",{0x44000,15,0x10040})==0&&m.read(0x442bc,4)==0x10040,"vertex stream retains guest address");
    check(call("sceGxmSetVertexStream",{0x44000,16,0x10040})==0x805b0003,"stream index limit");
    check(call("sceGxmSetYuvProfile",{0,0,0})==0x805b0004&&call("sceGxmSetYuvProfile",{0x44000,2,0})==0x805b0003,"YUV profile context and index checks");
    check(!call("sceGxmSetYuvProfile",{0x44000,1,3})&&m.read(0x44550,4)==3&&!m.read(0x4454c,4),"YUV profile stores the indexed slot");
    m.write(0x443d8,1,1);
    check(call("sceGxmSetYuvProfile",{0x44000,0,2})==0x805b0007&&!m.read(0x4454c,4),"YUV profile is refused inside a scene");
    m.write(0x443d8,0,1);
    m.write(0x44000,1,4);check(call("sceGxmSetYuvProfile",{0x44000,0,0})==0x805b0003,"YUV profile requires an immediate context");m.write(0x44000,0,4);
    {bool stopped=false;try{call("sceGxmSetYuvProfile",{0x44000,0,4});}catch(const Fault&){stopped=true;}
     check(stopped&&!m.read(0x4454c,4),"out-of-range YUV profiles stop on the unmodelled SDK compatibility flags");}
    check(!call("sceGxmSetYuvProfile",{0x44000,1,0}),"restore YUV profile");
    check(call("sceGxmSetViewportEnable",{0x44000,0xfffeffff})==0x44000&&!m.read(0x44214,4)&&!m.read(0x441c0,4),"unchanged viewport state stays clean");
    check(call("sceGxmSetViewportEnable",{0x44000,0x10000})==0x44000&&m.read(0x44214,4)==0x10000&&m.read(0x441c0,4)==0x1000,"viewport disable marks state dirty");
    check(call("sceGxmSetCullMode",{0x44000,6})==0x44000&&m.read(0x44214,4)==0x10002,"cull mode keeps two bits and the viewport bit");
    check(call("sceGxmSetCullMode",{0x44000,0})==0x44000&&call("sceGxmSetViewportEnable",{0x44000,0})==0x44000&&!m.read(0x44214,4),"restore viewport and culling");
    m.write(0x441c0,0,4);
    for(unsigned i=0;i<6;i++)cpu.v[i]=0;
    check(call("sceGxmSetViewport",{0x44000})==0x44000&&!m.read(0x441c0,4),"identical viewport stays clean");
    for(unsigned i=0;i<6;i++)cpu.sf(i,float(i+1)*0.5f);cpu.v[3]=0x80000000u;
    check(call("sceGxmSetViewport",{0x44000})==0x44000&&m.read(0x441f0,4)==0x3f000000u&&m.read(0x441fc,4)==0x80000000u&&
          m.read(0x44204,4)==0x40400000u&&m.read(0x441c0,4)==0x100,"viewport stores raw s0-s5 words and marks state dirty");
    for(unsigned i=0;i<6;i++){cpu.v[i]=0;m.write(0x441f0+i*4,0,4);}
    m.write(0x441c0,0,4);
    check(call("sceGxmSetFrontDepthFunc",{0x44000,0xffffffff})==0x44000&&m.read(0x441c4,4)==0x1c00000&&m.read(0x441c0,4)==1&&
          m.read(0x44004,4)==0x800,"front depth function marks front state and the depth flag");
    check(call("sceGxmSetBackDepthWriteEnable",{0x44000,0x100000})==0x44000&&m.read(0x441d0,4)==0x100000&&m.read(0x441c0,4)==9,"back depth write marks back state");
    check(call("sceGxmSetFrontStencilRef",{0x44000,0x1ff})==0x44000&&m.read(0x441c4,4)==0x1c001ff,"stencil ref ORs the unmasked value into the cleared byte");
    check(call("sceGxmSetFrontPointLineWidth",{0x44000,3})==0x44000&&m.read(0x441c4,4)==0x21c001ff,"point line width stores width minus one in the top nibble");
    {
        const uint32_t state=m.read(0x441c4,4),bias=m.read(0x441c8,4),stencil=m.read(0x441cc,4);
        check(call("sceGxmSetFrontVisibilityTestIndex",{0x44000,0x2345})==0x44000&&m.read(0x441c4,4)==(state|0x2000)&&(m.read(0x441c8,4)&0xfff)==0x345,
              "a visibility index splits into its high and low fields");
        check(call("sceGxmSetFrontDepthBias",{0x44000,0xffffffff,2})==0x44000&&(m.read(0x441c8,4)&0x3ff0000)==0x3e20000,"depth bias keeps five bits of factor and units");
        check(call("sceGxmSetFrontStencilFunc",{0x44000,0x2000000,1,2,3,0x1ff,0x80})==0x44000&&m.read(0x441cc,4)==0x0253ff80&&m.read(0x441c4,4)&0x100,
              "a stencil function other than ALWAYS and KEEP enables the test");
        check(call("sceGxmSetFrontStencilFunc",{0x44000,0xe000000,0,0,0,0xff,0xff})==0x44000&&!(m.read(0x441c4,4)&0x100),"ALWAYS with KEEP disables the stencil test");
        check(call("sceGxmSetFrontFragmentProgramEnable",{0x44000,0x200000})==0x44000&&m.read(0x441c4,4)&0x200000,"a disabled fragment program is front state");
        m.write(0x441c4,state,4);m.write(0x441c8,bias,4);m.write(0x441cc,stencil,4);
    }
    m.write(0x441c0,0,4);m.write(0x44004,0,4);
    check(call("sceGxmSetBackDepthFunc",{0x44000,0})==0x44000&&!m.read(0x441c0,4)&&!m.read(0x44004,4),"unchanged back depth function stays clean");
    m.write(0x441c4,0,4);m.write(0x441d0,0,4);
    m.write(0x444b4,543,4);
    check(call("sceGxmSetRegionClip",{0x44000,0x80000000u,64,32,959,1000})==0x44000&&m.read(0x441e8,4)==0x8002001du&&
          m.read(0x441ec,4)==0x00010010u&&m.read(0x441c0,4)==0x80,"region clip stores tiles and clamps yMax to the valid region");
    m.write(0x441c0,0,4);
    check(call("sceGxmSetRegionClip",{0x44000,0x80000000u,64,32,959,1000})==0x44000&&!m.read(0x441c0,4),"unchanged region clip stays clean");
    check(call("sceGxmSetRegionClip",{0x44000,0,0,600,959,1000})==0x44000&&m.read(0x441ec,4)==0x00120000u+31u,
          "yMax is not clamped when yMin lies past the valid region");
    for(uint32_t at:{0x441e8u,0x441ecu,0x441c0u,0x444b4u})m.write(at,0,4);
    m.write(0x1204,960,2);m.write(0x1206,544,2);m.write(0x1208,1,2);m.write(0x1210,0xffffffff,4);
    check(call("sceGxmGetRenderTargetMemSize",{0x1200,0x1220})==0&&m.read(0x1220,4)==184320,"3.74 render target footprint");
    m.write(0x1200,0x4202,4);m.write(0x1204,1024,2);m.write(0x1206,512,2);
    check(!call("sceGxmGetRenderTargetMemSize",{0x1200,0x1220})&&m.read(0x1220,4)%4096==0,"macrotile counts split the target into whole blocks");
    m.write(0x1206,544,2);check(call("sceGxmGetRenderTargetMemSize",{0x1200,0x1220})==0x805b0003,"macrotiles cover whole 128-pixel blocks");
    m.write(0x1200,0x1102,4);m.write(0x1206,512,2);check(call("sceGxmGetRenderTargetMemSize",{0x1200,0x1220})==0x805b0003,"one macrotile cannot be synchronized");
    m.write(0x1200,0,4);m.write(0x1204,960,2);m.write(0x1206,544,2);
    check(call("sceGxmCreateRenderTarget",{0x1200,0x1220})==0,"render target owns driver storage");
    auto target=m.read(0x1220,4);
    check(call("sceGxmRenderTargetGetDriverMemBlock",{target,0x1224})==0&&m.read(0x1224,4)==0xffffffff,"internal target reports no caller-owned block");
    for(uint32_t scale:{0u,1u})for(uint32_t output:{0u,1u}) {
        check(call("sceGxmColorSurfaceInit",{0x1300,0,0,scale,output,32,16,32,0x10000})==0&&
              m.read(0x1300,4)==(4u|scale)&&m.read(0x1304,4)==(0x10000u|(output<<25))&&
              m.read(0x131c,4)==output&&m.read(0x1324,4)==0x6c01f00f,"independent scale and output descriptor fields");
        check(call("sceGxmColorSurfaceGetScaleMode",{0x1300})==scale&&!call("sceGxmColorSurfaceGetFormat",{0x1300}),"a surface tells its scale mode and format");
    }
    check(call("sceGxmColorSurfaceInit",{0x1300,0,0,2,0,32,16,32,0x10000})==0x805b0003&&
          call("sceGxmColorSurfaceInit",{0x1300,0,0,0,2,32,16,32,0x10000})==0x805b0003&&
          m.read(0x1300,4)==5&&m.read(0x131c,4)==1,"invalid scale or output leaves descriptor intact");
    check(call("sceGxmColorSurfaceInit",{0x1300,0,0,0,0,32,16,32,0x10000})==0,"linear color surface");
    check(m.read(0x1304,4)==0x10000&&m.read(0x1308,4)==0x10000&&m.read(0x130c,4)==15&&m.read(0x1318,4)==0xf01f,"PBE data, pitch and inclusive clip");
    check(m.read(0x1320,4)==0x03e00090&&m.read(0x1324,4)==0x6c01f00f&&m.read(0x1328,4)==0x10000&&m.read(0x132c,4)==0x80000000,"background texture uses aligned linear layout");
    check(call("sceGxmColorSurfaceInit",{0x1300,0,0,0,0,32,16,64,0x10000})==0&&m.read(0x1324,4)==0xcc01f00f,"background texture preserves explicit stride");
    // TILED adds its bit to word 1, needs 32 pixels each way and describes itself as a tiled texture.
    check(call("sceGxmColorSurfaceInit",{0x1300,0,0x04000000,0,0,48,40,64,0x10000})==0&&m.read(0x1304,4)==0x04010000&&m.read(0x130c,4)==31&&
          m.read(0x1320,4)==0x03e00090&&m.read(0x1324,4)==0x8c02f027&&m.read(0x1328,4)==0x10000&&m.read(0x132c,4)==0x80000000,"tiled color surface");
    check(call("sceGxmColorSurfaceInit",{0x1300,0,0x04000000,0,0,31,40,64,0x10000})==0x805b0003,"a tiled surface holds a tile");
    // F16F16F16F16 RGBA (libgxm table entry 32): only the 64-bit output register size, the
    // format bits in word 1 and an F16F16F16F16 RGBA background texture with byte stride.
    check(call("sceGxmColorSurfaceInit",{0x1300,0x01200000,0,0,0,32,16,32,0x10000})==0x805b0009,"F16 surface needs 64-bit output");
    m.write(0x1304,0xffffffff,4);check(call("sceGxmColorSurfaceGetFormat",{0x1300})==0xf1b00000u,"the format is the base format and swizzle bits of word 1");
    check(call("sceGxmColorSurfaceInit",{0x1300,0x01200000,0,0,1,32,16,32,0x10000})==0&&m.read(0x1304,4)==0x01210000&&
          m.read(0x1324,4)==0x7b01f00f&&m.read(0x132c,4)==0xa0000000,"F16 surface format and background texture");
    check(call("sceGxmColorSurfaceInit",{0x1300,0x01200000,0,0,1,32,16,40,0x10000})==0&&m.read(0x1320,4)==0x00120e90&&
          m.read(0x1324,4)==0xdb01f00f,"F16 background texture stride counts eight bytes per pixel");
    m.write(0x1314,0x5a000000u,4);
    check(call("sceGxmColorSurfaceSetClip",{0x1300,0x1003,0x2004,0xfff,0x1abc})==0x1314&&m.read(0x1314,4)==0x5a004003u&&
          m.read(0x1318,4)==0x00abcfffu,"clip keeps the tile byte and masks each bound to 12 bits");
    check(call("sceGxmColorSurfaceSetClip",{0x1300,0,0,31,15})==0x1314&&m.read(0x1314,4)==0x5a000000u&&m.read(0x1318,4)==0xf01f,
          "full clip restores the initial inclusive maximum");
    m.write(0x1314,0,4);
    check(call("sceGxmDepthStencilSurfaceInit",{0x1340,0x1266000,0x11000,64,0x10000,0})==0&&m.read(0x1340,4)==0x1377008&&m.read(0x134c,4)==0x3f800000,"packed tiled S8D24 descriptor and default depth");
    check(call("sceGxmDepthStencilSurfaceInit",{0x1340,0x66000,0x11000,64,0x10000,0})==0x805b0003,"separate stencil storage is required");
    check(call("sceGxmDestroyRenderTarget",{target})==0&&call("sceGxmCreateRenderTarget",{0x1200,0x1220})==0&&m.read(0x1220,4)==target,"released render target memory can be reused");
    // Translated code caches page pointers: a released mapping must not stay reachable through them.
    auto released=[&](uint32_t address){try{native_machine(m).read(address,4);}catch(const Fault&){return true;}return false;};
    check(!released(target)&&call("sceGxmDestroyRenderTarget",{target})==0&&released(target),"release driver memory");
    m.write(0x1200,12,4);
    check(call("sceGxmGetRenderTargetMemSizeInternal",{0x1200,0x1220})==0x805b0003,"exclusive driver flags");
    m.write(0x1200,0,4);
    check(!call("sceGxmGetRenderTargetMemSizeInternal",{0x1200,0x1220})&&m.read(0x1220,4)==184320,"internal target footprint");
    {
        // Flags 4 and 8 name scheduling classes with their own quotas of 4 and 2 targets; a destroyed target frees its place.
        std::vector<uint32_t> targets;const auto uid=m.read(0x1210,4);m.write(0x1210,0xffffffff,4);
        const auto create=[&](uint32_t flags){m.write(0x1200,flags,4);const auto error=call("sceGxmCreateRenderTargetInternal",{0x1200,0x1220});if(!error)targets.push_back(m.read(0x1220,4));return error;};
        check(!create(8)&&!create(8)&&create(8)==0x805b0027u&&!create(4)&&!create(4)&&!create(4)&&!create(4)&&create(4)==0x805b0027u&&!create(0),"render target classes have their own quotas");
        check(!call("sceGxmDestroyRenderTarget",{targets.front()})&&!create(8)&&create(8)==0x805b0027u,"a destroyed target frees its class quota");
        for(std::size_t i=1;i<targets.size();i++)check(!call("sceGxmDestroyRenderTarget",{targets[i]}),"destroy class targets");
        check(m.kernel_objects->gxm_target_classes.empty(),"no class outlives its target");
        m.write(0x1200,0,4);m.write(0x1210,uid,4);
    }
    const auto driver=m.allocate(184320);
    m.blocks.emplace(77,std::pair{driver,184320u});m.write(0x1210,77,4);
    m.write(0x1208,2,2);
    check(call("sceGxmCreateRenderTargetInternal",{0x1200,0x1220})==0x805b0003&&!m.gxm.pins(driver,184320),"short driver block rejected");
    m.write(0x1208,1,2);
    check(!call("sceGxmCreateRenderTargetInternal",{0x1200,0x1220})&&m.read(0x1220,4)==driver&&m.gxm.pins(driver,184320),"caller block pinned");
    check(!call("sceGxmRenderTargetGetDriverMemBlock",{driver,0x1224})&&m.read(0x1224,4)==77,"caller UID retained");
    check(!call("sceGxmDestroyRenderTarget",{driver})&&!m.gxm.pins(driver,184320)&&m.blocks.contains(77),"caller block survives target destruction");
    m.write(driver,42,4);check(m.read(driver,4)==42,"caller backing remains accessible");
    check(call("sceGxmDestroyContext",{0x44000})==0&&call("sceGxmUnmapFragmentUsseMemory",{0x41000})==0,"destroyed context releases ring");
    check(call("sceGxmTransferFinish",{})==0&&m.gxm.fills==2&&m.gxm.copies==1&&m.gxm.finishes==1,"completed work has actual counters/fence");
    m.blocks.emplace(7,std::pair<uint32_t,uint32_t>{0x10000,8192});m.imports.emplace(0x9000,Import{0x9000,1,1,"sceKernelFreeMemBlock"});cpu.r[15]=0x9000;cpu.r[0]=7;
    blocked([&]{m.service(cpu);});check(m.blocks.contains(7),"mapped memory cannot become stale through kernel free");
    check(call("sceGxmUnmapMemory",{0x10000})==0,"explicit unmap");
    blocked([&]{call("sceGxmTransferFill",{0xffffffff,0x60000,0x10000,0,0,1,1,32,0,0,0});});
    check(!released(notifications)&&call("sceGxmTerminate",{})==0&&!m.gxm.initialized&&m.gxm.mappings.empty()&&released(notifications),"terminate releases software GPU state");
    check(!call("sceGxmGetNotificationRegion",{})&&std::none_of(m.memory.begin(),m.memory.end(),
          [&](const auto& region){return region.base==notifications-0x20;}),"termination unmaps notification memory");
    check(!call("sceGxmInitialize",{0x1000}),"reinitialize after releasing notifications");
    const auto fresh=call("sceGxmGetNotificationRegion",{});
    check(fresh&&!m.read(fresh,4)&&!m.read(fresh+0x7fc,4),"no stale notifications after reinitialization");
    check(!call("sceGxmTerminate",{}),"release second notification region");
    check(m.allocate_cdram(0x40000)==parameter,"released parameter buffer is reusable by kernel");
    check(call("sceGxmCreateContext",{0,0})==0x805b0000,"context requires initialization");
    check(call("sceGxmSyncObjectCreate",{0x1100})==0x805b0000,"sync objects require initialization");
    {
        Machine vsh;vsh.map(0x1000,32,6);Cpu vsh_cpu;vsh_cpu.r[15]=0x8001;vsh_cpu.r[0]=0x1000;
        auto initialize_vsh=[&](){vsh_cpu.r[0]=0x1000;return vsh.gxm.service(vsh,vsh_cpu,Import{0x8001,1,1,"sceGxmVshInitialize"});};
        vsh.write(0x1010,0x40000,4);vsh.write(0x1000,32,4);
        check(initialize_vsh()==0x805b0003,"VSH init rejects flags outside its original low-five-bit mask");vsh.write(0x1000,12,4);
        check(initialize_vsh()==0x805b0003,"VSH init rejects simultaneous shared-PB create/open flags");vsh.write(0x1000,2,4);
        bool denied=false;try{initialize_vsh();}catch(const Fault&){denied=true;}check(denied&&!vsh.gxm.initialized,"unknown VSH caller metadata cannot fabricate GPU initialization");
        initialize_process_auth(vsh,0x2800000000000001ull);std::array<uint8_t,32> system_capability{};system_capability[0]=0x40;initialize_process_capability(vsh,system_capability);
        check(initialize_vsh()==0&&vsh.gxm.initialized&&vsh.gxm.parameters[0]==2&&vsh.gxm.parameter_buffer==0xa0000000u,"VSH shared-sync initialization retains its flag and uses the existing CDRAM GPU state");
        vsh_cpu.r[0]=0;check(vsh.gxm.service(vsh,vsh_cpu,Import{0x8001,1,1,"sceGxmInitialize"})==0x805b0001,"VSH initialization prevents a second retail GPU state");
        auto sync=[&](const char* name,uint32_t a,uint32_t b=0){
            vsh_cpu.r[0]=a;vsh_cpu.r[1]=b;return vsh.gxm.service(vsh,vsh_cpu,Import{0x8001,1,1,name});};
        auto& kernel=*vsh.kernel_objects;
        check(!sync("sceGxmSyncObjectCreate",0x1018),"allocate the underlying VSH fence");
        const auto handle=vsh.read(0x1018,4);
        check(sync("sceGxmVshSyncObjectCreate",0,0)==0x805b0004&&sync("sceGxmVshSyncObjectCreate",0,handle)==0x805b0003,"VSH checks handle before key");
        check(!sync("sceGxmVshSyncObjectCreate",7,handle)&&sync("sceGxmVshSyncObjectCreate",7,handle)==0x805b0017,"publish once");
        kernel.thread_process[2]=2;vsh.current=2;
        check(!kernel.can_use_sync(2,handle)&&sync("sceGxmVshSyncObjectOpen",8,0x101c)==0x805b0017,"unknown key grants no access");
        check(!sync("sceGxmVshSyncObjectOpen",7,0x101c)&&vsh.read(0x101c,4)==handle&&kernel.can_use_sync(2,handle),"opening grants the original fence");
        check(!sync("sceGxmVshSyncObjectOpen",7,0x101c)&&!sync("sceGxmVshSyncObjectClose",7,handle)&&kernel.can_use_sync(2,handle),"nested opens are counted");
        vsh.current=1;
        check(sync("sceGxmVshSyncObjectDestroy",7)==0x805b0017&&sync("sceGxmSyncObjectDestroy",handle)==0x805b0017,"published fence survives outstanding references");
        vsh.current=2;
        check(!sync("sceGxmVshSyncObjectClose",7,handle)&&!kernel.can_use_sync(2,handle)&&sync("sceGxmVshSyncObjectDestroy",7)==0x805b0017,"close drops access without transferring ownership");
        vsh.current=1;
        check(!sync("sceGxmVshSyncObjectDestroy",7)&&!sync("sceGxmSyncObjectDestroy",handle)&&vsh.gxm.sync_objects.empty()&&kernel.gxm_sync_access.empty(),"unpublish then destroy");
        check(vsh.gxm.service(vsh,vsh_cpu,Import{0x8001,1,1,"sceGxmTerminate"})==0&&!vsh.gxm.initialized,"VSH termination releases the same GPU initialization");
        vsh.write(0x1000,6,4);
        vsh.write(0x1000,10,4);check(initialize_vsh()==0x805b0017&&!vsh.gxm.initialized,"there is no shared parameter buffer to open");vsh.write(0x1000,6,4);
        const auto next=vsh.next_memory;vsh.next_memory=0xa0000000;
        const auto regions=vsh.memory.size();
        check(initialize_vsh()==0x805b0017&&!vsh.gxm.initialized&&!vsh.gxm.notification_buffer&&
              !vsh.kernel_objects->shared_gxm_parameter_buffer&&vsh.memory.size()==regions,"notification OOM rolls back CDRAM before sharing");
        vsh.next_memory=next;
        check(initialize_vsh()==0&&vsh.kernel_objects->shared_gxm_parameter_buffer.has_value(),"VSH creates a real shared parameter allocation in the sole console GPU");
        auto region=[&](){return vsh.gxm.service(vsh,vsh_cpu,Import{0x8001,0xf76b66bd,0x8bde825a,"sceGxmGetNotificationRegion"});};
        const auto address=region();check(address!=0,"VSH exposes notification memory");vsh.write(address,42,4);
        auto& shared=*vsh.kernel_objects->shared_gxm_parameter_buffer;auto shared_block=shared.block;auto shared_base=shared.base;
        check(shared.owner==1&&shared.references==1&&shared.size==0x40000&&vsh.blocks.at(shared_block)==std::pair<uint32_t,uint32_t>{shared_base,0x40000}&&vsh.gxm.pins(shared_base,0x40000),"shared parameter allocation has a kernel UID, owner, size and GPU memory pin");
        vsh.imports.emplace(0x8000,Import{0x8000,1,1,"sceKernelFreeMemBlock"});vsh_cpu.r[0]=uint32_t(shared_block);denied=false;
        try{vsh.service(vsh_cpu);}catch(const Fault&){denied=true;}
        check(denied&&vsh.blocks.contains(shared_block),"kernel free cannot invalidate the active shared GPU allocation");
        {
            // libgxm 3.74 0x8100cb78, gpu_es4 0x81004fb4: flag 8 maps no parameter buffer and ignores the size.
            Gxm client;vsh.write(0x1000,10,4);vsh.write(0x1010,0,4);
            auto of_client=[&](const char* name){vsh_cpu.r[0]=0x1000;return client.service(vsh,vsh_cpu,Import{0x8001,1,1,name});};
            check(!of_client("sceGxmVshInitialize")&&client.initialized&&!client.parameter_buffer&&shared.references==2,"another process opens the shared parameter buffer");
            check(!of_client("sceGxmTerminate")&&!client.initialized&&shared.references==1&&shared.base==shared_base,"its termination drops only its reference");
            vsh.write(0x1000,6,4);vsh.write(0x1010,0x40000,4);
        }
        shared.references=2;denied=false;try{vsh.gxm.service(vsh,vsh_cpu,Import{0x8001,1,1,"sceGxmTerminate"});}catch(const Fault&){denied=true;}
        check(region()==address&&vsh.read(address,4)==42,"failed termination keeps live notification memory");
        check(denied&&vsh.gxm.initialized&&vsh.blocks.contains(shared_block),"termination preserves a shared allocation with other references");shared.references=1;
        check(vsh.gxm.service(vsh,vsh_cpu,Import{0x8001,1,1,"sceGxmTerminate"})==0&&!vsh.kernel_objects->shared_gxm_parameter_buffer&&!vsh.blocks.contains(shared_block),"last owning termination releases the shared UID and GPU allocation");
    }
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
            check(guest("sceGxmVertexProgramGetProgram",{object})==0x1600,"vertex program reports its GXP");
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
            // A secondary phase starts at the offset relative to +72.
            // Its leading instruction is charged only when it is retained.
            p.write(0x1644,3,4);p.write(0x1648,0x58,4);
            for(auto [first,bytes]:std::array<std::pair<uint32_t,uint32_t>,3>{
                    {{0x38000000,192},{0xfac4ffff,184},{0xfa500000,192}}}){
                p.write(0x16a4,first,4);
                check(!guest("sceGxmShaderPatcherCreateVertexProgram",{patcher,record,0,0}),"vertex secondary phase");
                const auto variant=p.read(0x1508,4);
                check(p.read(variant+84,4)==bytes&&p.read(patcher+0x8c,4)==bytes,"secondary USSE size and accounting");
                check(!guest("sceGxmShaderPatcherReleaseVertexProgram",{patcher,variant})&&!p.read(patcher+0x8c,4),
                      "secondary phase release restores USSE budget");
            }
            p.write(0x1648,0xb0,4);
            blocked([&]{guest("sceGxmShaderPatcherCreateVertexProgram",{patcher,record,0,0});});
            check(!p.read(patcher+0x8c,4)&&!p.read(record+16,4),"truncated secondary leaves the patcher unchanged");
            p.write(0x1644,0,4);p.write(0x1648,0,4);
            {
                // Fragment variant: no inputs, so 24-byte PDS + 15 + 4*32 host bytes.
                p.write(0x1614,1,4);p.write(0x1900,0x0154000f,4);p.write(patcher+0x80,0x04000020,4);
                p.write(0x1800,0x1900,4);p.write(0x1804,0,4);p.write(0x1808,0x1508,4);allocs.clear();
                // The fragment USSE block splits the heap node.
                check(guest("sceGxmShaderPatcherCreateFragmentProgram",{patcher,record,0,2})==0&&allocs==std::vector<uint32_t>{167,12},"fragment program with a no-op blend");
                const uint32_t fragment=p.read(0x1508,4);
                check(!p.read(fragment+104,4)&&!p.read(fragment+108,4)&&p.read(fragment+112,4)==1,"no-op blend info is dropped like a null one");
                p.write(0x1800,0,4);allocs.clear();
                check(guest("sceGxmShaderPatcherCreateFragmentProgram",{patcher,record,0,0})==0&&allocs.empty()&&p.read(0x1508,4)==fragment&&
                      p.read(fragment+112,4)==2,"null blend shares the no-op blend variant");
                // ADD with ONE and ZERO keeps the source, like NONE.
                p.write(0x1900,0x0001010f,4);p.write(0x1800,0x1900,4);
                check(guest("sceGxmShaderPatcherCreateFragmentProgram",{patcher,record,0,0})==0&&p.read(0x1508,4)==fragment&&
                      p.read(fragment+112,4)==3,"a source-preserving blend shares the null-blend variant");
                p.write(0x1900,0x0154010f,4);allocs.clear();
                check(guest("sceGxmShaderPatcherCreateFragmentProgram",{patcher,record,0,0})==0x805b0009&&allocs.empty()&&p.read(fragment+112,4)==3,
                      "a blend needs an F16x4 or UCHAR4 output register");
                p.write(0x1636,1,1);p.write(0x1637,4,1);  // F16x4 output register
                p.write(0x1900,0x0154019f,4);
                check(guest("sceGxmShaderPatcherCreateFragmentProgram",{patcher,record,1,0})==0x805b0003,"color masks above four bits are invalid");
                p.write(0x1900,0x0154014f,4);
                check(guest("sceGxmShaderPatcherCreateFragmentProgram",{patcher,record,1,0})==0x805b0003,"MIN needs ONE source and destination factors");
                // UCHAR4: conversion (2) + one sum-of-products + 6 -> 9 instructions -> 80 + 80 USSE bytes.
                p.write(0x1900,0x0154010f,4);allocs.clear();
                const uint32_t usse_before=p.read(patcher+0x90,4);
                check(guest("sceGxmShaderPatcherCreateFragmentProgram",{patcher,record,1,0})==0&&!allocs.empty()&&allocs.front()==171&&
                      p.read(patcher+0x90,4)-usse_before==160,"blended variant: blend copy in the host object and its USSE operation");
                const uint32_t blended=p.read(0x1508,4);
                check(blended!=fragment&&p.read(blended+104,4)==blended+128&&p.read(blended+128,4)==0x0154010f&&p.read(blended+108,4)==0,
                      "the blend info is copied after the header");
                check(guest("sceGxmShaderPatcherCreateFragmentProgram",{patcher,record,1,2})==0&&p.read(0x1508,4)!=blended&&p.read(p.read(0x1508,4)+108,4)==2,
                      "a destination-reading blend keeps one variant per MSAA mode");
                const uint32_t multisampled=p.read(0x1508,4);
                check(guest("sceGxmShaderPatcherCreateFragmentProgram",{patcher,record,1,0})==0&&p.read(0x1508,4)==blended&&p.read(blended+112,4)==2,
                      "identical blend bytes share the variant");
                // A native color program ignores the blend and the output format; its MSAA mode must match its flags.
                p.write(0x1614,0x20c1,4);allocs.clear();
                const uint32_t native_before=p.read(patcher+0x90,4);
                check(guest("sceGxmShaderPatcherCreateFragmentProgram",{patcher,record,1,1})==0x805b0003&&allocs.empty(),
                      "a program reading single-sample color rejects MSAA");
                check(guest("sceGxmShaderPatcherCreateFragmentProgram",{patcher,record,1,0})==0&&allocs.front()==167&&!p.read(p.read(0x1508,4)+104,4)&&
                      p.read(patcher+0x90,4)-native_before==128,"native color variants have no blend copy, conversion or blend operation");
                const uint32_t native=p.read(0x1508,4);
                check(guest("sceGxmShaderPatcherReleaseFragmentProgram",{patcher,native})==0,"native color variant release");
                p.write(0x1614,0x22c1,4);
                check(guest("sceGxmShaderPatcherCreateFragmentProgram",{patcher,record,1,0})==0x805b0003&&
                      guest("sceGxmShaderPatcherCreateFragmentProgram",{patcher,record,1,2})==0&&p.read(p.read(0x1508,4)+108,4)==2,
                      "4X color input needs the 4X mode, which the variant keeps");
                guest("sceGxmShaderPatcherReleaseFragmentProgram",{patcher,p.read(0x1508,4)});
                // A program without a color output ignores the blend as well, and keeps the MSAA mode.
                p.write(0x1614,0x10001,4);
                check(guest("sceGxmShaderPatcherCreateFragmentProgram",{patcher,record,1,2})==0&&!p.read(p.read(0x1508,4)+104,4)&&
                      p.read(p.read(0x1508,4)+108,4)==2,"a program that writes no color has no blend copy");
                guest("sceGxmShaderPatcherReleaseFragmentProgram",{patcher,p.read(0x1508,4)});p.write(0x1614,1,4);
                for(uint32_t object:{blended,blended,multisampled})guest("sceGxmShaderPatcherReleaseFragmentProgram",{patcher,object});
                p.write(0x1636,0,2);
                check(guest("sceGxmShaderPatcherReleaseFragmentProgram",{patcher,fragment})==0&&
                      guest("sceGxmShaderPatcherReleaseFragmentProgram",{patcher,fragment})==0&&
                      guest("sceGxmShaderPatcherReleaseFragmentProgram",{patcher,fragment})==0&&p.read(record+20,4)==0,"fragment releases unlink the variant");
                p.write(0x1614,0,4);p.write(patcher+0x80,0x20,4);
            }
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
