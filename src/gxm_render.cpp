#include <chrono>
#include <psvn/runtime.hpp>
#include "gxm_gpu.hpp"
#include "kernel_objects.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <cfenv>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <deque>
#include <exception>
#include <mutex>
#include <numeric>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#if defined(_M_X64)||defined(__x86_64__)
#include <emmintrin.h>
#endif

// SceGxm 3.74 immediate-context scenes, draws and the display queue over the software
// reference GPU. Context fields use the original offsets: +28/+48 vertex/fragment ring
// cursors, +68 fragment program, +156/+636 fragment/vertex default uniform buffers,
// +496 viewport, +532 cull/viewport flags, +548 vertex program, +640 streams, +984 scene.
namespace psvn {
namespace {
constexpr uint32_t in_scene=984,vertex_program=548,fragment_program=68,streams=640,depth_surface=0x4f4;

// A U8, S8, U16 or S16 vertex component as F32; formats 4-7 are the normalized ones.
// shortcut (inferred, not hardware-verified): a normalized signed component is value/maximum, not below -1.
uint32_t integer_attribute(uint32_t format,uint16_t raw){
    const int value=(format&3)==1?int8_t(raw):(format&3)==3?int16_t(raw):raw;
    if(!(format&4))return std::bit_cast<uint32_t>(float(value));
    static constexpr double maximum[4]{255,127,65535,32767};
    return std::bit_cast<uint32_t>(float(std::max(value/maximum[format&3],-1.0)));
}
struct Program {const Gxm::ShaderPrimary* code;uint32_t address,varyings,uniform_words;};
Program program(Machine& m,Cpu& c,uint32_t object){
    const uint32_t gxp=m.read(object,4);
    m.ptr(gxp,0x98);
    const uint32_t size=m.read(gxp+8,4);
    if(size<0x98||size>1024*1024)m.fault(c.r[15],gxp,"GXP image extent outside supported range");
    const std::span<const uint8_t> image{m.ptr(gxp,size),size};
    // The GUIDs in header words 3 and 4 name one compilation, not the program (scripts/usse.py without_identity).
    const auto same=[&](std::span<const uint8_t> gxp){
        return gxp.size()==size&&same_bytes(image.data(),gxp.data(),12)&&same_bytes(image.data()+20,gxp.data()+20,size-20);};
    // A game can bring ten thousand programs: remember which one an address held, and still compare every byte.
    const auto& shaders=m.gxm.shaders;auto& known=m.kernel_objects->gxp_programs;
    auto hint=known.find(gxp);
    if(hint==known.end()||hint->second>=shaders.size()||!same(shaders[hint->second].gxp)){
        const auto found=std::ranges::find_if(shaders,[&](const auto& s){return same(s.gxp);});
        hint=found==shaders.end()?known.end():known.insert_or_assign(gxp,size_t(found-shaders.begin())).first;
    }
    // Name the guest GXP address, and the offline stop for an image found in a module.
    if(hint==known.end()){
        for(const auto& b:m.gxm.blocked)
            if(same(b.gxp))m.fault(c.r[15],gxp,(std::string("GXP lowering stopped offline: ")+b.reason).c_str());
        m.fault(c.r[15],gxp,"unprepared GXP primary program identity");
    }
    return {&shaders[hint->second],gxp,gxp+44+m.read(gxp+44,4),m.read(gxp+100,4)};
}
// Guest bytes that may lie in several memory blocks, one after the other.
void gather(Machine& m,uint32_t from,uint8_t* to,uint32_t bytes){
    for(;bytes;){const uint32_t part=std::min(bytes,4096-(from&4095));std::memcpy(to,m.ptr(from,part),part);to+=part;from+=part;bytes-=part;}
}
// The program's secondary attributes from SA0: the default uniform buffer, or every buffer that GXP +0x18 marks resident
// (two bits per buffer, see scripts/usse.py uniform_buffer_modes) at the place of its container. `slots` is the
// context's address array of the stage's user buffers.
void uniforms(Machine& m,Cpu& c,const Program& p,uint32_t slots,uint32_t buffer,std::vector<uint32_t>& sa){
    sa.resize(p.code->secondary);
    const auto copy=[&](uint32_t from,uint32_t first,uint32_t words){gather(m,from,reinterpret_cast<uint8_t*>(sa.data()+first),words*4);};
    const uint32_t modes=p.address?m.read(p.address+0x18,4):0;
    if(!(modes&0x0fffffffu)){
        if(p.code->secondary!=p.uniform_words)m.fault(c.r[15],p.address,"GXP secondary attributes beyond the default uniform buffer are not implemented");
        if(sa.empty())return;
        if(!buffer)m.fault(c.r[15],p.address,"GXM draw has no reserved default uniform buffer");
        return copy(buffer,0,uint32_t(sa.size()));
    }
    const uint32_t count=m.read(p.address+0x90,4),table=p.address+0x94+m.read(p.address+0x94,4);
    uint32_t filled=0;
    for(uint32_t i=0;i<count;i++){
        const uint32_t index=m.read(table+8*i,2),first=m.read(table+8*i+4,2),words=m.read(table+8*i+6,2);
        if(index>14)continue;
        const uint32_t from=index==14?buffer:m.read(slots+4*index,4);
        if(first+words>sa.size()||!(modes>>2*index&1))m.fault(c.r[15],p.address,"GXP uniform buffer container disagrees with its program");
        if(!from||from%4)m.fault(c.r[15],p.address,"GXM draw without a uniform buffer that its program reads");
        if(index!=14&&!m.gxm.mapped(from,4*words,1))m.fault(c.r[15],from,"GXM uniform buffer is not GPU-readable mapped memory");
        copy(from,first,words);filled+=words;
    }
    if(filled!=sa.size())m.fault(c.r[15],p.address,"GXP secondary attributes beyond the uniform buffers are not implemented");
}

// fixed_x and fixed_y are the window position in 1/256 pixel.
// gpu_es4 3.74 0x8100cb2c: without custom locations (0x10000) or sampling hints, which SceGxm
// 0x81014c44 leaves at zero, a 2x2 target gets the word 0xeaa26e26. shortcut (inferred): the
// nibbles are x0,y0,x1,y1... in 1/16 pixel; that order gives the usual rotated grid.
constexpr std::array<std::array<int8_t,2>,4> multisample_4x{{{6,2},{14,6},{2,10},{10,14}}};
// Two doubles at a time. Each operation rounds like its scalar form, so results do not depend on it.
#if defined(_M_X64)||defined(__x86_64__)
struct Pair {
    __m128d v;
    Pair():v(_mm_setzero_pd()){}
    Pair(__m128d x):v(x){}
    Pair(double x):v(_mm_set1_pd(x)){}
    Pair(double x,double y):v(_mm_set_pd(y,x)){}
    explicit Pair(const double* p):v(_mm_loadu_pd(p)){}
    void store(double* p) const {_mm_storeu_pd(p,v);}
    void store(float* p) const {_mm_storel_pi(reinterpret_cast<__m64*>(p),_mm_cvtpd_ps(v));}
    friend Pair operator+(Pair a,Pair b){return _mm_add_pd(a.v,b.v);}
    friend Pair operator*(Pair a,Pair b){return _mm_mul_pd(a.v,b.v);}
    friend Pair operator/(Pair a,Pair b){return _mm_div_pd(a.v,b.v);}
    // Lanes 0-1 and 2-3 of four bytes.
    static std::array<Pair,2> bytes(uint32_t word){
        const auto zero=_mm_setzero_si128(),lanes=_mm_unpacklo_epi16(_mm_unpacklo_epi8(_mm_cvtsi32_si128(int(word)),zero),zero);
        return {Pair(_mm_cvtepi32_pd(lanes)),Pair(_mm_cvtepi32_pd(_mm_unpackhi_epi64(lanes,lanes)))};
    }
};
#else
struct Pair {
    double a=0,b=0;
    Pair()=default;
    Pair(double x,double y):a(x),b(y){}
    Pair(double x):a(x),b(x){}
    explicit Pair(const double* p):a(p[0]),b(p[1]){}
    void store(double* p) const {p[0]=a;p[1]=b;}
    void store(float* p) const {p[0]=float(a);p[1]=float(b);}
    friend Pair operator+(Pair x,Pair y){return {x.a+y.a,x.b+y.b};}
    friend Pair operator*(Pair x,Pair y){return {x.a*y.a,x.b*y.b};}
    friend Pair operator/(Pair x,Pair y){return {x.a/y.a,x.b/y.b};}
    static std::array<Pair,2> bytes(uint32_t word){
        return {Pair(word&255u,(word>>8)&255u),Pair((word>>16)&255u,word>>24)};
    }
};
#endif
struct Vertex {double x,y,z,inverse_w;int64_t fixed_x,fixed_y;const float* varyings;};
// A shaded vertex before projection: clip-space position and F32 outputs from o4 on.
struct Clipped {std::array<double,4> position;std::vector<float> varyings;};

// A texture unit's SceGxmTexture control words, checked once per draw. Rows stay in guest
// memory, which cannot change during a draw, and only the sampled texels are decoded.
// Word 0: bits 3-5/6-8 V/U address mode, 9 mip filter, 10-11/12-13 min/mag filter, 17-20
// mip count, 21-26 LOD bias, 27-28 gamma, 31 format bit; word 1: bits 0-11/12-23 height-1
// and width-1 (non-swizzled types), 24-28 base format, 29-31 type; word 2: data address;
// word 3: palette address >> 6, bits 28-30 swizzle, 31 normalize.
struct Texture {
    uint32_t width,height,u_mode,v_mode;bool linear;
    enum Kind {bytes,indexed,nibbles,halves,floats,ubc1,ubc2,ubc3} kind=bytes;
    uint32_t texel_bytes=4,row_bytes=0;
    std::array<uint8_t,4> order{};
    bool identity=false; // four bytes already in RGBA order
    bool red_only=false; // swizzle R: the other three results have no audited value
    bool depth24=false;  // floats: the low 24 bits of a word, normalized
    std::vector<const uint8_t*> rows{};
    // Swizzled and block-compressed levels: unit (texel or 4x4 block of texel_bytes) columns[x]+lines[y] of the level.
    const uint8_t* placed=nullptr;size_t placed_bytes=0;std::vector<uint32_t> columns{},lines{};
    std::array<std::array<uint8_t,4>,256> colors{};
    std::vector<uint8_t> copy{};
    std::vector<Texture> mips{}; // levels 1 and up
    double bias=0,least=0; // added to the level, and its minimum
    bool nearest_level=false; // reads one level instead of two
    bool mixed=false; // a magnified sample uses the filter that `linear` does not name
    bool levelled() const {return mixed||!mips.empty();} // the level of a sample decides its result
    std::vector<Texture> faces{}; // a cube map's faces after the first
    // YUV420 in two planes: this texture is the luma, and one of half the size holds Cb and Cr. Rows of R, G and B
    // from Y, Cb, Cr and one.
    std::vector<Texture> chroma{};std::array<std::array<double,4>,3> to_rgb{};
    // A draw that samples the surface it writes keeps the texels from before the draw.
    void detach(const uint8_t* surface,size_t size){
        for(auto& mip:mips)mip.detach(surface,size);
        for(auto& plane:chroma)plane.detach(surface,size);
        for(auto& face:faces)face.detach(surface,size);
        const auto from=uint64_t(surface);
        if(placed){
            if(uint64_t(placed)>=from+size||uint64_t(placed)+placed_bytes<=from)return;
            copy.assign(placed,placed+placed_bytes);placed=copy.data();
            return;
        }
        if(std::none_of(rows.begin(),rows.end(),[&](const uint8_t* row){return uint64_t(row)<from+size&&uint64_t(row)+row_bytes>from;}))return;
        std::vector<uint8_t> before(size_t(row_bytes)*height);
        for(uint32_t y=0;y<height;y++){
            auto* const to=before.data()+size_t(y)*row_bytes;
            std::memcpy(to,rows[y],row_bytes);rows[y]=to;
        }
        copy=std::move(before);
    }
    const uint8_t* at(uint32_t x,uint32_t y) const {return placed?placed+size_t(texel_bytes)*(columns[x]+lines[y]):rows[y]+size_t(texel_bytes)*x;}
    double sixteen(uint32_t x,uint32_t y) const {uint16_t word;std::memcpy(&word,at(x,y),2);return word/65535.0;} // floats of two bytes: U16
    // Lanes R and G, then B and A, of a format whose texels are not bytes: exact F16 or F32 values.
    std::array<Pair,2> texel(uint32_t x,uint32_t y) const {
        // A swizzled texel is read as the first one of its own row.
        const uint8_t* const row=at(x,y);
        if(kind==floats&&texel_bytes==2){
            const double value=sixteen(x,y);std::array<double,4> p;
            for(unsigned k=0;k<4;k++)p[k]=order[k]==4?1:order[k]==5?0:value;
            return {Pair(p.data()),Pair(p.data()+2)};
        }
        if(kind==halves){
            std::array<double,4> p;
            for(unsigned k=0;k<4;k++){
                uint16_t value=order[k]==4?0x3c00u:0;
                if(order[k]<4)std::memcpy(&value,row+2*order[k],2);
                p[k]=usse_f16(value);
            }
            return {Pair(p.data()),Pair(p.data()+2)};
        }
        // F32M: the sign's place holds the mask bit.
        uint32_t word;std::memcpy(&word,row,4);const float value=depth24?float((word&0xffffffu)/16777215.0):std::bit_cast<float>(word&0x7fffffffu);
        if(!std::isfinite(value))throw Fault("GXM infinite or NaN F32M texel is not audited");
        return {Pair(value),Pair(value)};
    }
    // The R, G, B and A bytes of any other texel, R in the lowest one.
    uint32_t word(uint32_t x,uint32_t y) const {
        uint32_t word=0;
        if(identity){std::memcpy(&word,rows[y]+4*size_t(x),4);return word;}
        if(kind>=ubc1)return block(placed+size_t(texel_bytes)*(columns[x>>2]+lines[y>>2]))[4*(y&3)+(x&3)];
        const uint8_t* const row=placed?placed+size_t(texel_bytes)*(columns[x]+lines[y]):rows[y];
        if(placed)x=0;
        if(kind!=bytes)std::memcpy(&word,colors[kind==nibbles?(row[x/2]>>(4*(x&1)))&15:row[x]].data(),4);
        else for(unsigned k=0;k<4;k++)
            word|=uint32_t(order[k]<4?row[size_t(texel_bytes)*x+order[k]]:order[k]==4?255:0)<<(8*k);
        return word;
    }
    // The words of two texels in each of two rows.
    std::array<uint32_t,4> corners(uint32_t left,uint32_t right,uint32_t top,uint32_t bottom) const {
        if(identity){
            std::array<uint32_t,4> words;const uint8_t *const upper=rows[top],*const lower=rows[bottom];
            std::memcpy(&words[0],upper+4*size_t(left),4);std::memcpy(&words[1],upper+4*size_t(right),4);
            std::memcpy(&words[2],lower+4*size_t(left),4);std::memcpy(&words[3],lower+4*size_t(right),4);
            return words;
        }
        if(kind>=ubc1&&left>>2==right>>2&&top>>2==bottom>>2){
            const uint32_t* const texels=block(placed+size_t(texel_bytes)*(columns[left>>2]+lines[top>>2]));
            return {texels[4*(top&3)+(left&3)],texels[4*(top&3)+(right&3)],texels[4*(bottom&3)+(left&3)],texels[4*(bottom&3)+(right&3)]};
        }
        return {word(left,top),word(right,top),word(left,bottom),word(right,bottom)};
    }
    // Unscaled bytes or exact values, whichever the format holds.
    std::array<Pair,2> lanes(uint32_t x,uint32_t y) const {return kind==halves||kind==floats?texel(x,y):Pair::bytes(word(x,y));}
    // Lay the level out at `data`, `pitch` units per row, or swizzled: the bits of y and x alternate from y's lowest
    // one, and the longer side's remaining bits follow. A size between powers of two uses the places of the next ones.
    // shortcut: the order and that padding are the consulted reference's.
    void place(const uint8_t* data,bool swizzled,uint32_t pitch){
        const uint32_t shift=kind>=ubc1?2:0,across=(width+(1u<<shift)-1)>>shift,down=(height+(1u<<shift)-1)>>shift;
        const bool wide=std::bit_ceil(across)>std::bit_ceil(down);
        const uint32_t shared=uint32_t(std::countr_zero(std::bit_ceil(std::min(across,down))));
        if(!swizzled){
            for(uint32_t x=0;x<across;x++)columns.push_back(x);
            for(uint32_t y=0;y<down;y++)lines.push_back(y*pitch);
        }else{
            // Subtracting the bits a coordinate occupies steps it by one through those bits alone.
            const uint32_t rest=~0u<<(2*shared),low=~rest&0x55555555u;
            columns.resize(across);lines.resize(down);
            const uint32_t column_bits=low<<1|(wide?rest:0),line_bits=low|(wide?0:rest);
            for(uint32_t x=0,at=0;x<across;x++,at=(at-column_bits)&column_bits)columns[x]=at;
            for(uint32_t y=0,at=0;y<down;y++,at=(at-line_bits)&line_bits)lines[y]=at;
        }
        placed=data;placed_bytes=size_t(texel_bytes)*(columns.back()+size_t(lines.back())+1);identity=false;
    }
    // Row-major tiles of 32x32 texels, like a tiled depth surface (transfer_depth).
    void place_tiled(const uint8_t* data){
        for(uint32_t x=0;x<width;x++)columns.push_back(x/32*1024+x%32);
        for(uint32_t y=0;y<height;y++)lines.push_back(y/32*((width+31)/32)*1024+y%32*32);
        placed=data;placed_bytes=size_t(texel_bytes)*(columns.back()+size_t(lines.back())+1);identity=false;
    }
    // The 16 texels of a UBC1-3 block, which are BC1-3. shortcut: interpolated values round to nearest; the SGX's own
    // rounding is not hardware-verified.
    void decode_block(const uint8_t* data,uint32_t* texels) const {
        const uint8_t* const color=data+(kind==ubc1?0:8);
        const std::array<uint32_t,2> ends{uint32_t(color[0]|color[1]<<8),uint32_t(color[2]|color[3]<<8)};
        const bool four=kind!=ubc1||ends[0]>ends[1];
        std::array<std::array<uint8_t,4>,4> palette{};
        for(unsigned k=0;k<3;k++){
            auto channel=[&](uint32_t end){
                const uint32_t value=k==1?end>>5&63:k?end&31:end>>11;
                return k==1?value<<2|value>>4:value<<3|value>>2;
            };
            const uint32_t a=channel(ends[0]),b=channel(ends[1]);
            palette[0][k]=uint8_t(a);palette[1][k]=uint8_t(b);
            palette[2][k]=uint8_t(four?(2*a+b+1)/3:(a+b+1)/2);palette[3][k]=uint8_t(four?(a+2*b+1)/3:0);
        }
        for(unsigned k=0;k<4;k++)palette[k][3]=four||k<3?255:0;
        std::array<uint8_t,8> alphas{data[0],data[1]};uint64_t bits=0;std::memcpy(&bits,data,8);
        const uint32_t a=data[0],b=data[1];
        if(kind==ubc3)for(uint32_t code=2;code<8;code++)
            alphas[code]=uint8_t(a>b?((8-code)*a+(code-1)*b+3)/7:code==6?0:code==7?255:((6-code)*a+(code-1)*b+2)/5);
        for(unsigned index=0;index<16;index++){
            auto rgba=palette[color[4+index/4]>>(2*(index&3))&3];
            if(kind==ubc2)rgba[3]=uint8_t((bits>>(4*index)&15)*17);
            if(kind==ubc3)rgba[3]=alphas[bits>>(16+3*index)&7];
            texels[index]=0;
            for(unsigned k=0;k<4;k++)texels[index]|=uint32_t(order[k]<4?rgba[order[k]]:255)<<(8*k);
        }
    }
    // Neighbouring fragments read the same blocks. Every thread keeps the last ones, each with the bytes it came from.
    const uint32_t* block(const uint8_t* data) const {
        struct Decoded {std::array<uint64_t,2> bytes{};uint64_t format=0;std::array<uint32_t,16> texels{};};
        static constinit thread_local std::array<Decoded,256> decoded{};
        std::array<uint64_t,2> bytes{};std::memcpy(&bytes[0],data,8);if(kind!=ubc1)std::memcpy(&bytes[1],data+8,8);
        const uint64_t format=uint64_t(kind)<<32|order[0]|order[1]<<8|order[2]<<16|uint32_t(order[3])<<24;
        const auto place=uint64_t(data)/texel_bytes;
        auto& entry=decoded[(place^place>>8)&255];
        if(entry.format!=format||entry.bytes!=bytes){decode_block(data,entry.texels.data());entry.bytes=bytes;entry.format=format;}
        return entry.texels.data();
    }
};
Texture texture(Machine& m,Cpu& c,uint32_t slot,uint32_t ctx){
    const uint32_t w0=m.read(slot,4),w1=m.read(slot+4,4),w2=m.read(slot+8,4)&(m.read(slot+4,4)>>29==6?~0u:~3u),w3=m.read(slot+12,4);
    char words[96];
    std::snprintf(words,sizeof words," (control words %08x %08x %08x %08x)",w0,w1,w2,w3);
    auto stop=[&](const char* reason){m.fault(c.r[15],slot,(std::string(reason)+words).c_str());};
    const uint32_t type=w1>>29,format=(w1&0x1f000000u)|(w0&0x80000000u)|((w3>>16)&0x7000u);
    const bool strided=type==6,cube=type==2,arbitrary=type==5,swizzled=type==0||cube||arbitrary,tiled=type==4;
    if(type!=3&&!strided&&!swizzled&&!tiled)stop("GXM texture types other than SWIZZLED, SWIZZLED_ARBITRARY, CUBE, LINEAR, LINEAR_STRIDED and TILED are not implemented");
    if(swizzled&&!arbitrary&&(w1&0x00f0fff0u||(w1&15)>12||(w1>>16&15)>12))stop("GXM swizzled texture size is invalid");
    const uint32_t least=type==6?0:(w2&3)<<2|(w3>>26&3); // sceGxmTextureSetLodMin
    if(w0&0x7801c001u||(type==6&&(w2&3||w3&0x0c000000u)))stop("GXM texture gamma or unaudited control bits are not implemented");
    const uint32_t levels=(w0>>17)&15;
    // sceGxmTextureInitLinear encodes one level as 0, no mip chain as 15.
    // LOD bias cannot change a single-level sample with a shared filter; otherwise it moves the change of filters.
    const uint32_t extra=strided||levels==15?0:levels;
    if(!strided&&w0&6)stop("GXM texture minimum LOD is not implemented");
    const uint32_t mag=(w0>>12)&3,min=strided?mag:(w0>>10)&3;
    if(min>1||mag>1)stop("GXM texture filters other than POINT and LINEAR are not implemented");
    if(min!=mag&&cube)stop("GXM cube textures with two filters are not implemented");
    const bool powers=swizzled&&!arbitrary;
    Texture t{powers?1u<<(w1>>16&15):(w1>>12&0xfff)+1,powers?1u<<(w1&15):(w1&0xfff)+1,(w0>>6)&7,(w0>>3)&7,min==1};
    // shortcut (inferred, not hardware-verified): the field counts eighths of a level from 31, its initial value.
    t.mixed=min!=mag;if(extra||t.mixed)t.bias=(int(w0>>21&63)-31)/8.0;
    t.nearest_level=!(w0&0x200);t.least=extra?std::min(least,extra):0;
    for(uint32_t mode:{t.u_mode,t.v_mode})if(mode!=0&&mode!=2)stop("GXM texture address modes other than REPEAT and CLAMP are not implemented");
    const uint32_t base=format&~0x7000u;
    const bool nibbles=base==0x94000000u,indexed=nibbles||base==0x95000000u,half_single=base==0x0b000000u,sixteen=base==0x09000000u,single=base==0||half_single||sixteen;
    const bool half=half_single||base==0x1b000000u;
    const uint32_t block=base>=0x85000000u&&base<=0x87000000u?(base>>24)-0x84:0; // UBC1, UBC2, UBC3
    if((tiled&&base==0x15000000u)||base==0x13000000u){
        // The depth surface of an earlier scene. X8U24_SD is S8D24.
        // shortcut (inferred, not hardware-verified): its first result is the normalized depth. The depth samplers of
        // PCSF00438 read that one alone and scale it to a fade between 0 and 1.
        const bool depth24=base==0x15000000u;
        if(!tiled||(base!=0x13000000u&&!depth24)||format&0x7000u||extra||!(w3>>31))stop("GXM depth textures other than tiled F32M_R and X8U24_SD without mips are not implemented");
        const uint64_t size=uint64_t((t.width+31)&~31u)*((t.height+31)&~31u)*4;
        if(w2+size>0x100000000ull)stop("GXM texture stride or address range is invalid");
        t.kind=Texture::floats;t.texel_bytes=4;t.red_only=true;t.depth24=depth24;
        t.place_tiled(m.ptr(w2,uint32_t(size)));
        return t;
    }
    if(base==0x90000000u){
        if(type!=3||extra||!(w3>>31)||(format&0x4000u)||t.width%16||t.height%2)stop("GXM YUV420P2 texture layout is not implemented");
        // Swizzle bit 1 selects one of the context's two YUV profiles. Bit 0 is YVU, which puts Cb first in memory.
        // shortcut: that order follows ABGR, whose name also starts at the last byte.
        // shortcut: both planes are filtered on their own, then converted with the exact matrix and clamped; the
        // hardware's own coefficients and rounding are not verified.
        const uint32_t profile=m.read(ctx+0x54c+(format>>11&4),4);
        const bool full=profile>=2,bt709=profile&1;
        const double kr=bt709?0.2126:0.299,kb=bt709?0.0722:0.114,kg=1-kr-kb;
        const double y=full?1:255.0/219,c0=full?1:255.0/224,black=full?0:16.0/255,middle=128.0/255;
        const double rv=2*(1-kr)*c0,bu=2*(1-kb)*c0,gu=-bu*kb/kg,gv=-rv*kr/kg;
        t.to_rgb={{{y,0,rv,-y*black-rv*middle},{y,gu,gv,-y*black-(gu+gv)*middle},{y,bu,0,-y*black-bu*middle}}};
        const uint32_t luma=t.width*t.height;
        if(uint64_t(w2)+luma+luma/2>0x100000000ull)stop("GXM texture stride or address range is invalid");
        t.texel_bytes=1;t.row_bytes=t.width;t.order={0,5,5,4};
        Texture plane{t.width/2,t.height/2,t.u_mode,t.v_mode,t.linear};
        plane.texel_bytes=2;plane.row_bytes=t.width;plane.order={uint8_t(~format>>12&1),uint8_t(format>>12&1),5,4};
        for(uint32_t row=0;row<t.height;row++)t.rows.push_back(m.ptr(w2+row*t.width,t.width));
        for(uint32_t row=0;row<t.height/2;row++)plane.rows.push_back(m.ptr(w2+luma+row*t.width,t.width));
        t.chroma.push_back(std::move(plane));
        return t;
    }
    const bool triple=base==0x98000000u; // U8U8U8: BGR or RGB, with a constant alpha
    if(!indexed&&!single&&!half&&!block&&!triple&&base!=0x0c000000u)
        stop("GXM texture formats other than P4, P8, U8, U16, F16, U8U8U8, U8U8U8U8, F16F16F16F16, UBC1-3 and YUV420P2 are not implemented");
    if(triple&&(!swizzled||format&0x6000u))stop("GXM U8U8U8 textures other than swizzled BGR and RGB are not implemented");
    if(tiled&&(extra||(base!=0x0c000000u&&base!=0x1b000000u&&!sixteen)))stop("GXM tiled textures other than U8U8U8U8, U16 and F16F16F16F16 without mips are not implemented");
    if((block&&strided)||(nibbles&&swizzled))stop("GXM strided block-compressed and swizzled P4 textures are not implemented");
    // Swizzle names list the A, B, G and R results (ABGR is the identity). U8U8U8U8 and palette entries: ABGR,
    // ARGB, RGBA, BGRA, then 1BGR, 1RGB, RGB1 and BGR1. U8: R, 000R, 111R, RRRR, 0RRR, 1RRR,
    // R000, R111 (U16 and F16 share the one-component modes). Each row gives the little-endian
    // byte (F16 formats: half) holding R, G, B and A; 4 is the constant one and 5 the
    // constant zero.
    static constexpr std::array<std::array<uint8_t,4>,8> swizzles{{
        {0,1,2,3},{2,1,0,3},{3,2,1,0},{1,2,3,0},{0,1,2,4},{2,1,0,4},{3,2,1,4},{1,2,3,4}}};
    static constexpr std::array<std::array<uint8_t,4>,8> single_swizzles{{
        {0,5,5,4},{0,5,5,5},{0,4,4,4},{0,0,0,0},{0,0,0,5},{0,0,0,4},{5,5,5,0},{4,4,4,0}}};
    if(single&&!(format&0x7000u))stop("GXM one-component texture swizzle R is not implemented");
    const auto& order=(single?single_swizzles:swizzles)[((format>>12)&7)+(triple?4:0)];
    if(!(w3>>31))stop("GXM unnormalized textures are not implemented");
    // LINEAR rows align to eight texels. LINEAR_STRIDED reuses min/mip,
    // LOD bias and minimum LOD for stride in words minus one (see linear_texture).
    const uint32_t stride_bits=((w0>>9)&7)|((w0>>14)&0x1ff8)|((w0&6)<<12);
    // P4 packs two texels per byte, the first in the low nibble.
    const uint32_t bytes=block?(block==1?8:16):half?(single?2:8):sixteen?2:indexed||single?1:triple?3:4,row_bytes=nibbles?(t.width+1)/2:t.width*bytes;
    const uint32_t aligned=(t.width+7)&~7u,stride=strided?(stride_bits+1)*4:nibbles?aligned/2:aligned*bytes;
    if((!block&&!swizzled&&stride<row_bytes)||uint64_t(w2)+uint64_t(t.height-1)*stride+row_bytes>0x100000000ull)
        stop("GXM texture stride or address range is invalid");
    if(indexed){
        const uint32_t palette=(w3&0x3ffffffu)<<6;
        for(uint32_t i=0;i<(nibbles?16u:256u);i++){
            const uint32_t v=m.read(palette+4*i,4);
            for(unsigned k=0;k<4;k++)t.colors[i][k]=order[k]==4?255:uint8_t(v>>(8*order[k]));
        }
    }
    t.kind=block?Texture::Kind(Texture::ubc1+block-1):half?Texture::halves:sixteen?Texture::floats:nibbles?Texture::nibbles:indexed?Texture::indexed:Texture::bytes;
    t.texel_bytes=bytes;t.row_bytes=row_bytes;t.order=order;
    t.identity=t.kind==Texture::bytes&&!single&&order==std::array<uint8_t,4>{0,1,2,3};
    if(tiled){
        const uint64_t size=uint64_t(bytes)*((t.width+31)&~31u)*((t.height+31)&~31u);
        if(w2+size>0x100000000ull)stop("GXM texture stride or address range is invalid");
        t.place_tiled(m.ptr(w2,uint32_t(size)));
        return t;
    }
    if(block||swizzled){
        // Levels follow each other without padding, a compressed one in whole blocks; linear rows align to eight texels.
        if(extra&&(indexed||t.width&(t.width-1)||t.height&(t.height-1)))stop("GXM mip chains of paletted or non-power-of-two textures are not implemented");
        if(extra&&std::max(t.width,t.height)>>extra==0)stop("GXM texture mip chain is longer than its size allows");
        uint64_t at=w2;
        for(uint32_t level=0;level<=extra;level++){
            Texture mip{std::max(t.width>>level,1u),std::max(t.height>>level,1u),t.u_mode,t.v_mode,t.linear};
            mip.kind=t.kind;mip.texel_bytes=bytes;mip.order=order;
            const uint32_t pitch=swizzled?0:(mip.width+7)/8*2; // blocks: only they are linear here
            // An arbitrary size is stored as the next powers of two.
            const uint32_t across=swizzled?std::bit_ceil(block?(mip.width+3)/4:mip.width):pitch,down=block?(mip.height+3)/4:mip.height;
            const uint64_t units=uint64_t(across)*(swizzled?std::bit_ceil(down):down);
            if(at+units*bytes>0x100000000ull)stop("GXM texture stride or address range is invalid");
            Texture& to=level?mip:t;
            to.place(m.ptr(uint32_t(at),uint32_t(units*bytes)),swizzled,pitch);
            if(level)t.mips.push_back(std::move(mip));
            at+=units*bytes;
        }
        if(cube){
            // Six whole swizzled squares. shortcut (inferred, not hardware-verified): they are +X, -X, +Y, -Y, +Z and
            // -Z. How a chain or a face below 2 KiB is padded is not audited.
            const uint64_t face_bytes=at-w2;
            if(extra||t.width!=t.height||face_bytes%2048)stop("GXM cube maps with mips, unequal sides or small faces are not implemented");
            if(at+5*face_bytes>0x100000000ull)stop("GXM texture stride or address range is invalid");
            t.u_mode=t.v_mode=2;
            for(unsigned face=1;face<6;face++){
                Texture next{t.width,t.height,2,2,t.linear};
                next.kind=t.kind;next.texel_bytes=bytes;next.order=order;
                next.place(m.ptr(uint32_t(at),uint32_t(face_bytes)),true,0);
                t.faces.push_back(std::move(next));at+=face_bytes;
            }
        }
        return t;
    }
    t.rows.resize(t.height);
    for(uint32_t y=0;y<t.height;y++)t.rows[y]=m.ptr(w2+y*stride,row_bytes);
    if(extra){
        // Levels follow each other without padding; each halves both sizes and aligns its own rows to eight
        // texels. Verified on InitialSetup's 256x8 chain, whose four levels are box-filtered copies.
        if(indexed||t.width&(t.width-1)||t.height&(t.height-1))stop("GXM mip chains of paletted or non-power-of-two textures are not implemented");
        if(std::max(t.width,t.height)>>extra==0)stop("GXM texture mip chain is longer than its size allows");
        uint64_t at=uint64_t(w2)+uint64_t(stride)*t.height;
        for(uint32_t level=1;level<=extra;level++){
            Texture mip{std::max(t.width>>level,1u),std::max(t.height>>level,1u),t.u_mode,t.v_mode,t.linear};
            mip.kind=t.kind;mip.texel_bytes=bytes;mip.row_bytes=mip.width*bytes;mip.order=order;mip.identity=t.identity;
            const uint32_t pitch=((mip.width+7)&~7u)*bytes;
            if(at+uint64_t(pitch)*mip.height>0x100000000ull)stop("GXM texture stride or address range is invalid");
            for(uint32_t y=0;y<mip.height;y++)mip.rows.push_back(m.ptr(uint32_t(at+y*pitch),mip.row_bytes));
            at+=uint64_t(pitch)*mip.height;t.mips.push_back(std::move(mip));
        }
    }
    return t;
}
// Normalized (u,v) with texel centres at half-integers (GL convention); bilinear weights
// and the result are evaluated in double. The hardware filter's fixed-point weight
// precision is not reproduced; the value is then rounded to the query's F16 or F32 store.
// F16 texels are exact in double and filtered the same way (shortcut: not hardware-verified).
std::array<double,4> sample_plane(const Texture& t,double u,double v,bool linear){
    if(t.red_only)throw Fault("GXM one-component texture swizzle R is implemented for gathers and one-component queries only");
    auto wrap=[](int64_t i,uint32_t size,uint32_t mode){
        if(mode==2)return uint32_t(std::clamp<int64_t>(i,0,int64_t(size)-1));
        if(i>=0&&i<int64_t(size))return uint32_t(i);
        const int64_t r=i%int64_t(size);return uint32_t(r<0?r+size:r);
    };
    // U8 is divided by 255 after filtering.
    const double scale=t.kind==Texture::halves||t.kind==Texture::floats?1.0:255.0;
    const double x=u*t.width,y=v*t.height;
    if(!(std::abs(x)<0x1p62&&std::abs(y)<0x1p62))throw Fault("GXM texture coordinate outside the supported range");
    auto floor=[](double value){const auto i=int64_t(value);return i-(double(i)>value);};
    std::array<double,4> out;
    if(!linear){
        const auto p=t.lanes(wrap(floor(x),t.width,t.u_mode),wrap(floor(y),t.height,t.v_mode));
        for(unsigned k=0;k<2;k++)(p[k]/scale).store(out.data()+2*k);
        return out;
    }
    const double fx=x-0.5,fy=y-0.5;
    const int64_t x0=floor(fx),y0=floor(fy);
    const double ax=fx-double(x0),ay=fy-double(y0);
    const uint32_t left=wrap(x0,t.width,t.u_mode),right=wrap(x0+1,t.width,t.u_mode);
    const uint32_t top=wrap(y0,t.height,t.v_mode),bottom=wrap(y0+1,t.height,t.v_mode);
    std::array<Pair,2> p00,p10,p01,p11;
    if(t.kind==Texture::halves||t.kind==Texture::floats){p00=t.texel(left,top);p10=t.texel(right,top);p01=t.texel(left,bottom);p11=t.texel(right,bottom);}
    else{
        const auto words=t.corners(left,right,top,bottom);
        p00=Pair::bytes(words[0]);p10=Pair::bytes(words[1]);p01=Pair::bytes(words[2]);p11=Pair::bytes(words[3]);
    }
    const Pair u1=ax,u0=1-ax,v1=ay,v0=1-ay;
    for(unsigned k=0;k<2;k++)
        (((p00[k]*u0+p10[k]*u1)*v0+(p01[k]*u0+p11[k]*u1)*v1)/scale).store(out.data()+2*k);
    return out;
}
std::array<double,4> sample_level(const Texture& t,double u,double v,bool linear){
    if(!t.faces.empty())throw Fault("GXM cube map read with two coordinates is not implemented");
    auto out=sample_plane(t,u,v,linear);
    if(!t.chroma.empty()){
        const double y=out[0];const auto c=sample_plane(t.chroma.front(),u,v,linear);
        for(unsigned k=0;k<3;k++)out[k]=std::clamp(t.to_rgb[k][0]*y+t.to_rgb[k][1]*c[0]+t.to_rgb[k][2]*c[1]+t.to_rgb[k][3],0.0,1.0);
    }
    return out;
}
// The longest coordinate picks the face; the other two, divided by it, address the face.
// shortcut (inferred, not hardware-verified): face orientations are the usual ones of OpenGL, a tie takes the first
// axis, and filtering stays inside the face. The edges of PCSB00503's environment map continue best in this face order.
std::array<double,4> sample_cube(const Texture& t,const std::array<double,3>& at){
    unsigned axis=0;
    for(unsigned k=1;k<3;k++)if(std::abs(at[k])>std::abs(at[axis]))axis=k;
    const double length=std::abs(at[axis]);
    if(!(length>0&&length<0x1p62))throw Fault("GXM cube map direction outside the supported range");
    const bool negative=at[axis]<0;
    const double u=axis==0?(negative?at[2]:-at[2]):axis==1?at[0]:(negative?-at[0]:at[0]),v=axis==1?(negative?-at[2]:at[2]):-at[1];
    const unsigned face=2*axis+negative;
    return sample_plane(face?t.faces[face-1]:t,(u/length+1)/2,(v/length+1)/2,t.linear);
}
std::array<double,4> sample(const Texture& t,double u,double v){return sample_level(t,u,v,t.linear);}
// Blends the two levels around the biased `lod`, clamped to the chain, or without the mip filter reads the nearest one.
// A magnified sample uses the base level and the magnification filter.
// shortcut (inferred, not hardware-verified): a level halfway between two reads the larger one, as in Vulkan.
std::array<double,4> sample(const Texture& t,double u,double v,double lod){
    lod=std::max(lod+t.bias,t.least);
    if(!(lod>0))return sample_level(t,u,v,t.linear!=t.mixed);
    if(t.mips.empty())return sample(t,u,v);
    lod=std::min(lod,double(t.mips.size()));
    if(t.nearest_level)lod=std::ceil(lod+0.5)-1;
    const auto lower=size_t(lod);const double weight=lod-double(lower);
    auto out=sample(lower?t.mips[lower-1]:t,u,v);
    if(weight>0){
        const auto next=sample(t.mips[lower],u,v);
        for(unsigned k=0;k<4;k++)out[k]=out[k]*(1-weight)+next[k]*weight;
    }
    return out;
}
// Compiled primaries take register files only. Bind decoded samplers to this
// draw on the rendering thread, restoring the previous draw even on a Fault.
// Set by usse_kill when a program discards the fragment being shaded.
static constinit thread_local bool fragment_killed=false;
struct DrawSamplers {
    std::array<std::optional<Texture>,16> units;
    // User uniform buffers that the vertex program reads from memory, for its loads through a computed address.
    struct Buffer {uint32_t address=0;std::span<const uint8_t> bytes;};
    std::array<Buffer,14> buffers;
    bool mips=false;
    // The mip-mapped dependent reads of the fragment being shaded, in program order: their coordinates at the
    // horizontal and vertical neighbours in the pixel's 2x2 quad, then at the pixel itself.
    struct Quad {unsigned pixel=0;std::array<std::array<std::array<double,2>,16>,3> at{};std::array<std::array<unsigned,16>,3> unit{};std::array<unsigned,3> reads{};};
    static inline thread_local Quad* quad=nullptr;
    static inline thread_local const DrawSamplers* active=nullptr;
    const DrawSamplers* previous=active;
    DrawSamplers(){active=this;}
    // A worker thread shades with the draw's decoded samplers.
    struct Share {
        const DrawSamplers* previous=active;
        explicit Share(const DrawSamplers& draw){active=&draw;}
        Share(const Share&)=delete;
        Share& operator=(const Share&)=delete;
        ~Share(){active=previous;}
    };
    DrawSamplers(const DrawSamplers&)=delete;
    DrawSamplers& operator=(const DrawSamplers&)=delete;
    ~DrawSamplers(){active=previous;}
};

// Host workers for one draw at a time. Each index runs once; the caller takes part and
// returns when all are done. The first Fault by index is rethrown on the caller, so a
// stop does not depend on host scheduling. Workers use the caller's rounding mode.
class RowWorkers {
    std::mutex mutex;std::condition_variable wake,done;
    std::vector<std::jthread> threads;
    const std::function<void(unsigned)>* job=nullptr;
    std::vector<std::exception_ptr> errors;
    unsigned next=0,count=0;int rounding=FE_TONEAREST;bool stopping=false;
    std::atomic<unsigned> pending=0,started=0;
    // Waking a blocked thread can take longer than a small draw, and draws come in bursts:
    // both sides watch for the next step this long before they block.
    template<class Ready> static bool watch(Ready ready){
        const auto end=std::chrono::steady_clock::now()+std::chrono::milliseconds(1);
        while(!ready()){
            if(std::chrono::steady_clock::now()>=end)return false;
#if defined(_M_X64)||defined(__x86_64__)
            for(unsigned i=0;i<16;i++)_mm_pause();
#else
            std::this_thread::yield();
#endif
        }
        return true;
    }
    void work(std::unique_lock<std::mutex>& lock){
        while(job&&next<count){
            const unsigned index=next++;const auto* current=job;
            lock.unlock();
            std::exception_ptr error;
            try{(*current)(index);}catch(...){error=std::current_exception();}
            lock.lock();
            errors[index]=error;
            if(!--pending)done.notify_all();
        }
    }
public:
    const unsigned size;
    RowWorkers():size(std::clamp(std::thread::hardware_concurrency()/2,1u,8u)){
        for(unsigned i=1;i<size;i++)threads.emplace_back([this]{
            std::unique_lock lock(mutex);
            for(;;){
                const unsigned seen=started;
                lock.unlock();const bool called=watch([&]{return started!=seen;});lock.lock();
                // A worker that comes too late for a small draw watches for the next one.
                if(!called)wake.wait(lock,[&]{return stopping||(job&&next<count);});
                if(stopping)return;
                std::fesetround(rounding);
                work(lock);
            }
        });
    }
    ~RowWorkers(){{std::lock_guard lock(mutex);stopping=true;started++;}wake.notify_all();}
    void run(unsigned jobs,const std::function<void(unsigned)>& body){
        std::unique_lock lock(mutex);
        job=&body;next=0;count=pending=jobs;errors.assign(jobs,nullptr);rounding=std::fegetround();
        started++;wake.notify_all();
        work(lock);
        lock.unlock();watch([&]{return !pending;});lock.lock();
        done.wait(lock,[&]{return !pending;});
        job=nullptr;
        for(const auto& error:errors)if(error)std::rethrow_exception(error);
    }
    static RowWorkers& instance(){static RowWorkers workers;return workers;}
};

// Runs `row` for each of the rows from `first` to `last`, on the host workers when there are many.
template<class Row> void in_row_groups(size_t first,size_t last,const Row& row){
    constexpr size_t group=32;
    if(last<=first)return;
    auto& workers=RowWorkers::instance();
    if(last-first<2*group||workers.size<2){for(size_t y=first;y<last;y++)row(y);return;}
    workers.run(unsigned((last-first+group-1)/group),[&](unsigned i){for(size_t y=first+i*group;y<std::min(last,first+(i+1)*group);y++)row(y);});
}

uint32_t depth_surface_bytes(uint32_t control,uint32_t rows){return (control&0x2000000u?2:4)*(((control>>3&255)+1)*32)*(control&0x11000u?(rows+31)&~31u:rows);}
// Checks a depth surface that a scene loads or stores, and gives its size.
uint32_t depth_surface_format(Machine& m,Cpu& c,const Gxm::Context& context,uint32_t control,uint32_t base,const Gxm::RenderTarget& target,uint32_t access){
    const uint32_t scale=context.multisampled?2:1,format=control&0x3eee000u,bytes=depth_surface_bytes(control,target.height*scale);
    if(format!=0x44000u&&format!=0xcc000u&&format!=0x1266000u&&format!=0x2444000u){
        char detail[96];std::snprintf(detail,sizeof detail,"GXM depth surface format of a force load or store is not implemented (%08x)",control);
        m.fault(c.r[15],control,detail);
    }
    if(target.width*scale>((control>>3&255)+1)*32)m.fault(c.r[15],control,"GXM depth surface stride is narrower than its render target");
    if(!m.gxm.mapped(base,bytes,access))m.fault(c.r[15],base,"GXM depth surface is not GPU-accessible mapped memory");
    return bytes;
}

// Force load (word 0 bit 1) and force store (bit 2) move the whole scene depth between the renderer and the surface
// words the context keeps. DF32 holds the float, DF32M with the mask bit in place of its sign; S8D24 holds stencil in bits 24-31 and a 24-bit unsigned depth, D16 a 16-bit one.
// shortcut (inferred, not hardware-verified): a tiled surface has row-major 32x32 tiles; a 4X target's surface is twice
// as wide and high, each pixel's samples in the order of multisample_4x; depth rounds to nearest. A stencil that
// was neither loaded nor tested is the background value (word 4), and so is the mask bit (word 4 bit 8), which
// no implemented draw updates.
void transfer_depth(Machine& m,Cpu& c,Gxm::Context& context,uint32_t ctx,uint32_t width,uint32_t height,bool load){
    const uint32_t control=m.read(ctx+depth_surface,4),base=m.read(ctx+depth_surface+4,4);
    const uint32_t bytes=depth_surface_format(m,c,context,control,base,{width,height,0,0,0},load?1:2);
    const uint32_t stride=(((control>>3)&255)+1)*32;
    const bool tiled=control&0x11000u,packed=control&0x1000000u,half=control&0x2000000u;const size_t bytes_each=half?2:4;
    const uint32_t scale=context.multisampled?2:1,columns=width*scale,rows=height*scale;
    const uint32_t format=control&0x3eee000u,mask=format==0xcc000u?(m.read(ctx+depth_surface+16,4)>>8&1)<<31:0;
    uint8_t* const surface=m.ptr(base,bytes,!load);
    auto& stencil=m.kernel_objects->gxm_stencil[ctx];
    if(stencil.empty())stencil.assign(context.depth.size(),uint8_t(m.read(ctx+depth_surface+16,4)));
    in_row_groups(0,rows,[&](size_t row){for(uint32_t y=uint32_t(row),x=0;x<columns;x++){
        const size_t at=bytes_each*(tiled?tiled_pixel(x,y,stride):size_t(y)*stride+x);
        const size_t sample=context.multisampled?4*(size_t(y/2)*width+x/2)+(y&1)*2+(x&1):size_t(y)*width+x;
        uint32_t word=0;std::memcpy(&word,surface+at,bytes_each);
        float& value=context.depth[sample];
        if(load){
            if(format==0xcc000u)word&=0x7fffffffu;
            value=packed?float((word&0xffffffu)/16777215.0):half?float(word/65535.0):std::bit_cast<float>(word);
            if(packed)stencil[sample]=uint8_t(word>>24);
        }
        else{
            word=packed?uint32_t(double(value)*16777215.0+0.5)|uint32_t(stencil[sample])<<24:half?uint32_t(double(value)*65535.0+0.5):std::bit_cast<uint32_t>(value)|mask;
            std::memcpy(surface+at,&word,bytes_each);
        }
    }});
}

// The GPU renderer's image of a texture slot (D49). `texture` describes and checks it, as for the software renderer.
GpuTexture* gpu_texture(Machine& m,Cpu& c,uint32_t slot,uint32_t ctx){
    auto& gpu=*m.kernel_objects->gpu;
    const uint32_t w0=m.read(slot,4),w1=m.read(slot+4,4),w2=m.read(slot+8,4),w3=m.read(slot+12,4);
    const uint32_t base=(w1&0x1f000000u)|(w0&0x80000000u),palette=base==0x94000000u?64:base==0x95000000u?1024:0;
    const uint32_t profile=base==0x90000000u?m.read(ctx+0x54c+(w3>>27&4),4):0;
    const auto data=gpu_range(m,w2&~3u,1),colors=palette?gpu_range(m,(w3&0x3ffffffu)<<6,palette):GpuRange{};
    const GpuRenderer::TextureKey key{uint64_t(w0)<<32|w1,uint64_t(w2)<<32|w3,uint64_t(data.host()),palette?uint64_t(colors.host()):0,profile};
    const auto describe=[&]{
        constexpr uint32_t context_words=0x1000;
        if(palette)m.ptr((w3&0x3ffffffu)<<6,palette);
        GpuPeek peek(m,ctx,context_words);
        const auto shared=std::make_shared<Texture>(texture(m,c,slot,ctx));const Texture& t=*shared;
        GpuTextureSource source;
        source.ranges=std::move(peek.ranges);if(palette)source.ranges.push_back(colors);
        source.width=t.width;source.height=t.height;source.levels=uint32_t(t.mips.size())+1;source.faces=uint32_t(t.faces.size())+1;
        source.linear=t.linear;source.mixed=t.mixed;source.repeat_u=t.u_mode==0;source.repeat_v=t.v_mode==0;source.red_only=t.red_only;source.depth24=t.depth24;source.bias=float(t.bias);source.least=float(t.least);source.nearest_level=t.nearest_level;
        const bool block=t.kind>=Texture::ubc1,word=t.kind==Texture::bytes&&t.texel_bytes==4,plain=t.mips.empty()&&t.faces.empty()&&!t.placed;
        source.tiled=(w1>>29)==4;
        const bool whole=word||(t.kind==Texture::halves&&t.texel_bytes==8)||(block&&gpu.compressed);
        if(t.kind==Texture::floats){source.format=GpuTextureSource::r32f;source.depth16=t.texel_bytes==2;if(source.depth16)source.order=t.order;if(source.tiled){source.first=t.placed;source.pitch=((t.width+31)&~31u)*t.texel_bytes;}}
        else if(t.kind==Texture::halves)source.format=GpuTextureSource::rgba16f;
        else if(block&&gpu.compressed)source.format=GpuTextureSource::Format(int(GpuTextureSource::bc1)+int(t.kind)-int(Texture::ubc1));
        if(whole&&source.tiled){source.first=t.placed;source.pitch=((t.width+31)&~31u)*t.texel_bytes;}
        if(whole){source.order=t.order;if(plain&&!block){source.first=t.rows[0];source.pitch=t.height>1?uint32_t(t.rows[1]-t.rows[0]):t.row_bytes;}}
        source.fill=[shared,whole](uint32_t face,uint32_t level,uint8_t* to){
            const Texture& t=level?shared->mips[level-1]:face?shared->faces[face-1]:*shared;
            if(whole&&!t.placed){for(uint32_t y=0;y<t.height;y++)std::memcpy(to+size_t(y)*t.row_bytes,t.rows[y],t.row_bytes);return;}
            if(whole){
                const size_t size=t.texel_bytes,across=t.columns.size();
                for(size_t y=0;y<t.lines.size();y++)for(size_t x=0;x<across;x++)std::memcpy(to+(y*across+x)*size,t.placed+size*(t.columns[x]+t.lines[y]),size);
                return;
            }
            in_row_groups(0,t.height,[&](size_t y){for(uint32_t x=0;x<t.width;x++){
                const size_t at=y*t.width+x;
                if(!t.chroma.empty()){
                    // Colors at the luma texels; the software renderer filters both planes before it converts.
                    const auto rgba=sample(t,(x+0.5)/t.width,(double(y)+0.5)/t.height);
                    for(unsigned k=0;k<4;k++)to[4*at+k]=uint8_t(std::lround(rgba[k]*255));
                }else if(t.kind==Texture::halves){
                    float lanes[4];const auto p=t.texel(x,uint32_t(y));p[0].store(lanes);p[1].store(lanes+2);
                    for(unsigned k=0;k<4;k++){const uint16_t half=uint16_t(usse_pack_f16(std::bit_cast<uint32_t>(lanes[k])));std::memcpy(to+8*at+2*k,&half,2);}
                }else if(t.kind==Texture::floats&&t.texel_bytes==2){const float value=float(t.sixteen(x,uint32_t(y)));std::memcpy(to+4*at,&value,4);
                }else if(t.kind==Texture::floats){float lanes[2];t.texel(x,uint32_t(y))[0].store(lanes);std::memcpy(to+4*at,lanes,4);}
                else{const uint32_t value=t.word(x,uint32_t(y));std::memcpy(to+4*at,&value,4);}
            }});
        };
        return source;
    };
    return gpu.texture(m,key,std::cref(describe));
}
// The scene continues on the software renderer.
void leave_gpu(Machine& m,uint32_t ctx,Gxm::Context& context){m.kernel_objects->gpu->leave(m,context,m.kernel_objects->gxm_stencil[ctx]);}

// The SceGxmColorMask in bits 0-3 (A, R, G, B) keeps the destination components it leaves out (SceGxm 0x81000d74).
uint32_t blend_u8(uint32_t info,uint32_t source,uint32_t destination){
    static const auto unit=[]{std::array<double,256> v{};for(unsigned i=0;i<256;i++)v[i]=i/255.0;return v;}();
    const double sa=unit[source>>24],da=unit[destination>>24];
    uint32_t result=0;
    for(unsigned i=0;i<4;i++){
        const bool alpha=i==3;
        if(!(info>>(alpha?0:i+1)&1)){result|=destination&(0xffu<<(8*i));continue;}
        const uint32_t func=(info>>(alpha?12:8))&15,src=(info>>(alpha?24:16))&15,dst=(info>>(alpha?28:20))&15;
        const double s=unit[(source>>(8*i))&0xff],d=unit[(destination>>(8*i))&0xff];
        auto factor=[&](uint32_t f){
            switch(f){case 0:return 0.0;case 1:return 1.0;case 2:return s;case 3:return 1.0-s;case 4:return sa;
                case 5:return 1.0-sa;case 6:return d;case 7:return 1.0-d;case 8:return da;default:return 1.0-da;}
        };
        double value;
        switch(func){
            case 0:value=s;break;
            case 1:value=s*factor(src)+d*factor(dst);break;
            case 2:value=s*factor(src)-d*factor(dst);break;
            case 3:value=d*factor(dst)-s*factor(src);break;
            case 4:value=std::min(s,d);break;
            default:value=std::max(s,d);break;
        }
        result|=uint32_t(usse_round_integer(std::clamp(value,0.0,1.0)*255.0))<<(8*i);
    }
    return result;
}

static void rasterise_draw(Machine& m,Cpu& c,uint32_t ctx,uint32_t primitive,uint32_t index_format,uint32_t indices,uint32_t count,uint32_t wrap,uint32_t stream_table);
void draw(Machine& m,Cpu& c,uint32_t ctx,uint32_t primitive,uint32_t index_format,uint32_t indices,uint32_t count,uint32_t wrap,uint32_t stream_table){
    const auto start=std::chrono::steady_clock::now();
    struct Account {Machine& m;std::chrono::steady_clock::time_point start;
        ~Account(){m.gxm.draw_host_microseconds+=uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-start).count());}} account{m,start};
    rasterise_draw(m,c,ctx,primitive,index_format,indices,count,wrap,stream_table);
}
static void rasterise_draw(Machine& m,Cpu& c,uint32_t ctx,uint32_t primitive,uint32_t index_format,uint32_t indices,uint32_t count,uint32_t wrap,uint32_t stream_table){
    auto& gxm=m.gxm;auto& context=gxm.contexts.at(ctx);
    auto stop=[&](const char* reason){m.fault(c.r[15],ctx,reason);};
    // SceGxmPrimitiveType: TRIANGLES 0, LINES 0x04000000, TRIANGLE_STRIP 0x0c000000, TRIANGLE_FAN 0x10000000.
    const bool lines=primitive==0x04000000;
    if(primitive!=0&&!lines&&primitive!=0x0c000000&&primitive!=0x10000000)stop("GXM primitive type is not implemented");
    if(index_format!=0&&index_format!=0x01000000)stop("GXM index format is invalid");
    // sceGxmSetCullMode stores SceGxmCullMode (NONE 0, CW 1, CCW 2) in bits 0-1 of +532.
    // shortcut (inferred from the Vita3K renderer, not hardware-verified): winding is
    // judged on the surface (y down) in submitted order, strips alternating as below,
    // and CW culls clockwise triangles there.
    // shortcut (inferred, not hardware-verified): the W clamp (0x8000 with the value at +528) only touches vertices nearer
    // than the near plane, which are cut off here anyway.
    const uint32_t cull_flags=m.read(ctx+532,4)&0x14003,cull=lines?0:cull_flags&3;
    if(cull_flags&0x14000||(cull_flags&3)==3){
        char detail[96];
        std::snprintf(detail,sizeof detail,"GXM disabled viewport, W buffer or cull mode (flags 0x%x) is not implemented",cull_flags);
        stop(detail);
    }
    // libgxm 3.74 0x810070dc reads the back state (+0x1d0..0x1d8) only when +0x1c4 bit 0x800 is set.
    // shortcut (inferred, not hardware-verified): the front is counterclockwise on the surface. The shadow volumes of
    // PCSF00438 count up on back and down on front faces that fail the depth test, and their nearer faces are those.
    struct Face {
        uint32_t depth_func;bool depth_write;uint32_t stencil;uint8_t ref;int bias_factor,bias_units;
        bool operator==(const Face&) const=default;
    };
    const auto read_face=[&](uint32_t at){
        const uint32_t word=m.read(at,4),stencil=m.read(at+8,4);
        // SceGxmPolygonMode in bits 15-17: TRIANGLE_FILL 0; lines are drawn with LINE, 0x8000.
        if((word&0x38000)!=(lines?0x8000u:0u))stop("GXM polygon mode is not implemented for this primitive");
        if(word&0x200000)stop("GXM draws with the fragment program disabled are not implemented");
        if(word&0x4000)stop("GXM visibility tests are not implemented");
        if(bool(word&0x100)!=((stencil>>16)!=0xe00))stop("GXM stencil state is inconsistent");
        // SceGxmDepthFunc in bits 22-24 (NEVER 0 ... ALWAYS 7); bit 20 disables depth writes.
        // Depth bias (+0x1c8, 0x8100a94c): signed five-bit factor in bits 21-25 and units in bits 16-20.
        const uint32_t bias=m.read(at+4,4);
        return Face{(word>>22)&7,!(word&0x100000),stencil,uint8_t(word),int(bias<<6)>>27,int(bias<<11)>>27};
    };
    // A line has no sides: it takes the front state.
    const uint32_t line_state=m.read(ctx+452,4),line_width=(line_state>>28)+1;
    if(lines&&line_state&0x80000)stop("GXM lines that fill their last pixel are not implemented");
    const bool two_sided=!lines&&line_state&0x800;
    const std::array<Face,2> faces{read_face(ctx+452),read_face(two_sided?ctx+464:ctx+452)};const auto& [front,back]=faces;
    // sceGxmSetFrontStencilFunc (0x8100a814) packs func<<25, fail, depth-fail and pass ops
    // <<22/<<19/<<16 and both masks into +0x1cc; any state but ALWAYS with KEEP ops sets
    // +0x1c4 bit 0x100. shortcut (inferred from the public GXM names, not hardware-verified): the masked reference
    // (+0x1c4 bits 0-7) is compared with the masked stencil, and the operations are those of OpenGL ES.
    const auto tests=[](const Face& f){return (f.stencil>>16)!=0xe00;};
    const bool stencil_active=tests(front)||tests(back);
    const bool depth_active=front.depth_func!=7||front.depth_write||back.depth_func!=7||back.depth_write;
    const uint32_t vobject=m.read(ctx+vertex_program,4),fobject=m.read(ctx+fragment_program,4);
    // Without a color surface a program matters only for the fragments it discards.
    static const Gxm::ShaderPrimary no_program{};
    // A program with flag 0x10000 writes no color. shortcut (inferred, not hardware-verified): like a native program that
    // leaves its output register alone, it keeps the stored pixel.
    const uint32_t fragment_flags=m.read(m.read(fobject,4)+20,4);
    const bool colorless=!context.color||fragment_flags&0x10000,discards=fragment_flags&8,depth_only=colorless&&!discards;
    // The tests run before the program here, so what a failed test changes cannot depend on a discard.
    if(discards)for(const auto& face:faces)if(face.stencil&255&&face.stencil&0x1f80000u)stop("GXM stencil operations of failed tests with a discarding program are not implemented");
    const auto vp=program(m,c,vobject),fp=depth_only?Program{&no_program,0,0,0}:program(m,c,fobject);
    // Kept from draw to draw for their memory; the workers of a draw see them through the references.
    static thread_local std::array<std::vector<uint32_t>,2> secondary;auto& [vsa,fsa]=secondary;
    uniforms(m,c,vp,ctx+0x22c,m.read(ctx+636,4),vsa);uniforms(m,c,fp,ctx+0x4c,m.read(ctx+156,4),fsa);
    // GXP +0x1c/+0x20 hold four texture-use bits per unit for either stage (the same words
    // SceGxm 0x81004330 tests). Vertex programs read their own units (ctx+0x2c0) by SMP.
    const uint64_t vertex_units=m.read(vp.address+0x1c,4)|uint64_t(m.read(vp.address+0x20,4))<<32;
    if(vertex_units&0x1111111111111111ull)stop("GXM vertex programs with non-dependent texture reads are not implemented");
    // Vertex outputs: position in o0-o3, then COLOR0 and COLOR1 (four F32 each), FOG (vo1 bit 9, two registers), then
    // TEXCOORD0-9 by three vo2 bits each (xy, z, w) and one clip distance per vo1 bit 0-7. The layout must reproduce
    // the program's own output count (the 3100 vertex programs of PCSB00503 write exactly these registers and mark
    // the last with the clip bit of VDP); point size stops. SceGxm 3.74 0x8100a4f8 loads
    // varyings +0x10, +0x14 and +0x18 into one vertex-output state block (+0x20c, +0x21c,
    // +0x220). Programs with a +0x18 bit still write that TEXCOORD as F32 in the F32 layout;
    // its value is kept at F16 precision (round to nearest even) for iteration.
    const uint32_t outputs=m.read(vp.varyings+19,1),vo1=m.read(vp.varyings+16,4)&0xffffffu;
    const uint32_t vo2=m.read(vp.varyings+20,4),packed=m.read(vp.varyings+24,4);
    if(outputs<4||outputs>vp.code->output)stop("GXP vertex output count is inconsistent");
    if(!(vo1&0x1000))stop("GXP vertex program without a position output is not implemented");
    if(vo1&~0x1effu)stop("GXP vertex point size or unknown outputs are not implemented");
    if(vo2>>30)stop("GXP vertex output descriptor has unknown TEXCOORD bits");
    std::array<std::pair<uint32_t,uint32_t>,13> source{};  // {offset in varyings, components}: COLOR0, COLOR1, TEXCOORD0-9, FOG
    struct Input {uint32_t offset,components,pa;bool half;uint32_t written;bool perspective;};
    struct Query {uint32_t offset,unit,pa;bool half,cube,single;Texture texture;};
    // One attribute's host bytes, for every index and instance the draw uses.
    struct Attribute {const uint8_t* data;uint32_t stride,first,reg,components,size,format;bool instanced;uint32_t used=0,fill=0;size_t bytes=0;};
    // Kept from draw to draw for their memory, like `secondary`.
    struct Lists {std::vector<Attribute> attribute_data;std::vector<unsigned> written;std::vector<uint8_t> half_output;std::vector<Input> iterated;std::vector<Query> queries;std::vector<uint32_t> copied;};
    static thread_local Lists lists;auto& [attribute_data,written,half_output,iterated,queries,copied]=lists;
    attribute_data.clear();written.clear();half_output.assign(outputs,0);iterated.clear();queries.clear();copied.clear();
    uint32_t at=4;
    if(packed>>10)stop("GXP vertex output descriptor has unknown half TEXCOORD bits");
    for(unsigned i=0;i<2;i++)if(vo1&(0x800u>>i)){source[i]={at-4,4};at+=4;}
    if(vo1&0x200){source[12]={at-4,1};at+=2;}
    for(unsigned i=0;i<10;i++){
        const uint32_t info=(vo2>>(3*i))&7;
        if(!info)continue;
        if(info!=1&&info!=3&&info!=7)stop("GXP vertex TEXCOORD component selections other than xy, xyz and xyzw are not implemented");
        source[2+i]={at-4,info==1?2u:info==3?3u:4u};
        if((packed>>i)&1)for(uint32_t k=0;k<source[2+i].second&&at+k<outputs;k++)half_output[at+k]=true;
        at+=source[2+i].second;
        written.push_back(i);
    }
    const uint32_t first_clip=at-4,clip_count=uint32_t(std::popcount(vo1&0xffu));at+=clip_count;
    if(at!=outputs)stop("GXP vertex output layout does not match its output count");
    for(unsigned i=0;i<10;i++)if((packed>>i)&1&&!((vo2>>(3*i))&7))stop("GXP half TEXCOORD bit names an output the program does not write");
    // Fragment inputs: each descriptor iterates one vertex output into consecutive PA
    // registers as F32, or as F16 pairs. Texture-query iterators, sprite coordinates,
    // position, fog and other formats stop.
    const uint32_t inputs=depth_only?0:m.read(fp.varyings+12,2);
    // The program leaves its color in two consecutive PA registers from this one.
    const uint32_t color_start=depth_only?0:m.read(fp.varyings+8,1);
    if(!colorless&&!fp.code->output&&color_start+2>fp.code->primary)stop("GXP fragment output lies beyond the program's primary registers");
    GpuDraw gpu_draw;const bool on_gpu=context.gpu!=nullptr;
    auto texcoord=[&](uint32_t n){
        if(n>9)stop("GXP fragment input names an unknown TEXCOORD");
        // The patcher's routing (fragment object +88) names the vertex program's n-th written TEXCOORD.
        const uint32_t route=m.read(fobject+88+n,1);
        if(route>=written.size())stop("GXP fragment TEXCOORD routing names a vertex output that is not written");
        gpu_draw.routes[n]=uint8_t(2+written[route]);
        return 2+written[route];
    };
    const uint64_t units=depth_only?0:m.read(fp.address+0x1c,4)|uint64_t(m.read(fp.address+0x20,4))<<32;
    DrawSamplers samplers;bool last_query=false;
    for(unsigned unit=0;unit<16;unit++)
        if((units>>(4*unit))&2){
            if(on_gpu){gpu_draw.fragment_textures[unit]=gpu_texture(m,c,ctx+160+16*unit,ctx);continue;}
            samplers.units[unit]=texture(m,c,ctx+160+16*unit,ctx);
            samplers.mips|=samplers.units[unit]->levelled();
        }
    for(uint32_t i=0,pa=0;i<inputs;i++){
        // Descriptor: attribute word, sampler resource, register sizes (bits 4-5 iterator,
        // 6-7 texture query) and the query's component format.
        const uint32_t entry=fp.varyings+16+m.read(fp.varyings+16,4)+16*i;
        const uint32_t attribute=m.read(entry,4),resource=m.read(entry+4,4),size=m.read(entry+8,4),component=m.read(entry+12,4);
        if(attribute&~0x7ed0ff1fu||size&~0xf0u)stop("GXP fragment input descriptor has unaudited bits");
        const uint32_t id=attribute&0x4000f000u,query=attribute&0x40fu;
        if(id!=0xf000){
            // A PA iterator: one vertex output, F32 or F16 pairs.
            // The attribute word is laid out like an SGX PDS DOUTI word: bits 0-3 name the texture
            // issue and bits 12-15 the iterator (USE) issue; SceGxm passes it through. Bits 25-27
            // are zero in descriptors without an iterator, and 26-27 are set on every iterator.
            // shortcut: bit 25 is taken as the iterator's perspective correction, so a clear bit
            // iterates in screen space; this reading is structural, not hardware-verified.
            if((attribute&0x0c000000u)!=0x0c000000u)stop("GXP fragment iterator descriptor has unaudited bits");
            const bool perspective=attribute&0x02000000u;
            const uint32_t type=attribute&0x30100000u,components=((attribute>>22)&3)+1;
            unsigned slot;
            if(id==0xa000||id==0xb000)slot=id==0xa000?0:1;
            else if(id<=0x9000)slot=texcoord(id>>12);
            else if(id==0xc000)slot=12; // the fog iterator of an SGX DOUTI word; it follows COLOR1
            else{stop("GXP fragment position or sprite-coordinate inputs are not implemented");return;}
            const bool color=slot<2,half=type==0x20000000u;
            if(!half&&type!=(color?0x100000u:0u))stop("GXP fragment input formats other than F32 and F16 are not implemented");
            const uint32_t registers=((size>>4)&3)+1;
            if(registers!=(half?(components+1)/2:components))stop("GXP fragment input register count does not match its format");
            // An iterator may name more components than the vertex program writes (Paf
            // reads TEXCOORD0.xyzw after writing xyz). Their iterated value is unaudited, so
            // those lanes carry a NaN of the iterator's format: every conversion or operation on it stops.
            if(!source[slot].second){
                char detail[160];
                std::snprintf(detail,sizeof detail,"GXP fragment input reads a vertex output the vertex program does not write"
                              " (output %u: %u written, %u read; vertex GUID %08x, fragment GUID %08x)",
                              slot,source[slot].second,components,m.read(vp.address+12,4),m.read(fp.address+12,4));
                stop(detail);
            }
            if(pa+registers>fp.code->primary)stop("GXP fragment inputs exceed the program's primary registers");
            iterated.push_back({source[slot].first,components,pa,half,std::min(components,source[slot].second),perspective});pa+=registers;
        }else if(attribute&0x3ec00000u||size&0x30)stop("GXP fragment descriptor without an iterator has iterator state");
        if(query!=0xf){
            // A non-dependent texture query: the iterator samples texture unit `resource` at
            // TEXCOORDn.xy and stores four F16 or F32 components. Bit 6 of the format stores the first F32 alone (the
            // depth samplers of PCSF00438, whose descriptors then add up to the program's primary registers).
            // Bits 8-9 select the coordinates: 1 is xy, and 3 is the xyz of a cube map (in the 12,820 queries of
            // PCSB00503's programs, exactly those of its cube samplers). Bit 11 marks the last query:
            // each of the 43 programs with queries in the 3.74 modules sets it on that one alone.
            const bool cube=(attribute&0x310u)==0x300u;
            if(!cube&&(attribute&0x310u)!=0x100u)stop("GXP projected or centroid texture queries are not implemented");
            if(last_query)stop("GXP texture query follows the one marked last");
            last_query=attribute&0x800u;
            if(query&0x400)stop("GXP point-coordinate texture queries are not implemented");
            if(resource>15||!((units>>(4*resource))&1))stop("GXP texture query names a unit without a non-dependent read");
            if(component!=0x20&&component!=0x30&&component!=0x70)stop("GXP texture query component formats other than F16x4, F32x4 and F32 are not implemented");
            const bool half=component==0x20,single=component==0x70;
            const uint32_t registers=((size>>6)&3)+1,slot=texcoord(query);
            if(registers!=(half?2u:single?1u:4u))stop("GXP texture query register count does not match its format");
            if(source[slot].second<(cube?3u:2u))stop("GXP texture query coordinates need two components, or three for a cube map");
            if(pa+registers>fp.code->primary)stop("GXP fragment inputs exceed the program's primary registers");
            const uint32_t control=ctx+160+16*resource;
            if(on_gpu)gpu_draw.fragment_textures[resource]=gpu_texture(m,c,control,ctx);
            queries.push_back({source[slot].first,resource,pa,half,cube,single,on_gpu?Texture{}:texture(m,c,control,ctx)});pa+=registers;
            if(single)queries.back().texture.red_only=false; // its one result is the audited one
            if(cube!=(m.read(control+4,4)>>29==2))stop("GXP texture query coordinates do not fit the texture type");
        }else if(attribute&0xb10u||resource||component||size&0xc0)stop("GXP fragment descriptor without a texture query has query state");
    }
    if(!queries.empty()&&!last_query)stop("GXP texture queries lack the last-query mark");
    // Output register format (+100): UCHAR4 (1) converts the program's F16x4 output for an
    // A8B8G8R8 surface; an F16F16F16F16 surface stores it unchanged, declared (0) or HALF4 (5).
    const uint32_t format=m.read(fobject+100,4),pixel_bytes=context.pixel_bytes;
    // A native color program (output registers 1) reads the stored pixel from O0 and replaces it there.
    const bool native=fp.code->output;
    if(colorless){
        if(native)stop("GXM native color programs that discard without a color surface are not implemented");
    }else if(native){
        if(pixel_bytes!=4)stop("GXM native color programs on F16 color surfaces are not implemented");
        if(context.multisampled)stop("GXM native color programs in multisampled scenes are not implemented");
    }else if(m.read(fp.varyings+10,1)!=1||m.read(fp.varyings+11,1)!=4||(pixel_bytes==4?format!=1:format!=0&&format!=5))
        stop("GXM fragment output conversions other than F16x4 to UCHAR4 or HALF4 are not implemented");
    // Blend info copied by the patcher (+104). With UCHAR4 output, SceGxm emits one
    // sum-of-products operation; it is evaluated here per SceGxmBlendInfo.
    const uint32_t blend_copy=colorless?0:m.read(fobject+104,4),blend=blend_copy?m.read(blend_copy,4):0;
    if(blend_copy&&pixel_bytes!=4)stop("GXM blending into F16 color surfaces is not implemented");
    // The program leaves these result lanes undefined (see usse.py primary_program): the
    // hardware result is leftover temporary data, so any stored value is a possible one.
    // shortcut (inferred, not hardware-verified): an undefined alpha alone, unblended,
    // keeps the surface's alpha; undefined color lanes or blending stop.
    const uint32_t undefined=colorless?0:fp.code->undefined_lanes;
    if(undefined&&(undefined!=8||blend_copy)){
        char detail[128];
        std::snprintf(detail,sizeof detail,"GXM fragment program leaves result lanes 0x%x undefined (blend info 0x%08x)",
                      undefined,blend_copy?blend:0u);
        stop(detail);
    }
    const bool keep_alpha=undefined==8;
    for(unsigned shift:{16u,20u,24u,28u})if(blend_copy&&((blend>>shift)&15)>9)stop("GXM saturating blend factors are not implemented");
    // Attributes: components land in PA[regIndex...] as F32. The fetch leaves narrower components packed and
    // the patcher's VPCK (SceGxm 3.74 0x8101fe50 F16, 0x8101ffb8 integers, 0x81020090 with the scale bit of the
    // normalized formats) unpacks component k into register k. Its VMOVs from 0x8101fefc then fill the registers
    // the program reads beyond componentCount with those lanes of (0, 0, 0, 1), in register pairs.
    const uint32_t attributes=m.read(vobject+88,4),attribute_count=m.read(vobject+92,4),stream_info=m.read(vobject+96,4);
    const uint32_t bitmap=vp.varyings;
    auto used=[&](uint32_t reg){return (m.read(bitmap+4*(reg>>5),4)>>(reg&31))&1;};
    for(uint32_t i=0;i<attribute_count;i++){
        const uint32_t a=attributes+8*i,components=m.read(a+5,1),reg=m.read(a+6,2);
        if(m.read(a+4,1)>9||!components||components>4){
            char detail[144];
            std::snprintf(detail,sizeof detail,"GXM untyped vertex attribute is not implemented (format %u, %u components, register %u; GUID %08x)",
                          m.read(a+4,1),components,reg,m.read(vp.address+12,4));
            stop(detail);
        }
        if(reg&1)for(uint32_t k=components;k<4;k++)if(used(reg+k))stop("GXM vertex attribute component fill from an odd register is not implemented");
    }
    const bool wide=index_format!=0;
    // SceGxm 3.74 0x8101f738 emits the same draw command for both calls; sceGxmDrawInstanced fills its
    // 22-bit wrap count, after which the index list starts over for the next instance.
    // shortcut (inferred from the Vita3K renderer, not hardware-verified): strips and fans restart too.
    wrap&=0x3fffffu;
    const uint32_t per_instance=wrap?std::min(wrap,count):count;
    if((primitive==0||lines)&&per_instance!=count&&per_instance%(lines?2:3))stop("GXM primitives that span two instances are not implemented");
    if(!gxm.mapped(indices,per_instance*(wide?4:2),1))stop("GXM index buffer is not GPU-readable mapped memory");
    const double x_offset=std::bit_cast<float>(m.read(ctx+496,4)),x_scale=std::bit_cast<float>(m.read(ctx+500,4));
    const double y_offset=std::bit_cast<float>(m.read(ctx+504,4)),y_scale=std::bit_cast<float>(m.read(ctx+508,4));
    const double z_offset=std::bit_cast<float>(m.read(ctx+512,4)),z_scale=std::bit_cast<float>(m.read(ctx+516,4));
    // A stop inside compiled shader code names the stage, guest GXP address and GUID.
    // Row workers hand it to the calling thread, the only one that may report a fault.
    struct ShaderStop : Fault {uint32_t address;ShaderStop(const std::string& why,uint32_t at):Fault(why),address(at){}};
    bool parallel=false;
    auto execute=[&](const Program& p,const char* stage,std::span<uint32_t> primary,std::span<const uint32_t> secondary,std::span<uint32_t> output){
        try{p.code->execute(primary,secondary,output);}
        catch(const Fault& error){
            char detail[96];
            std::snprintf(detail,sizeof detail,"GXP %s program at 0x%08x (GUID %08x) stopped: ",stage,p.address,m.read(p.address+12,4));
            const auto why=detail+std::string(error.what());
            if(parallel)throw ShaderStop(why,p.address);
            m.fault(c.r[15],p.address,why.c_str());
        }
    };
    // Region clip (+0x1e8/+0x1ec, inclusive 32-pixel tiles): OUTSIDE keeps the tiles inside.
    const auto& target=gxm.render_targets.at(context.target);
    const auto width=std::min(context.width,target.width);
    const auto height=std::min(context.height,target.height);
    const uint32_t region=m.read(ctx+0x1e8,4),region_y=m.read(ctx+0x1ec,4);
    int clip_x0=int(context.left),clip_y0=int(context.top),clip_x1=int(width)-1,clip_y1=int(height)-1;
    if((region&0xc0000000u)==0x80000000u){
        clip_x0=std::max(clip_x0,int((region>>16)&0xff)*32);clip_x1=std::min(clip_x1,int(region&0xff)*32+31);
        clip_y0=std::max(clip_y0,int((region_y>>16)&0xff)*32);clip_y1=std::min(clip_y1,int(region_y&0xff)*32+31);
    }else if(region&0xc0000000u)stop("GXM region clip modes other than none and outside are not implemented");
    // A clipped vertex may need two values of an output, one per interpolation, so each screen-space iterator reads
    // its own copy, kept after the outputs; `copied` holds the output of each copy.
    const uint32_t plain_varyings=outputs-4;
    for(auto& input:iterated)if(!input.perspective&&input.written){
        for(uint32_t k=0;k<input.written;k++){
            copied.push_back(input.offset+k);half_output.push_back(half_output[4+input.offset+k]);
        }
        input.offset=plain_varyings+uint32_t(copied.size())-input.written;
    }
    const uint32_t varying_count=plain_varyings+uint32_t(copied.size());
    auto shade_vertex=[&](const auto& element,std::vector<uint32_t>& pa,std::vector<uint32_t>& out,float* varyings){
        std::fill(pa.begin(),pa.end(),0u);std::fill(out.begin(),out.end(),0u);
        for(const auto& a:attribute_data){
            const uint8_t* const from=a.data+size_t((a.instanced?element.instance:element.index)-a.first)*a.stride;
            if(a.size==4)for(uint32_t k=0;k<a.components;k++)std::memcpy(&pa[a.reg+k],from+4*k,4);
            else for(uint32_t k=0;k<a.components;k++){
                uint16_t value=from[a.size*k];
                if(a.size==2)std::memcpy(&value,from+2*k,2);
                pa[a.reg+k]=!(a.used>>k&1)?0:a.format==8?usse_unpack_f16(value):integer_attribute(a.format,value);
            }
            for(uint32_t k=a.components;k<4;k++)if(a.fill>>k&1)pa[a.reg+k]=k==3?0x3f800000u:0;
        }
        execute(vp,"vertex",pa,vsa,out);
        for(uint32_t k=4;k<outputs;k++)varyings[k-4]=std::bit_cast<float>(half_output[k]?usse_unpack_f16(usse_pack_f16(out[k])):out[k]);
        for(size_t k=0;k<copied.size();k++)varyings[plain_varyings+k]=varyings[copied[k]];
        return std::array<double,4>{std::bit_cast<float>(out[0]),std::bit_cast<float>(out[1]),std::bit_cast<float>(out[2]),std::bit_cast<float>(out[3])};
    };
    // shortcut (inferred, not hardware-verified): x and y beyond the clip volume
    // rasterise directly in screen space, bounded by the surface and region clip.
    // Screen-space edges and perspective-correct weights of the unclipped triangle
    // give each covered pixel the same values as clipping against those planes.
    // A triangle that reaches past +/-2^20 pixels is cut at 2^19, far outside any surface: the SGX guard band extent is
    // unknown, and the covered pixels and their values do not depend on it.
    constexpr double guard_limit=0x1p20,guard_cut=0x1p19;
    auto window=[&](const std::array<double,4>& v){return std::pair{x_offset*v[3]+x_scale*v[0],y_offset*v[3]+y_scale*v[1]};};
    auto beyond_guard=[&](const std::array<double,4>& v){
        const auto [x,y]=window(v);const double limit=guard_limit*v[3];
        return v[3]>0&&!(std::fabs(x)<=limit&&std::fabs(y)<=limit);
    };
    auto place=[&](const std::array<double,4>& position,const float* varyings){
        const auto [x,y,z,w]=position;
        Vertex v{};
        v.inverse_w=1.0/w;
        v.x=x_offset+x_scale*x*v.inverse_w;
        v.y=y_offset+y_scale*y*v.inverse_w;
        v.z=z_offset+z_scale*z*v.inverse_w;
        v.varyings=varyings;
        // shortcut: 8 subpixel bits; SGX rasterization rules are not hardware-verified.
        if(std::fabs(v.x)<=guard_limit+1&&std::fabs(v.y)<=guard_limit+1){v.fixed_x=std::llround(v.x*256.0);v.fixed_y=std::llround(v.y*256.0);}
        return v;
    };
    auto project=[&](const Clipped& clipped){
        const auto [x,y,z,w]=clipped.position;
        if(!(w>0)){
            char detail[160];
            std::snprintf(detail,sizeof detail,"GXM primitive vertex with w <= 0 after clipping (clip position %g %g %g %g)",x,y,z,w);
            stop(detail);
        }
        Vertex v=place(clipped.position,clipped.varyings.data());
        if(!(std::fabs(v.x)<=guard_limit+1&&std::fabs(v.y)<=guard_limit+1))stop("GXM window position is not finite");
        if(depth_active){
            // shortcut (inferred, not hardware-verified): a viewport that maps the near plane below window depth 0, such
            // as offset 0 and scale 1, neither cuts nor stops there: each fragment's depth is clamped to 0.
            // Clipping can leave a depth a few double steps above 1.
            if(!(std::isfinite(v.z)&&v.z<=1+1e-12)){
                char detail[128];
                std::snprintf(detail,sizeof detail,"GXM window depth above 1 is not implemented (%g; offset %g, scale %g)",v.z,z_offset,z_scale);
                stop(detail);
            }
            v.z=std::min(v.z,1.0);
        }
        return v;
    };
    // shortcut (inferred, not hardware-verified): the part of a triangle with a negative interpolated clip distance is
    // removed like the part beyond the near or far plane.
    auto inside=[&](const std::array<double,4>& position,const float* varyings){
        for(uint32_t k=0;k<clip_count;k++)if(!(varyings[first_clip+k]>=0))return false;
        return position[3]>0&&std::fabs(position[2])<=position[3];
    };
    // Vertex programs only read memory, so a repeated index shades once per draw.
    // The arrays keep their memory from draw to draw; the workers of this draw see them through the reference.
    struct Element {uint32_t index,instance;};
    struct Arrays {
        std::vector<Element> unique;std::vector<uint32_t> elements,seen;
        std::vector<std::array<double,4>> positions;std::vector<float> varying_values;
        std::vector<Vertex> vertices; // the shaded ones, then those made by clipping
        std::vector<uint8_t> whole;   // vertices that no plane cuts off
        std::vector<std::array<uint32_t,3>> triangles;
    };
    static thread_local Arrays arrays;
    auto& [unique,elements,seen,positions,varying_values,vertices,whole,triangles]=arrays;
    triangles.clear();
    elements.resize(count);
    {
        DrawSamplers vertex_samplers;
        for(unsigned unit=0;unit<16;unit++)
            if((vertex_units>>(4*unit))&2){
                if(on_gpu){gpu_draw.vertex_textures[unit]=gpu_texture(m,c,ctx+0x2c0+16*unit,ctx);continue;}
                vertex_samplers.units[unit]=texture(m,c,ctx+0x2c0+16*unit,ctx);
            }
        // The buffers that the program reads from memory (2 of their two bits at GXP +0x18). A category 4 parameter names
        // one and its size.
        const uint32_t buffer_modes=m.read(vp.address+0x18,4)&0x0fffffffu;
        static thread_local std::array<std::vector<uint8_t>,14> buffer_copies;
        if(buffer_modes&0x0aaaaaaau){
            const uint32_t table=vp.address+0x28+m.read(vp.address+0x28,4),parameters=m.read(vp.address+0x24,4);
            for(uint32_t i=0;i<parameters;i++){
                const uint32_t index=m.read(table+16*i+12,4),bytes=m.read(table+16*i+8,4);
                if((m.read(table+16*i+4,4)&15)!=4||index>13||(buffer_modes>>2*index&3)!=2)continue;
                const uint32_t address=m.read(ctx+0x22c+4*index,4);
                if(!address||!bytes||address%4)stop("GXM draw without the uniform buffer its vertex program reads");
                if(!gxm.mapped(address,bytes,1))stop("GXM vertex uniform buffer is not GPU-readable mapped memory");
                auto& copy=buffer_copies[index];copy.resize(bytes);gather(m,address,copy.data(),bytes);vertex_samplers.buffers[index]={address,copy};
            }
            for(unsigned i=0;i<14;i++)if((buffer_modes>>2*i&3)==2&&vertex_samplers.buffers[i].bytes.empty())stop("GXP uniform buffer without a size");
        }
        const uint8_t* const index_data=count?m.ptr(indices,per_instance*(wide?4:2)):nullptr;
        auto index_at=[&](uint32_t i){uint32_t index=0;std::memcpy(&index,index_data+size_t(i)*(wide?4:2),wide?4:2);return index;};
        uint32_t lowest=~0u,highest=0;
        const auto range=[&]<class T>(T){
            T low=T(~T(0)),high=0;
            for(uint32_t i=0;i<per_instance;i++){T index;std::memcpy(&index,index_data+size_t(i)*sizeof(T),sizeof(T));low=std::min(low,index);high=std::max(high,index);}
            if(count){lowest=low;highest=high;}
        };
        if(wide)range(uint32_t{});else range(uint16_t{});
        unique.clear();
        const uint32_t instances=count?(count-1)/per_instance:0; // the last one's number
        for(uint32_t i=0;i<attribute_count&&count;i++){
            const uint32_t at=attributes+8*i,stream=m.read(at,2);
            const uint32_t format=m.read(at+4,1); // SceGxmAttributeFormat: U8 S8 U16 S16 U8N S8N U16N S16N F16 F32
            Attribute a{nullptr,m.read(stream_info+4*stream,2),0,m.read(at+6,2),m.read(at+5,1),format==9?4u:format==8||format&2?2u:1u,format,
                (m.read(stream_info+4*stream+2,2)&2)!=0}; // SceGxmIndexSource INSTANCE_* 2 and 3
            // Every index of the first instance is used; only the last one may be incomplete.
            a.first=a.instanced?0:lowest;const uint32_t last=a.instanced?instances:highest;
            const uint64_t address=uint64_t(m.read(stream_table+4*stream,4))+uint64_t(a.first)*a.stride+m.read(at+2,2);
            const uint64_t bytes=uint64_t(last-a.first)*a.stride+a.size*a.components;
            if(address+bytes>0x100000000ull||!gxm.mapped(uint32_t(address),uint32_t(bytes),1))stop("GXM vertex stream is not GPU-readable mapped memory");
            for(uint32_t k=a.components;k<4;k++)a.fill|=uint32_t(used(a.reg+k))<<k;
            if(a.reg+std::max<uint32_t>(a.components,uint32_t(std::bit_width(a.fill)))>vp.code->primary)stop("GXM vertex attribute exceeds the program's primary registers");
            for(uint32_t k=0;k<a.components;k++)a.used|=uint32_t(used(a.reg+k))<<k;
            a.data=m.ptr(uint32_t(address),uint32_t(bytes));a.bytes=size_t(bytes);attribute_data.push_back(a);
        }
        if(on_gpu&&count){
            gpu_draw.vertex=vp.code;gpu_draw.colorless=colorless;if(!depth_only)gpu_draw.fragment=fp.code;
            gpu_draw.vertex_uniforms=vsa;gpu_draw.fragment_uniforms=fsa;for(unsigned i=0;i<14;i++)gpu_draw.vertex_buffers[i]=vertex_samplers.buffers[i].bytes;
            gpu_draw.attributes.reserve(attribute_data.size());
            for(const auto& a:attribute_data)gpu_draw.attributes.push_back({a.data,a.bytes,a.stride,a.reg,a.components,a.size,a.format,a.instanced,a.used||a.fill});
            gpu_draw.primitive=primitive;gpu_draw.line_width=line_width;gpu_draw.indices=index_data;gpu_draw.wide=wide;gpu_draw.count=count;gpu_draw.per_instance=per_instance;gpu_draw.lowest=lowest;gpu_draw.highest=highest;
            gpu_draw.cull=cull;gpu_draw.depth=depth_active;gpu_draw.depth_write=front.depth_write;gpu_draw.depth_func=front.depth_func;
            gpu_draw.stencil=stencil_active;gpu_draw.stencil_words={front.stencil,back.stencil};gpu_draw.stencil_refs={front.ref,back.ref};
            gpu_draw.bias_factor=front.bias_factor;gpu_draw.bias_units=front.bias_units;
            gpu_draw.mixed_depth=front.depth_func!=back.depth_func||front.depth_write!=back.depth_write||front.bias_factor!=back.bias_factor||front.bias_units!=back.bias_units;
            gpu_draw.viewport={x_offset,x_scale,y_offset,y_scale,z_offset,z_scale};
            gpu_draw.blended=blend_copy;gpu_draw.blend=blend;gpu_draw.keep_alpha=keep_alpha;
            gpu_draw.clip_x0=clip_x0;gpu_draw.clip_y0=clip_y0;gpu_draw.clip_x1=clip_x1;gpu_draw.clip_y1=clip_y1;
            auto& gpu=*m.kernel_objects->gpu;std::string reason;
            if(gpu.draw(m,context,gpu_draw,reason)){gxm.vertices+=highest-lowest+1;m.memory_barrier();gxm.draws++;return;}
            gpu.declined++;if(gpu.first_declined.empty())gpu.first_declined=reason;
        }
        if(on_gpu){
            // Start over without the GPU: nothing of this draw has happened yet.
            leave_gpu(m,ctx,context);
            rasterise_draw(m,c,ctx,primitive,index_format,indices,count,wrap,stream_table);return;
        }
        // The position each index of an instance has in `unique`: a table, or a map for scattered indices.
        constexpr uint32_t unseen=~0u;
        const bool table=highest-uint64_t(lowest)<16*uint64_t(per_instance)+1024;
        std::unordered_map<uint32_t,uint32_t> scattered;
        for(uint32_t base=0;base<count;base+=per_instance){
            const uint32_t instance=base/per_instance;
            if(table)seen.assign(size_t(highest-lowest)+1,unseen);else scattered.clear();
            for(uint32_t i=0;i<std::min(per_instance,count-base);i++){
                const uint32_t index=index_at(i);
                uint32_t& at=table?seen[index-lowest]:scattered.try_emplace(index,unseen).first->second;
                if(at==unseen){at=uint32_t(unique.size());unique.push_back({index,instance});}
                elements[base+i]=at;
            }
        }
        // Vertices are independent, so host workers may shade them in any order.
        positions.resize(unique.size());vertices.resize(unique.size());whole.resize(unique.size());
        varying_values.resize(unique.size()*varying_count);
        auto shade_range=[&](size_t first,size_t last){
            std::vector<uint32_t> pa(vp.code->primary),out(vp.code->output);
            for(size_t i=first;i<last;i++){
                float* const varyings=varying_values.data()+i*varying_count;
                positions[i]=shade_vertex(unique[i],pa,out,varyings);
                whole[i]=inside(positions[i],varyings)&&!beyond_guard(positions[i]);
                if(!whole[i])continue;
                vertices[i]=place(positions[i],varyings);
                // The slow path explains what is wrong with any other vertex.
                whole[i]=std::fabs(vertices[i].x)<=guard_limit+1&&std::fabs(vertices[i].y)<=guard_limit+1&&
                    (!depth_active||(std::isfinite(vertices[i].z)&&vertices[i].z<=1));
            }
        };
        constexpr size_t chunk=64;
        if(unique.size()<2*chunk||RowWorkers::instance().size<2)shade_range(0,unique.size());
        else{
            parallel=true;
            try{RowWorkers::instance().run(unsigned((unique.size()+chunk-1)/chunk),[&](unsigned i){
                DrawSamplers::Share share(vertex_samplers);shade_range(i*chunk,std::min((i+1)*chunk,unique.size()));});}
            catch(const ShaderStop& error){m.fault(c.r[15],error.address,error.what());}
            parallel=false;
        }
        gxm.vertices+=unique.size();
    }
    // Triangles keep their submitted winding and index the projected vertices.
    // shortcut (inferred, not hardware-verified): a triangle crossing the near
    // (z = -w) or far (z = w) plane is clipped in clip space (Sutherland-Hodgman) and
    // fanned from its first remaining vertex. With the default viewport these planes
    // are window depth 0 and 1. New vertices interpolate position and outputs linearly
    // in clip space, which keeps perspective-correct iteration exact; new F16 outputs
    // round to F16 again. Outputs iterated in screen space take the weight of the new vertex's
    // window position instead, so the kept part looks like the whole triangle's.
    auto add_triangle=[&](uint32_t i0,uint32_t i1,uint32_t i2){
        const Vertex &a=vertices[i0],&b=vertices[i1],&d=vertices[i2];
        const int64_t area=(b.fixed_x-a.fixed_x)*(d.fixed_y-a.fixed_y)-(b.fixed_y-a.fixed_y)*(d.fixed_x-a.fixed_x);
        // A positive area is clockwise on the surface.
        if(!area||(cull==1&&area>0)||(cull==2&&area<0))return;
        const auto [x0,x1]=std::minmax({a.fixed_x,b.fixed_x,d.fixed_x});const auto [y0,y1]=std::minmax({a.fixed_y,b.fixed_y,d.fixed_y});
        if(x1>>8<clip_x0||x0>>8>clip_x1||y1>>8<clip_y0||y0>>8>clip_y1)return;
        triangles.push_back({i0,i1,i2});
    };
    // shortcut (inferred from the lines of OpenGL ES, not hardware-verified): a line covers its width across its longer
    // axis and nothing beyond its ends, so its last pixel belongs to the next one.
    auto add_line=[&](uint32_t i0,uint32_t i1){
        const Vertex ends[2]{vertices[i0],vertices[i1]};
        const bool flat=std::fabs(ends[1].x-ends[0].x)>=std::fabs(ends[1].y-ends[0].y);
        const uint32_t first=uint32_t(vertices.size());
        for(const auto& end:ends)for(const int side:{-1,1}){
            Vertex v=end;(flat?v.y:v.x)+=side*0.5*line_width;(flat?v.fixed_y:v.fixed_x)+=side*128*int64_t(line_width);
            vertices.push_back(v);
        }
        add_triangle(first,first+1,first+2);add_triangle(first+2,first+1,first+3);
    };
    std::deque<Clipped> clipped; // what clipping made, at stable addresses
    auto add_vertex=[&](Clipped& v){clipped.push_back(std::move(v));vertices.push_back(project(clipped.back()));return uint32_t(vertices.size()-1);};
    // A triangle, or a line of its first two corners.
    auto emit=[&](uint32_t i0,uint32_t i1,uint32_t i2){
        i0=elements[i0];i1=elements[i1];i2=elements[i2];
        if(whole[i0]&&whole[i1]&&whole[i2]){if(lines)add_line(i0,i1);else add_triangle(i0,i1,i2);return;}
        std::vector<Clipped> polygon;const uint32_t corners[]{i0,i1,i2};
        for(const uint32_t i:std::span(corners,lines?2:3)){
            const float* const from=varying_values.data()+size_t(i)*varying_count;
            polygon.push_back({positions[i],{from,from+varying_count}});
        }
        const uint32_t guard=2+clip_count;
        for(uint32_t plane=0;plane<guard+4;plane++){
            if(plane==guard&&std::none_of(polygon.begin(),polygon.end(),[&](const Clipped& v){return beyond_guard(v.position);}))break;
            // Signed distance inside the plane: w + z (near), w - z (far), the program's clip distance or the guard band.
            const double side=plane?1.0:-1.0;
            auto distance=[&](const Clipped& v){
                if(plane<2)return v.position[3]-side*v.position[2];
                if(plane<guard)return double(v.varyings[first_clip+plane-2]);
                const auto [x,y]=window(v.position);const double at=plane-guard<2?x:y;
                return guard_cut*v.position[3]+((plane-guard)&1?at:-at);
            };
            for(const auto& v:polygon)if(!std::isfinite(distance(v)))stop("GXM clip distance is not finite");
            std::vector<Clipped> next;
            for(size_t i=0;i<polygon.size();i++){
                const auto& p=polygon[i];const auto& q=polygon[(i+1)%polygon.size()];
                const double dp=distance(p),dq=distance(q);
                if(dp>=0)next.push_back(p);
                if((dp>=0)==(dq>=0)||(lines&&i))continue; // a line has one edge
                const double t=dp/(dp-dq);
                auto mix=[&](double from,double to){return from==to?from:from+t*(to-from);};
                Clipped r;
                for(unsigned k=0;k<4;k++)r.position[k]=mix(p.position[k],q.position[k]);
                const double flat=t*q.position[3]/r.position[3];
                // The new vertex lies on the plane: its depth is exactly -w or w.
                if(plane<2)r.position[2]=side<0?-r.position[3]:r.position[3];
                for(size_t k=0;k<p.varyings.size();k++){
                    const float from=p.varyings[k],to=q.varyings[k];
                    float value=std::bit_cast<uint32_t>(from)==std::bit_cast<uint32_t>(to)?from:
                        k>=plain_varyings?float(from+flat*(double(to)-from)):float(mix(from,to));
                    if(!std::isfinite(value)&&std::isfinite(from)&&std::isfinite(to))stop("GXM clipped screen-space output is not finite");
                    if(half_output[4+k])value=std::bit_cast<float>(usse_unpack_f16(usse_pack_f16(std::bit_cast<uint32_t>(value))));
                    r.varyings.push_back(value);
                }
                next.push_back(std::move(r));
            }
            polygon=std::move(next);
            if(polygon.size()<(lines?2u:3u))return;
        }
        const uint32_t first=add_vertex(polygon[0]);
        uint32_t previous=add_vertex(polygon[1]);
        if(lines){add_line(first,previous);return;}
        for(size_t i=2;i<polygon.size();i++){
            const uint32_t next=add_vertex(polygon[i]);
            add_triangle(first,previous,next);previous=next;
        }
    };
    // A fan shares its first vertex; odd strip triangles swap their first two vertices,
    // so every triangle keeps the winding the cull mode judges.
    for(uint32_t base=0;base<count;base+=per_instance){
        const uint32_t size=std::min(per_instance,count-base);
        if(primitive==0)for(uint32_t i=0;i+2<size;i+=3)emit(base+i,base+i+1,base+i+2);
        else if(lines)for(uint32_t i=0;i+1<size;i+=2)emit(base+i,base+i+1,base+i+1);
        else if(primitive==0x10000000)for(uint32_t i=0;i+2<size;i++)emit(base,base+i+1,base+i+2);
        else for(uint32_t i=0;i+2<size;i++)i%2?emit(base+i+1,base+i,base+i+2):emit(base+i,base+i+1,base+i+2);
    }
    // A tiled surface is drawn as linear rows, which EndScene puts back.
    const size_t surface_bytes=pixel_bytes*surface_pixels(context.width,context.height,context.stride,context.tiled),stride=context.tiled?context.width:context.stride;
    uint8_t* surface=colorless?nullptr:m.ptr(context.color,uint32_t(surface_bytes),true);
    if(surface&&context.tiled){
        if(context.rows.empty()){
            context.rows.resize(size_t(pixel_bytes)*context.width*context.height);
            surface_rows<false>(surface,context.rows.data(),context.width,0,context.height,context.stride,pixel_bytes,true);
        }
        surface=context.rows.data();
    }
    for(auto& unit:samplers.units)if(unit)unit->detach(surface,surface_bytes);
    for(auto& query:queries)query.texture.detach(surface,surface_bytes);
    // F16 lanes R, G, B and A land in the half each swizzle names (ABGR is the identity).
    static constexpr std::array<std::array<uint8_t,4>,4> half_positions{{{0,1,2,3},{2,1,0,3},{3,2,1,0},{1,2,3,0}}};
    const auto& half_order=half_positions[context.swizzle];
    auto store=[&](uint8_t* at,uint64_t pixel){
        if(colorless)return;
        // Fixed sizes: a variable one is a library call for every pixel.
        if(!keep_alpha){if(pixel_bytes==4)std::memcpy(at,&pixel,4);else std::memcpy(at,&pixel,8);return;}
        const auto* bytes=reinterpret_cast<const uint8_t*>(&pixel);
        // A8B8G8R8 keeps byte 3; F16 keeps the half its swizzle assigns to alpha.
        if(pixel_bytes==4)std::memcpy(at,bytes,3);
        else for(unsigned k=0;k<4;k++)if(k!=half_order[3])std::memcpy(at+2*k,bytes+2*k,2);
    };
    // A 4X scene keeps four colors per pixel until EndScene resolves them. They start from
    // the surface, like the background object that loads a tile.
    const bool multisampled=context.multisampled;
    if(multisampled&&!colorless&&context.samples.empty()){
        context.samples.resize(size_t(context.width)*context.height*4);
        for(size_t y=0;y<context.height;y++)for(size_t x=0;x<context.width;x++){
            uint32_t pixel;std::memcpy(&pixel,surface+4*(y*stride+x),4);
            std::fill_n(context.samples.begin()+ptrdiff_t(4*(y*context.width+x)),4,pixel);
        }
    }
    // shortcut (inferred, not hardware-verified): window depth is interpolated linearly
    // in screen space at each pixel center and compared as F32 against one F32 sample.
    float* depth_buffer=nullptr;
    if(depth_active){
        if(!context.depth_ready){context.depth.assign(size_t(target.width)*target.height*(multisampled?4:1),context.background_depth);context.depth_ready=true;}
        depth_buffer=context.depth.data();
    }
    uint8_t* stencil_buffer=nullptr;
    if(stencil_active){
        auto& stencil=m.kernel_objects->gxm_stencil[ctx];
        if(stencil.empty())stencil.assign(size_t(target.width)*target.height*(multisampled?4:1),uint8_t(m.read(ctx+depth_surface+16,4)));
        stencil_buffer=stencil.data();
    }
    static thread_local float pending_depth;
    // SceGxmStencilOp: KEEP 0, ZERO, REPLACE, INCR, DECR (both saturate), INVERT, INCR_WRAP, DECR_WRAP 7.
    auto stencil_update=[&](const Face& face,size_t index,unsigned op){
        const uint8_t old=stencil_buffer[index];uint8_t value=old;
        switch(op&7){
            case 0:return;case 1:value=0;break;case 2:value=face.ref;break;
            case 3:value=uint8_t(old+(old<255));break;case 4:value=uint8_t(old-(old>0));break;
            case 5:value=uint8_t(~old);break;case 6:value=uint8_t(old+1);break;case 7:value=uint8_t(old-1);break;
        }
        const uint8_t written=uint8_t(face.stencil);stencil_buffer[index]=uint8_t((old&~written)|(value&written));
    };
    auto keep_depth=[&](const Face& face,size_t index){
        if(!discards)return;
        if(depth_buffer&&face.depth_write)depth_buffer[index]=pending_depth;
        if(stencil_buffer)stencil_update(face,index,face.stencil>>16);
    };
    auto stencil_test=[&](const Face& face,size_t index){
        const uint8_t mask=uint8_t(face.stencil>>8),left=face.ref&mask,right=stencil_buffer[index]&mask;const unsigned stencil_func=face.stencil>>25&7;
        const bool pass=(left<right?stencil_func&1:left==right?stencil_func&2:stencil_func&4)!=0;
        if(!pass)stencil_update(face,index,face.stencil>>22);
        return pass;
    };
    auto depth_test=[&](const Face& face,size_t index,float z){
        if(stencil_buffer&&!stencil_test(face,index))return false;
        if(!depth_buffer){if(stencil_buffer&&!discards)stencil_update(face,index,face.stencil>>16);return true;}
        float& stored=depth_buffer[index];
        bool pass;
        switch(face.depth_func){
            case 0:pass=false;break;case 1:pass=z<stored;break;case 2:pass=z==stored;break;case 3:pass=z<=stored;break;
            case 4:pass=z>stored;break;case 5:pass=z!=stored;break;case 6:pass=z>=stored;break;default:pass=true;break;
        }
        // A program that discards writes depth only for the fragments it keeps.
        if(pass&&face.depth_write)(discards?pending_depth:stored)=z;
        if(stencil_buffer&&!(pass&&discards))stencil_update(face,index,face.stencil>>(pass?16:19));
        return pass;
    };
    // For constant finite F32 inputs, positive perspective weights cannot
    // cancel. The double interpolation rounds back to that same F32 before
    // optional F16 packing. Compare bits to distinguish signed zeros.
    auto constant_inputs=[&]{
        if(!queries.empty())return false;
        if(iterated.empty())return true;
        if(std::fegetround()!=FE_TONEAREST)return false;
        if(triangles.empty())return true;
        const float* const front=vertices[triangles.front()[0]].varyings;
        for(const auto& corners:triangles)for(const uint32_t corner:corners){
            const auto& v=vertices[corner];
            if(!(v.inverse_w>0&&std::isfinite(v.inverse_w)))return false;
            for(const auto& input:iterated)for(uint32_t k=0;k<input.written;k++){
                const auto n=input.offset+k;
                const float value=v.varyings[n];
                if(!std::isfinite(value)||std::bit_cast<uint32_t>(value)!=std::bit_cast<uint32_t>(front[n]))
                    return false;
            }
        }
        return true;
    };
    // Samplers are immutable for this draw. Keep shading lazy for
    // clipped draws and blend the packed result per destination.
    const bool constant_color=!native&&!discards&&constant_inputs();
    // Plain spans of one color are already cheap; every other area is worth splitting.
    const bool plain_spans=constant_color&&!blend_copy&&!depth_buffer&&!stencil_buffer&&!multisampled;
    // Every iterated lane, perspective-correct ones first, each group padded to an even count.
    struct Slot {uint32_t varying,pa,shift;bool half,used;};
    std::vector<Slot> slots;size_t perspective_slots=0;
    for(const bool perspective:{true,false}){
        for(const auto& input:iterated)if(input.perspective==perspective)for(uint32_t k=0;k<std::min(input.components,input.written);k++)
            slots.push_back({input.offset+k,input.half?input.pa+k/2:input.pa+k,input.half?16*(k&1):0,input.half,true});
        if(slots.size()&1)slots.push_back({0,0,0,false,false});
        if(perspective)perspective_slots=slots.size();
    }
    // Registers before iteration: the lanes the vertex program leaves unwritten hold NaNs.
    std::vector<uint32_t> blank(fp.code->primary);
    for(const auto& input:iterated)for(uint32_t k=input.written;k<input.components;k++){
        if(input.half)blank[input.pa+k/2]|=0x7e00u<<(16*(k&1));
        else blank[input.pa+k]=0x7fc00000u;
    }
    // A triangle's terms of a texture query: each coordinate at the corners, over w, and the change of coordinates 0, 1
    // and of 1/w per pixel in x and y.
    struct QueryTerms {std::array<std::array<double,3>,3> corner{};std::array<std::array<double,2>,3> delta{};};
    // One horizontal band of the surface. Bands never share a pixel, and each draws
    // every triangle in submitted order, so the result does not depend on their number.
    // Bands run on different cores, so what a fragment writes never shares a cache line with
    // another band: the structure is aligned and its small arrays reserve room behind them.
    struct alignas(128) Band {
        int y0,y1;std::vector<uint32_t> fpa{},triangles{};std::vector<double> planes{};std::vector<float> values{};std::vector<QueryTerms> query_terms{};
        uint64_t fragments=0;std::optional<uint64_t> uniform_color{};
        // Neighbouring samples often blend the same two colors.
        uint32_t source=0,destination=0,blended=0;bool blend_known=false;
        uint32_t blend(uint32_t info,uint32_t from,uint32_t to){
            if(!blend_known||from!=source||to!=destination){blended=blend_u8(info,from,to);source=from;destination=to;blend_known=true;}
            return blended;
        }
        Band(int first,int last,size_t registers,size_t slot_count):y0(first),y1(last){
            constexpr size_t line=128;
            fpa.reserve(registers+line/sizeof(uint32_t));fpa.resize(registers);
            planes.reserve(3*slot_count+line/sizeof(double));values.reserve(slot_count+line/sizeof(float));
        }
    };
    auto rasterize=[&](Band& band,const Vertex& a,const Vertex& b,const Vertex& d){
        auto& fpa=band.fpa;auto& uniform_color=band.uniform_color;
        uint32_t stored=0,color_register=0;
        const int64_t ax=a.fixed_x,ay=a.fixed_y,bx=b.fixed_x,by=b.fixed_y,dx=d.fixed_x,dy=d.fixed_y;
        const int y0=int(std::max<int64_t>(band.y0,std::min({ay,by,dy})>>8)),y1=int(std::min<int64_t>(band.y1,std::max({ay,by,dy})>>8));
        if(y0>y1)return;
        int64_t area=(bx-ax)*(dy-ay)-(by-ay)*(dx-ax);
        // A positive area is clockwise on the surface.
        if(!area||(cull==1&&area>0)||(cull==2&&area<0))return;
        const bool flip=area<0;const Face& face=faces[!flip];
        auto edge=[&](int64_t x0,int64_t y0,int64_t x1,int64_t y1,int64_t px,int64_t py){
            int64_t e=(x1-x0)*(py-y0)-(y1-y0)*(px-x0);
            return flip?-e:e;
        };
        // shortcut: a top-left fill rule; SGX rasterization rules are not hardware-verified.
        auto top_left=[&](int64_t x0,int64_t y0,int64_t x1,int64_t y1){
            if(flip){std::swap(x0,x1);std::swap(y0,y1);}
            return (y0==y1&&x1<x0)||(y1<y0);
        };
        const bool t0=top_left(bx,by,dx,dy),t1=top_left(dx,dy,ax,ay),t2=top_left(ax,ay,bx,by);
        const int x0=int(std::max<int64_t>(clip_x0,std::min({ax,bx,dx})>>8)),x1=int(std::min<int64_t>(clip_x1,std::max({ax,bx,dx})>>8));
        const double total=double(flip?-area:area);
        // Each edge function changes by a constant per pixel in x (d) and y (s).
        const int64_t step=flip?256:-256;
        const int64_t d0=(dy-by)*step,d1=(ay-dy)*step,d2=(by-ay)*step;
        const int64_t s0=(bx-dx)*step,s1=(dx-ax)*step,s2=(ax-bx)*step;
        // shortcut (inferred, not hardware-verified): the bias is the usual polygon offset, factor times the larger
        // depth slope per pixel plus units of a 24-bit depth step, clamped to [0, 1].
        double az=a.z,bz=b.z,dz=d.z;
        if(face.bias_factor||face.bias_units){
            const double slope=std::max(std::abs(d0*az+d1*bz+d2*dz),std::abs(s0*az+s1*bz+s2*dz))/total;
            const double offset=face.bias_factor*slope+face.bias_units*0x1p-24;az+=offset;bz+=offset;dz+=offset;
        }
        // The three corners' terms of each slot, two slots at a time.
        const size_t slot_count=slots.size();
        auto& planes=band.planes;auto& values=band.values;bool prepared=false;
        auto& query_terms=band.query_terms;
        auto prepare=[&]{
            prepared=true;planes.resize(3*slot_count);values.resize(slot_count);query_terms.resize(queries.size());
            for(size_t i=0;i<queries.size();i++){
                auto& terms=query_terms[i];
                const double change[2][3]{{double(d0),double(d1),double(d2)},{double(s0),double(s1),double(s2)}};
                for(unsigned k=0;k<(queries[i].cube?3u:2u);k++){
                    const uint32_t n=queries[i].offset+k;
                    terms.corner[k]={a.varyings[n]*a.inverse_w,b.varyings[n]*b.inverse_w,d.varyings[n]*d.inverse_w};
                    if(!queries[i].cube)for(unsigned axis=0;axis<2;axis++)
                        terms.delta[k][axis]=(change[axis][0]*terms.corner[k][0]+change[axis][1]*terms.corner[k][1]+change[axis][2]*terms.corner[k][2])/total;
                }
                if(!queries[i].cube)for(unsigned axis=0;axis<2;axis++)
                    terms.delta[2][axis]=(change[axis][0]*a.inverse_w+change[axis][1]*b.inverse_w+change[axis][2]*d.inverse_w)/total;
            }
            const Vertex* const corners[3]{&a,&b,&d};
            for(size_t s=0;s<slot_count;s++)for(size_t k=0;k<3;k++)
                planes[3*(s&~size_t(1))+2*k+(s&1)]=!slots[s].used?0.0:s<perspective_slots?corners[k]->varyings[slots[s].varying]*corners[k]->inverse_w:double(corners[k]->varyings[slots[s].varying]);
        };
        auto run=[&](int64_t w0,int64_t w1,int64_t w2){
            if(!prepared)prepare();
            const double l0=w0/total,l1=w1/total,l2=w2/total;
            const double q=l0*a.inverse_w+l1*b.inverse_w+l2*d.inverse_w;
            std::copy(blank.begin(),blank.end(),fpa.begin());
            // shortcut: perspective-correct interpolation in double, rounded once to F32 (and
            // then to F16 for an F16 iterator); SGX iterator precision is not hardware-verified.
            {
                const Pair p0=l0,p1=l1,p2=l2,pq=q;
                for(size_t s=0;s<slot_count;s+=2){
                    const double* const at=planes.data()+3*s;
                    const Pair sum=p0*Pair(at)+p1*Pair(at+2)+p2*Pair(at+4);
                    (s<perspective_slots?sum/pq:sum).store(values.data()+s);
                }
            }
            for(size_t s=0;s<slot_count;s++){
                const auto& slot=slots[s];if(!slot.used)continue;
                const uint32_t value=std::bit_cast<uint32_t>(values[s]);
                if(slot.half)fpa[slot.pa]|=uint32_t(usse_pack_f16(value))<<slot.shift;
                else fpa[slot.pa]=value;
            }
            for(const auto& query:queries){
                // shortcut (inferred, not hardware-verified): the level is log2 of the longer screen-space
                // derivative of the texel position, taken exactly at the pixel. The hardware's per-quad
                // difference and fixed-point LOD precision are not reproduced.
                const auto& terms=query_terms[size_t(&query-queries.data())];
                std::array<double,3> at{};
                for(unsigned k=0;k<(query.cube?3u:2u);k++)at[k]=(l0*terms.corner[k][0]+l1*terms.corner[k][1]+l2*terms.corner[k][2])/q;
                auto lod=[&]{
                    if(!query.texture.levelled())return 0.0;
                    auto length=[&](unsigned axis){
                        auto derivative=[&](unsigned k){return (terms.delta[k][axis]-at[k]*terms.delta[2][axis])/q;};
                        return std::hypot(derivative(0)*query.texture.width,derivative(1)*query.texture.height);
                    };
                    return std::log2(std::max(length(0),length(1)));
                };
                const auto texel=query.cube?sample_cube(query.texture,{float(at[0]),float(at[1]),float(at[2])}):
                    sample(query.texture,float(at[0]),float(at[1]),lod());
                for(unsigned k=0;k<(query.single?1u:4u);k++){
                    const uint32_t value=std::bit_cast<uint32_t>(float(texel[k]));
                    if(query.half)fpa[query.pa+k/2]|=uint32_t(usse_pack_f16(value))<<(16*(k&1));
                    else fpa[query.pa+k]=value;
                }
            }
            color_register=stored;fragment_killed=false;
            execute(fp,"fragment",fpa,fsa,native?std::span<uint32_t>(&color_register,1):std::span<uint32_t>());
        };
        auto shade=[&](int x,int y,int64_t w0,int64_t w1,int64_t w2){
            if(depth_only)return uint64_t(0);
            if(samplers.mips){
                // The implicit level of a dependent read comes from coordinate differences inside the 2x2
                // quad, so the program also runs at both neighbours, covered or not.
                DrawSamplers::Quad quad;
                struct Scope {explicit Scope(DrawSamplers::Quad& q){DrawSamplers::quad=&q;}~Scope(){DrawSamplers::quad=nullptr;usse_neighbour_done=false;}} scope(quad);
                const int h=x&1?-1:1,v=y&1?-1:1;
                run(w0+h*d0,w1+h*d1,w2+h*d2);quad.pixel=1;usse_neighbour_done=false;
                run(w0+v*s0,w1+v*s1,w2+v*s2);quad.pixel=2;usse_neighbour_done=false;
                run(w0,w1,w2);
            }else run(w0,w1,w2);
            if(native)return uint64_t(color_register);
            if(colorless)return uint64_t(0);
            // An undefined alpha is never converted: its half may hold any bits.
            const uint32_t* const rgba=fpa.data()+color_start;
            if(pixel_bytes==4)return uint64_t(usse_pack_u8n_f16(rgba[0],keep_alpha?rgba[1]&0xffffu:rgba[1]));
            uint64_t pixel=0;
            for(unsigned k=0;k<4;k++)pixel|=uint64_t((rgba[k/2]>>(16*(k&1)))&0xffffu)<<(16*half_order[k]);
            return pixel;
        };
        // A covered row is one interval: each fixed-point edge changes by a constant per
        // pixel. Intersect the three integer intervals with the clipped row, retaining
        // the same top-left ties and the first covered sample for lazy shading.
        if(x0>x1)return;
        const int64_t px=int64_t(x0)*256+128;
        for(int y=y0;y<=y1;y++){
            const int64_t py=int64_t(y)*256+128;
            const int64_t w0=edge(bx,by,dx,dy,px,py),w1=edge(dx,dy,ax,ay,px,py),w2=edge(ax,ay,bx,by,px,py);
            int64_t first=x0,last=x1;
            auto covered=[&](int64_t w0,int64_t w1,int64_t w2){
            first=x0;last=x1;
            auto intersect=[&](int64_t w,int64_t delta,bool inclusive){
                const int64_t minimum=inclusive?0:1;
                if(w<minimum){
                    if(delta<=0)return false;
                    first=std::max(first,x0+1+(minimum-1-w)/delta);
                }else if(delta<0)last=std::min(last,x0+(w-minimum)/-delta);
                return first<=last;
            };
            return intersect(w0,d0,t0)&&intersect(w1,d1,t1)&&intersect(w2,d2,t2);
            };
            if(multisampled){
                // The program runs once per covered pixel, at its center; coverage, depth, blending
                // and storage are per sample. shortcut (inferred, not hardware-verified): the center
                // is used even when the triangle does not cover it.
                std::array<std::array<int64_t,2>,4> spans;
                std::array<std::array<int64_t,3>,4> at_sample;
                int64_t left=int64_t(x1)+1,right=int64_t(x0)-1;
                for(unsigned s=0;s<4;s++){
                    const int64_t ox=multisample_4x[s][0]*16-128,oy=multisample_4x[s][1]*16-128;
                    at_sample[s]={w0+(ox*d0+oy*s0)/256,w1+(ox*d1+oy*s1)/256,w2+(ox*d2+oy*s2)/256};
                    if(covered(at_sample[s][0],at_sample[s][1],at_sample[s][2]))spans[s]={first,last};
                    else spans[s]={1,0};
                    if(spans[s][0]<=spans[s][1]){left=std::min(left,first);right=std::max(right,last);}
                }
                for(int64_t x=left;x<=right;x++){
                    const int64_t offset=x-x0;
                    const size_t pixel=4*(size_t(y)*context.width+size_t(x)),depth_pixel=4*(size_t(y)*target.width+size_t(x));
                    std::optional<uint64_t> color;
                    std::array<float,4> depths{};
                    if(depth_buffer)for(unsigned s=0;s<4;s+=2){
                        auto pair=[&](unsigned k,int64_t delta){return Pair(double(at_sample[s][k]+offset*delta),double(at_sample[s+1][k]+offset*delta));};
                        ((pair(0,d0)*az+pair(1,d1)*bz+pair(2,d2)*dz)/total).store(depths.data()+s);
                    }
                    for(unsigned s=0;s<4;s++){
                        if(x<spans[s][0]||x>spans[s][1])continue;
                        if(!depth_test(face,depth_pixel+s,std::clamp(depths[s],0.f,1.f)))continue;
                        if(!color){
                            if(!constant_color)color=shade(int(x),y,w0+offset*d0,w1+offset*d1,w2+offset*d2);
                            else{
                                if(!uniform_color)uniform_color=shade(int(x),y,w0+offset*d0,w1+offset*d1,w2+offset*d2);
                                color=uniform_color;
                            }
                            band.fragments++;
                        }
                        if(discards&&fragment_killed)break;
                        keep_depth(face,depth_pixel+s);
                        if(colorless)continue;
                        uint32_t& stored=context.samples[pixel+s];
                        store(reinterpret_cast<uint8_t*>(&stored),blend_copy?band.blend(blend,uint32_t(*color),stored):*color);
                    }
                }
                continue;
            }
            if(!covered(w0,w1,w2))continue;
            uint8_t* at=surface+pixel_bytes*(size_t(y)*stride+size_t(first));
            if(plain_spans){
                const auto offset=first-x0;
                if(!uniform_color)uniform_color=shade(int(first),y,w0+offset*d0,w1+offset*d1,w2+offset*d2);
                const uint64_t rgba=*uniform_color;
                for(int64_t x=first;x<=last;x++,at+=pixel_bytes)store(at,rgba);
                band.fragments+=uint64_t(last-first+1);
                continue;
            }
            for(int64_t x=first;x<=last;x++,at+=pixel_bytes){
                const int64_t offset=x-x0,e0=w0+offset*d0,e1=w1+offset*d1,e2=w2+offset*d2;
                const float z=depth_buffer?std::clamp(float((e0*az+e1*bz+e2*dz)/total),0.f,1.f):0.f;
                if(!depth_test(face,size_t(y)*target.width+size_t(x),z))continue;
                uint64_t rgba;
                if(constant_color){
                    if(!uniform_color)uniform_color=shade(int(x),y,e0,e1,e2);
                    rgba=*uniform_color;
                }else{
                    if(native)std::memcpy(&stored,at,4);
                    rgba=shade(int(x),y,e0,e1,e2);
                    if(discards&&fragment_killed){band.fragments++;continue;}
                    keep_depth(face,size_t(y)*target.width+size_t(x));
                }
                if(blend_copy){
                    uint32_t destination;std::memcpy(&destination,at,4);
                    rgba=band.blend(blend,uint32_t(rgba),destination);
                }
                store(at,rgba);
                band.fragments++;
            }
        }
    };
    auto draw_band=[&](Band& band){
        for(const uint32_t t:band.triangles)rasterize(band,vertices[triangles[t][0]],vertices[triangles[t][1]],vertices[triangles[t][2]]);
    };
    double top=clip_y1+1.0,bottom=clip_y0,area=0;
    for(const auto& [i,j,k]:triangles){
        const auto [x0,x1]=std::minmax({vertices[i].x,vertices[j].x,vertices[k].x});
        const auto [y0,y1]=std::minmax({vertices[i].y,vertices[j].y,vertices[k].y});
        const double w=std::min(x1,clip_x1+1.0)-std::max(x0,double(clip_x0)),h=std::min(y1,clip_y1+1.0)-std::max(y0,double(clip_y0));
        if(w>0&&h>0){area+=w*h/2;top=std::min(top,y0);bottom=std::max(bottom,y1);}
    }
    const int first=std::max(clip_y0,int(std::floor(top))-1),last=std::min(clip_y1,int(std::ceil(bottom))+1);
    auto* const workers=!plain_spans&&area>=512&&last-first>=4?&RowWorkers::instance():nullptr;
    if(!workers||workers->size<2){
        Band band(clip_y0,clip_y1,fp.code->primary,slots.size());
        band.triangles.resize(triangles.size());std::iota(band.triangles.begin(),band.triangles.end(),0u);
        // A stop inside a draw keeps the fragments drawn before it.
        struct Count {uint64_t& total;const Band& band;~Count(){total+=band.fragments;}} count_fragments{gxm.fragments,band};
        draw_band(band);
    }else{
        // More bands than workers balance rows of uneven cost.
        const int rows=last-first+1,count_bands=std::min(rows,int(workers->size)*4);
        std::vector<Band> bands;bands.reserve(size_t(count_bands));
        for(int i=0;i<count_bands;i++)
            bands.emplace_back(first+rows*i/count_bands,first+rows*(i+1)/count_bands-1,fp.code->primary,slots.size());
        // Each band visits, in submitted order, only the triangles whose rows reach it.
        for(uint32_t t=0;t<triangles.size();t++){
            const auto [low,high]=std::minmax({vertices[triangles[t][0]].fixed_y,vertices[triangles[t][1]].fixed_y,vertices[triangles[t][2]].fixed_y});
            const int64_t y0=std::max<int64_t>(first,low>>8),y1=std::min<int64_t>(last,high>>8);
            if(y0>y1)continue;
            for(auto i=size_t((y0-first)*count_bands/rows);i<bands.size()&&bands[i].y0<=y1;i++)bands[i].triangles.push_back(t);
        }
        parallel=true;
        try{workers->run(unsigned(count_bands),[&](unsigned i){DrawSamplers::Share share(samplers);draw_band(bands[i]);});}
        catch(const ShaderStop& error){m.fault(c.r[15],error.address,error.what());}
        for(const auto& band:bands)gxm.fragments+=band.fragments;
    }
    m.memory_barrier();gxm.draws++;
}

// The guest display thread: deliver the oldest entry to the callback, then retire it.
void display_step(Machine& m,Cpu& c){
    auto& gxm=m.gxm;auto& thread=m.threads.at(m.current);
    if(gxm.display_busy){
        gxm.display_busy=false;gxm.display_queue.pop_front();gxm.displayed++;
        for(int waiter:gxm.display_waiters)if(m.threads.contains(waiter))m.threads.at(waiter).state=Thread::ready;
        gxm.display_waiters.clear();
    }
    if(gxm.display_queue.empty()){thread.state=Thread::waiting;return;}
    gxm.display_busy=true;
    c.r[0]=gxm.display_queue.front().slot;c.r[14]=Machine::host_thread_address;c.r[15]=gxm.parameters[2];
}
}

static std::array<double,4> dependent_sample(unsigned unit,uint32_t u,uint32_t v,const uint32_t* replaced=nullptr){
    const auto* draw=DrawSamplers::active;
    if(!draw||unit>=draw->units.size()||!draw->units[unit])throw Fault("USSE SMP without a bound texture");
    const Texture& texture=*draw->units[unit];
    const double s=std::bit_cast<float>(usse_move_f32(u)),t=std::bit_cast<float>(usse_move_f32(v));
    if(!texture.levelled())return sample(texture,s,t);
    if(replaced){
        // The program's F32 LOD stands for the derivative one.
        if(texture.bias||texture.least)throw Fault("USSE SMP replaced LOD with a texture LOD bias or minimum is not audited");
        const double lod=std::bit_cast<float>(usse_move_f32(*replaced));
        if(std::isnan(lod))throw Fault("USSE SMP with a NaN LOD is not implemented");
        return sample(texture,s,t,lod);
    }
    auto* const quad=DrawSamplers::quad;
    if(!quad)throw Fault("USSE SMP implicit LOD outside a fragment is not implemented");
    const unsigned read=quad->reads[quad->pixel]++;
    if(read>=16)throw Fault("more than 16 mip-mapped USSE SMP in a fragment are not implemented");
    quad->at[quad->pixel][read]={s,t};quad->unit[quad->pixel][read]=unit;
    // shortcut (inferred, not hardware-verified): where a coordinate depends on an earlier read, the neighbour's
    // value of that read comes from the base level, which changes the level of the later read only.
    if(quad->pixel<2){usse_neighbour_done=true;return sample(texture,s,t,0);}
    for(unsigned k=0;k<2;k++)if(quad->reads[k]<=read||quad->unit[k][read]!=unit)
        throw Fault("USSE SMP implicit LOD across divergent control flow is not implemented");
    auto length=[&](unsigned k){return std::hypot((quad->at[k][read][0]-s)*texture.width,(quad->at[k][read][1]-t)*texture.height);};
    // shortcut (inferred, not hardware-verified): log2 of the longer difference, in double.
    return sample(texture,s,t,std::log2(std::max(length(0),length(1))));
}
std::array<uint32_t,2> pack_sample(const std::array<double,4>& rgba){
    std::array<uint32_t,2> result{};
#ifdef PSVN_PAIR_SSE2
    // Four lanes of the usual cases of usse_pack_f16: zeros and normal results.
    const auto bits=_mm_castps_si128(_mm_movelh_ps(_mm_cvtpd_ps(_mm_loadu_pd(rgba.data())),_mm_cvtpd_ps(_mm_loadu_pd(rgba.data()+2))));
    const auto magnitude=_mm_and_si128(bits,_mm_set1_epi32(0x7fffffff));
    const auto zero=_mm_cmpeq_epi32(magnitude,_mm_setzero_si128());
    const auto usual=_mm_or_si128(zero,_mm_and_si128(_mm_cmpgt_epi32(magnitude,_mm_set1_epi32(0x387fffff)),_mm_cmpgt_epi32(_mm_set1_epi32(0x477ff000),magnitude)));
    if(_mm_movemask_epi8(usual)==0xffff){
        const auto odd=_mm_and_si128(_mm_srli_epi32(magnitude,13),_mm_set1_epi32(1));
        const auto rounded=_mm_sub_epi32(_mm_srli_epi32(_mm_add_epi32(magnitude,_mm_add_epi32(odd,_mm_set1_epi32(0xfff))),13),_mm_set1_epi32(112<<10));
        // Sign-extended halves pass the signed pack unchanged.
        const auto halves=_mm_or_si128(_mm_andnot_si128(zero,rounded),_mm_and_si128(_mm_srai_epi32(bits,16),_mm_set1_epi32(int(0xffff8000u))));
        _mm_storel_epi64(reinterpret_cast<__m128i*>(result.data()),_mm_packs_epi32(halves,halves));
        return result;
    }
#endif
    for(unsigned k=0;k<4;k++)
        result[k/2]|=uint32_t(usse_pack_f16(std::bit_cast<uint32_t>(float(rgba[k]))))<<(16*(k&1));
    return result;
}
// A program's discard. A neighbour's run only collects texture coordinates and continues.
bool usse_kill(){
    if(DrawSamplers::quad&&DrawSamplers::quad->pixel<2)return false;
    fragment_killed=true;return true;
}
std::array<uint32_t,2> usse_sample_2d(unsigned unit,uint32_t u,uint32_t v){return pack_sample(dependent_sample(unit,u,v));}
std::array<uint32_t,2> usse_sample_2d_replaced(unsigned unit,uint32_t u,uint32_t v,uint32_t lod){return pack_sample(dependent_sample(unit,u,v,&lod));}
// These forms store four F32 components.
static std::array<uint32_t,4> store_sample(const std::array<double,4>& rgba){
    std::array<uint32_t,4> result{};
    for(unsigned k=0;k<4;k++)result[k]=std::bit_cast<uint32_t>(float(rgba[k]));
    return result;
}
std::array<uint32_t,4> usse_sample_2d_f32(unsigned unit,uint32_t u,uint32_t v){return store_sample(dependent_sample(unit,u,v));}
std::array<uint32_t,4> usse_sample_2d_f32_replaced(unsigned unit,uint32_t u,uint32_t v,uint32_t lod){return store_sample(dependent_sample(unit,u,v,&lod));}

// A gather returns the four texels around the coordinate, counter-clockwise from the lower left, and their bilinear
// weights as F16x4, so that the program compares each texel and filters the results. It has no level selection here.
static std::pair<std::array<double,4>,std::array<uint32_t,2>> gather(unsigned unit,uint32_t u,uint32_t v){
    const auto* draw=DrawSamplers::active;
    if(!draw||unit>=draw->units.size()||!draw->units[unit])throw Fault("USSE SMP without a bound texture");
    const Texture& t=*draw->units[unit];
    if(!t.mips.empty())throw Fault("USSE gather from a mip-mapped texture is not implemented");
    if(!t.chroma.empty()||!t.faces.empty())throw Fault("USSE gather from a YUV texture or a cube map is not implemented");
    // shortcut (order and weights inferred from the shaders' own reduction, not hardware-verified).
    const double x=std::bit_cast<float>(usse_move_f32(u))*double(t.width)-0.5,y=std::bit_cast<float>(usse_move_f32(v))*double(t.height)-0.5;
    if(!(std::abs(x)<0x1p62&&std::abs(y)<0x1p62))throw Fault("GXM texture coordinate outside the supported range");
    const double left=std::floor(x),top=std::floor(y),ax=x-left,ay=y-top;
    auto wrap=[](int64_t i,uint32_t size,uint32_t mode){
        if(mode==2)return uint32_t(std::clamp<int64_t>(i,0,int64_t(size)-1));
        const int64_t r=i%int64_t(size);return uint32_t(r<0?r+size:r);
    };
    std::array<double,4> texels;
    for(unsigned k=0;k<4;k++){
        double pair[2];
        t.lanes(wrap(int64_t(left)+(k==1||k==2),t.width,t.u_mode),wrap(int64_t(top)+(k<2),t.height,t.v_mode))[0].store(pair);
        texels[k]=pair[0]/(t.kind==Texture::halves||t.kind==Texture::floats?1.0:255.0);
    }
    return {texels,pack_sample({(1-ax)*(1-ay),ax*(1-ay),ax*ay,(1-ax)*ay})};
}
std::array<uint32_t,4> usse_gather_2d(unsigned unit,uint32_t u,uint32_t v){
    const auto [texels,weights]=gather(unit,u,v);const auto packed=pack_sample(texels);
    return {packed[0],packed[1],weights[0],weights[1]};
}
std::array<uint32_t,6> usse_gather_2d_f32(unsigned unit,uint32_t u,uint32_t v){
    const auto [texels,weights]=gather(unit,u,v);const auto stored=store_sample(texels);
    return {stored[0],stored[1],stored[2],stored[3],weights[0],weights[1]};
}
// The word the driver gives a program for its user uniform buffer; the program adds the table's base to it.
uint32_t usse_uniform_buffer(unsigned index){
    const auto* draw=DrawSamplers::active;
    if(!draw||index>=draw->buffers.size()||draw->buffers[index].bytes.empty())throw Fault("USSE load without its bound uniform buffer");
    return draw->buffers[index].address;
}
// VLDST LDR of consecutive F32 words. The guest computes the address, so only the declared buffers are readable.
void usse_load(uint32_t address,uint32_t* words,unsigned count){
    const auto* draw=DrawSamplers::active;
    const uint32_t bytes=4*count;
    if(draw)for(const auto& buffer:draw->buffers){
        const uint32_t offset=address-buffer.address;
        if(offset%4||offset>=buffer.bytes.size()||bytes>buffer.bytes.size()-offset)continue;
        std::memcpy(words,buffer.bytes.data()+offset,bytes);return;
    }
    throw Fault("USSE load outside its uniform buffer");
}
// A VLDST byte offset in a register has 1 above its 16 bits, as the literals of PCSF00438 do (see scripts/usse.py ldr).
uint32_t usse_offset(uint32_t value){
    if(value>>16!=1)throw Fault("USSE VLDST offset in another form is unverified");
    return value&0xffffu;
}
// A uniform word named by the low half of an index register, which counts operands of `scale` words after `first`.
uint32_t usse_indexed(std::span<const uint32_t> uniforms,uint32_t index,unsigned scale,unsigned first,unsigned count){
    const uint32_t word=(index&0xffffu)*scale+first;
    if(word>=count||word>=uniforms.size())throw Fault("USSE index beyond the uniform registers");
    return uniforms[word];
}
// The same from the default uniform buffer, whose addresses count from its first byte.
void usse_load_uniform(std::span<const uint32_t> uniforms,uint32_t address,uint32_t* words,unsigned count){
    if(address%4||address/4>=uniforms.size()||count>uniforms.size()-address/4)throw Fault("USSE load outside the default uniform buffer");
    std::copy_n(uniforms.data()+address/4,count,words);
}
// VPCK F32 to S16 or U16 without scale. shortcut: whole numbers only, which is what bone rows are; SGX rounding is not verified.
uint32_t usse_pack_s16(uint32_t bits){
    const float value=std::bit_cast<float>(bits);
    if(!(value>=-32768.0f&&value<=32767.0f)||value!=std::trunc(value))throw Fault("USSE VPCK F32 to S16 of a fraction or out of range is unverified");
    return uint16_t(int16_t(value));
}
uint32_t usse_pack_u16(uint32_t bits){
    const float value=std::bit_cast<float>(bits);
    if(!(value>=0.0f&&value<=65535.0f)||value!=std::trunc(value))throw Fault("USSE VPCK F32 to U16 of a fraction or out of range is unverified");
    return uint16_t(value);
}
static std::array<double,4> cube_sample(unsigned unit,uint32_t x,uint32_t y,uint32_t z){
    const auto* draw=DrawSamplers::active;
    if(!draw||unit>=draw->units.size()||!draw->units[unit])throw Fault("USSE SMP without a bound texture");
    const Texture& t=*draw->units[unit];
    if(t.faces.empty())throw Fault("USSE SMP of a cube map from another texture type is not implemented");
    return sample_cube(t,{std::bit_cast<float>(usse_move_f32(x)),std::bit_cast<float>(usse_move_f32(y)),std::bit_cast<float>(usse_move_f32(z))});
}
std::array<uint32_t,2> usse_sample_cube(unsigned unit,uint32_t x,uint32_t y,uint32_t z){return pack_sample(cube_sample(unit,x,y,z));}
std::array<uint32_t,4> usse_sample_cube_f32(unsigned unit,uint32_t x,uint32_t y,uint32_t z){return store_sample(cube_sample(unit,x,y,z));}

void gxm_display_step(Machine& m,Cpu& c){display_step(m,c);}

int create_gxm_display_thread(Machine&);
void gxm_start_display_queue(Machine& m){
    auto& gxm=m.gxm;
    if(!gxm.parameters[2])return;
    gxm.display_slots=m.allocate(std::max(4u,(gxm.parameters[1]+1)*gxm.parameters[3]));
    // SceGxm 3.74 creates "SceGxmDisplayQueue" with priority 64 and a 4 KiB stack.
    gxm.display_thread=create_gxm_display_thread(m);
    m.threads.at(gxm.display_thread).state=Thread::waiting;
}

uint32_t gxm_scene_service(Machine& m,Cpu& c,const Import& im){
    const std::string_view name=im.name;
    auto& gxm=m.gxm;
    auto stop=[&](const char* reason){m.fault(c.r[15],im.nid,reason);};
    auto stack=[&](unsigned i){return m.read(c.r[13]+4*i,4);};
    const uint32_t ctx=c.r[0];
    auto block=[&]{m.threads.at(m.current).state=Thread::waiting;gxm.display_waiters.push_back(m.current);m.service_redirected=true;return 0u;};
    // SceGxm 3.74 0x8100f060: a notification word lies in the region sceGxmGetNotificationRegion returns.
    auto notification_word=[&](uint32_t address){return address-(gxm.notification_buffer+0x20)<0x800u;};
    if(name=="sceGxmNotificationWait"){
        // 0x8100f0a8 waits for GPU events until the word equals the value. shortcut: another thread's scene ends it, so
        // the wait looks again every millisecond.
        if(!gxm.initialized)return 0x805b0018; // 0x8100b970
        if(!c.r[0])return 0x805b0004;
        if(!notification_word(m.read(c.r[0],4)))return 0x805b0003;
        if(m.read(m.read(c.r[0],4),4)==m.read(c.r[0]+4,4))return 0;
        auto& thread=m.threads.at(m.current);thread.state=Thread::waiting;thread.wake=m.microseconds+1000;m.service_redirected=true;
        return 0;
    }
    if(name=="sceGxmDisplayQueueAddEntry"){
        if(!gxm.initialized)return 0x805b0000;
        if(!c.r[0]||!c.r[1]||(gxm.parameters[3]&&!c.r[2]))return 0x805b0004;
        if(!m.kernel_objects->can_use_sync(m.current,c.r[0])||!m.kernel_objects->can_use_sync(m.current,c.r[1]))stop("GXM display queue sync object does not exist");
        if(!gxm.display_thread)stop("GXM display queue has no callback");
        // A full queue blocks the caller, which repeats the call when an entry retires.
        if(gxm.display_queue.size()>=std::max(1u,gxm.parameters[1]))return block();
        const uint32_t slot=gxm.display_slots+gxm.display_next*gxm.parameters[3];
        gxm.display_next=(gxm.display_next+1)%(gxm.parameters[1]+1);
        if(gxm.parameters[3])std::memcpy(m.ptr(slot,gxm.parameters[3],true),m.ptr(c.r[2],gxm.parameters[3]),gxm.parameters[3]);
        gxm.display_queue.push_back({slot,c.r[0],c.r[1]});
        auto& thread=m.threads.at(gxm.display_thread);
        if(thread.state==Thread::waiting&&!gxm.display_busy)thread.state=Thread::ready;
        return 0;
    }
    if(name=="sceGxmDisplayQueueFinish"){
        if(!gxm.initialized)return 0x805b0000;
        return gxm.display_queue.empty()?0u:block();
    }
    if(!ctx)return 0x805b0004;
    const auto live=gxm.contexts.find(ctx);if(live==gxm.contexts.end())stop("GXM operation has no live immediate context");
    auto& context=live->second;
    const bool scene=m.read(ctx+in_scene,1);
    if(name=="sceGxmSetVertexProgram"||name=="sceGxmSetFragmentProgram"){
        m.write(ctx+(name=="sceGxmSetVertexProgram"?vertex_program:fragment_program),c.r[1],4);
        return 0;
    }
    if(name=="sceGxmSetFragmentTexture"){
        // SceGxm 3.74 0x81004444: the four control words, word 0 without bits 29-30, fill
        // slot ctx+160+16*index. The dirty bits it sets at +4 feed SceGxm's own command
        // generation, which the software GPU replaces.
        if(!c.r[2])return 0x805b0004;
        if(c.r[1]>15)return 0x805b0003;
        for(unsigned i=0;i<4;i++)m.write(ctx+160+16*c.r[1]+4*i,m.read(c.r[2]+4*i,4)&(i?~0u:~0x60000000u),4);
        return 0;
    }
    if(name=="sceGxmSetVertexTexture"){
        // SceGxm 3.74 0x81004330 checks the context and texture (0x805b0004), then the index
        // (0x805b0003). The base format (0x8101a84c) indexes the 0x8102200c table: halfword +8
        // bits 2-4 (0x8100bf74/0x8100c018) exclude YUV420/YUV422 and P4/P8 with 0x805b0009.
        // The other bases carry none of those bits. The four words then fill slot
        // ctx+0x2c0+16*index like the fragment setter, with the same dirty bits at +4.
        if(!c.r[2])return 0x805b0004;
        if(c.r[1]>15)return 0x805b0003;
        const uint32_t base=(m.read(c.r[2],4)&0x80000000u)|(m.read(c.r[2]+4,4)&0x1f000000u);
        for(uint32_t excluded:{0x90000000u,0x91000000u,0x92000000u,0x94000000u,0x95000000u})
            if(base==excluded)return 0x805b0009;
        for(unsigned i=0;i<4;i++)m.write(ctx+0x2c0+16*c.r[1]+4*i,m.read(c.r[2]+4*i,4)&(i?~0u:~0x60000000u),4);
        return 0;
    }
    if(name=="sceGxmSetVertexUniformBuffer"||name=="sceGxmSetFragmentUniformBuffer"){
        // SceGxm 3.74 0x81004530/0x810045b4: slot +0x22c or +0x4c + 4*index; a draw reads it only through its program's containers.
        if(!c.r[2])return 0x805b0004;
        if(c.r[1]>13)return 0x805b0003;
        m.write(ctx+(name=="sceGxmSetVertexUniformBuffer"?0x22c:0x4c)+4*c.r[1],c.r[2],4);
        return 0;
    }
    if(name=="sceGxmReserveVertexDefaultUniformBuffer"||name=="sceGxmReserveFragmentDefaultUniformBuffer"){
        const bool vertex=name=="sceGxmReserveVertexDefaultUniformBuffer";
        if(!c.r[1])return 0x805b0004;
        if(!scene)return 0x805b0006;
        const uint32_t object=m.read(ctx+(vertex?vertex_program:fragment_program),4);
        if(!object)return 0x805b0008;
        const uint32_t size=4*m.read(m.read(object,4)+100,4),ring=ctx+(vertex?28:48),bound=vertex?636:156;
        m.ptr(c.r[1],4,true);
        if(!size){m.write(c.r[1],0,4);return 0;}
        // The work rings are consumed when each draw executes, so a wrap restarts at the ring base.
        const auto range=context.buffers[vertex?2:3];
        uint32_t at=(m.read(ring,4)+3)&~3u;
        if(at<range.base||uint64_t(at)+size>uint64_t(range.base)+range.size)at=range.base;
        if(size>range.size)return 0x805b000b;
        m.write(ring,at+size,4);m.write(ctx+bound,at,4);m.write(ctx+bound-24,at,4);m.write(c.r[1],at,4);
        return 0;
    }
    if(name=="sceGxmBeginScene"){
        if(scene)return 0x805b0007;
        const uint32_t target=c.r[2],color=stack(2),depth=stack(3);
        if(!target)return 0x805b0004;
        // 0x81004be4: a scene without a color surface needs an enabled depth stencil surface.
        if(!color&&!(depth&&m.read(depth,4)&0x7eee000u))return 0x805b0003;
        // libgxm 3.74 masks the scene flags to their four bits (0x81004b0c) and stores them
        // at +0x4a8 (0x81004cf8) for the kick; they order vertex, fragment and transfer
        // work between scenes. Draws and transfers run at call time here, in order, so
        // every such dependency already holds.
        if(c.r[3]||stack(0))stop("GXM scene valid region or vertex sync are not implemented");
        if(!gxm.render_targets.contains(target))stop("GXM scene render target does not exist");
        for(unsigned i=1;i<4;i++)if(!gxm.mapped(context.buffers[i].base,context.buffers[i].size,1))stop("GXM context ring lacks a GPU-readable mapping");
        const auto ring=context.buffers[4];
        if(std::none_of(gxm.mappings.begin(),gxm.mappings.end(),[&](const auto& item){return item.second.kind==Gxm::MemoryKind::fragment_usse&&
            item.first<=ring.base&&uint64_t(ring.base)+ring.size<=uint64_t(item.first)+item.second.size;}))
            stop("GXM context fragment USSE ring lacks a fragment USSE mapping");
        if(stack(1)&&!m.kernel_objects->can_use_sync(m.current,stack(1)))stop("GXM fragment sync object does not exist");
        // The fragment sync object holds the color surface while a display queue entry names
        // it as its old or new buffer; the GPU starts the scene only after that entry flips.
        // Draws execute at call time here, so the calling thread waits for the flip and
        // repeats the call.
        if(stack(1)&&std::any_of(gxm.display_queue.begin(),gxm.display_queue.end(),[&](const auto& entry){return entry.old_sync==stack(1)||entry.new_sync==stack(1);}))
            return block();
        // libgxm 3.74 0x81004e44 copies the depth stencil surface's five words to +0x4f4;
        // without one, 0x81004bb8 uses zero control and background depth 1.0. Word 0 bits
        // 1 and 2 are the force load and force store modes (0x81019428, 0x8101944c), and
        // word 3 is the background depth (0x810193e0).
        context.background_depth=1.0f;context.depth_ready=false;context.depth.clear();context.rows.clear();m.kernel_objects->gxm_stencil[ctx].clear();
        for(unsigned i=0;i<5;i++)m.write(ctx+depth_surface+4*i,depth?m.read(depth+4*i,4):i==3?0x3f800000u:0,4);
        if(depth){
            m.ptr(depth,20);
            context.background_depth=std::bit_cast<float>(m.read(depth+12,4));
        }
        const uint32_t msaa=gxm.render_targets.at(target).msaa;
        context.multisampled=msaa;context.samples.clear();
        if(!color){
            // Only depth and stencil are drawn, over the whole render target.
            if(msaa==1)stop("GXM 2X multisampling is not implemented");
            context.color=context.stride=context.pixel_bytes=context.swizzle=context.left=context.top=0;context.tiled=false;
            context.width=gxm.render_targets.at(target).width;context.height=gxm.render_targets.at(target).height;
        }else{
            m.ptr(color,48);
            // Word 1 (see sceGxmColorSurfaceInit): 0x10000 with the format's bits 31-28, 24-23
            // and 21-20; A8B8G8R8 linear has none, F16F16F16F16 linear has 0x01000000.
            const uint32_t stored=m.read(color+4,4),layout=stored&~0x04000000u;
            // Word 0 bit 0 resolves a multisampled target into a surface of the target's pixel size.
            const uint32_t control=m.read(color,4);
            if((control&~1u)!=4||(layout!=0x10000u&&(layout&~0x00300000u)!=0x01010000u)){
                char detail[112];
                std::snprintf(detail,sizeof detail,"GXM color surface format/layout is not implemented (control words %08x %08x)",m.read(color,4),stored);
                stop(detail);
            }
            if(bool(control&1)!=bool(msaa)||msaa==1||(msaa&&layout!=0x10000u))
                stop("GXM multisampling other than 4X downscaled into an A8B8G8R8 surface is not implemented");
            context.pixel_bytes=layout==0x10000u?4:8;context.swizzle=(layout>>20)&3;context.tiled=stored!=layout;
            // Words 5/6 hold the inclusive clip (sceGxmColorSurfaceSetClip), the rectangle this scene writes.
            const uint32_t origin=m.read(color+20,4),size=m.read(color+24,4);
            context.left=origin&0xfff;context.top=(origin>>12)&0xfff;
            context.color=m.read(color+8,4);context.stride=(m.read(color+12,4)+1)*2;
            context.width=(size&0xfff)+1;context.height=((size>>12)&0xfff)+1;
            if(context.tiled&&context.stride%32)stop("GXM tiled color surface stride is not whole tiles");
            if(!gxm.mapped(context.color,uint32_t(context.pixel_bytes*surface_pixels(context.width,context.height,context.stride,context.tiled)),2))
                stop("GXM color surface is not GPU-writable mapped memory");
        }
        context.target=target;
        // SceGxm 3.74 0x81004abc: without a valid region, +0x4b0/+0x4b4 hold the render
        // target's inclusive maximum; 0x8100ad50 then sets a full region clip and a
        // viewport covering the render target.
        const auto& rt=gxm.render_targets.at(target);
        m.write(ctx+0x4b0,rt.width-1,4);m.write(ctx+0x4b4,rt.height-1,4);
        // A scene the GPU renderer cannot start from this depth surface stays on the software renderer.
        const uint32_t control=m.read(ctx+depth_surface,4);
        if(auto* const gpu=m.kernel_objects->gpu.get()){
            GpuSceneInfo info{rt.width,rt.height,control,m.read(ctx+depth_surface+16,4),context.background_depth,uint8_t(m.read(ctx+depth_surface+16,4)),{},{}};
            if(color)info.color=gpu_range(m,context.color,uint32_t(context.pixel_bytes*surface_pixels(context.width,context.height,context.stride,context.tiled)));
            if(control&6)info.depth=gpu_range(m,m.read(ctx+depth_surface+4,4),depth_surface_bytes(control,rt.height*(msaa?2:1)));
            context.gpu=gpu->begin(m,context,info);
        }
        if(control&2&&!(context.gpu&&m.kernel_objects->gpu->load_depth(*context.gpu,nullptr,nullptr))){
            context.depth.resize(size_t(rt.width)*rt.height*(msaa?4:1));context.depth_ready=true;
            transfer_depth(m,c,context,ctx,rt.width,rt.height,true);
            if(context.gpu){
                if(m.kernel_objects->gpu->load_depth(*context.gpu,&context,&m.kernel_objects->gxm_stencil[ctx])){context.depth.clear();context.depth_ready=false;m.kernel_objects->gxm_stencil[ctx].clear();}
                else context.gpu.reset();
            }
        }
        const float half_width=0.5f*float(rt.width),half_height=0.5f*float(rt.height);
        m.write(ctx+488,0x80000000u|(((rt.width-1)>>5)&255),4);m.write(ctx+492,((rt.height-1)>>5)&255,4);
        for(auto [at,value]:{std::pair{496u,half_width},{500u,half_width},{504u,half_height},{508u,-half_height},{512u,0.5f},{516u,0.5f}})
            m.write(ctx+at,std::bit_cast<uint32_t>(value),4);
        m.write(ctx+0x4a8,c.r[1]&15,4);
        m.write(ctx+in_scene,1,1);gxm.scenes++;
        return 0;
    }
    if(name=="sceGxmEndScene"){
        if(!scene)return 0x805b0006;
        for(uint32_t notification:{c.r[1],c.r[2]})if(notification&&!notification_word(m.read(notification,4)))return 0x805b0003;
        const bool on_host=!context.gpu;
        if(!on_host){
            const uint32_t control=m.read(ctx+depth_surface,4);
            if(control&4)depth_surface_format(m,c,context,control,m.read(ctx+depth_surface+4,4),gxm.render_targets.at(context.target),2);
            m.kernel_objects->gpu->end(m,context,control&4);m.memory_barrier();
        }
        if(!context.samples.empty()){
            // shortcut (inferred, not hardware-verified): the downscale is a box filter per
            // component, rounded to nearest. Pixels with four equal samples are unchanged.
            uint8_t* const surface=context.tiled?context.rows.data():m.ptr(context.color,4*(context.stride*(context.height-1)+context.width),true);
            const size_t stride=context.tiled?context.width:context.stride;
            in_row_groups(context.top,context.height,[&](size_t y){
                const uint32_t* from=&context.samples[4*(y*context.width+context.left)];
                uint8_t* to=surface+4*(y*stride+context.left);
                for(size_t x=context.left;x<context.width;x++,from+=4,to+=4){
                    // Two components at a time, 16 bits apart: four bytes and the rounding fit in ten bits.
                    uint32_t even=0x20002u,odd=0x20002u;
                    for(unsigned s=0;s<4;s++){even+=from[s]&0xff00ffu;odd+=from[s]>>8&0xff00ffu;}
                    const uint32_t pixel=(even>>2&0xff00ffu)|(odd>>2&0xff00ffu)<<8;
                    std::memcpy(to,&pixel,4);
                }
            });
            m.memory_barrier();context.samples.clear();
        }
        if(!context.rows.empty()){
            const auto pixels=surface_pixels(context.width,context.height,context.stride,true);
            surface_rows<true>(m.ptr(context.color,uint32_t(context.pixel_bytes*pixels),true),context.rows.data(),context.width,0,context.height,context.stride,context.pixel_bytes,true);
            m.memory_barrier();context.rows.clear();
        }
        if(on_host&&m.read(ctx+depth_surface,4)&4){
            const auto& rt=gxm.render_targets.at(context.target);
            if(!context.depth_ready)context.depth.assign(size_t(rt.width)*rt.height*(context.multisampled?4:1),context.background_depth);
            transfer_depth(m,c,context,ctx,rt.width,rt.height,false);
            m.memory_barrier();
        }
        m.write(ctx+in_scene,0,1);context.target=0;context.depth_ready=false;context.depth.clear();m.kernel_objects->gxm_stencil[ctx].clear();
        // The vertex and fragment work ran at call time, so both notifications complete here.
        for(uint32_t notification:{c.r[1],c.r[2]})if(notification)m.write(m.read(notification,4),m.read(notification+4,4),4);
        return 0;
    }
    if(name=="sceGxmDraw"||name=="sceGxmDrawInstanced"){
        if(!scene)return 0x805b0006;
        if(!c.r[3])return 0x805b0004;
        if(!m.read(ctx+vertex_program,4)||!m.read(ctx+fragment_program,4))return 0x805b0008;
        draw(m,c,ctx,c.r[1],c.r[2],c.r[3],stack(0),name=="sceGxmDraw"?0:stack(1),ctx+streams);
        return 0;
    }
    if(name=="sceGxmDrawPrecomputed"){
        // SceGxm 3.74 0x810046a8 copies the six command words at +20 and leaves the context's vertex streams alone.
        const uint32_t object=c.r[1];
        if(!scene)return m.read(ctx,4)?0x805b002d:0x805b0006;
        if(!object)return 0x805b0004;
        if(!m.read(ctx+vertex_program,4)||!m.read(ctx+fragment_program,4))return 0x805b0008;
        if(m.read(object,4)!=m.read(ctx+vertex_program,4))stop("GXM precomputed draw for another vertex program is not implemented");
        const uint32_t control=m.read(object+20,4);
        if((control&0x81c00000u)!=0x81c00000u)stop("GXM precomputed draw without parameters");
        draw(m,c,ctx,control&0x1c000000u,m.read(object+28,4)&0x0f000000u,m.read(object+24,4)&~1u,control&0x3fffffu,m.read(object+32,4),m.read(object+4,4));
        return 0;
    }
    if(name=="sceGxmMidSceneFlush"){
        // SceGxm 3.74 0x81005c1c: afterwards the vertex work so far no longer reads guest memory.
        if(!ctx)return 0x805b0004;
        if(m.read(ctx,4)||c.r[1]&~1u)return 0x805b0003;
        if(c.r[2])return 0x805b0004;
        if(!scene)return 0x805b0006;
        if(const auto& gpu=m.kernel_objects->gpu)gpu->settle();
        if(const uint32_t notification=c.r[3]){
            if(!notification_word(m.read(notification,4)))return 0x805b0003;
            m.write(m.read(notification,4),m.read(notification+4,4),4);
        }
        return 0;
    }
    if(name=="sceGxmFinish")return 0;
    stop(("unimplemented GXM operation: "+im.name).c_str());
    return 0;
}
}
