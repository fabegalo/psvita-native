#include <psvn/runtime.hpp>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string_view>

// SceGxm 3.74 shader patcher object management. The patcher, its program records
// and the heap nodes live in guest memory returned by the guest's own callbacks,
// in the same order and sizes as the original library requests them.
namespace psvn {
namespace {
using Done=Machine::GuestReturn;
// Patcher object offsets observed in the original library.
constexpr uint32_t object_size=0xb8,record_size=36,node_size=12;
constexpr uint32_t buffer_heap=0x34,vertex_heap=0x48,fragment_heap=0x5c,records=0x94;
constexpr uint32_t buffer_mem=0x70,vertex_mem=0x74,vertex_offset=0x78,fragment_mem=0x7c,fragment_offset=0x80;
constexpr uint32_t host_allocated=0x84,buffer_allocated=0x88;

void host_alloc(Machine& m,Cpu& c,uint32_t patcher,uint32_t size,Done next){
    m.call_guest(c,m.read(patcher+4,4),{m.read(patcher,4),size,0,0},std::move(next));
}
void host_free(Machine& m,Cpu& c,uint32_t patcher,uint32_t block,Done next){
    m.call_guest(c,m.read(patcher+8,4),{m.read(patcher,4),block,0,0},std::move(next));
}

// Heap: {owner, 0, 0, used list, free list sorted by base}; nodes are {next, base, size}.
void heap_insert(Machine& m,Cpu& c,uint32_t heap,uint32_t node,Done done){
    const uint32_t patcher=m.read(heap,4),base=m.read(node+4,4);
    uint32_t prev=0,next=m.read(heap+16,4);
    while(next&&base>m.read(next+4,4)){prev=next;next=m.read(next,4);}
    m.write(prev?prev:heap+16,node,4);
    m.write(node,next,4);
    auto merge_previous=[=](Machine& m,Cpu& c,uint32_t){
        if(!prev||m.read(prev+4,4)+m.read(prev+8,4)!=base)return done(m,c,0);
        m.write(prev+8,m.read(prev+8,4)+m.read(node+8,4),4);
        m.write(prev,m.read(node,4),4);
        host_free(m,c,patcher,node,done);
    };
    if(!next||base+m.read(node+8,4)!=m.read(next+4,4))return merge_previous(m,c,0);
    m.write(node+8,m.read(node+8,4)+m.read(next+8,4),4);
    m.write(node,m.read(next,4),4);
    host_free(m,c,patcher,next,merge_previous);
}
void heap_add(Machine& m,Cpu& c,uint32_t heap,uint32_t base,uint32_t size,Done done){
    host_alloc(m,c,m.read(heap,4),node_size,[=](Machine& m,Cpu& c,uint32_t node){
        if(!node)return done(m,c,~0u);
        m.write(node+4,base,4);m.write(node+8,size,4);m.write(node,0,4);
        heap_insert(m,c,heap,node,done);
    });
}
void heap_alloc(Machine& m,Cpu& c,uint32_t heap,uint32_t size,uint32_t align,Done done){
    const uint32_t patcher=m.read(heap,4);
    uint32_t prev=0,node=m.read(heap+16,4),pad=0;
    for(;node;prev=node,node=m.read(node,4)){
        uint32_t base=m.read(node+4,4);
        pad=((base-1+align)&(0u-align))-base;
        if(m.read(node+8,4)>=pad+size)break;
    }
    if(!node)return done(m,c,0);
    auto finish=[=](Machine& m,Cpu& c,uint32_t pad_node,uint32_t split_node){
        uint32_t before=prev;
        if(pad_node){
            m.write(before?before:heap+16,pad_node,4);
            before=pad_node;
            m.write(pad_node,node,4);m.write(pad_node+4,m.read(node+4,4),4);m.write(pad_node+8,pad,4);
            m.write(node+8,m.read(node+8,4)-pad,4);m.write(node+4,m.read(node+4,4)+pad,4);
        }
        if(size!=m.read(node+8,4)){
            m.write(split_node,m.read(node,4),4);m.write(node,split_node,4);
            m.write(split_node+4,m.read(node+4,4)+size,4);m.write(split_node+8,m.read(node+8,4)-size,4);
            m.write(node+8,size,4);
        }
        m.write(before?before:heap+16,m.read(node,4),4);
        m.write(node,m.read(heap+12,4),4);m.write(heap+12,node,4);
        done(m,c,m.read(node+4,4));
    };
    auto split=[=](Machine& m,Cpu& c,uint32_t pad_node){
        if(pad+size==m.read(node+8,4))return finish(m,c,pad_node,0);
        host_alloc(m,c,patcher,node_size,[=](Machine& m,Cpu& c,uint32_t split_node){
            if(split_node)return finish(m,c,pad_node,split_node);
            if(!pad_node)return done(m,c,0);
            host_free(m,c,patcher,pad_node,[done](Machine& m,Cpu& c,uint32_t){done(m,c,0);});
        });
    };
    if(!pad)return split(m,c,0);
    host_alloc(m,c,patcher,node_size,[=](Machine& m,Cpu& c,uint32_t pad_node){
        if(!pad_node)return done(m,c,0);
        split(m,c,pad_node);
    });
}
void heap_free(Machine& m,Cpu& c,uint32_t heap,uint32_t base,Done done){
    uint32_t prev=0,node=m.read(heap+12,4);
    while(node&&m.read(node+4,4)!=base){prev=node;node=m.read(node,4);}
    if(!node)return done(m,c,0);
    m.write(prev?prev:heap+12,m.read(node,4),4);
    m.write(node,0,4);
    heap_insert(m,c,heap,node,done);
}
void heap_release(Machine& m,Cpu& c,uint32_t heap,uint32_t list,uint32_t node,Done done){
    if(!node){
        m.write(heap+list,0,4);
        if(list==12)return heap_release(m,c,heap,16,m.read(heap+16,4),done);
        return done(m,c,0);
    }
    const uint32_t next=m.read(node,4);
    host_free(m,c,m.read(heap,4),node,[=](Machine& m,Cpu& c,uint32_t){heap_release(m,c,heap,list,next,done);});
}

// A zero callback field marks the patcher-owned heap (the original stores internal code addresses).
void buffer_alloc(Machine& m,Cpu& c,uint32_t patcher,uint32_t size,Done done){
    if(!m.read(patcher+16,4))return heap_alloc(m,c,patcher+buffer_heap,size,4,std::move(done));
    m.call_guest(c,m.read(patcher+16,4),{m.read(patcher+12,4),size,0,0},std::move(done));
}
void buffer_free(Machine& m,Cpu& c,uint32_t patcher,uint32_t block,Done done){
    if(!m.read(patcher+20,4))return heap_free(m,c,patcher+buffer_heap,block,std::move(done));
    m.call_guest(c,m.read(patcher+20,4),{m.read(patcher+12,4),block,0,0},std::move(done));
}

// SceGxm derives these flags from the main module SDK version (and bit 0 from a title list).
uint32_t sdk_compatibility(Machine& m){
    uint32_t sdk=0;
    if(m.process_param&&m.read(m.process_param+4,4)==0x32505350u&&m.read(m.process_param+8,4))
        sdk=m.read(m.process_param+12,4);
    if(sdk<0x1600000u)return 0xffffeu;
    if(sdk<=0x164ffffu)return 0xffff8u;
    if(sdk<0x1800000u)return 0xfffc0u;
    if(sdk<0x2000000u)return 0xffe00u;
    if(sdk<0x2100000u)return 0xff000u;
    if(sdk<0x2500000u)return 0xfe000u;
    if(sdk<0x3100000u)return 0xf8000u;
    return 0;
}

// Release each record's buffers (offsets 12, 8, 4), then the record itself.
void release_record(Machine& m,Cpu& c,uint32_t patcher,uint32_t record,Done done){
    const uint32_t program=m.read(record,4);
    m.write(m.read(record+32,4)+28,m.read(record+28,4),4);
    m.write(m.read(record+28,4)+32,m.read(record+32,4),4);
    m.write(patcher+buffer_allocated,m.read(patcher+buffer_allocated,4)-
        4*(m.read(program+0x50,4)+m.read(program+0x58,4)+m.read(program+0x54,4)),4);
    auto free_record=[=](Machine& m,Cpu& c,uint32_t){
        host_free(m,c,patcher,record,[=](Machine& m,Cpu& c,uint32_t){
            m.write(patcher+host_allocated,m.read(patcher+host_allocated,4)-record_size,4);
            done(m,c,0);
        });
    };
    auto free_field=[=](uint32_t offset,Done next){
        return [=](Machine& m,Cpu& c,uint32_t){
            const uint32_t block=m.read(record+offset,4);
            if(!block)return next(m,c,0);
            buffer_free(m,c,patcher,block,[=](Machine& m,Cpu& c,uint32_t){m.write(record+offset,0,4);next(m,c,0);});
        };
    };
    free_field(12,free_field(8,free_field(4,free_record)))(m,c,0);
}
void destroy_records(Machine& m,Cpu& c,uint32_t patcher){
    const uint32_t sentinel=m.read(patcher+0x30,4),record=m.read(sentinel+32,4);
    if(record==sentinel){
        heap_release(m,c,patcher+fragment_heap,12,m.read(patcher+fragment_heap+12,4),[=](Machine& m,Cpu& c,uint32_t){
            heap_release(m,c,patcher+vertex_heap,12,m.read(patcher+vertex_heap+12,4),[=](Machine& m,Cpu& c,uint32_t){
                heap_release(m,c,patcher+buffer_heap,12,m.read(patcher+buffer_heap+12,4),[=](Machine& m,Cpu& c,uint32_t){
                    host_free(m,c,patcher,patcher,[](Machine& m,Cpu& c,uint32_t){m.finish_service(c,0);});
                });
            });
        });
        return;
    }
    if(m.read(record+16,4)||m.read(record+20,4))return m.finish_service(c,0x805b000c);
    release_record(m,c,patcher,record,[=](Machine& m,Cpu& c,uint32_t){destroy_records(m,c,patcher);});
}

uint32_t create(Machine& m,Cpu& c,uint32_t params,uint32_t output){
    if(!params||!output)return 0x805b0004;
    m.ptr(params,68);
    auto p=[&](uint32_t offset){return m.read(params+offset,4);};
    if(!p(4)||!p(8))return 0x805b0004;
    // Each memory class needs both callbacks with no memory, or memory and no callbacks.
    auto region=[&](uint32_t alloc,uint32_t mem){
        bool callbacks=p(alloc),free=p(alloc+4);
        return callbacks?free&&!p(mem)&&!p(mem+4):!free&&p(mem)&&p(mem+4);
    };
    if(!region(12,20)||!region(28,36)||!region(48,56))return 0x805b0003;
    auto overlap=[&](uint32_t a,uint32_t b){
        // 32-bit end addresses, as in the original comparison.
        uint32_t a0=p(a),b0=p(b),a1=a0+p(a+4),b1=b0+p(b+4);
        return std::max(a0,b0)<std::min(a1,b1);
    };
    if(p(20)&&((p(36)&&overlap(20,36))||(p(56)&&overlap(20,56))))return 0x805b0003;
    if(p(36)&&p(56)&&(p(36)==p(56)?p(40)!=p(60):overlap(36,56)))return 0x805b0003;
    m.ptr(output,4,true);
    m.call_guest(c,p(4),{p(0),object_size,0,0},[=](Machine& m,Cpu& c,uint32_t patcher){
        if(!patcher)return m.finish_service(c,0x805b0021);
        auto p=[&](uint32_t offset){return m.read(params+offset,4);};
        std::array<uint32_t,object_size/4> fields{};
        const bool buffer=p(20),vertex=p(36),fragment=p(56);
        fields[0]=p(0);fields[1]=p(4);fields[2]=p(8);
        fields[3]=buffer?patcher:p(0);fields[4]=buffer?0:p(12);fields[5]=buffer?0:p(16);
        fields[6]=vertex?patcher:p(0);fields[7]=vertex?0:p(28);fields[8]=vertex?0:p(32);
        fields[9]=fragment?patcher:p(0);fields[10]=fragment?0:p(48);fields[11]=fragment?0:p(52);
        fields[12]=patcher+records;
        for(uint32_t heap:{buffer_heap,vertex_heap,fragment_heap})fields[heap/4]=patcher;
        fields[buffer_mem/4]=p(20);fields[vertex_mem/4]=p(36);fields[vertex_offset/4]=p(44);
        fields[fragment_mem/4]=p(56);fields[fragment_offset/4]=p(64);fields[host_allocated/4]=object_size;
        fields[records/4+6]=patcher;fields[records/4+7]=fields[records/4+8]=patcher+records;
        for(uint32_t i=0;i<fields.size();i++)m.write(patcher+4*i,fields[i],4);
        auto finished=[=](Machine& m,Cpu& c,uint32_t){m.write(output,patcher,4);m.finish_service(c,0);};
        auto add=[=](uint32_t heap,uint32_t mem,Done next){
            return [=](Machine& m,Cpu& c,uint32_t){
                const uint32_t base=m.read(params+mem,4);
                if(!base)return next(m,c,0);
                // The original ignores a failed region-node allocation here.
                heap_add(m,c,patcher+heap,base,m.read(params+mem+4,4),next);
            };
        };
        add(buffer_heap,20,add(vertex_heap,36,add(fragment_heap,56,finished)))(m,c,0);
    });
    return 0;
}

// SceGxm 3.74 0x8100f550: bytes of the PDS vertex fetch program for this attribute/stream layout.
// The low half is the size of its data part, as at +36 of a vertex program.
uint32_t pds_vertex_sizes(Machine& m,uint32_t attributes,uint32_t streams,uint32_t stream_count,bool f17,bool f18){
    uint32_t words=attributes+2;
    for(uint32_t i=0;i<stream_count;i++)words+=(m.read(streams+4*i+2,2)&1)?4:1;
    uint32_t a=2*(attributes+1),b=stream_count+(f17?2:1);
    if(f18){words+=3;b++;}else if(f17)words+=2;
    a=((a-2)<<1)|1;
    if(b){b--;b=((b&~1u)<<1)|(b&1)|2;}
    b=(std::max(a,b)+4)&~3u;
    return 4*b|4*(b+words)<<16;
}
// SceGxm 3.74 0x8101f9e8: USSE instructions the patcher emits to convert/fill attributes (+9 fixed).
uint32_t attribute_conversions(Machine& m,uint32_t program,uint32_t attributes,uint32_t count){
    const uint32_t relative=m.read(program+44,4);
    if(count&&!relative)m.fault(m.read(program,4),program,"GXP vertex input bitmap is absent");
    auto used=[&](uint32_t reg){return (m.read(program+44+relative+4*(reg>>5),4)>>(reg&31))&1;};
    uint32_t n=0;
    for(uint32_t i=0;i<count;i++){
        const uint32_t a=attributes+8*i,format=m.read(a+4,1),components=m.read(a+5,1),reg=m.read(a+6,2);
        if(format==10)continue;
        uint32_t mask=used(reg)|(used(reg+1)<<1)|(used(reg+2)<<2)|(used(reg+3)<<3);
        if((1u<<format)&0xefu){for(uint32_t k=reg;k<reg+components;k++)n+=used(k);}
        else if((1u<<format)&0x110u){if(components>2&&(mask&12))n++;if(mask&3)n++;}
        const uint32_t missing=mask&(15u<<components);
        n+=(missing>>2)!=0;n+=(missing&3)!=0;
    }
    return std::max(n,1u)+9;
}
// SceGxm 3.74 0x81013968 sizes the secondary phase. The patcher
// repeats this calculation at 0x810139cc before emitting its USSE tail.
uint32_t usse_tail_size(Machine& m,Cpu& c,uint32_t program){
    if(sdk_compatibility(m)&16)m.fault(c.r[15],program,"legacy 8-byte USSE patcher layout is not implemented");
    const uint32_t count=m.read(program+68,4);
    if(!count)return 80;
    const uint32_t offset=m.read(program+72,4),size=m.read(program+8,4);
    const uint64_t first=72ull+offset;
    if(!offset||first+8ull*count>size||uint64_t(program)+size>0x100000000ull)
        m.fault(c.r[15],program,"invalid GXP secondary USSE extent");
    const auto high=m.read(program+uint32_t(first)+4,4);
    const bool replace_first=(high&0xff700000u)==0xfa400000u;
    return 8*(count+9-uint32_t(replace_first));
}
uint32_t align16(uint32_t value){return (value+15)&~15u;}
// The patcher-owned USSE heaps return the block and its USSE offset in the stage bank.
void usse_alloc(Machine& m,Cpu& c,uint32_t patcher,bool vertex,uint32_t size,std::function<void(Machine&,Cpu&,uint32_t,uint32_t)> done){
    if(m.read(patcher+(vertex?28:40),4))m.fault(c.r[15],patcher,"guest USSE allocation callbacks are not implemented");
    heap_alloc(m,c,patcher+(vertex?vertex_heap:fragment_heap),size,16,[=](Machine& m,Cpu& c,uint32_t block){
        const uint32_t offset=block?block-m.read(patcher+(vertex?vertex_mem:fragment_mem),4)+m.read(patcher+(vertex?vertex_offset:fragment_offset),4):0;
        done(m,c,block,offset);
    });
}
void usse_free(Machine& m,Cpu& c,uint32_t patcher,bool vertex,uint32_t block,Done done){
    heap_free(m,c,patcher+(vertex?vertex_heap:fragment_heap),block,std::move(done));
}
// Error unwind used by both program kinds: optional USSE block, then the host object.
Done fail_program(uint32_t patcher,bool vertex,uint32_t object,uint32_t block,uint32_t status){
    return [=](Machine& m,Cpu& c,uint32_t){
        Done host=[=](Machine& m,Cpu& c,uint32_t){host_free(m,c,patcher,object,[=](Machine& m,Cpu& c,uint32_t){m.finish_service(c,status);});};
        if(block)return usse_free(m,c,patcher,vertex,block,host);
        host(m,c,0);
    };
}

uint32_t create_vertex_program(Machine& m,Cpu& c,uint32_t patcher,uint32_t record,uint32_t attributes,uint32_t count,uint32_t streams,uint32_t stream_count,uint32_t output){
    if(!patcher||!record||!output)return 0x805b0004;
    if(m.read(record+24,4)!=patcher)return 0x805b0003;
    const uint32_t program=m.read(record,4),flags=m.read(program+20,4);
    if(flags&1)return 0x805b0003;
    if(!count){if(stream_count)return 0x805b0003;}
    else{
        if(!attributes)return 0x805b0004;
        if(!stream_count)return 0x805b0003;
        if(!streams)return 0x805b0004;
    }
    const bool checked=!(sdk_compatibility(m)&32);
    if(checked&&count){
        if(stream_count>16||count>16)return 0x805b0003;
        for(uint32_t i=0;i<stream_count;i++)if(m.read(streams+4*i+2,2)>3)return 0x805b0003;
        for(uint32_t i=0;i<count;i++){
            const uint32_t a=attributes+8*i,format=m.read(a+4,1),components=m.read(a+5,1),reg=m.read(a+6,2);
            if(m.read(a,2)>=stream_count||format>10||components-1u>(format==10?63u:3u)||reg>63||reg+components>64)return 0x805b0003;
        }
    }
    // Zero-length layouts may pass null arrays.
    auto same=[&](uint32_t a,uint32_t b,uint32_t n){return !n||std::equal(m.ptr(a,n),m.ptr(a,n)+n,m.ptr(b,n));};
    for(uint32_t object=m.read(record+16,4);object;object=m.read(object+116,4)){
        if(m.read(object+92,4)!=count||m.read(object+100,4)!=stream_count)continue;
        if(!same(attributes,m.read(object+88,4),8*count)||!same(streams,m.read(object+96,4),4*stream_count))continue;
        m.write(object+104,m.read(object+104,4)+1,4);m.write(output,object,4);
        return 0;
    }
    const uint32_t pds_sizes=pds_vertex_sizes(m,count,streams,stream_count,(flags>>17)&1,(flags>>18)&1);
    const uint32_t host_size=(pds_sizes>>16)+15+4*(stream_count+30)+16*count;
    const uint32_t usse_size=align16(8*attribute_conversions(m,program,attributes,count))+8*(m.read(program+60,4)+2)+usse_tail_size(m,c,program);
    const bool unaligned_ok=sdk_compatibility(m)&8;
    m.ptr(output,4,true);
    host_alloc(m,c,patcher,host_size,[=](Machine& m,Cpu& c,uint32_t object){
        if(!object)return m.finish_service(c,0x805b0021);
        if(!unaligned_ok&&object%4)return fail_program(patcher,true,object,0,0x805b0005)(m,c,0);
        usse_alloc(m,c,patcher,true,usse_size,[=](Machine& m,Cpu& c,uint32_t block,uint32_t offset){
            if(!block)return fail_program(patcher,true,object,0,0x805b0023)(m,c,0);
            if(!unaligned_ok&&block%16)return fail_program(patcher,true,object,block,0x805b0005)(m,c,0);
            if((offset>>24)>3&&(offset>>24)!=8)return fail_program(patcher,true,object,block,0x805b0004)(m,c,0);
            // Generated PDS fetch and patched USSE code are not reproduced; the GPU runs the prepared GXP.
            std::memset(m.ptr(object,120,true),0,120);
            const uint32_t copies=object+120;
            if(count)std::memcpy(m.ptr(copies,8*count,true),m.ptr(attributes,8*count),8*count);
            if(stream_count)std::memcpy(m.ptr(copies+8*count,4*stream_count,true),m.ptr(streams,4*stream_count),4*stream_count);
            uint32_t stream_mask=0;for(uint32_t i=0;i<count;i++)stream_mask|=1u<<m.read(attributes+8*i,2);
            const uint32_t control=m.read(program+96,4)?(m.read(program+92,4)?0x7c0:0x740):(m.read(program+92,4)?0x780:0x700);
            const std::pair<uint32_t,uint32_t> fields[]={{0,program},{28,control},{36,pds_sizes},{44,stream_mask},{48,copies+8*count+4*stream_count},
                {52,count},{56,m.read(record+4,4)},{60,m.read(record+8,4)},{64,m.read(record+12,4)},{76,host_size},{80,block},
                {84,usse_size},{88,copies},{92,count},{96,copies+8*count},{100,stream_count},{104,1},{108,patcher},{112,record},
                {116,m.read(record+16,4)}};
            for(auto [at,value]:fields)m.write(object+at,value,4);
            m.write(record+16,object,4);
            m.write(patcher+host_allocated,m.read(patcher+host_allocated,4)+host_size,4);
            m.write(patcher+0x8c,m.read(patcher+0x8c,4)+usse_size,4);
            m.write(output,object,4);m.finish_service(c,0);
        });
    });
    return 0;
}

// SceGxm 3.74 0x81010120: PDS bytes iterating the fragment inputs.
uint32_t pds_fragment_size(Machine& m,uint32_t table,uint32_t count){
    if(!count)return 24;
    uint32_t a=3,b=2;
    for(uint32_t i=0;i<count;i++){bool none=(m.read(table+16*i,4)&15)==15;b+=none?1:2;a+=none?1:5;}
    return 4*(((a+3)&~3u)+b);
}

uint32_t create_fragment_program(Machine& m,Cpu& c,uint32_t patcher,uint32_t record,uint32_t format,uint32_t msaa,uint32_t blend,uint32_t vertex,uint32_t output){
    if(!patcher||!record||!output)return 0x805b0004;
    if(m.read(record+24,4)!=patcher)return 0x805b0003;
    const uint32_t program=m.read(record,4),flags=m.read(program+20,4);
    if(!(flags&1))return 0x805b0003;
    if(!(sdk_compatibility(m)&0x2000)&&(format>8||msaa>2))return 0x805b0003;
    // SceGxm 3.74 0x81016d84: native color programs (0x40) ignore the blend info, and 0x8101ee1c skips the output
    // conversion. Those that read the stored color (0x80) must have been compiled for the MSAA mode (0x300).
    const bool native=flags&0x40;
    if(native){
        if((flags&0x80)&&(msaa==0?(flags&0x300)!=0:msaa==1?!(flags&0x300):msaa==2?!(flags&0x200):false))return 0x805b0003;
        blend=0;
        if((flags&0x2080)==0x2000)msaa=0;
    }
    // A program that writes no color (0x10000, 0x81016db4) ignores the blend too, and so does its output conversion
    // (0x8101ee1c tests both flags at once).
    const bool uncolored=!native&&flags&0x10000,unconverted=native||uncolored;
    if(uncolored)blend=0;
    const bool native_msaa=uncolored||(native&&(flags&0x2080)!=0x2000);
    // SceGxm 3.74 0x81017058/0x810174bc/0x81017670: a blend whose color and alpha both keep
    // the source (func NONE, or ADD/SUBTRACT with ONE and ZERO) under the full mask takes the
    // path of a null one. A kept blend reads the destination unless both parts ignore it
    // (0x8101709c/0x8101752c/0x8101754c); only then is the MSAA mode part of the variant.
    uint32_t info=blend?m.read(blend,4):0;
    auto field=[&](unsigned shift){return (info>>shift)&15;};
    auto keeps=[](uint32_t func,uint32_t src,uint32_t dst){return !func||((func==1||func==2)&&src==1&&dst==0);};
    auto ignores=[](uint32_t func,uint32_t src,uint32_t dst){return !func||(src<=5&&dst==0);};
    if(blend&&(info&0xff)==15&&keeps(field(8),field(16),field(20))&&keeps(field(12),field(24),field(28)))blend=0;
    const bool reads_destination=blend&&((info&0xff)!=15||!ignores(field(8),field(16),field(20))||!ignores(field(12),field(24),field(28)));
    const uint32_t variant_msaa=reads_destination||native_msaa?msaa:0;
    if(sdk_compatibility(m)&0x40)m.fault(c.r[15],0,"GXM legacy varying routing is not audited");
    // Varying routing (10 bytes) from the supplied program's word at varyings+20.
    std::array<uint8_t,10> routing{0,1,2,3,4,5,6,7,8,9};
    if(vertex){
        const uint32_t word=m.read(vertex+44+m.read(vertex+44,4)+20,4);uint8_t next=0;
        for(unsigned i=0;i<10;i++)routing[i]=((word>>(3*i))&7)?next++:9;
    }
    const uint32_t varyings=program+44+m.read(program+44,4);
    // SceGxm 3.74 0x8100f27c: output register (type,count) per SceGxmOutputRegisterFormat.
    static constexpr uint8_t output_types[9][2]={{9,0},{7,4},{8,4},{5,2},{6,2},{1,4},{1,2},{0,2},{0,1}};
    uint32_t conversion=unconverted?(flags>>2)&1:1;
    if(format&&!unconverted){
        const uint32_t type=m.read(varyings+10,1),components=m.read(varyings+11,1);
        const auto [new_type,new_components]=output_types[format];
        if(!(new_components<=components&&new_type==type)){
            if(components!=4||type!=1)return 0x805b0003;
            conversion=2;
        }
    }
    // SceGxm 3.74 0x8101edd0/0x81003a90: blend operations after the output conversion.
    uint32_t blending=0;
    if(blend){
        const uint32_t color_func=field(8),alpha_func=field(12);
        if((info&0xf0)||color_func>5||alpha_func>5||field(16)>11||field(20)>11||field(24)>11||field(28)>11)return 0x805b0003;
        if((color_func==4||color_func==5)&&((info>>16)&0xff)!=0x11)return 0x805b0003;
        if((alpha_func==4||alpha_func==5)&&(info>>24)!=0x11)return 0x805b0003;
        const uint32_t type=format?output_types[format][0]:m.read(varyings+10,1),components=format?output_types[format][1]:m.read(varyings+11,1);
        if((type!=7&&type!=1)||components!=4)return 0x805b0009;
        if(type==1)m.fault(c.r[15],info,"GXM blend code generation for F16 output registers (0x810025c8) is not audited");
        // UCHAR4: one sum-of-products operation, and one more for a partial write mask.
        blending=(((info>>8)&0xff)!=0)+((info&0xff)!=15)+(reads_destination&&variant_msaa);
    }
    const uint32_t generated=m.read(program+60,4)+conversion+blending+6;
    const uint32_t inputs=m.read(varyings+12,2),relative=m.read(varyings+16,4),uniforms=m.read(varyings+14,2);
    const uint32_t host_size=pds_fragment_size(m,relative?varyings+16+relative:0,inputs)+15+4*(uniforms+32)+(blend?4:0);
    // 0x81016f24/0x81016fb4: a variant matches routing, format, the blend bytes and, when the
    // blend reads the destination, the MSAA mode.
    for(uint32_t object=m.read(record+20,4);object;object=m.read(object+124,4)){
        if(!std::equal(routing.begin(),routing.end(),m.ptr(object+88,10))||m.read(object+100,4)!=format)continue;
        const uint32_t stored=m.read(object+104,4);
        if(bool(stored)!=bool(blend)||(blend&&m.read(stored,4)!=info)||((reads_destination||native_msaa)&&m.read(object+108,4)!=msaa))continue;
        m.write(object+112,m.read(object+112,4)+1,4);m.write(output,object,4);
        return 0;
    }
    const uint32_t usse_size=align16(8*generated)+usse_tail_size(m,c,program);
    const bool unaligned_ok=sdk_compatibility(m)&8;
    m.ptr(output,4,true);
    host_alloc(m,c,patcher,host_size,[=](Machine& m,Cpu& c,uint32_t object){
        if(!object)return m.finish_service(c,0x805b0021);
        if(!unaligned_ok&&object%4)return fail_program(patcher,false,object,0,0x805b0005)(m,c,0);
        usse_alloc(m,c,patcher,false,usse_size,[=](Machine& m,Cpu& c,uint32_t block,uint32_t offset){
            if(!block)return fail_program(patcher,false,object,0,0x805b0023)(m,c,0);
            if(!unaligned_ok&&block%16)return fail_program(patcher,false,object,block,0x805b0005)(m,c,0);
            if((offset>>24)!=9&&(offset>>24)-4>3)return fail_program(patcher,false,object,block,0x805b0004)(m,c,0);
            std::memset(m.ptr(object,128,true),0,128);
            std::memcpy(m.ptr(object+88,10,true),routing.data(),10);
            // 0x81017230: the blend info is copied after the header and the uniform words.
            const uint32_t copy=blend?object+128+4*uniforms:0;
            if(copy)m.write(copy,info,4);
            const std::pair<uint32_t,uint32_t> fields[]={{0,program},{76,host_size},{80,block},{84,usse_size},{100,format},
                {104,copy},{108,variant_msaa},{112,1},{116,patcher},{120,record},{124,m.read(record+20,4)}};
            for(auto [at,value]:fields)m.write(object+at,value,4);
            m.write(record+20,object,4);
            m.write(patcher+host_allocated,m.read(patcher+host_allocated,4)+host_size,4);
            m.write(patcher+0x90,m.read(patcher+0x90,4)+usse_size,4);
            m.write(output,object,4);m.finish_service(c,0);
        });
    });
    return 0;
}

// SceGxm 3.74 0x810186f0/0x810187f4: drop one reference; the last one unlinks and frees.
uint32_t release_program(Machine& m,Cpu& c,uint32_t patcher,uint32_t object,bool vertex){
    if(!patcher||!object)return 0x805b0004;
    const uint32_t base=vertex?104:112,head=vertex?16:20,next=vertex?116:124;
    if(m.read(object+base+4,4)!=patcher)return 0x805b0003;
    const uint32_t references=m.read(object+base,4)-1;
    m.write(object+base,references,4);
    if(references)return 0;
    const uint32_t record=m.read(object+base+8,4);
    uint32_t link=record+head;
    while(m.read(link,4)&&m.read(link,4)!=object)link=m.read(link,4)+next;
    if(!m.read(link,4))return 0x805b0003;
    m.write(link,m.read(object+next,4),4);
    m.write(patcher+host_allocated,m.read(patcher+host_allocated,4)-m.read(object+76,4),4);
    const uint32_t usse=vertex?0x8c:0x90;
    m.write(patcher+usse,m.read(patcher+usse,4)-m.read(object+84,4),4);
    Done host=[=](Machine& m,Cpu& c,uint32_t){host_free(m,c,patcher,object,[](Machine& m,Cpu& c,uint32_t){m.finish_service(c,0);});};
    if(const uint32_t block=m.read(object+80,4)){
        if(m.read(patcher+(vertex?28:40),4))m.fault(c.r[15],patcher,"guest USSE free callbacks are not implemented");
        usse_free(m,c,patcher,vertex,block,host);
    }else host(m,c,0);
    return 0;
}

uint32_t register_program(Machine& m,Cpu& c,uint32_t patcher,uint32_t program,uint32_t output){
    if(!patcher||!program||!output)return 0x805b0004;
    Import check{0,0,0,"sceGxmProgramCheck"};
    Cpu probe=c;probe.r[0]=program;
    if(auto status=m.gxm.service(m,probe,check))return status;
    m.ptr(program,0x6c);m.ptr(output,4,true);
    host_alloc(m,c,patcher,record_size,[=](Machine& m,Cpu& c,uint32_t record){
        if(!record)return m.finish_service(c,0x805b0021);
        const bool unaligned_ok=sdk_compatibility(m)&8;
        auto fail=[=](Machine& m,Cpu& c,uint32_t){m.finish_service(c,0x805b0005);};
        if(!unaligned_ok&&record%4)return host_free(m,c,patcher,record,fail);
        m.write(record,program,4);
        auto link=[=](Machine& m,Cpu& c,uint32_t){
            m.write(patcher+buffer_allocated,m.read(patcher+buffer_allocated,4)+
                4*(m.read(program+0x50,4)+m.read(program+0x58,4)+m.read(program+0x54,4)),4);
            m.write(record+24,patcher,4);m.write(record+16,0,4);m.write(record+20,0,4);
            const uint32_t sentinel=m.read(patcher+0x30,4),next=m.read(sentinel+32,4);
            m.write(record+28,sentinel,4);m.write(record+32,next,4);
            m.write(sentinel+32,record,4);m.write(next+28,record,4);
            m.write(patcher+host_allocated,m.read(patcher+host_allocated,4)+record_size,4);
            m.write(output,record,4);m.finish_service(c,0);
        };
        // Allocation failures release the buffers already stored, newest first.
        auto unwind=[=](uint32_t status,unsigned stored){
            return [=](Machine& m,Cpu& c,uint32_t){
                Done release=[=](Machine& m,Cpu& c,uint32_t){
                    host_free(m,c,patcher,record,[=](Machine& m,Cpu& c,uint32_t){m.finish_service(c,status);});
                };
                for(uint32_t offset=4;offset<4+4*stored;offset+=4)release=[=](Machine& m,Cpu& c,uint32_t){
                    const uint32_t block=m.read(record+offset,4);
                    if(!block)return release(m,c,0);
                    buffer_free(m,c,patcher,block,release);
                };
                release(m,c,0);
            };
        };
        auto table=[=](uint32_t count_offset,uint32_t field,unsigned stored,bool literals,Done next){
            return [=](Machine& m,Cpu& c,uint32_t){
                const uint32_t count=m.read(program+count_offset,4);
                if(!count){m.write(record+field,0,4);return next(m,c,0);}
                if(count>0x40000)m.fault(c.r[15],count,"GXP buffer table exceeds supported size");
                buffer_alloc(m,c,patcher,count*4,[=](Machine& m,Cpu& c,uint32_t block){
                    if(!block)return unwind(0x805b0022,stored)(m,c,0);
                    if(!unaligned_ok&&block%4){
                        return buffer_free(m,c,patcher,block,unwind(0x805b0005,stored));
                    }
                    m.write(record+field,block,4);
                    if(literals){
                        const uint32_t relative=m.read(program+0x68,4);
                        const uint32_t source=relative?program+0x68+relative:0;
                        auto output=m.ptr(block,count*4,true);
                        std::memcpy(output,m.ptr(source,count*4),count*4);
                    }
                    next(m,c,0);
                });
            };
        };
        table(0x58,4,0,true,table(0x50,8,1,false,table(0x54,12,2,false,link)))(m,c,0);
    });
    return 0;
}
}

uint32_t gxm_patcher_service(Machine& m,Cpu& c,const Import& im) {
    const std::string_view name=im.name;
    const uint32_t a=c.r[0],b=c.r[1],d=c.r[2];
    if(name=="sceGxmShaderPatcherCreate")return create(m,c,a,b);
    if(name=="sceGxmShaderPatcherRegisterProgram")return register_program(m,c,a,b,d);
    if(name=="sceGxmShaderPatcherGetProgramFromId")return a?m.read(a,4):0;
    auto stack=[&](unsigned i){return m.read(c.r[13]+4*i,4);};
    if(name=="sceGxmShaderPatcherCreateVertexProgram")return create_vertex_program(m,c,a,b,d,c.r[3],stack(0),stack(1),stack(2));
    if(name=="sceGxmShaderPatcherCreateFragmentProgram")return create_fragment_program(m,c,a,b,d,c.r[3],stack(0),stack(1),stack(2));
    if(name=="sceGxmShaderPatcherReleaseVertexProgram")return release_program(m,c,a,b,true);
    if(name=="sceGxmShaderPatcherReleaseFragmentProgram")return release_program(m,c,a,b,false);
    if(name=="sceGxmShaderPatcherUnregisterProgram") {
        if(!a||!b)return 0x805b0004;
        if(m.read(b+24,4)!=a)return 0x805b0003;
        if(m.read(b+16,4)||m.read(b+20,4))return 0x805b000c;
        release_record(m,c,a,b,[](Machine& m,Cpu& c,uint32_t){m.finish_service(c,0);});
        return 0;
    }
    if(name=="sceGxmShaderPatcherDestroy") {
        if(!a)return 0x805b0004;
        destroy_records(m,c,a);
        return 0;
    }
    m.fault(c.r[15],im.nid,("unimplemented GXM shader patcher operation: "+im.name).c_str());
}
}
