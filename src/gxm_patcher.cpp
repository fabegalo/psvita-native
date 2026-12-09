#include <psvn/runtime.hpp>
#include <algorithm>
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
