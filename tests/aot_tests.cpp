#include <psvn/runtime.hpp>
#include <iostream>
#include <fstream>
#include <iterator>
using namespace psvn;
void native_code(Machine&,Cpu&,unsigned);
void reachable_code(Machine&,Cpu&,unsigned);
void split_code(Machine&,Cpu&,unsigned);
int main(){try{
    Machine m;m.map(0x3000,4096,6);m.threads.emplace(1,Thread{});
    auto&c=m.threads.at(1).cpu;c.r[15]=0x1001;c.r[13]=0x4000;c.r[7]=0x3100;
    c.v[32]=0xffffffff;c.v[33]=0xffffffff;c.tpidruro=0x90001800;
    native_code(m,c,150);
    if(c.r[4]!=0x12345678||c.r[5]!=0x89abcdef||c.r[13]!=0x4000||c.r[2]!=7||c.r[6]!=21||c.r[10]!=21)
        throw Fault("native stack, IT, multiply or halfword semantics mismatch");
    if(c.r[7]!=0x3108||m.read(0x3100,4)||m.read(0x3104,4))throw Fault("NEON register/transfer mismatch");
    if(c.r[8]!=0xffffff00||((c.cpsr>>16)&15)!=1||c.r[9]!=0x89abcd78)throw Fault("UADD8/SEL GE lane mismatch");
    if(c.r[11]!=11)throw Fault("Thumb TEQ must use XOR, not AND");
    if(c.v[0]!=0xa5a5a5a5||c.v[3]!=0xa5a5a5a5||c.v[32]!=0x56785678||c.v[35]!=0x56785678||c.v[6]!=0x89abcdef||c.v[7]!=0x89abcdef)throw Fault("NEON VDUP width/register bank mismatch");
    if(c.v[62]!=0x12345678||c.v[63]!=0x89abcdef||c.r[0]!=0x89abcdef||c.r[1]!=0x89abcdef||c.r[3]!=0x89abcdef)throw Fault("core/double register transfer mismatch");
    if(c.r[12]!=c.tpidruro)throw Fault("TPIDRURO read must use current guest thread state");
    if(m.read(0x3108,4)!=1||m.read(0x3120,4)!=0x55aa||m.read(0x3110,4)||m.read(0x3114,4)||m.read(0x3128,4)||m.read(0x312c,4)||m.read(0x3130,4)!=1)throw Fault("native exclusive transfer/status mismatch");
    if(m.exclusive_successes!=4||m.exclusive_failures!=1||m.barriers!=3)throw Fault("native monitor/barrier state mismatch");
    c.r[15]=0x80000001u;bool stopped=false;
    try{native_code(m,c,1);}catch(const Fault&){stopped=true;}
    if(!stopped)throw Fault("unknown AOT address must stop");
    c.r[15]=0x10df;stopped=false;
    try{native_code(m,c,1);}catch(const Fault&){stopped=true;}
    if(!stopped)throw Fault("WFI must not silently execute as NOP");
    c.r[15]=0x10e0;native_code(m,c,5);
    if(c.r[12]!=c.tpidruro||c.r[1]!=0||c.exclusive)throw Fault("A32 TPIDRURO/exclusive transfer mismatch");
    std::ifstream binary("contract.bin",std::ios::binary);if(!binary)throw Fault("contract input missing");
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(binary)),std::istreambuf_iterator<char>());
    Machine reached;reached.map(0x1000,uint32_t(bytes.size()),5,bytes.data(),uint32_t(bytes.size()));reached.map(0x3000,4096,6);Cpu discovered;
    discovered.r[15]=0x1001;discovered.r[13]=0x4000;discovered.r[7]=0x3100;
    reachable_code(reached,discovered,150);
    if(discovered.r[11]!=11||reached.exclusive_successes!=4)throw Fault("offline reachability lost original control flow");
    discovered.r[15]=0x10df;stopped=false;
    try{reachable_code(reached,discovered,1);}catch(const Fault& error){stopped=std::string(error.what()).find("AOT_MISS")!=std::string::npos;}
    if(!stopped)throw Fault("unreachable bytes must require explicit offline preparation");
    discovered.r[15]=0x10f5;reachable_code(reached,discovered,4);
    if(discovered.r[1]!=29)throw Fault("offline discovery lost PC-relative table branch destination");
    discovered.r[15]=0x1109;reachable_code(reached,discovered,4);
    if(discovered.r[2]!=37||discovered.r[15]!=0x1113)throw Fault("offline discovery lost negative T3 conditional branch fallthrough");
    for(auto entry:{0x1114u,0x1119u}){
        discovered.r[15]=entry;discovered.it=0;discovered.cpsr=0xf80f0000u;
        discovered.r[0]=0x010280ff;discovered.r[1]=0x02030180;
        reachable_code(reached,discovered,1);
        if(discovered.r[2]!=0x00007f7f||discovered.cpsr!=0xf80f0000u)throw Fault("UQSUB8 lane saturation or preserved flags mismatch");
    }
    Machine split;split.map(0x3000,4096,6);Cpu partitioned;
    partitioned.r[15]=0x1001;partitioned.r[14]=0x5001;partitioned.r[5]=0x12345678;
    split_code(split,partitioned,2);
    if(partitioned.r[1]!=11||partitioned.r[15]!=0x5001||partitioned.r[5]!=0x12345678)throw Fault("split native module changed execution state");
    partitioned.r[15]=0x41001;split_code(split,partitioned,1);
    if(partitioned.r[0]!=42)throw Fault("split native module lost its final translation unit");
    std::cout<<"Generated native ARM/Thumb/NEON contracts passed\n";
}catch(const std::exception&e){std::cerr<<e.what()<<"\n";return 1;}}
