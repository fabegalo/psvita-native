#include <psvn/runtime.hpp>
#include <iostream>
using namespace psvn;
void native_code(Machine&,Cpu&,unsigned);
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
    std::cout<<"Generated native ARM/Thumb/NEON contracts passed\n";
}catch(const std::exception&e){std::cerr<<e.what()<<"\n";return 1;}}
