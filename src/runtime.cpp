#include <psvn/runtime.hpp>
#include <algorithm>
#include <chrono>
#include <cstring>
#include <fstream>
#include <cstdio>
#include <iostream>
#include <thread>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <mmsystem.h>
#endif

namespace psvn {
bool Cpu::cond(unsigned c)const {
    bool n=cpsr>>31,z=cpsr&(1u<<30),carry=cpsr&(1u<<29),v=cpsr&(1u<<28);
    switch(c&15){case 0:return z;case 1:return !z;case 2:return carry;case 3:return !carry;
    case 4:return n;case 5:return !n;case 6:return v;case 7:return !v;case 8:return carry&&!z;
    case 9:return !carry||z;case 10:return n==v;case 11:return n!=v;case 12:return !z&&n==v;
    case 13:return z||n!=v;case 14:return true;default:return false;}
}
void Cpu::nz(uint32_t v){cpsr=(cpsr&0x3fffffffu)|(v&0x80000000u)|(v==0?0x40000000u:0);}
uint32_t Cpu::add(uint32_t a,uint32_t b,uint32_t carry,bool flags){
    uint64_t wide=uint64_t(a)+b+carry;uint32_t v=uint32_t(wide);
    if(flags){nz(v);cpsr=(cpsr&~0x30000000u)|(uint32_t(wide>>32)<<29)|(((~(a^b)&(a^v))>>3)&0x10000000u);}return v;
}
uint32_t Cpu::shift(uint32_t a,unsigned kind,unsigned n,bool flags){
    if(!n)return a;uint32_t v=0,carry=0;
    switch(kind){case 0:if(n<=32)carry=(a>>(32-n))&1;v=n<32?a<<n:0;break;
    case 1:if(n<=32)carry=(a>>(n-1))&1;v=n<32?a>>n:0;break;
    case 2:carry=n>=32?a>>31:(a>>(n-1))&1;v=n>=32?(a>>31?~0u:0u):uint32_t(int32_t(a)>>n);break;
    case 3:v=std::rotr(a,int(n&31));carry=v>>31;break;default:throw Fault("invalid shift type");}
    if(flags)cpsr=(cpsr&~(1u<<29))|(carry<<29);return v;
}
struct Host {
#ifdef _WIN32
    HWND window=nullptr;HWAVEOUT wave=nullptr;WAVEHDR header{};std::vector<int16_t> samples;
    unsigned rate=0,channels=0,frames=0;int volume[2]={32768,32768};
    std::map<int,FILE*> files;
#endif
    std::chrono::steady_clock::time_point started=std::chrono::steady_clock::now();
};
#ifdef _WIN32
static LRESULT CALLBACK wndproc(HWND w,UINT msg,WPARAM wp,LPARAM lp){
    if(msg==WM_CLOSE){DestroyWindow(w);return 0;}return DefWindowProcW(w,msg,wp,lp);
}
static void wait_audio(Machine& m,Host& h){
    auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(2000+(h.rate?uint64_t(h.frames)*1000/h.rate:0));
    while(!(h.header.dwFlags&WHDR_DONE)&&h.header.dwBufferLength){
        if(std::chrono::steady_clock::now()>deadline)throw Fault("host audio playback stalled");
        m.poll();std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}
#endif
Machine::Machine(){host=new Host;}
Machine::~Machine(){auto h=static_cast<Host*>(host);
#ifdef _WIN32
    if(h->wave){waveOutReset(h->wave);waveOutUnprepareHeader(h->wave,&h->header,sizeof(h->header));waveOutClose(h->wave);}
    if(h->window&&IsWindow(h->window))DestroyWindow(h->window);
#endif
    delete h;
}
void Machine::map(uint32_t base,uint32_t size,uint32_t flags,const uint8_t* data,uint32_t count){
    if(!size||count>size||uint64_t(base)+size>0x100000000ull)throw Fault("invalid memory mapping");
    for(auto& r:memory)if(uint64_t(base)<uint64_t(r.base)+r.size&&uint64_t(r.base)<uint64_t(base)+size)throw Fault("overlapping memory mapping");
    Region r{base,size,flags,std::vector<uint8_t>(size)};if(count)std::memcpy(r.data.data(),data,count);memory.push_back(std::move(r));
}
uint8_t* Machine::ptr(uint32_t a,uint32_t n,bool write){auto thread=threads.find(current);uint32_t pc=thread==threads.end()?0:thread->second.cpu.r[15];for(auto& r:memory)if(a>=r.base&&uint64_t(a)+n<=uint64_t(r.base)+r.size){
    if(write&&!(r.flags&2))fault(pc,a,"write to protected memory; executable changes require offline AOT invalidation");
    if(!write&&!(r.flags&4))throw Fault("memory is not readable");return r.data.data()+a-r.base;}
    fault(pc,a,"unmapped guest memory");
}
uint32_t Machine::read(uint32_t a,unsigned n){auto p=ptr(a,n);uint32_t v=0;for(unsigned j=0;j<n;j++)v|=uint32_t(p[j])<<(j*8);return v;}
void Machine::write(uint32_t a,uint32_t v,unsigned n){auto p=ptr(a,n,true);for(unsigned j=0;j<n;j++)p[j]=uint8_t(v>>(j*8));}
std::string Machine::string(uint32_t a){std::string s;for(unsigned i=0;i<4096;i++){auto c=read(a+i,1);if(!c)return s;s+=char(c);}throw Fault("guest string exceeds bound");}
uint32_t Machine::allocate(uint32_t size,uint32_t flags){if(!size||size>128*1024*1024||uint64_t(next_memory)+size>0xa0000000ull)throw Fault("allocation exceeds PCH-1000 main memory budget");auto a=next_memory;next_memory=(a+size+4095)&~4095u;map(a,size,flags);return a;}
[[noreturn]]void Machine::fault(uint32_t pc,uint32_t raw,const char* why){
    std::ofstream evidence("aot-stop.txt");evidence<<"pc=0x"<<std::hex<<pc<<" value=0x"<<raw<<" reason="<<why<<"\n";
    for(auto& module:modules)evidence<<"module_sha256="<<module.identity<<" entry=0x"<<module.entry<<"\n";
    std::cerr<<"PSVN_BLOCKED pc=0x"<<std::hex<<pc<<" value=0x"<<raw<<std::dec<<" "<<why<<"\n";
    if(threads.contains(current)){auto&r=threads.at(current).cpu.r;for(unsigned j=0;j<4;j++)std::cerr<<"r"<<j<<"=0x"<<std::hex<<r[j]<<" ";std::cerr<<"sp=0x"<<r[13]<<" lr=0x"<<r[14]<<std::dec<<" instructions="<<threads.at(current).cpu.instructions<<"\n";}
    throw Fault(why);
}
void Machine::poll(){auto h=static_cast<Host*>(host);microseconds=std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-h->started).count();
#ifdef _WIN32
    MSG msg;while(PeekMessageW(&msg,nullptr,0,0,PM_REMOVE)){TranslateMessage(&msg);DispatchMessageW(&msg);}
    if(h->window&&!IsWindow(h->window))running=false;
    buttons=0;if(h->window&&GetForegroundWindow()==h->window)for(auto [key,mask]:{std::pair<int,uint32_t>{VK_UP,16},{VK_RIGHT,32},{VK_DOWN,64},{VK_LEFT,128},{'Z',0x4000},{'X',0x2000},{'C',0x8000},{'V',0x1000},{VK_RETURN,8},{VK_SPACE,1},{'Q',256},{'E',512}})if(GetAsyncKeyState(key)&0x8000)buttons|=mask;
#endif
    if(!input_replay.empty()){buttons=0;for(auto [at,mask]:input_replay){if(at>microseconds)break;buttons=mask;}}
}
void Machine::present(){if(!framebuffer)return;auto h=static_cast<Host*>(host);
#ifdef _WIN32
    if(!h->window){WNDCLASSW wc{};wc.lpfnWndProc=wndproc;wc.hInstance=GetModuleHandleW(nullptr);wc.lpszClassName=L"psvita-native";wc.hbrBackground=static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH));RegisterClassW(&wc);
        h->window=CreateWindowW(wc.lpszClassName,L"psvita-native | original homebrew | arrows, Z/X/C/V",WS_OVERLAPPEDWINDOW,CW_USEDEFAULT,CW_USEDEFAULT,980,590,nullptr,nullptr,wc.hInstance,nullptr);if(!h->window)throw Fault("window creation failed");ShowWindow(h->window,SW_SHOW);}
    auto pixels=ptr(framebuffer,pitch*height*4);std::vector<uint32_t> rgb(width*height);
    for(unsigned y=0;y<height;y++)for(unsigned x=0;x<width;x++){auto p=pixels+(y*pitch+x)*4;rgb[y*width+x]=(uint32_t(p[0])<<16)|(uint32_t(p[1])<<8)|p[2];}
    BITMAPINFO bi{};bi.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);bi.bmiHeader.biWidth=width;bi.bmiHeader.biHeight=-int(height);bi.bmiHeader.biPlanes=1;bi.bmiHeader.biBitCount=32;
    RECT rect;GetClientRect(h->window,&rect);auto dc=GetDC(h->window);StretchDIBits(dc,0,0,rect.right,rect.bottom,0,0,width,height,rgb.data(),&bi,DIB_RGB_COLORS,SRCCOPY);ReleaseDC(h->window,dc);
#endif
    frames++;
}
bool Machine::service(Cpu& c){auto found=imports.find(c.r[15]&~1u);if(found==imports.end())return false;
    auto& im=found->second;auto& n=im.name;auto&r=c.r;uint32_t result=0;
    if(n=="sceKernelAllocMemBlock"){
        bool cdram=r[1]==0x09408060u;
        if((!cdram&&r[1]!=0x0c20d060u)||r[3]||!r[2]||r[2]%(cdram?262144:4096))fault(r[15],im.nid,"memory block type/options/alignment unsupported");
        uint32_t a;
        if(cdram){if(uint64_t(next_cdram)+r[2]>0xa8000000ull)fault(r[15],im.nid,"CDRAM allocation budget exhausted");a=next_cdram;map(a,r[2],6);next_cdram+=r[2];}
        else a=allocate(r[2]);
        int id=next_id++;blocks[id]={a,r[2]};result=id;
    }
    else if(n=="sceKernelGetMemBlockBase"){auto b=blocks.find(int(r[0]));if(b==blocks.end())fault(r[15],im.nid,"unknown memory block");write(r[1],b->second.first,4);}
    else if(n=="sceKernelFreeMemBlock"){auto b=blocks.find(int(r[0]));if(b==blocks.end())fault(r[15],im.nid,"unknown memory block");auto a=b->second.first;memory.erase(std::remove_if(memory.begin(),memory.end(),[a](auto&x){return x.base==a;}),memory.end());blocks.erase(b);}
    else if(n=="sceKernelCreateMutex"){if((r[1]&~0x2002u)||r[2]>0x7fffffffu||(!(r[1]&2)&&r[2]>1)||r[3])fault(r[15],im.nid,"mutex attributes/count unsupported");int id=next_id++;mutexes[id]={r[2]?current:0,int(r[2]),bool(r[1]&2)};result=id;}
    else if(n=="sceKernelLockMutex"||n=="sceKernelLockLwMutex"){auto&v=mutexes.at(int(r[0]));if(r[1]!=1||(v.owner&&(!v.recursive||v.owner!=current)))fault(r[15],im.nid,"mutex contention/lock contract unsupported");v.owner=current;v.count++;}
    else if(n=="sceKernelUnlockMutex"||n=="sceKernelUnlockLwMutex"){auto&v=mutexes.at(int(r[0]));if(v.owner!=current||r[1]!=1||v.count<1)fault(r[15],im.nid,"mutex ownership mismatch");if(!--v.count)v.owner=0;}
    else if(n=="sceKernelCreateLwMutex"){if((r[2]&~0x2002u)||r[3]>0x7fffffffu||(!(r[2]&2)&&r[3]>1)||read(r[13],4))fault(r[15],im.nid,"lwmutex attributes/count unsupported");auto a=r[0];mutexes[int(a)]={r[3]?current:0,int(r[3]),bool(r[2]&2)};std::memset(ptr(a,32,true),0,32);}
    else if(n=="sceKernelGetThreadId")result=current;
    else if(n=="sceKernelGetProcessId")result=1;
    else if(n=="sceKernelGetTLSAddr"){if(r[0]>=256)fault(r[15],im.nid,"TLS slot out of range");result=c.tls+r[0]*4;}
    else if(n=="sceKernelGetThreadTLSAddr"){auto t=threads.find(r[0]?int(r[0]):current);if(t==threads.end()||r[1]>=256)fault(r[15],im.nid,"TLS thread/key unsupported");result=t->second.cpu.tls+r[1]*4;}
    else if(n=="sceClibMemset"){std::memset(ptr(r[0],r[2],true),r[1]&255,r[2]);result=r[0];}
    else if(n=="sceClibMemcpy"||n=="sceClibMemmove"){auto to=ptr(r[0],r[2],true),from=ptr(r[1],r[2]);std::memmove(to,from,r[2]);result=r[0];}
    else if(n=="sceIoOpen"){
#ifdef _WIN32
        auto path=string(r[0]);if(path!="tty0:"&&path!="tty1:")fault(r[15],im.nid,"filesystem device/mount unsupported");
        auto h=static_cast<Host*>(host);result=next_id++;h->files[int(result)]=(r[1]&3)==1?stdin:stdout;
#else
        fault(r[15],im.nid,"host tty adapter unavailable");
#endif
    }
    else if(n=="sceIoWrite"){
#ifdef _WIN32
        auto h=static_cast<Host*>(host);auto f=h->files.find(int(r[0]));if(f==h->files.end())fault(r[15],im.nid,"unknown tty descriptor");result=uint32_t(std::fwrite(ptr(r[1],r[2]),1,r[2],f->second));std::fflush(f->second);
#else
        fault(r[15],im.nid,"host tty adapter unavailable");
#endif
    }
    else if(n=="sceIoClose"){
#ifdef _WIN32
        if(!static_cast<Host*>(host)->files.erase(int(r[0])))fault(r[15],im.nid,"unknown tty descriptor");
#else
        fault(r[15],im.nid,"host tty adapter unavailable");
#endif
    }
    else if(n=="sceKernelGetProcessTimeWide"||n=="sceKernelGetSystemTimeWide"){r[1]=uint32_t(microseconds>>32);result=uint32_t(microseconds);}
    else if(n=="sceKernelExitProcess"||n=="sceKernelExitDeleteThread"){threads.at(current).state=Thread::exited;running=false;result=r[0];}
    else if(n=="sceDisplaySetFrameBuf"){auto a=r[0];if(read(a,4)!=24||read(a+12,4)!=0)fault(r[15],im.nid,"unsupported framebuffer contract");framebuffer=read(a+4,4);pitch=read(a+8,4);width=read(a+16,4);height=read(a+20,4);if(width>960||height>544||pitch<width||pitch>2048)fault(r[15],im.nid,"invalid framebuffer geometry");present();}
    else if(n=="sceCtrlSetSamplingMode"){if(r[0]>2)fault(r[15],im.nid,"sampling mode unsupported");result=sampling_mode;sampling_mode=int(r[0]);}
    else if(n=="sceCtrlPeekBufferPositive"){poll();if(r[0]||r[2]<1||r[2]>64)fault(r[15],im.nid,"unsupported controller request");auto a=r[1];std::memset(ptr(a,32,true),0,32);write(a,uint32_t(microseconds),4);write(a+4,uint32_t(microseconds>>32),4);write(a+8,buttons,4);for(int j=12;j<16;j++)write(a+j,128,1);input_reads++;input_nonzero_reads+=buttons!=0;seen_buttons|=buttons;result=1;}
    else if(n=="sceAudioOutOpenPort"||n=="sceAudioOutSetConfig"){
#ifdef _WIN32
        auto h=static_cast<Host*>(host);if(n=="sceAudioOutOpenPort"&&(h->wave||r[0]>2))fault(r[15],im.nid,"audio port limit/type unsupported");
        if(n=="sceAudioOutSetConfig"&&(!h->wave||r[0]))fault(r[15],im.nid,"unknown audio port");
        auto frames=r[1]==~0u?h->frames:r[1],rate=r[2]==~0u?h->rate:r[2],channels=r[3]==~0u?h->channels:r[3]+1;
        if(frames<64||frames>65472||frames%64||channels<1||channels>2||rate<8000||rate>48000)fault(r[15],im.nid,"unsupported audio configuration");
        if(h->wave){wait_audio(*this,*h);waveOutUnprepareHeader(h->wave,&h->header,sizeof(h->header));waveOutClose(h->wave);h->wave=nullptr;}
        WAVEFORMATEX fmt{};fmt.wFormatTag=WAVE_FORMAT_PCM;fmt.nChannels=2;fmt.nSamplesPerSec=rate;fmt.wBitsPerSample=16;fmt.nBlockAlign=4;fmt.nAvgBytesPerSec=rate*4;
        if(waveOutOpen(&h->wave,WAVE_MAPPER,&fmt,0,0,CALLBACK_NULL)!=MMSYSERR_NOERROR)fault(r[15],im.nid,"host audio playback device unavailable");
        h->frames=frames;h->rate=rate;h->channels=channels;h->header={};h->samples.resize(frames*2);result=0;
#else
        fault(r[15],im.nid,"host audio adapter unavailable");
#endif
    }
    else if(n=="sceAudioOutSetVolume"){
#ifdef _WIN32
        auto h=static_cast<Host*>(host);if(!h->wave||r[0]||(r[1]&~3u))fault(r[15],im.nid,"invalid audio volume request");
        for(int j=0;j<2;j++)if(r[1]&(1u<<j)){auto v=read(r[2]+j*4,4);if(v>32768)fault(r[15],im.nid,"volume outside supported range");h->volume[j]=int(v);}
        // Guest port gain is applied to its PCM; never change the host device volume.
#else
        fault(r[15],im.nid,"host audio adapter unavailable");
#endif
    }
    else if(n=="sceAudioOutOutput"||n=="sceAudioOutReleasePort"){
#ifdef _WIN32
        auto h=static_cast<Host*>(host);if(!h->wave||r[0])fault(r[15],im.nid,"unknown audio port");
        wait_audio(*this,*h);
        if(h->header.dwBufferLength)waveOutUnprepareHeader(h->wave,&h->header,sizeof(h->header));
        if(n=="sceAudioOutReleasePort"){waveOutClose(h->wave);h->wave=nullptr;}
        else if(r[1]){auto count=h->frames*h->channels;auto input=ptr(r[1],count*2);
            for(unsigned frame=0;frame<h->frames;frame++)for(unsigned channel=0;channel<2;channel++){auto at=(frame*h->channels+(h->channels==1?0:channel))*2;int16_t sample=std::bit_cast<int16_t>(uint16_t(uint16_t(input[at])|(uint16_t(input[at+1])<<8)));nonzero_pcm+=sample!=0;h->samples[frame*2+channel]=int16_t((int32_t(sample)*h->volume[channel])>>15);}
            h->header={};h->header.lpData=reinterpret_cast<char*>(h->samples.data());h->header.dwBufferLength=h->frames*4;
            if(waveOutPrepareHeader(h->wave,&h->header,sizeof(h->header))!=MMSYSERR_NOERROR||waveOutWrite(h->wave,&h->header,sizeof(h->header))!=MMSYSERR_NOERROR)fault(r[15],im.nid,"host audio queue failed");pcm_frames+=h->frames;}
#else
        fault(r[15],im.nid,"host audio adapter unavailable");
#endif
    }
    else fault(r[15],im.nid,("unimplemented import: "+n).c_str());
    r[0]=result;r[15]=r[14];return true;
}
void Machine::run(uint32_t entry,unsigned seconds){Thread t{};t.id=1;t.priority=0x10000100;t.cpu.r[13]=allocate(1024*1024)+1024*1024-16;t.cpu.r[14]=0xfffffffdu;t.cpu.r[15]=entry;t.cpu.tls=allocate(4096);threads.emplace(1,t);
    auto until=std::chrono::steady_clock::now()+std::chrono::seconds(seconds);uint64_t last=0;
    while(running&&std::chrono::steady_clock::now()<until){poll();native(*this,threads.at(current).cpu,20000);if(microseconds-last>=16667){present();last=microseconds;}}
    auto summary=[&](std::ostream& out){out<<"bounded_session_end instructions="<<threads.at(1).cpu.instructions<<" frames="<<frames<<" pcm_frames="<<pcm_frames<<" nonzero_pcm="<<nonzero_pcm<<" input_reads="<<input_reads<<" input_nonzero_reads="<<input_nonzero_reads<<" seen_buttons=0x"<<std::hex<<seen_buttons<<std::dec<<" input_source="<<(input_replay.empty()?"keyboard":"replay")<<"\n";};
    std::ofstream receipt("session.txt");summary(receipt);summary(std::cout);
    if(framebuffer&&width&&height){std::ofstream frame("frame.ppm",std::ios::binary);frame<<"P6\n"<<width<<" "<<height<<"\n255\n";
        auto pixels=ptr(framebuffer,pitch*height*4);for(unsigned y=0;y<height;y++)for(unsigned x=0;x<width;x++)frame.write(reinterpret_cast<char*>(pixels+(y*pitch+x)*4),3);}
}
int run_app(int argc,char** argv,void(*load)(Machine&),void(*code)(Machine&,Cpu&,unsigned),uint32_t entry){try{for(auto name:{"session.txt","aot-stop.txt","frame.ppm"})std::remove(name);std::ofstream stages("runtime-stages.txt");stages<<"runtime created\n"<<std::flush;Machine m;load(m);stages<<"module loaded\n"<<std::flush;m.native=code;unsigned seconds=argc>1?unsigned(std::stoul(argv[1])):10;if(seconds>300)throw Fault("session limit is 300 seconds");
    if(argc>2){std::ifstream input(argv[2]);if(!input)throw Fault("input replay missing");uint64_t milliseconds;std::string mask;while(input>>milliseconds>>mask){if(milliseconds>300000||m.input_replay.size()>=1000||(!m.input_replay.empty()&&milliseconds*1000<m.input_replay.back().first))throw Fault("input replay outside limits/order");m.input_replay.emplace_back(milliseconds*1000,uint32_t(std::stoul(mask,nullptr,0)));}if(!input.eof())throw Fault("invalid input replay");}
    stages<<"run entered: "<<seconds<<" seconds\n"<<std::flush;m.run(entry,seconds);stages<<"run returned\n"<<std::flush;return 0;}catch(const std::exception&e){std::cerr<<"PSVN_BLOCKED: "<<e.what()<<"\n";return 3;}}
}
