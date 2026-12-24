// SceVideodec and SceAvcdec of a game process, after SceAvcodec 3.74 (the user library avcodec_us only forwards to these
// system calls), and the memory services of SceCodecEngineWrapper. The video processor's part is the BSD-2-Clause H.264
// decoder in third_party/openh264.
#include "kernel_objects.hpp"
#include <algorithm>
#include <cstring>
namespace psvn {
namespace {
using Process=KernelObjects::Process;
constexpr uint32_t avc=0x1001,mpeg4=0x1002,picture_size=100;
constexpr uint32_t align_up(uint32_t value,uint32_t alignment){return (value+alignment-1)&~(alignment-1);}

struct Stream {uint32_t width=0,height=0,references=0;};
// 0x8101714c, and again in 0x81017210 and 0x81017544.
bool stream_allowed(const Stream& s){
    return s.width<=1920&&s.height<=1088&&!((s.width|s.height)&15)&&s.references<=16&&s.width*s.height<=921600&&
           3*s.references*s.width*s.height<=0xd2f001u;
}
// SceVideodecQueryInitInfoHwAvcdec: {size 20, width, height, references, streams}, of which the caller passes 32 bytes.
uint32_t read_library(Machine& m,uint32_t address,Stream& stream,uint32_t& streams){
    stream={m.read(address+4,4),m.read(address+8,4),m.read(address+12,4)};streams=std::max(m.read(address+16,4),1u);
    if(!stream_allowed(stream))return 0x80620802u;
    if(m.read(address,4)!=20)return 0x8062080eu;
    stream.references=std::max(stream.references,1u);
    if(stream.width<64||stream.height<64||streams>4||
       stream.references>std::min(16u,12582912u/(stream.width*stream.height*3/2)))return 0x80620802u;
    return 0;
}
// vnz_wrapper 0x8100cf70: the stream buffer and the whole of what one stream needs.
uint32_t stream_buffer(const Stream& s,uint32_t& total){
    const uint32_t frame=s.width*s.height*3/2,frames=frame*s.references;
    uint32_t work=7340032,buffer=2097152;
    if(frames<=891u<<11&&frame<=297u<<10)work=1310720,buffer=524288;
    else if(frames<=3375u<<11&&frame<=675u<<11)work=4194304,buffer=1048576;
    total=work+buffer+524288;
    return buffer;
}
uint32_t decoder_memory(const Stream& s){
    // shortcut: the firmware asks the codec processor for this size. This one is the reference frames, two more frames
    // (as its other H.264 engine adds, 0x8100ed86) and 64 bytes of motion data per macroblock of each.
    const uint32_t area=s.width*s.height;
    return align_up((area*3/2+area/4)*(std::max(s.references,1u)+2),0x40000);
}
bool library_available(const Machine& m,uint32_t pid){
    const auto& processes=m.kernel_objects->processes;
    if(processes.at(int(pid)).video_library)return false;
    return std::count_if(processes.begin(),processes.end(),[](const auto& entry){return entry.second.video_library.has_value();})<4;
}
uint32_t find_decoder(Machine& m,Process& process,uint32_t control,Process::VideoDecoder*& found){
    if(!control)return 0x80620009u;
    const uint32_t handle=m.read(control,4);
    if(!handle||!process.video_library||handle>process.video_library->decoders.size())return 0x80620002u;
    auto& decoder=process.video_library->decoders[handle-1];
    if(!decoder.stream)return 0x80620002u;
    found=&decoder;
    return 0;
}

// SceAvcdecArrayPicture {pictures returned, room, SceAvcdecPicture*[]}.
struct Pictures {uint32_t address=0,room=0,first=0;};
uint32_t read_pictures(Machine& m,uint32_t address,Pictures& pictures){
    if(!address)return 0;
    m.ptr(address,12,true);
    pictures={address,m.read(address+4,4),0};
    if(pictures.room==1){
        pictures.first=m.read(m.read(address+8,4),4);
        if(!pictures.first)return 0x80620009u;
        m.ptr(pictures.first,picture_size,true);
    }
    return pictures.room>1?0x80620002u:0;
}
// 0x81013a50 and its converter 0x81011df0.
uint32_t write_picture(Machine& m,const Process::VideoDecoder& decoder,const AvcPicture& picture,uint32_t address,uint32_t nid){
    const uint32_t type=m.read(address+4,4),pitch=m.read(address+8,4),width=m.read(address+12,4),height=m.read(address+16,4);
    if(m.read(address,4)!=picture_size)return 0x8062000eu;
    if((pitch|width|height)&15)return 0x80620005u;
    if((type&0xff)>2&&(type&0xff)!=8&&(type&0xff)!=16&&(type&0xff)!=32)return 0x80620002u;
    if(type!=32)m.fault(0,type,"video picture format is not implemented");
    if(width!=decoder.width||height!=decoder.height||pitch<width||m.read(address+44,4)||m.read(address+48,4)||
       m.read(address+52,4)||m.read(address+56,4))
        m.fault(0,nid,"scaled video picture is not implemented");
    // shortcut: the decoder reports no left or top cropping, so all of it goes to the right and the bottom.
    const uint32_t described[]={width,height,0,width-picture.width,0,height-picture.height};
    std::memset(m.ptr(address+68,32,true),0xff,32);
    m.write(address+88,0,1); // shortcut: the slice type is not known here; the firmware stores it from bit 2 on
    for(uint32_t i=0;i<6;i++)m.write(address+20+4*i,described[i],4);
    m.write(address+92,uint32_t(picture.timestamp>>32),4);m.write(address+96,uint32_t(picture.timestamp),4);
    const uint32_t destination=m.read(address+60,4);
    if(!destination||destination&0xff)return 0x80620009u;
    uint8_t* target=m.ptr(destination,pitch*height*3/2,true);
    for(uint32_t y=0;y<height;y++)std::memcpy(target+std::size_t(y)*pitch,picture.y+std::size_t(y)*picture.luma_stride,width);
    target+=std::size_t(pitch)*height;
    for(uint32_t y=0;y<height/2;y++){
        const uint8_t* cb=picture.cb+std::size_t(y)*picture.chroma_stride;const uint8_t* cr=picture.cr+std::size_t(y)*picture.chroma_stride;
        uint8_t* row=target+std::size_t(y)*pitch;
        for(uint32_t x=0;x<width/2;x++){row[2*x]=cb[x];row[2*x+1]=cr[x];}
    }
    return 0;
}
uint32_t deliver(Machine& m,const Process::VideoDecoder& decoder,const std::optional<AvcPicture>& picture,const Pictures& pictures,uint32_t nid){
    if(!picture)return 0;
    if(align_up(picture->width,16)!=decoder.width||align_up(picture->height,16)!=decoder.height)
        m.fault(0,picture->width<<16|picture->height,"video stream size differs from its decoder's");
    if(!pictures.room)m.fault(0,nid,"decoded picture without a destination is not audited");
    m.write(pictures.address,1,4);
    return write_picture(m,decoder,*picture,pictures.first,nid);
}
// _sceAvcdecDecode 0x81018c54. An access unit without data only asks for the next picture.
uint32_t decode(Machine& m,Process& process,uint32_t control,uint32_t unit,uint32_t array,uint32_t nid){
    Pictures pictures;const uint32_t error=read_pictures(m,array,pictures);
    if(!control||(!unit&&!array))return 0x80620009u;
    if(error)return error;
    Process::VideoDecoder* decoder=nullptr;
    if(const uint32_t missing=find_decoder(m,process,control,decoder))return missing;
    if(array)m.write(array,0,4);
    const uint32_t data=unit?m.read(unit+16,4):0;
    if(!data)return deliver(m,*decoder,decoder->stream->drain(),pictures,nid);
    const uint32_t size=m.read(unit+20,4);uint32_t status=0;
    const uint64_t timestamp=uint64_t(m.read(unit,4))<<32|m.read(unit+4,4);
    const auto picture=decoder->stream->decode(m.ptr(data,size),size,timestamp,status);
    // The firmware's result for each kind of damage comes from the codec processor and is not known.
    if(status)m.fault(0,status,"H.264 access unit is damaged; the codec's error result is not audited");
    return deliver(m,*decoder,picture,pictures,nid);
}
// _sceAvcdecCreateDecoder 0x81017544 -> 0x810165ec.
uint32_t create_decoder(Machine& m,Process& process,uint32_t type,uint32_t control,uint32_t query){
    if(type!=avc)return 0x80620002u;
    if(!control||!query)return 0x80620009u;
    m.ptr(control,12,true);
    const Stream stream{m.read(query,4),m.read(query+4,4),m.read(query+8,4)};
    if(!stream_allowed(stream))return 0x80620002u;
    auto& library=process.video_library;
    if(!library)return 0x8062000cu;
    const auto slot=std::find_if(library->decoders.begin(),library->decoders.end(),[](const auto& decoder){return !decoder.stream;});
    if(slot==library->decoders.end())return 0x80620008u;
    if(stream.width>library->width||stream.height>library->height||std::max(stream.references,1u)>library->references)return 0x80620002u;
    const uint32_t memory=m.read(control+4,4),size=m.read(control+8,4);
    if(!memory){
        if(m.process_budget!=ProcessBudget::full_game)return 0x80620040u;
    }else{
        if(memory&0xfffff)return 0x80620009u;
        if(!is_codec_memory(process,memory,size))m.fault(0,memory,"video frame memory outside the codec blocks is not audited");
        if(size<decoder_memory(stream))m.fault(0,size,"small video frame memory is not audited");
    }
    *slot={std::make_shared<AvcDecoder>(),stream.width,stream.height};
    m.write(control,uint32_t(slot-library->decoders.begin())+1,4);
    return 0;
}
// _sceVideodecInitLibraryWithUnmapMem 0x8100e688, with the memory checks of 0x8100bcdc.
uint32_t initialize_library(Machine& m,uint32_t pid,uint32_t type,uint32_t memory,uint32_t information){
    if(memory)m.ptr(memory,20,true);
    if(information)m.ptr(information,32);
    if(type!=avc)return 0x80620802u;
    if(!memory||!information)return 0x80620809u;
    auto& process=m.kernel_objects->processes.at(int(pid));
    Stream stream;uint32_t streams=0,needed=0;
    if(const uint32_t error=read_library(m,information,stream,streams))return error;
    if(!library_available(m,pid))return 0x80620808u;
    stream_buffer(stream,needed);needed*=streams;
    const uint32_t address=m.read(memory+12,4),size=m.read(memory+16,4);
    if(!address){
        if(m.process_budget!=ProcessBudget::full_game)return 0x80620840u;
    }else{
        if(size<needed)return 0x80620802u;
        if(address&0x3ffff)return 0x80620809u;
        if(!is_codec_memory(process,address,size))m.fault(0,address,"video library memory outside the codec blocks is not audited");
    }
    process.video_library=Process::VideoLibrary{stream.width,stream.height,stream.references,std::vector<Process::VideoDecoder>(streams)};
    return 0;
}

// SceCodecEngineWrapper. The firmware takes an open block out of the process's address space, so nothing may rely on its
// contents; the runtime leaves it mapped.
uint32_t open_block(Machine& m,Process& process,uint32_t address,uint32_t size){ // 0x81015e84
    if(!address)return 0x80600000u;
    if(address&0xff)return 0x80600002u;
    if(size&0xff)return 0x80600001u;
    const auto block=std::find_if(m.blocks.begin(),m.blocks.end(),[&](const auto& entry){
        return address>=entry.second.first&&address-entry.second.first<entry.second.second;});
    if(block==m.blocks.end())m.fault(0,address,"codec memory outside the process's blocks is not audited");
    // shortcut: the block's memory type, which must be uncached (0x80600008), is not recorded.
    if(size>block->second.second)return 0x80600001u;
    m.ptr(address,size,true);
    // 0x81002080: the heap keeps its header and eight bytes per 256 KiB in the block itself.
    if(size<60+(size>>18)*8)return 0x80600001u;
    const uint32_t id=uint32_t(m.next_id++);
    process.codec_memory[id]={address,size,{}};
    return id;
}
uint32_t allocate(Process& process,uint32_t id,uint32_t size,uint32_t alignment){ // 0x810161fc, null when it fails
    if(!size)return 0;
    if(alignment<256)alignment=256;
    if(alignment>0x100000||alignment&(alignment-1))return 0;
    const auto found=process.codec_memory.find(id);if(found==process.codec_memory.end())return 0;
    auto& memory=found->second;
    if(size>memory.size)return 0;
    size=align_up(size,256);
    // From the end of the last gap that is large enough. Allocations aligned to 256 KiB have no header before them.
    const uint32_t header=alignment<0x40000?8:0;
    uint64_t end=uint64_t(memory.base)+memory.size-60-(memory.size>>18)*8;
    for(auto next=memory.allocations.rbegin();;++next){
        const uint64_t start=next==memory.allocations.rend()?memory.base:uint64_t(next->first)+next->second;
        if(end>=size+header&&((end-size)&~uint64_t(alignment-1))>=start+header){
            const uint32_t address=uint32_t((end-size)&~uint64_t(alignment-1));
            memory.allocations.emplace(address,size);
            return address;
        }
        if(next==memory.allocations.rend())return 0;
        end=next->first-8;
    }
}
}

bool is_codec_memory(const Process& process,uint32_t address,uint32_t size){
    for(const auto& [id,memory]:process.codec_memory){
        const auto next=memory.allocations.upper_bound(address);
        if(next==memory.allocations.begin())continue;
        const auto& [start,length]=*std::prev(next);
        if(uint64_t(address)+size<=uint64_t(start)+length)return true;
    }
    return false;
}
bool videodec_service(Machine& m,uint32_t nid,uint32_t pid,const uint32_t* r,uint32_t& result){
    auto& process=m.kernel_objects->processes.at(int(pid));
    Process::VideoDecoder* decoder=nullptr;Stream stream;uint32_t count=0;
    switch(nid){
    case 0xaf9bdda7u: // _sceVideodecQueryMemSize 0x8100c8ec: codec type, information, size of the library's memory
        if(r[1])m.ptr(r[1],32);
        if(r[2])m.write(r[2],0,4);
        if(r[0]!=avc)result=0x80620802u;
        else if(!r[1]||!r[2])result=0x80620809u;
        else if(!(result=read_library(m,r[1],stream,count))){
            if(!library_available(m,pid))result=0x80620808u;
            else{uint32_t total=0;stream_buffer(stream,total);m.write(r[2],total*count,4);}
        }
        return true;
    case 0x3a8f0e2bu: // _sceVideodecInitLibraryWithUnmapMem
        result=initialize_library(m,pid,r[0],r[1],r[2]);
        return true;
    case 0x07b26b00u: // _sceVideodecTermLibrary 0x8100be08; the remaining decoders go with it
        if(r[0]==mpeg4)m.fault(0,nid,"MPEG-4 video library is not implemented");
        result=r[0]!=avc?0x80620802u:process.video_library?0:0x8062080cu;
        if(!result)process.video_library.reset();
        return true;
    case 0x0b47ebc1u: // _sceAvcdecQueryDecoderMemSize 0x81017210
        if(r[1])m.ptr(r[1],12);
        if(r[2])m.write(r[2],0,4);
        if(r[0]!=avc)result=0x80620002u;
        else if(!r[1]||!r[2])result=0x80620009u;
        else{
            stream={m.read(r[1],4),m.read(r[1]+4,4),m.read(r[1]+8,4)};
            // vnz_wrapper 0x81008378 also refuses streams below 64x64.
            result=stream_allowed(stream)&&stream.width>=64&&stream.height>=64?0:0x80620002u;
            if(!result)m.write(r[2],decoder_memory(stream),4);
        }
        return true;
    case 0x95ef1a0cu:result=create_decoder(m,process,r[0],r[1],r[2]);return true; // _sceAvcdecCreateDecoder
    case 0x1fad5c13u: // _sceAvcdecDeleteDecoder 0x8101791c
        result=find_decoder(m,process,r[0],decoder);
        if(!result)*decoder={};
        return true;
    case 0x9d576e7eu: // _sceAvcdecDecodeAvailableSize 0x81017bc0
        result=find_decoder(m,process,r[0],decoder);
        if(!result){
            // vnz_wrapper 0x81008b94: the free part of the stream buffer, which is always empty here, less 1024 bytes.
            const auto& library=*process.video_library;uint32_t total=0;
            const uint32_t area=decoder->width*decoder->height;
            result=std::min(stream_buffer({library.width,library.height,library.references},total)-1024,area>921600?area*3/4:675u<<10);
        }
        return true;
    case 0xcdb74e5du:result=decode(m,process,r[0],r[1],r[2],nid);return true; // _sceAvcdecDecode
    case 0xd390d6e9u:{ // _sceAvcdecDecodeStop 0x8101aac0: the next picture that is still waiting
        Pictures pictures;
        result=r[1]?read_pictures(m,r[1],pictures):0x80620009u;
        if(!result)result=find_decoder(m,process,r[0],decoder);
        if(!result){m.write(r[1],0,4);result=deliver(m,*decoder,decoder->stream->drain(),pictures,nid);}
        return true;
    }
    case 0x80c78430u: // _sceAvcdecDecodeFlush 0x8101b2c0: drops the pictures that are still waiting
        result=find_decoder(m,process,r[0],decoder);
        if(!result)while(decoder->stream->drain()){}
        return true;
    case 0xb0e654eeu:result=open_block(m,process,r[0],r[1]);return true; // _sceCodecEngineOpenUnmapMemBlock
    case 0xad30912du:{ // _sceCodecEngineCloseUnmapMemBlock 0x81016110 -> 0x81015d20, which clears the block
        const auto memory=process.codec_memory.find(r[0]);
        if(memory==process.codec_memory.end())m.fault(0,r[0],"unknown codec memory block");
        if(!memory->second.allocations.empty())m.fault(0,r[0],"closing a codec memory block in use is not audited");
        std::memset(m.ptr(memory->second.base,memory->second.size,true),0,memory->second.size);
        process.codec_memory.erase(memory);
        result=0;
        return true;
    }
    case 0x03dcbdcau:result=allocate(process,r[0],r[1],r[2]);return true; // _sceCodecEngineAllocMemoryFromUnmapMemBlock
    case 0x489ff965u:{ // _sceCodecEngineFreeMemoryFromUnmapMemBlock 0x810162fc
        const auto memory=process.codec_memory.find(r[0]);
        if(memory==process.codec_memory.end())m.fault(0,r[0],"unknown codec memory block");
        result=memory->second.allocations.erase(r[1])?0:0x80600000u;
        return true;
    }
    default:return false;
    }
}
}
