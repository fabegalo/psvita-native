// SceAudiodec of a game process, after SceAvcodec 3.74 (the user library avcodec_us only forwards to these system
// calls). The codec processor's part is the MIT ATRAC9 decoder in third_party/libatrac9 and the Apache-2.0 AAC decoder in
// third_party/libxaac.
#include "aac_decoder.h"
#include "at9_decoder.h"
#include "kernel_objects.hpp"
#include <algorithm>
#include <cstring>
namespace psvn {
namespace {
constexpr uint32_t atrac9=0x1003,aac=0x1005,control_size=40,aac_context=0x18000,aac_input=1536;
using Decoder=KernelObjects::Process::At9Decoder;
using AacDecoder=KernelObjects::Process::AacDecoder;

// 0x81027790: the 139 stream configurations that the firmware accepts, first to last byte.
constexpr uint32_t configurations[]={
    0xfe1002f0,0xfe1003f0,0xfe1004f0,0xfe1005f0,0xfe1006f0,0xfe1007f0,0xfe1205f0,0xfe1405f0,0xfe1207f0,0xfe1407f0,
    0xfe1209f0,0xfe1409f0,0xfe120bf0,0xfe140bf0,0xfe120df0,0xfe140df0,0xfe120ff0,0xfe140ff0,0xfe1002e0,0xfe1003e0,
    0xfe1004e0,0xfe1005e0,0xfe1006e0,0xfe1007e0,0xfe1205e0,0xfe1405e0,0xfe1207e0,0xfe1407e0,0xfe1209e0,0xfe1409e0,
    0xfe120be0,0xfe140be0,0xfe120de0,0xfe140de0,0xfe120fe0,0xfe140fe0,0xfe1007e8,0xfe1207e8,0xfe1407e8,0xfe1208e0,
    0xfe1408e0,0xfe1208f0,0xfe1408f0,0xfe121ff0,0xfe141ff0,0xfe4002f0,0xfe4003f0,0xfe4004f0,0xfe4005f0,0xfe4006f0,
    0xfe4007f0,0xfe4205f0,0xfe4405f0,0xfe4207f0,0xfe4407f0,0xfe4209f0,0xfe4409f0,0xfe420bf0,0xfe440bf0,0xfe420df0,
    0xfe440df0,0xfe420ff0,0xfe440ff0,0xfe4002e0,0xfe4003e0,0xfe4004e0,0xfe4005e0,0xfe4006e0,0xfe4007e0,0xfe4205e0,
    0xfe4405e0,0xfe4207e0,0xfe4407e0,0xfe4209e0,0xfe4409e0,0xfe420be0,0xfe440be0,0xfe420de0,0xfe440de0,0xfe420fe0,
    0xfe440fe0,0xfe4009f0,0xfe4409f0,0xfe420af0,0xfe400fe0,0xfe400fe8,0xfe400ff0,0xfe420fe8,0xfe440fe8,0xfe4213e0,
    0xfe4213f0,0xfe421ff0,0xfe441ff0,0xfe7002f0,0xfe7003f0,0xfe7004f0,0xfe7005f0,0xfe7006f0,0xfe7007f0,0xfe7205f0,
    0xfe7405f0,0xfe7207f0,0xfe7407f0,0xfe7209f0,0xfe7409f0,0xfe720bf0,0xfe740bf0,0xfe720df0,0xfe740df0,0xfe720ff0,
    0xfe740ff0,0xfe7002e0,0xfe7003e0,0xfe7004e0,0xfe7005e0,0xfe7006e0,0xfe7007e0,0xfe7205e0,0xfe7405e0,0xfe7207e0,
    0xfe7407e0,0xfe7209e0,0xfe7409e0,0xfe720be0,0xfe740be0,0xfe720de0,0xfe740de0,0xfe720fe0,0xfe740fe0,0xfe700ff0,
    0xfe701fe0,0xfe701fe8,0xfe701ff0,0xfe721fe0,0xfe721fe8,0xfe721ff0,0xfe741fe0,0xfe741fe8,0xfe741ff0,
};

// SceAudiodecCtrl with its SceAudiodecInfoAt9, as 0x81000638 reads them.
struct Control {
    uint32_t address=0,handle=0,data=0,pcm=0,word_length=0,info=0,info_size=0;
    std::array<uint8_t,28> description{};
};
uint32_t read_info(Machine& m,Control& control){
    if(!control.info||(control.info&3))return 0x807f0008u;
    std::memcpy(control.description.data(),m.ptr(control.info,28),28);
    std::memcpy(&control.info_size,control.description.data(),4);
    if(control.info_size>28||(control.info_size&3))return 0x807f000du;
    return control.word_length==16?0:0x807f000cu;
}
uint32_t read_control(Machine& m,uint32_t address,Control& control){
    if(!address||(address&3))return 0x807f0008u;
    m.ptr(address,control_size,true);
    if(m.read(address,4)!=control_size)return 0x807f000du;
    control={.address=address,.handle=m.read(address+4,4),.data=m.read(address+8,4),.pcm=m.read(address+20,4),
             .word_length=m.read(address+32,4),.info=m.read(address+36,4)};
    return 0;
}
// Handle: slot, codec type << 16, bit 30 for the libraries of system processes and bit 31 for decoders in caller memory.
uint32_t find_decoder(Machine& m,std::vector<Decoder>& decoders,uint32_t address,uint32_t nid,Control& control,Decoder*& found){
    if(const uint32_t error=read_control(m,address,control))return error;
    const uint32_t type=control.handle>>16&0x3fff,slot=control.handle&0xffff;
    if(type<atrac9||type>0x1008)return 0x807f0009u;
    if(type!=atrac9)m.fault(0,nid,"audio decoder type is not implemented");
    if(const uint32_t error=read_info(m,control))return error;
    if(control.handle>>31)m.fault(0,nid,"audio decoder in caller memory is not implemented");
    if(control.handle>>30&1)return 0x807f0009u;
    if(decoders.empty())return 0x807f0005u;
    if(slot>=decoders.size())return 0x807f0009u;
    if(!decoders[slot].stream)return 0x807f000au;
    found=&decoders[slot];
    return 0;
}
void open_stream(Machine& m,uint32_t nid,Decoder& decoder,At9StreamInfo& info){
    decoder.stream={at9_decoder_create(decoder.config.data(),&info),at9_decoder_destroy};
    if(!decoder.stream)m.fault(0,nid,"ATRAC9 decoder refused a configuration that the firmware accepts");
    decoder.data_left=decoder.frames_left=0;
}
// 0x8100100c, then 0x8100424c under the library's lock.
uint32_t create(Machine& m,std::vector<Decoder>& decoders,uint32_t address,uint32_t type,uint32_t nid){
    if(type==0x1007)return 0x807f000eu;
    Control control;
    if(const uint32_t error=read_control(m,address,control))return error;
    if(type<atrac9||type>0x1008)return 0x807f0001u;
    if(type!=atrac9)m.fault(0,nid,"audio decoder type is not implemented");
    if(const uint32_t error=read_info(m,control))return error;
    const auto& config=control.description;
    const uint32_t key=uint32_t(config[4])<<24|uint32_t(config[5])<<16|uint32_t(config[6])<<8|config[7];
    if(std::find(std::begin(configurations),std::end(configurations),key)==std::end(configurations))return 0x807f2000u;
    if(m.process_budget!=ProcessBudget::full_game)return 0x807f000eu;
    Decoder next;std::copy_n(config.begin()+4,4,next.config.begin());
    At9StreamInfo info{};open_stream(m,nid,next,info);
    if(info.channels>2||info.superframe_bytes>1024)return 0x807f2000u; // 0x81001240, 0x810012ca
    if(decoders.empty())return 0x807f0005u;
    const auto slot=std::find_if(decoders.begin(),decoders.end(),[](const Decoder& decoder){return !decoder.stream;});
    if(slot==decoders.end())return 0x807f0007u;
    uint32_t channels=info.channels;for(const auto& decoder:decoders)if(decoder.stream)channels+=decoder.channels;
    if(channels>decoders.size())return 0x807f000bu; // 0x810042b2
    next.channels=info.channels;next.superframe=info.superframe_bytes;next.frames=info.superframe_frames;
    next.frame_pcm=info.channels*info.frame_samples*2; // 0x810002a0
    // shortcut: the codec processor fills the bit rate; its unit, bits per second, is inferred from the field's name.
    const uint32_t bit_rate=uint32_t(uint64_t(info.superframe_bytes)*8*info.sampling_rate/(info.frame_samples*info.superframe_frames));
    const uint32_t described[]={info.channels,bit_rate,info.sampling_rate,info.superframe_bytes,info.superframe_frames};
    for(uint32_t i=0;i<5&&12+4*i<=control.info_size;i++)m.write(control.info+8+4*i,described[i],4);
    m.write(address+4,atrac9<<16|uint32_t(slot-decoders.begin()),4);
    m.write(address+16,next.superframe,4);m.write(address+28,next.frame_pcm,4);
    *slot=std::move(next);
    return 0;
}
// One frame of the stream at `data`, and the bytes that it takes. The slot counts what is left of its superframe
// (0x810049d4), whose last frame also takes the padding, so that a caller that advances by inputEsSize lands on the next one.
uint32_t decode_frame(Machine& m,Decoder& decoder,const uint8_t* source,std::array<int16_t,2*256>& pcm){
    const uint32_t available=decoder.frames_left?decoder.data_left:decoder.superframe;
    std::vector<uint8_t> data(available+AT9_DECODER_PADDING);std::memcpy(data.data(),source,available);
    uint32_t used=0;
    const int status=at9_decoder_frame(decoder.stream.get(),data.data(),pcm.data(),&used);
    // The codec processor's error codes, which sceAudiodecGetInternalError returns, are not known.
    if(status||used>available)m.fault(0,uint32_t(status),"ATRAC9 frame is damaged; the codec's error result is not audited");
    if(!decoder.frames_left)decoder.frames_left=decoder.frames;
    if(!--decoder.frames_left)used=available;
    decoder.data_left=available-used;
    return used;
}
// 0x8100221c: one frame. 0x810027a4: the frames that hold the `count` samples after the first `skipped` ones, which
// alone are written.
uint32_t decode(Machine& m,Decoder& decoder,const Control& control,uint32_t skipped,uint32_t count){
    const uint32_t sample=2*decoder.channels,samples=decoder.frame_pcm/sample;
    if(skipped>5*samples)return 0x807f0082u;
    if(count>8*samples)return 0x807f0083u;
    const uint32_t frames=(skipped+count+samples-1)/samples;
    if(!frames)m.fault(0,0,"a partial decode of no samples is not audited");
    if(!control.data)return 0x807f0008u;
    const uint32_t left=decoder.frames_left,rest=left?decoder.data_left:0;
    const uint8_t* source=m.ptr(control.data,left>=frames?rest:rest+(frames-left+decoder.frames-1)/decoder.frames*decoder.superframe);
    if(!control.pcm||(control.pcm&1))return 0x807f0008u;
    uint8_t* target=m.ptr(control.pcm,count*sample,true);
    std::array<int16_t,2*256> pcm{};uint32_t used=0;std::vector<uint8_t> decoded;
    for(uint32_t i=0;i<frames;i++){
        used+=decode_frame(m,decoder,source+used,pcm);
        const auto* bytes=reinterpret_cast<const uint8_t*>(pcm.data());decoded.insert(decoded.end(),bytes,bytes+decoder.frame_pcm);
    }
    std::memcpy(target,decoded.data()+size_t(skipped)*sample,size_t(count)*sample);
    m.write(control.address+12,used,4);m.write(control.address+24,count*sample,4);
    return 0;
}

// AAC decoders in memory of the process: SceAudiodecInfoAac is {size, ADTS, channels, sampling rate, SBR}, of which the
// last word is optional.
struct AacInfo {uint32_t channels=0,sampling_rate=0;};
uint32_t read_aac(Machine& m,uint32_t address,uint32_t nid,Control& control,AacInfo& info){
    if(const uint32_t error=read_control(m,address,control))return error;
    if(!control.info||(control.info&3))return 0x807f0008u;
    m.ptr(control.info,20,true);
    const uint32_t size=m.read(control.info,4);
    if(size>20||size<16||(size&3))return 0x807f000du;
    if(control.word_length!=16)return 0x807f000cu;
    info={m.read(control.info+8,4),m.read(control.info+12,4)};
    if(!info.channels||info.channels>2)return 0x807f3000u;
    if(m.read(control.info+4,4)||(size==20&&m.read(control.info+16,4)))m.fault(0,nid,"ADTS and SBR streams of AAC are not implemented");
    return 0;
}
// 0x8100172c, then 0x8100424c: the context belongs to a block that the process handed over to the codecs.
uint32_t create_aac(Machine& m,KernelObjects::Process& process,const uint32_t* r,uint32_t nid){
    if(r[1]==0x1007)return 0x807f000eu;
    if(!r[2])return 0x807f0008u;
    if(r[1]<atrac9||r[1]>0x1008)return 0x807f0001u;
    if(r[1]!=aac)m.fault(0,r[1],"audio decoder type in caller memory is not implemented");
    Control control;AacInfo info;
    if(const uint32_t error=read_aac(m,r[0],nid,control,info))return error;
    if(r[3]!=aac_context)return 0x807f000du; // 0x810004a0
    auto& decoders=process.aac_decoders;
    const auto slot=std::find_if(decoders.begin(),decoders.end(),[](const AacDecoder& decoder){return !decoder.stream;});
    if(slot==decoders.end())return 0x807f0007u;
    if(!is_codec_memory(process,r[2],r[3]))return 0x807f0008u;
    AacDecoder next{{aac_decoder_create(info.sampling_rate,info.channels),aac_decoder_destroy},info.channels,r[2]};
    if(!next.stream)m.fault(0,info.sampling_rate,"AAC decoder refused the sampling rate; the codec's error result is not audited");
    m.write(r[0]+4,1u<<31|aac<<16|uint32_t(slot-decoders.begin()),4);
    m.write(r[0]+16,aac_input,4);m.write(r[0]+28,info.channels*2*AAC_DECODER_FRAME_SAMPLES,4); // 0x810002d6
    *slot=std::move(next);
    return 0;
}
// 0x8100221c and 0x81001fa8, for a handle with bit 31.
uint32_t find_aac(Machine& m,std::array<AacDecoder,8>& decoders,uint32_t address,uint32_t nid,Control& control,AacDecoder*& found){
    AacInfo info;
    if(const uint32_t error=read_aac(m,address,nid,control,info))return error;
    const uint32_t slot=control.handle&0xffff;
    if(slot>=decoders.size())return 0x807f0009u;
    if(!decoders[slot].stream)return 0x807f000au;
    found=&decoders[slot];
    return 0;
}
uint32_t decode_aac(Machine& m,AacDecoder& decoder,const Control& control){
    if(!control.data)return 0x807f0008u;
    const uint8_t* source=m.ptr(control.data,aac_input);
    if(!control.pcm||(control.pcm&1))return 0x807f0008u;
    const uint32_t bytes=decoder.channels*2*AAC_DECODER_FRAME_SAMPLES;uint32_t used=0;
    uint8_t* target=m.ptr(control.pcm,bytes,true);
    std::array<int16_t,2*AAC_DECODER_FRAME_SAMPLES> pcm{};
    if(const int status=aac_decoder_frame(decoder.stream.get(),source,aac_input,pcm.data(),&used))
        m.fault(0,uint32_t(status),"AAC frame is damaged; the codec's error result is not audited");
    std::memcpy(target,pcm.data(),bytes);
    m.write(control.address+12,used,4);m.write(control.address+24,bytes,4);
    return 0;
}
// Handles of these decoders have bit 31 and the AAC type.
bool is_aac(Machine& m,uint32_t address){
    Control control;
    return !read_control(m,address,control)&&control.handle>>31&&(control.handle>>16&0x3fff)==aac;
}
}

bool audiodec_service(Machine& m,uint32_t nid,uint32_t pid,const uint32_t* r,uint32_t& result){
    auto& process=m.kernel_objects->processes.at(int(pid));auto& decoders=process.at9_decoders;
    const bool game=m.process_budget==ProcessBudget::full_game;
    Control control;Decoder* decoder=nullptr;AacDecoder* external=nullptr;
    switch(nid){
    case 0x780a3ed6u: // _sceAudiodecInitLibrary 0x81000bb4: codec type and {size 8, streams}; ATRAC9 has at most 16 (0x810008b6)
        if(!game)result=0;
        else if(r[0]==0x1007)result=0x807f000eu;
        else if(r[0]<atrac9||r[0]>0x1008)result=0x807f0001u;
        else if(!r[1]||(r[1]&3))result=0x807f0008u;
        else if(m.ptr(r[1],8,true);m.read(r[1],4)!=8)result=0x807f000du;
        else if(r[0]!=atrac9)m.fault(0,r[0],"audio decoder type is not implemented");
        else if(!decoders.empty())result=0x807f0003u;
        else if(const uint32_t count=m.read(r[1]+4,4);!count||count>16)result=0x807f0002u;
        else{decoders.resize(count);result=0;}
        return true;
    case 0x4a9cda20u: // _sceAudiodecTermLibrary 0x81000ce4
        if(!game)result=0;
        else if(r[0]<atrac9||r[0]>0x1008)result=0x807f0001u;
        else if(r[0]!=atrac9)m.fault(0,r[0],"audio decoder type is not implemented");
        else if(decoders.empty())result=0x807f0005u;
        else if(std::any_of(decoders.begin(),decoders.end(),[](const Decoder& entry){return bool(entry.stream);}))result=0x807f0006u;
        else{decoders.clear();result=0;}
        return true;
    case 0x38fe5c91u:result=create(m,decoders,r[0],r[1],nid);return true; // _sceAudiodecCreateDecoder
    case 0x5c548173u: // _sceAudiodecDeleteDecoder 0x81001a7c
        result=find_decoder(m,decoders,r[0],nid,control,decoder);
        if(!result)*decoder={};
        return true;
    case 0x7f5dd597u: // _sceAudiodecDecode
        if(is_aac(m,r[0])){
            result=find_aac(m,process.aac_decoders,r[0],nid,control,external);
            if(!result)result=decode_aac(m,*external,control);
            return true;
        }
        result=find_decoder(m,decoders,r[0],nid,control,decoder);
        if(!result)result=decode(m,*decoder,control,0,decoder->frame_pcm/(2*decoder->channels));
        return true;
    case 0xce1ab19au: // _sceAudiodecPartlyDecode
        if(is_aac(m,r[0]))m.fault(0,nid,"a partial decode of AAC is not implemented");
        result=find_decoder(m,decoders,r[0],nid,control,decoder);
        if(!result)result=decode(m,*decoder,control,r[1],r[2]);
        return true;
    case 0x914cc7a7u: // _sceAudiodecClearContext 0x8100301c: the next frame starts a superframe with no history
        result=find_decoder(m,decoders,r[0],nid,control,decoder);
        if(!result){At9StreamInfo info{};open_stream(m,nid,*decoder,info);}
        return true;
    case 0x74a9fa86u:{ // _sceAudiodecGetContextSize 0x81000d98: the size or an error
        AacInfo info;
        if(r[1]<atrac9||r[1]>0x1008)result=0x807f0001u;
        else if(r[1]!=aac)m.fault(0,r[1],"audio decoder type in caller memory is not implemented");
        else if(!(result=read_aac(m,r[0],nid,control,info)))result=aac_context; // 0x81027770, for either channel count
        return true;
    }
    case 0x82710faeu:result=create_aac(m,process,r,nid);return true; // _sceAudiodecCreateDecoderExternal
    case 0x7aa7d478u: // _sceAudiodecDeleteDecoderExternal 0x81005144: also returns the context's address
        if(!r[1])result=0x807f0008u;
        else{
            m.write(r[1],0,4);
            result=find_aac(m,process.aac_decoders,r[0],nid,control,external);
            if(!result&&!is_aac(m,r[0]))result=0x807f0009u;
            if(!result){m.write(r[1],external->context,4);*external={};}
        }
        return true;
    default:return false;
    }
}
}
