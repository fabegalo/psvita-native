// SceNgsInternal of a game process, after SceNgs 3.74 (ngs.skprx). The user library libngs works on the rack structures
// described in `lay_out` and calls the kernel for objects, voice states and the update. Layouts, sizes, handles, default
// parameters and errors come from the firmware; the signal processing ran on the codec processor, whose program is not
// readable, so the effects below follow the documented meaning of their parameters (docs/architecture.md, Audio).
#include "at9_decoder.h"
#include "kernel_objects.hpp"
#include <algorithm>
#include <cmath>
#include <cstring>
#include <deque>
namespace psvn {
namespace {
constexpr uint32_t failed=0x804a0001u,invalid_param=0x804a0002u,invalid_alignment=0x804a0003u,dependency=0x804a0005u,
    out_of_assets=0x804a0006u,invalid_voice_type=0x804a000au,system_mismatch=0x804a000bu,
    invalid_handle=0x804a000cu,size_mismatch=0x804a000du,patch_not_available=0x804a000eu,type_mismatch=0x804a000fu,
    invalid_state=0x804a0010u;
constexpr uint32_t max_frames=512,rack_header=864,patch_info=20,callback_info=28;
constexpr float pi=3.14159265358979f;
enum : uint16_t {input_mixer=0x5ce0,compressor,distortion,envelope,filter,pauser,player,reverb,generator,mixer,pitch_shift,delay,
    equalizer,output,at9_player=0x5caa};
enum : uint32_t {available,active,finalizing};
using Block=std::array<std::array<float,max_frames>,2>;

// The chain of a voice, from the constructors at 0x8100e078..0x81010140. A module reads the listed modules, by default
// the one before it.
struct Stage {uint16_t id;int8_t source=-1,second=-1,out=-1;};
struct Definition {uint8_t count,inputs,outputs;uint32_t bypass;std::array<Stage,10> stages;};
constexpr std::array<Definition,18> definitions{{
    {6,0,2,0x3e,{{{at9_player},{equalizer},{envelope},{pauser},{filter,3,-1,0},{filter,3,-1,1}}}},   // simple ATRAC9
    {2,1,1,0,{{{input_mixer},{compressor,-1,-1,0}}}},
    {3,2,1,0,{{{input_mixer},{input_mixer},{compressor,0,1,0}}}},                                     // side chain
    {2,1,1,0,{{{input_mixer},{delay,-1,-1,0}}}},
    {2,1,1,0,{{{input_mixer},{distortion,-1,-1,0}}}},
    {2,1,1,0,{{{input_mixer},{envelope,-1,-1,0}}}},
    {2,1,1,0,{{{input_mixer},{equalizer,-1,-1,0}}}},
    {2,1,0,0,{{{input_mixer},{output}}}},                                                              // master
    {1,1,1,0,{{{input_mixer,-1,-1,0}}}},
    {2,1,1,0,{{{input_mixer},{pauser,-1,-1,0}}}},
    {2,1,1,0,{{{input_mixer},{pitch_shift,-1,-1,0}}}},
    {2,1,1,0,{{{input_mixer},{reverb,-1,-1,0}}}},
    {2,0,2,0,{{{player},{envelope,-1,-1,0}}}},                                                         // SAS emulation
    {6,0,2,0x3e,{{{at9_player},{envelope},{distortion},{equalizer},{filter,3,-1,0},{pauser,3,-1,1}}}}, // Scream ATRAC9
    {6,0,2,0x3e,{{{player},{envelope},{distortion},{equalizer},{filter,3,-1,0},{pauser,3,-1,1}}}},     // Scream
    {6,0,2,0x3e,{{{player},{equalizer},{envelope},{pauser},{filter,3,-1,0},{filter,3,-1,1}}}},         // simple
    {10,0,4,0x3fa,{{{player},{generator},{mixer,0,1},{equalizer},{envelope},{distortion},{equalizer,5,-1,0},{equalizer,5,-1,1},
        {equalizer,5,-1,2},{equalizer,5,-1,3}}}},                                                      // template
    {10,0,4,0x3fa,{{{at9_player},{generator},{mixer,0,1},{equalizer},{envelope},{distortion},{equalizer,5,-1,0},{equalizer,5,-1,1},
        {equalizer,5,-1,2},{equalizer,5,-1,3}}}},                                                      // ATRAC9
}};
constexpr uint32_t definition_key=0x9e28dcceu; // a definition's handle is its index under this mask

uint32_t parameter_size(uint16_t id,uint32_t channels){
    switch(id){
    case compressor:return 40; case distortion:return 32; case envelope:return 72; case filter:return 28*channels;
    case pauser:return 16; case player:return 84; case reverb:return 76; case generator:return 32; case mixer:return 24;
    case pitch_shift:return 12; case delay:return 128*channels; case equalizer:return 88*channels; case at9_player:return 96;
    default:return 0;
    }
}
uint32_t state_size(uint16_t id,uint32_t channels,uint32_t frames){
    switch(id){
    case compressor:return 16; case envelope:return 20; case player:case at9_player:return 24;
    case output:return frames*channels*2;
    default:return 0;
    }
}
bool is_source(uint16_t id){return id==player||id==at9_player;}
uint32_t bits(float value){uint32_t word;std::memcpy(&word,&value,4);return word;}
float real(uint32_t word){float value;std::memcpy(&value,&word,4);return value;}
// The parameters after sceNgsVoiceInit: preset 0 of each module. Filters repeat theirs for every channel.
std::vector<uint32_t> default_parameters(uint16_t id){
    const uint32_t one=bits(1),none=0xffffffffu,cutoff=bits(400);
    std::vector<uint32_t> words;
    auto header=[&](uint32_t size){words={0x01010000u|id,size};};
    switch(id){
    case compressor:header(40);words.insert(words.end(),{bits(.2f),bits(-6),bits(.05f),bits(.2f),0,1,1,bits(3)});break;
    case distortion:header(32);words.insert(words.end(),{bits(2),one,one,0,0,one});break;
    case envelope:
        header(72);for(int i=0;i<4;i++)words.insert(words.end(),{256,one,1});
        words.insert(words.end(),{64,1,0,none});break;
    case filter:header(24);words.insert(words.end(),{9,cutoff,one,0});break;
    case equalizer:header(72);words.insert(words.end(),{9,cutoff,one,0});for(int i=0;i<3;i++)words.insert(words.end(),{0,cutoff,one,0});break;
    case pauser:header(16);words.insert(words.end(),{32,32});break;
    case player:
        header(84);for(int i=0;i<4;i++)words.insert(words.end(),{0,0,none});
        words.insert(words.end(),{bits(-1),bits(-1),0,0,0,none,0});break;
    case at9_player:
        header(96);for(int i=0;i<4;i++)words.insert(words.end(),{0,none,i?none:0x1ffffu,0});
        words.insert(words.end(),{bits(-1),bits(-1),0,0,0x00ffffffu,0});break;
    case reverb:
        header(76);words.insert(words.end(),{0,0,one,bits(.5f),bits(-500),bits(.02f),0,bits(.04f),bits(100),bits(100),bits(5000),0,1,
            bits(100),bits(80),0,bits(-10000)});break;
    case generator:header(32);words.resize(8);break;
    case mixer:header(24);words.insert(words.end(),{one,one,32,32});break;
    case pitch_shift:header(12);words.push_back(0);break;
    case delay:
        header(128);words.insert(words.end(),{0,bits(.02f),bits(100),bits(.4f),0,1,bits(6000),0,0,bits(300),bits(.3f),0,1,bits(4000),0,0,
            bits(500),bits(.2f),0,1,bits(2000),0,0,bits(800),bits(.1f),bits(.77f),1,bits(1000),0,bits(.01f)});break;
    default:break;
    }
    return words;
}

// The 128 predictors of Vita ADPCM in units of 1/8192 (SceSas 3.74 0x81015e48). 1..4 are those of the older VAG format.
constexpr int16_t predictors[128][4]={
    {0,0,0,0},{7680,0,0,0},{14720,-6656,0,0},{12544,-7040,0,0},{15616,-7680,0,0},
    {14731,-7059,0,0},{14507,-7366,0,0},{13920,-7522,0,0},{13133,-7680,0,0},{12028,-7680,0,0},
    {10764,-7680,0,0},{9359,-7680,0,0},{7832,-7680,0,0},{6201,-7680,0,0},{4488,-7680,0,0},
    {2717,-7680,0,0},{910,-7680,0,0},{-910,-7680,0,0},{-2717,-7680,0,0},{-4488,-7680,0,0},
    {-6201,-7680,0,0},{-7832,-7680,0,0},{-9359,-7680,0,0},{-10764,-7680,0,0},{-12028,-7680,0,0},
    {-13133,-7680,0,0},{-13920,-7522,0,0},{-14507,-7366,0,0},{-14731,-7059,0,0},{5376,-9216,3328,-3072},
    {-6400,-7168,-3328,-2304},{-10496,-7424,-3584,-1024},{-167,-2722,-494,-541},{-7430,-2221,-2298,424},{-8001,-3166,-2814,289},
    {6018,-4750,2649,-1298},{3798,-6946,3875,-1216},{-8237,-2596,-2071,227},{9199,1982,-1382,-2316},{13021,-3044,-3792,1267},
    {13112,-4487,-2250,1665},{-1668,-3744,-6456,840},{7819,-4328,2111,-506},{9571,-1336,-757,487},{10032,-2562,300,199},
    {-4745,-4122,-5486,-1493},{-5896,2378,-4787,-6947},{-1193,-9117,-1237,-3114},{2783,-7108,-1575,-1447},{-7334,-2062,-2212,446},
    {6127,-2577,-315,-18},{9457,-1858,102,258},{7876,-4483,2126,-538},{-7172,-1795,-2069,482},{-7358,-2102,-2233,440},
    {-9170,-3509,-2674,-391},{-2638,-2647,-1929,-1637},{1873,9183,1860,-5746},{9214,1859,-1124,-2427},{13204,-3012,-4139,1370},
    {12437,-4792,-256,622},{-2653,-1144,-3182,-6878},{9331,-1048,-828,507},{1642,-620,-946,-4229},{4246,-7585,-533,-2259},
    {-8988,-3891,-2807,44},{-2562,-2735,-1730,-1899},{3182,-483,-714,-1421},{7937,-3844,2821,-1019},{10069,-2609,314,195},
    {8400,-3297,1551,-155},{-8529,-2775,-2432,-336},{9477,-1882,108,256},{75,-2241,-298,-6937},{-9143,-4160,-2963,5},
    {-7270,-1958,-2156,460},{-2740,3745,5936,-1089},{8993,1948,-683,-2704},{13101,-2835,-3854,1055},{9543,-1961,130,250},
    {5272,-4270,3124,-3157},{-7696,-3383,-2907,-456},{7309,2523,434,-2461},{10275,-2867,391,172},{10940,-3721,665,97},
    {24,-310,-1262,320},{-8122,-2411,-2311,-271},{-8511,-3067,-2337,163},{326,-3846,419,-933},{8895,2194,-541,-2880},
    {12073,-1876,-2017,-601},{8729,-3423,1674,-169},{12950,-3847,-3007,1946},{10038,-2570,302,198},{9385,-2757,1008,41},
    {-4720,-5006,-2852,-1161},{7869,-4326,2135,-501},{2450,-8597,1299,-2780},{10192,-2763,360,181},{11313,-4213,833,53},
    {10154,-2716,345,185},{9638,-1417,-737,482},{3854,-4554,2843,-3397},{6699,-5659,2249,-1074},{11082,-3908,728,80},
    {-1026,-9810,-805,-3462},{10396,-3746,1367,-96},{10287,988,-1915,-1437},{7953,3878,-764,-3263},{12689,-3375,-3354,2079},
    {6641,3166,231,-2089},{-2348,-7354,-1944,-4122},{9290,-4039,1885,-246},{4633,-6403,1748,-1619},{11247,-4125,802,61},
    {9807,-2284,219,222},{9736,-1536,-706,473},{8440,-3436,1562,-176},{9307,-1021,-835,509},{1698,-9025,688,-3037},
    {10214,-2791,368,179},{8390,3248,-758,-2989},{7201,3316,46,-2614},{-88,-7809,-538,-4571},{6193,-5189,2760,-1245},
    {12325,-1290,-3284,253},{13064,-4075,-2824,1877},{5333,2999,775,-1132}
};

struct Event {uint32_t reason,detail,pointer;};
// Four buffers with loops, decoded and resampled to the system rate.
struct Source {
    int buffer=0,loops=0;
    uint32_t position=0,samples=0,bytes=0,total_samples=0,total_bytes=0;
    std::array<std::array<int32_t,4>,2> history{};
    std::vector<std::array<float,2>> decoded;size_t taken=0;
    std::array<std::array<float,2>,4> window{};std::array<bool,4> filled{};
    double phase=0;bool primed=false,ended=false;
    std::shared_ptr<void> stream;At9StreamInfo info{};uint32_t config=0;
};
struct Biquad {float b0=1,b1=0,b2=0,a1=0,a2=0;};
struct Tail {
    struct Line {std::vector<float> data;size_t at=0;float damped=0;};
    std::array<Line,2> before;      // the input's history of each channel, for the first reflections and the late part
    std::array<Line,8> lines;
    std::array<std::array<Line,2>,2> diffusers;
    std::array<float,2> high{},low{};
};
struct ModuleState {
    Source source;
    std::array<std::array<std::array<float,2>,4>,2> memory{}; // channel, filter
    int point=0;double position=0;float height=0,release_step=0;bool releasing=false;
    std::array<float,2> level{},gain{1,1};
    std::shared_ptr<Tail> tail;
};
struct Patch {bool used=false;uint32_t rack=0,voice=0,input=0;std::array<std::array<float,2>,2> volume{};};
struct Callback {uint32_t function=0,user=0;};
struct Voice {
    uint32_t state=available,paused=0,keys=0,bypass=0;   // +8, +4 (1 while it fades out), +34 (1 key on, 2 key off), +36
    uint32_t updates=0,status=0;
    bool resumed=false,ending=false;
    std::vector<uint32_t> parameters;                    // the applied copy, in the layout of the user's block
    std::vector<ModuleState> modules;
    std::vector<uint8_t> module_states;
    std::vector<Patch> patches;                          // output, then slot
    std::vector<Callback> callbacks;Callback finished;
    std::vector<Block> inputs;
    std::deque<Event> events;
};
struct Rack {
    uint32_t definition=0,channels=0,input_patches=0,output_patches=0,user_data=0;
    uint32_t base=0,volumes=0,dirty_parameters=0,dirty_patches=0,parameters=0,parameter_stride=0,patch_infos=0,connected=0;
    uint32_t update_counts=0,module_states=0,state_stride=0,finished_infos=0,module_infos=0,release_info=0;
    std::array<uint32_t,10> parameter_offsets{},state_offsets{};
    uint32_t released=0;                                 // the callback of a release that waits for the next update
    bool releasing=false,changed=true;
    std::vector<Voice> voices;
    const Definition& description() const {return definitions[definition];}
    uint32_t slots() const {return description().outputs*output_patches;}
};
struct System {
    uint32_t max_racks=0,max_voices=0,frames=0,sdk=0,base=0,flags=0,callback_count=0;
    std::vector<std::optional<Rack>> racks;
};
struct Systems {std::array<std::optional<System>,8> systems;};

struct Voices {System* system=nullptr;Rack* rack=nullptr;Voice* voice=nullptr;uint32_t system_index=0,rack_index=0,voice_index=0;};
System* find_system(Systems& all,uint32_t handle){
    auto& slot=all.systems[handle>>29];
    return (handle&0x1fffffffu)==0x10fabfabu&&slot?&*slot:nullptr;
}
bool find_rack(Systems& all,uint32_t handle,Voices& found){
    auto& system=all.systems[handle>>29];const uint32_t index=handle>>23&63;
    if((handle&0x7fffffu)!=0x1beebau||!system||index>=system->racks.size()||!system->racks[index])return false;
    found={&*system,&*system->racks[index],nullptr,handle>>29,index,0};
    return true;
}
bool find_voice(Systems& all,uint32_t handle,Voices& found){
    if((handle&0x7fffu)!=0x5beau||!find_rack(all,(handle&0xff800000u)|0x1beebau,found))return false;
    found.voice_index=handle>>15&255;
    if(found.voice_index>=found.rack->voices.size())return false;
    found.voice=&found.rack->voices[found.voice_index];
    return true;
}
uint32_t rack_handle(uint32_t system,uint32_t rack){return system<<29|rack<<23|0x1beebau;}
uint32_t voice_handle(uint32_t system,uint32_t rack,uint32_t voice){return system<<29|rack<<23|voice<<15|0x5beau;}

// 0x81007e60
uint32_t system_size(Machine& m,uint32_t address,uint32_t& size){
    if(!address)return invalid_param;
    const uint32_t racks=m.read(address,4),voices=m.read(address+4,4),frames=m.read(address+8,4);
    if(!racks||racks>64||!voices||voices>256||frames<64||frames>max_frames||frames%64||m.read(address+12,4)!=48000||int32_t(m.read(address+16,4))<0)
        return invalid_param;
    size=(296+44*racks+24*voices+255)&~255u;
    return 0;
}
constexpr uint32_t callback_list=264; // after the flags and the 64 rack pointers of the user library

// 0x81005b90 and 0x81003b3c: the rack structure that libngs reads and the arrays after it. Returns the size of the buffer.
uint32_t lay_out(Machine* m,Rack& rack,uint32_t voices,uint32_t frames){
    const auto& definition=rack.description();const uint32_t channels=rack.channels,slots=rack.slots();
    std::array<uint32_t,216> header{};
    header={voices,slots,channels,definition.inputs,definition.count,definition.outputs,rack.output_patches,definition.count};
    uint32_t source=0;
    rack.parameter_stride=rack.state_stride=0;
    for(uint32_t i=0;i<definition.count;i++){
        const auto id=definition.stages[i].id;
        header[8+i]=i;header[40+i]=id;
        header[81+i]=rack.parameter_offsets[i]=rack.parameter_stride;header[113+i]=parameter_size(id,channels);
        header[147+i]=rack.state_offsets[i]=rack.state_stride;header[179+i]=state_size(id,channels,frames);
        rack.parameter_stride+=header[113+i];rack.state_stride+=header[179+i];
        source|=uint32_t(is_source(id));
    }
    uint32_t at=rack.base+rack_header;
    auto take=[&](uint32_t bytes){const uint32_t start=at;at+=bytes;return start;};
    header[74]=take(4);                                       // changes since the last update
    header[75]=rack.dirty_patches=take(4*voices);
    header[76]=rack.volumes=take(voices*slots*channels*8);
    header[77]=rack.dirty_parameters=take(4*voices);
    header[78]=take(4*voices);                                // locked parameters
    header[79]=rack.parameters=take(voices*rack.parameter_stride);
    header[80]=rack.parameter_stride;
    rack.patch_infos=take(voices*slots*patch_info);rack.connected=take(voices*slots*4);
    if(slots){header[145]=rack.patch_infos;header[146]=rack.connected;}
    header[72]=rack.update_counts=take(4*voices);
    header[73]=take(4*voices);                                // voice states
    rack.module_states=take(voices*rack.state_stride);
    if(rack.state_stride)header[211]=rack.module_states;
    header[212]=rack.state_stride;
    rack.finished_infos=take(callback_info*voices);rack.module_infos=take(callback_info*voices*source);rack.release_info=take(callback_info);
    if(m){
        std::memset(m->ptr(rack.base,at-rack.base,true),0,at-rack.base);
        for(uint32_t i=0;i<header.size();i++)if(header[i])m->write(rack.base+4*i,header[i],4);
    }
    return (at-rack.base+255)&~255u;
}
uint32_t read_rack(Machine& m,const System& system,uint32_t address,Rack& rack,uint32_t& voices,uint32_t& size){
    if(!address)return invalid_param;
    const uint32_t token=m.read(address,4);
    rack.definition=token^definition_key;voices=m.read(address+4,4);rack.channels=m.read(address+8,4);
    rack.input_patches=m.read(address+12,4);rack.output_patches=m.read(address+16,4);rack.user_data=m.read(address+20,4);
    if(!token||rack.definition>=definitions.size()||int32_t(voices)<=0||rack.channels-1>1||int32_t(rack.input_patches)<0||int32_t(rack.output_patches)<0)
        return invalid_param;
    uint32_t used=0;for(const auto& other:system.racks)if(other)used+=uint32_t(other->voices.size());
    if(used>256)return failed;
    if(used+voices>system.max_voices)return out_of_assets;
    if(uint64_t(rack.description().outputs)*rack.output_patches>256)return invalid_param;
    size=lay_out(nullptr,rack,voices,system.frames);
    return 0;
}
void write_parameters(Machine& m,Rack& rack,uint32_t voice,uint32_t module,uint32_t offset,const uint32_t* words,uint32_t size){
    const uint32_t at=rack.parameter_offsets[module]+offset;auto& target=rack.voices[voice];
    std::memcpy(reinterpret_cast<uint8_t*>(target.parameters.data())+at,words,size);
    std::memcpy(m.ptr(rack.parameters+voice*rack.parameter_stride+at,size,true),words,size);
}
// 0x8100a558: the defaults of every module, then the records of the preset.
uint32_t set_preset(Machine& m,Rack& rack,uint32_t index,uint32_t preset){
    auto& voice=rack.voices[index];const auto& definition=rack.description();
    voice.bypass=0;
    for(uint32_t i=0;i<definition.count;i++){
        const auto id=definition.stages[i].id;const auto words=default_parameters(id);
        const uint32_t size=uint32_t(words.size()*4),room=parameter_size(id,rack.channels);
        for(uint32_t channel=0;size&&channel<rack.channels&&(channel+1)*size<=room;channel++)write_parameters(m,rack,index,i,channel*size,words.data(),size);
    }
    if(!preset)return 0;
    uint32_t error=0;
    const uint32_t records=m.read(preset+8,4),length=m.read(preset+12,4),flags=m.read(preset+16,4),count=m.read(preset+20,4);
    if(records&&!length)return invalid_param;
    for(uint32_t at=0;records&&at<length;){
        const uint32_t record=preset+records+at,module=m.read(record,4),channel=m.read(record+4,4),id=m.read(record+8,4),size=m.read(record+12,4);
        at+=8+size;
        if(module>=definition.count){error=invalid_param;if(!size)return error;continue;}
        const uint32_t room=parameter_size(definition.stages[module].id,rack.channels);
        if((id&0xffffu)!=definition.stages[module].id){error=type_mismatch;if(!size)return error;continue;}
        if(channel!=0xffffffffu&&channel>=rack.channels){error=invalid_param;if(!size)return error;continue;}
        if(!size)return failed;
        if((channel==0xffffffffu?0:channel)>=room/size){error=failed;continue;}
        std::vector<uint32_t> words((size+3)/4);std::memcpy(words.data(),m.ptr(record+8,size),size);
        const uint32_t first=channel==0xffffffffu?0:channel,last=channel==0xffffffffu?std::min(rack.channels,room/size):channel+1;
        for(uint32_t i=first;i<last;i++)write_parameters(m,rack,index,module,i*size,words.data(),size);
    }
    if(error)return error;
    for(uint32_t i=0;flags&&i<count;i++){
        const uint32_t module=m.read(preset+flags+4*i,4);
        if(module>=definition.count)error=invalid_param;else voice.bypass|=1u<<module;
    }
    return error;
}
void remove_patch(Machine& m,Rack& rack,uint32_t voice,uint32_t slot){
    rack.voices[voice].patches[slot]={};
    m.write(rack.connected+4*(voice*rack.slots()+slot),0,4);
}
// Patches from `rack`, and patches of the system into it; one voice of it, or all with 0xffffffff.
void remove_patches(Machine& m,System& system,uint32_t rack_index,uint32_t voice_index){
    for(uint32_t r=0;r<system.racks.size();r++)if(auto& rack=system.racks[r])
        for(uint32_t v=0;v<rack->voices.size();v++)for(uint32_t slot=0;slot<rack->slots();slot++){
            const auto& patch=rack->voices[v].patches[slot];
            const bool leaves=r==rack_index&&(voice_index==0xffffffffu||v==voice_index);
            if(patch.used&&(leaves||(patch.rack==rack_index&&(voice_index==0xffffffffu||patch.voice==voice_index))))remove_patch(m,*rack,v,slot);
        }
}
bool reaches(const System& system,uint32_t from,uint32_t to){
    if(from==to)return true;
    for(const auto& voice:system.racks[from]->voices)for(const auto& patch:voice.patches)if(patch.used&&reaches(system,patch.rack,to))return true;
    return false;
}
// 0x810034cc
uint32_t create_patch(Machine& m,Systems& all,uint32_t info,uint32_t handle){
    if(!info||!handle)return invalid_param;
    std::array<uint32_t,5> words;for(uint32_t i=0;i<5;i++)words[i]=m.read(info+4*i,4);
    m.ptr(handle,4,true);
    Voices from,to;
    if(!find_voice(all,words[0],from)||!find_voice(all,words[3],to))return invalid_handle;
    if(from.system!=to.system)return system_mismatch;
    const uint32_t output_index=words[1],input=words[4];int32_t slot=int32_t(words[2]);
    if(int32_t(input)<0||int32_t(output_index)<0||slot<-1||slot>=int32_t(from.rack->output_patches))return invalid_param;
    if(output_index>=from.rack->description().outputs||input>=to.rack->description().inputs)return invalid_voice_type;
    if(from.rack->releasing||to.rack->releasing)return failed;
    auto& patches=from.voice->patches;const uint32_t first=output_index*from.rack->output_patches;
    if(slot<0){
        for(slot=0;slot<int32_t(from.rack->output_patches)&&patches[first+uint32_t(slot)].used;slot++);
        if(slot==int32_t(from.rack->output_patches))return out_of_assets;
    }else if(patches[first+uint32_t(slot)].used)return failed;
    if(reaches(*to.system,to.rack_index,from.rack_index))return dependency;
    uint32_t used=0;
    for(const auto& rack:to.system->racks)if(rack)for(const auto& voice:rack->voices)for(const auto& patch:voice.patches)
        used+=patch.used&&patch.rack==to.rack_index&&patch.voice==to.voice_index&&patch.input==input;
    if(used>=to.rack->input_patches)return out_of_assets;
    const uint32_t index=first+uint32_t(slot),place=from.voice_index*from.rack->slots()+index;
    patches[index]={true,to.rack_index,to.voice_index,input,{}};
    const uint32_t volumes=from.rack->volumes+place*from.rack->channels*8;
    for(uint32_t i=0;i<from.rack->channels*2;i++)patches[index].volume[i/2][i%2]=real(m.read(volumes+4*i,4));
    words[2]=uint32_t(slot);
    for(uint32_t i=0;i<5;i++)m.write(from.rack->patch_infos+place*patch_info+4*i,words[i],4);
    m.write(from.rack->connected+4*place,to.rack->channels,4);
    m.write(handle,from.system_index<<29|from.rack_index<<23|from.voice_index<<15|index<<7|0x5eu,4);
    return 0;
}

float decibels(float value){return std::pow(10.f,value/20);}
float millibels(uint32_t word){return std::pow(10.f,real(word)/2000);}
// One update of a voice: `frames` samples through its modules.
struct Chain {
    Machine& m;Rack& rack;Voice& voice;const uint32_t frames;

    const uint32_t* parameters(uint32_t stage) const {return voice.parameters.data()+rack.parameter_offsets[stage]/4;}
    uint8_t* module_state(uint32_t stage){return voice.module_states.data()+rack.state_offsets[stage];}
    bool bypassed(uint32_t stage) const {return voice.bypass>>stage&1;}
    int output_stage(uint32_t index) const {
        const auto& definition=rack.description();
        for(uint32_t i=0;i<definition.count;i++)if(definition.stages[i].out==int(index))return int(i);
        return -1;
    }

    void run(std::vector<Block>& stages){
        const auto& definition=rack.description();const Block silence{};
        stages.resize(definition.count);
        bool enveloped=false;std::array<uint32_t,2> lead{32,32}; // "32 sample lead in/out"
        for(uint32_t i=0;i<definition.count;i++){
            const auto id=definition.stages[i].id;const uint32_t* p=parameters(i);
            if(voice.keys&1){
                auto& state=voice.modules[i];const uint32_t samples=state.source.total_samples,bytes=state.source.total_bytes;
                state={};state.source.total_samples=samples;state.source.total_bytes=bytes;
            }
            if(id==envelope&&!bypassed(i)&&p[15])enveloped=true;
            if(id==pauser&&!bypassed(i))lead={p[2],p[3]};
        }
        const bool fade_out=voice.paused==1||(voice.state==finalizing&&!enveloped);
        uint32_t input=0;
        for(uint32_t i=0;i<definition.count;i++){
            const auto& stage=definition.stages[i];auto& target=stages[i];
            const Block& source=stage.source>=0?stages[size_t(stage.source)]:i?stages[i-1]:silence;
            const uint32_t* p=parameters(i);
            if(stage.id==input_mixer||is_source(stage.id)){
                if(stage.id==input_mixer)target=voice.inputs[input++];
                else{target={};if(!bypassed(i))play(i,stage.id,p,target);}
                for(uint32_t c=0;c<rack.channels;c++){
                    if(fade_out)for(uint32_t n=0;n<frames;n++)target[c][n]*=n<lead[1]?1-float(n)/float(lead[1]):0;
                    if(voice.resumed)for(uint32_t n=0;n<std::min(frames,lead[0]);n++)target[c][n]*=float(n)/float(lead[0]);
                }
                continue;
            }
            target=source;
            if(bypassed(i))continue;
            switch(stage.id){
            case envelope:shape(i,p,target);break;
            case filter:case equalizer:equalize(i,p,target,stage.id==filter?1:4);break;
            case compressor:compress(i,p,target,stage.second>=0?stages[size_t(stage.second)]:source);break;
            case distortion:distort(p,target);break;
            case reverb:reverberate(i,p,target);break;
            case mixer:mix(i,p,target,stages[size_t(stage.second)]);break;
            case output:write_output(i,source);break;
            case generator:target={};if(real(p[4])!=0||real(p[6])!=0)m.fault(0,stage.id,"NGS signal generator is not implemented");break;
            case pitch_shift:if(real(p[2])!=0)m.fault(0,stage.id,"NGS pitch shift is not implemented");break;
            case delay:m.fault(0,stage.id,"NGS delay is not implemented");
            default:break; // the pauser only shapes pauses
            }
        }
        if(voice.state==finalizing&&!enveloped)voice.ending=true;
    }

    // Players 0x5ce6 (PCM, ADPCM) and 0x5caa (ATRAC9): up to four linked buffers.
    struct Buffer {uint32_t data,bytes;int loops,next;uint32_t skip_start,skip_end;};
    static Buffer buffer(uint16_t id,const uint32_t* p,uint32_t index){
        const uint32_t* q=p+2+index*(id==player?3:4);const uint32_t skip=id==player?0:q[3];
        return {q[0],int32_t(q[1])>0&&q[0]?q[1]:0,int16_t(q[2]),int16_t(q[2]>>16),uint32_t(std::max<int>(0,int16_t(skip))),uint32_t(std::max<int>(0,int16_t(skip>>16)))};
    }
    void event(uint32_t reason,uint32_t detail,uint32_t pointer){
        if(!voice.callbacks[0].function)return;
        // Loops shorter than an update report the last one.
        if(!voice.events.empty()&&voice.events.back().reason==reason&&voice.events.back().pointer==pointer)voice.events.back().detail=detail;
        else voice.events.push_back({reason,detail,pointer});
    }
    void next_buffer(uint16_t id,const uint32_t* p,Source& s,const Buffer& current,bool empty){
        s.position=0;
        if(!empty&&(current.loops<0||s.loops<current.loops)){s.loops++;event(id==player?2:4,uint32_t(s.loops),current.data);return;}
        if(!empty&&uint32_t(current.next)<4)if(const auto next=buffer(id,p,uint32_t(current.next));next.bytes){
            event(1,uint32_t(s.buffer),next.data);s.buffer=current.next;s.loops=0;return;
        }
        s.ended=true;event(0,0,0);
    }
    // "Placement of channel n"; without any, channels keep their order.
    void place(Source& s,const float* samples,uint32_t channels,uint32_t map){
        std::array<float,2> frame{};const bool ordered=(map&0xffff)==0xffff;
        for(uint32_t c=0;c<channels;c++){
            const int at=ordered?int(c):int8_t(map>>8*c);
            if(at>=0&&at<int(rack.channels))frame[size_t(at)]+=samples[c];
        }
        s.decoded.push_back(frame);
    }
    void decode(uint16_t id,const uint32_t* p,Source& s){
        s.decoded.clear();s.taken=0;
        const auto current=buffer(id,p,uint32_t(s.buffer));
        if(id==at9_player){
            if(!s.stream||s.config!=p[23]){
                uint8_t config[4];std::memcpy(config,&p[23],4);s.config=p[23];
                s.stream={at9_decoder_create(config,&s.info),at9_decoder_destroy};
                if(!s.stream){s.ended=true;event(2,0,current.data);return;}
            }
            const uint32_t size=s.info.superframe_bytes;
            if(s.position+uint64_t(size)>current.bytes)return next_buffer(id,p,s,current,current.bytes<size);
            const uint32_t length=s.info.superframe_frames*s.info.frame_samples,end=current.bytes/size*length;
            uint32_t sample=s.position/size*length,used=0,at=0;
            std::vector<uint8_t> data(size+AT9_DECODER_PADDING);std::memcpy(data.data(),m.ptr(current.data+s.position,size),size);
            std::array<int16_t,2*256> pcm{};
            for(uint32_t frame=0;frame<s.info.superframe_frames;frame++){
                if(at>=size||at9_decoder_frame(s.stream.get(),data.data()+at,pcm.data(),&used)){s.ended=true;event(3,s.position,current.data);return;}
                at+=used;
                for(uint32_t i=0;i<s.info.frame_samples;i++,sample++){
                    if(sample<current.skip_start||sample+current.skip_end>=end)continue;
                    float values[2]={};
                    for(uint32_t c=0;c<std::min(2u,s.info.channels);c++)values[c]=float(pcm[i*s.info.channels+c])/32768;
                    place(s,values,std::min(2u,s.info.channels),p[22]>>8);
                }
            }
            s.position+=size;s.bytes+=size;s.total_bytes+=size;
            return;
        }
        const uint32_t channels=p[19]&255,type=p[19]>>24;
        if(channels-1>1||type>1)m.fault(0,p[19],"NGS player has no valid channel count or data type");
        const uint32_t block=(type?16:2)*channels;
        if(s.position+uint64_t(block)>current.bytes)return next_buffer(id,p,s,current,current.bytes<block);
        const uint32_t count=type?1:std::min(64u,(current.bytes-s.position)/block);
        const uint8_t* data=m.ptr(current.data+s.position,count*block);
        float values[2]={};
        if(!type)for(uint32_t i=0;i<count;i++){
            for(uint32_t c=0;c<channels;c++){int16_t sample;std::memcpy(&sample,data+2*(i*channels+c),2);values[c]=float(sample)/32768;}
            place(s,values,channels,p[19]>>8);
        }else for(uint32_t i=0;i<28;i++){ // SceSas 3.74 0x8100cef6; stereo data alternates blocks of 16 bytes
            for(uint32_t c=0;c<channels;c++){
                const uint8_t* q=data+16*c;const auto& factors=predictors[(q[0]>>4|(q[1]&0x70))];auto& history=s.history[c];
                int64_t sum=0;for(int k=0;k<4;k++)sum+=int64_t(history[size_t(k)])*factors[k];
                const uint32_t nibble=q[2+i/2]>>(i%2*4)&15;
                const int32_t sample=std::clamp((int32_t(nibble<<28)>>(16+(q[0]&15)))+int32_t(sum>>13),-32768,32767);
                history={sample,history[0],history[1],history[2]};values[c]=float(sample)/32768;
            }
            place(s,values,channels,p[19]>>8);
        }
        s.position+=count*block;s.bytes+=count*block;s.total_bytes+=count*block;
    }
    void advance(uint16_t id,const uint32_t* p,Source& s){
        for(int k=0;k<3;k++){s.window[size_t(k)]=s.window[size_t(k)+1];s.filled[size_t(k)]=s.filled[size_t(k)+1];}
        while(s.taken>=s.decoded.size()&&!s.ended)decode(id,p,s);
        s.filled[3]=s.taken<s.decoded.size();
        s.window[3]=s.filled[3]?s.decoded[s.taken++]:std::array<float,2>{};
    }
    void play(uint32_t stage,uint16_t id,const uint32_t* p,Block& target){
        auto& s=voice.modules[stage].source;
        const uint32_t* q=p+(id==player?14:18); // rate, scalar, lead in, limit
        const double step=double(real(q[0]))*real(q[1])/48000;
        if(!(step>=0)||step>64)m.fault(0,q[0],"NGS player has no valid playback rate");
        if(!s.primed){
            s.primed=true;
            if(id==player){s.buffer=p[20]>>8&3;s.position=p[18];}
            for(int k=0;k<3;k++)advance(id,p,s);
        }
        uint32_t made=0;
        for(;made<frames&&s.filled[1]&&(!q[3]||s.samples<q[3]);made++){
            const float t=float(s.phase);
            float lead=q[2]&&s.samples<q[2]?float(s.samples)/float(q[2]):1;
            for(uint32_t c=0;c<rack.channels;c++){ // four-point Hermite: exact at the data's own rate
                const float a=s.window[0][c],b=s.window[1][c],d=s.window[2][c],e=s.window[3][c];
                target[c][made]=lead*(b+t*(.5f*(d-a)+t*(a-2.5f*b+2*d-.5f*e+t*(1.5f*(b-d)+.5f*(e-a)))));
            }
            s.samples++;s.total_samples++;
            for(s.phase+=step;s.phase>=1;s.phase-=1)advance(id,p,s);
        }
        if(made<frames)voice.ending=true;
        // Generated samples count every channel of the data: the sound library of PCSF00438 halves them for its stereo
        // formats (0x81133328 of the first game) before it compares them with the lengths of its buffers.
        const uint32_t channels=id==player?p[19]&255:s.info.channels;
        const uint32_t words[]={s.position,uint32_t(s.buffer),s.samples*channels,s.bytes,s.total_samples*channels,s.total_bytes};
        std::memcpy(module_state(stage),words,sizeof words);
    }

    // Points hold {milliseconds to the next point, height, curve}; the last one leads to the release. The sound library of
    // PCSF00438 fills them from seconds times 1000 (0x8105ce12 of its menu program), and picks -1 for the end of the loop
    // when a sound holds its last point until the key is off, else -2.
    static void release(ModuleState& s,uint32_t time){
        s.release_step=time?s.height/(float(time)*48):s.height;if(!time)s.height=0;
    }
    void shape(uint32_t stage,const uint32_t* p,Block& target){
        const int points=int(std::min(p[15],4u)),first=int32_t(p[16]),last=int32_t(p[17]);
        if(!points)return;
        if(last<-2)m.fault(0,p[17],"NGS envelope loop mode is not implemented");
        auto& s=voice.modules[stage];
        if(voice.keys&1)s.height=real(p[3]);
        if(voice.state==finalizing&&!s.releasing){s.releasing=true;release(s,p[14]);}
        for(uint32_t n=0;n<frames;n++){
            for(uint32_t c=0;c<rack.channels;c++)target[c][n]*=s.height;
            if(s.releasing){s.height=std::max(0.f,s.height-s.release_step);continue;}
            if(last>=0&&s.point==last&&first!=last&&first>=0&&first<points)s.point=first;
            if(s.point>=points-1){
                s.height=real(p[3+3*std::min(s.point,points-1)]);
                if(last==-2){s.releasing=true;release(s,p[14]);}
                continue;
            }
            const uint32_t* q=p+2+3*s.point;
            s.position+=1000./48000;
            if(s.position>=q[0]){s.position=0;s.point++;s.height=real(p[3+3*s.point]);}
            else{
                float t=float(s.position/q[0]);
                if(q[2]!=1)t=t*t*(3-2*t); // "curved": the firmware's curve is not known
                s.height=real(q[1])+(real(q[4])-real(q[1]))*t;
            }
        }
        if(s.releasing&&(s.height<=1e-6f||s.release_step<=0))voice.ending=true;
        const uint32_t words[]={bits(s.height),bits(float(s.position)),bits(s.release_step),uint32_t(s.point),s.releasing};
        std::memcpy(module_state(stage),words,sizeof words);
    }

    // Records with id 0x0101xxxx describe a filter {mode, frequency, resonance, gain}; 0x0201xxxx give its coefficients.
    static Biquad design(const uint32_t* q){
        const float w=2*pi*std::clamp(real(q[1]),1.f,23900.f)/48000,cosine=std::cos(w),alpha=std::sin(w)/(2*std::max(real(q[2]),.01f));
        const float a=std::pow(10.f,real(q[3])/40),root=2*std::sqrt(a)*alpha,pole=std::exp(-w);
        auto make=[](float b0,float b1,float b2,float a0,float a1,float a2){return Biquad{b0/a0,b1/a0,b2/a0,a1/a0,a2/a0};};
        const float p=1+alpha,r=1-alpha,k=-2*cosine;
        switch(q[0]){
        case 1:return make((1-cosine)/2,1-cosine,(1-cosine)/2,p,k,r);
        case 2:return make((1+cosine)/2,-1-cosine,(1+cosine)/2,p,k,r);
        case 3:return make(std::sin(w)/2,0,-std::sin(w)/2,p,k,r);
        case 4:return make(alpha,0,-alpha,p,k,r);
        case 5:return make(1,k,1,p,k,r);
        case 6:return make(1+alpha*a,k,1-alpha*a,1+alpha/a,k,1-alpha/a);
        case 7:return make(a*(a+1+(a-1)*cosine+root),-2*a*(a-1+(a+1)*cosine),a*(a+1+(a-1)*cosine-root),a+1-(a-1)*cosine+root,2*(a-1-(a+1)*cosine),a+1-(a-1)*cosine-root);
        case 8:return make(a*(a+1-(a-1)*cosine+root),2*a*(a-1-(a+1)*cosine),a*(a+1-(a-1)*cosine-root),a+1+(a-1)*cosine+root,-2*(a-1+(a+1)*cosine),a+1+(a-1)*cosine-root);
        case 9:return {1-pole,0,0,-pole,0};
        case 10:return {(1+pole)/2,-(1+pole)/2,0,-pole,0};
        case 11:return make(r,k,p,p,k,r);
        case 12:{const float scale=(1-cosine)/2/std::max(real(q[2]),1.f);return make(scale,2*scale,scale,p,k,r);}
        default:return {};
        }
    }
    void equalize(uint32_t stage,const uint32_t* p,Block& target,uint32_t count){
        for(uint32_t c=0;c<rack.channels;c++){
            const uint32_t* q=p+c*(p[1]/4);
            const uint32_t limit=parameter_size(rack.description().stages[stage].id,rack.channels);
            if(!p[1]||c*p[1]+p[1]>limit)m.fault(0,p[1],"NGS filter parameters have no valid size");
            const bool raw=q[0]>>16==0x0201;
            for(uint32_t k=0;k<count;k++){
                const uint32_t* record=q+2+k*(raw?5:4);
                if(!raw&&!record[0])continue;
                const Biquad f=raw?Biquad{real(record[0]),real(record[1]),real(record[2]),real(record[3]),real(record[4])}:design(record);
                auto& memory=voice.modules[stage].memory[c][k];
                for(uint32_t n=0;n<frames;n++){
                    const float x=target[c][n],y=f.b0*x+memory[0];
                    memory[0]=f.b1*x-f.a1*y+memory[1];memory[1]=f.b2*x-f.a2*y;target[c][n]=y;
                }
                for(auto& value:memory)if(!(std::fabs(value)>1e-15f))value=0; // no denormals, and an unstable filter recovers
            }
        }
    }
    void compress(uint32_t stage,const uint32_t* p,Block& target,const Block& side){
        auto& s=voice.modules[stage];
        const float ratio=real(p[2]),threshold=real(p[3]),makeup=real(p[6]),knee=std::max(real(p[9]),0.f);
        const bool linked=p[7]&&rack.channels==2,peak=p[8];
        auto smoothing=[](uint32_t word){const float time=real(word);return time>0?std::exp(-1/(time*48000)):0.f;};
        const float attack=smoothing(p[4]),release=smoothing(p[5]);
        std::array<float,4> levels{};
        for(uint32_t n=0;n<frames;n++){
            std::array<float,2> in{};
            for(uint32_t c=0;c<rack.channels;c++)in[c]=peak?std::fabs(side[c][n]):side[c][n]*side[c][n];
            if(linked)in[0]=in[1]=(in[0]+in[1])/2;
            for(uint32_t c=0;c<rack.channels;c++){
                const float rate=in[c]>s.level[c]?attack:release;s.level[c]=in[c]+(s.level[c]-in[c])*rate;
                const float level=peak?s.level[c]:std::sqrt(s.level[c]),over=20*std::log10(std::max(level,1e-6f))-threshold;
                const float above=2*over<=-knee?0:2*over>=knee?over:(over+knee/2)*(over+knee/2)/(2*knee);
                target[c][n]*=decibels(above*(ratio-1)+makeup);
                levels[c]=level;levels[2+c]=std::max(levels[2+c],std::fabs(target[c][n]));
            }
        }
        std::memcpy(module_state(stage),levels.data(),16);
    }
    // "out = in * A - in * B * B", then the clip and the gate.
    void distort(const uint32_t* p,Block& target){
        const float a=real(p[2]),b=real(p[3]),clip=std::fabs(real(p[4])),gate=real(p[5]),wet=real(p[6]),dry=real(p[7]);
        for(uint32_t c=0;c<rack.channels;c++)for(uint32_t n=0;n<frames;n++){
            const float x=target[c][n];float y=std::clamp(x*a-x*b*b,-clip,clip);
            if(std::fabs(y)<gate)y=0;
            target[c][n]=x*dry+y*wet;
        }
    }
    void mix(uint32_t stage,const uint32_t* p,Block& target,const Block& second){
        auto& gain=voice.modules[stage].gain;
        for(uint32_t n=0;n<frames;n++){
            for(uint32_t k=0;k<2;k++){
                const float goal=real(p[2+k]),step=p[4+k]?1/float(p[4+k]):1;
                gain[k]+=std::clamp(goal-gain[k],-step,step);
            }
            for(uint32_t c=0;c<rack.channels;c++)target[c][n]=target[c][n]*gain[0]+second[c][n]*gain[1];
        }
    }
    // Early reflections and a feedback delay network after the meaning of the I3DL2-style parameters.
    void reverberate(uint32_t stage,const uint32_t* p,Block& target){
        constexpr uint32_t past=32768,room=4096;
        static constexpr uint32_t lengths[8]={1427,1693,1931,2203,2473,2729,3011,3307},diffusion[2][2]={{241,557},{263,601}};
        static constexpr float taps[2][6]={{0,.011f,.019f,.031f,.043f,.061f},{.003f,.013f,.023f,.029f,.047f,.067f}};
        auto& tail=voice.modules[stage].tail;
        if(!tail){
            tail=std::make_shared<Tail>();
            for(auto& line:tail->before)line.data.resize(past);
            for(auto& line:tail->lines)line.data.resize(room);
            for(auto& side:tail->diffusers)for(auto& line:side)line.data.resize(1024);
        }
        const float volume=millibels(p[2]),high=millibels(p[3]),decay=std::max(real(p[4]),.1f),ratio=std::clamp(real(p[5]),.1f,2.f),
            early=millibels(p[6]),late=millibels(p[8]),low=millibels(p[17]),dry=millibels(p[18]);
        const float near_time=std::clamp(real(p[7]),0.f,.3f),far_time=near_time+std::clamp(real(p[9]),0.f,.2f);
        const float spread=std::clamp(real(p[15])/100,0.f,1.f),density=.5f+std::clamp(real(p[11])/200,0.f,.5f),scatter=std::clamp(real(p[10])/100,0.f,1.f)*.6f;
        const float high_pole=std::exp(-2*pi*std::clamp(real(p[12]),20.f,20000.f)/48000),low_pole=std::exp(-2*pi*std::clamp(real(p[16]),5.f,1000.f)/48000);
        std::array<uint32_t,8> length;std::array<float,8> gain,damping;
        for(uint32_t k=0;k<8;k++){
            length[k]=uint32_t(float(lengths[k])*density);const float time=float(length[k])/48000;
            gain[k]=std::pow(10.f,-3*time/decay);damping[k]=std::clamp(1-std::pow(10.f,-3*time/(decay*ratio))/gain[k],0.f,.95f);
        }
        std::array<std::array<uint32_t,6>,2> reflection;
        for(uint32_t c=0;c<2;c++)for(uint32_t k=0;k<6;k++)
            reflection[c][k]=1+uint32_t((near_time+taps[c][k]*spread*(1+.1f*float(p[13+c]&7)))*48000);
        const uint32_t start=1+uint32_t(far_time*48000);
        for(uint32_t n=0;n<frames;n++){
            std::array<float,2> near_sum{},far_sum{},sides{};
            for(uint32_t c=0;c<rack.channels;c++){
                float x=target[c][n];
                tail->high[c]=x+(tail->high[c]-x)*high_pole+1e-20f;x=tail->high[c]+(x-tail->high[c])*high;
                tail->low[c]=x+(tail->low[c]-x)*low_pole+1e-20f;x+=tail->low[c]*(low-1);
                auto& before=tail->before[c];before.data[before.at]=x;
                for(uint32_t k=0;k<6;k++)near_sum[c]+=before.data[(before.at-reflection[c][k])&(past-1)]*(k?.5f/float(k):.7f)*(k&1?-1.f:1.f);
                float y=before.data[(before.at-start)&(past-1)];before.at=(before.at+1)&(past-1);
                for(uint32_t k=0;k<2;k++){
                    auto& line=tail->diffusers[c][k];const float old=line.data[(line.at-diffusion[c][k])&1023],into=y+old*scatter;
                    line.data[line.at]=into;line.at=(line.at+1)&1023;y=old-into*scatter;
                }
                sides[c]=y;
            }
            if(rack.channels==1)sides[1]=sides[0];
            std::array<float,8> out;float sum=0;
            for(uint32_t k=0;k<8;k++){
                auto& line=tail->lines[k];const float x=line.data[(line.at-length[k])&(room-1)];
                line.damped=x+(line.damped-x)*damping[k]+1e-20f;out[k]=line.damped*gain[k];sum+=out[k];
                far_sum[k&1]+=k&2?-out[k]:out[k];
            }
            for(uint32_t k=0;k<8;k++){auto& line=tail->lines[k];line.data[line.at]=sides[k&1]*.35f+out[k]-sum/4;line.at=(line.at+1)&(room-1);}
            if(rack.channels==1)far_sum[0]=(far_sum[0]+far_sum[1])*.7f;
            for(uint32_t c=0;c<rack.channels;c++)target[c][n]=target[c][n]*dry+volume*(near_sum[c]*early+far_sum[c]*late);
        }
    }
    void write_output(uint32_t stage,const Block& source){
        uint8_t* pcm=module_state(stage);
        for(uint32_t n=0;n<frames;n++)for(uint32_t c=0;c<rack.channels;c++,pcm+=2){
            const int16_t sample=int16_t(std::lrintf(std::clamp(source[c][n]*32768,-32768.f,32767.f)));
            std::memcpy(pcm,&sample,2);
        }
    }
};

// 0x8100a44c
void update_status(Rack& rack,Voice& voice){
    voice.status=(voice.state==active?1u:voice.state==finalizing?4u:0u)|(voice.keys&1?16u:0u)|(voice.keys&2?64u:0u)|(voice.paused?32u:0u);
    rack.changed=true;
}
void add_callback(Machine& m,System& system,uint32_t function,uint32_t info,std::array<uint32_t,7> words){
    for(uint32_t i=0;i<7;i++)m.write(info+4*i,words[i],4);
    const uint32_t entry=system.base+callback_list+8*system.callback_count++;
    m.write(entry,function,4);m.write(entry+4,info,4);
}
// 0x81009b38: what the user library changed since the last update.
void pull(Machine& m,System& system,uint64_t mask){
    for(uint32_t r=0;r<system.racks.size();r++)if(auto& rack=system.racks[r];rack&&mask>>r&1&&!rack->releasing)
        for(uint32_t v=0;v<rack->voices.size();v++){
            auto& voice=rack->voices[v];
            const uint32_t modules=m.read(rack->dirty_parameters+4*v,4),patches=m.read(rack->dirty_patches+4*v,4);
            for(uint32_t i=0;i<rack->description().count;i++)if(modules>>i&1){
                const uint32_t size=parameter_size(rack->description().stages[i].id,rack->channels);if(!size)continue;
                std::memcpy(reinterpret_cast<uint8_t*>(voice.parameters.data())+rack->parameter_offsets[i],
                    m.ptr(rack->parameters+v*rack->parameter_stride+rack->parameter_offsets[i],size),size);
            }
            for(uint32_t slot=0;slot<rack->slots();slot++)if(slot>31||patches>>slot&1){
                const uint32_t volumes=rack->volumes+(v*rack->slots()+slot)*rack->channels*8;
                for(uint32_t i=0;i<rack->channels*2;i++)voice.patches[slot].volume[i/2][i%2]=real(m.read(volumes+4*i,4));
            }
        }
}
// 0x81009d34
void push(Machine& m,System& system){
    for(auto& rack:system.racks)if(rack&&rack->changed&&!rack->releasing){
        const uint32_t voices=uint32_t(rack->voices.size());
        for(uint32_t v=0;v<voices;v++){
            const auto& voice=rack->voices[v];
            m.write(rack->update_counts+4*v,voice.updates,4);m.write(rack->update_counts+4*(voices+v),voice.status,4);
            if(rack->state_stride)std::memcpy(m.ptr(rack->module_states+v*rack->state_stride,rack->state_stride,true),voice.module_states.data(),rack->state_stride);
        }
        rack->changed=false;
    }
}
// 0x81007fa8. Racks run in the order of their patches. A voice reports at most one module event per update, because its
// rack keeps one block for them; the end of the voice waits for the ones before it.
void mix(float* to,const float* from,float volume,uint32_t frames){
    for(uint32_t i=0;i<frames;i++)to[i]+=from[i]*volume;
}
void update(Machine& m,System& system,uint32_t system_index){
    system.callback_count=0;
    std::vector<uint32_t> order;std::vector<uint8_t> visited(system.racks.size());
    auto visit=[&](auto&& self,uint32_t index)->void{
        if(visited[index]||!system.racks[index])return;
        visited[index]=1;
        for(const auto& voice:system.racks[index]->voices)for(const auto& patch:voice.patches)if(patch.used)self(self,patch.rack);
        order.push_back(index);
    };
    for(uint32_t r=0;r<system.racks.size();r++)visit(visit,r);
    std::vector<Block> stages;
    for(auto next=order.rbegin();next!=order.rend();++next){
        auto& rack=*system.racks[*next];if(rack.releasing)continue;
        for(uint32_t v=0;v<rack.voices.size();v++){
            auto& voice=rack.voices[v];
            if(voice.paused!=2&&voice.state!=available){
                Chain process{m,rack,voice,system.frames};
                process.run(stages);
                voice.updates++;voice.keys=0;voice.resumed=false;
                if(voice.paused==1)voice.paused=2;
                for(uint32_t slot=0;slot<rack.slots();slot++){
                    const auto& patch=voice.patches[slot];if(!patch.used)continue;
                    const int stage=process.output_stage(slot/rack.output_patches);if(stage<0)continue;
                    auto& target=*system.racks[patch.rack];auto& input=target.voices[patch.voice].inputs[patch.input];
                    for(uint32_t a=0;a<rack.channels;a++)for(uint32_t b=0;b<target.channels;b++)
                        if(const float volume=patch.volume[a][b];volume!=0)mix(input[b].data(),stages[size_t(stage)][a].data(),volume,system.frames);
                }
                const uint32_t handle=voice_handle(system_index,*next,v),owner=rack_handle(system_index,*next);
                if(!voice.events.empty()){
                    const auto event=voice.events.front();voice.events.pop_front();
                    if(const auto callback=voice.callbacks[0];callback.function)
                        add_callback(m,system,callback.function,rack.module_infos+v*callback_info,
                            {handle,owner,rack.description().stages[0].id,event.reason,event.detail,event.pointer,callback.user});
                }
                if(voice.ending&&voice.events.empty()){
                    if(voice.finished.function)
                        add_callback(m,system,voice.finished.function,rack.finished_infos+v*callback_info,{handle,owner,0,0,0,0,voice.finished.user});
                    voice.state=available;voice.ending=false;
                }
                update_status(rack,voice);
            }
            for(auto& input:voice.inputs)input={};
        }
    }
    for(uint32_t r=0;r<system.racks.size();r++)if(auto& rack=system.racks[r];rack&&rack->releasing){ // 0x81008c38
        add_callback(m,system,rack->released,rack->release_info,{0,rack_handle(system_index,r),0,0,0,0,rack->user_data});
        rack.reset();
    }
}
uint32_t create_rack(Machine& m,Voices& place,uint32_t buffer,uint32_t description,uint32_t handle){
    if(!buffer||!description||!handle)return invalid_param;
    Rack rack;uint32_t voices=0,size=0;auto& system=*place.system;
    rack.base=m.read(buffer,4);const uint32_t room=m.read(buffer+4,4);m.ptr(handle,4,true);
    if(!rack.base)return invalid_param;
    if(const uint32_t error=read_rack(m,system,description,rack,voices,size))return error;
    if(system.sdk>0x3000061&&rack.description().inputs&&!rack.input_patches)return invalid_param;
    if(room<size)return size_mismatch;
    const auto slot=std::find_if(system.racks.begin(),system.racks.end(),[](const auto& entry){return !entry;});
    if(slot==system.racks.end())return out_of_assets;
    lay_out(&m,rack,voices,system.frames);
    rack.voices.resize(voices);
    const auto& definition=rack.description();
    for(uint32_t v=0;v<voices;v++){
        auto& voice=rack.voices[v];
        voice.parameters.resize(rack.parameter_stride/4);voice.modules.resize(definition.count);voice.module_states.resize(rack.state_stride);
        voice.patches.resize(rack.slots());voice.callbacks.resize(definition.count);voice.inputs.resize(definition.inputs);
        set_preset(m,rack,v,0);voice.bypass=definition.bypass;
    }
    *slot=std::move(rack);
    m.write(handle,rack_handle(place.system_index,uint32_t(slot-system.racks.begin())),4);
    return 0;
}
uint32_t create_system(Machine& m,Systems& all,const uint32_t* r){
    uint32_t size=0;
    if(!r[0]||!r[3])return invalid_param;
    if(const uint32_t error=system_size(m,r[2],size))return error;
    const uint32_t base=m.read(r[0],4),room=m.read(r[0]+4,4);m.ptr(r[3],4,true);
    if(!base)return invalid_param;
    if(base&15)return invalid_alignment;
    if(room<size)return size_mismatch;
    const auto slot=std::find_if(all.systems.begin(),all.systems.end(),[](const auto& entry){return !entry;});
    if(slot==all.systems.end())return out_of_assets;
    std::memset(m.ptr(base,size,true),0,size);
    System system;
    system.max_racks=m.read(r[2],4);system.max_voices=m.read(r[2]+4,4);system.frames=m.read(r[2]+8,4);system.sdk=r[1];system.base=base;
    system.racks.resize(system.max_racks);
    *slot=std::move(system);
    m.write(r[3],uint32_t(slot-all.systems.begin())<<29|0x10fabfabu,4);
    return 0;
}
uint32_t key_on(Voices& at){ // 0x8100ad04
    auto& voice=*at.voice;
    if(voice.state!=available)return invalid_state;
    voice.keys|=1;voice.state=active;voice.updates=0;voice.ending=false;voice.events.clear();
    update_status(*at.rack,voice);
    return 0;
}
uint32_t key_off(Voices& at){ // 0x8100add0
    auto& voice=*at.voice;
    if(voice.state!=active)return at.system->sdk>=0x2100000?invalid_state:0;
    voice.keys|=2;voice.state=finalizing;
    update_status(*at.rack,voice);
    return 0;
}
void kill(Voices& at){ // 0x8100aeac
    auto& voice=*at.voice;
    if(voice.state==available)return;
    voice.state=available;voice.ending=false;voice.events.clear();
    if(!(voice.keys&1))voice.keys=0;
    update_status(*at.rack,voice);
}
}

bool ngs_service(Machine& m,uint32_t nid,uint32_t pid,const uint32_t* r,uint32_t& result){
    auto& slot=m.kernel_objects->processes.at(int(pid)).ngs;
    if(!slot)slot=std::make_shared<Systems>();
    auto& all=*static_cast<Systems*>(slot.get());
    Voices at;
    auto need_system=[&]{at.system=find_system(all,r[0]);at.system_index=r[0]>>29;result=at.system?0:invalid_handle;return at.system!=nullptr;};
    auto need_rack=[&]{const bool found=find_rack(all,r[0],at);result=found?0:invalid_handle;return found;};
    auto need_voice=[&]{const bool found=find_voice(all,r[0],at);result=found?0:invalid_handle;return found;};
    auto definition=[&](uint32_t index){result=definition_key^index;};
    switch(nid){
    case 0x6a768149u:definition(0);return true;case 0x61dd58f9u:definition(1);return true;case 0xe962f447u:definition(2);return true;
    case 0xaf8277c3u:definition(3);return true;case 0x8d014678u:definition(4);return true;case 0xe063536cu:definition(5);return true;
    case 0x251f58f5u:definition(6);return true;case 0xe204946bu:definition(7);return true;case 0xb8636646u:definition(8);return true;
    case 0x96fe3b3cu:definition(9);return true;case 0x1876116fu:definition(10);return true;case 0x6a637e1cu:definition(11);return true;
    case 0x3051d319u:definition(12);return true;case 0x10457017u:definition(13);return true;case 0x5e4adc7fu:definition(14);return true;
    case 0x41c1d637u:definition(15);return true;case 0x1224105bu:definition(16);return true;case 0xa907d598u:definition(17);return true;
    case 0x19ff8a35u:{ // sceNgsSystemGetRequiredMemorySizeInternal
        uint32_t size=0;result=r[1]?system_size(m,r[0],size):invalid_param;
        if(!result)m.write(r[1],size,4);
        return true;
    }
    case 0x68031121u:result=create_system(m,all,r);return true; // sceNgsSystemInitInternal
    case 0x74cb5dabu: // sceNgsSystemReleaseInternal
        if(need_system())all.systems[at.system_index].reset();
        return true;
    case 0xe32a0dd3u:if(need_system())at.system->flags=r[1];return true; // sceNgsSystemSetFlagsInternal
    // Calls run one at a time here, so the kernel's own lock is never contended.
    case 0x0115e271u:case 0xb3235ba7u:need_system();return true; // sceNgsSystemLockInternal, sceNgsSystemUnlockInternal
    // shortcut: 0x81009474 also answers 1 for ten titles; without it their updates only lose a second, outer lock.
    case 0xc7f24f21u:at.system=find_system(all,r[0]);result=at.system&&at.system->sdk>0x354ffffu;return true; // sceNgsSystemIsFixForBugzilla89940
    case 0xf021cf1eu:if(need_system())pull(m,*at.system,uint64_t(r[2])<<32|r[1]);return true; // sceNgsSystemPullDataInternal
    case 0xa98f9d60u:if(need_system())update(m,*at.system,at.system_index);return true; // sceNgsSystemUpdateInternal
    case 0x66b43b6fu:if(need_system())push(m,*at.system);return true; // sceNgsSystemPushDataInternal
    case 0xb9027a52u:if(need_system())result=!r[1]||!r[2]?invalid_param:failed;return true; // sceNgsSulphaGetSynthUpdateCallbackInternal: none
    case 0x00993680u: // sceNgsSystemGetCallbackListInternal
        if(need_system()&&r[1]){
            result=at.system->callback_count;at.system->callback_count=0;
            if(result)m.write(r[1],at.system->base+callback_list,4);
        }
        return true;
    case 0x47f13846u: // sceNgsRackGetRequiredMemorySizeInternal
        if(need_system()){
            Rack rack;uint32_t voices=0,size=0;
            result=r[2]?read_rack(m,*at.system,r[1],rack,voices,size):invalid_param;
            if(!result)m.write(r[2],size,4);
        }
        return true;
    case 0x0b1a2af8u:if(need_system())result=create_rack(m,at,r[1],r[2],r[3]);return true; // sceNgsRackInitInternal
    case 0x8da78916u: // sceNgsRackGetVoiceHandleInternal
        if(need_rack()){
            if(!r[2])result=invalid_param;
            else{
                const bool valid=r[1]<at.rack->voices.size()&&!at.rack->releasing;
                m.write(r[2],valid?voice_handle(at.system_index,at.rack_index,r[1]):0,4);
                result=valid?0:invalid_param;
            }
        }
        return true;
    case 0x7c434055u: // sceNgsRackReleaseInternal: with a callback it ends in the next update
        if(!need_rack())return true;
        if(at.rack->releasing){result=failed;return true;}
        for(uint32_t v=0;v<at.rack->voices.size();v++){Voices each=at;each.voice=&at.rack->voices[v];kill(each);}
        remove_patches(m,*at.system,at.rack_index,0xffffffffu);
        if(r[1]){at.rack->releasing=true;at.rack->released=r[1];}
        else at.system->racks[at.rack_index].reset();
        return true;
    case 0x11e14bb3u: // sceNgsVoiceInitInternal
        if(!need_voice())return true;
        if(at.voice->state!=available){result=invalid_state;return true;}
        at.voice->keys=at.voice->paused=at.voice->updates=0;at.voice->status=0;at.voice->ending=false;at.voice->events.clear();at.rack->changed=true;
        if(r[2]&1)remove_patches(m,*at.system,at.rack_index,at.voice_index);
        if(r[2]&4){at.voice->finished={};std::fill(at.voice->callbacks.begin(),at.voice->callbacks.end(),Callback{});}
        if(r[2]&2){
            result=set_preset(m,*at.rack,at.voice_index,r[1]);
            if(!r[1])at.voice->bypass=at.rack->description().bypass;
        }
        return true;
    case 0xaec9d124u:if(need_voice())result=key_on(at);return true;  // sceNgsVoicePlayInternal
    case 0x467efa9du:if(need_voice())result=key_off(at);return true; // sceNgsVoiceKeyOffInternal
    case 0x756b12a6u:if(need_voice())kill(at);return true;           // sceNgsVoiceKillInternal
    case 0x05d2487du: // sceNgsVoicePauseInternal 0x8100af80: a voice that sounds gets one more update to fade out
        if(need_voice()&&!at.voice->paused){at.voice->paused=at.voice->state==available||at.voice->keys==1?2:1;update_status(*at.rack,*at.voice);}
        return true;
    case 0x144f0d33u: // sceNgsVoiceResumeInternal 0x8100b06c
        if(need_voice()&&at.voice->paused){at.voice->resumed=at.voice->paused==2&&at.voice->keys!=1;at.voice->paused=0;update_status(*at.rack,*at.voice);}
        return true;
    case 0x6fa9caa5u:if(need_voice())result=set_preset(m,*at.rack,at.voice_index,r[1]);return true; // sceNgsVoiceSetPresetInternal
    case 0xaafb8669u: // sceNgsVoiceBypassModuleInternal
        if(need_voice()){
            if(r[1]>=at.rack->description().count||(r[2]&&r[2]!=2))result=invalid_param;
            else at.voice->bypass=(at.voice->bypass&~(1u<<r[1]))|(r[2]?1u<<r[1]:0);
        }
        return true;
    case 0x39e58e87u:if(need_voice())at.voice->bypass=r[1];return true; // sceNgsVoiceSetAllBypassesInternal
    case 0x7b41f321u: // sceNgsVoiceGetModuleBypassInternal
        if(need_voice()){
            const bool valid=r[1]<at.rack->description().count;
            if(!r[2])result=invalid_param;
            else{m.write(r[2],valid&&at.voice->bypass>>r[1]&1?2:0,4);result=valid?0:invalid_param;}
        }
        return true;
    case 0xd4e8f83cu: // sceNgsVoiceSetModuleCallbackInternal
        if(need_voice()){
            if(r[1]>=at.rack->description().count)result=invalid_handle;
            else at.voice->callbacks[r[1]]={r[2],r[3]};
        }
        return true;
    case 0x79bac4b6u:if(need_voice())at.voice->finished={r[1],r[2]};return true; // sceNgsVoiceSetFinishedCallbackInternal
    case 0x9485f0c8u:need_voice();return true; // sceNgsVoiceClearDirtyFlagInternal: changes are applied when they are pulled
    case 0x550e9413u:result=create_patch(m,all,r[0],r[1]);return true; // sceNgsPatchCreateRoutingInternal
    case 0x749e9779u:{ // sceNgsPatchRemoveRoutingInternal
        const uint32_t index=r[0]>>7&255;
        if((r[0]&0x7f)!=0x5e||!find_voice(all,(r[0]&0xffff8000u)|0x5beau,at)||index>=at.rack->slots())result=invalid_handle;
        else if(!at.voice->patches[index].used)result=failed;
        else{remove_patch(m,*at.rack,at.voice_index,index);result=0;}
        return true;
    }
    case 0x8b8d43cfu: // sceNgsVoiceGetOutputPatchInternal
        if(need_voice()){
            const uint32_t index=r[1]*at.rack->output_patches+r[2];
            const bool valid=r[1]<at.rack->description().outputs&&r[2]<at.rack->output_patches,used=valid&&at.voice->patches[index].used;
            if(!r[3])result=invalid_param;
            else{
                m.write(r[3],used?(r[0]&0xffff8000u)|index<<7|0x5eu:0,4);
                result=used?0:valid?patch_not_available:invalid_param;
            }
        }
        return true;
    case 0x6f31ad08u:result=find_rack(all,r[0],at)?(r[0]&0xe0000000u)|0x10fabfabu:0;return true; // sceNgsSystemGetSysHandleFromRack
    default:return false;
    }
}
}
