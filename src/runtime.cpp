#include <psvn/runtime.hpp>
#include "gxm_gpu.hpp"
#include "host.hpp"
#include "kernel_objects.hpp"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <cstdio>
#include <iostream>
#include <thread>
#include <random>
#include <utility>
#include <atomic>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <mmsystem.h> // the sleep period alone; everything else of the host is in host.cpp
#endif

namespace psvn {
static bool idle_panel_slot(size_t slot);
static void mark_activity(Machine&);
static void switch_panel(Machine&,bool on);
static bool registry_path(const std::string& path){
    return path.size()>1&&path.size()<=256+26&&path[0]=='/'&&path.back()!='/'&&
        std::all_of(path.begin(),path.end(),[](char c){return std::isalnum(static_cast<unsigned char>(c))||c=='_'||c=='/';});
}
void initialize_registry_parameter(Machine& machine,uint32_t identifier,const char* path){
    if(!identifier||!registry_path(path)||!machine.threads.empty()||!machine.kernel_objects->registry_parameters.emplace(identifier,path).second)throw Fault("invalid or late registry parameter bootstrap entry");
}
static void persist_registry_record(const std::string&,const char*,const std::string&,const std::string&,bool pending=false);
static std::string registry_hex(const std::string& bytes){
    static constexpr char digits[]="0123456789abcdef";
    std::string text;for(const auto byte:bytes){text+=digits[uint8_t(byte)>>4];text+=digits[uint8_t(byte)&15];}
    return text;
}
// Store format: "psvn-registry 4 <firmware defaults SHA-256> <retail product code>", then "int <path> <u32>", (D38)
// "str <path> <hex>" and "bin <path> <hex>" lines, the hex being the exact stored bytes. Version 3 has no binary records.
void load_registry_store(Machine& machine,const std::string& file,const std::string& attributes){
    auto& kernel=*machine.kernel_objects;
    if(kernel.registry_store||!machine.threads.empty())throw Fault("registry store must be loaded once before guest threads exist");
    std::ifstream input(file,std::ios::binary);
    if(!input)throw Fault("registry store is missing");
    std::string magic,digest,type,path,value;unsigned version=0,product=0;
    // Retail product codes 0x103-0x10d are the RegMgr 3.74 CEX regions; the store values were created for one of them.
    if(!(input>>magic>>version>>digest>>std::hex>>product>>std::dec)||magic!="psvn-registry"||(version!=3&&version!=4&&version!=5)||digest.size()!=64||product<0x103||product>0x10d)throw Fault("unsupported registry store header");
    auto hex=[](char c){return c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:-1;};
    const bool ordered=version==5;
    std::string pending;
    std::set<std::string> binary;
    while(input>>type){
        if((type!="int"&&type!="str"&&(type!="bin"||version<4))||!(input>>path>>value)||!registry_path(path)||value.empty())throw Fault("invalid registry store record");
        if(kernel.registry.size()+kernel.registry_strings.size()>=4096||kernel.registry.contains(path)||kernel.registry_strings.contains(path))
            throw Fault("registry store record is duplicate or over budget");
        // Only a newly provisioned store explicitly requests source 0x80. A missing path never does.
        if(ordered&&type=="str"&&value=="@80"){
            if(!pending.empty())throw Fault("duplicate registry generator");
            pending=path;kernel.registry_strings.emplace(path,std::string{});continue;
        }
        if(type=="str"||type=="bin"){
            if(value.size()%2||value.size()>2*0x7c0||!std::all_of(value.begin(),value.end(),[&](char c){return hex(c)>=0;}))throw Fault("invalid registry store string record");
            if(type=="bin")binary.insert(path);
            std::string bytes;for(std::size_t i=0;i<value.size();i+=2)bytes+=char(hex(value[i])<<4|hex(value[i+1]));
            kernel.registry_strings.emplace(path,std::move(bytes));
            continue;
        }
        if(value.size()>10||!std::all_of(value.begin(),value.end(),[](char c){return c>='0'&&c<='9';}))throw Fault("invalid registry store record");
        auto number=std::stoull(value);
        if(number>0xffffffffull)throw Fault("registry store value out of range");
        kernel.registry.emplace(path,uint32_t(number));
    }
    if(!input.eof())throw Fault("registry store read failed");
    input.close();
    if(ordered&&attributes.empty())throw Fault("version 5 registry requires ordered firmware attributes");
    if(!attributes.empty()){
        std::ifstream records(attributes,std::ios::binary);std::string source;unsigned kind=0,size=0,access=0,modes=0,cached=0;
        if(!(records>>magic>>version>>source)||magic!="psvn-registry-attributes"||version!=(ordered?3u:2u)||source!=digest)throw Fault("registry attributes do not match the store's firmware defaults");
        std::string generator;
        if(ordered&&(!(records>>generator)||!registry_path(generator)||(!pending.empty()&&pending!=generator)))
            throw Fault("invalid registry generator binding");
        unsigned offset=0;
        while(records>>path){
            if(!(records>>kind>>size>>access>>modes>>cached)||access>0xffff||modes>0xff||cached>1)throw Fault("invalid registry attribute record");
            // Integers are 4 bytes; a string's stored bytes fit its declared size (SetKeyStr 0x810046f2).
            const auto string=kernel.registry_strings.find(path);
            const bool valid=kind==0?kernel.registry.contains(path)&&size==4:
                             (kind==1||kind==2)&&(kind==2)==binary.contains(path)&&string!=kernel.registry_strings.end()&&size&&size<=0x7c0&&string->second.size()<=size;
            KernelObjects::RegistryAttributes entry{uint16_t(access),uint8_t(modes),uint8_t(kind),uint16_t(size),cached!=0};
            if(ordered&&cached&&kind){
                // 3.74 0x8100192e allocates consecutive byte slots in parser order. Integer slots are inline.
                if(size>=kernel.registry_cache.size()-offset)throw Fault("registry cache exceeds its pool");
                entry.slot=uint16_t(offset);offset+=size;
            }
            if(!valid||!kernel.registry_attributes.emplace(path,entry).second)
                throw Fault("invalid registry attribute record");
        }
        if(!records.eof()||kernel.registry_attributes.size()!=kernel.registry.size()+kernel.registry_strings.size())throw Fault("registry attributes do not cover the store");
        if(ordered){
            const auto found=kernel.registry_attributes.find(generator);
            if(found==kernel.registry_attributes.end()||found->second.type!=1||!found->second.cached||found->second.size!=17)
                throw Fault("missing or invalid source 0x80 record");
            if(!pending.empty()){
                // RegMgr 3.74 0x8100bf38 uses the low process time (ProcessMgr 0x81006368), not RTC.
                // Sample the same guest clock as GetProcessTimeWide once. Persist strlen+1 including the NUL.
                machine.poll();
                char name[8];std::snprintf(name,sizeof name,"user%03u",uint32_t(machine.microseconds)%1000u);
                std::string bytes(name,sizeof name);
                persist_registry_record(file,"str",pending,registry_hex(bytes),true);
                kernel.registry_strings.at(pending)=std::move(bytes);
            }
            // 0x810056b2 clears the pool. 0x81003220 filters by mode, then 0x810032c0 loads stored lengths.
            const unsigned mode=kernel.dolce()?4:1;
            for(const auto& [key,entry]:kernel.registry_attributes){
                if(entry.slot>=kernel.registry_cache.size()||(entry.modes&&(entry.modes&mode)!=mode))continue;
                const auto& bytes=kernel.registry_strings.at(key);
                std::memcpy(kernel.registry_cache.data()+entry.slot,bytes.data(),bytes.size());
            }
        }
    }
    kernel.registry_store=file;kernel.registry_product_code=product;
    // SceBt 3.74 0x81014598, 0x810146da..0x8101478a: snapshot the three boot
    // settings once. bt_config bit 0 overrides bt_enable, flight mode has its own bit.
    const auto enabled=kernel.registry.find("/CONFIG/BT/bt_enable");
    const auto flight=kernel.registry.find("/CONFIG/SYSTEM/flight_mode");
    const auto config=kernel.registry.find("/CONFIG/BT/bt_config");
    if(enabled!=kernel.registry.end()&&flight!=kernel.registry.end()&&config!=kernel.registry.end()){
        const unsigned mode=(config->second&1u)?0x80u:enabled->second?0x09u:0u;
        kernel.bt_boot_configuration=uint8_t(mode|(flight->second?2u:0u));
        // SceWlanBt 3.74 0x81008388 reads its own four. wifi_config remembers Wi-Fi switched off by flight mode.
        const auto setting=[&](const char* key,int64_t otherwise){const auto found=kernel.registry.find(key);return found==kernel.registry.end()?otherwise:int64_t(found->second);};
        auto& wlan=kernel.wlan.emplace(KernelObjects::Wlan{});
        wlan.wanted=(setting("/CONFIG/NET/wifi_flag",0)?1u:0u)|(flight->second?2u:0u);
        wlan.power_save=setting("/CONFIG/NET/wifi_power_save",1)!=0;
        if(wlan.wanted==3u&&setting("/CONFIG/NET/wifi_config",0)){wlan.wanted=2;wlan.flight=2;}
    }
}
// Runtime form written by psvn.py after hash checks: "psvn-idstorage 1", then "<leaf> absent|<1024 hex>" lines.
static void load_idstorage(Machine& machine,const std::string& file){
    auto& kernel=*machine.kernel_objects;
    std::ifstream input(file,std::ios::binary);std::string magic,leaf,value;unsigned version=0;
    if(!(input>>magic>>version)||magic!="psvn-idstorage"||version!=1)throw Fault("unsupported console IdStorage");
    auto hex=[](char c){return c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:-1;};
    kernel.idstorage.emplace();
    while(input>>leaf){
        if(!(input>>value)||leaf.size()<3||leaf.size()>6||leaf.compare(0,2,"0x")||!std::all_of(leaf.begin()+2,leaf.end(),[&](char c){return hex(c)>=0;}))throw Fault("invalid console IdStorage record");
        auto number=std::stoul(leaf,nullptr,16);std::optional<std::array<uint8_t,512>> data;
        if(value!="absent"){
            if(value.size()!=1024||!std::all_of(value.begin(),value.end(),[&](char c){return hex(c)>=0;}))throw Fault("invalid console IdStorage leaf data");
            data.emplace();for(unsigned i=0;i<512;i++)(*data)[i]=uint8_t(hex(value[2*i])*16+hex(value[2*i+1]));
        }
        if(number>0xffef||kernel.idstorage->size()>=1024||!kernel.idstorage->emplace(uint16_t(number),data).second)throw Fault("console IdStorage leaf out of range, duplicate or over budget");
    }
    if(!input.eof())throw Fault("console IdStorage read failed");
}
// Runtime forms written by psvn.py after validation: "psvn-emmc 1" with "<partition> absent" lines (D14),
// "psvn-media 1" with "<slot> empty" lines (D13) and "psvn-tm0 1" with "<path> absent" lines (D40).
static void load_declarations(std::optional<std::set<std::string>>& names,const std::string& file,const char* magic_name,const char* state,size_t longest=16){
    std::ifstream input(file,std::ios::binary);std::string magic,name,value;unsigned version=0;
    if(!(input>>magic>>version)||magic!=magic_name||version!=1)throw Fault("unsupported console declaration store");
    names.emplace();
    while(input>>name){
        if(!(input>>value)||value!=state||name.size()>longest||names->size()>=16||!names->insert(name).second)throw Fault("invalid console declaration record");
    }
    if(!input.eof())throw Fault("console declaration store read failed");
}
// D41 system software version record: `psvn-system-version 1`, `version 0x<8 hex>`, `source pup|snvs`, `firmware-sha256 <64 hex>`.
static void load_installed_version(Machine& m,const std::string& file,const std::filesystem::path* sa0){
    std::ifstream input(file,std::ios::binary);std::string magic,key[3],value[3];unsigned version=0;
    if(!(input>>magic>>version)||magic!=(sa0?"psvn-sa0-version":"psvn-system-version")||version!=1)throw Fault("unsupported system software version record");
    for(int i=0;i<3;i++)if(!(input>>key[i]>>value[i]))throw Fault("incomplete system software version record");
    std::string extra;if(input>>extra||!input.eof())throw Fault("unexpected system software version record content");
    auto hex=[](const std::string& text,size_t digits){return text.size()==digits&&std::all_of(text.begin(),text.end(),[](char ch){return std::isxdigit(uint8_t(ch))&&!std::isupper(uint8_t(ch));});};
    if(key[0]!="version"||value[0].size()!=10||value[0].compare(0,2,"0x")||!hex(value[0].substr(2),8)||key[1]!="source"||(value[1]!="pup"&&value[1]!="snvs")||
       key[2]!="firmware-sha256"||!hex(value[2],64))throw Fault("invalid system software version record");
    const auto word=uint32_t(std::stoul(value[0].substr(2),nullptr,16));
    if(sa0){
        if(sa0->filename()!="sa0"||sa0->parent_path().filename()!="sa0-"+value[2]||value[1]!="pup"||
           value[0].find_first_not_of("0123456789",2)<6)
            throw Fault("invalid system-data version or installation binding");
        m.kernel_objects->sa0_version=word;m.kernel_objects->sa0_pup_sha256=value[2];
        return;
    }
    m.kernel_objects->system_version=word;
    m.kernel_objects->system_version_source=value[1];m.kernel_objects->system_version_firmware=value[2];
}
static void load_identity(Machine& m,std::optional<std::array<uint8_t,16>>& identity,const std::string& file,const std::string& name){
    if(identity||!m.threads.empty())throw Fault(name+" must be loaded once before guest threads exist");
    std::ifstream input(file,std::ios::binary);
    std::array<uint8_t,16> id{};
    if(!input.read(reinterpret_cast<char*>(id.data()),id.size())||input.peek()!=EOF||!input.eof()||input.bad())
        throw Fault("the console "+name+" must be exactly 16 bytes");
    identity=id;
}
void load_open_psid(Machine& m,const std::string& file){load_identity(m,m.kernel_objects->open_psid,file,"OpenPSID");}
void load_console_id(Machine& m,const std::string& file){load_identity(m,m.kernel_objects->console_id,file,"ConsoleId");}
// SceError 3.74 0x8100035c: groups, then the codes. The original leaves its table empty when a limit is exceeded.
static void load_error_table(KernelObjects& kernel,const std::filesystem::path& path){
    std::ifstream file(path,std::ios::binary);
    const std::vector<uint8_t> bytes{std::istreambuf_iterator<char>(file),{}};
    const auto half=[&](size_t at){if(at+2>bytes.size())throw Fault("truncated firmware error table");return uint16_t(bytes[at]|bytes[at+1]<<8);};
    KernelObjects::ErrorTable table;
    const size_t groups=half(4),codes=8+groups*8;table.numbered=half(6);
    table.first_number=half(codes);const size_t count=half(codes+2);
    if(!file||groups>32||count>20000||bytes.size()<codes+4+count*4)throw Fault("invalid firmware error table");
    for(size_t at=8;at<codes;at+=8){
        const std::string name(reinterpret_cast<const char*>(bytes.data()+at+4),4);
        table.groups.push_back({half(at),half(at+2),name.substr(0,name.find('\0'))});
    }
    for(size_t at=codes+4;table.codes.size()<count;at+=4)table.codes.push_back(half(at)|uint32_t(half(at+2))<<16);
    kernel.error_table=std::move(table);
}
void load_system_version(Machine& m,const std::string& file){load_installed_version(m,file,nullptr);}
void load_sa0_version(Machine& m,const std::string& file,const std::string& mount){
    const std::filesystem::path path(mount);load_installed_version(m,file,&path);
}
// Swaps a small state file in whole, so a failed write keeps the previous one.
static void replace_file(const std::string& file,const std::string& data){
    auto temporary=file+".tmp";
    {std::ofstream output(temporary,std::ios::binary|std::ios::trunc);output<<data;if(!output.flush())throw Fault("state file write failed");}
    std::error_code error;
    // Windows scanners briefly hold freshly written files without delete sharing: retry the whole-file swap, never skip it.
    for(int attempt=0;attempt<=50;attempt++){
        std::filesystem::rename(temporary,file,error);
        if(!error)break;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    if(error)throw Fault(("state file replace failed: "+error.message()).c_str());
}
// Replaces exactly one store record.
static void persist_registry_record(const std::string& file,const char* type,const std::string& path,const std::string& value,bool pending){
    std::ifstream input(file,std::ios::binary);std::string data((std::istreambuf_iterator<char>(input)),std::istreambuf_iterator<char>());
    auto needle="\n"+std::string(type)+" "+path+" ";auto at=data.find(needle);auto end=at==std::string::npos?at:data.find('\n',at+1);
    if(!input||end==std::string::npos||data.find(needle,at+1)!=std::string::npos)throw Fault("registry store record cannot be updated");
    input.close();
    if(pending&&data.compare(at+needle.size(),end-at-needle.size(),"@80")!=0)throw Fault("registry generator already consumed");
    data.replace(at+needle.size(),end-at-needle.size(),value);
    replace_file(file,data);
}
static void persist_registry_value(const std::string& file,const std::string& path,uint32_t value){persist_registry_record(file,"int",path,std::to_string(value));}
// During a scoped load the root can already own threads. loader_space has
// checked that the selected process has none and is not executing.
static bool late_image_load(const Machine& m){
    return m.kernel_objects->memory_process==1&&!m.threads.empty();
}
void initialize_process_auth(Machine& machine,uint64_t auth_id){
    auto& process=machine.kernel_objects->processes.at(machine.kernel_objects->memory_process);
    if(late_image_load(machine)||process.auth_id)throw Fault("invalid or late process metadata bootstrap");
    process.auth_id=auth_id;
}
void initialize_process_capability(Machine& machine,const std::array<uint8_t,32>& capability){
    auto& process=machine.kernel_objects->processes.at(machine.kernel_objects->memory_process);
    if(late_image_load(machine)||!process.auth_id||process.capability)throw Fault("invalid or late process capability bootstrap");
    process.capability=capability;
}
void initialize_process_attribute(Machine& machine,const std::array<uint8_t,32>& attribute){
    auto& process=machine.kernel_objects->processes.at(machine.kernel_objects->memory_process);
    if(late_image_load(machine)||!process.auth_id||process.attribute)throw Fault("invalid or late process attribute bootstrap");
    process.attribute=attribute;
}
// Template of the main module's static TLS (module info +0x38..+0x40).
void initialize_process_tls(Machine& m,uint32_t address,uint32_t count,uint32_t size){
    auto& process=m.kernel_objects->processes.at(m.kernel_objects->memory_process);
    if(late_image_load(m)||process.tls_template.size||!size||count>size||size>0x100000)throw Fault("invalid or late process TLS template");
    process.tls_template={address,count,size};
}
void initialize_application_info(Machine& m,const char* title,const char* category,uint32_t attribute,uint32_t attribute2,uint32_t attribute_minor,const uint8_t* data,uint32_t size){
    auto& k=*m.kernel_objects;
    auto& process=k.processes.at(k.memory_process);
    if(!process.auth_id||process.application_info||!title||!category||!data||!size||size>65536)
        throw Fault("invalid application metadata");
    process.application_info=KernelObjects::ApplicationInfo{title,category,attribute,attribute2,attribute_minor,{data,data+size}};
}
// The inventory stores vs0:sys/... while callers may use vs0:/sys/...
// (3.74 InitialSetup 0x8100001e). Match only the optional root separator,
// preserving every component and the exact prepared provider.
static std::string module_path_key(std::string path){
    if((path.starts_with("vs0:/")||path.starts_with("os0:/"))&&(path.size()==5||path[5]!='/'))path.erase(4,1);
    if(path.starts_with("app0:/")&&(path.size()==6||path[6]!='/'))path.erase(5,1);
    return path;
}
void register_module_path(Machine& machine,uint32_t index,const char* path,bool demand){
    auto& paths=machine.kernel_objects->module_paths;
    const auto key=module_path_key(path?path:"");
    if(late_image_load(machine)||index>=machine.modules.size()||!machine.modules[index].dependency||!path||!*path||paths.contains(index)||
       std::any_of(paths.begin(),paths.end(),[&](const auto& entry){return entry.second.path==key;}))throw Fault("invalid or late module path registration");
    paths.emplace(index,KernelObjects::ModulePath{key,demand});
    auto& k=*machine.kernel_objects;
    if(!demand&&k.memory_process!=1)k.processes.at(k.memory_process).preload_order.push_back(index);
}
void register_system_module(Machine& machine,uint32_t identifier,uint32_t flags,const uint32_t* list,uint32_t count){
    auto& paths=machine.kernel_objects->module_paths;
    if(late_image_load(machine)||(!count&&flags!=1&&!(flags&0x20u))||count>64||machine.kernel_objects->system_modules.contains(identifier))throw Fault("invalid or late system module registration");
    KernelObjects::SystemModule entry{flags,{},0};
    for(uint32_t i=0;i<count;i++){
        auto path=paths.find(list[i]);
        if(path==paths.end()||!path->second.demand)throw Fault("system module list names a module outside the demand-loaded set");
        entry.modules.push_back(list[i]);
    }
    machine.kernel_objects->system_modules.emplace(identifier,std::move(entry));
}
// motion_dummy.skprx 3.74, the motion driver of a PS TV: fixed answers, all of them zeros except the diagonal of the two
// calibrations. `one` is the offset of the first 1.0f, which repeats every 20 bytes.
struct DummyMotion{std::string_view name;uint32_t size,one;};
static const DummyMotion* dummy_motion(const Import& im){
    static constexpr std::array<DummyMotion,12> answers{{{"sceMotionDevGetDeviceInfo",44,0},{"sceMotionDevGetGyroCalibData",108,16},
        {"sceMotionDevGetAccCalibData",96,4},{"sceMotionDevGetGyroBias",16,0},{"sceMotionDevGetDeviceLocation",48,0},
        {"sceMotionDevGetCurrentMagnCalibData",52,0},{"sceMotionDevSetSamplingMode",0,0},{"sceMotionDevSamplingStart",0,0},
        {"sceMotionDevSamplingStop",0,0},{"sceMotionDevMagnSamplingStart",0,0},{"sceMotionDevMagnSamplingStop",0,0},{"sceMotionDevRead",240,0}}};
    if(im.library!=0x1f766ac7u)return nullptr;
    const auto found=std::ranges::find(answers,std::string_view(im.name),&DummyMotion::name);
    return found==answers.end()?nullptr:&*found;
}
// ACMgr 3.74 ksceSblACMgrIsGameProgram2 0x81000738.
static bool game_program(uint64_t auth){return (auth>>52)==0x210||auth==0x2f00000000000001ull;}
static bool demand_module(const Machine& machine,size_t index){
    auto found=machine.kernel_objects->module_paths.find(index);
    return machine.modules.at(index).system_id||(found!=machine.kernel_objects->module_paths.end()&&found->second.demand);
}
// ModuleMgr 3.74 0x81006454: bit 12 of the flags of the module holding an address marks a system module; an address
// outside every module reads as zero. 0x81001518 sets it from load flag 0x8000, which the preload (0x810033c6, packaged
// app0:sce_module alternates included) and the load by system path or ID (0x810084b8) pass. A load by path (0x81008178)
// and the main program (load flag 4) leave it clear.
static bool system_module_address(const Machine& machine,uint32_t address){
    address&=~1u;
    for(size_t index=0;index<machine.modules.size();index++){
        const auto& module=machine.modules[index];
        if(address<module.code_base||address-module.code_base>=module.code_size)continue;
        return module.dependency&&!machine.kernel_objects->module_loader_process.contains(index);
    }
    return false;
}
// Index of the loaded module with a segment that holds the address, or modules.size().
static size_t module_by_address(const Machine& machine,uint32_t address){
    for(size_t index=0;index<machine.modules.size();index++){
        const auto& module=machine.modules[index];
        if(!module.info||module.uid<=0)continue;
        for(const auto& segment:module.info->segments)if(address-segment.base<segment.size)return index;
    }
    return machine.modules.size();
}
static void write_module_info(Machine& m,Cpu& c,uint32_t nid,size_t index,uint32_t output){
    const auto& module=m.modules.at(index);const auto& k=*m.kernel_objects;
    if(!module.info)m.fault(c.r[15],nid,"module has no prepared SCE module info");
    const auto& info=*module.info;
    std::string path;
    if(index){
        // A load by path keeps the resolved path (0x810080e8), which the runtime does not retain.
        if(k.module_loader_process.contains(index)||!k.module_paths.contains(index))m.fault(c.r[15],nid,"path of a module loaded by path is not audited");
        path=k.module_paths.at(index).path;
    }else if(k.direct_application){
        // D18 direct entry has no launch request. This is the installed path that AppMgr hands to ProcessMgr for a
        // game on the memory card (0x810229f0..0x81022a1e); inferred for this context.
        path="ux0:app/"+k.processes.at(1).sysroot_title_id.value()+"/eboot.bin";
    }else if(k.path_launch&&k.path_launch->staged_pid==k.memory_process)path=k.path_launch->path;
    else m.fault(c.r[15],nid,"main module path of this launch is not retained");
    // 0x8100617c..0x81006278: module states 1, 2 and 16 read 2, a started module 6 and the rest 9. The main program
    // (load flag 4) is started before its first instruction (0x81001c50).
    uint32_t state=2;
    if(!index||module.state==ModuleState::started)state=6;
    else if(module.state==ModuleState::stopping)state=9;
    else if(module.state!=ModuleState::mapped&&module.state!=ModuleState::loaded&&module.state!=ModuleState::starting)
        m.fault(c.r[15],nid,"info of a module in this state is not audited");
    std::array<uint8_t,0x1b8> record{};
    auto word=[&](size_t at,uint32_t value){std::memcpy(record.data()+at,&value,4);};
    word(0,uint32_t(record.size()));word(4,uint32_t(module.uid));word(8,info.attribute|uint32_t(info.version)<<16);
    std::memcpy(record.data()+12,info.name.data(),std::min<size_t>(info.name.size(),26));
    word(0x2c,info.start);word(0x30,info.stop);word(0x34,info.exit);
    for(size_t i=0;i<4;i++)word(0x38+4*i,info.unwind[i]);
    for(size_t i=0;i<3;i++)word(0x48+4*i,info.tls[i]);
    std::memcpy(record.data()+0x54,path.data(),std::min<size_t>(path.size(),256));
    if(info.segments.size()>4)m.fault(c.r[15],nid,"module info with more than four segments is not audited");
    for(size_t i=0;i<info.segments.size();i++){
        const auto& segment=info.segments[i];const size_t at=0x154+0x18*i;
        // 0x8100082a: the low flag byte and bits 20-26 are kept.
        word(at,0x18);word(at+4,(segment.flags&0xff)|(segment.flags&0x07f00000));
        word(at+8,segment.base);word(at+12,segment.size);word(at+16,segment.file_size);
    }
    word(0x1b4,state);
    std::memcpy(m.ptr(output,uint32_t(record.size()),true),record.data(),record.size());
}
static bool begin_module_start(Machine&,Cpu&,size_t,KernelObjects::ModuleStart);
static bool continue_system_load(Machine&,Cpu&,KernelObjects::ModuleStart);
static void unload_module(Machine&,size_t);
static bool begin_module_stop(Machine&,Cpu&,size_t,KernelObjects::ModuleStart);
// Index of a module that a process loaded by path, for the stop and unload services.
static size_t loaded_module(Machine& m,Cpu& c,uint32_t uid){
    const auto module=std::find_if(m.modules.begin(),m.modules.end(),[&](const auto& entry){return entry.uid>0&&uint32_t(entry.uid)==uid;});
    if(module==m.modules.end())m.fault(c.r[15],uid,"module unload of an unknown UID is not audited");
    const auto index=size_t(module-m.modules.begin());
    if(!m.kernel_objects->module_loader_process.contains(index))m.fault(c.r[15],uid,"unload of a module not loaded by sceKernelLoadModule is not audited");
    return index;
}
static bool continue_system_unload(Machine&,Cpu&,KernelObjects::ModuleStart);
static const char* module_state(ModuleState state){switch(state){case ModuleState::mapped:return "mapped";case ModuleState::starting:return "starting";case ModuleState::started:return "started";case ModuleState::loaded:return "loaded";case ModuleState::stopping:return "stopping";case ModuleState::stopped:return "stopped";default:return "failed";}}
static uint32_t process_id(Machine& m,Cpu& c){
    auto owner=m.kernel_objects->thread_process.find(m.current);
    if(owner==m.kernel_objects->thread_process.end()||!m.kernel_objects->processes.contains(owner->second))m.fault(c.r[15],0,"current guest thread has no registered process");
    return uint32_t(owner->second);
}
// Thread permission that SceSysroot reports (ThreadMgr 0x810008bd reads TPIDRPRW+0x2c) during a user syscall.
// The SVC entry (IntrMgr 0x81000f78) resets +0x2c to the thread's base +0x28, which thread creation
// (ThreadMgr 0x81006668) copies from process+0xa0. ProcessMgr 0x81001a6c stores there the first word
// of the SELF capability field (auth info +0x10).
static uint32_t syscall_access_level(Machine& m,Cpu& c,uint32_t nid){
    if(m.kernel_objects->file_access.level)return *m.kernel_objects->file_access.level;
    const auto& capability=m.kernel_objects->processes.at(int(process_id(m,c))).capability;
    if(!capability)m.fault(c.r[15],nid,"process has no prepared original SELF capabilities");
    uint32_t level;std::memcpy(&level,capability->data(),4);
    return level;
}
static KernelObjects::Process& process_clocks(Machine& m,Cpu& c,uint32_t nid){
    auto& process=m.kernel_objects->processes.at(int(process_id(m,c)));
    if(!process.power_clocks){
        if(!process.auth_id)m.fault(c.r[15],nid,"process has no verified original SELF metadata");
        const bool game=(*process.auth_id>>52)==0x210u||*process.auth_id==0x2f00000000000001ull;
        process.power_clocks=std::array<uint32_t,4>{222,333,111,game?111u:0u};
    }
    return process;
}
// ksceKernelSetPermission around the file operations of one kernel service.
struct FileAccessScope {
    KernelObjects& k;KernelObjects::FileAccess saved;
    FileAccessScope(KernelObjects& objects,uint32_t level):k(objects),saved(objects.file_access){k.file_access={level,0};}
    ~FileAccessScope(){k.file_access=saved;}
    FileAccessScope(const FileAccessScope&)=delete;FileAccessScope& operator=(const FileAccessScope&)=delete;
};
// ACMgr 3.74 ksceSblACMgrConvertModeToFsAttribute (0x8100021d) for exFAT mount classes 2 and 3 (0x81001350).
static uint32_t fs_attribute(Machine& m,Cpu& c,uint32_t nid,uint32_t mode,uint32_t& attribute){
    if(mode==0x1000000u)m.fault(c.r[15],nid,"ACMgr mode 0x1000000 attribute conversion is not audited");
    const auto level=syscall_access_level(m,c,nid);
    // 0x810027c4 (levels 0x40/0x80) and 0x81002854 (levels 0x10/0x20): exact matches only.
    static constexpr std::array<std::pair<uint32_t,uint32_t>,10> system{{{0x10186,0},{0x186,0},{0x10106,1},{0x106,4},
        {0x10104,5},{0x104,5},{0x10006,6},{0x6,6},{0x10004,7},{0x4,7}}};
    static constexpr std::array<std::pair<uint32_t,uint32_t>,2> application{{{0x180,0},{0x100,1}}};
    auto lookup=[&](auto& table,uint32_t key){
        for(auto [bits,value]:table)if(bits==key){attribute=value;return 0u;}
        return 0x80010016u;
    };
    if(level==0x40||level==0x80)return lookup(system,mode&0x10186u); // 0x8100131c cannot refuse these levels
    if(level==0x10||level==0x20){
        // 0x8100131c refuses these levels only an attribute with bit 2, which this table never gives.
        if(m.kernel_objects->file_access.drive_depth)m.fault(c.r[15],nid,"creation by an application in a save data drive is not audited");
        return lookup(application,mode&0x180u);
    }
    return 0x80010016u;
}
// exFAT 3.74 names (0x81000e34 UTF-8 -> UTF-16, 0x810014d0 validation). Only standard UTF-8 is
// modelled: exFAT silently truncates the other sequences IoFileMgr accepts.
static bool exfat_units(const std::string& name,std::u16string& out){
    for(std::size_t i=0;i<name.size();){
        const auto lead=uint8_t(name[i]);uint32_t point;std::size_t length;
        if(lead<0x80){point=lead;length=1;}
        else if(lead>=0xc2&&lead<=0xdf){point=lead&0x1fu;length=2;}
        else if(lead>=0xe0&&lead<=0xef){point=lead&0x0fu;length=3;}
        else if(lead>=0xf0&&lead<=0xf4){point=lead&0x07u;length=4;}
        else return false;
        if(i+length>name.size())return false;
        for(std::size_t k=1;k<length;k++){const auto next=uint8_t(name[i+k]);if((next&0xc0)!=0x80)return false;point=point<<6|(next&0x3fu);}
        if((length==3&&point<0x800)||(length==4&&(point<0x10000||point>0x10ffff))||(point>=0xd800&&point<=0xdfff))return false;
        if(point>=0x10000){point-=0x10000;out+=char16_t(0xd800+(point>>10));out+=char16_t(0xdc00+(point&0x3ff));}
        else out+=char16_t(point);
        i+=length;
    }
    return true;
}
// The IoFileMgr parse splits at '/' alone, but exFAT looks a name up after turning each '\\' into '/' (0x81001502).
// Creating an entry with such a name still stops below.
static void exfat_separators(const WritableMount& mount,std::vector<std::string>& components){
    if(mount.volume.fat16())return;
    std::vector<std::string> split;
    for(const auto& name:components)
        for(std::size_t at=0,end=0;end!=std::string::npos;at=end+1){end=name.find('\\',at);if(auto part=name.substr(at,end-at);!part.empty())split.push_back(std::move(part));}
    if(!split.empty())components=std::move(split);
}
// Components that exFAT stores unchanged. Everything that 0x810014d0 rewrites or rejects stops
// here, because the IoFileMgr walk (0x8100fff4) in front of it is not audited for those names.
static void exfat_check_path(Machine& m,Cpu& c,uint32_t nid,const std::vector<std::string>& components){
    std::size_t total=1;
    for(const auto& name:components){
        std::u16string units;
        if(!exfat_units(name,units))m.fault(c.r[15],nid,("exFAT truncation of a non-standard UTF-8 name is not modelled: "+name).c_str());
        const bool forbidden=std::any_of(units.begin(),units.end(),[](char16_t u){
            return (u<0x20&&u!=5)||u=='"'||u==':'||u=='<'||u=='>'||u=='|'||u=='*'||u=='?'||u=='\\';});
        if(forbidden)m.fault(c.r[15],nid,("exFAT forbidden or separator character: IoFileMgr handling is not audited: "+name).c_str());
        if(units.back()=='.'||units.back()==' '||std::all_of(units.begin(),units.end(),[](char16_t u){return u=='.'||u==' ';}))
            m.fault(c.r[15],nid,("exFAT trailing dot/space rewrite or rejection is not audited here: "+name).c_str());
        // 0x810012e2: 255 UTF-16 units per name; 0x81001610: the partition path stays below 0x104 units.
        if(units.size()>255)m.fault(c.r[15],nid,"exFAT name over 255 UTF-16 units: IoFileMgr handling is not audited");
        total+=units.size()+(&name!=&components.front());
    }
    if(total>=0x104)m.fault(c.r[15],nid,"exFAT partition path over 259 UTF-16 units: IoFileMgr handling is not audited");
}
// exFAT compares names after the volume's own up-case table (0x8100b724, 0x8100bc38); mount
// requires its first 128 entries to be ASCII toupper. A D34 partition carries no table, so a
// result that could depend on how non-ASCII units fold stops instead of being guessed.
static const WritableMount::Entry* exfat_find(Machine& m,Cpu& c,uint32_t nid,const WritableMount& mount,const std::vector<std::string>& components){
    if(const auto* exact=mount.find(components))return exact;
    // FAT16 (D37): the search 0x8100f9f4 folds ASCII a-z only, so the folded key is exact for long names; it also
    // matches 8.3 aliases, which would resolve to an entry under another key.
    if(mount.volume.fat16()){
        if(mount.alias(components))m.fault(c.r[15],nid,("FAT16 lookup through an 8.3 alias is not modelled: "+components.back()).c_str());
        return nullptr;
    }
    std::u16string wanted;exfat_units(components.back(),wanted);
    const std::vector<std::string> parent(components.begin(),components.end()-1);
    const auto prefix=parent.empty()?std::string():mount.key(parent)+'/';
    for(const auto& [key,entry]:mount.entries){
        if(key.compare(0,prefix.size(),prefix)||key.find('/',prefix.size())!=std::string::npos)continue;
        std::u16string other;exfat_units(entry.path.substr(entry.path.rfind('/')+1),other);
        if(other.size()!=wanted.size())continue;
        bool same=true;
        for(std::size_t i=0;i<other.size()&&same;i++){
            auto a=other[i],b=wanted[i];
            if(a<0x80&&b<0x80)same=(a>='a'&&a<='z'?a-32:a)==(b>='a'&&b<='z'?b-32:b);
        }
        if(same)m.fault(c.r[15],nid,("exFAT name comparison depends on the volume up-case table, which this partition does not carry: "+components.back()).c_str());
    }
    return nullptr;
}
// The generic parse 0x81004718 looks the device up among mounts (0x81009e94) and fails with
// 0x80010013 at 0x81004a30 when none matches. ux0 and gro0 are mounted only from a present card
// (D13); a slot declared empty leaves them unmounted.
// D39: "td<12 hex>" names exist only as AppMgr FIOS overlay targets and are never IoFileMgr devices, and "PD<12 hex>d0" is
// the device of a PfsMgr drive that only this runtime's redirect mounts create. Outside an overlay of the caller and the
// drive table, IoFileMgr's case-sensitive mount lookup misses them.
static bool released_mount_device(Machine& m,const std::string& device){
    auto hex=[&](size_t from){return std::all_of(device.begin()+ptrdiff_t(from),device.begin()+ptrdiff_t(from+12),[](char ch){return std::isdigit(uint8_t(ch))||(ch>='a'&&ch<='f');});};
    if(device.size()==14&&device.starts_with("td")&&hex(2))return true;
    return device.size()==16&&device.starts_with("PD")&&hex(2)&&device.ends_with("d0")&&!m.kernel_objects->pfs_drives.contains(device.substr(0,15));
}
static uint32_t empty_slot_error(Machine& m,Cpu& c,uint32_t nid,const char* slot){
    const auto& empty=m.kernel_objects->media_empty;
    if(!empty||!empty->contains(slot))m.fault(c.r[15],nid,("removable-media slot is not declared empty (D13): "+std::string(slot)).c_str());
    return 0x80010013u;
}
static uint32_t absent_partition_error(Machine& m,Cpu& c,uint32_t nid,const std::string& partition);
// Bit 0 of the Syscon NVS byte at 0x486 (SblSsMgr item 5): ux0 is the removable card, not the internal memory card.
// SceShell keeps it that way (0x811c8e92): it sets the bit when ux0 moves to the card and clears it when ux0 moves inside.
// The console profile decides it: no internal-memory-card hardware and no userext partition leave only the card. With
// both, the Shell settles on the card whenever one is inserted.
static bool external_memory_card(Machine& m,Cpu& c,uint32_t nid){
    if(m.kernel_objects->internal_memory_card){
        if(!m.kernel_objects->ux0)m.fault(c.r[15],nid,"ux0 on the internal memory card is not implemented (D53)");
        return true;
    }
    absent_partition_error(m,c,nid,"userext");
    return true;
}
static uint32_t absent_partition_error(Machine& m,Cpu& c,uint32_t nid,const std::string& partition){
    const auto& absent=m.kernel_objects->emmc_absent;
    if(!absent)m.fault(c.r[15],nid,"console has no internal partition map (D14)");
    if(!absent->contains(partition))m.fault(c.r[15],nid,("internal partition is not declared absent (D14): "+partition).c_str());
    return 0x80010013u;
}
static std::optional<uint32_t> unmounted_media(Machine& m,Cpu& c,uint32_t nid,const std::string& device){
    // The IoFileMgr 3.74 mount record at 0x8101e05c binds pd0: to sdstor0:int-lp-ign-pidata.
    if(device=="pd0"&&m.kernel_objects->pd0_data.empty())return absent_partition_error(m,c,nid,"pidata");
    // ud0: is sdstor0:int-lp-ign-updater. A console without the partition declares it absent.
    if(device=="ud0"&&!m.kernel_objects->ud0)return absent_partition_error(m,c,nid,"updater");
    if(device=="tm0"&&!m.kernel_objects->tm0)return absent_partition_error(m,c,nid,"vtrm"); // D53
    if(device=="ux0"&&m.kernel_objects->ux0)return std::nullopt; // D45
    if(released_mount_device(m,device))return 0x80010013u;
    const char* slot=device=="ux0"?"mcd":device=="gro0"||device=="grw0"?"gcd":nullptr;
    if(!slot)return std::nullopt;
    if(device=="ux0"&&m.kernel_objects->internal_memory_card)m.fault(c.r[15],nid,"ux0 on the internal memory card is not implemented (D53)");
    return empty_slot_error(m,c,nid,slot);
}
// D34/D37/D45/D53 writable mounts: ur0 and ux0 (exFAT), vd0, ud0 and tm0 (FAT16). Any other device stops for the named operation.
static bool writable_device(const std::string& device){return device=="ur0"||device=="vd0"||device=="ud0"||device=="ux0"||device=="tm0";}
// D45: the application of a direct entry comes from the read-only D44 tree. A card without installed applications (D46)
// does not show it and never answers that it is absent.
static void card_guard(Machine& m,Cpu& c,uint32_t nid,const VfsPath& path){
    if(path.device!="ux0")return;
    static const std::set<std::string> installed{"APP","PATCH","ADDCONT","LICENSE","APPMETA","PSPEMU"};
    if(m.kernel_objects->direct_application&&!m.kernel_objects->ux0->find({"app"})&&!path.components.empty()&&installed.contains(fold_ascii(path.components.front())))
        m.fault(c.r[15],nid,("installed content is not part of the virtual memory card: "+path.components.front()).c_str());
    if(!m.kernel_objects->file_access.drive_depth&&syscall_access_level(m,c,nid)<0x40)m.fault(c.r[15],nid,"application-level access to the memory card outside a mount is not audited");
}
// D37: the console registry (D10) is the only representation of vd0:registry. FAT names fold ASCII a-z only, so every
// spelling of that directory, and everything below it, stops until its storage format is audited and unified.
static void registry_guard(Machine& m,Cpu& c,uint32_t nid,const VfsPath& path){
    if(path.device=="vd0"&&!path.components.empty()&&fold_ascii(path.components.front())=="REGISTRY")
        m.fault(c.r[15],nid,"direct vd0:registry access: the registry is kept by D10 and its vd0 storage format is not audited");
    // D53: tm0 also holds the update token (D40), activation and pairing data, which the volume does not have. Only the
    // directory the Shell keeps its launch list in is served, so no answer about the others is invented.
    if(path.device=="tm0"&&(path.components.empty()||fold_ascii(path.components.front())!="TELEPORT"))
        m.fault(c.r[15],nid,"tm0 outside tm0:teleport is not part of the virtual partition (D40, D53)");
}
static WritableMount& writable_mount(Machine& m,Cpu& c,uint32_t nid,const VfsPath& path,const char* operation){
    auto& k=*m.kernel_objects;
    if(!writable_device(path.device))m.fault(c.r[15],nid,(std::string(operation)+" on this device is not audited: "+path.device).c_str());
    registry_guard(m,c,nid,path);card_guard(m,c,nid,path);
    auto& mount=k.writable(path.device);
    if(!mount)m.fault(c.r[15],nid,("console has no writable "+path.device+" partition (D34, D37, D45)").c_str());
    return *mount;
}
// IoFileMgr 3.74 ksceIoMkdir (0x81000ad5 -> 0x810090b5) on the D34 writable partition.
// SceDateTime {u16 year, month, day, hour, minute, second; u32 microsecond} for an SceRtc tick
// (microseconds since 0001-01-01): H. Hinnant's civil-date algorithm with March-based years.
// Microseconds since year 1, the RTC tick, of a host file time.
static uint64_t host_tick(std::filesystem::file_time_type time){
#ifdef _MSC_VER
    const auto known=std::chrono::clock_cast<std::chrono::system_clock>(time);
#else
    const auto known=std::chrono::file_clock::to_sys(time);
#endif
    return uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(known.time_since_epoch()).count())+62135596800000000ull;
}
static std::array<uint8_t,16> sce_datetime(uint64_t tick){
    const uint64_t us=tick%86400000000ull;const int64_t z=int64_t(tick/86400000000ull)-719162+719468;
    const int64_t era=z/146097,doe=z-era*146097,yoe=(doe-doe/1460+doe/36524-doe/146096)/365,doy=doe-(365*yoe+yoe/4-yoe/100),mp=(5*doy+2)/153;
    const uint16_t day=uint16_t(doy-(153*mp+2)/5+1),month=uint16_t(mp<10?mp+3:mp-9),year=uint16_t(yoe+era*400+(month<=2));
    const uint16_t fields[6]={year,month,day,uint16_t(us/3600000000ull),uint16_t(us/60000000ull%60),uint16_t(us/1000000%60)};
    const uint32_t micro=uint32_t(us%1000000);
    std::array<uint8_t,16> out{};std::memcpy(out.data(),fields,12);std::memcpy(out.data()+12,&micro,4);
    return out;
}
// exFAT 3.74 time source 0x810129e8 calls the hook at 0x8101d008, which nothing installs (no store, relocation,
// export or variable import reaches it), so every time exfatfs generates itself is 2000-01-01 00:00:00.
static constexpr uint64_t exfat_generated_tick=63082281600000000ull;
// ACMgr access checks used by IoFileMgr (walk 0x81004bb8, parent 0x8100c794, open 0x8100c924, read
// 0x8100c7f8, write 0x8100c85c) reach ACMgr 0x810014e8 with the exFAT entry attribute: the permission for
// attribute&7 comes from table 0x81002864 (levels 0x40/0x80) or 0x81002834 (levels 0x10/0x20); any other
// level is refused. The check passes when every mask bit is granted.
static bool acmgr_allows(Machine& m,Cpu& c,uint32_t nid,uint32_t attribute,uint32_t mask){
    static constexpr std::array<uint8_t,8> system{0xb,0xb,0xb,0xb,0xb,0x9,0xb,0x9},user{0xb,0x9,0xb,0x9,0x1,0x1,0x0,0x0};
    // PfsMgr 0x8100892c: a save data drive (mode 5) shows attributes 0 and 1 as 1, read-only to applications, which save
    // through AppMgr. Its own operations on the source raise the permission to 0x40 (0x81008adc) and never refuse.
    if(m.kernel_objects->file_access.drive_depth&&!(attribute&6))attribute|=1;
    if(m.kernel_objects->file_access.drive_depth&&m.kernel_objects->file_access.sealed)attribute=1; // see resolve_user_path
    const auto level=syscall_access_level(m,c,nid);
    uint32_t granted=0;
    if(level==0x40||level==0x80)granted=system[attribute&7];
    else if(level==0x10||level==0x20)granted=user[attribute&7];
    return (granted&mask)==mask;
}
// The mount-root vnode of ur0 and vd0 carries ACMgr attribute 0x14 (exfat "set root" 0x81008e31 with 0x810002bc: the
// device mode 0x106 converted at the mounting thread's level, | 0x10). Its attr & 7 is 4 at levels 0x40/0x80 and 1 at
// 0x10/0x20; both grant mask 1 at every level and mask 3 only at system level, so 4 models either.
static constexpr uint32_t volume_root_attribute=4;
// A path inside a PFS drive is walked from the drive's root. PfsMgr 0x81002136 gives the root of a save data drive the
// attribute 0x8000, whose low bits are 0.
static std::size_t first_component(const Machine& m){return m.kernel_objects->file_access.drive_depth+1;}
static uint32_t mount_root(const Machine& m){return m.kernel_objects->file_access.drive_depth?0u:volume_root_attribute;}
// exFAT 3.74 stat fill 0x81001af8, shared by getstat (vop 14) and dread: st_mode from ACMgr table 0x81002814 (attr&7)
// with 0x1000 for a directory or 0x2000 for a file, st_size from the stream, and the times in whole seconds (the
// in-memory node keeps no sub-second part): ctime Create, atime LastAccessed (only set at creation), mtime LastModified.
// IoFileMgr's user paths (flag 0) clear st_attr; st_private stays as it was.
static void exfat_stat(const WritableMount& mount,const WritableMount::Entry& entry,uint8_t* stat){
    static constexpr std::array<uint32_t,8> modes{0x186,0x106,0x186,0x106,0x106,0x104,0x006,0x004};
    const uint32_t mode=modes[entry.attribute&7]|(entry.directory?0x1000u:0x2000u),attribute=0;
    // A directory's size is its stream DataLength: whole clusters, never shrinking (D35).
    const uint64_t size=mount.data_length(entry);
    // FAT16 (D37, loader 0x81012b9c): DOS times keep even seconds, the access time is the creation date at
    // midnight, and no time zone applies. A FAT directory's size is its chain (new: one cluster, 0x8100896a).
    const bool fat=mount.volume.fat16();
    auto seconds=[&](uint64_t tick){return tick-tick%(fat?2000000:1000000);};
    const auto accessed=fat?entry.created-entry.created%uint64_t(86400000000):entry.created;
    std::memcpy(stat,&mode,4);std::memcpy(stat+4,&attribute,4);std::memcpy(stat+8,&size,8);
    for(auto [offset,tick]:{std::pair{0x10,entry.created},std::pair{0x20,accessed},std::pair{0x30,entry.modified}}){
        const auto date=sce_datetime(seconds(tick));std::memcpy(stat+offset,date.data(),16);
    }
}
// What PfsMgr answers to a change inside an installed package's drive is not audited; nothing there ever changes.
static void sealed_guard(Machine& m,Cpu& c,uint32_t nid){
    if(m.kernel_objects->file_access.sealed)m.fault(c.r[15],nid,"changing an installed package through its drive is not audited");
}
static uint32_t vfs_mkdir(Machine& m,Cpu& c,uint32_t nid,const std::string& path,uint32_t mode){
    sealed_guard(m,c,nid);
    // 0x81011ee8: without a device separator the path must start with '/'.
    if(!path.starts_with('/')&&path.find(':')==std::string::npos)return 0x80010016u;
    // 0x810090ca: some bit of 0x00f101ff and none of 0xff0efe00.
    if(!(mode&0x00f101ffu)||(mode&0xff0efe00u))return 0x80010016u;
    VfsPath target;
    if(auto error=parse_vfs_path(path,target))return error;
    if(auto error=unmounted_media(m,c,nid,target.device))return *error;
    if(target.components.empty())return 0; // 0x81009102: nothing to create, the parse result is returned
    auto& mount=writable_mount(m,c,nid,target,"mkdir");
    exfat_check_path(m,c,nid,target.components);
    // 0x81004bb8 walks the parent; exFAT lookup misses are 0x80010002.
    uint32_t parent_attribute=mount_root(m);
    for(std::size_t depth=first_component(m);depth<target.components.size();depth++){
        const auto* entry=exfat_find(m,c,nid,mount,{target.components.begin(),target.components.begin()+depth});
        if(!entry)return 0x80010002u;
        if(!entry->directory)return 0x80010014u; // exFAT 0x810033b8: ENOTDIR
        if(!acmgr_allows(m,c,nid,entry->attribute,1))return 0x80010002u; // a refused read hides the directory
        parent_attribute=entry->attribute;
    }
    // 0x81009160: the parent needs mask 3 before the EEXIST test; the error is returned raw.
    if(!acmgr_allows(m,c,nid,parent_attribute,3))return 0x8001000du;
    // exFAT 0x8100a5ea finds an existing name in any case: 0x80010011. ksceVopMkdir 0x8100eab4:
    // ur0 is mounted writable, so 0x8001001e does not apply.
    if(exfat_find(m,c,nid,mount,target.components))return 0x80010011u;
    // exFAT 0x8100a4c1 converts the mode before the directory lookup.
    uint32_t attribute=0;
    if(auto error=fs_attribute(m,c,nid,mode,attribute))return error;
    // D35: one cluster for the directory (0x810087aa), ENOSPC 0x8001001c when none is free.
    return mount.make_directory(target.components,attribute,exfat_generated_tick);
}
// IoFileMgr 3.74 sync worker 0x810075c8 below a mount: the walk (flag 0x50: blocking locks, negative cache entries,
// no directory requirement) reads every component including the target through ACMgr mask 1, with a refusal hidden
// as ENOENT; a missing component is ENOENT and a file used as a directory ENOTDIR. The flag argument is never
// validated and below the root 0 reaches ksceVopSync 0x8100f668, which flushes only that vnode's buffer cache.
// exFAT 0x81008ef0 -> 0x81005a84 rewrites a dirty entry, commits the bitmap and boot sector and returns the device
// vnode's sync result; its error-masking bit h[0] & 0x4000 is set only by a forced unmount (0x810060e2). D34 metadata is durable after every operation and this runtime keeps no cache, so nothing
// visible changes.
static uint32_t vfs_sync(Machine& m,Cpu& c,uint32_t nid,const VfsPath& target){
    if(auto error=unmounted_media(m,c,nid,target.device))return *error;
    auto& mount=writable_mount(m,c,nid,target,"sync");
    if(mount.volume.fat16()&&!target.components.empty())m.fault(c.r[15],nid,"sync below a FAT16 mount (0x81008ef0 FAT branch) is not audited");
    exfat_check_path(m,c,nid,target.components);
    for(std::size_t depth=first_component(m);depth<=target.components.size();depth++){
        const auto* entry=exfat_find(m,c,nid,mount,{target.components.begin(),target.components.begin()+depth});
        if(!entry)return 0x80010002u;
        if(depth<target.components.size()&&!entry->directory)return 0x80010014u; // exFAT 0x810033b8: ENOTDIR
        if(!acmgr_allows(m,c,nid,entry->attribute,1))return 0x80010002u;
    }
    // The device vnode is sdstor0:int-lp-ign-user (iofm 0x810056f2, 0x81009ffa) with sdstor's table 0x81006440, whose
    // sync 0x81003068 returns 0; its cache sits on a write-through mount (flags 3), so the flush does no I/O.
    return 0;
}
// IoFileMgr 3.74 ksceIoOpen (0x810004a5) -> vfsOpen 0x81008b35 on the D34 writable partition.
// IoFileMgr 3.74 remove worker 0x81006a58 on ur0: parse, walk (a missing or read-refused directory is ENOENT, a
// file used as a directory ENOTDIR), parent ACMgr mask 3 (EACCES), target lookup (missing or read-refused: ENOENT),
// a directory is EISDIR; the file itself needs no write permission and ur0 is writable. exFAT then deletes the
// entry; the parent's on-disk modification time is not updated. An open file takes the SCEDEL~ rename path below.
static uint32_t vfs_remove(Machine& m,Cpu& c,uint32_t nid,const std::string& path){
    sealed_guard(m,c,nid);
    VfsPath target;
    if(auto error=parse_vfs_path(path,target))return error;
    if(auto error=unmounted_media(m,c,nid,target.device))return *error;
    auto& k=*m.kernel_objects;
    auto& mount=writable_mount(m,c,nid,target,"file removal");
    exfat_check_path(m,c,nid,target.components);
    uint32_t parent_attribute=mount_root(m);
    for(std::size_t depth=first_component(m);depth<target.components.size();depth++){
        const auto* parent=exfat_find(m,c,nid,mount,{target.components.begin(),target.components.begin()+depth});
        if(!parent)return 0x80010002u;
        if(!parent->directory)return 0x80010014u;
        if(!acmgr_allows(m,c,nid,parent->attribute,1))return 0x80010002u;
        parent_attribute=parent->attribute;
    }
    if(!acmgr_allows(m,c,nid,parent_attribute,3))return 0x8001000du;
    const auto* existing=exfat_find(m,c,nid,mount,target.components);
    if(!existing||!acmgr_allows(m,c,nid,existing->attribute,1))return 0x80010002u;
    if(existing->directory)return 0x80010015u;
    const auto key=mount.key(target.components);
    if(std::none_of(k.writable_handles.begin(),k.writable_handles.end(),[&](const auto& h){return h.second.device==target.device&&h.second.key==key;})){
        mount.remove_file(*existing);
        return 0;
    }
    // Open file (vp[0x94] > 0, 0x81006ca0): ksceVopSync (D34 is already durable), then the "silly rename". The name as
    // given has bytes 0..6 replaced by "SCEDEL~" (0x8101cec0); while exFAT whiteout 0x8100a97d finds the name taken
    // (EEXIST), byte 6+k becomes '~' for try k, up to index 0x3ff. The whiteout keeps the vnode, so descriptors, the
    // flock record (vp[0x68]) and the data stay; vp state becomes 0x500 and the last close removes the entry
    // (vfsClose 0x8100654c: ur0's mount state is 1 once 0x101 loses 0x100 after mounting, 0x81005064).
    if(mount.volume.fat16())m.fault(c.r[15],nid,"removing an open file on FAT16 (its whiteout vop) is not audited");
    std::string name=target.components.back();
    if(name.size()<7)name.resize(7);
    std::memcpy(name.data(),"SCEDEL~",7);
    auto renamed=target.components;
    for(size_t attempt=0;;attempt++){
        if(attempt){if(6+attempt<name.size())name[6+attempt]='~';else name.push_back('~');}
        if(6+attempt>0x3ff)return 0x80010011u;
        renamed.back()=name;
        exfat_check_path(m,c,nid,renamed);
        if(!exfat_find(m,c,nid,mount,renamed))break;
    }
    const auto new_key=mount.key(renamed),old_identity=target.device+':'+key,new_identity=target.device+':'+new_key;
    mount.rename(target.components,renamed);
    for(auto& [fd,handle]:k.writable_handles)if(handle.device==target.device&&handle.key==key)handle.key=new_key;
    if(auto lock=k.file_locks.find(old_identity);lock!=k.file_locks.end()){k.file_locks.emplace(new_identity,lock->second);k.file_locks.erase(lock);}
    k.deferred_removals.insert(new_identity);
    return 0;
}
// IoFileMgr 3.74 rmdir worker 0x810066cc on a writable mount: parse (no components: 0), walk (a missing or read-refused
// directory is ENOENT, a file used as a directory ENOTDIR), parent ACMgr mask 3 (EACCES) before the target lookup
// (missing or read-refused: ENOENT), a file is ENOTDIR. A directory held open by sceIoDopen (vnode[0x94] > 0) is EBUSY
// 0x80010010 (0x81006776). exfatfs 0x81004fb8: any entry besides "." and ".." is ENOTEMPTY
// 0x8001005a (exFAT 0x8100ee4c, FAT 0x8100f4d4); otherwise the entry set is deleted and the clusters freed.
static uint32_t vfs_rmdir(Machine& m,Cpu& c,uint32_t nid,const VfsPath& target){
    sealed_guard(m,c,nid);
    if(auto error=unmounted_media(m,c,nid,target.device))return *error;
    if(target.components.empty())return 0;
    auto& mount=writable_mount(m,c,nid,target,"rmdir");
    exfat_check_path(m,c,nid,target.components);
    uint32_t parent_attribute=mount_root(m);
    for(std::size_t depth=first_component(m);depth<target.components.size();depth++){
        const auto* parent=exfat_find(m,c,nid,mount,{target.components.begin(),target.components.begin()+depth});
        if(!parent)return 0x80010002u;
        if(!parent->directory)return 0x80010014u;
        if(!acmgr_allows(m,c,nid,parent->attribute,1))return 0x80010002u;
        parent_attribute=parent->attribute;
    }
    if(!acmgr_allows(m,c,nid,parent_attribute,3))return 0x8001000du;
    const auto* existing=exfat_find(m,c,nid,mount,target.components);
    if(!existing||!acmgr_allows(m,c,nid,existing->attribute,1))return 0x80010002u;
    if(!existing->directory)return 0x80010014u;
    const auto& directories=m.kernel_objects->directory_handles;
    if(std::any_of(directories.begin(),directories.end(),[&](const auto& h){return h.second.device==target.device&&h.second.key==mount.key(target.components);}))
        return 0x80010010u;
    const auto prefix=mount.key(target.components)+'/';
    if(std::any_of(mount.entries.begin(),mount.entries.end(),[&](const auto& entry){return entry.first.starts_with(prefix);}))return 0x8001005au;
    mount.remove_directory(target.components);
    return 0;
}
// IoFileMgr 3.74 rename worker 0x81009278 on ur0. The old path follows the remove walk: parent missing or read-refused
// ENOENT, a file used as a directory ENOTDIR, parent ACMgr mask 3 EACCES, source missing or read-refused ENOENT. A new
// path with neither ':' nor a leading '/' is a bare name in the same directory (any '/' or anything but one component
// is EINVAL). A full new path is parsed and walked the same way; no components return 0. Another mount is EPERM
// 0x80010001, an existing destination of any type (also a case variant of the source) is EEXIST. exFAT 0x810056a8
// deletes the old entry set and inserts the new one, keeping size, clusters, attribute and times; open descriptors
// follow the entry.
static uint32_t vfs_rename(Machine& m,Cpu& c,uint32_t nid,const std::string& from,const std::string& to){
    sealed_guard(m,c,nid);
    VfsPath source;
    if(auto error=parse_vfs_path(from,source))return error;
    if(auto error=unmounted_media(m,c,nid,source.device))return *error;
    auto& k=*m.kernel_objects;
    auto& mount=writable_mount(m,c,nid,source,"rename");
    if(source.components.empty())return 0;
    exfat_check_path(m,c,nid,source.components);
    auto walk=[&](const std::vector<std::string>& components)->uint32_t{
        uint32_t parent_attribute=mount_root(m);
        for(std::size_t depth=first_component(m);depth<components.size();depth++){
            const auto* parent=exfat_find(m,c,nid,mount,{components.begin(),components.begin()+depth});
            if(!parent)return 0x80010002u;
            if(!parent->directory)return 0x80010014u;
            if(!acmgr_allows(m,c,nid,parent->attribute,1))return 0x80010002u;
            parent_attribute=parent->attribute;
        }
        return acmgr_allows(m,c,nid,parent_attribute,3)?0:0x8001000du;
    };
    if(auto error=walk(source.components))return error;
    const auto* existing=exfat_find(m,c,nid,mount,source.components);
    if(!existing||!acmgr_allows(m,c,nid,existing->attribute,1))return 0x80010002u;
    std::vector<std::string> target;
    const auto first=to.find_first_not_of(' ');
    const std::string trimmed=first==std::string::npos?std::string():to.substr(first);
    if(trimmed.find(':')==std::string::npos&&!trimmed.starts_with('/')){
        // 0x810096b6: the splitter keeps leading spaces and drops "." and "..", leaving no component.
        if(to.find('/')!=std::string::npos||to.empty()||to=="."||to=="..")return 0x80010016u;
        target.assign(source.components.begin(),source.components.end()-1);target.push_back(to);
    }else{
        VfsPath destination;
        if(auto error=parse_vfs_path(to,destination))return error;
        if(auto error=unmounted_media(m,c,nid,destination.device))return *error;
        if(destination.components.empty())return 0;
        if(destination.device!=source.device)m.fault(c.r[15],nid,("rename to another device is not audited: "+destination.device).c_str());
        registry_guard(m,c,nid,destination);card_guard(m,c,nid,destination);
        exfat_check_path(m,c,nid,destination.components);
        if(auto error=walk(destination.components))return error;
        target=destination.components;
    }
    exfat_check_path(m,c,nid,target);
    if(const auto* present=exfat_find(m,c,nid,mount,target)){
        if(!acmgr_allows(m,c,nid,present->attribute,1))m.fault(c.r[15],nid,"rename onto a read-refused entry is not audited");
        return 0x80010011u;
    }
    const auto old_key=mount.key(source.components),new_key=mount.key(target),old_identity=source.device+':'+old_key;
    for(const auto& [key,lock]:k.file_locks)
        if(key==old_identity||key.starts_with(old_identity+'/'))m.fault(c.r[15],nid,"renaming a file with a flock record (0x81003a2c/0x81003b88) is not audited");
    for(const auto& [fd,directory]:k.directory_handles)
        if(directory.device==source.device&&(directory.key==old_key||directory.key.starts_with(old_key+'/')))
            m.fault(c.r[15],nid,"renaming a directory held open by sceIoDopen is not audited");
    mount.rename(source.components,target);
    for(auto& [fd,handle]:k.writable_handles)
        if(handle.device==source.device&&(handle.key==old_key||handle.key.starts_with(old_key+'/')))handle.key=new_key+handle.key.substr(old_key.size());
    return 0;
}
// IoFileMgr 3.74 vfsOpen stores flags & 0x4103 for I/O (0x81008dae), and exFAT uses
// flags & 3 for access (0x810091dc -> 0x81004020). After VOP_OPEN, IoFileMgr tests bit 16.
// For system/root callers it clears the descriptor's survive-suspend bit (0x81008dee,
// 0x81009050). Neither sysevent 0x401 nor process stop is dispatched yet.
static constexpr uint32_t io_close_on_suspend=0x10000u;
static uint32_t vfs_open(Machine& m,Cpu& c,uint32_t nid,const std::string& path,uint32_t flags,uint32_t mode){
    if((flags&3)!=1||(flags&0x600))sealed_guard(m,c,nid); // SCE_O_RDONLY 1, SCE_O_CREAT 0x200, SCE_O_TRUNC 0x400
    // 0x81011ee8: without a device separator the path must start with '/'.
    if(!path.starts_with('/')&&path.find(':')==std::string::npos)return 0x80010016u;
    flags&=~0xf0000000u; // 0x81008b4c drops the top nibble silently
    // 0x4000 (buffering) and the other bits reach unaudited mount and cache rules.
    if(flags&~(io_close_on_suspend|0xf03u))m.fault(c.r[15],nid,"open flag bits beyond access, APPEND, CREAT, TRUNC, EXCL and 0x10000 are not audited");
    VfsPath target;
    if(auto error=parse_vfs_path(path,target))return error;
    if(auto error=unmounted_media(m,c,nid,target.device))return *error;
    auto& k=*m.kernel_objects;
    auto& mount=writable_mount(m,c,nid,target,"writable open");
    if(!(flags&0x200))exfat_separators(mount,target.components);
    exfat_check_path(m,c,nid,target.components);
    uint32_t parent_attribute=mount_root(m);
    for(std::size_t depth=first_component(m);depth<target.components.size();depth++){
        const auto* parent=exfat_find(m,c,nid,mount,{target.components.begin(),target.components.begin()+depth});
        if(!parent)return 0x80010002u;
        if(!parent->directory)return 0x80010014u; // exFAT 0x810033b8: ENOTDIR
        if(!acmgr_allows(m,c,nid,parent->attribute,1))return 0x80010002u;
        parent_attribute=parent->attribute;
    }
    // 0x8100c794: a refused parent only marks it not writable.
    const bool parent_writable=acmgr_allows(m,c,nid,parent_attribute,3);
    const auto* existing=exfat_find(m,c,nid,mount,target.components);
    const uint32_t access=flags&3;
    if((flags&0x500)==0x500)return 0x80010016u;
    if(!existing&&!(flags&0x200))return 0x80010002u;
    if(!existing&&!parent_writable)return 0x8001000du;
    if(!access)return 0x80010016u;
    if(access==1&&(flags&0x500))return 0x80010016u;
    if(existing){
        if(existing->directory)return 0x80010015u;
        if((flags&0xa00)==0xa00)return 0x80010011u; // 0x810090ac
        if(!acmgr_allows(m,c,nid,existing->attribute,access))return 0x8001000du;
        // 0x81009000: O_TRUNC is a chstat to size 0. ur0 is writable, so EROFS does not apply.
        if(flags&0x400){const auto tick=exfat_generated_tick;mount.resize(*existing,0,&tick);} // a shrink always fits
    }else{
        // 0x81008e4a: the same mode mask as mkdir, then ksceVopCreate -> exFAT 0x8100a69d.
        if(!(mode&0x00f101ffu)||(mode&0xff0efe00u))return 0x80010016u;
        uint32_t attribute=0;
        if(auto error=fs_attribute(m,c,nid,mode,attribute))return error;
        // FAT16 0x810110a8: a fixed root that cannot take the entry set is ENOSPC.
        if(auto error=mount.insertion(target.components))return error;
        existing=&mount.create_file(target.components,attribute,exfat_generated_tick);
        if(!acmgr_allows(m,c,nid,existing->attribute,access))return 0x8001000du;
    }
    const int fd=m.next_id++;
    k.writable_handles.emplace(fd,KernelObjects::WritableHandle{mount.key(target.components),flags&0x4103u,0,process_id(m,c),false,std::nullopt,target.device,{},
                                       m.kernel_objects->file_access.sealed&&m.kernel_objects->file_access.drive_depth!=0});
    return uint32_t(fd);
}
// IoFileMgr 3.74 path chstat (user layer 0x810169cc, core 0x81000c5c, worker 0x8100694c) for the size alone: the getstat walk,
// ACMgr mask 8 (0x8100c8c0), EISDIR for a directory, then ACMgr mask 3 (0x8100c794). ksceVopChstat 0x8100f248 refuses a null
// stat, then exFAT 0x81004644 -> 0x810082d4 frees the clusters past a smaller size or, for a larger one, checks the free clusters
// (ENOSPC) and allocates them without writing (flag 0x100 of 0x81010648). The new bytes are the clusters' earlier contents;
// a D34 volume stores nothing in free clusters, so they read as zero.
static uint32_t vfs_chstat_size(Machine& m,Cpu& c,uint32_t nid,const std::string& path,std::optional<uint64_t> size){
    VfsPath target;
    if(auto error=parse_vfs_path(path,target))return error;
    if(auto error=unmounted_media(m,c,nid,target.device))return *error;
    if(target.components.empty())m.fault(c.r[15],nid,("chstat of a mount root is not audited: "+path).c_str());
    auto& mount=writable_mount(m,c,nid,target,"chstat");
    exfat_check_path(m,c,nid,target.components);
    const WritableMount::Entry* entry=nullptr;
    for(std::size_t depth=first_component(m);depth<=target.components.size();depth++){
        entry=exfat_find(m,c,nid,mount,{target.components.begin(),target.components.begin()+depth});
        if(!entry)return 0x80010002u;
        if(depth<target.components.size()&&!entry->directory)return 0x80010014u;
        if(!acmgr_allows(m,c,nid,entry->attribute,1))return 0x80010002u;
    }
    if(!acmgr_allows(m,c,nid,entry->attribute,8))return 0x8001000du;
    if(entry->directory)return 0x80010015u;
    if(!acmgr_allows(m,c,nid,entry->attribute,3))return 0x8001000du;
    if(!size)return 0x80010016u;
    const auto tick=exfat_generated_tick;
    return mount.resize(*mount.find(target.components),*size,&tick);
}
// IoFileMgr 3.74 directory open (user layer 0x81016844, core 0x81002dfc). The branch word 0x8102100c is a weak-import
// slot: SceFios2KernelForDriver is imported weakly (attribute 8) and the record at 0x81020d90 makes Modulemgr store the
// linked 0x3b329e86 there. fios2.skprx is always resident, so the open goes through FIOS (Fios2 0x810025fd, 0x81001a8c),
// whose own open is ksceIoDopen on the resolved path. 0x81002c58 returns that error untouched and IoFileMgr 0x81016248
// translates only the 0x8082 facility, so the VFS worker 0x81007248 decides every result here. Worker order: parse, walk
// every component (0x81004bb8 flag 6: missing or read-refused ENOENT, a file used as a directory ENOTDIR), ACMgr read
// check of the target (ENOENT), a file target ENOTDIR; then the file object (vnode[0x94]++, which makes rmdir EBUSY) and
// exfatfs dopen 0x8100916c, which starts the iterator at the first slot. An OPAQUE overlay replaces the path in 0x81001a8c and
// drops the listings gathered before it (0x81001c3a), so only the resolved directory is read. An overlay placed below the
// opened directory adds entries of its own (0x81001d48) and stops. The descriptor comes from the same per-process space as files; the limit is not modelled.
static uint32_t vfs_dopen(Machine& m,Cpu& c,uint32_t nid,const std::string& raw,const std::string& path){
    for(const auto& overlay:m.kernel_objects->fios_overlays)if(overlay.pid==int(process_id(m,c)))
        for(auto listed:{raw,path}){
            if(const auto colon=listed.find(':');colon!=std::string::npos&&(colon+1==listed.size()||listed[colon+1]!='/'))listed.insert(colon+1,1,'/');
            if(listed.back()!='/')listed+='/';
            if(overlay.dst.size()>listed.size()&&overlay.dst.starts_with(listed))
                m.fault(c.r[15],nid,("directory open above a FIOS overlay merges listings and is not implemented: "+raw).c_str());
        }
    VfsPath target;
    if(auto error=parse_vfs_path(path,target))return error;
    if(auto error=unmounted_media(m,c,nid,target.device))return *error;
    if(target.components.empty())m.fault(c.r[15],nid,("directory open of a mount root (parse result without components) is not audited: "+path).c_str());
    auto& mount=writable_mount(m,c,nid,target,"directory open");
    if(mount.volume.fat16())m.fault(c.r[15],nid,"FAT16 directory reads (0x8100f580) are not audited");
    exfat_separators(mount,target.components);
    exfat_check_path(m,c,nid,target.components);
    const WritableMount::Entry* entry=nullptr;
    for(std::size_t depth=first_component(m);depth<=target.components.size();depth++){
        entry=exfat_find(m,c,nid,mount,{target.components.begin(),target.components.begin()+depth});
        if(!entry)return 0x80010002u;
        if(depth<target.components.size()&&!entry->directory)return 0x80010014u;
        if(!acmgr_allows(m,c,nid,entry->attribute,1))return 0x80010002u;
    }
    if(!entry->directory)return 0x80010014u;
    const int fd=m.next_id++;
    m.kernel_objects->directory_handles.emplace(fd,KernelObjects::DirectoryHandle{target.device,mount.key(target.components),0,process_id(m,c),m.kernel_objects->file_access.drive_depth!=0});
    return uint32_t(fd);
}
// IoFileMgr 3.74 sceIoDread (syscall 0x81001f25: 0x160-byte SceIoDirent copied in, then out whatever the result) and
// sceIoDclose (0x81016871). A file descriptor reaches the worker (0x810073c8, 0x8100749c) with file[0] == 0: ENOTDIR on
// the VFS branch it takes without a FIOS handle. exFAT dread 0x810093dc scans 32-byte slots from the cursor (0x8100ee4c): each entry set is one
// entry, in physical slot order, and the 0x00 marker ends the listing (0, cursor kept); "." and ".." do not exist on
// exFAT. An SCEDEL~ name whose node is still open (a silly-renamed file) is skipped. The entry fills st_* through
// exfat_stat and the name at +0x58. Fios2 0x81002c6c clears the whole dirent before each read, the last one included.
// Dclose frees the iterator; the descriptor goes on success.
static uint32_t vfs_directory(Machine& m,Cpu& c,uint32_t nid,bool read,int fd,uint32_t dirent){
    auto& k=*m.kernel_objects;
    const auto owner=process_id(m,c);
    const auto handle=k.directory_handles.find(fd);
    if(handle==k.directory_handles.end()){
        const auto writable=k.writable_handles.find(fd);const auto asset=k.asset_handles.find(fd);
        const bool file=(writable!=k.writable_handles.end()&&writable->second.owner==owner)||(asset!=k.asset_handles.end()&&asset->second.owner==owner);
        if(!file)m.fault(c.r[15],nid,"directory service on a descriptor this process does not hold: the PUID error (0xC0010009) is not audited");
        if(read&&!dirent)m.fault(c.r[15],nid,"null dirent is not audited");
        if(read)m.ptr(dirent,0x160,true);
        return 0x80010014u;
    }
    if(handle->second.owner!=owner)m.fault(c.r[15],nid,"directory service on another process's descriptor: the PUID error (0xC0010009) is not audited");
    if(!read){k.directory_handles.erase(handle);return 0;}
    if(!dirent)m.fault(c.r[15],nid,"null dirent is not audited");
    auto& directory=handle->second;
    auto& mount=*k.writable(directory.device);
    uint8_t* out=m.ptr(dirent,0x160,true);
    std::memset(out,0,0x160);
    const auto prefix=directory.key+'/';
    for(;;){
        const WritableMount::Entry* next=nullptr;
        for(const auto& [key,entry]:mount.entries)
            if(key.starts_with(prefix)&&key.find('/',prefix.size())==std::string::npos&&entry.slot>=directory.cursor&&(!next||entry.slot<next->slot))next=&entry;
        if(!next)return 0;
        const std::string name=next->path.substr(next->path.rfind('/')+1);
        directory.cursor=next->slot+mount.entry_slots(name);
        if(name.starts_with("SCEDEL~")){
            const auto identity=directory.device+':'+prefix+mount.fold(name);
            if(k.deferred_removals.contains(identity))continue;
            m.fault(c.r[15],nid,("listing an SCEDEL~ entry with no open node (exfatfs 0x810032d8) is not audited: "+name).c_str());
        }
        // PfsMgr 0x81005714 forwards the listing: it hides attributes 6 and 7 from applications (0x810057ae) and shows
        // attributes 0 and 1 as 1 (0x8100892c).
        auto shown=*next;
        if(directory.drive&&!(shown.attribute&6))shown.attribute|=1;
        if(directory.drive&&(shown.attribute&6)==6&&syscall_access_level(m,c,nid)<0x40)continue;
        if(!acmgr_allows(m,c,nid,shown.attribute,1))m.fault(c.r[15],nid,("dread of an ACMgr-refused entry (0x8100010c skip) is not audited: "+name).c_str());
        if(name.size()>=0x100)m.fault(c.r[15],nid,"dirent name of 256 bytes or more (0x8100462c) is not audited");
        exfat_stat(mount,shown,out);
        std::memcpy(out+0x58,name.data(),name.size());out[0x58+name.size()]=0;
        return 1;
    }
}
static uint8_t program_capabilities(Machine& machine,Cpu& cpu,uint32_t nid){
    const auto& capability=machine.kernel_objects->processes.at(int(process_id(machine,cpu))).capability;
    if(!capability)machine.fault(cpu.r[15],nid,"process has no prepared original SELF capabilities");
    return (*capability)[0];
}
bool is_system_program(Machine& machine,Cpu& cpu,uint32_t nid){
    return (program_capabilities(machine,cpu,nid)&0x40)!=0;
}
static bool registered_shell(const KernelObjects& k,int pid){
    return k.processes.at(pid).auth_id==0x2800000000000001ull&&k.shell_pid==pid&&
           k.applications[0]&&k.applications[0]->pid==pid;
}
// SceError 3.74 0x810001b8: the code shown to the user.
static std::array<char,16> error_text(Machine& m,Cpu& c,uint32_t nid,uint32_t code){
    const auto& table=m.kernel_objects->error_table;std::array<char,16> text{};
    if(!table)m.fault(c.r[15],nid,"error codes require the firmware's error table");
    const auto found=std::find(table->codes.begin(),table->codes.end(),code);
    const auto index=uint32_t(found-table->codes.begin());
    if(found==table->codes.end())std::snprintf(text.data(),text.size(),"E-%08x",code);
    else if(index>table->numbered)std::snprintf(text.data(),text.size(),"*-%08x",code);
    else{
        const uint32_t facility=code>>16&0xfffu,number=table->first_number+index;uint32_t digits=0;
        for(uint32_t rest=number;rest;rest/=10)digits+=rest%10;
        std::string name="NS";
        if(facility-0x200u>0xffu){
            const auto group=std::find_if(table->groups.begin(),table->groups.end(),[&](const auto& g){return facility>=g.first&&facility<uint32_t(g.first)+g.count;});
            if(group==table->groups.end())m.fault(c.r[15],code,"error code outside the facility groups");
            name=group->name;
        }
        std::snprintf(text.data(),text.size(),"%s-%u-%1u",name.c_str(),number,digits%10);
    }
    return text;
}
// An entry only reserved for an address (0x301, no process) owns no display, input or audio.
static bool has_other_applications(const KernelObjects& k){
    return std::any_of(k.applications.begin()+1,k.applications.end(),[](const auto& app){return app&&app->type!=0x301;})||
           std::any_of(k.running_applications.begin()+1,k.running_applications.end(),[](const auto& app){return app.has_value();});
}
// AppMgr 3.74 0x81013d80: a FIFO of 180 entries. 0x81013bea keeps one pending application-state event (0x12).
static void publish_shell_event(Machine& m,const std::array<uint32_t,16>& event){
    auto& events=m.kernel_objects->shell_events;
    if(event[0]==0x12&&std::any_of(events.begin(),events.end(),[](const auto& e){return e[0]==0x12;}))return;
    if(events.size()>=180)throw Fault("AppMgr shell event queue overflow triggers kernel failure");
    events.push_back(event);
}
// 0x81013eb0 (type 3, end requested) and 0x81013fe4 (type 4, process gone) share a layout. The launcher
// words stay -1 without launch flag bit 18, which Path4 never sets.
// The eighth word (+0x1bc2) says that LoadExec starts another program in the same entry.
static std::array<uint32_t,16> application_end_event(const KernelObjects::Application& app,uint32_t type,bool self,bool replaced=false){
    std::array<uint32_t,16> event{type,uint32_t(app.pid),app.stop_reason.value_or(0),~0u,uint32_t(self),app.id,~0u,uint32_t(replaced)};
    std::memcpy(event.data()+8,app.name.data(),std::min<size_t>(app.name.size(),0x20));
    return event;
}
void latch_overlays(Machine& m);
// ksceDisplaySetOwner, Display 3.74 0x810028f0: from the next vblank the plane shows the last frame that its new owner set on
// it, or nothing without an owner or a frame. The same owner changes nothing.
static void set_plane_owner(Machine& m,unsigned head,unsigned plane,int owner){
    auto& k=*m.kernel_objects;
    if(k.display_owner[head][plane]==owner)return;
    latch_overlays(m);
    k.display_owner[head][plane]=owner;
    auto& pending=plane?k.pending_overlay[head]:k.pending_base[head];const auto& active=plane?k.active_overlay[head]:k.active_base[head];
    KernelObjects::Overlay next{owner,0,0,0,0,(m.microseconds/16667+1)*16667,true};
    if(const auto process=k.processes.find(owner);process!=k.processes.end()&&process->second.display_shown[head][plane]){
        const auto& frame=process->second.display_frames[head][plane];
        next.base=frame[1];next.pitch=frame[2];next.width=frame[4];next.height=frame[5];
    }
    if(next.base||active)pending=next;else pending.reset();
}
// AppMgr 3.74 0x81008198 gives both heads and the input to the owners that 0x81005bbc finds.
static void set_foreground(Machine& m,int32_t application){
    auto& k=*m.kernel_objects;
    // Without an application, the Shell is also the owner of motion and controls (+0xc).
    const int32_t shell=*k.shell_pid,owner=application>0?application:shell;
    int32_t back=-1;
    if(k.back_render_port>=0&&!k.power_save_mode)for(const auto& entry:k.running_applications)
        if(entry&&entry->id==uint32_t(k.back_render_port))back=entry->pid;
    k.foreground={shell,back,application,owner,k.impose_input?1:0,-1,int32_t(k.impose_mute)};
    for(unsigned head=0;head<2;head++){set_plane_owner(m,head,0,back);set_plane_owner(m,head,1,shell);}
    // 0x81028a5c assigns the controls: Ctrl 3.74 0x81005a6a remembers it for the process.
    if(const auto process=k.processes.find(owner);process!=k.processes.end())process->second.owned_input=true;
}
// 0x81006f18 selects the application, 0x81006f44 only deselects it: the back render port keeps its owner.
static void enter_foreground(Machine& m,const KernelObjects::Application& app){
    m.kernel_objects->back_render_port=int32_t(app.id);
    set_foreground(m,app.pid);
}
static void leave_foreground(Machine& m,KernelObjects::Application& app){
    app.type&=~0xfu;app.type|=1;
    set_foreground(m,-1);
}
// AppMgr 3.74 0x810014f4 with reason 2 and no extra arguments, called by both destroy services.
static uint32_t destroy_application(Machine& m,Cpu& c,uint32_t nid,size_t slot){
    auto& k=*m.kernel_objects;auto& app=*k.applications.at(slot);
    if((app.type&0xff0)==0x300)return 0x80802013u;
    if(app.stop_reason)return 0; // +0x1bc0: a request is already in progress
    if(!slot||!k.path_launch||k.path_launch->slot!=slot||k.path_launch->staged_pid!=app.pid||
       app.type!=(app.suspended?0x21u:0x12u)||!app.main_started||k.process_end)
        m.fault(c.r[15],nid,"AppMgr can only destroy a started Path4 application");
    const int pid=int(m.kernel_objects->thread_process.at(m.current));
    if(!app.suspended)leave_foreground(m,app);
    app.stop_reason=2;
    app.type=(app.type&~0xff0u)|0x80u;
    publish_shell_event(m,application_end_event(app,3,pid==app.pid));
    // 0x8100079c kills the process, suspended or not, and only announces +0xaa0 going from 2 to 4.
    if(!app.suspended)publish_shell_event(m,{0x12});
    k.process_end=KernelObjects::ProcessEnd{app.pid,pid==app.pid?0:m.current};
    m.threads.at(m.current).state=Thread::waiting;
    m.service_redirected=true; // the scheduler ends the process outside this native batch
    return 0;
}
// AppMgr 3.74 0x81007012 recomputes audio after inserting the PID.
// 0x810062b6 skips a running entry with +0x28 clear (0x81006e40).
// Only the registered Shell routes audio until activation changes the list.
static bool known_audio_routing(const KernelObjects& k,bool allow_activation){
    if(!has_other_applications(k))return true;
    if(!k.path_launch||!k.path_launch->replied||!k.shell_pid||!k.running_applications[0]||
       k.running_applications[0]->pid!=*k.shell_pid||k.running_applications[0]->flags!=1)return false;
    // 0x81006df6..0x81006e5c also sets +0x5c to -1. Activation
    // sets +0x28, but 0x810062bc skips negative BGM priorities until a
    // separate acquisition. This does not imply unchanged audio routing.
    const int pid=k.path_launch->staged_pid;
    const auto& launched=k.applications.at(k.path_launch->slot);
    const bool suspended=launched&&launched->suspended;
    const bool preload=allow_activation&&k.path_launch->preload_thread&&!suspended;
    if(k.foreground[0]!=*k.shell_pid||k.foreground[2]!=(preload?pid:-1))return false;
    for(size_t i=1;i<k.applications.size();++i){
        const auto& app=k.applications[i];const auto& entry=k.running_applications[i];
        if(i==k.path_launch->slot){
            if(!app||!entry||app->type!=(preload?(app->main_started?0x12u:0x32u):suspended?0x21u:0x31u)||app->pid!=pid||
               entry->pid!=pid||entry->id!=app->id||entry->flags!=unsigned(preload))return false;
        }else if((app&&app->type!=0x301)||entry)return false;
    }
    return true;
}
// AppMgr 3.74 0x810064c4..0x810066b8 recomputes the BGM owner after every acquisition and foreground
// change: the active entry with the highest request, else the foreground application, else the Shell.
// A proxy title then hands the port to that running application (0x81005a7c, at most 20 steps).
// Sub priorities (+0x34) and the chat owner (+0x5c, +0x70) have no implemented setter.
struct BgmOwner {const KernelObjects::RunningApplication* entry=nullptr;uint32_t priority=0xffff,sub_priority=0xffff;};
static BgmOwner bgm_owner(const KernelObjects& k){
    const auto& entries=k.running_applications;
    const KernelObjects::RunningApplication *owner=nullptr,*fallback=entries[0]?&*entries[0]:nullptr;
    for(const auto& entry:entries)if(entry&&entry->flags){
        if(entry->bgm_priority&&(!owner||entry->bgm_priority>owner->bgm_priority))owner=&*entry;
        if(k.foreground[2]>0&&entry->pid==k.foreground[2])fallback=&*entry;
    }
    const bool requested=owner;
    if(!owner)owner=fallback;
    if(!owner)return {};
    const auto* resolved=owner;
    for(int step=0;!resolved->bgm_proxy.empty();){
        const auto next=std::find_if(entries.begin(),entries.end(),[&](const auto& entry){return entry&&entry->name==resolved->bgm_proxy;});
        if(next==entries.end())break;
        if(++step==20){resolved=owner;break;}
        resolved=&**next;
    }
    return {resolved,requested?resolved->bgm_priority:0,0};
}
// The same routine adopts MAIN ports of the Shell and the foreground application, and VOICE ports
// of a chat owner only. The mixer ramps the nine MAIN slots, extended port included, together (0x81002ad8..0x81002c20).
// Ports stay open and paced; SceAudio 0x8100313c ramps an unadopted one to zero.
// shortcut: the 100 ms and 400 ms ramps are not reproduced.
static bool audio_adopted(const KernelObjects& k,int pid,uint32_t port){
    if(!k.running_applications[0])return true;
    if(port==0x100){const auto owner=bgm_owner(k);return owner.entry&&owner.entry->pid==pid;}
    return port<9&&(pid==k.running_applications[0]->pid||pid==k.foreground[2]);
}
// AppMgr 3.74 0x81002ff8 uses the full ID to reject stale handles after indexing.
// Negative selectors go through 0x81002bd8 instead, over the same 20 slots.
static std::optional<size_t> process_application_slot(const KernelObjects& k,int pid){
    for(size_t i=0;i<k.applications.size();i++)if(k.applications[i]&&k.applications[i]->pid==pid)return i;
    return {};
}
static std::optional<size_t> application_slot(Machine& m,Cpu& c,uint32_t id){
    const auto& k=*m.kernel_objects;const auto& apps=k.applications;
    const auto selector=int32_t(id);
    if(selector>=0){
        const auto index=size_t((int32_t(id&0xfff)-2)>>1);
        if(index<apps.size()&&apps[index]&&apps[index]->id==id)return index;
        return {};
    }
    if(selector==-1)return {};
    if(selector==-2||selector<-6){
        return process_application_slot(k,selector==-2?int(process_id(m,c)):selector);
    }
    const bool shell=apps[0]&&apps[0]->pid>=0&&(apps[0]->pid&1)&&k.shell_pid==apps[0]->pid;
    for(size_t i=shell?1:0;i<apps.size();i++){
        if(!apps[i]||apps[i]->pid==-1)continue;
        const auto& app=*apps[i];
        if(selector==-3){
            if(app.pid>=0&&(app.pid&1)&&(app.type&0xff0)!=0x800){
                // 0x81002dac selects a class-1 application.
                if(app.application_class==1)return i;
            }
        }else if((app.type&0xf)==2){
            if(selector==-5&&app.application_class!=1)break; // 0x81002dc4: the shell answers instead
            return i;
        }
    }
    // Only -5 and -6 fall back to the registered shell. -4 never selects it.
    if(shell&&(selector==-5||selector==-6))return 0;
    return {};
}
// AppMgr 3.74 wrappers use ksceKernelStrncpyFromUser. The limit includes the terminator.
static bool copy_application_name(Machine& m,uint32_t address,std::string& name,unsigned limit=0x20){
    if(!address)return true;
    for(unsigned i=0;i<limit;i++){
        auto byte=m.read(address+i,1);
        if(!byte)return true;
        name+=char(byte);
    }
    return false;
}
// 0x81003150 prefers positive, even IDs with bit 12 set, then any positive ID.
// Names are case-sensitive (SceSysmem strncmp). Preserve slot order within both passes.
static std::optional<size_t> named_application_slot(const KernelObjects& k,const std::string& name){
    std::optional<size_t> fallback;
    for(size_t i=0;i<k.applications.size();i++){
        const auto& app=k.applications[i];
        if(!app||int32_t(app->id)<=0||app->name!=name)continue;
        if((app->id&0x1001)==0x1000)return i;
        if(!fallback)fallback=i;
    }
    return fallback;
}
// AppMgr 3.74 0x81002a6c over the shell slot after module-init reset 0x81002968 and declaration
// 0x8100320c. Fields the reset zeroes and no implemented service changes stay zero: +0x40 rests on
// +0x1ba4 or a dialog's +0x1ba8 because +0x1bac resets to 2, and the running-list copy +0x50 is entry +0x3c,
// which 0x81008628 zeroes.
static void application_status(Machine& m,Cpu& c,uint32_t nid,size_t slot,std::array<uint8_t,128>& status){
    auto& k=*m.kernel_objects;const auto& app=*k.applications[slot];
    auto put=[&](std::size_t offset,uint32_t value){std::memcpy(status.data()+offset,&value,4);};
    // 0x81002aee: +0x1bac, the Shell's own override, rests at 2 (none), then a dialog's choice wins over the application's.
    const uint32_t infobar=(app.dialog_infobar&255)==2?app.option_30:app.dialog_infobar;
    if(!slot&&k.shell_pid&&*k.shell_pid==app.pid&&app.type==0x12)status[0x71]=2;
    else if(slot&&k.path_launch&&k.path_launch->replied&&k.path_launch->slot==slot&&
            k.path_launch->staged_pid==app.pid&&k.applications[0]&&k.shell_pid==k.applications[0]->pid&&
            (app.type==0x31||(app.type==(app.suspended?0x21u:app.main_started?0x12u:0x32u)&&k.path_launch->preload_thread))){
        // Path4, 0x8100b7b8 -> 0x8100b864 records the caller PID
        // and app ID. 0x81002a6c also copies +0x1ba4 and +0x548 (descriptor
        // +0x38 and +0x44; without options 0 and 1), the class at +0x138
        // and zeroed extra arguments.
        put(0,uint32_t(k.applications[0]->pid));put(0x44,k.applications[0]->id);
        // 0x81002ab0..2ae6 sets +0x38 from the foreground nibble.
        // +0x3c tests the separate process-start state (+0xaa0), still
        // one during preload and set to two only after ProcessMgr returns.
        put(0x3c,app.main_started&&!app.suspended);put(0x48,infobar);put(0x4c,app.option_34);status[0x71]=uint8_t(app.application_class);
    }else if(slot==1&&k.direct_application&&app.pid==1&&!app.suspended){
        // A direct entry has no launcher: +0xab8 and +0xabc keep the zeroes of the entry reset 0x81002968.
        put(0x3c,app.main_started);put(0x48,infobar);put(0x4c,app.option_34);status[0x71]=uint8_t(app.application_class);
    }else if(slot&&app.type==0x301&&k.applications[0]){
        // Reserved by 0x8100dcf4 for the Shell to start.
        put(0,uint32_t(k.applications[0]->pid));put(4,app.launch_flags);put(0x44,k.applications[0]->id);
        put(0x48,infobar);put(0x4c,app.option_34);status[0x71]=uint8_t(app.application_class);
    }else m.fault(c.r[15],nid,"AppMgr status layout/lifecycle is not implemented for this slot");
    std::memcpy(status.data()+0xc,app.name.data(),std::min<std::size_t>(app.name.size(),0x20));
    put(0x30,app.id);put(0x34,uint32_t(app.pid));put(0x38,(app.type&0xf)==2);
    put(0x78,app.shell_orientation);put(0x7c,app.recommended_orientation_active);
}
// AppMgr 3.74 0x81009360: check every 15 seconds; exactly 30 seconds is still alive.
void check_shell_watchdog(Machine& machine,uint64_t now){
    auto& watchdog=machine.kernel_objects->shell_watchdog;
    if(!watchdog||now<watchdog->next_check)return;
    if(now-watchdog->refreshed>30000000){
        if(machine.development_mode)machine.fault(0,0,"AppMgr shell watchdog development registry policy is not audited");
        machine.fault(0,0,"SceAppMgrShellWatchDog expired; shell termination is not implemented");
    }
    watchdog->next_check=now+15000000;
}
static const std::optional<std::array<uint8_t,512>>& idstorage_leaf(Machine& machine,Cpu& cpu,uint16_t leaf){
    const auto& leaves=machine.kernel_objects->idstorage;
    if(!leaves)machine.fault(cpu.r[15],leaf,"console has no IdStorage store (D12)");
    auto found=leaves->find(leaf);
    if(found==leaves->end())machine.fault(cpu.r[15],leaf,"IdStorage leaf is neither imported nor declared absent in the console store (D12)");
    return found->second;
}
static void prepare_mtp_serial_descriptor(Machine& machine,Cpu& cpu){
    auto& descriptor=machine.kernel_objects->mtp_serial_descriptor;
    if(descriptor)return;
    // UsbMtp 3.74 0x81000518 zeroes 0x80 bytes and looks up 0x40 bytes of leaf 0x112.
    // 0x81000554 copies bytes [31,65), including the first zero past the lookup.
    // A missing leaf (0x810006a6) uses 00 30 pairs. An undeclared leaf must stop first.
    const auto& leaf=idstorage_leaf(machine,cpu,0x112);
    auto& bytes=descriptor.emplace();
    bytes[0]=0x24;bytes[1]=3; // USB string descriptor, 0x81000176
    if(leaf)std::copy_n(leaf->begin()+31,33,bytes.begin()+2);
    else for(size_t i=2;i<bytes.size();i+=2)bytes[i]=0x30;
}
// ThreadMgr 3.74 0x81029e50: the wrapper copies the matched bits and
// optional 64-bit user data back to the caller. Timers supply zero data.
static void store_for_thread(Machine& m,int thread,uint32_t address,uint32_t value);
static void timer_output(Machine& m,int thread,uint32_t pattern,uint32_t data,uint32_t events=0x8000){
    if(pattern)store_for_thread(m,thread,pattern,events);
    if(data){store_for_thread(m,thread,data,0);store_for_thread(m,thread,data+4,0);}
}
// UDCD 3.74 0x810089c2..0x81008a90: the bus reached a requested state, the time ran out or the wait was cancelled.
static void finish_usb_state_waits(Machine& m,bool cancelled){
    auto& usb=m.kernel_objects->usb_mtp;
    std::erase_if(usb.state_waiters,[&](const auto& waiter){
        auto found=m.threads.find(waiter.first);
        if(found==m.threads.end()||found->second.state!=Thread::waiting)return true;
        auto& thread=found->second;
        const bool reached=usb.udcd_state&&(!waiter.second||usb.udcd_state&waiter.second);
        if(!reached&&!cancelled&&(!thread.wake||m.microseconds<thread.wake))return false;
        thread.cpu.r[0]=reached?0u:cancelled?0x8024300du:0x8024300cu;
        thread.wake=0;thread.state=Thread::ready;return true;
    });
}
static uint32_t start_usb_mtp(Machine& m,Cpu& c){
    auto& usb=m.kernel_objects->usb_mtp;
    if(usb.udcd_state)return 0x80543602u; // UsbMtp 3.74 0x81002428
    prepare_mtp_serial_descriptor(m,c);
    if(!(usb.events&2)){
        // 0x810005fa..0x81000692: two 64-byte aligned descriptor sets,
        // followed by the control and transfer area. Only model the packet
        // sizes and interrupt intervals consumed by this disconnected driver.
        usb.arena.resize(0x11000);
        for(size_t base:{0u,0xc0u}){
            const size_t endpoints=base+0x24+0x54; // 0x81000076
            const uint16_t bulk=base==0?512:64; // 0x81000128..0x810001be
            usb.arena[base+7]=64;
            for(size_t offset:{4u,0x14u}){
                usb.arena[endpoints+offset]=uint8_t(bulk);
                usb.arena[endpoints+offset+1]=uint8_t(bulk>>8);
            }
            usb.arena[endpoints+0x24]=64;
            usb.arena[endpoints+0x26]=base==0?4:1;
        }
        usb.events|=2;
    }
    // 0x81002440 waits for initialization, not cable insertion. The driver
    // start callback clears pending stop signals (0x81000230).
    usb.events&=~0x1f000u;
    // UDCD 3.74 0x81006b04..0x81006b1a -> 0x81009018 publishes the
    // initial bus state before any cable event. The disconnected HLE
    // controller has no external peer, enumeration or transfer completion.
    usb.udcd_state=0x2000|0x100|0x10|1;
    if(!usb.state_waiters.empty())finish_usb_state_waits(m,false);
    return 0;
}
static void finish_usb_waits(Machine& m,bool stopping){
    auto& waiting=m.kernel_objects->usb_mtp.connection_waiters;
    std::erase_if(waiting,[&](int id){
        auto found=m.threads.find(id);
        if(found==m.threads.end()||found->second.state!=Thread::waiting)return true;
        auto& thread=found->second;
        const bool expired=m.microseconds>=thread.wake;
        if(!expired&&!stopping)return false;
        // UsbMtp 0x810022d4..0x81002310 maps ThreadMgr timeout or
        // event 0x1000 to different driver errors, even if Stop clears it.
        thread.cpu.r[0]=expired?0x80543605u:0x80543606u;
        thread.wake=0;thread.state=Thread::ready;
        return true;
    });
}
static uint32_t stop_usb_mtp(Machine& m){
    auto& usb=m.kernel_objects->usb_mtp;
    if(!usb.udcd_state)return 0x8054360cu;
    usb.udcd_state=0;
    usb.events|=0x1f000; // 0x8100250c..0x81002530
    if(!usb.connection_waiters.empty()){
        m.poll();
        finish_usb_waits(m,true);
    }
    usb.events&=~0x1001u;
    return 0;
}
static uint32_t registry_access_error(Machine& machine,Cpu& cpu,const std::string& path,uint32_t nid){
    const auto& kernel=*machine.kernel_objects;auto found=kernel.registry_attributes.find(path);
    if(found==kernel.registry_attributes.end())machine.fault(cpu.r[15],nid,("registry store has no RegMgr attributes for "+path).c_str());
    unsigned access=found->second.access&~0x6000u,mode=kernel.dolce()?4:1,modes=found->second.modes;
    return access<=15?0x800d0015u:modes&&(modes&mode)!=mode?0x800d000eu:0u;
}
static void read_registry_bytes(Machine& machine,Cpu& cpu,uint32_t nid,const std::string& path,
                                const KernelObjects::RegistryAttributes& attributes,const std::string& stored,
                                uint8_t* destination,uint32_t size){
    // 0x810127d2 copies the stored length into the pool. Copy-out preserves earlier bytes past it.
    // Cached byte records are preloaded at boot (0x81002f54). Their RAM-slot reads (0x810009ca)
    // reach neighbouring slots when the requested size exceeds the key size.
    if((attributes.access&~0x6000u)==0x1000)machine.fault(cpu.r[15],nid,"class 0x1000 registry access is not modelled");
    const auto& cache=machine.kernel_objects->registry_cache;
    if(attributes.slot<cache.size()){
        if(size>cache.size()-attributes.slot)machine.fault(cpu.r[15],nid,"registry read crosses the cache pool");
        std::memcpy(destination,cache.data()+attributes.slot,size);
    }else{
        if(attributes.cached&&(attributes.type!=2||size!=attributes.size||stored.size()!=attributes.size))
            machine.fault(cpu.r[15],nid,("registry read requires verified cache layout: "+path).c_str());
        std::memcpy(destination,stored.data(),stored.size());
    }
}
// RegMgr 3.74 integer write (0x8100445c): an equal value writes and notifies nothing; access class
// 0x1000 keeps the value in RegMgr memory only. Otherwise the store is written, then each started
// slot is notified once, with the index of its first matching watch (0xfffe, the key, or a category).
void notify_callback(Machine& m,KernelObjects::Callback& callback,uint32_t argument,uint32_t source=0xffffffffu,uint32_t count=1);
static void notify_registry_change(Machine& machine,const std::string& path);
static void write_registry_int(Machine& machine,const std::string& path,unsigned access,uint32_t value){
    auto& kernel=*machine.kernel_objects;
    auto& stored=kernel.registry.at(path);
    if(access!=0x1000){
        // A cached integer equal to its RAM copy ends there (0x810049d4).
        const auto attributes=kernel.registry_attributes.find(path);
        if(stored!=value||attributes==kernel.registry_attributes.end()||!attributes->second.cached)
            for(unsigned i=0;i<4;i++)kernel.registry_scratch[i]=uint8_t(stored>>(8*i));
    }
    if(stored==value)return;
    stored=value;
    if(access==0x1000)return;
    persist_registry_value(*kernel.registry_store,path,value);
    notify_registry_change(machine,path);
}
// D38 string or binary write (core 0x8100445c after its type, size and, for text, NUL checks): `size` bytes become the stored value, NULs and
// bytes after them included (0x8100039a). The equality test 0x8100038a compares `size` bytes with the stored value read
// into scratch 0x81019160: a longer stored value fails that read (0x800d2723) and is rewritten; a shorter one leaves
// stale scratch bytes in the comparison. Of the REG-BAS text left by boot only its byte range, 10 to 122, is known:
// a write whose equality depends on more stops. A cached key (rec+0x15 == 2)
// first compares `size` bytes with its RAM slot (0x8100475c): equal bytes end the write there, others are written as
// above and then copied to the slot (0x81004a32). Class-0x1000 keys, which stay in RAM, are not modelled.
static void write_registry_string(Machine& machine,Cpu& cpu,uint32_t nid,const std::string& path,const std::string& bytes){
    auto& kernel=*machine.kernel_objects;
    const auto& attributes=kernel.registry_attributes.at(path);
    if((attributes.access&~0x6000u)==0x1000)machine.fault(cpu.r[15],nid,("registry string key kept only in RegMgr memory is not modelled: "+path).c_str());
    if(attributes.cached){
        if(attributes.slot>=kernel.registry_cache.size())machine.fault(cpu.r[15],nid,("registry string write requires verified cache layout: "+path).c_str());
        uint8_t* const slot=kernel.registry_cache.data()+attributes.slot;
        if(!std::memcmp(slot,bytes.data(),bytes.size()))return;
        std::memcpy(slot,bytes.data(),bytes.size());
    }
    auto& stored=kernel.registry_strings.at(path);
    if(stored.size()<=bytes.size()){
        auto& scratch=kernel.registry_scratch;
        for(size_t i=0;i<stored.size();i++)scratch[i]=uint8_t(stored[i]);
        bool equal=true,unknown=false;
        for(size_t i=0;i<bytes.size();i++){
            const uint8_t byte=uint8_t(bytes[i]);
            if(scratch[i]>=0)equal&=scratch[i]==byte;
            else if(byte<10||byte>122)equal=false;
            else unknown=true;
        }
        if(equal&&unknown)
            machine.fault(cpu.r[15],nid,("registry string equality depends on REG-BAS text left in RegMgr's scratch (0x8100038a): "+path).c_str());
        if(equal)return;
    }
    stored=bytes;
    persist_registry_record(*kernel.registry_store,attributes.type==2?"bin":"str",path,registry_hex(bytes));
    notify_registry_change(machine,path);
}
// RegMgr translates the UID through the calling process; one that is not a callback of that process stops.
static void require_own_callback(Machine& machine,Cpu& cpu,uint32_t nid){
    const auto& k=*machine.kernel_objects;const auto callback=k.callbacks.find(int(cpu.r[0]));
    if(callback!=k.callbacks.end()){
        const auto owner=k.thread_process.find(callback->second.thread);
        if(owner!=k.thread_process.end()&&owner->second==int(process_id(machine,cpu)))return;
    }
    machine.fault(cpu.r[15],nid,"registry callback UID is not a callback object of this process; PUID translation of other objects is not audited");
}
static void notify_registry_change(Machine& machine,const std::string& path){
    auto& kernel=*machine.kernel_objects;
    for(auto& slot:kernel.registry_callbacks){
        if(!slot)continue;
        auto watch=std::find_if(slot->categories.begin(),slot->categories.end(),[&](const std::string& category){
            return category.empty()||category==path||path.starts_with(category+"/");});
        const bool watched=slot->started&&watch!=slot->categories.end();
        auto callback=kernel.callbacks.find(slot->callback);
        // RegMgr frees slots whose callback no longer exists while scanning them.
        if(callback==kernel.callbacks.end()){if(!slot->started||watched)slot.reset();}
        else if(watched)notify_callback(machine,callback->second,uint32_t(watch-slot->categories.begin()),0xffffffffu,1);
    }
}
// AVConfig 3.74 0x81001690: the suspend, dim and display-off intervals for one setting in seconds; zero disables all three.
// A PS TV leaves the second timer (0x810016ca) to its dimming_interval (0x81001708).
static std::array<uint64_t,3> suspend_intervals(const KernelObjects& kernel,uint32_t seconds){
    if(kernel.genuine_dolce()){
        const uint64_t dimming=kernel.idle_intervals?(*kernel.idle_intervals)[1]:0;
        auto intervals=std::array<uint64_t,3>{seconds==60?75000000:uint64_t(uint32_t(seconds+15))*1000000,dimming,uint64_t(seconds)*1000000};
        if(!seconds)intervals[0]=0;
        return intervals;
    }
    if(!seconds)return {};
    if(seconds==60)return {75000000,45000000,60000000};
    return {uint64_t(uint32_t(seconds+15))*1000000,60000000,uint64_t(seconds)*1000000};
}
static void initialize_avconfig(Machine& machine,Cpu& cpu){
    auto& kernel=*machine.kernel_objects;
    if(kernel.avconfig)return;
    // AVConfig reads only the IDU bit of the hardware word (0x81000324) and no panel flag.
    if(kernel.startup_context!=StartupContext::direct_entry||!kernel.audited_model()||kernel.swapped_heads()||kernel.idu_mode||
       kernel.dolce_override())machine.fault(cpu.r[15],0,"AVConfig startup profile is not audited");
    // AVConfig 3.74 0x81000300: optional factory modes; absence follows the original error branches.
    const auto& panel=idstorage_leaf(machine,cpu,0x118);
    if(panel&&(*panel)[0]==1)machine.fault(cpu.r[15],0x118,"AVConfig special factory mode initialization is not audited");
    const auto& volume=idstorage_leaf(machine,cpu,0x11b);
    // 0x810001a2: boot phase 0x200 reaches 0x810001c2 and sets mode 0 outside the special factory path.
    kernel.avconfig=KernelObjects::AvConfig{0,volume&&(*volume)[0]==1?26u:30u};
    // AVConfig 3.74 0x81002958 snapshots the registry on startup, not on each getter.
    const auto& reg=kernel.registry;
    const auto level=reg.find("/CONFIG/SOUND/main_volume"),mute=reg.find("/CONFIG/SOUND/speaker_mute"),avls=reg.find("/CONFIG/SOUND/avls");
    if(level!=reg.end()&&mute!=reg.end()&&avls!=reg.end())
        kernel.avconfig->sound=KernelObjects::AvConfig::Sound{level->second,mute->second,avls->second};
    // 0x81000476 starts the idle timers from the same snapshot; an unreadable key means 180 s (0x81002aba).
    const auto suspend=reg.find("/CONFIG/POWER_SAVING/suspend_interval");
    kernel.suspend_seconds=suspend==reg.end()?180:uint32_t(suspend->second);
    if(kernel.genuine_dolce()){
        const auto dimming=reg.find("/CONFIG/DISPLAY/dimming_interval"); // 900 s when unreadable (0x81002aec)
        kernel.idle_intervals.emplace()[1]=(dimming==reg.end()?900:uint64_t(uint32_t(dimming->second)))*1000000;
    }
    kernel.idle_intervals=suspend_intervals(kernel,kernel.suspend_seconds);
}
// D42: the virtual cores of an affinity mask. Core 3 serves only a mask that names it alone (shortcut: with user cores
// in the mask, the thread keeps to those).
static uint32_t virtual_cores(uint32_t affinity){return affinity&0x70000u?(affinity>>16)&7u:(affinity>>16)&8u;}
// ThreadMgr 3.74 user priorities: relative 0x100000e0-0x1000011f are based on 160 for the full-game budget (type 0x1000000)
// and 96 otherwise; the result must lie in 64-191 (game) or 64-251. Returns 0 for an invalid priority.
static uint32_t user_priority(ProcessBudget budget,uint32_t raw,bool system_core=false){
    const bool game=budget==ProcessBudget::full_game;
    // 0x8100634e: a game's dialog thread that may run on core 3 is placed like a system program's.
    if(raw&0x10000000u)raw=raw-0x10000000u-0xe0u<=0x3fu?raw-0x10000000u-(game&&!system_core?0x60u:0xa0u):0u;
    else if(raw>0xfe)raw=0;
    return raw<64||raw>(game?191u:251u)?0u:raw;
}
// Module-start and main threads keep the raw default when the budget class is unspecified.
static int initial_priority(Machine& m,uint32_t raw){
    if(m.process_budget==ProcessBudget::unspecified)return int(raw);
    auto priority=user_priority(m.process_budget,raw);if(!priority)m.fault(0,raw,"initial thread priority outside the ThreadMgr user range");
    return int(priority);
}
static Thread* lw_waiter(Machine& m,uint32_t cond_uid,uint32_t mutex_work,bool priority_order){
    Thread* selected=nullptr;const KernelObjects::LwWaiter* best=nullptr;
    for(auto& [id,waiter]:m.kernel_objects->lw_waiters){
        if(waiter.woken||waiter.cond_uid!=cond_uid||(!cond_uid&&waiter.mutex_work!=mutex_work))continue;
        auto& thread=m.threads.at(id);
        if(!best||(priority_order&&thread.priority<selected->priority)||((!priority_order||thread.priority==selected->priority)&&waiter.sequence<best->sequence)){selected=&thread;best=&waiter;}
    }
    return selected;
}
static void lw_mutex_take(Machine& m,Thread& thread){
    const auto& waiter=m.kernel_objects->lw_waiters.at(thread.id);const uint32_t work=waiter.mutex_work;
    m.write(work,uint32_t(thread.id),4);m.write(work+8,waiter.count,4);
    if(waiter.timeout_address){
        // ThreadMgr copies the timeout back only after taking the mutex again.
        m.write(waiter.timeout_address,waiter.remaining,4);
        thread.cpu.r[0]=waiter.expired?0x80028005u:0;
    }
    m.kernel_objects->lw_waiters.erase(thread.id);thread.state=Thread::ready;
}
// A free lwmutex with kernel waiters passes ownership and the saved count to the next waiter (0x81022ef4).
static void lw_mutex_handoff(Machine& m,uint32_t work){
    if(m.read(work,4)||!m.read(work+4,4))return;
    auto thread=lw_waiter(m,0,work,m.read(work+12,4)&0x2000);
    if(!thread)m.fault(0,work,"lwmutex waiter count has no kernel waiter");
    m.write(work+4,m.read(work+4,4)-1,4);
    lw_mutex_take(m,*thread);
}
// ThreadMgr 3.74 0x81024094 waits on the condition. Signal (0x810242a0) and timeout only wake the thread, which then
// enters the untimed mutex acquisition itself (0x81024172).
static void lw_wake(Machine& m,int id,bool expired){
    auto& waiter=m.kernel_objects->lw_waiters.at(id);
    waiter.woken=true;waiter.expired=expired;
    if(waiter.deadline){
        waiter.remaining=waiter.deadline>m.microseconds?uint32_t(waiter.deadline-m.microseconds):0;
        waiter.deadline=0;
    }
    auto& thread=m.threads.at(id);thread.wake=0;thread.state=Thread::ready;
}
// A thread that a condition woke takes its mutex when it runs again. FIOS signals its worker and locks the same mutex once
// more before that, holding another lock that the worker takes next.
void resume_light_wait(Machine& m,Thread& thread){
    const auto found=m.kernel_objects->lw_waiters.find(thread.id);
    if(found==m.kernel_objects->lw_waiters.end()||!found->second.woken)return;
    auto& waiter=found->second;const uint32_t work=waiter.mutex_work;
    if(!m.read(work,4))return lw_mutex_take(m,thread);
    m.write(work+4,m.read(work+4,4)+1,4);
    waiter.woken=false;waiter.cond_uid=0;waiter.sequence=m.kernel_objects->lw_sequence++;thread.state=Thread::waiting;
}
// ThreadMgr 3.74 semaphore queues are FIFO, or by priority then arrival with attribute 0x2000.
static Thread* sema_waiter(Machine& m,int sema){
    Thread* selected=nullptr;uint64_t best=0;bool priority=m.semaphores.at(sema).attributes&0x2000;
    for(auto& [id,waiter]:m.kernel_objects->sema_waiters){
        if(waiter.sema!=sema||waiter.granted||waiter.expired)continue;auto& thread=m.threads.at(id);
        if(!selected||(priority&&thread.priority<selected->priority)||((!priority||thread.priority==selected->priority)&&waiter.sequence<best)){selected=&thread;best=waiter.sequence;}
    }
    return selected;
}
static uint8_t* process_destination(Machine&,int,uint32_t,uint32_t);
static void write_callback_timeout(Machine& m,int thread,uint32_t address,uint64_t deadline){
    // The notifying process may have unrelated storage at this virtual address.
    const int pid=m.kernel_objects->thread_process.at(thread);
    const uint32_t remaining=uint32_t(deadline>m.microseconds?deadline-m.microseconds:0);
    auto* out=process_destination(m,pid,address,4);
    for(unsigned i=0;i<4;i++)out[i]=uint8_t(remaining>>(8*i));
}
// Output words of a blocked thread, whose process may not be the one that is running now.
static void store_for_thread(Machine& m,int thread,uint32_t address,uint32_t value){
    auto* out=process_destination(m,m.kernel_objects->thread_process.at(thread),address,4);
    for(unsigned i=0;i<4;i++)out[i]=uint8_t(value>>(8*i));
}
static void end_event_wait(Machine& m,const KernelObjects::EventWait& wait,uint32_t status){
    auto& thread=m.threads.at(wait.thread);
    if(wait.callbacks)m.kernel_objects->event_ended[wait.thread]=status;else thread.cpu.r[0]=status;
    thread.wake=0;thread.state=Thread::ready;
}
// ksceKernelNotifyCallback 3.74: notifyId 0xffffffff, count+1, argument replaced; an owner blocked
// in a CB wait wakes (0x800280a2) and re-enters the wait, which runs the callback first.
void notify_callback(Machine& m,KernelObjects::Callback& callback,uint32_t argument,uint32_t source,uint32_t count){
    callback.notify_id=source;callback.notify_count+=count;callback.notify_argument=argument;
    auto waiter=m.kernel_objects->sema_waiters.find(callback.thread);
    if(waiter!=m.kernel_objects->sema_waiters.end()&&waiter->second.callbacks&&!waiter->second.granted&&!waiter->second.expired){
        // The timer cancel 0x8101afb8 writes the remaining time; the re-entered wait keeps that deadline.
        if(waiter->second.deadline)write_callback_timeout(m,callback.thread,waiter->second.timeout_address,waiter->second.deadline);
        m.kernel_objects->sema_waiters.erase(waiter);auto& thread=m.threads.at(callback.thread);thread.wake=0;thread.state=Thread::ready;
    }
    for(auto& [uid,flag]:m.kernel_objects->event_flags)std::erase_if(flag.waiting,[&](const auto& wait){
        if(wait.thread!=callback.thread||!wait.callbacks)return false;
        if(wait.deadline)write_callback_timeout(m,wait.thread,wait.timeout_address,wait.deadline);
        auto& thread=m.threads.at(wait.thread);thread.wake=0;thread.state=Thread::ready;
        return true;
    });
    if(auto end=m.kernel_objects->thread_end_waits.find(callback.thread);end!=m.kernel_objects->thread_end_waits.end()&&end->second.callbacks&&end->second.target){
        m.kernel_objects->thread_end_waits.erase(end);auto& thread=m.threads.at(callback.thread);thread.wake=0;thread.state=Thread::ready;
    }
    if(auto delay=m.kernel_objects->delay_waits.find(callback.thread);delay!=m.kernel_objects->delay_waits.end())
        if(auto& thread=m.threads.at(callback.thread);thread.state==Thread::waiting){
            delay->second.notified=true;thread.wake=0;thread.state=Thread::ready;
        }
    auto receiver=m.kernel_objects->pipe_receivers.find(callback.thread);
    if(receiver!=m.kernel_objects->pipe_receivers.end()&&receiver->second.callbacks&&!receiver->second.woken&&!receiver->second.expired&&!receiver->second.callback_woken){
        // 0x800280a2 takes the receiver off the queue; one already partly served would need the dequeue hook 0x81013c30.
        auto& w=receiver->second;
        if(w.remaining!=w.total)throw Fault("callback wake of a partly served pipe receiver is not modelled");
        if(w.timeout_address)write_callback_timeout(m,callback.thread,w.timeout_address,w.deadline);
        w.callback_woken=true;auto& thread=m.threads.at(callback.thread);thread.wake=0;thread.state=Thread::ready;
    }
}
// ThreadMgr 3.74 0x8100c110 runs the calling thread's notified callbacks as
// (notifyId, count, argument, common), clearing count/argument first; a nonzero return deletes it.
// `after` resumes one pass over the list; `then` receives the UID that ran.
static bool run_callback(Machine& m,Cpu& c,std::function<void(Machine&,Cpu&,int)> then,int after=-1){
    for(auto& [uid,callback]:m.kernel_objects->callbacks){
        if(uid<=after||callback.thread!=m.current||!callback.notify_count)continue;
        auto count=callback.notify_count,argument=callback.notify_argument;
        callback.notify_count=0;callback.notify_argument=0;
        m.call_guest(c,callback.function,{callback.notify_id,count,argument,callback.argument},[uid,then](Machine& m,Cpu& c,uint32_t result){
            if(result)m.kernel_objects->callbacks.erase(uid);
            then(m,c,uid);
        });
        return true;
    }
    return false;
}
// SceBt 3.74 0x810024c8.
static void raise_bt_event(Machine& m,uint32_t event,uint32_t value){
    auto& k=*m.kernel_objects;
    for(auto& listener:k.bt_listeners)if(listener&&(((uint64_t(listener->extra)<<32|listener->options)>>event)&1)){
        const auto found=k.callbacks.find(listener->uid);
        if(!k.thread_process.contains(listener->thread)||found==k.callbacks.end()){listener.reset();continue;}
        if(listener->events.size()<16)listener->events.push_back({event,value,0,0});else listener->lost=true;
        notify_callback(m,found->second,0);
    }
}
// sceWlanSetConfiguration, SceWlanBt 3.74 0x810098ac.
static uint32_t configure_wlan(Machine& m,uint32_t command){
    auto& k=*m.kernel_objects;auto& w=*k.wlan;
    switch(command){
    case 0: w.flight=0;w.wanted&=~1u;break;
    case 1: if(w.stop)return 0x80418001u;w.flight=0;w.wanted|=1u;break;
    case 2: w.wanted&=~2u;if(w.flight==2)w.wanted|=1u;w.flight=0;break;
    case 3: w.flight=w.wanted&1u?2:1;w.wanted=(w.wanted&~1u)|2u;break;
    case 4: w.stop=w.wanted&1u?1:2;w.wanted&=~1u;w.held=true;break;
    case 6: w.power_save=false;break;
    case 7: w.power_save=true;break;
    case 9: if(w.stop==1)w.wanted|=1u;w.stop=0;break;
    case 10: w.held=true;break;
    case 11: w.held=false;break;
    default: break;
    }
    // 0x81009e2c stores this when the console goes down. A session can end at any moment, so it is stored at once.
    const auto saved=k.registry.find("/CONFIG/NET/wifi_config");
    if(const uint32_t value=w.flight==2;saved!=k.registry.end()&&saved->second!=value){
        saved->second=value;
        if(k.registry_store)persist_registry_value(*k.registry_store,saved->first,value);
    }
    for(auto& listener:w.listeners)if(listener){ // 0x81000a00
        const auto found=k.callbacks.find(listener->callback);
        if(found==k.callbacks.end())listener.reset();else notify_callback(m,found->second,w.configuration());
    }
    return 0;
}
// RTC 3.74 passes its callback whether the Syscon alarm signal is up and the alarm tick has been reached.
static void notify_rtc_callback(Machine& m){
    auto& k=*m.kernel_objects;
    const auto found=k.rtc_callback?k.callbacks.find(int(*k.rtc_callback)):k.callbacks.end();
    if(found==k.callbacks.end())return;
    const auto& alarm=k.rtc_alarm;
    notify_callback(m,found->second,alarm&&alarm->tick&&alarm->fired&&*k.rtc_base_tick+m.microseconds>=alarm->tick);
}
// ksceRtcSetAlarmTick 0x81000cd8 as VshBridge calls it: a tick already past, or beyond the counter, leaves Syscon with -1.
// The compare value is in the counter's half seconds, rounded up past the tick (0x81000e34).
static void arm_rtc_alarm(Machine& m,uint64_t tick,uint32_t mode){
    auto& k=*m.kernel_objects;uint32_t counter=0xffffffffu;
    if(tick&&(!k.rtc_base_tick||!k.rtc_counter))m.fault(0,0,"console RTC has no base tick; D11 clock state is required");
    if(tick&&tick>=*k.rtc_base_tick+m.microseconds){
        const uint64_t halves=(tick-(*k.rtc_base_tick-*k.rtc_counter))/500000;
        if(halves<=0xfffffeffu)counter=uint32_t(halves)+1;
    }
    k.rtc_alarm=KernelObjects::RtcAlarm{tick,mode,counter};
}
static void finish_after_callbacks(Machine& m,Cpu& c,uint32_t result){
    if(!run_callback(m,c,[=](Machine& m,Cpu& c,int){finish_after_callbacks(m,c,result);}))m.finish_service(c,result);
}
// ThreadMgr 3.74 0x8100ca40/0x8100c110: one pass over the calling thread's
// notified callbacks; the result is how many ran, 0 when none were pending.
static void check_callbacks(Machine& m,Cpu& c,int after,uint32_t ran){
    if(!run_callback(m,c,[=](Machine& m,Cpu& c,int uid){check_callbacks(m,c,uid,ran+1);},after))m.finish_service(c,ran);
}
// ThreadMgr 3.74 0x81011bc0 after argument checks: a CB wait runs pending callbacks, then takes
// tokens unless a queued waiter goes first (0x81011b88); otherwise the thread blocks with its PC
// on the import stub, so a wake re-enters this service.
// SysMem 3.74 keeps one published-name dictionary for every class (0x81001fe8); ThreadMgr's name
// copy 0x8102c478 reads at most 32 bytes. With flag 0x80 a name without a terminator is 0xc0024002.
struct KernelName {std::string text;bool null=false,terminated=false;};
static KernelName kernel_name(Machine& m,uint32_t address){
    KernelName name;name.null=!address;
    for(unsigned i=0;address&&i<0x20;i++){auto byte=m.read(address+i,1);if(!byte){name.terminated=true;break;}name.text+=char(byte);}
    return name;
}
enum class PublishedClass {none,semaphore,message_pipe,event_flag,mutex,simple_event};
static std::pair<PublishedClass,int> find_published(Machine& m,const std::string& name){
    for(auto& [uid,object]:m.semaphores)if((object.attributes&0x80)&&object.name==name)return {PublishedClass::semaphore,uid};
    for(auto& [uid,object]:m.kernel_objects->message_pipes)if((object.attributes&0x80)&&object.name==name)return {PublishedClass::message_pipe,uid};
    for(auto& [uid,object]:m.kernel_objects->event_flags)if((object.attributes&0x80)&&object.name==name)return {PublishedClass::event_flag,uid};
    for(auto& [uid,object]:m.mutexes)if((object.attributes&0x80)&&object.name==name)return {PublishedClass::mutex,uid};
    for(auto& [uid,object]:m.kernel_objects->simple_events)if((object.attributes&0x80)&&object.name==name)return {PublishedClass::simple_event,uid};
    return {PublishedClass::none,0};
}
// Cond UIDs are private to the process that created them.
static auto own_cond(Machine& m,Cpu& cpu,uint32_t uid){
    auto& conds=m.kernel_objects->conds;const auto found=conds.find(int(uid));
    return found!=conds.end()&&found->second.process==process_id(m,cpu)?found:conds.end();
}
static int mutex_uid(Machine& m,Cpu& cpu,uint32_t handle){
    auto opened=m.kernel_objects->mutex_handles.find(int(handle));
    if(opened!=m.kernel_objects->mutex_handles.end())return opened->second;
    auto direct=m.mutexes.find(int(handle));
    return direct!=m.mutexes.end()&&direct->second.process==process_id(m,cpu)?direct->first:-1;
}
static int event_flag_uid(Machine& m,uint32_t handle){
    auto opened=m.kernel_objects->event_flag_handles.find(int(handle));
    if(opened!=m.kernel_objects->event_flag_handles.end())return opened->second;
    auto direct=m.kernel_objects->event_flags.find(int(handle));
    return direct!=m.kernel_objects->event_flags.end()&&int(direct->second.creator)==m.kernel_objects->memory_process?direct->first:-1;
}
static int semaphore_uid(Machine& m,uint32_t handle){
    auto opened=m.kernel_objects->semaphore_handles.find(int(handle));
    if(opened!=m.kernel_objects->semaphore_handles.end())return opened->second;
    return m.kernel_objects->semaphore_creators.contains(int(handle))?int(handle):-1;
}
// ThreadMgr 3.74 0x810125a8 hands tokens to queued waiters in order until one does not fit; a timed
// waiter records the time left (0x8101b032) when it is granted.
static void grant_semaphore(Machine& m,int uid){
    auto& object=m.semaphores.at(uid);
    while(auto thread=sema_waiter(m,uid)){
        auto& next=m.kernel_objects->sema_waiters.at(thread->id);
        if(next.need>uint32_t(object.count))break;
        object.count-=int(next.need);next.granted=true;thread->state=Thread::ready;
        if(next.deadline){next.remaining=uint32_t(next.deadline>m.microseconds?next.deadline-m.microseconds:0);thread->wake=0;}
    }
}
// ThreadMgr 3.74 timer callback 0x81010790: an expired waiter leaves the queue with 0x80028005 and a
// zero time left, then the rescan 0x81011944 grants the waiters behind it that now fit.
// ThreadMgr 3.74 timer callback 0x81010790 on an event flag wait: time left 0, the wake hook 0x8100ef70
// writes the pattern at expiry to the output, and the waiter returns 0x80028005; nothing is rescanned.
void expire_event_flag_waits(Machine& m){
    if(!m.kernel_objects->usb_mtp.connection_waiters.empty())finish_usb_waits(m,false);
    if(!m.kernel_objects->usb_mtp.state_waiters.empty())finish_usb_state_waits(m,false);
    for(auto& [uid,flag]:m.kernel_objects->event_flags){
        if(!flag.waiting.empty())std::erase_if(flag.waiting,[&](const auto& wait){
            if(!wait.deadline||m.microseconds<wait.deadline)return false;
            store_for_thread(m,wait.thread,wait.timeout_address,0);if(wait.output)store_for_thread(m,wait.thread,wait.output,flag.pattern);
            end_event_wait(m,wait,0x80028005u);
            return true;
        });
    }
}
static Thread* mutex_head(Machine& m,int uid){
    Thread* selected=nullptr;const KernelObjects::MutexWaiter* best=nullptr;const bool priority=m.mutexes.at(uid).attributes&0x2000;
    for(auto& [id,waiter]:m.kernel_objects->mutex_waiters){
        if(waiter.mutex!=uid||waiter.granted||waiter.expired)continue;
        if(!best||(priority&&waiter.priority<best->priority)||((!priority||waiter.priority==best->priority)&&waiter.sequence<best->sequence)){
            selected=&m.threads.at(id);best=&waiter;
        }
    }
    return selected;
}
// ThreadMgr 3.74 0x8100e6cc/0x8100d4a0: when an unowned mutex has waiters, ownership passes straight to the head
// waiter with its own requested count; it wakes with 0 and a timed waiter records the time left. Only the head is served.
static void hand_off_mutex(Machine& m,int uid){
    auto& object=m.mutexes.at(uid);
    if(object.owner)return;
    auto thread=mutex_head(m,uid);if(!thread)return;
    auto& waiter=m.kernel_objects->mutex_waiters.at(thread->id);
    object.owner=thread->id;object.count=int(waiter.count);waiter.granted=true;thread->state=Thread::ready;
    if(waiter.deadline){waiter.remaining=uint32_t(waiter.deadline>m.microseconds?waiter.deadline-m.microseconds:0);thread->wake=0;}
}
// ThreadMgr 3.74 timer callback 0x81010790 on a mutex wait: 0x80028005 with no time left, then the rescan hook
// 0x8100d754 hands an unowned mutex to its head waiter.
void expire_mutex_waits(Machine& m){
    for(auto& [id,waiter]:m.kernel_objects->mutex_waiters){
        if(!waiter.deadline||waiter.granted||waiter.expired||m.microseconds<waiter.deadline)continue;
        waiter.expired=true;auto& thread=m.threads.at(id);thread.wake=0;thread.state=Thread::ready;
        hand_off_mutex(m,waiter.mutex);
    }
}
// ThreadMgr 3.74 condition waits: the queue head by priority (attribute 0x2000) or arrival; Signal wakes it with 0.
static Thread* cond_head(Machine& m,int uid){
    Thread* selected=nullptr;const KernelObjects::CondWaiter* best=nullptr;const bool priority=m.kernel_objects->conds.at(uid).attributes&0x2000;
    for(auto& [id,waiter]:m.kernel_objects->cond_waiters){
        if(waiter.cond!=uid||waiter.signalled||waiter.expired)continue;
        if(!best||(priority&&waiter.priority<best->priority)||((!priority||waiter.priority==best->priority)&&waiter.sequence<best->sequence)){
            selected=&m.threads.at(id);best=&waiter;
        }
    }
    return selected;
}
// The time left is recorded at the signal (0x8101b032); re-taking the mutex afterwards does not consume it.
static void signal_cond_waiter(Machine& m,Thread& thread){
    auto& waiter=m.kernel_objects->cond_waiters.at(thread.id);
    waiter.signalled=true;thread.state=Thread::ready;
    if(waiter.deadline){waiter.remaining=uint32_t(waiter.deadline>m.microseconds?waiter.deadline-m.microseconds:0);thread.wake=0;}
}
// The lightweight mutex words live in the waiting process, so each process expires its own condition waits.
static void expire_light_waits(Machine& m){
    auto& light=m.kernel_objects->lw_waiters;
    for(auto it=light.begin();it!=light.end();){
        if(!it->second.deadline||m.microseconds<it->second.deadline){++it;continue;}
        lw_wake(m,it->first,true);++it;
    }
}
void expire_cond_waits(Machine& m){
    expire_light_waits(m);
    for(auto& [pid,process]:m.kernel_objects->processes){
        const auto& light=process.address_space.lw_waiters;
        const auto due=std::find_if(light.begin(),light.end(),[&](const auto& item){return item.second.deadline&&m.microseconds>=item.second.deadline;});
        if(pid==1||due==light.end())continue;
        const int current=std::exchange(m.current,due->first);
        // The thread that was current may still hold a monitor.
        m.exclusive_outstanding=true;m.watch_writes(true);process.address_space.exclusive_outstanding=true;
        {ProcessMemoryScope child(m,pid,ProcessMemoryScope::Access::preload);expire_light_waits(m);}
        m.current=current;
    }
    for(auto& [id,waiter]:m.kernel_objects->cond_waiters){
        if(!waiter.deadline||waiter.signalled||waiter.expired||waiter.relocking||m.microseconds<waiter.deadline)continue;
        waiter.expired=true;auto& thread=m.threads.at(id);thread.wake=0;thread.state=Thread::ready;
    }
}
// A receiver whose deadline passes leaves with 0x80028005 and no time left; what it already received stays consumed.
void expire_pipe_waits(Machine& m){
    for(auto& [id,waiter]:m.kernel_objects->pipe_receivers){
        if(!waiter.deadline||waiter.woken||waiter.expired||waiter.callback_woken||m.microseconds<waiter.deadline)continue;
        waiter.expired=true;auto& thread=m.threads.at(id);thread.wake=0;thread.state=Thread::ready;
    }
}
void expire_semaphore_waits(Machine& m){
    for(auto& [id,waiter]:m.kernel_objects->sema_waiters){
        if(!waiter.deadline||waiter.granted||waiter.expired||m.microseconds<waiter.deadline)continue;
        waiter.expired=true;auto& thread=m.threads.at(id);thread.wake=0;thread.state=Thread::ready;
        grant_semaphore(m,waiter.sema);
    }
}
// At equal timestamps ThreadMgr 3.74 0x8101ae74 queries Sysroot 0xCAE820B2,
// routed through Sysmem 0x8102131c to ProcessMgr 0x81000a68. Older processes
// arm a timer instead of returning immediately, which needs separate scheduling.
static void require_immediate_timeout(Machine& m,Cpu& c,uint32_t uid){
    const auto sdk=m.kernel_objects->processes.at(int(process_id(m,c))).compiled_sdk;
    if(!sdk||*sdk<0x02100000u)m.fault(c.r[15],uid,"zero wait with an older or missing process SDK needs the legacy ThreadMgr timer");
}
static void wait_semaphore(Machine& m,Cpu& c,int uid,uint32_t need,bool callbacks,uint32_t timeout_address,uint64_t deadline){
    if(callbacks&&run_callback(m,c,[=](Machine& m,Cpu& c,int){wait_semaphore(m,c,uid,need,callbacks,timeout_address,deadline);}))return;
    auto& object=m.semaphores.at(uid);auto first=sema_waiter(m,uid);
    if(first&&!m.threads.contains(m.current))m.fault(c.r[15],uint32_t(uid),"semaphore wait outside a guest thread");
    bool ahead=first&&(!(object.attributes&0x2000)||first->priority<=m.threads.at(m.current).priority);
    if(!ahead&&need<=uint32_t(object.count)){object.count-=int(need);m.finish_service(c,0);return;}
    if(!m.threads.contains(m.current))m.fault(c.r[15],uint32_t(uid),"semaphore wait outside a guest thread");
    if(timeout_address&&m.microseconds>=deadline){
        if(m.microseconds==deadline)require_immediate_timeout(m,c,uint32_t(uid));
        m.write(timeout_address,0,4);
        if(callbacks)finish_after_callbacks(m,c,0x80028005u);else m.finish_service(c,0x80028005u);return;
    }
    m.kernel_objects->sema_waiters[m.current]={uid,need,callbacks,false,m.kernel_objects->lw_sequence++,timeout_address,timeout_address?deadline:0};
    auto& thread=m.threads.at(m.current);if(timeout_address)thread.wake=deadline;
    thread.state=Thread::waiting;c.exclusive=false;m.service_redirected=true;
}
// ThreadMgr 3.74 0x8100f27a/0x8100f3a8: report the entire matched
// pattern before applying CLEAR_PAT or CLEAR, including for immediate waits.
static bool consume_event(Machine& m,KernelObjects::EventFlag& flag,const KernelObjects::EventWait& wait){
    const auto matched=flag.pattern&wait.bits;
    if((wait.mode&1)?!matched:matched!=wait.bits)return false;
    if(wait.output)store_for_thread(m,wait.thread,wait.output,flag.pattern);
    if(wait.mode&4)flag.pattern&=~wait.bits;
    if(wait.mode&2)flag.pattern=0;
    return true;
}
// ThreadMgr 3.74 0x8100f1b6: another thread owns the single-waiter flag. Ending releases it (0x8100236c -> 0x8100f584).
static bool event_taken(Machine& m,KernelObjects::EventFlag& flag){
    if(flag.attributes&0x1000)return false;
    if(const auto holder=m.threads.find(flag.holder);holder==m.threads.end()||holder->second.state==Thread::exited)flag.holder=0;
    return !flag.waiting.empty()||(flag.holder&&flag.holder!=m.current);
}
// 0x8101041e: a deadline that has passed before the wait blocks reports the pattern and never releases the ownership.
static bool expire_event_at_once(Machine& m,Cpu& c,int uid,KernelObjects::EventFlag& flag,const KernelObjects::EventWait& request){
    if(!request.timeout_address||m.microseconds<request.deadline)return false;
    if(m.microseconds==request.deadline)require_immediate_timeout(m,c,uint32_t(uid));
    if(!(flag.attributes&0x1000))flag.holder=m.current;
    m.write(request.timeout_address,0,4);if(request.output)m.write(request.output,flag.pattern,4);
    return true;
}
// ThreadMgr 3.74 0x8100f250 with callbacks: run what is notified, then test the pattern, then block. A notification
// (0x800280a2) repeats the three steps with the same deadline.
static void wait_event_callbacks(Machine& m,Cpu& c,int uid,KernelObjects::EventWait request){
    if(run_callback(m,c,[=](Machine& m,Cpu& c,int){wait_event_callbacks(m,c,uid,request);}))return;
    const auto found=m.kernel_objects->event_flags.find(uid);
    if(found==m.kernel_objects->event_flags.end())m.fault(c.r[15],uint32_t(uid),"event flag deleted by the waiting thread's callback");
    auto& flag=found->second;
    if(!(flag.attributes&0x1000)&&!flag.waiting.empty())m.fault(c.r[15],uint32_t(uid),"single-waiter event flag taken during a callback");
    if(consume_event(m,flag,request)){m.finish_service(c,0);return;}
    if(expire_event_at_once(m,c,uid,flag,request)){finish_after_callbacks(m,c,0x80028005u);return;}
    flag.waiting.push_back(request);
    auto& thread=m.threads.at(m.current);thread.state=Thread::waiting;if(request.deadline)thread.wake=request.deadline;
    c.exclusive=false;m.service_redirected=true;
}
// ThreadMgr 3.74 0x8100487a: run what is notified, then sleep until the same deadline; its expiry runs nothing more.
static void delay_with_callbacks(Machine& m,Cpu& c,uint64_t deadline){
    if(run_callback(m,c,[=](Machine& m,Cpu& c,int){delay_with_callbacks(m,c,deadline);}))return;
    m.poll();
    if(m.microseconds>=deadline){m.finish_service(c,0);return;}
    m.kernel_objects->delay_waits[m.current]={deadline};
    auto& thread=m.threads.at(m.current);thread.wake=deadline;thread.state=Thread::waiting;
    c.exclusive=false;m.service_redirected=true;
}
// ThreadMgr 3.74 0x81004c9c with callbacks: run what is notified, then test whether the thread has ended, then block. A
// notification (0x800280a2) repeats the three steps; the end of the thread runs nothing more.
static void wait_thread_end_callbacks(Machine& m,Cpu& c,int uid,uint32_t status){
    if(run_callback(m,c,[=](Machine& m,Cpu& c,int){wait_thread_end_callbacks(m,c,uid,status);}))return;
    const auto& target=m.threads.at(uid);
    if(target.state==Thread::exited){
        if(status)m.write(status,uint32_t(target.exit_status),4);
        m.finish_service(c,0);return;
    }
    if(!m.kernel_objects->thread_end_waits.emplace(m.current,KernelObjects::EndWait{uid,status,true}).second)
        m.fault(c.r[15],uint32_t(uid),"thread already waiting for termination");
    auto& thread=m.threads.at(m.current);thread.wake=0;thread.state=Thread::waiting;
    c.exclusive=false;m.service_redirected=true;
}
static const char* budget_name(ProcessBudget budget){return budget==ProcessBudget::full_game?"full-game":budget==ProcessBudget::other?"other":"unspecified";}
static void record_startup(std::ostream& out,const Machine& m){
    const auto& kernel=*m.kernel_objects;
    out<<"startup_context="<<(kernel.startup_context==StartupContext::direct_entry?"direct-entry":"unspecified")<<" wakeup_factor=";
    if(kernel.wakeup_factor)out<<"0x"<<std::hex<<*kernel.wakeup_factor<<std::dec;
    else out<<"unspecified";
    if(kernel.power_state)out<<" power_status=0x"<<std::hex<<kernel.power_state->status()<<std::dec;
    for(const auto& model:KernelObjects::console_models)if(model.model_info==kernel.model_info)out<<" console_model="<<model.name;
    out<<"\nregistry_store="<<(kernel.registry_store?"loaded":"none")<<" registry_values="<<kernel.registry.size()<<" idstorage_leaves=";
    if(kernel.idstorage)out<<std::count_if(kernel.idstorage->begin(),kernel.idstorage->end(),[](auto& leaf){return leaf.second.has_value();})
        <<" idstorage_absent="<<std::count_if(kernel.idstorage->begin(),kernel.idstorage->end(),[](auto& leaf){return !leaf.second;});
    else out<<"none";
    out<<" sdstor_active=0x"<<std::hex<<unsigned(kernel.sdstor_active)<<std::dec<<" emmc_absent="<<(kernel.emmc_absent?std::to_string(kernel.emmc_absent->size()):"none")<<" media_empty="<<(kernel.media_empty?std::to_string(kernel.media_empty->size()):"none")
        <<" ur0_entries="<<(kernel.ur0?std::to_string(kernel.ur0->entries.size()):"none")<<"\n";
    if(!kernel.app0.empty())out<<"app0_files="<<kernel.app0.size()<<" app0_bytes_read="<<kernel.app0_bytes_read<<"\n";
    if(!kernel.pd0_data.empty())out<<"pd0_data_files="<<kernel.pd0_data.size()<<" pd0_bytes_read="<<kernel.pd0_bytes_read<<"\n";
    if(!kernel.vs0.empty())out<<"vs0_files="<<kernel.vs0.size()<<" vs0_bytes_read="<<kernel.vs0_bytes_read<<"\n";
    if(!kernel.sa0.empty())out<<"sa0_files="<<kernel.sa0.size()<<" asset_handles="<<kernel.asset_handles.size()<<" sa0_bytes_read="<<kernel.sa0_bytes_read<<"\n";
    out<<"rtc_base_tick="<<(kernel.rtc_base_tick?std::to_string(*kernel.rtc_base_tick):"none")<<" rtc_conf="<<kernel.rtc_date_format<<","<<kernel.rtc_time_format<<","<<kernel.rtc_time_zone_minutes<<","<<kernel.rtc_dst_minutes<<" appmgr_date_time_conf=";
    for(auto byte:kernel.appmgr_date_time_conf)out<<"0123456789abcdef"[byte>>4]<<"0123456789abcdef"[byte&15];
    if(const auto& launch=kernel.path_launch;launch&&launch->startup){
        const auto& process=kernel.processes.at(launch->staged_pid);
        const auto& space=process.address_space;
        const bool selected=kernel.memory_process==launch->staged_pid;
        out<<"\nappmgr_path4_staged_modules="<<std::dec<<(selected?m.modules:space.modules).size()<<" entry=0x"<<std::hex<<launch->startup->entry
           <<" priority=0x"<<launch->startup->priority<<" stack=0x"<<launch->startup->stack<<std::dec;
        if(auto it=m.threads.find(process.main_thread);it!=m.threads.end())
            out<<" budget="<<budget_name(selected?m.process_budget:space.process_budget)<<" main_thread="<<it->first
               <<" effective_priority="<<it->second.priority<<" dormant="<<(it->second.state==Thread::dormant)
               <<" instructions="<<it->second.cpu.instructions;
        if(process.appmgr_title_id)
            out<<" appmgr_title="<<*process.appmgr_title_id<<" process_mounts="
               <<std::count_if(kernel.app_mounts.begin(),kernel.app_mounts.end(),[&](const auto& mount){return mount.pid==launch->staged_pid;});
        if(auto& app=kernel.applications[launch->slot];app)
            out<<" app_id=0x"<<std::hex<<app->id<<" state=0x"<<app->type<<std::dec<<" adopted="<<(app->pid==launch->staged_pid)
               <<" replied="<<launch->replied<<" child_launch_event="<<unsigned(app->pending_events[4])
               <<" shell_events="<<kernel.shell_events.size();
        if(launch->preload_thread){
            const auto& thread=m.threads.at(launch->preload_thread);
            const auto& module=(selected?m.modules:space.modules).at(launch->preload_module);
            out<<" preload_pid="<<launch->staged_pid<<" preload_thread="<<thread.id
               <<" preload_entry=0x"<<std::hex<<module.entry<<std::dec<<" preload_instructions="<<thread.cpu.instructions;
        }
    }
    out<<"\nappmgr_applications="<<std::count_if(kernel.applications.begin(),kernel.applications.end(),[](auto& app){return app.has_value();})
       <<" appmgr_running="<<std::count_if(kernel.running_applications.begin(),kernel.running_applications.end(),[](auto& app){return app.has_value();})
       <<" shell_pid="<<(kernel.shell_pid?std::to_string(*kernel.shell_pid):"none")
       <<" display_owner="<<kernel.display_owner[0][0]<<","<<kernel.display_owner[0][1]<<";"<<kernel.display_owner[1][0]<<","<<kernel.display_owner[1][1]<<" audio_adopt_mode="<<kernel.audio_adopt_mode
       <<" shell_watchdog="<<(kernel.shell_watchdog?"armed":"none")<<"\n";
    out<<"appmgr_merge_conf="<<kernel.appmgr_merge_conf[0]<<","<<kernel.appmgr_merge_conf[1]
       <<" display_merge_configured="<<kernel.display_merge_configured
       <<" display_invert="<<kernel.display_invert[0]<<","<<kernel.display_invert[1]
       <<" display_color_configured="<<kernel.display_color_configured<<"\n";
    out<<"avconfig_mode="<<(kernel.avconfig?std::to_string(kernel.avconfig->mode):"uninitialized")
       <<" avconfig_display_on="<<(kernel.avconfig&&kernel.avconfig->display_on)
       <<" avconfig_volume_limit="<<(kernel.avconfig?std::to_string(kernel.avconfig->volume_limit):"none")<<"\n";
    if(kernel.idle_intervals)out<<"idle_intervals_us="<<(*kernel.idle_intervals)[0]<<","<<(*kernel.idle_intervals)[1]<<","<<(*kernel.idle_intervals)[2]
       <<" power_ticks="<<kernel.power_ticks<<"\n";
    const auto& initial_process=kernel.processes.at(1);
    out<<"process_display_flags="<<(initial_process.display_flags?std::to_string(*initial_process.display_flags):"unspecified")
       <<" sysroot_title_id="<<(initial_process.sysroot_title_id?"present":"absent")<<"\n";
    out<<"shared_gxm_parameter_buffer="<<(kernel.shared_gxm_parameter_buffer?std::to_string(kernel.shared_gxm_parameter_buffer->block):"none")
       <<" shared_gxm_parameter_references="<<(kernel.shared_gxm_parameter_buffer?kernel.shared_gxm_parameter_buffer->references:0)<<"\n";
}
void Cpu::invalid_shift(){throw Fault("invalid shift type");}
static std::string asset_key(std::string path){
    if(path.starts_with('/'))path.erase(0,1);
    if(path.empty()||path.back()=='/'||path.find("//")!=std::string::npos)throw Fault("invalid system asset path");
    for(char& ch:path){
        if(ch>='A'&&ch<='Z')ch+=32;
        if(!((ch>='a'&&ch<='z')||(ch>='0'&&ch<='9')||ch=='/'||ch=='_'||ch=='-'||ch=='.'))throw Fault("unsupported system asset filename");
    }
    if(path.starts_with('.')||path.find("/.")!=std::string::npos)throw Fault("invalid system asset component");
    return path;
}

// Only the host-selected installation is enumerated. Guest strings never reach host file APIs.
// For vs0 and the pd0 data subtree, SCE/ELF images are listed. Only the plain header of a SELF is served, never code.
// An application folder keeps its exact names and stays on disk: only its table is loaded.
static void load_assets(KernelObjects& kernel,std::map<std::string,KernelObjects::SystemFile>& files,const std::string& mount,const std::filesystem::path& root,bool exclude_images,bool application=false){
    namespace fs=std::filesystem;
    uint64_t total=0;
    for(const auto& item:fs::recursive_directory_iterator(root)){
        if(host::linked(item.path()))throw Fault("invalid system asset installation entry");
        const auto relative=item.path().lexically_relative(root);
        const auto name=relative.generic_u8string();
        const auto key=application?std::string(name.begin(),name.end()):asset_key(relative.generic_string());
        // SceIoStat, exfatfs 3.74 0x81001af8. User/system read, the archive bit of an installed file, installation date.
        auto describe=[&](std::array<uint8_t,0x58>& stat,uint32_t type,uint64_t length){
            const uint32_t mode=type|0400|04,attr=type==0020000?0x20:0;
            std::memcpy(stat.data(),&mode,4);
            std::memcpy(stat.data()+4,&attr,4);
            std::memcpy(stat.data()+8,&length,8);
            const auto date=sce_datetime(host_tick(item.last_write_time()));
            for(const unsigned offset:{16u,32u,48u})std::memcpy(stat.data()+offset,date.data(),date.size());
        };
        if(item.is_directory()){
            // The extraction keeps no directory allocation, so its size is 0.
            const auto [it,inserted]=kernel.asset_directories.try_emplace(mount+key);
            if(!inserted)throw Fault("ambiguous system asset directory name");
            describe(it->second,0010000,0);continue;
        }
        uint64_t size=item.file_size();
        if(!item.is_regular_file()||size>(application?0xffffffffu:128u<<20)||(total+=size)>(application?64ull<<30:256u<<20)||files.size()>=(application?65536u:4096u))
            throw Fault("invalid or oversized system asset installation");
        auto [it,inserted]=files.try_emplace(key);
        if(!inserted)throw Fault("ambiguous system asset file name");
        auto& file=it->second;
        std::ifstream input(item.path(),std::ios::binary);
        if(application){
            char magic[4]{};input.read(magic,4);
            if(!input&&size>=4)throw Fault("application file unreadable");
            file.executable=size>=4&&(!std::memcmp(magic,"SCE\0",4)||!std::memcmp(magic,"\x7f" "ELF",4));
            file.source=item.path();
            describe(file.stat,0020000,size);continue;
        }
        file.bytes.resize(size);
        if(!input.read(reinterpret_cast<char*>(file.bytes.data()),std::streamsize(size))||input.peek()!=EOF)
            throw Fault("system asset file changed or unreadable");
        // Another category than 1 (SELF) is a signed data file, such as the launch list of a PS TV.
        const bool signed_data=size>=0x80&&!std::memcmp(file.bytes.data(),"SCE\0",4)&&file.bytes[10]!=1;
        if(exclude_images&&!signed_data&&size>=4&&(!std::memcmp(file.bytes.data(),"SCE\0",4)||!std::memcmp(file.bytes.data(),"\x7f" "ELF",4))){
            uint64_t header=0;
            if(file.bytes[0]=='S'&&size>=0x80){
                std::memcpy(&header,file.bytes.data()+16,8);
                if(header<0x80||header>size||header>0x10000)throw Fault("invalid SELF header size in a system asset");
            }
            total-=size-header;file.executable=true;file.bytes.resize(size_t(header));file.bytes.shrink_to_fit();
        }
        describe(file.stat,0020000,size);
    }
    if(files.empty())throw Fault("empty system asset installation");
}
// The decrypted application folder a direct entry reads as app0:. The user supplies it; the runtime holds no keys (D43).
void load_application(Machine& m,const std::filesystem::path& root){
    auto& k=*m.kernel_objects;
    load_assets(k,k.app0,"app0:",root,true,true);
    k.direct_application=true;
}
// The AppMgr record of a direct entry comes from the same PARAM.SFO as a Shell launch (3.74 0x81015144, 0x8101ee18). The
// Shell keeps slot 0, so the application takes the next one, in the foreground (0x81006f18). Its type and start state are
// those of a process whose modules still preload; start_direct_application completes them.
static void adopt_direct_application(Machine& m){
    auto& k=*m.kernel_objects;auto& process=k.processes.at(1);
    if(!k.direct_application||!process.application_info)return;
    const auto& info=*process.application_info;
    const auto param=k.app0.find("sce_sys/param.sfo");
    std::vector<uint8_t> installed(info.sfo.size()+1);
    std::ifstream file;
    if(param!=k.app0.end())file.open(param->second.source,std::ios::binary);
    file.read(reinterpret_cast<char*>(installed.data()),std::streamsize(installed.size()));
    installed.resize(size_t(file.gcount()));
    if(installed!=info.sfo)throw Fault("app0: PARAM.SFO does not match the prepared application");
    process.appmgr_title_id=process.sysroot_title_id=info.title;
    process.display_flags=uint16_t((info.attribute>>29)&3u);
    KernelObjects::Application app{4,0x32,1,info.title,{}};
    app.parameters.emplace_back();
    k.applications[1]=std::move(app);
}
static uint32_t write_service_file(Machine& m,Cpu& c,uint32_t nid,const std::string& path,uint32_t mode,const void* data,size_t size);
static std::string prepare_application_savedata(Machine& m,Cpu& c,const std::string& title);
static uint32_t mount_redirect(Machine& m,Cpu& c,uint32_t nid,int pid,uint32_t id,const std::string& source,
                               const std::string& name,uint64_t authid,uint32_t mode);
// The launch mounts the save data of a game on the memory card as savedata0: (AppMgr 3.74 0x8101ecd0; id 0x3ed is a PFS
// drive of mode 5). Without a card nothing is mounted, and the save data services stop when the game asks for them.
static void mount_application_savedata(Machine& m){
    auto& k=*m.kernel_objects;
    if(!k.direct_application||!k.applications[1]||!k.ux0)return;
    const auto& process=k.processes.at(1);const auto& info=*process.application_info;
    if(info.category!="gd"&&info.category!="gdc"&&info.category!="gdd")return;
    auto& c=m.threads.at(1).cpu;
    if(!process.auth_id)m.fault(c.r[15],0,"save data mount of a process without an auth id");
    const auto source=prepare_application_savedata(m,c,info.title);
    if(auto error=mount_redirect(m,c,0,1,0x3ed,source,"savedata0:",*process.auth_id,5))m.fault(c.r[15],error,"save data mount failed");
}
static void start_direct_application(KernelObjects& k){
    if(!k.direct_application||!k.applications[1])return;
    k.applications[1]->type=0x12;k.applications[1]->main_started=true;
}
// The PARAM.SFO words of a process are readable once AppMgr has adopted it.
static bool adopted_application(const KernelObjects& k,int pid){
    if(k.direct_application&&pid==1)return k.applications[1].has_value();
    return k.path_launch&&k.path_launch->replied&&k.path_launch->staged_pid==pid;
}

// AppMgr 3.74 0x810082dc gives SceTouch its process order: the Shell, then the foreground application unless the
// impose screen takes its input. Without either, the main process is alone.
static std::vector<int> touch_order(const KernelObjects& k){
    std::vector<int> order;
    if(k.foreground[0]!=-1)order.push_back(k.foreground[0]);
    if(k.foreground[2]!=-1&&!k.foreground[4])order.push_back(k.foreground[2]);
    if(order.empty())order.push_back(1);
    return order;
}
// SceTouch 3.74 0x81000994: the first process in that order with an active front region around the point, highest region first.
static KernelObjects::FrontContact touch_hit(const KernelObjects& k,uint8_t id,uint16_t x,uint16_t y){
    KernelObjects::FrontContact hit{id,x,y};
    for(const int pid:touch_order(k)){
        const auto process=k.processes.find(pid);if(process==k.processes.end())continue;
        const auto& regions=process->second.touch_regions[0];
        for(int i=int(regions.size());i--;){
            const auto& [left,top,width,height]=regions[size_t(i)].rect;
            if(regions[size_t(i)].active&&left<=x&&top<=y&&left+width>x&&top+height>y){
                hit.owner=pid;hit.region=i;hit.attribute=regions[size_t(i)].attribute;return hit;
            }
        }
    }
    return hit;
}
// 0x81000f54: what a held finger is over now. 1 is nothing or a layer above its own region, 0x100 one below.
static uint16_t touch_info(const KernelObjects& k,const KernelObjects::FrontContact& contact){
    if(contact.owner==-1||!k.processes.contains(contact.owner))return 0;
    const auto hit=touch_hit(k,contact.id,contact.x,contact.y);
    if(hit.owner==-1)return 1;
    if(hit.owner==contact.owner)return hit.region==contact.region?0:hit.region>contact.region?1:0x100;
    for(const int pid:touch_order(k)){if(pid==contact.owner)break;if(pid==hit.owner)return 1;}
    return 0x100;
}
void sample_touch_panels(KernelObjects& k,uint64_t now){
    const uint64_t frame=now/16667; // the vblank grid of sceDisplayWaitVblankStart
    if(frame<=k.touch_frame)return;
    // An older frame would leave the 64-entry rings again.
    for(uint64_t i=std::max(k.touch_frame+1,frame<64?1:frame-63);i<=frame;i++){
        const uint16_t info=k.front_contact&&k.front_contact->sampled?touch_info(k,*k.front_contact):0;
        for(auto& [pid,process]:k.processes)for(size_t port=0;port<2;port++){
            auto& ring=process.touch_rings[port];
            auto& sample=ring.samples[ring.next]={i*16667};
            if(!port&&k.front_contact){
                const auto& contact=*k.front_contact;
                sample.contact=true;sample.id=contact.id;sample.x=contact.x;sample.y=contact.y;
                sample.owner=contact.owner;sample.region=contact.region;sample.attribute=contact.attribute;sample.info=info;
            }
            ring.next=(ring.next+1)%64;
        }
        if(k.front_contact){
            k.front_contact->sampled=true;
            if(k.front_contact->lifted)k.front_contact.reset();
        }
    }
    k.touch_frame=frame;
}
void FrontPointer::release(KernelObjects& k,uint64_t now){
    if(!down)return;
    sample_touch_panels(k,now);
    // The host delivers a short click at once: it still lasts one panel frame.
    if(k.front_contact){
        if(k.front_contact->sampled)k.front_contact.reset();
        else k.front_contact->lifted=true;
    }
    down=false;
}
void FrontPointer::update(KernelObjects& k,uint64_t now,bool press,int x,int y,int width,int height){
    if(k.genuine_dolce())return; // a PS TV has no panel, and touches from a controller's pad are not produced
    if(press)release(k,now);
    if(!press&&!down)return;
    if(width<=0||height<=0||x<0||x>=width||y<0||y>=height||(!press&&!k.front_contact)){
        release(k,now);
        return;
    }
    if(press){down=true;id=(id+1)&0x7f;}
    // StretchDIBits uses the full client rectangle. Map both endpoints to
    // the same inclusive PCH-1000 panel bounds returned by GetPanelInfo.
    auto map_axis=[](int v,int size,int last){
        return uint16_t(size>1?(int64_t(v)*last+(size-1)/2)/(size-1):0);
    };
    sample_touch_panels(k,now);
    const uint16_t panel_x=map_axis(x,width,1919),panel_y=map_axis(y,height,1087);
    if(press||!k.front_contact)k.front_contact=touch_hit(k,id,panel_x,panel_y);
    else{k.front_contact->x=panel_x;k.front_contact->y=panel_y;}
}
struct Host {
#ifdef _WIN32
    // Windows rounds sleeps up to its timer period, 15.6 ms by default: far beyond a vblank.
    struct TimerPeriod {
        TimerPeriod(){
            timeBeginPeriod(1);
            // Windows 11 also slows the processor down for a program whose window is covered or minimized.
            PROCESS_POWER_THROTTLING_STATE full{PROCESS_POWER_THROTTLING_CURRENT_VERSION,PROCESS_POWER_THROTTLING_EXECUTION_SPEED,0};
            SetProcessInformation(GetCurrentProcess(),ProcessPowerThrottling,&full,sizeof full);
        }
        ~TimerPeriod(){timeEndPeriod(1);}
        TimerPeriod(const TimerPeriod&)=delete;
        TimerPeriod& operator=(const TimerPeriod&)=delete;
    } timer_period;
#endif
    FrontPointer pointer;
    bool windowed=false; // a session shows its panel; tests have no window
    std::unique_ptr<host::Window> window;
    std::vector<host::PointerEvent> pointer_events;
    uint64_t events_read=0;uint32_t keys=0; // when poll last read window events, and the buttons held then
    bool repaint=true; // the window shows a blank panel
    std::vector<uint8_t> inverted; // the panel image after color inversion
    struct AudioPort {
        host::AudioStream stream;
        unsigned rate=0,channels=0,frames=0;
        int volume[2]={32768,32768};
        // The thread whose output waits for the block being played, and its samples (none for a null buffer).
        int waiter=0;
        std::vector<int16_t> queued;
        std::chrono::steady_clock::time_point deadline{};
        uint64_t asked=0; // when the queue of the waiting thread's port was last looked at
    };
    // Ports by {process, port ID}: SceAudio 3.74 keeps them in process-local
    // storage (0x81000646).
    std::map<std::pair<int,uint32_t>,AudioPort> audio;
    // Host streams are shared, Vita descriptors are process-local.
    struct Tty {std::map<int,FILE*> files;std::array<int,3> standard_files{};};
    std::map<int,Tty> tty;
    std::chrono::steady_clock::time_point started=std::chrono::steady_clock::now();
};
static bool audio_playing(Host::AudioPort& h){
    if(!h.stream.playing())return false;
    if(std::chrono::steady_clock::now()>h.deadline)throw Fault("host audio playback stalled");
    return true;
}
static void play_audio(Machine& m,Host::AudioPort& h){
    if(h.queued.empty())return;
    h.deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(2000+uint64_t(h.frames)*1000/h.rate);
    if(!h.stream.queue(h.queued))throw Fault("host audio queue failed");
    h.queued.clear();
    m.pcm_frames+=h.frames;
}
// Closing or reconfiguring a port drains it. shortcut: this holds the whole session for up to one block.
static void drain_audio(Machine& m,Host::AudioPort& h){
    if(h.waiter)throw Fault("audio port change during another thread's output is not implemented");
    while(!h.stream.drained()){
        if(std::chrono::steady_clock::now()>h.deadline)throw Fault("host audio playback stalled");
        m.poll();std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}
// sceAudioOutOutput blocks only its caller until the port's previous block has played.
// The host takes about 10 ms of sound at a time, so looking every millisecond is enough, and each look costs more than most services.
void expire_audio_waits(Machine& machine){
    for(auto& [key,port]:static_cast<Host*>(machine.host)->audio)if(port.waiter&&machine.microseconds-port.asked>=1000){
        port.asked=machine.microseconds;
        if(audio_playing(port))continue;
        play_audio(machine,port);
        machine.threads.at(std::exchange(port.waiter,0)).state=Thread::ready;
    }
}
KernelObjects::KernelObjects(StartupContext context):startup_context(context){
    switch(context){
    // D9/D18 virtual startup: no wake event, display override or Sysroot launch title.
    case StartupContext::direct_entry: wakeup_factor=0;processes.at(1).display_flags=0;break;
    case StartupContext::unspecified: break;
    default: throw Fault("unsupported console startup context");
    }
}
Machine::Machine(StartupContext startup):kernel_objects(std::make_unique<KernelObjects>(startup)){host=new Host;}
Machine::~Machine(){if(kernel_objects->gpu)kernel_objects->gpu->settle();delete static_cast<Host*>(host);}
void KernelObjects::AddressSpace::exchange(Machine& m) noexcept{
    memory.swap(m.memory);
    recent_regions.swap(m.recent_regions);
    blocks.swap(m.blocks);
    lwmutexes.swap(m.lwmutexes);
    std::swap(next_memory,m.next_memory);
    std::swap(timer_base,m.timer_base);
    std::swap(exclusive_outstanding,m.exclusive_outstanding);
    pages.swap(m.pages);
    m.watch_writes(m.exclusive_outstanding||m.kernel_objects->view_reservations);
    // GXM holds VAs into this image, including the display callback and
    // queue. D22 fence handles and compiled GXP programs remain global.
    std::swap(gxm.initialized,m.gxm.initialized);
    gxm.parameters.swap(m.gxm.parameters);
    std::swap(gxm.parameter_buffer,m.gxm.parameter_buffer);
    std::swap(gxm.notification_buffer,m.gxm.notification_buffer);
    gxm.mappings.swap(m.gxm.mappings);
    gxm.contexts.swap(m.gxm.contexts);
    gxm.render_targets.swap(m.gxm.render_targets);
    gxm.sync_objects.swap(m.gxm.sync_objects);
    gxm.display_queue.swap(m.gxm.display_queue);
    gxm.display_waiters.swap(m.gxm.display_waiters);
    std::swap(gxm.display_thread,m.gxm.display_thread);
    std::swap(gxm.display_slots,m.gxm.display_slots);
    std::swap(gxm.display_next,m.gxm.display_next);
    std::swap(gxm.display_busy,m.gxm.display_busy);
    modules.swap(m.modules);
    imports.swap(m.imports);
    bindings.swap(m.bindings);
    native.swap(m.native);
    // The page filter is keyed only by the number of imports and bindings.
    // Two different images can have identical counts but disjoint pages.
    service_pages.swap(m.service_pages);service_blocks.swap(m.service_blocks);stepped_pages.swap(m.stepped_pages);stepped_blocks.swap(m.stepped_blocks);
    std::swap(service_pages_keys,m.service_pages_keys);
    service_sites.swap(m.service_sites);
    libkernel_addresses.swap(m.libkernel_addresses);
    std::swap(process_param,m.process_param);
    std::swap(sampling_mode,m.sampling_mode);
    std::swap(process_budget,m.process_budget);
    auto& k=*m.kernel_objects;
    // ThreadMgr shares the published object and open count, but the
    // handles returned by open-by-name belong to the opener.
    semaphore_handles.swap(k.semaphore_handles);
    mutex_handles.swap(k.mutex_handles);
    lwconds.swap(k.lwconds);
    lw_waiters.swap(k.lw_waiters);
    message_pipe_handles.swap(k.message_pipe_handles);
    event_flag_handles.swap(k.event_flag_handles);
    semaphore_creators.swap(k.semaphore_creators);
    module_loader_process.swap(k.module_loader_process);
    dialog_modules.swap(k.dialog_modules);
    system_modules.swap(k.system_modules);
    module_paths.swap(k.module_paths);
}
static bool scheduled_child_thread(const Machine& machine,int pid,int id){
    const auto& k=*machine.kernel_objects;
    const auto& launch=k.path_launch;
    if(!launch||launch->staged_pid!=pid||!launch->preload_thread||!id||
       !k.thread_process.contains(id)||k.thread_process.at(id)!=pid)return false;
    const auto& process=k.processes.at(pid);
    const auto& app=k.applications.at(launch->slot);
    if(!app||app->pid!=pid)return false;
    const auto& client=k.memory_process==pid?machine.gxm:process.address_space.gxm;
    return id==client.display_thread||process.dialog_threads.contains(id)||process.ordinary_threads.contains(id)||k.module_starts.contains(id)||
           id==(app->main_started?process.main_thread:launch->preload_thread);
}
static KernelObjects::AddressSpace& selected_space(Machine& m,int pid,ProcessMemoryScope::Access access){
    auto& k=*m.kernel_objects;
    const auto process=k.processes.find(pid);
    if(pid<=1||process==k.processes.end())throw Fault("loader requires a registered secondary process");
    if(k.memory_process!=1||k.native_batch)throw Fault("process mapping requires a quiescent loader boundary");
    if(access==ProcessMemoryScope::Access::staging){
        for(const auto& [thread,owner]:k.thread_process)
            if(owner==pid)throw Fault("cannot stage mappings for a process with guest threads");
    }else{
        const auto& launch=k.path_launch;
        if(!launch||launch->staged_pid!=pid||!launch->activation_caller||
           !k.applications.at(launch->slot)||k.applications.at(launch->slot)->pid!=pid||
           (m.threads.at(process->second.main_thread).state==Thread::dormant)==k.applications.at(launch->slot)->main_started||
           (launch->preload_thread?!scheduled_child_thread(m,pid,m.current):
               // The AppMgr worker starts the program that LoadExec names, so no Shell thread waits for it.
               m.current!=launch->activation_caller||(!launch->replacement&&m.threads.at(m.current).state!=Thread::waiting)))
            throw Fault("unrequested process preload mapping");
    }
    return process->second.address_space;
}
ProcessMemoryScope::ProcessMemoryScope(Machine& m,int pid,Access access):machine(m),space(selected_space(m,pid,access)){
    space.exchange(machine);
    machine.kernel_objects->memory_process=pid;
}
ProcessMemoryScope::~ProcessMemoryScope(){
    space.exchange(machine);
    machine.kernel_objects->memory_process=1;
}
void register_process_image(Machine& m,const char* path,KernelObjects::ImageLoader load){
    auto& k=*m.kernel_objects;
    if(!load||!path||!*path||k.memory_process!=1||k.native_batch||!m.threads.empty()||m.modules.empty()||
       !k.prepared_images.emplace(path,load).second)throw Fault("invalid or late prepared process registration");
}
// The file systems ignore case, so a program can name another with a different one.
static auto prepared_image(const KernelObjects& k,const std::string& path){
    const auto lower=[](char ch){return ch>='A'&&ch<='Z'?char(ch+32):ch;};
    return std::find_if(k.prepared_images.begin(),k.prepared_images.end(),[&](const auto& image){
        return std::equal(path.begin(),path.end(),image.first.begin(),image.first.end(),[&](char a,char b){return lower(a)==lower(b);});});
}
void stage_process_image_by_path(Machine& m,int pid,const std::string& path){
    const auto found=prepared_image(*m.kernel_objects,path);
    if(pid<=1||found==m.kernel_objects->prepared_images.end())throw Fault("secondary process path was not prepared");
    stage_process_image(m,pid,found->second);
}
void stage_process_image(Machine& m,int pid,void(*load)(Machine&)){
    auto& k=*m.kernel_objects;
    if(!load||pid<=0||k.memory_process!=1||k.native_batch)throw Fault("invalid process image load boundary");
    auto load_image=[&]{
        load(m);
        if(m.modules.empty())throw Fault("missing process image");
        for(size_t i=0;i<m.modules.size();++i){
            const auto& module=m.modules[i];
            if(module.dependency!=(i!=0)||!module.execute||!module.code_size||module.state!=ModuleState::mapped)
                throw Fault("incomplete or already started process image");
            if(std::none_of(m.memory.begin(),m.memory.end(),[&](const Region& region){
                return (region.flags&1)&&module.code_base>=region.base&&
                       uint64_t(module.code_base)+module.code_size<=uint64_t(region.base)+region.size;
            }))throw Fault("native module has no executable mapping in this process");
        }
    };
    if(pid==1){
        if(!m.threads.empty()||!m.modules.empty())throw Fault("root process is already loaded");
        load_image();
        return;
    }
    if(!k.processes.try_emplace(pid).second)throw Fault("process is already registered");
    try{
        ProcessMemoryScope scope(m,pid);
        load_image();
    }catch(...){
        // Scope restores the entire caller image before partial state is discarded.
        k.processes.erase(pid);
        throw;
    }
}
void Machine::unmap(uint32_t base){
    if(kernel_objects->gpu)kernel_objects->gpu->settle(); // draws may still read these bytes
    std::erase_if(memory,[&](const Region& region){
        if(region.base!=base)return false;
        for(const bool write:{false,true})pages.forget(base,region.size,write);
        return true;
    });
}
void Machine::map(uint32_t base,uint32_t size,uint32_t flags,const uint8_t* data,uint32_t count){
    if(!size||count>size||uint64_t(base)+size>0x100000000ull)throw Fault("invalid memory mapping");
    // The MMU maps whole 4 KiB pages: the rest of the last one reads as zero (ARMv7-A B3.5).
    if(!(base&4095))size=uint32_t(std::min<uint64_t>((uint64_t(size)+4095)&~uint64_t(4095),0xffffffffu));
    for(auto& r:memory)if(uint64_t(base)<uint64_t(r.base)+r.size&&uint64_t(r.base)<uint64_t(base)+size)throw Fault("overlapping memory mapping");
    Region r{base,size,flags,std::vector<uint8_t>(size)};if(count)std::memcpy(r.data.data(),data,count);memory.push_back(std::move(r));
}
// AddressSpace::exchange parks the Shell in the active child's slot.
// Named blocks stay owned by the publisher across switches. Locate the
// actual region by process and UID, never by matching another image's VA.
static Region& published_region(Machine& m,uint32_t owner,int source){
    auto& k=*m.kernel_objects;
    auto* memory=&m.memory;
    auto* blocks=&m.blocks;
    if(int(owner)!=k.memory_process){
        auto& space=k.processes.at(owner==1?k.memory_process:int(owner)).address_space;
        memory=&space.memory;blocks=&space.blocks;
    }
    auto block=blocks->find(source);
    if(block==blocks->end()||k.block_views.contains(source))throw Fault("missing named memory backing");
    auto [base,size]=block->second;
    for(auto& region:*memory)if(region.base==base&&region.size==size&&region.data.size()==size)return region;
    throw Fault("invalid named memory backing");
}
GpuPeek::GpuPeek(Machine& m,uint32_t skip_address,uint32_t skip_bytes):machine(m),skip(skip_address),skip_size(skip_bytes){m.kernel_objects->gpu_peek=this;}
GpuPeek::~GpuPeek(){machine.kernel_objects->gpu_peek=nullptr;}
void GpuPeek::add(GpuPages& pages,uint32_t address,size_t offset,size_t size){
    if(address-skip<skip_size||!size)return;
    if(!ranges.empty()&&ranges.back().pages==&pages&&offset>=ranges.back().first&&offset<=ranges.back().last+4096)
        ranges.back().last=std::max(ranges.back().last,offset+size);
    else ranges.push_back({&pages,offset,offset+size});
}
bool gpu_access(Machine& m,Region& region,uint32_t address,size_t offset,uint32_t size,bool write){
    auto& k=*m.kernel_objects;
    if(k.gpu_peek){
        if(!region.gpu)region.gpu=std::make_shared<GpuPages>(k.gpu,region.data.data(),region.data.size());
        k.gpu_peek->add(*region.gpu,address,offset,size);return true;
    }
    if(const auto gpu=region.gpu->renderer.lock();gpu&&size)gpu->access(*region.gpu,offset,size,write);
    return false;
}
GpuRange gpu_range(Machine& m,uint32_t address,uint32_t size){
    // Asked for every texture of every draw, so the list keeps its memory.
    static thread_local std::vector<GpuRange> kept;
    GpuPeek peek(m);peek.ranges.swap(kept);peek.ranges.clear();m.ptr(address,size);
    const GpuRange range=peek.ranges.at(0);peek.ranges.swap(kept);return range;
}
void gpu_forget_cached(Machine& m,const uint8_t* first,const uint8_t* last,bool reads){
    // One region of one address space owns the bytes.
    const auto forget=[&](const std::vector<Region>& memory,PageTables& pages){
        for(const auto& r:memory)if(!r.data.empty()&&!std::less<>()(first,r.data.data())&&std::less<>()(first,r.data.data()+r.data.size())){
            for(const bool write:{true,false})if(write||reads)pages.forget(r.base+uint32_t(first-r.data.data()),uint64_t(last-first),write);
            return true;
        }
        return false;
    };
    if(forget(m.memory,m.pages))return;
    for(auto& [pid,process]:m.kernel_objects->processes)if(forget(process.address_space.memory,process.address_space.pages))return;
}
// ARM ARM DDI0406C A3.4: the global monitor matches physical storage.
// Within this runtime a publisher and offset uniquely identify the bytes.
// The 32-byte reservation granule never straddles a page-aligned view.
static void invalidate_reservations(Machine& m,uint32_t owner,uint32_t address,uint32_t bytes){
    auto& k=*m.kernel_objects;
    bool held=false;
    std::erase_if(m.exclusive_threads,[&](int id){
        const auto holder=m.threads.find(id);
        if(holder==m.threads.end()||!holder->second.cpu.exclusive)return true;
        auto& t=holder->second;
        if(id!=m.current){
            auto thread=k.thread_process.find(id);
            uint32_t process=thread==k.thread_process.end()?1u:uint32_t(thread->second);
            uint32_t granule=t.cpu.exclusive_address&~31u;
            for(const auto& [uid,v]:k.block_views)if(v.process==process&&granule-v.base<v.size){
                process=v.owner;granule=v.source_base+(granule-v.base);break;
            }
            if(process==owner&&uint64_t(address)<uint64_t(granule)+32&&uint64_t(granule)<uint64_t(address)+bytes)
                t.cpu.exclusive=false;
            held|=t.cpu.exclusive;
        }
        return !t.cpu.exclusive;
    });
    m.exclusive_outstanding=held;
    k.view_reservations=held&&!k.block_views.empty();
    m.watch_writes(held);
}
static uint8_t* view_address(Machine& m,int process,const decltype(Machine::blocks)& blocks,
                             Region& r,uint32_t a,uint32_t n,bool write,uint32_t pc){
    auto& k=*m.kernel_objects;
    for(const auto& [uid,v]:k.block_views)if(auto entry=blocks.find(uid);entry!=blocks.end()&&entry->second.first==r.base){
        if(process!=int(v.process))m.fault(pc,a,"memory block view belongs to another process");
        auto& source=published_region(m,v.owner,v.source);
        if(source.base!=v.source_base||source.size!=v.size||r.size!=v.size||r.base!=v.base||
           !(source.flags&(write?2u:4u)))m.fault(pc,a,"invalid shared memory access");
        if(write&&n&&(m.exclusive_outstanding||k.view_reservations))
            invalidate_reservations(m,v.owner,v.source_base+(a-v.base),n);
        if(source.gpu||k.gpu_peek)gpu_access(m,source,a,a-v.base,n,write);
        return source.data.data()+(a-v.base);
    }
    m.fault(pc,a,"memory block view lost its backing");
}
// A blocked operation keeps output addresses in the waiting process.
// Never exchange the active AOT image in the middle of a sender's syscall.
static uint8_t* process_destination(Machine& m,int pid,uint32_t address,uint32_t size){
    auto& k=*m.kernel_objects;
    if(pid==k.memory_process)return m.ptr(address,size,true);
    auto& space=k.processes.at(pid==1?k.memory_process:pid).address_space;
    const auto pc=m.threads.at(m.current).cpu.r[15];
    for(auto& r:space.memory){
        if(address<r.base||uint64_t(address)+size>uint64_t(r.base)+r.size)continue;
        if(!(r.flags&2))m.fault(pc,address,"process destination not writable");
        if(r.data.empty())return view_address(m,pid,space.blocks,r,address,size,true,pc);
        if(space.exclusive_outstanding||k.view_reservations)invalidate_reservations(m,uint32_t(pid),address,size);
        if(r.gpu)gpu_access(m,r,address,address-r.base,size,true);
        return r.data.data()+(address-r.base);
    }
    m.fault(pc,address,"unmapped process destination");
}
uintptr_t NativeMachine::no_pages[page_count];
uint8_t* Machine::ptr(uint32_t a,uint32_t n,bool write){
    if(const uintptr_t host=(write?writable:readable)[a>>12];host&&n&&(a&4095)+uint64_t(n)<=4096&&!kernel_objects->gpu_peek)
        return reinterpret_cast<uint8_t*>(host+a);
    const auto contains=[&](const Region& r){return a>=r.base&&uint64_t(a)+n<=uint64_t(r.base)+r.size;};
    Region* hit=nullptr;
    for(size_t i=0;i<recent_regions.size()&&!hit;i++){
        const size_t index=recent_regions[i];
        if(index<memory.size()&&contains(memory[index])){
            hit=&memory[index];
            if(i){std::rotate(recent_regions.begin(),recent_regions.begin()+ptrdiff_t(i),recent_regions.begin()+ptrdiff_t(i)+1);}
        }
    }
    if(!hit)for(size_t index=0;index<memory.size();index++)if(contains(memory[index])){
        hit=&memory[index];std::rotate(recent_regions.begin(),recent_regions.end()-1,recent_regions.end());recent_regions[0]=index;break;
    }
    const auto pc_of=[&]{auto thread=threads.find(current);return thread==threads.end()?0u:thread->second.cpu.r[15];};
    if(hit){auto& r=*hit;const uint32_t pc=(write&&!(r.flags&2))||r.data.empty()?pc_of():0u;
    if(!write&&timer_base&&r.base==timer_base){auto h=static_cast<Host*>(host);auto ticks=uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-h->started).count());std::memcpy(r.data.data(),&ticks,8);}
    if(write&&!(r.flags&2))fault(pc,a,"write to protected memory; executable changes require offline AOT invalidation");
    if(r.data.empty())return view_address(*this,kernel_objects->thread_process.at(current),blocks,r,a,n,write,pc);
    if(write&&n&&(exclusive_outstanding||kernel_objects->view_reservations))
        invalidate_reservations(*this,uint32_t(kernel_objects->memory_process),a,n);
    if(!write&&!(r.flags&4))throw Fault("memory is not readable");
    if((r.gpu||kernel_objects->gpu_peek)&&gpu_access(*this,r,a,a-r.base,n,write))return r.data.data()+(a-r.base);
    // Only ordinary bytes reach this point; the timer keeps recomputing its page on every read.
    const uint32_t start=a&~4095u;
    if(start>=r.base&&uint64_t(start)+4096<=uint64_t(r.base)+r.size&&(!timer_base||r.base!=timer_base))
        {pages.add(a,write,reinterpret_cast<uintptr_t>(r.data.data())-r.base);aim_pages();}
    return r.data.data()+a-r.base;}
    fault(pc_of(),a,"unmapped guest memory");
}
uint32_t Machine::read(uint32_t a,unsigned n){return NativeMachine::read(a,n);}
void Machine::write(uint32_t a,uint32_t v,unsigned n){NativeMachine::write(a,v,n);}
uint32_t NativeMachine::read_mapped(uint32_t address,unsigned bytes){
    const auto* const from=static_cast<Machine*>(this)->ptr(address,bytes);
    uint32_t value=0;for(unsigned j=0;j<bytes;j++)value|=uint32_t(from[j])<<(j*8);
    return value;
}
void NativeMachine::write_mapped(uint32_t address,uint32_t value,unsigned bytes){
    auto* const to=static_cast<Machine*>(this)->ptr(address,bytes,true);for(unsigned j=0;j<bytes;j++)to[j]=uint8_t(value>>(j*8));
}
uint64_t NativeMachine::load_exclusive(Cpu& cpu,uint32_t address,unsigned bytes){return static_cast<Machine*>(this)->load_exclusive(cpu,address,bytes);}
uint32_t NativeMachine::store_exclusive(Cpu& cpu,uint32_t address,unsigned bytes,uint64_t value){return static_cast<Machine*>(this)->store_exclusive(cpu,address,bytes,value);}
void NativeMachine::memory_barrier(){static_cast<Machine*>(this)->memory_barrier();}
void NativeMachine::fault(uint32_t pc,uint32_t raw,const char* why){static_cast<Machine*>(this)->fault(pc,raw,why);}
NativeMachine& native_machine(Machine& machine){return machine;}
uint64_t Machine::load_exclusive(Cpu& cpu,uint32_t address,unsigned bytes){
    if((bytes!=1&&bytes!=2&&bytes!=4&&bytes!=8)||address%bytes||(timer_base&&address>=timer_base&&address<timer_base+4096))fault(cpu.r[15],address,"unsupported exclusive load size/alignment/device");
    uint64_t value=read(address,bytes==8?4:bytes);if(bytes==8)value|=uint64_t(read(address+4,4))<<32;
    if(std::find(exclusive_threads.begin(),exclusive_threads.end(),current)==exclusive_threads.end())exclusive_threads.push_back(current);
    if(!kernel_objects->block_views.empty())kernel_objects->view_reservations=true;
    cpu.exclusive=true;exclusive_outstanding=true;watch_writes(true);cpu.exclusive_address=address;cpu.exclusive_size=bytes;exclusive_loads++;return value;
}
uint32_t Machine::store_exclusive(Cpu& cpu,uint32_t address,unsigned bytes,uint64_t value){
    if((bytes!=1&&bytes!=2&&bytes!=4&&bytes!=8)||address%bytes)fault(cpu.r[15],address,"unsupported exclusive store size/alignment");
    // Only writable pages enter the write table.
    if(!pages.at(address,true)&&!std::any_of(memory.begin(),memory.end(),[&](auto&r){return r.flags&2&&address>=r.base&&uint64_t(address)+bytes<=uint64_t(r.base)+r.size;}))fault(cpu.r[15],address,"exclusive store to protected or unmapped memory");
    bool valid=cpu.exclusive;cpu.exclusive=false;
    if(valid&&(cpu.exclusive_address!=address||cpu.exclusive_size!=bytes))fault(cpu.r[15],address,"mismatched exclusive access address/size is not modeled");
    if(!valid){exclusive_failures++;return 1;}
    write(address,uint32_t(value),bytes==8?4:bytes);if(bytes==8)write(address+4,uint32_t(value>>32),4);exclusive_successes++;return 0;
}
void Machine::memory_barrier(){std::atomic_thread_fence(std::memory_order_seq_cst);barriers++;}
std::string Machine::string(uint32_t a){std::string s;for(unsigned i=0;i<4096;i++){auto c=read(a+i,1);if(!c)return s;s+=char(c);}throw Fault("guest string exceeds bound");}
static uint32_t allocate_main(Machine& m,uint32_t size,uint32_t flags,bool view,uint32_t alignment=4096){
    auto& memory=m.memory;
    auto& next_memory=m.next_memory;
    // ProcessMgr 3.74 0x810081fa: the main partition of the applications has 256 MiB.
    if(!size||size>256*1024*1024)throw Fault("invalid main memory allocation size");
    const uint64_t mask=uint64_t(alignment)-1;
    uint64_t candidate=(uint64_t(next_memory)+mask)&~mask;
    while(candidate+size<=0xa0000000ull){
        auto overlap=std::find_if(memory.begin(),memory.end(),[&](const auto& region){
            return candidate<uint64_t(region.base)+region.size&&uint64_t(region.base)<candidate+size;
        });
        if(overlap==memory.end()){
            // A view reserves a guest address range, with bytes supplied by the owner in ptr().
            if(view)memory.push_back(Region{uint32_t(candidate),size,flags,{}});
            else m.map(uint32_t(candidate),size,flags);
            if(candidate==next_memory)next_memory=uint32_t((candidate+size+4095)&~uint64_t(4095));
            return uint32_t(candidate);
        }
        candidate=(uint64_t(overlap->base)+overlap->size+mask)&~mask;
    }
    throw Fault("allocation exceeds PCH-1000 main memory budget");
}
uint32_t Machine::allocate(uint32_t size,uint32_t flags){return allocate_main(*this,size,flags,false);}
uint32_t Machine::allocate_cdram(uint32_t size,uint32_t flags,uint32_t alignment){
    if(!size||size%0x40000||size>128*1024*1024)throw Fault("invalid CDRAM allocation size/alignment");
    // CDRAM VAs can overlap across processes, the physical budget cannot.
    // A selected child parks the Shell in its own AddressSpace slot.
    uint64_t used=size;
    auto count=[&](const auto& regions){
        // A view has no bytes of its own; its owner already counts them.
        for(const auto& region:regions)if(region.base>=0xa0000000u&&region.base<0xa8000000u&&!region.data.empty())
            used+=region.size;
    };
    count(memory);
    for(const auto& [pid,process]:kernel_objects->processes)if(pid!=1)count(process.address_space.memory);
    if(used>128*1024*1024)throw Fault("CDRAM allocation budget exhausted");
    uint64_t candidate=0xa0000000;
    while(candidate+size<=0xa8000000ull){auto overlap=std::find_if(memory.begin(),memory.end(),[&](auto& r){return candidate<uint64_t(r.base)+r.size&&uint64_t(r.base)<candidate+size;});
        if(overlap==memory.end()){map(uint32_t(candidate),size,flags);return uint32_t(candidate);}
        candidate=(uint64_t(overlap->base)+overlap->size+alignment-1)&~uint64_t(alignment-1);
    }throw Fault("CDRAM allocation budget exhausted");
}
// The last composed panel frame: written at session end and with a stop's evidence.
// The panel image as the 24-bit scanout of evidence frames.
static void unpack_scanout(Machine& m){
    auto& image=m.kernel_objects->panel_image;
    if(std::exchange(image.unpacked,true))return;
    m.scanout.resize(size_t(image.width)*image.height*3);m.scanout_width=image.width;m.scanout_height=image.height;
    auto* out=m.scanout.data();
    for(unsigned y=0;y<image.height;y++){
        const auto* p=image.source.data()+size_t(y)*image.pitch*4;
        for(unsigned x=0;x<image.width;x++,p+=4,out+=3){
            out[0]=uint8_t(p[0]^image.mask);out[1]=uint8_t(p[1]^image.mask);out[2]=uint8_t(p[2]^image.mask);
        }
    }
}
static void write_frame(Machine& m){
    unpack_scanout(m);
    if(m.scanout.empty())return;
    std::ofstream frame("frame.ppm",std::ios::binary);frame<<"P6\n"<<m.scanout_width<<" "<<m.scanout_height<<"\n255\n";
    frame.write(reinterpret_cast<const char*>(m.scanout.data()),std::streamsize(m.scanout.size()));
}
// The saved memory and tables of a process other than the selected one; the Shell's sit in the selected child's record.
static const KernelObjects::AddressSpace* inactive_space(const KernelObjects& k,int pid){
    if(pid==k.memory_process)return nullptr;
    const auto process=k.processes.find(pid==1?k.memory_process:pid);
    return process==k.processes.end()?nullptr:&process->second.address_space;
}
[[noreturn]]void Machine::fault(uint32_t pc,uint32_t raw,const char* why){
    std::ofstream evidence("aot-stop.txt");evidence<<"pc=0x"<<std::hex<<pc<<" value=0x"<<raw<<" reason="<<why<<"\n";
    for(size_t index=0;index<modules.size();index++){
        auto& module=modules[index];auto instructions=module.instructions;auto& batch=kernel_objects->native_batch;
        if(batch&&batch->module==index)instructions+=batch->cpu->instructions-batch->before;
        evidence<<"module_sha256="<<module.identity<<" entry=0x"<<module.entry<<" initialized="<<module.initialized()<<" state="<<module_state(module.state)<<" instructions="<<std::dec<<instructions<<std::hex<<"\n";
    }
    evidence<<std::dec<<"gxm_initialized="<<gxm.initialized<<" gxm_fills="<<gxm.fills<<" gxm_copies="<<gxm.copies<<" gxm_pixels="<<gxm.pixels<<"\n";
    evidence<<"gxm_scenes="<<gxm.scenes<<" gxm_draws="<<gxm.draws<<" gxm_vertices="<<gxm.vertices<<" gxm_fragments="<<gxm.fragments<<" gxm_displayed="<<gxm.displayed<<"\n";
    if(auto thread=threads.find(current);thread!=threads.end())evidence<<"thread="<<current<<" priority=0x"<<std::hex<<thread->second.priority<<" lr=0x"<<thread->second.cpu.r[14]<<" r0=0x"<<thread->second.cpu.r[0]<<" r1=0x"<<thread->second.cpu.r[1]<<" r2=0x"<<thread->second.cpu.r[2]<<" r3=0x"<<thread->second.cpu.r[3]<<" sp=0x"<<thread->second.cpu.r[13]<<std::dec<<" threads="<<threads.size()<<"\n";
    // Every guest thread: state, wake deadline, pc/lr and, when parked on a service, its import name.
    for(const auto& [id,thread]:threads){
        static constexpr const char* states[]={"ready","waiting","exited","dormant"};
        const auto owner=kernel_objects->thread_process.find(id);
        const auto* space=owner!=kernel_objects->thread_process.end()?inactive_space(*kernel_objects,owner->second):nullptr;
        const auto& bindings=space?space->imports:imports;
        const auto service=bindings.find(thread.cpu.r[15]&~1u);
        evidence<<std::dec<<"guest_thread="<<id<<" state="<<states[thread.state]<<" wake="<<thread.wake<<std::hex<<" priority=0x"<<thread.priority
                <<" pc=0x"<<thread.cpu.r[15]<<" lr=0x"<<thread.cpu.r[14]<<" sp=0x"<<thread.cpu.r[13]
                <<" service="<<(service!=bindings.end()?service->second.name:std::string("-"))<<std::dec;
        if(const auto wait=kernel_objects->sema_waiters.find(id);wait!=kernel_objects->sema_waiters.end())
            if(const auto sema=semaphores.find(wait->second.sema);sema!=semaphores.end())evidence<<" sema="<<sema->first<<" name="<<sema->second.name;
        evidence<<"\n";
    }
    // Threads parked on a kernel lwmutex or lwcond: the work area's owner, count and kernel waiter count.
    for(const auto& process:kernel_objects->processes){
        const auto* space=inactive_space(*kernel_objects,process.first);
        const auto word=[&](uint32_t address){
            uint32_t value=~0u;
            for(const auto& region:space?space->memory:memory)
                if(address>=region.base&&uint64_t(address)+4<=uint64_t(region.base)+region.data.size())std::memcpy(&value,region.data.data()+(address-region.base),4);
            return int32_t(value);
        };
        for(const auto& [id,waiter]:space?space->lw_waiters:kernel_objects->lw_waiters)
            evidence<<std::dec<<"lw_waiter thread="<<id<<std::hex<<" cond=0x"<<waiter.cond_uid<<" work=0x"<<waiter.mutex_work<<" count="<<std::dec<<waiter.count
                    <<" owner="<<word(waiter.mutex_work)<<" held="<<word(waiter.mutex_work+8)<<" waiters="<<word(waiter.mutex_work+4)<<"\n";
    }
    {
        std::vector<std::pair<uint64_t,uint32_t>> costly;uint64_t total=0,calls=0;
        for(const auto& [address,import]:imports)if(import.calls){costly.emplace_back(import.host_microseconds,address);total+=import.host_microseconds;calls+=import.calls;}
        std::sort(costly.rbegin(),costly.rend());
        evidence<<std::dec<<"host_service_microseconds="<<total<<" service_calls="<<calls<<"\n";
        for(size_t i=0;i<costly.size()&&i<12;i++){
            const auto& service=imports.at(costly[i].second);
            evidence<<"host_service="<<service.name<<std::hex<<" address=0x"<<costly[i].second<<std::dec
                    <<" microseconds="<<service.host_microseconds<<" calls="<<service.calls<<"\n";
        }
    }
    evidence<<"guest_microseconds="<<microseconds<<" host_draw_microseconds="<<gxm.draw_host_microseconds<<" host_idle_microseconds="<<idle_host_microseconds<<"\n";
    evidence<<"process_budget="<<budget_name(process_budget)<<"\n";
    record_startup(evidence,*this);
    evidence<<"message_pipes="<<kernel_objects->message_pipes.size()<<" message_pipe_bytes="<<kernel_objects->pipe_bytes<<"\n";
    evidence<<"power_locks="<<kernel_objects->power_locks<<" power_lock_processes="<<std::count_if(kernel_objects->processes.begin(),kernel_objects->processes.end(),[](const auto& process){return process.second.power_suspend_locks!=0;})<<"\n";
    write_frame(*this);
    std::cerr<<"PSVN_BLOCKED pc=0x"<<std::hex<<pc<<" value=0x"<<raw<<std::dec<<" "<<why<<"\n";
    if(threads.contains(current)){auto&r=threads.at(current).cpu.r;for(unsigned j=0;j<4;j++)std::cerr<<"r"<<j<<"=0x"<<std::hex<<r[j]<<" ";std::cerr<<"sp=0x"<<r[13]<<" lr=0x"<<r[14]<<std::dec<<" instructions="<<threads.at(current).cpu.instructions<<"\n";}
    throw Fault(why);
}
void Machine::poll(){auto h=static_cast<Host*>(host);const uint64_t elapsed=std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-h->started).count();
    auto& kernel=*kernel_objects;const bool asleep=kernel.sleep==KernelObjects::Sleep::asleep;
    if(asleep){
        // ScePower 3.74 hands the system time of the moment it falls asleep to the resume (0x810015d0). Only the Syscon clock goes on.
        // inferred, not hardware-verified: the system time continues from there.
        const uint64_t pause=elapsed-microseconds;
        h->started+=std::chrono::microseconds(pause);
        if(kernel.rtc_base_tick)*kernel.rtc_base_tick+=pause;
        if(kernel.rtc_counter)*kernel.rtc_counter+=pause;
    }else microseconds=elapsed;
    const bool unlit=kernel.panel==KernelObjects::Panel::off||asleep;
    // Guest threads that sleep for microseconds poll far more often than host keys or window events can matter, and asking
    // for the keys takes the host longer than many services. The guest samples its pad once per 16.7 ms frame.
    if(h->window&&(asleep||microseconds-h->events_read>=8000)){
        h->events_read=microseconds;
        h->pointer_events.clear();
        if(!h->window->poll(h->pointer_events))running=false;
        h->keys=h->window->buttons();
        kernel_objects->sticks=h->window->sticks();
        for(const auto& event:h->pointer_events){
            using Kind=host::PointerEvent::Kind;
            if(unlit)kernel.power_button|=event.kind==Kind::press;
            else if(event.kind==Kind::release)h->pointer.release(*kernel_objects,microseconds);
            else if(event.kind==Kind::press||h->pointer.down)
                h->pointer.update(*kernel_objects,microseconds,event.kind==Kind::press,event.x,event.y,event.width,event.height);
        }
    }
    buttons=h->keys;
    if(!input_replay.empty()){kernel_objects->sticks.fill(128);buttons=0;for(auto [at,mask]:input_replay){if(at>microseconds)break;buttons=mask;}}
    constexpr uint32_t ps=0x10000;
    if(unlit){kernel.power_button|=(buttons&~kernel.keys_before&~ps)!=0;kernel.keys_hidden|=buttons&~ps;}
    else kernel.keys_hidden&=buttons;
    kernel.keys_before=buttons;buttons&=~kernel.keys_hidden;
    for(auto& k=*kernel_objects;k.touch_replayed<k.touch_replay.size()&&k.touch_replay[k.touch_replayed].at<=microseconds;k.touch_replayed++){
        const auto& point=k.touch_replay[k.touch_replayed].point;
        if(unlit)k.power_button|=point.has_value();
        else if(point)h->pointer.update(k,microseconds,!h->pointer.down,point->first,point->second,960,544);
        else if(h->pointer.down)h->pointer.release(k,microseconds);
    }
}
// Display 3.74 0x810025d8/0x8100448e -> 0x810028a4/0x8100484e.
// The first non-null submission marks process-local storage before vblank,
// even without a listener. A null descriptor leaves this flag unchanged.
static void framebuffer_submitted(Machine& m,int pid,unsigned head,unsigned plane){
    auto& k=*m.kernel_objects;
    auto& submitted=k.processes.at(pid).submitted_framebuffer[head][plane];
    if(submitted)return;
    submitted=true;
    auto& uid=k.framebuffer_callback[head];
    if(!uid)return;
    auto callback=k.callbacks.find(*uid);
    if(callback==k.callbacks.end())uid.reset();
    else notify_callback(m,callback->second,uint32_t(pid));
}
// ThreadMgr 3.74 deletes and closes a published object with the same kscePUIDClose (0x8102c310): the object lives
// until its last handle is closed, whether or not that is the creator's.
static uint32_t& object_opens(Machine& m,int uid){
    auto& k=*m.kernel_objects;
    if(const auto item=m.semaphores.find(uid);item!=m.semaphores.end())return item->second.opens;
    if(const auto item=m.mutexes.find(uid);item!=m.mutexes.end())return item->second.opens;
    if(const auto item=k.event_flags.find(uid);item!=k.event_flags.end())return item->second.opens;
    return k.message_pipes.at(uid).opens;
}
static void destroy_object(Machine& m,int uid){
    auto& k=*m.kernel_objects;
    if(const auto pipe=k.message_pipes.find(uid);pipe!=k.message_pipes.end()){
        k.pipe_bytes-=uint32_t(pipe->second.buffer.size());k.message_pipes.erase(pipe);
    }
    m.semaphores.erase(uid);m.mutexes.erase(uid);k.event_flags.erase(uid);k.orphaned_objects.erase(uid);
}
static void close_object(Machine& m,int uid){
    if(!--object_opens(m,uid)&&m.kernel_objects->orphaned_objects.contains(uid))destroy_object(m,uid);
}
// ThreadMgr 3.74 0x81004ba8 waits for termination, then returns the
// thread's exit word (+0xc8). A guest return and ExitThread wake the same waiters.
static void complete_thread(Machine& m,int id,int status,bool remove=false){
    auto& k=*m.kernel_objects;
    auto& thread=m.threads.at(id);
    thread.state=Thread::exited;thread.exit_status=status;
    k.io_thread_priorities.erase(id);
    if(remove)k.deleted_threads.insert(id);
    for(auto it=k.thread_end_waits.begin();it!=k.thread_end_waits.end();){
        if(it->second.target!=id){++it;continue;}
        auto& waiter=m.threads.at(it->first);
        if(it->second.status)m.write(it->second.status,uint32_t(status),4);
        waiter.state=Thread::ready;waiter.wake=0;
        if(it->second.callbacks){it->second.target=0;++it;}else it=k.thread_end_waits.erase(it);
    }
}
// ThreadMgr 3.74 0x810022c4 -> 0x81020e98: before a thread ends it runs, in its own context, the handlers that watch the
// end event (8), as (event, thread, 0, common). A nonzero return removes the handler (0x81020fb8). `then` ends the thread.
static void run_thread_end_handlers(Machine& m,Cpu& c,std::function<void(Machine&,Cpu&)> then,int after=-1){
    auto& k=*m.kernel_objects;
    const int pid=k.thread_event_handlers.empty()?0:k.thread_process.at(m.current);
    for(const auto& [uid,handler]:k.thread_event_handlers){
        if(uid<=after||handler.pid!=pid||!(handler.mask&8)||(handler.thread!=0x10027&&handler.thread!=uint32_t(m.current)))continue;
        m.call_guest(c,handler.function,{8,uint32_t(m.current),0,handler.argument},[uid,then](Machine& m,Cpu& c,uint32_t result){
            if(result)m.kernel_objects->thread_event_handlers.erase(uid);
            run_thread_end_handlers(m,c,then,uid);
        });
        return;
    }
    then(m,c);
}
// D16: retain each destination independently. Only the default head feeds the host
// window: the built-in panel, or HDMI on a PS TV. Latch descriptors, not copies of guest pixels.
void latch_overlays(Machine& m){
    auto& k=*m.kernel_objects;
    for(unsigned head=0;head<2;head++){
        auto latch=[&](unsigned plane,auto& pending,auto& active){
            if(!pending||pending->latch>m.microseconds)return false;
            if(k.display_owner[head][plane]!=pending->owner)m.fault(0,head,"IFTU plane ownership changed before latch");
            if(pending->base)active=pending;else active.reset();
            pending.reset();
            return true;
        };
        const bool base=latch(0,k.pending_base[head],k.active_base[head]);
        const bool overlay=latch(1,k.pending_overlay[head],k.active_overlay[head]);
        if(head!=k.primary_head()||(!base&&!overlay))continue;
        // Apply both flips before selecting the top plane. Disabling one leaves the other intact.
        const auto& plane=k.active_overlay[head]?k.active_overlay[head]:k.active_base[head];
        if(!plane){m.framebuffer=m.pitch=m.width=m.height=0;continue;}
        m.framebuffer=plane->base;m.pitch=plane->pitch;m.width=plane->width;m.height=plane->height;
    }
}

// Re-resolve the display owner's mapping at scanout, without switching the CPU,
// saving host pointers across frames or reading another PID at the same address.
static const uint8_t* panel_source(Machine& m,int owner,uint32_t address,uint32_t size){
    auto& k=*m.kernel_objects;
    if(owner==k.memory_process)return m.ptr(address,size);
    const auto process=k.processes.find(owner==1?k.memory_process:owner);
    if(process==k.processes.end())m.fault(0,address,"display plane owner no longer exists");
    auto& space=process->second.address_space;
    for(auto& r:space.memory){
        if(address<r.base||uint64_t(address)+size>uint64_t(r.base)+r.size)continue;
        if(!(r.flags&4))m.fault(0,address,"display plane memory not readable");
        if(r.data.empty())return view_address(m,owner,space.blocks,r,address,size,false,0);
        if(r.gpu)gpu_access(m,r,address,address-r.base,size,false);
        return r.data.data()+(address-r.base);
    }
    m.fault(0,address,"unmapped display plane");
}

// ksceDisplayCaptureFrameBufIFTUInternal, Display 3.74 0x81004dae..0x81004ea0: after the vblank, the plane's current
// descriptor is converted into the caller's buffer. Without conversion parameters Lowio 0x81006c0e leaves the colors
// alone and writes alpha 0xff.
// shortcut: the few milliseconds of the IFTU transfer itself are not modeled.
void finish_frame_captures(Machine& m){
    if(m.kernel_objects->frame_captures.empty())return;
    auto& k=*m.kernel_objects;
    for(auto it=k.frame_captures.begin();it!=k.frame_captures.end();){
        auto& thread=m.threads.at(it->first);
        if(m.microseconds<thread.wake){++it;continue;}
        const auto& capture=it->second;
        const auto process=k.processes.find(capture.owner);
        if(process==k.processes.end())m.fault(thread.cpu.r[15],uint32_t(capture.owner),"framebuffer capture of a process that ended is not audited");
        // The process's own record of the plane, whoever owns the plane now.
        if(!process->second.display_shown[0][capture.plane])thread.cpu.r[0]=0x80290008u;
        else{
            const auto& frame=process->second.display_frames[0][capture.plane];
            const uint32_t base=frame[1],pitch=frame[2],width=frame[4],height=frame[5];
            if(k.display_viewport[0][0]||k.display_viewport[0][1]||width!=capture.width||height!=capture.height)
                m.fault(thread.cpu.r[15],base,"scaled framebuffer capture is not implemented");
            const auto* source=panel_source(m,capture.owner,base,pitch*height*4);
            for(uint32_t y=0;y<capture.height;y++){
                std::vector<uint32_t> row(capture.width);
                std::memcpy(row.data(),source+size_t(y)*pitch*4,row.size()*4);
                for(auto& pixel:row)pixel|=0xff000000u;
                std::memcpy(m.ptr(capture.base+y*capture.pitch*4,capture.width*4,true),row.data(),row.size()*4);
            }
            thread.cpu.r[0]=0;
        }
        thread.wake=0;thread.state=Thread::ready;
        it=k.frame_captures.erase(it);
    }
}
// Returns whether the image differs from the last one: guests keep a frame up for several vblanks.
static bool update_panel(Machine& m){
    auto& k=*m.kernel_objects;
    const unsigned head=k.primary_head();
    if(k.display_viewport[head][0]||k.display_viewport[head][1])m.fault(0,0,"display viewport scaling is not implemented");
    int owner=k.memory_process;
    std::vector<uint32_t> merged;
    if(k.display_merge_configured||k.display_color_configured||k.active_overlay[head]||k.active_base[head]){
        const bool overlay=k.active_overlay[head].has_value();
        const auto& plane=overlay?k.active_overlay[head]:k.active_base[head];
        // Until the vblank after a change of owner, the plane still shows the former one.
        const auto shown=[&](const auto& active,const auto& pending,unsigned index){return !active||pending||k.display_owner[head][index]==active->owner;};
        if(!plane||!shown(k.active_base[head],k.pending_base[head],0)||!shown(k.active_overlay[head],k.pending_overlay[head],1)||plane->base!=m.framebuffer||
           k.display_merge_conf[head]!=std::array<uint32_t,2>{2,256})
            m.fault(0,0,"IFTU merge/color-conversion requires full-alpha planes");
        if(k.display_invert[head]>1)m.fault(0,k.display_invert[head],"unsupported panel color-conversion mode");
        owner=plane->owner;
        // Both planes are active while the Shell hands the panel to an application. Display 0x81002be8 gives the
        // overlay constant alpha 256 (Lowio 0x810062b4 selects 1.0) and enables its blending with control 2, and
        // 0x810046f6 submits format 0 as BGRX8888. An opaque overlay pixel therefore covers the base, and
        // the zero pixels with which the Shell clears its plane to reveal the application add nothing to it.
        // shortcut (inferred, not hardware-verified): the Shell fades its plane out over a starting game with premultiplied
        // colors (one alpha for the frame, white equal to it), so a translucent pixel adds to the base scaled by 1 - alpha.
        if(overlay&&k.active_base[head]){
            if(plane->width!=k.active_base[head]->width||plane->height!=k.active_base[head]->height)
                m.fault(0,plane->base,"merging IFTU planes of different sizes is not implemented");
            const auto* top=panel_source(m,owner,plane->base,plane->pitch*plane->height*4);
            const auto& below=*k.active_base[head];const uint8_t* base=nullptr;
            for(unsigned y=0;y<plane->height;y++)for(unsigned x=0;x<plane->width;x++){
                uint32_t pixel;std::memcpy(&pixel,top+(size_t(y)*plane->pitch+x)*4,4);
                const uint32_t through=255-(pixel>>24);
                if(through&&!base){
                    base=panel_source(m,below.owner,below.base,below.pitch*below.height*4);
                    merged.resize(size_t(plane->width)*plane->height);
                    for(unsigned row=0;row<=y;row++)std::memcpy(merged.data()+size_t(row)*plane->width,top+size_t(row)*plane->pitch*4,size_t(plane->width)*4);
                }
                if(base){
                    if(through){
                        const uint8_t* under=base+(size_t(y)*below.pitch+x)*4;uint32_t mixed=0;
                        for(unsigned i=0;i<4;i++)mixed|=std::min(255u,(pixel>>(8*i)&255)+(under[i]*through+127)/255)<<(8*i);
                        pixel=mixed;
                    }
                    merged[size_t(y)*plane->width+x]=pixel;
                }
            }
        }
    }
    // Display 3.74 0x810030be/0x810031c8: full-range RGB has diagonal
    // coefficients 512/512. Inversion negates them and adds full scale.
    const auto mask=k.display_invert[head]==1?255u:0u;
    const uint32_t pitch=merged.empty()?m.pitch:m.width;
    const size_t source_size=size_t(pitch)*m.height*4;
    const auto* source=merged.empty()?panel_source(m,owner,m.framebuffer,uint32_t(source_size)):reinterpret_cast<const uint8_t*>(merged.data());
    auto& image=k.panel_image;
    if(image.width==m.width&&image.height==m.height&&image.pitch==pitch&&image.mask==mask&&
       image.source.size()==source_size&&same_bytes(image.source.data(),source,source_size))return false;
    image.source.assign(source,source+source_size);image.pitch=pitch;image.mask=mask;image.width=m.width;image.height=m.height;image.unpacked=false;
    return true;
}
bool compose_panel(Machine& m){const bool changed=update_panel(m);unpack_scanout(m);return changed;}
void Machine::present(){auto h=static_cast<Host*>(host);
    latch_overlays(*this);
    if(!framebuffer||!kernel_objects->panel_lit()){
        h->repaint=true;
        if(h->window)h->window->present(nullptr,0,0,0);
        return;
    }
    const bool changed=update_panel(*this);
    frames++;
    if(h->windowed&&!h->window)h->window=std::make_unique<host::Window>();
    if(!h->window||(!changed&&!h->repaint&&!h->window->stale()))return;
    h->repaint=false;
    const auto& image=kernel_objects->panel_image;const auto* pixels=image.source.data();
    if(image.mask){
        h->inverted=image.source;pixels=h->inverted.data();
        for(size_t at=0;at<h->inverted.size();at++)h->inverted[at]^=0xffu;
    }
    h->window->present(pixels,image.pitch,width,height);
}
void check_block_owner(Machine& m,Cpu& cpu,int uid){
    auto& k=*m.kernel_objects;
    for(const auto& fb:k.shared_fb)if(fb&&fb->block==uid&&fb->owner!=process_id(m,cpu))
        m.fault(cpu.r[15],uid,"foreign shared framebuffer UID");
    auto view=k.block_views.find(uid);
    if(view!=k.block_views.end()&&view->second.process!=process_id(m,cpu))
        m.fault(cpu.r[15],uid,"foreign memory block view");
    for(const auto& [name,b]:k.named_blocks)if(b.source==uid&&b.owner!=process_id(m,cpu))
        m.fault(cpu.r[15],uid,"foreign shared memory owner UID");
}
// ---- SceSharedFb clients (D23) ----
// Set bits of one of the slot's two event flags. Both waits use one bit and clear it when they end.
static void signal_shared_fb(Machine& m,size_t index,bool done,uint32_t bits){
    auto& k=*m.kernel_objects;auto& fb=*k.shared_fb.at(index);
    auto& pattern=done?fb.done:fb.turn;pattern|=bits;
    for(auto& [id,wait]:k.shared_fb_waits)if(wait.slot==index&&wait.owner==done&&!wait.signalled&&(pattern&(1u<<wait.client))){
        pattern&=~(1u<<wait.client);wait.signalled=true;
        auto& thread=m.threads.at(id);thread.wake=0;thread.state=Thread::ready;
    }
}
static void wait_shared_fb(Machine& m,Cpu& c,const KernelObjects::SharedFbWait& wait,uint32_t timeout){
    auto& k=*m.kernel_objects;auto& fb=*k.shared_fb.at(wait.slot);auto& pattern=wait.owner?fb.done:fb.turn;
    auto& entry=k.shared_fb_waits[m.current]=wait;
    m.service_redirected=true;c.exclusive=false; // the import stub runs again and finds the wait
    if(pattern&(1u<<wait.client)){pattern&=~(1u<<wait.client);entry.signalled=true;return;}
    auto& thread=m.threads.at(m.current);thread.state=Thread::waiting;thread.wake=m.microseconds+timeout;
}
// AppMgr 3.74 0x81037434 (Close) and 0x81036c0c (process end): drop the client's mapping and end a turn it held.
static void close_shared_fb(Machine& m,size_t index,unsigned entry){
    auto& client=m.kernel_objects->shared_fb.at(index)->clients.at(entry);
    using Turn=KernelObjects::SharedFb::Turn;
    const bool held=client->state==Turn::offered||client->state==Turn::drawing;client.reset(); // a suspended client holds none
    if(held)signal_shared_fb(m,index,true,1u<<entry);
}
// The slot behind a handle of the calling process: the owner's block UID or the UID a client got from Open.
static std::optional<size_t> shared_fb_slot(const KernelObjects& k,int pid,int uid){
    for(size_t i=0;i<k.shared_fb.size();i++)if(const auto& fb=k.shared_fb[i]){
        if(fb->block==uid&&int(fb->owner)==pid)return i;
        for(const auto& client:fb->clients)if(client&&client->process==pid&&client->view==uid)return i;
    }
    return std::nullopt;
}
static std::optional<unsigned> shared_fb_client(const KernelObjects::SharedFb& fb,int pid){
    for(unsigned i=0;i<fb.clients.size();i++)if(fb.clients[i]&&fb.clients[i]->process==pid)return i;
    return std::nullopt;
}
static void copy_shared_fb_info(Machine& m,uint32_t address,const KernelObjects::SharedFb& fb,uint32_t base,uint32_t size){
    std::memset(m.ptr(address,0x58,true),0,0x58);m.write(address,base,4);m.write(address+4,size,4);
    if(fb.render_info)std::memcpy(m.ptr(address+8,0x40,true),fb.render_info->data(),0x40);
}
static uint32_t open_named_block(Machine& m,Cpu& cpu){
    auto& k=*m.kernel_objects;
    const auto& r=cpu.r;
    // Sysmem 3.74 0x81009afa..9b28, 0x8100208a. The lookup key is at most 31 bytes.
    if(!r[0]||(r[1]!=0x10&&r[1]!=0x30))return 0x80020005u;
    std::string name;
    for(unsigned i=0;i<31;i++){
        char ch=char(m.read(r[0]+i,1));if(!ch)break;
        name.push_back(ch);
    }
    auto found=k.named_blocks.find(name);
    if(found==k.named_blocks.end())return 0x8002450au;
    const auto& block=found->second;
    auto owner=process_id(m,cpu);
    auto& caps=k.processes.at(int(owner)).capability;
    // 0x8101f728 accepts IDs 1 and 133 only, 0x8101f704 numbers SELF bits MSB first.
    for(unsigned i=0;i<256;i++)if(block.required_capabilities[i/32]&(1u<<(i%32))){
        if(i!=1&&i!=133)return 0x80010058u;
        if(!caps)m.fault(r[15],i,"named block requires process capabilities");
        if(!((*caps)[i/8]&(0x80u>>(i%8))))return 0x80010058u;
    }
    // 0x81009c0c..9c92 enforces the share mask and strips write for 0x10.
    if(r[1]&~block.access)return 0x80024b0cu;
    const auto& source=published_region(m,block.owner,block.source);
    const uint32_t base=source.base,size=source.size,flags=r[1]==0x30?6u:4u;
    if((source.flags&flags)!=flags)m.fault(r[15],base,"invalid shared memory permissions");
    auto view=allocate_main(m,size,flags,true);
    int uid=m.next_id++;
    m.blocks.emplace(uid,std::pair{view,size});
    k.block_views.emplace(uid,KernelObjects::BlockView{block.source,owner,view,size,block.owner,base});
    // An owner may already hold a reservation when the first alias opens.
    k.view_reservations=true;m.watch_writes(true);
    return uid;
}
// ---- D39: FIOS overlays, PFS redirect drives and AppMgr work-directory mounts ----
// FIOS 3.74 normaliser 0x8100014c mode 2, traced for an alphanumeric device followed by plain components: separators
// ('/' or '\\') collapse and one follows the colon. Another character before the colon ("trophy_sys0:") means no device
// (0x810003d2): the path is one run of components, whose colon gains no separator and whose last one drops its own.
static std::string fios_normalise(Machine& m,Cpu& c,uint32_t nid,const std::string& path){
    const auto end=std::find_if(path.begin(),path.end(),[](char ch){return !std::isalnum(uint8_t(ch));});
    const auto colon=size_t(end-path.begin());
    const bool device=end!=path.end()&&*end==':';
    if(colon==0||colon>0x10||end==path.end()||(device&&colon==5&&path.starts_with("host")))
        m.fault(c.r[15],nid,("FIOS path normalisation is not audited: "+path).c_str());
    std::string normal=device?path.substr(0,colon+1):std::string();
    bool separator=device; // a virtual separator follows the colon
    for(size_t i=normal.size();i<path.size();i++){
        const char ch=path[i];
        if(ch=='/'||ch=='\\'){separator=true;continue;}
        if(separator&&ch=='.')m.fault(c.r[15],nid,("FIOS dot component normalisation is not audited: "+path).c_str());
        if(separator){normal+='/';separator=false;}
        normal+=ch;
    }
    if(device&&normal.size()==colon+1)normal+='/'; // 0x81000440: "dev:" and "dev:/" are both "dev:/"
    return normal;
}
// FIOS 3.74 ksceFiosKernelOverlayAddForProcess core 0x81000a50 for a privileged caller: type above 3 is 0x8082001a, a
// normalised path of 0x124 bytes or more 0x80820005, and more than 64 low-order (< 0x80) entries or a full view (0x80)
// 0x80820019. There is no duplicate check.
static uint32_t fios_add_overlay(Machine& m,Cpu& c,uint32_t nid,int pid,uint8_t type,uint8_t order,std::string dst,std::string src,uint32_t& id){
    auto& overlays=m.kernel_objects->fios_overlays;id=0;
    if(type>3)return 0x8082001au;
    dst=fios_normalise(m,c,nid,dst);src=fios_normalise(m,c,nid,src); // 0x810007e8
    if(dst.size()>=0x124||src.size()>=0x124)return 0x80820005u;
    const auto mine=std::count_if(overlays.begin(),overlays.end(),[&](const auto& o){return o.pid==pid;});
    const auto low=std::count_if(overlays.begin(),overlays.end(),[&](const auto& o){return o.pid==pid&&o.order<0x80;});
    if((order<0x80&&low>=64)||mine>=0x80)return 0x80820019u;
    auto at=std::find_if(overlays.begin(),overlays.end(),[&](const auto& o){return o.order>=order;});
    id=m.kernel_objects->fios_next_overlay++;
    overlays.insert(at,KernelObjects::FiosOverlay{id,type,order,pid,dst,src});
    return 0;
}
// FIOS 3.74 RemoveForProcess 0x81000c48: an unknown id is 0x8082001a.
static uint32_t fios_remove_overlay(Machine& m,int pid,uint32_t id){
    auto& overlays=m.kernel_objects->fios_overlays;
    auto found=std::find_if(overlays.begin(),overlays.end(),[&](const auto& o){return o.pid==pid&&o.id==id;});
    if(found==overlays.end())return 0x8082001au;
    overlays.erase(found);return 0;
}
// FIOS 3.74 sceFiosKernelOverlayGetList02 (0x81003610 -> core 0x81001180): (pid, first order, last order, {ids, capacity,
// count, bytes}). The count includes entries past the capacity. A caller that is no system program and runs below access
// level 0x40 only sees its own entries below order 0x80 (0x81001248), so AppMgr's own entries stay hidden from a game.
static uint32_t fios_overlay_list(Machine& m,Cpu& c,uint32_t nid){
    const auto& r=c.r;
    if(!r[3])m.fault(c.r[15],nid,"FIOS overlay list copy-in error codes are not audited");
    const auto ids=m.read(r[3],4),capacity=m.read(r[3]+4,4),count=m.read(r[3]+8,4),bytes=m.read(r[3]+12,4);
    if(ids&&bytes>0x200)return 0x8002710bu;
    // The driver clears capacity words of a 0x200-byte kernel buffer.
    if(ids&&capacity>0x80)m.fault(c.r[15],capacity,"FIOS overlay list capacity above 128 is not audited");
    const int caller=int(process_id(m,c)),pid=int(r[0]);
    const bool privileged=is_system_program(m,c,nid)||syscall_access_level(m,c,nid)>=0x40;
    if(privileged&&pid!=caller)m.fault(c.r[15],r[0],"FIOS overlay list of another process is not audited");
    std::array<uint8_t,0x200> list{};uint32_t found=0;
    const uint32_t status=!ids&&capacity?0x80820006u:0;
    if(!status)for(const auto& overlay:m.kernel_objects->fios_overlays){
        if(overlay.pid!=pid||pid!=caller||(!privileged&&overlay.order>=0x80)||overlay.order<r[1]||overlay.order>r[2])continue;
        if(ids&&found<capacity)std::memcpy(list.data()+4*found,&overlay.id,4);
        ++found;
    }
    if(ids&&bytes)std::memcpy(m.ptr(ids,bytes,true),list.data(),bytes);
    if(count)m.write(count,found,4);
    return status;
}
// FIOS 3.74 resolver 0x8100135c after normalisation: one pass in list order, byte-exact and case-sensitive prefix
// matches at a component boundary; each match substitutes and the scan continues on the new path. OPAQUE (type 0) is
// pure substitution; the probing types stop. A result of max bytes or more is 0x80820018. A thread with its overlays
// disabled starts at order 0x80 (0x810024d0).
static uint32_t fios_substitute(Machine& m,Cpu& c,uint32_t nid,int pid,std::string& path,uint32_t max){
    for(const auto& overlay:m.kernel_objects->fios_overlays){
        if(overlay.pid!=pid||path.compare(0,overlay.dst.size(),overlay.dst))continue;
        if(overlay.order<0x80&&m.kernel_objects->overlays_disabled.contains(m.current))continue;
        const auto boundary=[](char ch){return ch=='/'||ch==':';}; // 0x810014dc
        if(!boundary(overlay.dst.back())&&path.size()>overlay.dst.size()&&!boundary(path[overlay.dst.size()]))continue;
        if(overlay.type)m.fault(c.r[15],nid,"TRANSLUCENT, WRITABLE and NEWER FIOS overlays are not implemented");
        std::string rest=path.substr(overlay.dst.size()),out=overlay.src;
        if(!rest.empty()){
            if(out.back()=='/'&&rest.front()=='/')rest.erase(0,1);
            else if(!boundary(out.back())&&rest.front()!='/')out+='/';
            out+=rest;
        }
        if(out.size()>=max)return 0x80820018u;
        path=out;
    }
    return 0;
}
// PfsMgr 3.74 kscePfsApprove 0x810003f0: 16 auth ids per drive, a duplicate 0x80010011, a full list 0x8001001c.
static uint32_t pfs_approve(Machine& m,Cpu& c,uint32_t nid,const std::string& drive,uint64_t authid){
    auto found=m.kernel_objects->pfs_drives.find(drive);
    if(found==m.kernel_objects->pfs_drives.end())m.fault(c.r[15],nid,"PFS approval of an unknown drive is not audited");
    auto& approved=found->second.approved;
    if(std::find(approved.begin(),approved.end(),authid)!=approved.end())return 0x80010011u;
    if(approved.size()>=16)return 0x8001001cu;
    approved.push_back(authid);return 0;
}
// PfsMgr 3.74 kscePfsMount 0x8100051c -> kscePfsMount2 0x810000d0, then approves the caller. Drive length 1..0x1f and a
// source within 62 bytes (else 0x80010016); an existing drive is 0x80010011. At 0x81000198..0x810001fc both redirect
// modes select PFS_REDIRECT_INF. Mode 0x14 sets mount flags 0x1001 and only exposes immutable vs0 assets. Mode 5 is the
// encrypted save data and application metadata drive (0x81000250): D45 keeps its files as the drive shows them, without a
// cipher or sce_pfs. Mode 6 is the same drive for the system trophy data. Mode 2 is an installed package's drive; D44 keeps its files decrypted, so it passes them through.
static uint32_t pfs_mount(Machine& m,Cpu& c,uint32_t nid,const std::string& source,const std::string& drive,uint64_t authid,uint32_t mode){
    if(drive.empty()||drive.size()>0x1f||source.size()>62)return 0x80010016u;
    if(m.kernel_objects->pfs_drives.contains(drive))return 0x80010011u;
    if(!(((mode==0x15||mode==0x16)&&(source.starts_with("ur0:/")||source.starts_with("ux0:/")))||(mode==0x14&&source.starts_with("vs0:/"))||(mode==5&&(source.starts_with("ux0:/user/")||source.starts_with("ux0:/appmeta/")))||(mode==6&&source.starts_with("ur0:/user/"))||(mode==2&&source.starts_with("ux0:/app/"))))
        m.fault(c.r[15],mode,"unsupported PFS redirect mode or source");
    m.kernel_objects->pfs_drives.emplace(drive,KernelObjects::PfsDrive{source,mode,{}});
    return pfs_approve(m,c,nid,drive,authid);
}
// PfsMgr 3.74 kscePfsUnmount: an unknown drive is 0x80010013, otherwise a non-forced vfsUmountForPFS.
static uint32_t pfs_unmount(Machine& m,Cpu& c,uint32_t nid,const std::string& drive){
    auto found=m.kernel_objects->pfs_drives.find(drive);
    if(found==m.kernel_objects->pfs_drives.end())return 0x80010013u;
    // No synthetic handles. Both redirect modes keep the original descriptor.
    if(found->second.mode==0x14){
        const auto prefix=asset_key(found->second.source.substr(4))+"/";
        const auto& k=*m.kernel_objects;
        for(const auto& [path,file]:k.vs0)if(path.starts_with(prefix))
            for(const auto& [fd,handle]:k.asset_handles)if(handle.file==&file)
                m.fault(c.r[15],nid,"PFS unmount with system assets open is not audited");
    }else{
        VfsPath source;parse_vfs_path(found->second.source,source);
        const auto& mount=m.kernel_objects->writable(source.device);
        const auto prefix=mount?mount->key(source.components)+"/":std::string();
        for(const auto& [fd,handle]:m.kernel_objects->writable_handles)
            if(handle.device==source.device&&handle.key.starts_with(prefix))m.fault(c.r[15],nid,"PFS unmount with files open under its source is not audited");
    }
    m.kernel_objects->pfs_drives.erase(found);return 0;
}
// D39: IoFileMgr user path services resolve through ksceFiosKernelOverlayResolveSync, then reach a PFS redirect drive
// ("<drive>0:") whose operations reach D34 ur0 or D30 vs0. A path whose device names no overlay of the
// caller keeps its bytes, as before; a redirect access needs an approved auth id or access level 0x80.
static std::string resolve_user_path(Machine& m,Cpu& c,uint32_t nid,const std::string& path){
    const int pid=int(process_id(m,c));
    const auto colon=path.find(':');
    std::string resolved=path;
    if(colon!=std::string::npos&&std::any_of(m.kernel_objects->fios_overlays.begin(),m.kernel_objects->fios_overlays.end(),
        [&](const auto& o){return o.pid==pid&&!o.dst.compare(0,colon+1,path,0,colon+1);})){
        resolved=fios_normalise(m,c,nid,path);
        if(fios_substitute(m,c,nid,pid,resolved,0x400))m.fault(c.r[15],nid,"FIOS resolution errors on IoFileMgr paths are not audited");
    }
    const auto at=resolved.find(':');
    if(at==std::string::npos||at<2||resolved[at-1]!='0')return resolved;
    auto drive=m.kernel_objects->pfs_drives.find(resolved.substr(0,at-1));
    if(drive==m.kernel_objects->pfs_drives.end())return resolved;
    const auto& process=m.kernel_objects->processes.at(pid);
    const auto& approved=drive->second.approved;
    if((!process.auth_id||std::find(approved.begin(),approved.end(),*process.auth_id)==approved.end())&&syscall_access_level(m,c,nid)!=0x80)
        m.fault(c.r[15],nid,"PFS redirect access without an approved auth id (0x80010001) is not audited at the IoFileMgr result");
    // 0x8100897c: mode 0x16 nodes carry attribute 4 and mode 0x15 nodes 0. System levels get the same rights from both.
    if(drive->second.mode==0x16&&syscall_access_level(m,c,nid)<0x40)m.fault(c.r[15],nid,"application-level access to a mode 0x16 redirect drive is not audited");
    const auto rest=resolved.substr(at+1);
    if(drive->second.mode==2){
        m.kernel_objects->file_access.sealed=true;
        if(syscall_access_level(m,c,nid)<0x40){
            // PfsMgr 0x810089c0 grants an application what the entry's type in the package's own file database allows. The
            // files outside sce_sys carry type 1, read-only data; the types inside it are not kept by the import.
            VfsPath base,full;
            if(parse_vfs_path(drive->second.source,base)||parse_vfs_path(drive->second.source+"/"+rest,full)||full.components.size()<=base.components.size())
                m.fault(c.r[15],nid,("this installed package path is not audited: "+path).c_str());
            if(fold_ascii(full.components[base.components.size()])=="SCE_SYS")m.fault(c.r[15],nid,("application-level access to package metadata is not audited: "+path).c_str());
            // The files.db tree of a package is sorted by upper-case names, so its lookup folds case as exFAT does.
            m.kernel_objects->file_access.drive_depth=base.components.size();
        }
    }
    if(drive->second.mode==5||drive->second.mode==6){
        VfsPath base,inner,full;
        parse_vfs_path(drive->second.source,base);
        const bool plain=!parse_vfs_path("ux0:"+rest,inner)&&!parse_vfs_path(drive->second.source+"/"+rest,full);
        if(!plain||inner.components.empty()||full.components.size()!=base.components.size()+inner.components.size())
            m.fault(c.r[15],nid,("this save data drive path is not audited: "+path).c_str());
        // The console-bound metadata of a save (D45) is not materialised, so its absence is never answered.
        if(inner.components.size()==2&&fold_ascii(inner.components[0])=="SCE_SYS"&&syscall_access_level(m,c,nid)>=0x40)
            for(const char* bound:{"SEALEDKEY","PARAM.SFO"})if(fold_ascii(inner.components[1])==bound)
                m.fault(c.r[15],nid,("console-bound save data metadata is not materialised (D45): "+path).c_str());
        if(m.kernel_objects->file_access.drive_depth)m.fault(c.r[15],nid,"one service with two save data paths is not audited");
        m.kernel_objects->file_access.drive_depth=base.components.size();
    }
    return drive->second.source+(rest.empty()||rest.front()=='/'?rest:"/"+rest);
}
// AppMgr 3.74 global release 0x81015f78: the caller's auth id leaves the node; the last user unmounts the drive, where
// 0 or 0x80010013 frees the node and any other error restores the slot.
static uint32_t app_mount_release(Machine& m,Cpu& c,uint32_t nid,const KernelObjects::AppMount& mount){
    auto& globals=m.kernel_objects->app_mount_globals;
    auto node=std::find_if(globals.begin(),globals.end(),[&](const auto& g){return g.drive==mount.drive;});
    if(node==globals.end())return 0;
    auto user=std::find(node->users.begin(),node->users.end(),mount.authid);
    if(user!=node->users.end())node->users.erase(user);
    if(!node->users.empty())return 0;
    const auto error=pfs_unmount(m,c,nid,node->drive);
    if(error&&error!=0x80010013u){node->users.push_back(mount.authid);return error;}
    globals.erase(node);return 0;
}
static std::string random_hex_name(const char* prefix,char suffix){
    std::random_device rng;std::string name=prefix;char digits[3];
    for(int i=0;i<6;i++){std::snprintf(digits,sizeof digits,"%02x",unsigned(rng()&0xff));name+=digits;}
    return name+suffix;
}
// AppMgr 3.74 0x81019e94: one mount node, approved users and a private
// opaque FIOS overlay. The guest path never reaches a host filesystem.
static uint32_t mount_redirect(Machine& m,Cpu& c,uint32_t nid,int pid,uint32_t id,const std::string& source,
                               const std::string& name,uint64_t authid,uint32_t mode){
    auto& k=*m.kernel_objects;
    auto node=std::find_if(k.app_mount_globals.begin(),k.app_mount_globals.end(),[&](const auto& g){return g.id==id&&g.source==source;});
    if(node!=k.app_mount_globals.end()){
        if(node->users.size()>=16)return 0x8080001eu;
        node->users.push_back(authid);
        if(auto error=pfs_approve(m,c,nid,node->drive,authid);error&&error!=0x80010011u)m.fault(c.r[15],error,"PFS approval failure on a shared redirect node is not audited");
    }else{
        // 0x8101a516: drive "PD" + 12 hex digits + 'd'; 0x8101ad56: ids 0xc8..0xcf mount in mode 0x15.
        const std::string drive=random_hex_name("PD",'d');
        if(auto error=pfs_mount(m,c,nid,source,drive,authid,mode))return error;
        for(uint64_t approved:{0x2800000000000001ull,0x2800000000007001ull,0x280000000000002dull})
            if(auto error=pfs_approve(m,c,nid,drive,approved);error&&error!=0x80010011u){pfs_unmount(m,c,nid,drive);return error;}
        k.app_mount_globals.push_back(KernelObjects::AppMountGlobal{id,source,drive,{authid}});
        node=std::prev(k.app_mount_globals.end());
    }
    // 0x81014e10: OPAQUE overlay of order 0x81, guest name -> "<drive>0:", both normalised.
    KernelObjects::AppMount mount{pid,id,name,node->drive,0,authid};
    const std::string dst=name+"/",src=node->drive+"0:/";
    if(auto error=fios_add_overlay(m,c,nid,pid,0,0x81,dst,src,mount.overlay)){app_mount_release(m,c,nid,mount);return error;}
    k.app_mounts.push_back(mount);
    return 0;
}
// AppMgr 3.74 0x810158e8 caches the current account as two decimal digits.
static const std::string& account_digits(KernelObjects& k){
    if(!k.appmgr_user_digits){
        auto value=k.registry.find("/CONFIG/NP2/current_account2");
        char digits[3]="00";if(value!=k.registry.end()&&value->second<=63)std::snprintf(digits,sizeof digits,"%02u",value->second);
        k.appmgr_user_digits=digits;
    }
    return *k.appmgr_user_digits;
}
// AppMgr 3.74 mount core 0x8101deb0 for a ur0 source, shared by AppDataMount and WorkDirMount, and mount engine 0x81019e94
// with a generated name.
static uint32_t app_directory_mount(Machine& m,Cpu& c,uint32_t nid,uint32_t id,const char* device,const std::vector<std::string>& directories,
                                    const char* prefix,uint32_t mode,std::array<uint8_t,16>& out){
    auto& k=*m.kernel_objects;const int pid=int(process_id(m,c));
    auto app=std::find_if(k.applications.begin(),k.applications.end(),[&](auto& a){return a&&a->pid==pid;});
    if(app==k.applications.end())return 0x80801002u; // 0x8101e250
    // The shell's declared slot keeps entry+0x6e8 bits 0x10/0x20 clear: no media-mount limit or busy check. The launch
    // sets them by the kind of program (0x8101ed6c), and only these ids read them (0x81014d14, 0x8101e38e).
    if((id==0x64||id==0x68||id==0x69||id==0x6d)&&(app!=k.applications.begin()||!k.shell_pid||*k.shell_pid!=pid))
        m.fault(c.r[15],id,"AppMgr mount flags of non-shell applications are not audited");
    // 0x81019698(source, 1): getstat, then mkdir each parent and the source with mode 6 under permission
    // 0x80 (the shell's level-0x40 table); EEXIST continues and any other error returns.
    if(!k.writable(device))m.fault(c.r[15],id,"AppMgr directory mounts need the writable volume of their source");
    if(!exfat_find(m,c,nid,*k.writable(device),directories)){
        std::string path=std::string(device)+":";
        for(const auto& directory:directories){
            path+=directory;
            if(auto error=vfs_mkdir(m,c,nid,path,6);error&&error!=0x80010011u)return error;
            path+='/';
        }
    }
    // 0x8101a834 ("td") and 0x8101a70e ("ad"): prefix + 12 hex digits of ksceSblRngPseudoRandomNumber + ':'.
    // A name the caller fixes ("music0:", 0x81019ed6) is used as it is.
    const std::string name=std::string(prefix).ends_with(':')?prefix:random_hex_name(prefix,':');
    const uint64_t authid=k.processes.at(pid).auth_id.value_or(0);
    if(!authid)m.fault(c.r[15],id,"AppMgr mount caller has no auth id");
    // A node of this process for the id returns its existing name with 0x80800003 after approving the caller again.
    for(const auto& mount:k.app_mounts)if(mount.pid==pid&&mount.id==id){
        std::memcpy(out.data(),mount.name.c_str(),std::min<size_t>(mount.name.size()+1,16));
        if(mount.drive.empty())return 0x80800003u;
        const auto error=pfs_approve(m,c,nid,mount.drive,authid);
        return int32_t(error)>=0||error==0x80010011u?0x80800003u:error;
    }
    std::string source=std::string(device)+":";
    for(const auto& directory:directories)source+="/"+directory;
    if(auto error=mount_redirect(m,c,nid,pid,id,source,name,authid,mode))return error;
    std::memcpy(out.data(),name.c_str(),name.size()+1);
    return 0;
}
// AppMgr 3.74 ksceAppMgrTrophyMount 0x8101ec8c -> 0x8101deb0, for the trophy service of the Shell.
static uint32_t app_trophy_mount(Machine& m,Cpu& c,uint32_t nid,uint32_t id,uint32_t application,bool output,std::array<uint8_t,16>& out){
    if(id!=0x12c&&id!=0x12e)return 0x80800001u;
    auto& k=*m.kernel_objects;const int pid=int(process_id(m,c));
    const uint64_t authid=k.processes.at(pid).auth_id.value_or(0);
    if(id==0x12e&&authid!=0x2800000000000001ull)return 0x80800009u; // 0x8101df6c
    if(!output)return 0x80800001u; // 0x8101df1c
    // 0x8101e2ce: the data directory of the current account; 0x8101a8b4 names it and 0x8101acde selects PFS mode 6.
    if(id==0x12e)return app_directory_mount(m,c,nid,id,"ur0",{"user",account_digits(k),"trophy","data","sce_trop"},"trophy_sys0:",6,out);
    auto find=[&](auto&& match){return std::find_if(k.applications.begin(),k.applications.end(),[&](auto& a){return a&&match(*a);});};
    const auto caller=find([&](auto& a){return a.pid==pid;});
    if(caller==k.applications.end())return 0x80801002u;
    if(caller!=k.applications.begin()||!k.shell_pid||*k.shell_pid!=pid)m.fault(c.r[15],id,"AppMgr mount flags of non-shell applications are not audited");
    const auto target=find([&](auto& a){return a.pid==int(application);}); // entry +0x578
    if(target==k.applications.end())return 0x80801002u; // 0x8101e4e0
    const auto& title=k.processes.at((*target)->pid).appmgr_title_id;
    if(!title||title->size()!=9||!authid)m.fault(c.r[15],id,"trophy mount of an application without a title ID is not audited");
    // 0x81018c4c shares the package mount "app0:" of that application with the caller as "tp<title>:". The patch nodes
    // (0x3e9) of the same title would follow; this runtime makes none.
    const auto package=std::find_if(k.app_mounts.begin(),k.app_mounts.end(),[&](const auto& a){return a.pid==(*target)->pid&&a.id==0x3e8&&a.name=="app0:";});
    if(package==k.app_mounts.end())return 0x80800002u;
    const std::string name="tp"+*title+":";
    if(std::any_of(k.app_mounts.begin(),k.app_mounts.end(),[&](const auto& a){return a.pid==pid&&a.name==name;}))m.fault(c.r[15],id,"a second trophy mount of the same application is not audited");
    // 0x81016b80: overlay, approval of the caller, then its slot in the shared node.
    const auto node=std::find_if(k.app_mount_globals.begin(),k.app_mount_globals.end(),[&](const auto& g){return g.drive==package->drive;});
    if(node==k.app_mount_globals.end()||node->users.size()>=16)m.fault(c.r[15],id,"trophy mount of a package without a free user slot is not audited");
    KernelObjects::AppMount mount{pid,0x3e8,name,node->drive,0,authid};
    if(auto error=fios_add_overlay(m,c,nid,pid,0,0x81,name+"/",node->drive+"0:/",mount.overlay))return error;
    if(auto error=pfs_approve(m,c,nid,node->drive,authid);error&&error!=0x80010011u)m.fault(c.r[15],error,"PFS approval failure of a trophy mount is not audited");
    node->users.push_back(authid);k.app_mounts.push_back(mount);
    std::memcpy(out.data(),name.c_str(),name.size()+1);
    return 0;
}
// AppMgr 3.74 0x8101de20 -> 0x8101d044: the data directory of one trophy set ("NPWR05905_00") and its backup, named at
// 0x8101a8dc and 0x8101a8c8.
static uint32_t app_trophy_mount_by_id(Machine& m,Cpu& c,uint32_t nid,uint32_t id,const std::string* set,bool output,std::array<uint8_t,16>& out){
    if(id!=0x12f&&id!=0x130)return 0x80800001u;
    auto& k=*m.kernel_objects;
    if(k.processes.at(int(process_id(m,c))).auth_id.value_or(0)!=0x2800000000000001ull)return 0x80800009u; // 0x81015e76
    if(!output||!set||set->size()!=12||(*set)[9]!='_')return 0x80800001u; // 0x8101d1c2..0x8101d25e
    for(size_t i=0;i<12;i++)if(const char ch=(*set)[i];i!=9&&(i<4?ch<'A'||ch>'Z':ch<'0'||ch>'9'))return 0x80800001u;
    return id==0x12f?app_directory_mount(m,c,nid,id,"ur0",{"user",account_digits(k),"trophy","data",*set},"trophy_dat0:",6,out)
                    :app_directory_mount(m,c,nid,id,"ur0",{"user",account_digits(k),"trophy","data",*set+"_BK"},"trophy_dbk0:",6,out);
}
// ACMgr 3.74 ksceSblACMgrIsAllowMsMount 0x81001001: a fixed list of program auth ids.
static bool allow_ms_mount(Machine& m,Cpu& c){
    const auto& process=m.kernel_objects->processes.at(int(process_id(m,c)));
    if(!process.auth_id)m.fault(c.r[15],0,"memory-card permission of a process without an auth id is not established");
    for(uint64_t program:{0x00ull,0x01ull,0x10ull,0x13ull,0x22ull,0x2dull,0x2eull,0x39ull})if(*process.auth_id==(0x2800000000000000ull|program))return true;
    return false;
}
// AppMgr 3.74 path normaliser 0x81015a44 (0x124-byte output): "host0:" is copied as is; otherwise repeated '/' collapse,
// a trailing '/' is dropped, ':' gains a following '/', and ".." or an output of 0x124 bytes is 0x80800001.
static std::optional<std::string> appmgr_normalise(const std::string& path){
    if(path.size()>=0x124)return std::nullopt;
    if(path.starts_with("host0:"))return path;
    std::string out;
    for(size_t i=0;i<path.size();){
        const char ch=path[i++];
        if(ch=='/'){
            out+='/';
            while(i<path.size()&&path[i]=='/')i++;
            if(i==path.size()){if(out.size()>=0x124)return std::nullopt;out.pop_back();break;}
        }else if(ch==':'){
            out+=':';
            if(i==path.size()||path[i]!='/'){
                if(out.size()>=0x124)return std::nullopt;
                out+='/';
            }
        }else if(ch=='.'){
            out+='.';
            if(i<path.size()&&path[i]=='.')return std::nullopt;
        }else out+=ch;
        if(out.size()>=0x124)return std::nullopt;
    }
    return out;
}
// D43: getstat of a pd0 path by the kernel, or by a program outside data/. Installed data assets are known; an entry outside data/ that exists in the
// installation is ciphertext and stops until a bound decrypted tree is implemented. Anything else is absent (exFAT).
static uint32_t pd0_getstat(Machine& m,Cpu& c,uint32_t nid,const std::string& path){
    auto& k=*m.kernel_objects;
    if(k.pd0_data.empty())return absent_partition_error(m,c,nid,"pidata");
    const auto key=asset_key(path.substr(4));
    if(key.starts_with("data/")){
        if(k.pd0_data.contains(key.substr(5)))m.fault(c.r[15],nid,"kernel read of a pd0 data asset is not audited");
        return 0x80010002u;
    }
    if(key.empty()||key=="data")m.fault(c.r[15],nid,"pd0 directory stat is not audited");
    // Directories are listed with a trailing '/'. A file used as a directory is not audited.
    for(size_t end=key.find('/');end!=std::string::npos;end=key.find('/',end+1))
        if(k.pd0_entries.contains(key.substr(0,end)))m.fault(c.r[15],nid,("pd0 path through a file is not audited: "+path).c_str());
    if(k.pd0_entries.contains(key)||k.pd0_entries.contains(key+"/"))
        m.fault(c.r[15],nid,("pd0 entry outside data/ needs a bound decrypted tree (D43): "+path).c_str());
    return 0x80010002u;
}
// The value of a PARAM.SFO key whose value area has exactly the given size, as AppMgr 3.74 0x8101505c accepts them.
static std::optional<std::string_view> sfo_value(std::string_view data,std::string_view name,uint32_t length){
    auto word=[&](size_t at){uint32_t v=0;if(at+4<=data.size())std::memcpy(&v,data.data()+at,4);return v;};
    const uint32_t keys=word(8),values=word(12),count=std::min(word(16),256u);
    for(uint32_t i=0;i<count;i++){
        const size_t row=20+size_t(i)*16,key=size_t(keys)+(word(row)&0xffffu),value=size_t(values)+word(row+12);
        if(key<data.size()&&data.substr(key).starts_with(name)&&key+name.size()<data.size()&&!data[key+name.size()]&&
           word(row+4)<=length&&word(row+8)==length&&value+length<=data.size())return data.substr(value,length);
    }
    return {};
}
static std::string sfo_text(std::string_view data,std::string_view name,uint32_t length){
    const auto text=sfo_value(data,name,length);
    return text?std::string(text->substr(0,std::min<std::size_t>(length-1,text->find('\0')))):std::string();
}
// CATEGORY and TITLE_ID of an installed application's param.sfo, as AppMgr 3.74 0x8101505c requires them: a 4-byte
// category "gd" and a 12-byte title. Other categories take branches that are not audited.
static std::string installed_title(Machine& m,Cpu& c,uint32_t nid,const WritableMount& mount,const WritableMount::Entry& file){
    std::string data(size_t(std::min<uint64_t>(file.size,0x10000)),'\0');
    mount.read(file,0,data.data(),data.size());
    const auto title=sfo_text(data,"TITLE_ID",12);
    if(!data.starts_with(std::string_view("\0PSF",4))||sfo_text(data,"CATEGORY",4)!="gd"||title.size()!=9)m.fault(c.r[15],nid,("installed application metadata is not audited: "+file.path).c_str());
    return title;
}
// D44, D46: the license file the import put in ux0:license/app/<title> (AppMgr 3.74 0x8101984c asks NpDrm for its name).
// Its presence is all this runtime checks: not its signature, its key, nor that an account is entitled to it.
static const WritableMount::Entry* license_file(const WritableMount& mount,const std::string& title){
    const auto prefix=mount.key({"license","app",title})+"/";
    const auto file=mount.entries.lower_bound(prefix);
    return file!=mount.entries.end()&&file->first.starts_with(prefix)?&file->second:nullptr;
}
// What AppMgr 3.74 0x81016460 keeps of that license: the flags word and SKU flag of ksceNpDrmGetRifInfo 0x81009570. The
// debug SKU of NpDrm's own state (0x81013dcc) stays clear on this retail console.
static std::pair<uint32_t,uint32_t> license_terms(Machine& m,Cpu& c,uint32_t nid,const std::string& title){
    const auto& mount=*m.kernel_objects->ux0;
    const auto* file=license_file(mount,title);
    std::array<uint8_t,0x200> rif{};
    if(!file||mount.read(*file,0,rif.data(),rif.size())!=rif.size())m.fault(c.r[15],nid,("the license is not readable: "+title).c_str());
    const auto word=[&](size_t at){return uint32_t(rif[at]<<24|rif[at+1]<<16|rif[at+2]<<8|rif[at+3]);};
    const uint32_t kind=word(4)>>16,flags=word(4)&0xffff,sku=kind?word(0xfc):0; // big-endian halfwords +4 and +6
    return {uint32_t((flags&0x2000)||sku==1)|(word(0x9c)&1)<<1|uint32_t(flags>>8&1)<<16|uint32_t(flags>>10&1)<<17,sku};
}
// The save data services of a game work on its own savedata0:, which AppMgr mounts when it has a memory card.
static void savedata_mounted(Machine& m,Cpu& c,uint32_t nid){
    const auto& k=*m.kernel_objects;const int pid=int(process_id(m,c));
    if(std::none_of(k.app_mounts.begin(),k.app_mounts.end(),[&](const auto& entry){return entry.pid==pid&&entry.name=="savedata0:";}))
        m.fault(c.r[15],nid,"savedata0: is not mounted: the console has no memory card (D45)");
}
// Slot n of savedata0:sce_sys/sdslot.dat is the 0x400-byte block after the header, whose byte 0x200+n says that it exists.
// AppMgr 3.74 0x8102b7e0 (Create), 0x8102b984 (Delete), 0x8102baec (SetParam), 0x8102bcb8 (SetStatus) and the reads of
// 0x81027100 and 0x81027480. `data` is the 0x400-byte parameter, whose first word is the status; a `status` replaces that word.
static uint32_t savedata_slot(Machine& m,Cpu& c,uint32_t nid,std::string_view operation,uint32_t slot,uint8_t* data,std::optional<uint32_t> status={}){
    auto& k=*m.kernel_objects;
    const bool create=operation=="Create",remove=operation=="Delete";
    const FileAccessScope access(k,0x80);
    VfsPath target;parse_vfs_path(resolve_user_path(m,c,nid,"savedata0:sce_sys/sdslot.dat"),target);
    // 0x8102aca4: the header, and whether the slot has to exist (all but Create) or to be free.
    const auto* file=k.ux0->find(target.components);
    const uint64_t block=(uint64_t(slot)+1)*0x400;
    std::array<uint8_t,0x400> header{};uint32_t count=0;
    if(!file||file->directory)return 0x80801087u;
    if(k.ux0->read(*file,0,header.data(),header.size())!=header.size())return 0x80801088u;
    if(std::memcmp(header.data(),"SDSL",4))return 0x80801086u;
    std::memcpy(&count,header.data()+8,4);
    if(count<=slot)return 0x80801084u;
    if(slot>=0x200)m.fault(c.r[15],slot,"save data slots past the header flags are not audited");
    if(header[0x200+slot]!=(create?0:1))return create?0x8080108au:0x8080108bu;
    if(operation.starts_with("Get")){
        const uint32_t length=operation=="GetParam"?0x400:4;
        if(k.ux0->read(*file,block,data,length)!=length)return 0x80801088u;
        // The debug setting /CONFIG/GAME fake_sdslot_broken (0x810258b0) would report one slot as broken.
        const auto broken=k.registry.find("/CONFIG/GAME/fake_sdslot_broken");
        if(broken!=k.registry.end()&&broken->second)m.fault(c.r[15],nid,"the broken save data slot debug setting is not implemented");
        return 0;
    }
    std::array<uint8_t,0x400> bytes{};const uint32_t length=operation=="SetStatus"?4:0x400;
    if(!remove)std::memcpy(bytes.data(),data,length);
    if(status)std::memcpy(bytes.data(),&*status,4);
    if(create||operation=="SetParam"){
        // 0x8102b048: title, subtitle, details, icon path and a clear reserved area.
        const auto ends=[&](uint32_t at,uint32_t limit){return std::find(bytes.begin()+at,bytes.begin()+at+limit,0)!=bytes.begin()+at+limit;};
        bool valid=ends(4,0x40)&&ends(0x44,0x80)&&ends(0xc4,0x200)&&ends(0x2c4,0x40)&&
            std::all_of(bytes.begin()+0x31c,bytes.end(),[](uint8_t byte){return !byte;});
        for(uint32_t at=0x2c4;valid&&bytes[at];at++)
            valid=(std::isalnum(bytes[at])||std::strchr("-_./:",bytes[at]))&&!(bytes[at]=='.'&&bytes[at+1]=='.');
        if(!valid)return 0x80800001u;
    }
    const auto tick=exfat_generated_tick;
    if(k.ux0->write(*file,block,bytes.data(),length,&tick))return 0x80801089u;
    if(create||remove){const uint8_t used=create;if(k.ux0->write(*file,0x200+slot,&used,1,&tick))return 0x80801089u;}
    // The save directory takes the current time (ksceIoChstat 0x20).
    target.components.resize(target.components.size()-2);
    k.ux0->set_modified(*k.ux0->find(target.components),tick);
    return 0;
}
// What a save takes of its quota: its clusters with a reserve for PfsMgr's own files, which the card does not hold (D45).
static uint64_t savedata_used(const WritableMount& card,const std::vector<std::string>& save){
    const uint64_t cluster=card.volume.cluster_bytes();const auto prefix=card.key(save)+"/";
    uint64_t used=0x100000;
    for(const auto& [key,entry]:card.entries)
        if(key.starts_with(prefix))used+=((entry.directory?1:entry.size)+cluster-1)/cluster*cluster+5*cluster;
    return used;
}
// The save data information of a save that this runtime created for the game installed at `application`, from info+4 on
// (AppMgr 3.74 0x81020f16..0x8102120c). Its param.sfo is not on the card (D45), so the words that 0x81017008 takes from
// it come from what every start writes there (0x81017c74): the console's account and the game's SAVEDATA_MAX_SIZE.
static uint32_t savedata_information(Machine& m,Cpu& c,uint32_t nid,const std::string& application,const std::string& source,
                                     const std::vector<std::string>& save,std::array<uint32_t,6>& info){
    auto& k=*m.kernel_objects;const auto& card=*k.ux0;
    bool mounted=false;
    for(const auto& mount:k.app_mount_globals)if(mount.source==source){if(mount.id==0x385)return 0x80800017u;mounted=true;}
    info[0]=mounted;
    auto metadata=save;metadata.push_back("sce_sys");
    if(!card.find(metadata))return 0x80010002u; // an interrupted creation
    VfsPath file;
    if(parse_vfs_path(application+"/sce_sys/param.sfo",file))m.fault(c.r[15],nid,("save data of this application path is not audited: "+application).c_str());
    const auto* entry=exfat_find(m,c,nid,card,file.components);
    if(!entry)m.fault(c.r[15],nid,("save data information without the installed application is not audited: "+application).c_str());
    std::string sfo(size_t(std::min<uint64_t>(entry->size,0x10000)),'\0');card.read(*entry,0,sfo.data(),sfo.size());
    if(sfo.find(std::string("SAVEDATA_VER")+'\0')!=std::string::npos)m.fault(c.r[15],nid,"the save data version of a game is not audited");
    const auto account=k.registry_strings.find("/CONFIG/NP/account_id");
    const bool signed_in=account!=k.registry_strings.end()&&std::any_of(account->second.begin(),account->second.end(),[](char byte){return byte!=0;});
    info[1]=0;                 // +8: the drive or a file of it is broken
    info[2]=0;                 // +0xc: SAVEDATA_VER
    info[3]=signed_in?0:2;     // +0x10: 1 another owner, 2 a save without an account
    if(const auto quota=sfo_value(sfo,"SAVEDATA_MAX_SIZE",4))std::memcpy(&info[4],quota->data(),4); // +0x14, KiB
    info[5]=uint32_t(savedata_used(card,save)>>10); // +0x18, KiB
    return 0;
}
// AppMgr 3.74 0x81028b30, _sceAppMgrSaveDataDataSave: up to five files or directories below savedata0: and their slot.
// `param` is the 0x4c-byte parameter {size, slot or -1, slot parameter, ..., items +0x2c, count +0x30, mount +0x34, flags
// +0x44, missing KiB +0x48}; an item is {path, data, size, 0, offset +0x10, mode +0x18, ...} with mode 0 for a file, 1 for a
// file that ends after the data and 2 for a directory.
static uint32_t savedata_save(Machine& m,Cpu& c,uint32_t nid,std::array<uint8_t,0x4c>& param){
    auto& k=*m.kernel_objects;auto& card=*k.ux0;
    const auto word=[&](uint32_t at){uint32_t value;std::memcpy(&value,param.data()+at,4);return value;};
    const uint32_t slot=word(4),slot_param=word(8),missing_zero=0;
    std::memcpy(param.data()+0x48,&missing_zero,4);
    struct Item {VfsPath path;std::string name;uint32_t data,size,mode;uint64_t offset;std::optional<uint64_t> old;};
    std::vector<Item> items;
    const FileAccessScope access(k,0x80);
    std::size_t base=0;
    for(uint32_t i=0;i<std::min(word(0x30),5u);i++){
        const uint32_t at=word(0x2c)+i*0x40;m.ptr(at,0x40);
        std::string name;
        if(!m.read(at,4))m.fault(c.r[15],nid,"the copy-in error of a null save data path is not audited");
        for(unsigned j=0;j<199;j++){const auto byte=m.read(m.read(at,4)+j,1);if(!byte)break;name+=char(byte);}
        // 0x8102ae40
        bool valid=!m.read(at+0xc,4)&&m.read(at+0x18,4)<=2;
        for(unsigned j=0x1c;j<0x40;j++)valid=valid&&!m.read(at+j,1);
        for(std::size_t j=0;j<name.size();j++)
            valid=valid&&(std::isalnum(uint8_t(name[j]))||std::strchr("-_./\\",name[j]))&&!(name[j]=='.'&&j+1<name.size()&&name[j+1]=='.');
        const auto first=std::min(name.find_first_not_of("/\\"),name.size());
        if(name.size()>first+3&&fold_ascii(name.substr(first,4))=="SCE_")valid=false;
        if(!valid)return 0x80800001u; // shortcut: found before anything is written, not at its turn as in 0x81028fe6
        if(first||name.empty()||name.back()=='/'||name.find('\\')!=std::string::npos||name.find("//")!=std::string::npos||name.find("./")!=std::string::npos)
            m.fault(c.r[15],nid,("this form of a save data path is not audited: "+name).c_str());
        Item item{{},name,m.read(at+4,4),m.read(at+8,4),m.read(at+0x18,4),m.read(at+0x10,4)|uint64_t(m.read(at+0x14,4))<<32,{}};
        if(item.offset>>32)m.fault(c.r[15],nid,"save data offsets past 4 GiB are not audited");
        k.file_access.drive_depth=0;
        parse_vfs_path(resolve_user_path(m,c,nid,"savedata0:"+name),item.path);
        base=k.file_access.drive_depth;
        items.push_back(std::move(item));
    }
    // 0x8102b388: the growth of every item in clusters, with a reserve for PfsMgr's own files.
    const uint64_t cluster=card.volume.cluster_bytes();
    const auto clusters=[&](uint64_t bytes){return (bytes+cluster-1)/cluster*cluster;};
    uint64_t growth=0;std::set<std::string> counted;
    for(const auto& item:items){
        const auto* entry=card.find(item.path.components);
        const uint64_t end=item.offset+item.size;
        if(entry){if(item.mode<2&&entry->size<end)growth+=clusters(end-entry->size)+cluster;continue;}
        for(std::size_t depth=base+1;depth<item.path.components.size();depth++){
            const std::vector<std::string> parent(item.path.components.begin(),item.path.components.begin()+depth);
            if(!card.find(parent)&&counted.insert(card.key(parent)).second)growth+=3*cluster;
        }
        growth+=item.mode<2?clusters(end)+5*cluster:3*cluster;
    }
    // The quota is SAVEDATA_MAX_SIZE. What the drive's metadata takes from it (0x810008b0) is not materialised (D45), so a save
    // that comes near the limit stops.
    const auto& info=k.processes.at(int(process_id(m,c))).application_info;
    if(!info)m.fault(c.r[15],nid,"save data of a process without application information is not audited");
    const auto quota=sfo_value({reinterpret_cast<const char*>(info->sfo.data()),info->sfo.size()},"SAVEDATA_MAX_SIZE",4);
    uint32_t limit=0;if(quota)std::memcpy(&limit,quota->data(),4);
    if(!limit)m.fault(c.r[15],nid,"save data of an application without a quota is not audited");
    VfsPath root;parse_vfs_path([&]{k.file_access.drive_depth=0;return resolve_user_path(m,c,nid,"savedata0:sce_sys");}(),root);
    root.components.pop_back();
    if(savedata_used(card,root.components)+growth>uint64_t(limit)*1024)m.fault(c.r[15],nid,"a save close to its quota is not audited");
    // The card holds back 32 MiB (devctl 0x3001); below 2 MiB of the rest nothing grows (0x81028c68, 0x81029c46).
    const uint64_t available=cluster*card.free_clusters(),free=available-std::min<uint64_t>(available,0x2000000);
    if(growth&&free<=0x200000){
        const auto missing=uint32_t((0x200000-free)>>10);
        if(missing){std::memcpy(param.data()+0x48,&missing,4);return 0x8080108du;}
    }
    // The slot reads as broken (status 1) until every file is written.
    bool created=false;std::array<uint8_t,0x400> text{};
    if(slot_param)std::memcpy(text.data(),m.ptr(slot_param,0x400),0x400);
    if(slot!=0xffffffffu){
        uint32_t broken=1;
        auto error=savedata_slot(m,c,nid,"SetStatus",slot,reinterpret_cast<uint8_t*>(&broken));
        if(error==0x8080108bu){
            if(!slot_param)return 0x8080108eu;
            error=savedata_slot(m,c,nid,"Create",slot,text.data(),1);created=true;
        }
        if(error)return error;
    }
    const auto tick=exfat_generated_tick;
    const auto place=[&](const VfsPath& path,std::size_t depth){
        std::string text=path.device+":";
        for(std::size_t i=0;i<depth;i++)text+="/"+path.components[i];
        return text;
    };
    for(auto& item:items){
        const auto directories=item.path.components.size()-(item.mode<2?1:0);
        k.file_access.drive_depth=base;
        for(std::size_t depth=base+1;depth<=directories;depth++){
            const auto error=vfs_mkdir(m,c,nid,place(item.path,depth),0x186);
            if(error&&error!=0x80010011u)m.fault(c.r[15],error,"a failed save data directory is not audited");
        }
        if(item.mode==2)continue;
        if(const auto* entry=card.find(item.path.components))item.old=entry->size;
        const auto fd=vfs_open(m,c,nid,place(item.path,item.path.components.size()),0x202,0x186);
        if(int32_t(fd)<0)return fd;
        k.writable_handles.erase(int(fd));
        const auto* entry=card.find(item.path.components);
        uint32_t error=0;
        if(item.data&&item.size)error=card.write(*entry,item.offset,m.ptr(item.data,item.size),item.size,&tick);
        else if(!item.old)error=card.resize(*entry,item.offset,&tick);
        if(!error&&item.mode==1&&(entry=card.find(item.path.components))->size!=item.offset+item.size)
            error=card.resize(*entry,item.offset+item.size,&tick);
        if(error)m.fault(c.r[15],error,"undoing a save on a full card (0x8102bd84) is not audited");
    }
    if(!items.empty())card.set_modified(*card.find(root.components),tick);
    if(slot==0xffffffffu)return 0;
    uint32_t good=0;
    return created||!slot_param?savedata_slot(m,c,nid,"SetStatus",slot,reinterpret_cast<uint8_t*>(&good))
                               :savedata_slot(m,c,nid,"SetParam",slot,text.data());
}
// The package mount 0x3e8 of an installed "gd" application (AppMgr 3.74 0x8101b6a6..0x8101b762, 0x8101f39c). Its sce_pfs or
// clearsign selects PFS mode 2 (0x81019d90). The import already decrypted and checked the files (D44).
static uint32_t mount_installed(Machine& m,Cpu& c,uint32_t nid,int pid,const std::string& source,const std::string& name,uint64_t authid,std::string* title){
    auto& mount=*m.kernel_objects->ux0;
    VfsPath folder;parse_vfs_path(source,folder);
    auto child=[&](std::initializer_list<const char*> names){auto parts=folder.components;parts.insert(parts.end(),names.begin(),names.end());return mount.find(parts);};
    const auto* param=child({"sce_sys","param.sfo"});
    const auto* sign=child({"sce_sys","clearsign"});
    if(folder.components.size()!=2||fold_ascii(folder.components[0])!="APP"||!param||param->directory||!sign)
        m.fault(c.r[15],nid,("this application is not an imported package (D44): "+source).c_str());
    const auto id=installed_title(m,c,nid,mount,*param);
    if(title)*title=id;
    if(!license_file(mount,id))m.fault(c.r[15],nid,("the application has no license on the card: "+id).c_str());
    return mount_redirect(m,c,nid,pid,0x3e8,"ux0:/app/"+folder.components[1],name,authid,2);
}
// AppMgr 3.74 GameDataMount core 0x8101b4c0: a missing PARAM.SFO, or an application imported to the memory card without
// a patch. The mount is named "gp" + 11 hex digits + "d:" (0x8101b708).
static uint32_t game_data_mount(Machine& m,Cpu& c,uint32_t nid,const std::optional<std::string>& path,bool explicit_patch,bool explicit_license,bool output,
                                std::array<uint8_t,16>& out){
    auto& k=*m.kernel_objects;const int pid=int(process_id(m,c));
    if(!path||!output)return 0x80800001u;
    auto app=std::find_if(k.applications.begin(),k.applications.end(),[&](auto& a){return a&&a->pid==pid;});
    if(app==k.applications.end())return 0x80801002u; // 0x81002de8
    // 0x8101b56c: a normaliser failure is returned. 0x8101b588 looks for a node of id 0x384 with the same normalised
    // source (0x80800017); this runtime never creates one.
    if(!appmgr_normalise(*path))return 0x80800001u;
    if(std::any_of(k.app_mount_globals.begin(),k.app_mount_globals.end(),[](const auto& g){return g.id==0x384;}))
        m.fault(c.r[15],nid,"GameDataMount comparison with an id 0x384 mount is not audited");
    // 0x8101b67a: "%s/%s" with "sce_sys/param.sfo" in 0x124 bytes, then 0x8101505c(pid, path, 1): the kernel getstat at
    // 0x8102f998 runs on the raw path, without overlay resolution. 0x8101b86e turns 0x80010002 into 0x8080000d.
    const auto param=(*path+"/sce_sys/param.sfo").substr(0,0x123);
    if(param.starts_with("ux0:")){
        if(auto error=unmounted_media(m,c,nid,"ux0"))return *error==0x80010002u?0x8080000du:*error;
        VfsPath source,file;
        if(!k.ux0||parse_vfs_path(*path,source)||parse_vfs_path(param,file))m.fault(c.r[15],nid,("GameDataMount source is not audited: "+*path).c_str());
        if(!exfat_find(m,c,nid,*k.ux0,file.components))return 0x8080000du;
        const auto authid=k.processes.at(pid).auth_id;
        if(explicit_patch||explicit_license||!authid)m.fault(c.r[15],nid,"GameDataMount with an explicit patch or license path is not audited");
        auto name=random_hex_name("gp",':');name[13]='d';
        std::string title;
        if(auto error=mount_installed(m,c,nid,pid,*path,name,*authid,&title))return error;
        // 0x8101b8d8: "ux0:patch/<title>" is mounted over it when it exists.
        if(exfat_find(m,c,nid,*k.ux0,{"patch",title}))m.fault(c.r[15],nid,"the patch overlay of app0: is not implemented (D44)");
        std::memcpy(out.data(),name.c_str(),name.size()+1);
        return 0;
    }
    if(!param.starts_with("pd0:"))m.fault(c.r[15],nid,("GameDataMount source device is not audited: "+*path).c_str());
    const auto error=pd0_getstat(m,c,nid,param);
    if(!error)m.fault(c.r[15],nid,"GameDataMount of an installed title is not implemented");
    return error==0x80010002u?0x8080000du:error;
}
// The start that Path4 (0x8100cf4e..0x8100cfce, 0x8100d04c..0x8100d072) and the second stage of a reserved entry
// (0x8100d134..0x8100d248) share: `type` is the process type and zero selects the game class. Of the options, +0x28 receives the new
// status and +0x30/+0x34 are kept in the entry. +0x68 is a game's memory expansion in MiB (77 for PCSG00568): 0x8100cfb4 hands it on,
// 0x8100c192 keeps it in the entry (+0x550), and 0x8100c34a first closes the other applications for it, of which there are none here.
// Main memory has no smaller limit than the 256 MiB of its partition in this runtime, so only the entry changes. The scheduler completes the creation outside this native batch.
static void request_path_launch(Machine& m,Cpu& c,uint32_t nid,std::string path,std::string name,uint32_t type,uint32_t flags,uint32_t params,
                                std::optional<size_t> reserved=std::nullopt){
    auto& k=*m.kernel_objects;
    bool audited=!path.empty()&&!flags&&(!type||type==0x2000000u)&&!has_other_applications(k);
    // A reserved entry may take its name from option +8, which bit 20 of +4 announces.
    const bool renamed=reserved&&params&&m.read(params+4,4)==0x100000u;
    if(params)for(uint32_t offset=renamed?0x28u:4u;offset<0x80;offset+=4)
        if(offset!=0x28&&offset!=0x30&&offset!=0x34&&!(offset==0x68&&!type&&!reserved)&&m.read(params+offset,4))audited=false;
    if(!audited)m.fault(c.r[15],nid,"AppMgr launch variant not yet audited");
    if(prepared_image(k,path)==k.prepared_images.end())
        m.fault(c.r[15],nid,("AppMgr requires the prepared image of "+path+" ("+name+")").c_str());
    if(k.path_launch||!m.threads.contains(m.current)||m.threads.at(m.current).state!=Thread::ready)
        m.fault(c.r[15],nid,"AppMgr launch requires a single ready caller");
    k.path_launch=KernelObjects::PathLaunch{m.current,c.r[15],nid,std::move(path),std::move(name)};
    auto& launch=*k.path_launch;launch.application_class=!type;launch.reserved=reserved;
    if(params){
        launch.status=m.read(params+0x28,4);launch.option_30=m.read(params+0x30,4);launch.option_34=m.read(params+0x34,4);
        launch.expansion=reserved?0:m.read(params+0x68,4);
        if(launch.status)m.ptr(launch.status,0x80,true);
    }
    m.threads.at(m.current).state=Thread::waiting;m.service_redirected=true;
}
// AppMgr 3.74 ksceAppMgrUmount 0x81019294 -> 0x810191c4: release, then the overlay, then the process node.
static uint32_t app_umount(Machine& m,Cpu& c,uint32_t nid,const std::array<char,17>& name){
    auto& k=*m.kernel_objects;const int pid=int(process_id(m,c));
    auto app=std::find_if(k.applications.begin(),k.applications.end(),[&](auto& a){return a&&a->pid==pid;});
    if(app==k.applications.end())return 0x80801002u;
    // 0x81018c02: only a game program (SELF capability bit 3) is refused while its mount is busy.
    if(program_capabilities(m,c,nid)&0x10)m.fault(c.r[15],nid,"Umount busy checks of game programs are not audited");
    auto mount=std::find_if(k.app_mounts.begin(),k.app_mounts.end(),[&](const auto& a){return a.pid==pid&&!std::strncmp(a.name.c_str(),name.data(),16);});
    if(mount==k.app_mounts.end())return 0x80800002u;
    if(auto error=app_mount_release(m,c,nid,*mount))return error;
    fios_remove_overlay(m,pid,mount->overlay);
    k.app_mounts.erase(mount);return 0;
}
// AppMgr 3.74 process teardown 0x81018470: every mount of the pid is released and its overlay removed, results ignored.
static void close_writable(Machine& m,Cpu& c,uint32_t nid,int fd){
    auto& k=*m.kernel_objects;auto& handles=k.writable_handles;auto& handle=handles.at(fd);auto& mount=*k.writable(handle.device);
    // vfsClose 0x8100643d: no pending operation exists here; the exFAT close writes nothing new. Flock cleanup
    // (0x810064c0/0x810065d4): the file's last close drops its lock record; an earlier close of a registered
    // descriptor whose last lock call succeeded releases the owner's lock.
    auto& locks=k.file_locks;
    if(const auto lock=locks.find(handle.identity());lock!=locks.end()){
        const bool last=std::count_if(handles.begin(),handles.end(),[&](const auto& other){return other.second.identity()==handle.identity();})==1;
        if(last)locks.erase(lock);
        else if(handle.registered){
            // 0x8100ac88 leaves file[0x26] unset. An unlock without a lock changes nothing either way.
            auto& level=lock->second.owners.at(handle.owner);
            if(level&&!handle.locked)m.fault(c.r[15],nid,"closing a descriptor whose first flock failed depends on the unaudited initial file[0x26]");
            if(handle.locked.value_or(false))level=0;
            // 0x81003ab8: an unlocked owner's slot is freed with its last registered descriptor.
            if(!level&&std::count_if(handles.begin(),handles.end(),[&](const auto& other){return other.second.registered&&other.second.owner==handle.owner&&other.second.identity()==handle.identity();})==1)
                lock->second.owners.erase(handle.owner);
        }
    }
    // 0x8100654c..0x8100655a, 0x8100661e: a removed-while-open vnode (state 0x500) loses its SCEDEL~ entry on the
    // last close (ksceVopRemove with the 0x400 state allowed).
    const auto identity=handle.identity(),key=handle.key;
    const bool last=std::count_if(handles.begin(),handles.end(),[&](const auto& other){return other.second.identity()==identity;})==1;
    handles.erase(fd);
    if(last&&k.deferred_removals.erase(identity))mount.remove_file(mount.entries.at(key));
}
// IoFileMgr 3.74 registers its process exit and kill handlers (0x810002c4, 0x81000354) before AppMgr's, and SysMem
// 0x8101f5e4 runs them in that order: every descriptor the pid left open is closed (0x8100b080) before the unmounts.
static void close_process_files(Machine& m,Cpu& c,int pid){
    auto& k=*m.kernel_objects;
    const auto owned=[&](const auto& item){return int(item.second.owner)==pid;};
    for(auto it=k.writable_handles.begin();it!=k.writable_handles.end();){const auto item=it++;if(owned(*item))close_writable(m,c,0,item->first);}
    std::erase_if(k.asset_handles,owned);std::erase_if(k.directory_handles,owned);
    std::erase_if(k.raw_partitions,[&](const auto& raw){return int(raw.second)==pid;});
}
void app_mount_teardown(Machine& m,Cpu& c,uint32_t nid,int pid){
    auto& mounts=m.kernel_objects->app_mounts;
    for(auto mount=mounts.begin();mount!=mounts.end();){
        if(mount->pid!=pid){++mount;continue;}
        app_mount_release(m,c,nid,*mount);fios_remove_overlay(m,pid,mount->overlay);mount=mounts.erase(mount);
    }
}
// D40: SblPostSsMgr 3.74 start reads the update token once. It installs its UT hooks (0x8100b69c..0x8100b6b4) and
// then opens tm0:utoken/utoken.dat (0x8100b5d8). Any open error becomes 0x80010002, and the caller (0x8100b6da ->
// 0x8100b70c) frees the buffer and returns 0, so every UT flag keeps its zero initial value. Only the token parser
// (0x8100b13c, called solely at 0x8100b706) writes them: the NP-test hook (0x8100b01c) returns byte 0x81013a62
// (set at 0x8100b2fe, 0x8100b312) and ksceSblUtMgrHasStoreFlag (0x8100b89c) byte 0x81013951 (0x8100b23c). tm0 is FAT16 on
// SdStor vtrm: a console whose map declares vtrm absent has no tm0 (open 0x80010013), and a mounted tm0 without the
// file gives 0x80010002. A token that exists would need utoken_sm verification, which is not implemented.
static bool update_token_flag(Machine& m,Cpu& c,uint32_t nid){
    auto& k=*m.kernel_objects;
    const bool unmounted=k.emmc_absent&&k.emmc_absent->contains("vtrm");
    const bool absent=k.tm0_absent&&(k.tm0_absent->contains("utoken")||k.tm0_absent->contains("utoken/utoken.dat"));
    if(!unmounted&&!absent)m.fault(c.r[15],nid,"console tm0 update token (tm0:utoken/utoken.dat) is not declared (D40); reading or verifying one is not implemented");
    // Either open error (0x80010013 or 0x80010002) leaves flag byte 0x81013a62 at zero.
    return false;
}
bool Machine::service_page(uint32_t address){
    if(service_pages_keys!=imports.size()+bindings.size()){
        for(auto* pages:{&service_pages,&stepped_pages})pages->assign((1u<<20)/64,0);
        for(auto* blocks:{&service_blocks,&stepped_blocks})blocks->assign((1u<<22)/64,0);
        const auto mark=[&](uint32_t address){
            const auto set=[&](auto& pages,auto& blocks){pages[address>>18]|=uint64_t(1)<<((address>>12)&63);blocks[address>>16]|=uint64_t(1)<<((address>>10)&63);};
            set(service_pages,service_blocks);
            if(const auto import=imports.find(address);import==imports.end()||!import->second.translated)set(stepped_pages,stepped_blocks);
        };
        for(const auto& entry:imports)mark(entry.first);
        for(const auto& entry:bindings)mark(entry.first);
        service_pages_keys=imports.size()+bindings.size();service_sites.assign(4096,{});
    }
    return service_pages[(address>>12)>>6]>>((address>>12)&63)&1;
}
bool Machine::service_block(uint32_t address){return service_page(address)&&service_blocks[address>>16]>>((address>>10)&63)&1;}
bool Machine::stepped_block(uint32_t address){return service_page(address)&&stepped_blocks[address>>16]>>((address>>10)&63)&1;}
void Machine::lend_stubs(bool lend){if(lend)service_page(0);service_bits=lend?service_pages.data():nullptr;stepped_bits=lend?stepped_pages.data():nullptr;}
bool Machine::service(Cpu& c){
    const uint32_t address=c.r[15]&~1u;
    if(!service_block(address))return false;
    kernel_objects->file_access={};
    return service_call(c);
}
uint64_t NativeMachine::enter_services(Cpu& cpu,uint32_t first,uint32_t last,uint64_t end){
    auto& machine=*static_cast<Machine*>(this);
    if(machine.service(cpu))return 0;
    // Code that only shares the 4 KiB page with an unknown stub runs on; the 1 KiB of a block tells them apart.
    return machine.stepped_block(first)||machine.stepped_block(last)?cpu.instructions+1:end;
}
// Service dispatch contract. service_call resolves bindings, then the import at the PC (identity: library and NID as
// prepared), copies and FIOS-resolves the D39 user paths once, and offers the call to each group below in the original
// chain order; the first group with a matching branch handles it and returns true, a group without one returns false.
// A handled call ends in exactly one of these ways, and only service_call's epilogue resumes the caller:
// - normal completion: the branch leaves its return code in `result`; the epilogue writes r0 and returns to LR;
// - redirected: the branch already finished the call (finish_service), parked the thread on the import stub (waits,
//   thread switches, re-entry after callbacks) or entered a guest callback (call_guest); service_redirected is set and
//   the epilogue leaves PC, LR and the registers as the branch left them;
// - failure: fault() throws, and nothing is written back.
// No call matched by any group stops as an unimplemented import.
struct Machine::ServiceCall {Import& import;std::array<std::string,2> io_path{};std::array<bool,2> io_terminated{};uint32_t result=0;};
#define PSVN_SERVICE_LOCALS [[maybe_unused]] auto& im=call.import;[[maybe_unused]] const ServiceName n{im.name};[[maybe_unused]] auto& r=c.r;\
    [[maybe_unused]] uint32_t& result=call.result;[[maybe_unused]] auto& io_path=call.io_path;[[maybe_unused]] auto& io_terminated=call.io_terminated;\
    [[maybe_unused]] auto user_path=[&](unsigned k){return r[k]?call.io_path[k]:string(r[k]);};
// SceSysmodule 3.74 0x81000130: flag 0x20 admits development consoles only, also through the internal loader, and flag 4
// system and non-game programs only.
static bool system_module_denied(Machine& m,Cpu& c,uint32_t nid,uint32_t flags,bool internal){
    if(flags&0x20u){
        if(m.development_mode)m.fault(c.r[15],nid,"a system module for development consoles has no prepared provider");
        return true;
    }
    if(internal||!(flags&4u)||is_system_program(m,c,nid))return false;
    const auto auth=m.kernel_objects->processes.at(int(process_id(m,c))).auth_id;
    if(!auth)m.fault(c.r[15],nid,"process has no verified original SELF metadata");
    return (uint32_t(*auth>>32)&0xfff00000u)!=0x2f000000u;
}
// Service group 1/9: registry system parameters, SceSysmodule, GXM, libkernel registration, ModuleMgr and process parameters.
bool Machine::services_modules(Cpu& c,ServiceCall& call){
    PSVN_SERVICE_LOCALS
    if(n=="sceRegMgrSystemParamGetInt"||n=="sceRegMgrUtilityGetInt"){
        auto parameter=kernel_objects->registry_parameters.find(r[0]);
        if(parameter==kernel_objects->registry_parameters.end())fault(r[15],im.nid,"registry parameter has no verified firmware binding; explicit setting context is required");
        if(n=="sceRegMgrUtilityGetInt"){
            // RegMgr 3.74 0x8100de38 -> 0x8100c24c -> the same named integer lookup, with a user copy-out. No
            // utility wrapper asks ACMgr about the caller, and the lookup runs with permission 0x40 (0x8100c2b8),
            // so games read the enabled table entries like system programs.
            result=!r[1]?0x800d0004u:registry_access_error(*this,c,parameter->second,im.nid);
            if(!result&&kernel_objects->registry_attributes.at(parameter->second).type!=0)result=0x800d000bu;
        }
        if(!result){
            auto value=kernel_objects->registry.find(parameter->second);
            if(value==kernel_objects->registry.end())fault(r[15],im.nid,("registry store has no integer value for "+parameter->second).c_str());
            write(r[1],value->second,4);
        }
    }
    else if(n=="sceSysmoduleLoadModuleInternal"||n=="sceSysmoduleLoadModuleInternalWithArg"||n=="sceSysmoduleLoadModule"){
        // SceSysmodule 3.74 0x81000c00/0x81000cfc set bit 30 on internal requests; 0x81000130
        // selects a public entry by the low half (at most 0x55) or, with bit 31, an internal one
        // (at most 0x29). An ID already loaded in the process only gains a reference (0x810002c0);
        // otherwise 0x81000230 loads its list in order, each module once per process.
        const bool internal=n!="sceSysmoduleLoadModule",with_argument=n.ends_with("WithArg");
        const uint32_t request=internal?r[0]|0x40000000u:r[0];
        const uint32_t key=(request&0x80000000u)?0x80000000u|(request&0xffff):request&0xffff;
        auto entry=kernel_objects->system_modules.find(key);
        char identifier[16];std::snprintf(identifier,sizeof identifier,"%08x",r[0]);
        if(entry==kernel_objects->system_modules.end())fault(r[15],im.nid,("system module ID has no verified prepared provider: "+std::string(identifier)).c_str());
        if(!internal&&((entry->second.flags&2)||(request&0x80000000u)))fault(r[15],im.nid,"internal system module requested through the public loader is not audited");
        if(system_module_denied(*this,c,im.nid,entry->second.flags,internal)){result=0xc05a1000u;return true;}
        KernelObjects::ModuleStart load;load.caller=current;load.system=true;load.system_id=key;
        if(with_argument){
            // SceSysmodule 3.74 0x81000c40 accepts only flag 0x10 and hands it to ModuleMgr. shortcut: the prepared
            // segments are not charged to the 9 MiB dialog partition; its blocks and threads are.
            ptr(r[3],16);const auto flags=read(r[3],4);load.result_address=read(r[3]+4,4);if(load.result_address)ptr(load.result_address,4,true);
            if(flags&~0x10u){result=0xc05a10feu;return true;}
            load.dialog=flags!=0;
            if(r[1]>65536)fault(r[15],im.nid,"module start arguments exceed copy budget");
            if(r[1]){auto bytes=ptr(r[2],r[1]);load.arguments.assign(bytes,bytes+r[1]);}
        }
        if(entry->second.references){
            if(entry->second.references>=65535)fault(r[15],im.nid,"system module reference count exceeds supported range");
            entry->second.references++;if(load.result_address)write(load.result_address,0,4);
        }else{load.remaining=entry->second.modules;continue_system_load(*this,c,std::move(load));}
    }
    else if(n=="sceSysmoduleUnloadModule"||n=="sceSysmoduleUnloadModuleInternal"||n=="sceSysmoduleUnloadModuleInternalWithArg"){
        // SceSysmodule 3.74 0x81000614: an ID that is not loaded in the process is 0xc05a1001; otherwise it
        // loses a reference, and the last one releases its list in the reverse of the load order.
        const bool internal=n!="sceSysmoduleUnloadModule",with_argument=n.ends_with("WithArg");
        const uint32_t key=internal&&r[0]>>31?0x80000000u|(r[0]&0xffff):r[0]&0xffff;
        auto entry=kernel_objects->system_modules.find(key);
        char identifier[16];std::snprintf(identifier,sizeof identifier,"%08x",r[0]);
        if(entry==kernel_objects->system_modules.end())fault(r[15],im.nid,("system module ID has no verified prepared provider: "+std::string(identifier)).c_str());
        if(!internal&&(entry->second.flags&2))fault(r[15],im.nid,"internal system module requested through the public unloader is not audited");
        KernelObjects::ModuleStart unload;unload.caller=current;unload.system=true;unload.system_id=key;
        if(with_argument){
            ptr(r[3],16);
            if(read(r[3],4)||!(entry->second.flags&0x40))fault(r[15],im.nid,"system module stop flags or an ID without stop arguments are not audited");
            unload.result_address=read(r[3]+4,4);if(unload.result_address)ptr(unload.result_address,4,true);
            if(r[1]>65536)fault(r[15],im.nid,"module stop arguments exceed copy budget");
            if(r[1]){auto bytes=ptr(r[2],r[1]);unload.arguments.assign(bytes,bytes+r[1]);}
        }
        if(system_module_denied(*this,c,im.nid,entry->second.flags,internal))result=0xc05a1000u;
        else if(!entry->second.references)result=0xc05a1001u;
        else if(--entry->second.references){if(unload.result_address)write(unload.result_address,0,4);}
        else{
            unload.remaining.assign(entry->second.modules.rbegin(),entry->second.modules.rend());
            continue_system_unload(*this,c,std::move(unload));
        }
    }
    else if(n=="sceSysmoduleIsLoaded"||n=="sceSysmoduleIsLoadedInternal"){
        // SceSysmodule 3.74 0x81000bec keeps the low 16 bits, so the request is public. 0x81000a2c: an ID
        // above 0x55 is 0xc05a1000. Prepared IDs carry no flag in 0x38; with flag 1 alone, the process-local
        // entry answers 0 once its list has loaded and 0x805a1001 otherwise. Flag 2 consults AcMgr.
        // The internal form (0x81000c20) sets bit 30, which skips AcMgr for flags 1, 2, 4 and 8; bit 31 selects
        // the internal table, up to 0x29. Flags 0x10 and 0x20 still ask for a system program or development mode.
        const bool internal=n.ends_with("Internal"),table=internal&&r[0]>>31;
        const uint32_t id=(r[0]&0xffffu)|(table?0x80000000u:0u);
        auto entry=kernel_objects->system_modules.find(id);
        char identifier[16];std::snprintf(identifier,sizeof identifier,"%08x",id);
        if((id&0xffffu)>(table?0x29u:0x55u))result=0xc05a1000u;
        else if(entry==kernel_objects->system_modules.end())fault(r[15],im.nid,("system module ID has no verified prepared provider: "+std::string(identifier)).c_str());
        else if(entry->second.flags&0x20u&&system_module_denied(*this,c,im.nid,entry->second.flags,internal))result=0xc05a1000u;
        else if(internal?(entry->second.flags&0x30u)!=0:entry->second.flags!=1)fault(r[15],im.nid,"AcMgr-dependent system module query is not audited");
        else result=entry->second.references?0:0x805a1001u;
    }
    else if(n.starts_with("sceGxm"))result=gxm.service(*this,c,im);
    else if(n=="_sceKernelRegisterLibkernelAddresses"){
        if(read(r[0],4)!=28)fault(r[15],im.nid,"unsupported LibKernel registration size");
        for(unsigned j=0;j<6;j++)if(!libkernel_addresses[j]){
            auto address=read(r[0]+4+j*4,4);
            if(address){if(j<4){if(!std::any_of(modules.begin(),modules.end(),[&](auto&m){return m.execute&&(address&~1u)>=m.code_base&&uint64_t(address&~1u)<uint64_t(m.code_base)+m.code_size;}))fault(r[15],im.nid,"LibKernel trampoline outside prepared code");}
                else{ptr(address,j==4?8:4,true);if(j==4){const auto start=kernel_objects->processes.at(int(process_id(*this,c))).suspended_time;write(address,uint32_t(start),4);write(address+4,uint32_t(start>>32),4);}}} // 0x81006948
            libkernel_addresses[j]=address;
        }
    }
    else if(n=="_sceKernelGetTimer5Reg"){if(!timer_base){timer_base=0xb0000000;map(timer_base,4096,4);}write(r[0],timer_base,4);}
    else if(n=="_sceKernelBacktrace"){
        ptr(r[3],16);
        // Original 3.74 Modulemgr denies this service on retail hardware before unwinding.
        if(!development_mode)result=0x80020008u;
        else fault(r[15],im.nid,"development-mode backtrace unwinding is not prepared");
    }
    else if(n=="sceKernelGetProcessParam")result=process_param;
    else if(n=="sceKernelGetModuleList"){
        if(r[0]&~0x81u)fault(r[15],im.nid,"module list filter outside supported user load classes");
        uint32_t type=r[0]?r[0]:1;
        std::vector<uint32_t> ids;
        // Modulemgr 3.74 selects the loader's 0x8000 class with filter bit 7, independently of ELF attributes.
        // Prepared demand modules are not loaded until an original request; the list runs newest first.
        for(size_t index=0;index<modules.size();index++){auto module=&modules[index];
            if(module->dependency&&module->state==ModuleState::mapped&&demand_module(*this,index))continue;
            if(module->load_flags&~0x8000u)fault(r[15],im.nid,"module list has unimplemented load flag classification");
            if(!((module->load_flags&0x8000)?(type&0x80):(type&1)))continue;
            if(module->uid<=0)fault(r[15],im.nid,"loaded module has no registered UID");
            ids.push_back(uint32_t(module->uid));
        }
        std::sort(ids.begin(),ids.end(),std::greater<>());
        uint32_t count=uint32_t(ids.size());
        if(!r[1])result=count;
        else{
            uint32_t capacity=read(r[2],4);
            if(!capacity||capacity>16384)fault(r[15],im.nid,"module list capacity outside supported copy budget");
            count=std::min(count,capacity);ptr(r[2],4,true);if(count)ptr(r[1],count*4,true);
            for(uint32_t i=0;i<count;i++)write(r[1]+i*4,ids[i],4);
            write(r[2],count,4);
        }
        module_list_queries++;module_list_type=type;module_list_matches=uint32_t(ids.size());module_list_returned=count;
    }
    else if(n=="sceKernelGetModuleIdByAddr"){
        // ModuleMgr 3.74 0x810086c8 -> 0x81006504 -> 0x810063cc: any LOAD segment of a loaded module, data included.
        const auto index=module_by_address(*this,r[0]);
        result=index==modules.size()?0x8002d082u:uint32_t(modules[index].uid);
    }
    else if(n=="sceKernelGetModuleInfo"){
        // ModuleMgr 3.74 0x81008650 -> 0x810060d8: a zeroed 0x1b8-byte record, copied out whole whatever the caller's
        // size word says.
        const auto module=std::find_if(modules.begin(),modules.end(),[&](const auto& entry){return entry.uid>0&&uint32_t(entry.uid)==r[0];});
        if(module==modules.end())fault(r[15],r[0],"module info of an unknown UID is not audited");
        write_module_info(*this,c,im.nid,size_t(module-modules.begin()),r[1]);
    }
    else if(im.library==0x23a10d9bu&&(im.nid==0xbec3f77au||im.nid==0xbc3fe639u)){
        // sceRegMgrSrvGetRegion, RegMgr 3.74 0x8100d524 -> 0x8100bc2c: arguments are ignored; a non-system caller gets
        // 0x80010058. The result is the region number computed at init by 0x81005264 from ksceSblAimgrGetProductCode
        // (tbb 0x81005288), held at 0x8101a560; 0x8102b9e4 is only ever 0 or that computation's error. Retail codes
        // block both region setters (0x800d001e) and DbRestore recomputes the same number.
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else{
            static constexpr std::array<uint32_t,11> regions{1,2,5,6,4,10,3,7,8,9,13};
            const auto product=kernel_objects->registry_product_code;
            if(product<0x103||product>0x10d)fault(r[15],im.nid,"region needs the console's retail product code from the D10 store");
            result=regions[product-0x103];
            if(im.nid==0xbc3fe639u){
                // sceRegMgrSrvGetRegionStr 0x8100d580: names at 0x81014248, copied out with their terminator when it
                // fits. The region number is returned as well.
                static constexpr std::array<const char*,14> names{"BAS","J1","UC2","AU3","CEK","CEL","KR2","E12","TW1","RU3","MX2","TOL","BR2","CN9"};
                const std::string name=names[result];
                if(!r[0]||r[1]<=name.size())result=0x800d0004u;
                else std::memcpy(ptr(r[0],uint32_t(name.size()+1),true),name.c_str(),name.size()+1);
            }
        }
    }
    else if(im.library==0x32a0442eu&&im.nid==0xd6c643b5u){
        // AppMgr 3.74 0x81037b80: system caller, 24-byte parameters, two slots.
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(int32_t(r[0])<0)result=0x80200007u;
        else{
            ptr(r[1],24);
            const uint32_t size=read(r[1],4),owner=process_id(*this,c);
            if(read(r[1]+4,4))fault(r[15],im.nid,"shared framebuffer creation flags are not audited");
            auto& slots=kernel_objects->shared_fb;
            auto slot=std::find(slots.begin(),slots.end(),std::nullopt);
            if(slot==slots.end())result=0x80200002u;
            else{
                const auto base=allocate_cdram(size);
                const int uid=next_id++;
                blocks.emplace(uid,std::pair{base,size});
                *slot=KernelObjects::SharedFb{r[0],owner,uid};
                result=uid;
            }
        }
    }
    else if(im.library==0x32a0442eu&&im.nid==0xf9754ad9u){
        // AppMgr 3.74 0x81037fa4: after the system check the current update is
        // cleared, then the 0x40-byte render info replaces the slot's copy. The
        // count is the client entries (+0x70) found in the rendering list, which
        // the foreground update 0x810082dc fills for index 1 with one process,
        // the foreground application (0x81038c40), if any.
        auto& k=*kernel_objects;
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else{
            k.shared_fb_update.reset();k.shared_fb_update_step=0;
            const auto uid=int(r[0]);
            if(!r[2])result=0x80200007u;
            else if(!blocks.contains(uid))fault(r[15],r[0],"unknown shared framebuffer UID");
            else{
                check_block_owner(*this,c,uid);
                auto slot=std::find_if(k.shared_fb.begin(),k.shared_fb.end(),[&](const auto& fb){return fb&&fb->block==uid;});
                if(slot==k.shared_fb.end())result=0x80200004u;
                else{
                    std::array<uint8_t,0x40> info;std::memcpy(info.data(),ptr(r[1],0x40),0x40);
                    (*slot)->render_info=info;
                    (*slot)->rendering=(*slot)->index==1?k.foreground[2]:-1;
                    write(r[2],shared_fb_client(**slot,(*slot)->rendering)?1:0,4);
                    k.shared_fb_update=size_t(slot-k.shared_fb.begin());
                }
            }
        }
    }
    else if(im.library==0x32a0442eu&&im.nid==0x565a9ab6u){
        // AppMgr 3.74 0x81038694 signals each opened client missing from the
        // rendering list, so that its Begin ends, then clears that event flag.
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(!kernel_objects->shared_fb_update)fault(r[15],im.nid,"shared framebuffer update end without a successful begin");
        else{
            const auto slot=*kernel_objects->shared_fb_update;auto& fb=*kernel_objects->shared_fb.at(slot);
            for(unsigned i=0;i<fb.clients.size();i++)if(fb.clients[i]&&fb.clients[i]->process!=fb.rendering)signal_shared_fb(*this,slot,false,1u<<i);
            fb.turn=0;
        }
    }
    else if(im.library==0x32a0442eu&&im.nid==0x3889acf8u){
        // sceSharedFbUpdateProcess, AppMgr 3.74 0x810381b8: give the next process of the rendering list its turn and
        // wait up to 20 s for its End. The result says whether its previous frame was opaque.
        auto& k=*kernel_objects;using Turn=KernelObjects::SharedFb::Turn;
        const auto pending=k.shared_fb_waits.find(current);
        if(pending!=k.shared_fb_waits.end()){
            const auto wait=pending->second;k.shared_fb_waits.erase(pending);
            // 0x810383d0 goes on to suspend a client that does not answer.
            if(!wait.signalled)fault(r[15],im.nid,"shared framebuffer client did not end its turn within 20 seconds");
            k.shared_fb_update_step++;result=wait.opaque!=0;
        }
        else if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(k.shared_fb_update_step>=16)result=0x80200006u;
        else if(!k.shared_fb_update)fault(r[15],im.nid,"shared framebuffer update without a successful begin");
        else{
            const auto slot=*k.shared_fb_update;auto& fb=*k.shared_fb.at(slot);
            const auto entry=k.shared_fb_update_step?std::nullopt:shared_fb_client(fb,fb.rendering);
            if(!entry||fb.clients[*entry]->state!=Turn::idle){k.shared_fb_update_step++;result=entry?0x80200008u:0x80200004u;}
            else{
                auto& client=*fb.clients[*entry];const auto opaque=client.opaque;
                client.state=Turn::offered;signal_shared_fb(*this,slot,false,1u<<*entry);
                wait_shared_fb(*this,c,{slot,*entry,true,opaque},20000000);
            }
        }
    }
    else if(im.library==0x32a0442eu&&im.nid==0x61feedfau){
        // sceSharedFbGetRenderingInfo, AppMgr 3.74 0x810388b0: 0 once the process has begun an opaque frame.
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else{
            result=0x80200004u;
            for(const auto& fb:kernel_objects->shared_fb)if(fb)if(const auto entry=shared_fb_client(*fb,int(r[0]))){
                result=fb->clients[*entry]->opaque?0u:0x80200005u;break;
            }
        }
    }
    else if(im.library==0x32a0442eu&&im.nid==0xb358e1b6u){
        // _sceSharedFbOpen, AppMgr 3.74 0x81036fd8: a client maps the framebuffer with this index. Paf uses the
        // owner's base address from GetInfo, so the view sits at that same address.
        auto& k=*kernel_objects;const int pid=int(process_id(*this,c));
        if((r[1]&0xffff0000u)-0x1000000u>0x2740000u||int32_t(r[0])<0)result=0x80200007u;
        else if(!is_system_program(*this,c,im.nid))fault(r[15],im.nid,"shared framebuffer open by a game program is not audited");
        else{
            const auto slot=std::find_if(k.shared_fb.begin(),k.shared_fb.end(),[&](const auto& fb){return fb&&fb->index==r[0];});
            if(slot==k.shared_fb.end())result=0x80200004u;
            else{
                auto& fb=**slot;const auto entry=std::find(fb.clients.begin(),fb.clients.end(),std::nullopt);
                if(entry==fb.clients.end())result=0x80200003u;
                else{
                    const auto& source=published_region(*this,fb.owner,fb.block);const auto base=source.base,size=source.size;
                    if(int(fb.owner)==pid||shared_fb_client(fb,pid))fault(r[15],im.nid,"second shared framebuffer handle in one process is not audited");
                    if(std::any_of(memory.begin(),memory.end(),[&](const auto& region){
                        return base<uint64_t(region.base)+region.size&&region.base<uint64_t(base)+size;}))
                        fault(r[15],base,"shared framebuffer address is already in use by the client");
                    memory.push_back(Region{base,size,6,{}});
                    const int view=next_id++;blocks.emplace(view,std::pair{base,size});
                    k.block_views.emplace(view,KernelObjects::BlockView{fb.block,uint32_t(pid),base,size,fb.owner,base});
                    k.view_reservations=true;watch_writes(true);
                    entry->emplace(KernelObjects::SharedFb::Client{pid,view});
                    result=uint32_t(view);
                }
            }
        }
    }
    else if(im.library==0x32a0442eu&&(im.nid==0x72067c6bu||im.nid==0xfc5a62b6u||im.nid==0x33da3428u)){
        // sceSharedFbBegin 0x81037528, sceSharedFbEnd 0x81037938 and sceSharedFbClose 0x81037264 of a client.
        auto& k=*kernel_objects;using Turn=KernelObjects::SharedFb::Turn;const int pid=int(process_id(*this,c));
        const auto slot=shared_fb_slot(k,pid,int(r[0]));
        if(!blocks.contains(int(r[0])))fault(r[15],r[0],"unknown shared framebuffer UID");
        const bool begin=im.nid==0x72067c6bu;const auto pending=k.shared_fb_waits.find(current);
        const bool resumed=begin&&pending!=k.shared_fb_waits.end();uint8_t opaque=0;
        if(begin&&!resumed){
            // The caller's opacity byte is read before its buffer is cleared.
            ptr(r[1],0x58,true);opaque=uint8_t(read(r[1]+0x48,1));std::memset(ptr(r[1],0x58,true),0,0x58);
        }
        const auto entry=slot?shared_fb_client(*k.shared_fb[*slot],pid):std::nullopt;
        if(!entry){result=0x80200004u;if(resumed)k.shared_fb_waits.erase(pending);}
        else{
            auto& fb=*k.shared_fb[*slot];auto& client=*fb.clients[*entry];
            if(im.nid==0x33da3428u){
                const auto [base,size]=blocks.at(client.view);
                if(gxm.pins(base,size))fault(r[15],im.nid,"shared framebuffer is still used by the client's GXM");
                k.block_views.erase(client.view);blocks.erase(client.view);unmap(base);
                close_shared_fb(*this,*slot,*entry);
            }
            else if(!begin){
                if(client.state!=Turn::drawing)result=~0u;
                else{client.state=Turn::idle;signal_shared_fb(*this,*slot,true,1u<<*entry);}
            }
            else if(!resumed)wait_shared_fb(*this,c,{*slot,*entry,false,opaque},160000);
            else{
                const auto wait=pending->second;k.shared_fb_waits.erase(pending);
                // Every 160 ms the wait ends unless the process is in the rendering list.
                if(!wait.signalled){
                    if(fb.rendering==pid)wait_shared_fb(*this,c,{*slot,*entry,false,wait.opaque},160000);else result=0x80200008u;
                }
                else if(client.state!=Turn::offered)result=0x80200008u;
                else{
                    client.state=Turn::drawing;client.opaque=wait.opaque;
                    const auto [base,size]=blocks.at(client.view);copy_shared_fb_info(*this,r[1],fb,base,size);
                }
            }
        }
    }
    else if(im.library==0x32a0442eu&&im.nid==0xac49fc1du){
        // AppMgr 3.74 0x81038854: system caller, then the render port under the AppMgr lock.
        result=is_system_program(*this,c,im.nid)?kernel_objects->shell_render_port:0x80010058u;
    }
    else if(im.library==0x32a0442eu&&im.nid==0x819954fbu){
        // AppMgr 0x81038750 copies the slot's 0x58 bytes from +0x18: base, size,
        // then the render info of the latest update (zero before the first).
        const auto uid=int(r[0]);
        if(!blocks.contains(uid))fault(r[15],r[0],"unknown shared framebuffer UID");
        check_block_owner(*this,c,uid);
        if(!is_system_program(*this,c,im.nid))fault(r[15],im.nid,"shared framebuffer access by a game program is not audited");
        const auto slot=shared_fb_slot(*kernel_objects,int(process_id(*this,c)),uid);
        if(!slot)result=0x80200004u;
        else{
            const auto [base,size]=blocks.at(uid);
            copy_shared_fb_info(*this,r[1],*kernel_objects->shared_fb[*slot],base,size);
        }
    }
    else return false;
    return true;
}

// Service group 2/9: SysMem blocks, system version (D41), ThreadMgr mutexes, conds, lwmutexes, lwconds, semaphores, message pipes and event flag creation.
// 3.74 ProcessMgr 0x81008164 initializes a 9 MiB user dialog
// partition. The user stack, its guard, TLS and dialog blocks share it.
static void require_dialog_space(Machine& m,uint32_t bytes){
    auto& k=*m.kernel_objects;
    const auto& process=k.processes.at(k.memory_process);
    uint64_t used=bytes;
    for(const auto& [uid,size]:process.dialog_blocks)used+=size;
    for(int id:process.dialog_threads)used+=m.threads.at(id).stack_size+8192u;
    if(m.process_budget!=ProcessBudget::full_game||used>9*1024*1024)
        throw Fault("common dialog partition unavailable or exhausted");
}
bool Machine::services_threadmgr_objects(Cpu& c,ServiceCall& call){
    PSVN_SERVICE_LOCALS
    if(im.library==0x37fe725au&&im.nid==0x832b4a65u&&n=="sceKernelGetSubbudgetInfo"){
        // Sysmem 3.74 0x81006b76..0x81006b8a checks DIP 159
        // (0x81018f78) before even copying the 12-byte argument.
        if(kernel_objects->dip_switches[159/32]&(1u<<(159%32)))
            fault(r[15],im.nid,"development subbudget descriptors are not audited");
        result=0x80020012u;
    }
    else if(n=="sceKernelAllocMemBlock"){
        bool cdram=r[1]==0x09408060u;
        // USER_CDIALOG_RW and its uncached form have the same type entry apart from the cache bits (Sysmem 3.74 0x8102939c, 0x810293bc).
        const bool dialog=r[1]==0x0e20d060u||r[1]==0x0e208060u;
        if(dialog){
            if(r[3])fault(r[15],im.nid,"unverified dialog block options");
            require_dialog_space(*this,r[2]);
        }
        bool main_rw=dialog||r[1]==0x0c20d060u||r[1]==0x0c208060u;
        // USER_MAIN_PHYCONT_NC_RW 0x0d808060 (type entry 0x81029360, attributes 0x11080101): Sysmem 3.74 0x81007530 takes
        // whole MiB, aligned to 1 MiB, from the physical partition 0x10005 "ScePhyMemPartPhyCont" of 26 MiB that ProcessMgr
        // 0x81008130 creates; its virtual range is the one of main memory (0x810082d8).
        const bool contiguous=r[1]==0x0d808060u;
        if(contiguous){
            if(process_budget!=ProcessBudget::full_game||r[3])fault(r[15],im.nid,"contiguous memory block options or process are not audited");
            if(r[2]%4096){result=0x80024b05u;return true;}
            if(!r[2]||r[2]%0x100000){result=0x80020005u;return true;}
            uint64_t used=r[2];
            for(const auto& [pid,owner]:kernel_objects->processes)for(const auto& [uid,size]:owner.contiguous_blocks)used+=size;
            if(used>26*1024*1024)fault(r[15],r[2],"contiguous memory partition exhausted");
            main_rw=true;
        }
        if((!cdram&&!main_rw)||!r[2]||r[2]%(cdram?262144:4096))fault(r[15],im.nid,"memory block type/alignment unsupported");
        std::string name;
        KernelObjects::NamedBlock shared{};
        // Sysmem 3.74 core 0x81008274 copies 0x14 option bytes, then dispatches on opt->size. A 0x14-byte option allows
        // attr 0x4, 0x4000, 0x200000 and 0x1000000 (forbidden mask 0xfedfbffb). PHYCONT 0x200000 alone reads no other
        // field and only makes 0x8100ac6c set block flag 0x100: one physically contiguous descriptor (0x8100a860), with
        // the same type entry, partition, virtual alignment, UID and base as without an option, and no name published.
        uint32_t requested_alignment=0;
        const bool plain_option=r[3]&&read(r[3],4)==0x14;
        if(plain_option){
            ptr(r[3],0x14);
            const uint32_t attributes=read(r[3]+4,4);
            if((attributes&~4u)&&(!main_rw||(attributes&~0x200004u)))fault(r[15],attributes,"unsupported private memory block option");
            if(attributes&4){
                // Sysmem 3.74 0x81008454 checks x & (x-1) before dropping
                // requests below the page size (including zero).
                requested_alignment=read(r[3]+8,4);
                if(requested_alignment&(requested_alignment-1)){result=0x80020005u;return true;}
            }
        }
        if(r[3]&&!plain_option){
            // Sysmem 3.74 0x810085da copies the access mask and eight capability words.
            // 0x8100aca4 selects sharing. The 3.74 type table maps USER_MAIN_RW
            // to 0x0cb0d060 at 0x810292cc and USER_MAIN_NC_RW to 0x0db08060
            // at 0x8102929c with identical permissions and granularity.
            // CDRAM maps to 0x09c08060 at 0x8102921c.
            auto opt=r[3];
            if(read(opt,4)!=64||!r[0])fault(r[15],opt,"unsupported memory block options");
            ptr(opt,64);
            if(read(opt+4,4)!=0x4020||read(opt+60,4))fault(r[15],read(opt+4,4),"unsupported memory block attributes");
            shared.owner=process_id(*this,c);
            shared.access=read(opt+20,4);
            std::memcpy(shared.required_capabilities.data(),ptr(opt+24,32),32);
            name=string(r[0]);
            if(name.empty()||name.size()>31||kernel_objects->named_blocks.contains(name))fault(r[15],r[0],"ambiguous or invalid shared block name");
        }
        uint32_t a;
        // Sysmem 3.74 virtual alignment (0x8100b9a4, round-up 0x8100b5b8) without an alignment option: the largest power
        // of two not above the size, kept between the type's granule (4 KiB, 256 KiB for CDRAM) and 1 MiB.
        uint32_t alignment=0x100000;
        while(alignment>(cdram?0x40000u:0x1000u)&&alignment>r[2])alignment>>=1;
        // 0x8100bab2 -> 0x8100b9d4: an explicit alignment can raise the
        // natural one, up to the 16 MiB ceiling applied at 0x8100b9ee.
        alignment=std::max(alignment,std::min(requested_alignment,0x1000000u));
        if(cdram)a=allocate_cdram(r[2],6,alignment);
        else a=allocate_main(*this,r[2],6,false,alignment);
        int id=next_id++;blocks[id]={a,r[2]};result=id;
        kernel_objects->processes.at(kernel_objects->memory_process).block_types.emplace(id,r[1]);
        if(dialog)kernel_objects->processes.at(kernel_objects->memory_process).dialog_blocks.emplace(id,r[2]);
        if(contiguous)kernel_objects->processes.at(kernel_objects->memory_process).contiguous_blocks.emplace(id,r[2]);
        if(r[3]&&!plain_option){
            shared.source=id;
            kernel_objects->named_blocks.emplace(name,shared);
        }
    }
    else if(im.library==0x37fe725au&&im.nid==0x8eb8dfbbu)result=open_named_block(*this,c);
    else if(n=="sceKernelGetMemBlockBase"){
        auto b=blocks.find(int(r[0]));if(b==blocks.end())fault(r[15],im.nid,"unknown memory block");
        check_block_owner(*this,c,b->first);
        write(r[1],b->second.first,4);
    }
    else if(im.library==0x37fe725au&&im.nid==0x1453a5e5u)result=(kernel_objects->model_info>>16)==2; // sceKernelIsPSVitaTV 0x81021560
    else if(n=="sceKernelGetFreeMemorySize"){
        // SysMem 3.74 0x81006bd4 -> 0x81010e70: {size 0x10, main, CDRAM, physically contiguous} in whole MiB, 2 MiB less
        // for main. The partitions are those of a game: ProcessMgr 0x810081fa, 0x8100829e and 0x81008130.
        // shortcut: the game's modules and stacks count as main memory, and free space does not tell how it is divided.
        if(process_budget!=ProcessBudget::full_game)fault(r[15],im.nid,"free memory of a process other than a game is not audited");
        ptr(r[0],16,true);
        if(read(r[0],4)!=16)result=0x80020005u;
        else{
            int64_t main=256<<20,cdram=112<<20,contiguous=26<<20;
            for(const auto& region:memory)if(!region.data.empty()){
                if(region.base>=0xa0000000u&&region.base<0xa8000000u)cdram-=region.size;
                else if(region.base>=0x81000000u&&region.base<0xa0000000u)main-=region.size;
            }
            for(const auto& [uid,size]:kernel_objects->processes.at(kernel_objects->memory_process).contiguous_blocks)contiguous-=size,main+=size;
            const auto whole=[](int64_t bytes){return uint32_t(std::max<int64_t>(bytes,0)>>20<<20);};
            write(r[0]+4,whole(main-(2<<20)),4);write(r[0]+8,whole(cdram),4);write(r[0]+12,whole(contiguous),4);
        }
    }
    else if(im.nid==0xa33b99d1u){
        // SysMem 3.74 sceKernelFindMemBlockByAddr 0x81009e58: the caller's block that holds the whole range. An empty
        // range names the block of its address, not the one that ends there.
        const uint64_t start=r[0],end=start+r[1];
        const auto b=std::find_if(blocks.begin(),blocks.end(),[&](const auto& block){
            const uint64_t base=block.second.first,limit=base+block.second.second;return start>=base&&start<limit&&end<=limit;});
        if(b==blocks.end())fault(r[15],im.nid,"address outside a user memory block is not audited");
        check_block_owner(*this,c,b->first);result=uint32_t(b->first);
    }
    else if(im.nid==0x4010ad65u){
        // SysMem 3.74 sceKernelGetMemBlockInfoByAddr 0x81009eb8 -> 0x81007658: {size 0x18, base, size, cache bits, access bits,
        // type as requested} of the caller's block at the address.
        if(read(r[1],4)!=0x18)result=0x80020005u;
        else{
            const auto b=std::find_if(blocks.begin(),blocks.end(),[&](const auto& block){return r[0]>=block.second.first&&r[0]-block.second.first<block.second.second;});
            const auto& types=kernel_objects->processes.at(kernel_objects->memory_process).block_types;
            const auto type=b==blocks.end()?types.end():types.find(b->first);
            if(type==types.end())fault(r[15],r[0],"information about memory that the process did not allocate as a block is not audited");
            check_block_owner(*this,c,b->first);
            const uint32_t info[]{0x18,b->second.first,b->second.second,(type->second>>8)&0xd0u,(type->second>>4)&6u,type->second};
            for(unsigned i=0;i<6;i++)write(r[1]+4*i,info[i],4);
        }
    }
    // sceKernelCloseMemBlock (0x81009d94) calls the same routine as FreeMemBlock.
    else if(n=="sceKernelFreeMemBlock"||(im.library==0x37fe725au&&im.nid==0xb680e3a0u)||
            (im.library==0x32a0442eu&&im.nid==0xbe5a1a81u)){
        auto b=blocks.find(int(r[0]));if(b==blocks.end())fault(r[15],im.nid,"unknown memory block");auto a=b->second.first;
        check_block_owner(*this,c,b->first);
        auto& k=*kernel_objects;
        auto fb=std::find_if(k.shared_fb.begin(),k.shared_fb.end(),[&](const auto& item){return item&&item->block==b->first;});
        if(im.library==0x32a0442eu){
            // AppMgr 0x81037de8: only the creating system process can delete.
            if(!is_system_program(*this,c,im.nid))result=0x80010058u;
            else if(fb==k.shared_fb.end())result=0x80200004u;
        }else if(shared_fb_slot(k,int(process_id(*this,c)),b->first))fault(r[15],r[0],"shared framebuffer requires AppMgr deletion");
        if(!result){
            if(const auto user=gxm.pinned_by(a,b->second.second);!user.empty())
                fault(r[15],b->second.second,("memory block is still used by GXM: "+user).c_str());
            for(auto& [id,v]:k.block_views)if(v.source==b->first)fault(r[15],r[0],"named block still has open views");
            if(fb!=k.shared_fb.end())fb->reset();
            k.block_views.erase(b->first);
            std::erase_if(k.named_blocks,[&](const auto& entry){return entry.second.source==b->first;});
            k.processes.at(k.memory_process).block_types.erase(b->first);
            k.processes.at(k.memory_process).dialog_blocks.erase(b->first);
            k.processes.at(k.memory_process).contiguous_blocks.erase(b->first);
            unmap(a);blocks.erase(b);
            if(a>=0x90000000&&a<0xa0000000)next_memory=std::min(next_memory,a);
        }
    }
    else if(n=="sceKernelCreateMutex"||n=="_sceKernelCreateMutex"){
        // ThreadMgr 3.74 _sceKernelCreateMutex 0x8102a8c4: 8 option bytes {size, ceiling} are copied first, then
        // the name (0x8102c478 with the raw attributes); core 0x8100e018 checks the user attribute mask 0x2086
        // (0x8002000e), option size <= 8 (0x8002000b), a ceiling without options (0x80020005), the initial count
        // (0x8002000f) and the per-process limits (256 openable, 2048 others: 0xc002450d). Attribute 0x80
        // publishes the name; a positive initial count makes the creating thread the owner.
        uint32_t option_size=0;if(r[3]){ptr(r[3],8);option_size=read(r[3],4);}
        auto name=kernel_name(*this,r[0]);const uint32_t pid=process_id(*this,c);
        const auto owned=std::count_if(mutexes.begin(),mutexes.end(),[&](auto& m){return m.second.process==pid&&((m.second.attributes&0x80)==(r[1]&0x80));});
        if(name.null)result=0x80020006u;
        else if((r[1]&0x80)&&!name.terminated)result=0xc0024002u;
        else if(r[1]&~0x2086u)result=0x8002000eu;
        else if(r[3]&&option_size>8)result=0x8002000bu;
        else if((r[1]&4)&&!r[3])result=0x80020005u;
        else if(int32_t(r[2])<0||(!(r[1]&2)&&r[2]>1))result=0x8002000fu;
        else if(r[1]&4)fault(r[15],im.nid,"priority-ceiling mutexes are not implemented");
        else if(owned>=((r[1]&0x80)?256:2048))result=0xc002450du;
        else{
            if((r[1]&0x80)&&find_published(*this,name.text).first!=PublishedClass::none)fault(r[15],im.nid,"duplicate published mutex name requires namespace lifetime support");
            int id=next_id++;Mutex mutex{r[2]?current:0,int(r[2]),bool(r[1]&2),name.text,r[1],pid};mutexes[id]=mutex;result=uint32_t(id);
        }
    }
    else if(n=="sceKernelLockMutex"||n=="_sceKernelLockMutex"){
        // ThreadMgr 3.74 _sceKernelLockMutex 0x8102a918 -> core 0x8100d79c: the timeout word is copied in first and back
        // on every exit. After the UID: a count <= 0, or above 1 on a non-recursive mutex, is 0x8002000f; the owner
        // adds to a recursive count (0x80028143 on overflow). Otherwise the caller takes an unowned mutex when nobody
        // waits, or with attribute 0x2000 when it strictly outranks the head waiter; else it queues with its count
        // and wakes owning the mutex (0) or on its deadline (0x80028005). No waiter raises the owner's priority.
        auto waiter=kernel_objects->mutex_waiters.find(current);
        if(waiter!=kernel_objects->mutex_waiters.end()){
            auto ended=waiter->second;
            if(!ended.granted&&!ended.expired)fault(r[15],im.nid,"mutex waiter resumed without a hand-off or expiry");
            kernel_objects->mutex_waiters.erase(waiter);
            if(ended.timeout_address)write(ended.timeout_address,ended.expired?0:ended.remaining,4);
            finish_service(c,ended.expired?0x80028005u:0);
        }
        else{
            uint32_t timeout=0;if(r[2]){ptr(r[2],4,true);timeout=read(r[2],4);}
            const int uid=mutex_uid(*this,c,r[0]);auto found=mutexes.find(uid);
            if(found==mutexes.end())fault(r[15],r[0],"unknown mutex UID is not audited");
            auto& v=found->second;
            if(int32_t(r[1])<=0||(r[1]>1&&!v.recursive))result=0x8002000fu;
            else if(v.owner==current){
                // 0x8100da48: relocking a non-recursive mutex fails with 0x80028142 or 0xc0028142 by a TPIDRURO bit not audited.
                if(!v.recursive)fault(r[15],uid,"relocking an owned non-recursive mutex has an unaudited error form");
                if(uint64_t(v.count)+r[1]>0x7fffffffu)result=0x80028143u;else v.count+=int(r[1]);
            }
            else{
                auto head=mutex_head(*this,uid);
                if(!v.owner&&(!head||((v.attributes&0x2000)&&threads.at(current).priority<head->priority))){v.owner=current;v.count=int(r[1]);}
                else{
                    auto owner=threads.find(v.owner);
                    // ExitThread releases owned mutexes (0x8100dda0); that release is not implemented.
                    if(owner!=threads.end()&&owner->second.state==Thread::exited)fault(r[15],uid,"mutex owned by an exited thread needs the unimplemented exit release");
                    const uint64_t deadline=microseconds+timeout;
                    if(r[2]&&microseconds>=deadline){
                        if(microseconds==deadline)require_immediate_timeout(*this,c,uid);
                        write(r[2],0,4);result=0x80028005u;
                    }
                    else{
                        kernel_objects->mutex_waiters[current]={uid,r[1],threads.at(current).priority,kernel_objects->lw_sequence++,r[2],r[2]?deadline:0};
                        auto& thread=threads.at(current);if(r[2])thread.wake=deadline;
                        thread.state=Thread::waiting;c.exclusive=false;service_redirected=true;
                    }
                }
            }
        }
    }
    else if(n=="sceKernelTryLockMutex"){
        // ThreadMgr 3.74 0x8102d7f8 -> 0x8100e4b8: the count rules of a lock, but a mutex of another thread is 0x80028145 at
        // once and an unowned one is taken even when threads wait for it.
        const int uid=mutex_uid(*this,c,r[0]);auto found=mutexes.find(uid);
        if(found==mutexes.end())fault(r[15],r[0],"unknown mutex UID is not audited");
        auto& v=found->second;
        if(int32_t(r[1])<=0||(r[1]>1&&!v.recursive))result=0x8002000fu;
        else if(!v.owner){v.owner=current;v.count=int(r[1]);}
        else if(v.owner!=current)result=0x80028145u;
        else if(!v.recursive)result=0x80028142u;
        else if(uint64_t(v.count)+r[1]>0x7fffffffu)result=0x80028143u;
        else v.count+=int(r[1]);
    }
    else if(n=="sceKernelUnlockMutex"||n=="_sceKernelUnlockMutex"){
        // ThreadMgr 3.74 sceKernelUnlockMutex 0x8102d81c -> 0x8100e6cc: count checks (0x8002000f) precede ownership;
        // at zero the owner clears and the head waiter takes the mutex.
        const int uid=mutex_uid(*this,c,r[0]);auto found=mutexes.find(uid);
        if(found==mutexes.end())fault(r[15],r[0],"unknown mutex UID is not audited");
        auto& v=found->second;
        if(int32_t(r[1])<=0||(r[1]>1&&!v.recursive))result=0x8002000fu;
        // Not-owner (0x...8146) and over-release (0x...8144) take the same unaudited TPIDRURO error form.
        else if(v.owner!=current||r[1]>uint32_t(v.count))fault(r[15],im.nid,"mutex ownership mismatch");
        else{v.count-=int(r[1]);if(!v.count){v.owner=0;hand_off_mutex(*this,uid);}}
    }
    else if(n=="sceKernelDeleteMutex"||n=="_sceKernelDeleteMutex"){
        // ThreadMgr 3.74 0x8102d6f8 -> 0x8102c350 checks the process-local
        // class and PUID before releasing it. A missing ID fails at 0x8102c3d4.
        auto found=mutexes.find(int(r[0]));
        if(kernel_objects->mutex_handles.contains(int(r[0])))fault(r[15],im.nid,"mutex deletion through an opened handle depends on SDK version");
        if(found==mutexes.end()||found->second.process!=process_id(*this,c))result=0xc0028141u;
        else{
            if(found->second.count||found->second.opens)fault(r[15],im.nid,"owned or shared mutex deletion unsupported");
            // The mutex destroy hook (0x8100dbd2) wakes the waiters of every bound cond with 0x800281A2 and unbinds them.
            if(std::any_of(kernel_objects->conds.begin(),kernel_objects->conds.end(),[&](auto& cond){return cond.second.mutex==found->first;}))
                fault(r[15],im.nid,"deleting a mutex with bound condition variables is not modelled");
            mutexes.erase(found);
        }
    }
    else if(im.library==0x31406c49u&&(im.nid==0x4c06f41cu||im.nid==0xbd677f5au||im.nid==0xc1792a1cu||im.nid==0xf403143eu||im.nid==0x4897ad56u)){
        // sceSblUsAllocateBuffer, ReleaseBuffer, ExtractSpackage, GetStatus and GetExtractSpackage (UpdateMgr 3.74 0x810009f0,
        // 0x81000a6c, 0x810008ac, 0x81000ad4, 0x81000954). The Shell of a PS TV opens its signed launch list with them. The
        // extraction, a kernel thread on the console, is over at once here.
        auto& k=*kernel_objects;const int pid=int(process_id(*this,c));
        const auto owned=[&](uint32_t address){const auto buffer=k.update_buffers.find(address);return buffer!=k.update_buffers.end()&&buffer->second==pid;};
        if(!is_system_program(*this,c,im.nid))result=0x800f022cu;
        else if(im.nid==0x4c06f41cu){
            if(!r[0]||!r[1])result=0x800f0216u;
            else if(k.update_buffers.size()>=4)result=0x800f020cu;
            else{
                ptr(r[1],4,true);
                const uint32_t buffer=allocate((r[0]+4095)&~4095u,6);
                k.update_buffers.emplace(buffer,pid);write(r[1],buffer,4);result=0;
            }
        }else if(im.nid==0xbd677f5au){
            if(!r[0])result=0x800f0216u;
            else if(!owned(r[0]))result=0x800f0202u;
            else{k.update_buffers.erase(r[0]);unmap(r[0]);result=0;}
        }else if(im.nid==0xc1792a1cu){
            // {44, type, buffer, size, flags}: a launch list, type 27, opened with flags 9.
            if(!r[1]||!r[2])result=0x800f0216u;
            else if(const uint32_t buffer=read(r[1]+8,4),size=read(r[1]+12,4);!owned(buffer))result=buffer?0x800f0202u:0x800f0216u;
            else{
                const auto list=k.vs0.find("data/internal/launch/list_launch_teleport.dat");
                const auto package=ptr(buffer,size,true);uint64_t header=0;
                if(r[0]!=27||read(r[1]+4,4)!=27||read(r[1]+16,4)!=9||k.launch_list.empty()||list==k.vs0.end()||list->second.bytes.size()!=size||
                   std::memcmp(package,list->second.bytes.data(),size))
                    fault(r[15],im.nid,"only the launch list of the installed firmware can be opened");
                std::memcpy(&header,package+16,8);
                if(header>size||size-header!=0x80+k.launch_list.size())fault(r[15],im.nid,"the launch list does not match its package");
                std::memcpy(package+header+0x80,k.launch_list.data(),k.launch_list.size());
                k.extraction=KernelObjects::Extraction{k.extraction?k.extraction->handle+1:1,buffer};
                ptr(r[2],4,true);write(r[2],k.extraction->handle,4);result=0;
            }
        }else if(!r[2]||r[0]!=3)result=0x800f0216u; // 3 is an extraction; 1 and 2, an inspection and an update, never ran
        else if(!k.extraction)result=0x800f0229u;
        else if(k.extraction->handle!=r[1])result=0x800f0202u;
        else if(im.nid==0xf403143eu){
            // 0x81006d54: changes so far (1 started, 2 working, 3 done), error, state 5 for finished, and an unused word.
            const std::array<uint32_t,4> status{3,0,5,0};
            for(uint32_t i=0;i<4;i++){const uint32_t out=read(r[2]+28+i*4,4);ptr(out,4,true);write(out,status[i],4);}
            result=0;
        }else if(!owned(k.extraction->buffer))result=0x800f0202u;
        else{ptr(r[2],44,true);write(r[2]+8,k.extraction->buffer,4);result=0;}
    }
    else if(n=="sceSblUsGetSpkgInfo"){
        // UpdateMgr 3.74 0x81000b94 checks ACMgr capability bit 1 before the
        // destination. Type 0x17 (system data) has no extra status at 0x8100831e.
        if(!is_system_program(*this,c,im.nid))result=0x800f022cu;
        else if(!r[1])result=0x800f0216u;
        else if(r[0]!=0x17&&r[0]!=1)fault(r[15],im.nid,"installed package type is not audited");
        else if(r[0]==1&&(!kernel_objects->system_version||kernel_objects->system_version_source!="pup"))fault(r[15],im.nid,"no verified os0 package version (D41)");
        else if(r[0]==0x17&&!kernel_objects->sa0_version)fault(r[15],im.nid,"no verified system-data version for the sa0 installation");
        else{
            ptr(r[1],16,true);
            // Type 1, the os0 package, takes the same path; the launcher checked its version against the PUP's.
            write(r[1],16,4);write(r[1]+4,*(r[0]==1?kernel_objects->system_version:kernel_objects->sa0_version),4);
            write(r[1]+8,0,4);write(r[1]+12,0,4);result=0;
        }
    }
    else if(n=="sceKernelGetSystemSwVersion"){
        // SceModulemgr 3.74 0x810086e4: only the size word is copied in, then 0x81003d10 accepts size 0x28 alone
        // (0x80020005) and copies the 0x28-byte cache filled once from ksceKernelSysrootGetSystemSwVersion (D41):
        // {size, "%d.%02d" of the BCD major/minor in 0x1c zeroed bytes, the version word, 0}.
        if(!r[0])fault(r[15],im.nid,"the copy-in error for a NULL system version buffer is not audited");
        ptr(r[0],4);
        if(read(r[0],4)!=0x28)result=0x80020005u;
        else if(!kernel_objects->system_version)fault(r[15],im.nid,"the console's system software version is not determined (D41)");
        else{
            const uint32_t v=*kernel_objects->system_version;char text[0x1c]{};
            std::snprintf(text,sizeof text,"%u.%02u",(v>>28)*10+((v>>24)&0xf),((v>>20)&0xf)*10+((v>>16)&0xf));
            std::memcpy(ptr(r[0]+4,0x1c,true),text,0x1c);write(r[0]+0x20,v,4);write(r[0]+0x24,0,4);
        }
    }
    else if(n=="_sceKernelCreateCond"){
        // ThreadMgr 3.74 _sceKernelCreateCond 0x8102aacc (name, attributes, mutex UID, option): the option size word is copied
        // first; name NULL 0x80020006; the name is copied up to 0x20 bytes with no termination check; an invalid mutex UID
        // 0xC0028141. Core 0x810200c4: user attributes outside 0x2080 0x8002000E; openable (0x80) conds depend on the
        // process SDK version (0xCAE820B2); option size > 4 0x8002000B; 2048 conds per process 0xC002450D.
        uint32_t option_size=0;if(r[3]){ptr(r[3],4);option_size=read(r[3],4);}
        const uint32_t pid=process_id(*this,c);const int mutex=mutex_uid(*this,c,r[2]);
        if(!r[0])result=0x80020006u;
        else if(!mutexes.contains(mutex)){
            if(r[1]&~0x2080u||(r[3]&&option_size>4))fault(r[15],im.nid,"error precedence of a non-mutex UID with other invalid cond arguments is not modelled");
            result=0xc0028141u;
        }
        else if(r[1]&~0x2080u)result=0x8002000eu;
        else if(r[1]&0x80)fault(r[15],im.nid,"openable conds depend on the process SDK version, which is not modelled");
        else if(r[3]&&option_size>4)result=0x8002000bu;
        else if(std::count_if(kernel_objects->conds.begin(),kernel_objects->conds.end(),[&](auto& cond){return cond.second.process==pid;})>=0x800)result=0xc002450du;
        else{
            std::string name;for(uint32_t i=0;i<0x20;i++){const auto ch=char(read(r[0]+i,1));if(!ch)break;name+=ch;}
            const int id=next_id++;kernel_objects->conds[id]={name,r[1],mutex,pid};result=uint32_t(id);
        }
    }
    else if(n=="_sceKernelWaitCond"){
        // ThreadMgr 3.74 _sceKernelWaitCond 0x8102ab20 -> core 0x8101fab4: the timeout word is copied in and back on every
        // exit; unknown cond 0xC00281A1. The deadline is fixed first, then one level of the bound mutex is released
        // (0x8100ee78): a caller that does not own it fails with an unaudited TPIDRURO error form; at zero the mutex goes to
        // its head waiter. Woken with 0 (signal) or 0x80028005 (timeout), the thread re-takes the mutex (0x8100ec00):
        // owned again by itself (recursive) it counts up; free with no waiter, or with attribute 0x2000 outranking the
        // head, it takes it; otherwise it queues as a mutex waiter with count 1 and no timeout.
        auto& waiters=kernel_objects->cond_waiters;auto waiting=waiters.find(current);
        auto finish=[&](const KernelObjects::CondWaiter& ended){
            const uint32_t code=ended.expired?0x80028005u:0;
            if(ended.timeout_address)write(ended.timeout_address,ended.expired?0:ended.remaining,4);
            waiters.erase(current);finish_service(c,code);
        };
        if(waiting!=waiters.end()){
            auto ended=waiting->second;
            if(ended.relocking){
                auto handed=kernel_objects->mutex_waiters.find(current);
                if(handed==kernel_objects->mutex_waiters.end()||!handed->second.granted)fault(r[15],im.nid,"cond waiter resumed without the mutex hand-off");
                kernel_objects->mutex_waiters.erase(handed);finish(ended);
            }
            else{
                if(!ended.signalled&&!ended.expired)fault(r[15],im.nid,"cond waiter resumed without a signal or expiry");
                const int uid=kernel_objects->conds.at(ended.cond).mutex;auto& mutex=mutexes.at(uid);
                auto head=mutex_head(*this,uid);
                if(mutex.owner==current){
                    if(uint64_t(mutex.count)+1>0x7fffffffu)fault(r[15],uid,"recursive mutex count overflow on cond re-lock");
                    mutex.count++;finish(ended);
                }
                else if(!mutex.owner&&(!head||((mutex.attributes&0x2000)&&threads.at(current).priority<head->priority))){mutex.owner=current;mutex.count=1;finish(ended);}
                else{
                    waiting->second.relocking=true;
                    kernel_objects->mutex_waiters[current]={uid,1,threads.at(current).priority,kernel_objects->lw_sequence++,0,0};
                    threads.at(current).state=Thread::waiting;c.exclusive=false;service_redirected=true;
                }
            }
        }
        else{
            uint32_t timeout=0;if(r[1]){ptr(r[1],4,true);timeout=read(r[1],4);}
            auto cond=own_cond(*this,c,r[0]);
            if(cond==kernel_objects->conds.end()){if(r[1])write(r[1],timeout,4);result=0xc00281a1u;}
            else{
                auto mutex=mutexes.find(cond->second.mutex);
                if(mutex==mutexes.end())fault(r[15],im.nid,"cond bound to a deleted mutex is not modelled");
                if(mutex->second.owner!=current)fault(r[15],im.nid,"waiting on a cond without owning its mutex has an unaudited error form");
                if(r[1]&&!timeout)fault(r[15],im.nid,"zero cond timeout depends on the unaudited deadline helper 0x8101ade0");
                const uint64_t deadline=microseconds+timeout;
                if(!--mutex->second.count){mutex->second.owner=0;hand_off_mutex(*this,mutex->first);}
                waiters[current]={cond->first,threads.at(current).priority,kernel_objects->lw_sequence++,r[1],r[1]?deadline:0};
                auto& thread=threads.at(current);if(r[1])thread.wake=deadline;
                thread.state=Thread::waiting;c.exclusive=false;service_redirected=true;
            }
        }
    }
    else if(n=="sceKernelSignalCond"||n=="sceKernelSignalCondAll"){
        // ThreadMgr 3.74 0x8102044c / 0x81020588: no mutex check; Signal wakes the queue head, SignalAll every waiter,
        // each with 0; with no waiter both return 0. Unknown cond 0xC00281A1.
        if(own_cond(*this,c,r[0])==kernel_objects->conds.end())result=0xc00281a1u;
        else if(n=="sceKernelSignalCond"){if(auto head=cond_head(*this,int(r[0])))signal_cond_waiter(*this,*head);}
        else while(auto head=cond_head(*this,int(r[0])))signal_cond_waiter(*this,*head);
    }
    else if(n=="sceKernelSignalCondTo"){
        // ThreadMgr 3.74 0x8102da44 -> 0x810206e0: thread 0 0x80028022; unknown cond 0xC00281A1; unknown thread 0xC0028021;
        // the caller 0x80028022; a waiting target wakes with 0. A target not waiting returns 0x80028022 or 0 by the
        // process SDK version (0xCAE820B2), which is not modelled.
        auto target=threads.find(int(r[1]));
        if(!r[1])result=0x80028022u;
        else if(own_cond(*this,c,r[0])==kernel_objects->conds.end())result=0xc00281a1u;
        else if(target==threads.end()||target->second.state==Thread::exited)result=0xc0028021u;
        else if(int(r[1])==current)result=0x80028022u;
        else{
            auto waiter=kernel_objects->cond_waiters.find(int(r[1]));
            if(waiter==kernel_objects->cond_waiters.end()||waiter->second.cond!=int(r[0])||waiter->second.signalled||waiter->second.expired)
                fault(r[15],im.nid,"SignalCondTo a thread that is not waiting depends on the process SDK version");
            signal_cond_waiter(*this,target->second);
        }
    }
    else if(n=="sceKernelDeleteCond"){
        // ThreadMgr 3.74 0x8102d8a8: a non-cond UID 0xC00281A1; closing the last reference runs the destroy hook 0x8101f8b0,
        // which wakes cond waiters with 0x800281A4 (without the mutex).
        auto cond=own_cond(*this,c,r[0]);
        if(cond==kernel_objects->conds.end())result=0xc00281a1u;
        else if(std::any_of(kernel_objects->cond_waiters.begin(),kernel_objects->cond_waiters.end(),[&](auto& w){return w.second.cond==cond->first;}))
            fault(r[15],im.nid,"deleting a cond with waiters is not modelled");
        else kernel_objects->conds.erase(cond);
    }
    else if(n=="sceKernelCreateLwMutex"||n=="__sceKernelCreateLwMutex"){
        uint32_t count=n=="sceKernelCreateLwMutex"?r[3]:read(r[3],4),option=n=="sceKernelCreateLwMutex"?read(r[13],4):read(r[3]+4,4);
        if(r[0]%8||(r[2]&~0x2002u)||count>0x7fffffffu||(!(r[2]&2)&&count>1)||lwmutexes.contains(r[0]))fault(r[15],im.nid,"lwmutex alignment/attributes/count unsupported");
        // ThreadMgr 3.74 0x8102af58 copies only the option's size word; core 0x81022384 rejects a size above 4
        // with 0x8002000b, before the count and name checks, and reads nothing else from it.
        // ThreadMgr 3.74 core 0x81022330: a NULL name is 0x80020006 (0x810227a0) after the work-area, attribute, option and
        // count checks; the name is copied with a 0x20-byte strncpy from user (0x81022528) into obj+0x40 and obj+0x5f is
        // cleared, so a longer or empty name is kept, truncated to 31 characters.
        if(option&&read(option,4)>4)result=0x8002000bu;
        else if(!r[1])result=0x80020006u;
        else{
        for(uint32_t i=0;i<0x20&&read(r[1]+i,1);i++){}
        int uid=next_id++;std::memset(ptr(r[0],32,true),0,32);write(r[0],count?uint32_t(current):0,4);write(r[0]+8,count,4);write(r[0]+12,r[2],4);write(r[0]+16,uint32_t(uid),4);lwmutexes[r[0]]=uid;
        }
    }
    else if(n=="sceKernelLockLwMutex"||n=="sceKernelUnlockLwMutex"){
        auto a=r[0];auto found=lwmutexes.find(a);if(found==lwmutexes.end()||read(a+16,4)!=uint32_t(found->second)||!r[1]||r[1]>0x7fffffffu||read(a+4,4))fault(r[15],im.nid,"invalid or contended lwmutex work area");
        auto owner=read(a,4),count=read(a+8,4),attributes=read(a+12,4);
        if(n=="sceKernelLockLwMutex"){if((owner&&(owner!=uint32_t(current)||!(attributes&2)))||(!(attributes&2)&&r[1]!=1)||uint64_t(count)+r[1]>0x7fffffff)fault(r[15],im.nid,"lwmutex contention/recursive count unsupported");write(a,uint32_t(current),4);write(a+8,count+r[1],4);}
        else{if(owner!=uint32_t(current)||r[1]>count)fault(r[15],im.nid,"lwmutex ownership/count mismatch");count-=r[1];write(a+8,count,4);if(!count)write(a,0,4);}
    }
    else if(n=="sceKernelDeleteLwMutex"||n=="_sceKernelDeleteLwMutex"){
        auto found=lwmutexes.find(r[0]);
        if(found==lwmutexes.end()||read(r[0]+16,4)!=uint32_t(found->second))fault(r[15],im.nid,"unknown lwmutex deletion");
        if(read(r[0]+4,4))fault(r[15],im.nid,"lwmutex deletion needs unimplemented waiter wakeup");
        for(const auto& [work,condition]:kernel_objects->lwconds)if(condition.mutex_uid==uint32_t(found->second))fault(r[15],im.nid,"lwmutex deletion with attached conditions is not implemented");
        lwmutexes.erase(found);
    }
    else if(n=="sceKernelCreateLwCond"||n=="_sceKernelCreateLwCond"){
        uint32_t mutex=r[3],option;
        if(n=="_sceKernelCreateLwCond"){ptr(r[3],16);mutex=read(r[3],4);option=read(r[3]+4,4);}
        else option=read(r[13],4);
        if(!r[0]||r[0]%4||(r[2]&~0x2000u)||kernel_objects->lwconds.contains(r[0]))fault(r[15],im.nid,"unsupported lwcond work area/attributes");
        if(option&&read(option,4)>4)fault(r[15],im.nid,"extended lwcond options are not implemented");
        auto found=lwmutexes.find(mutex);
        if(found==lwmutexes.end()||read(mutex+16,4)!=uint32_t(found->second))fault(r[15],im.nid,"lwcond requires a live registered lwmutex");
        // ThreadMgr 3.74 0x8102dd56 rejects a null name (0x8102dd96). Its
        // StrncpyFromUser at 0x8102dd5c copies at most 32 bytes, not an
        // unrestricted string. An empty or longer label is not a creation error.
        if(!r[1])result=0x80020006u;
        else{
            std::string name;
            for(unsigned i=0;i<32;i++){
                const auto byte=read(r[1]+i,1);
                if(!byte)break;
                if(i<31)name.push_back(char(byte));
            }
            auto output=ptr(r[0],16,true);
            if(kernel_objects->lwconds.size()>=2048)fault(r[15],im.nid,"lwcond process object budget exhausted");
            uint32_t uid=uint32_t(next_id++);
            kernel_objects->lwconds.emplace(r[0],KernelObjects::LwCond{name,r[2],mutex,uint32_t(found->second),uid});
            std::memset(output,0,16);write(r[0],uid,4);write(r[0]+4,uint32_t(found->second),4);
        }
    }
    else if(n=="sceKernelDeleteLwCond"||n=="_sceKernelDeleteLwCond"){
        if(!r[0])result=0x80020006u;
        else{
            ptr(r[0],16);auto uid=read(r[0],4);auto found=kernel_objects->lwconds.find(r[0]);
            if(found==kernel_objects->lwconds.end()||uid!=found->second.uid){
                for(const auto& [work,condition]:kernel_objects->lwconds)if(uid==condition.uid)fault(r[15],im.nid,"copied lwcond work areas are not implemented");
                result=0xc00281c1u;
            }else{ptr(r[0],16,true);kernel_objects->lwconds.erase(found);write(r[0],0xffffffffu,4);write(r[0]+4,0xffffffffu,4);}
        }
    }
    else if(n=="sceKernelCreateSema"||n=="_sceKernelCreateSema"){
        // ThreadMgr 3.74 0x8102a648 copies the option size first. The name
        // helper 0x8102c478 requires a terminator only for published names.
        uint32_t maximum=r[3],options;
        if(n=="_sceKernelCreateSema"){ptr(r[3],16);maximum=read(r[3],4);options=read(r[3]+4,4);}else options=read(r[13],4);
        const uint32_t option_size=options?read(options,4):0;
        auto name=kernel_name(*this,r[0]);
        if(name.null)result=0x80020006u;
        else if((r[1]&0x80)&&!name.terminated)result=0xc0024002u;
        // User checks at 0x810120e8 and 0x81011fdc, in firmware order.
        else if(r[1]&~0x2080u)result=0x8002000eu;
        else if(r[2]>maximum||!maximum||maximum>0x7fffffffu)result=0x8002000fu;
        else if(option_size>4)result=0x8002000bu;
        else{
            if((r[1]&0x80)&&find_published(*this,name.text).first!=PublishedClass::none)
                fault(r[15],im.nid,"duplicate published semaphore name requires namespace lifetime support");
            int uid=next_id++;semaphores.emplace(uid,Semaphore{name.text,r[1],int(r[2]),int(r[2]),int(maximum)});
            kernel_objects->semaphore_creators.insert(uid);result=uint32_t(uid);
        }
    }
    else if(n=="sceKernelOpenMsgPipe"||n=="sceKernelOpenSema"||n=="sceKernelOpenEventFlag"||n=="sceKernelOpenMutex"){
        // ThreadMgr 3.74 sceKernelOpenMsgPipe 0x81016340 and sceKernelOpenSema 0x8102d468 over the SysMem
        // published lookup: null 0x80020006, no terminator in 32 bytes 0xc0024002, absent or unpublished
        // 0x8002450a, another class 0x80024508 (pipe) or 0x80028002 (semaphore; sceKernelOpenEventFlag 0x8102d1a8
        // and sceKernelOpenMutex 0x8102d670 have the same shape), open count 0x8002450c from
        // 0xf0 without a creator limit, otherwise a new handle (PUID flag 0x80000) of the same object in any process.
        const bool pipe=n=="sceKernelOpenMsgPipe",flag=n=="sceKernelOpenEventFlag",mutex=n=="sceKernelOpenMutex";
        auto name=kernel_name(*this,r[0]);auto [kind,uid]=find_published(*this,name.text);
        const auto wanted=pipe?PublishedClass::message_pipe:flag?PublishedClass::event_flag:mutex?PublishedClass::mutex:PublishedClass::semaphore;
        if(name.null)result=0x80020006u;
        else if(!name.terminated)result=0xc0024002u;
        else if(kind==PublishedClass::none)result=0x8002450au;
        else if(kind!=wanted)result=pipe?0x80024508u:0x80028002u;
        else if(kernel_objects->orphaned_objects.contains(uid))fault(r[15],im.nid,"opening an object whose creator ended is not audited");
        else{
            // Creation accepts no options, so neither the creator's open limit nor the pipe's ACMgr
            // requirement (obj+0x68 bit 0) is set. The pipe open notification 0x8101df14 has no observer.
            uint32_t& opens=object_opens(*this,uid);
            if(opens>=0xf0)result=0x8002450cu;
            else{
                const int handle=next_id++;++opens;result=uint32_t(handle);
                (pipe?kernel_objects->message_pipe_handles:flag?kernel_objects->event_flag_handles:mutex?kernel_objects->mutex_handles:kernel_objects->semaphore_handles).emplace(handle,uid);
            }
        }
    }
    else if(n=="sceKernelCloseMsgPipe"||n=="sceKernelCloseSema"||n=="sceKernelCloseEventFlag"||n=="sceKernelCloseMutex"){
        // ThreadMgr 3.74 0x8102bfe0 / 0x8102c2bc / 0x8102c228 / 0x8102c350: a handle carrying PUID flag 0x80000 (from an
        // open) is released through kscePUIDClose, which drops the object's open count.
        const bool pipe=n=="sceKernelCloseMsgPipe",flag=n=="sceKernelCloseEventFlag",mutex=n=="sceKernelCloseMutex";
        auto& handles=pipe?kernel_objects->message_pipe_handles:flag?kernel_objects->event_flag_handles:mutex?kernel_objects->mutex_handles:kernel_objects->semaphore_handles;
        auto opened=handles.find(int(r[0]));
        if(opened==handles.end())fault(r[15],im.nid,"closing a handle that was not opened by name is not audited");
        close_object(*this,opened->second);
        handles.erase(opened);
    }
    else if(n=="sceKernelRegisterProcessTerminationCallback"||n=="sceKernelUnregisterProcessTerminationCallback"){
        // ProcessMgr 3.74 0x81006b18 / 0x81006b24 -> 0x81000d44: pid or callback 0 is 0x80020005, an unknown
        // process 0x80029001 (0x81000838), a handle of another class 0x80020005. Registration pushes the
        // callback onto the target's list with no permission, duplicate or count check; unregistration
        // removes the first match (0x80029005 when none). finish_process_end notifies the rest.
        auto process=kernel_objects->processes.find(int(r[0]));
        if(!r[0]||!r[1])result=0x80020005u;
        else if(r[0]==0x10005u)fault(r[15],im.nid,"kernel process termination callbacks are not audited");
        else if(process==kernel_objects->processes.end())result=0x80029001u;
        else if(!kernel_objects->callbacks.contains(int(r[1]))){
            if(r[1]>=uint32_t(next_id))fault(r[15],im.nid,"handle translation errors for unknown callback handles are not audited");
            result=0x80020005u;
        }
        else{
            auto& list=process->second.termination_callbacks;
            if(n=="sceKernelRegisterProcessTerminationCallback")list.insert(list.begin(),int(r[1]));
            else if(auto found=std::find(list.begin(),list.end(),int(r[1]));found!=list.end())list.erase(found);
            else result=0x80029005u;
        }
    }
    else if(n=="sceKernelGetMsgPipeCreatorId"){
        // ThreadMgr 3.74 0x8102db04: name copy without the length flag, the published lookup 0x81016460,
        // and obj+0x64, which CreateMsgPipe 0x8101604c sets to the creating process id.
        auto name=kernel_name(*this,r[0]);auto [kind,uid]=find_published(*this,name.text);
        if(name.null)result=0x80020006u;
        else if(!name.terminated)fault(r[15],im.nid,"unterminated message pipe name lookup is not audited");
        else if(kind==PublishedClass::none)result=0x8002450au;
        else if(kind!=PublishedClass::message_pipe)fault(r[15],im.nid,"creator lookup of another published class is not audited");
        else result=kernel_objects->message_pipes.at(uid).creator;
    }
    else if(n=="sceKernelWaitSema"||n=="_sceKernelWaitSema"||n=="_sceKernelWaitSemaCB"){
        // ThreadMgr 3.74 checks need > 0, the UID, then need <= maximum before waiting.
        auto waiter=kernel_objects->sema_waiters.find(current);
        if(waiter!=kernel_objects->sema_waiters.end()){
            auto ended=waiter->second;
            if(!ended.granted&&!ended.expired)fault(r[15],im.nid,"semaphore waiter resumed without a grant, expiry or callback wake");
            kernel_objects->sema_waiters.erase(waiter);
            if(ended.deadline)write(ended.timeout_address,ended.expired?0:ended.remaining,4);
            const uint32_t status=ended.expired?0x80028005u:0;
            if(ended.callbacks)finish_after_callbacks(*this,c,status);else finish_service(c,status);
        }
        else{
            // _sceKernelWaitSema 0x8102a710 copies the timeout in before anything else and back out on
            // every exit (unchanged unless the wait blocked); the core computes the deadline after its checks.
            uint32_t timeout=0;if(r[2]){ptr(r[2],4);timeout=read(r[2],4);}
            if(int32_t(r[1])<=0)result=0x8002000fu;
            else if(!semaphores.contains(semaphore_uid(*this,r[0])))result=0xc0028101u;
            else if(r[1]>uint32_t(semaphores.at(semaphore_uid(*this,r[0])).maximum))result=0x8002000fu;
            else{wait_semaphore(*this,c,semaphore_uid(*this,r[0]),r[1],n=="_sceKernelWaitSemaCB",r[2],microseconds+timeout);}
        }
    }
    else if(n=="sceKernelDeleteSema"||n=="sceKernelSignalSema"||n=="sceKernelPollSema"){
        const int uid=semaphore_uid(*this,r[0]);auto found=semaphores.find(uid);
        bool waiters=std::any_of(kernel_objects->sema_waiters.begin(),kernel_objects->sema_waiters.end(),[&](auto& w){return w.second.sema==uid&&!w.second.granted&&!w.second.expired;});
        if(found==semaphores.end())result=0xc0028101u;
        else if(n=="sceKernelDeleteSema"){if(uid!=int(r[0])||found->second.opens)fault(r[15],im.nid,"deleting an opened semaphore is not audited");if(waiters)fault(r[15],im.nid,"semaphore deletion with waiters is not implemented");kernel_objects->semaphore_creators.erase(uid);semaphores.erase(found);}
        else{
            auto& object=found->second;
            if(!r[1]||r[1]>0x7fffffffu)fault(r[15],im.nid,"semaphore token request outside supported range");
            if(n=="sceKernelSignalSema"){
                if(uint64_t(object.count)+r[1]>uint32_t(object.maximum))result=0x80028103u;
                else{
                    object.count+=int(r[1]);grant_semaphore(*this,found->first);
                }
            }else if(waiters)fault(r[15],im.nid,"semaphore poll with queued waiters is not audited");
            else if(r[1]>uint32_t(object.count))result=0x80028102u;
            else object.count-=int(r[1]);
        }
    }
    else if(n=="sceKernelCreateMsgPipe"||n=="_sceKernelCreateMsgPipeWithLR"){
        auto name=string(r[0]);uint32_t size=r[3],options=0,caller=r[14];
        if(n=="_sceKernelCreateMsgPipeWithLR"){ptr(r[3],16);size=read(r[3],4);options=read(r[3]+4,4);caller=read(r[3]+8,4);}
        else options=read(r[13],4);
        uint64_t capacity=(uint64_t(size)+4095)&~4095ull;
        // ThreadMgr 3.74 core 0x81015d10 accepts user attributes within 0x98f (0x81015d52). Only obj[0x20] keeps them:
        // 0x01/0x02 order the queues, 0x80 publishes the name, 0x100 auto-clears kernel event bits (event API only)
        // and nothing in ThreadMgr reads 0x04/0x08. SceNetCtl's "SceNetAdhocAuthMbx" uses 0x10c.
        if(name.empty()||name.size()>31||r[1]!=0x40||(r[2]&~0x98fu)||options||!capacity||capacity>128*1024*1024||kernel_objects->pipe_bytes+capacity>128*1024*1024)
            fault(r[15],im.nid,"message pipe name/type/attributes/options/allocation outside supported contract");
        if(r[2]&0x80)for(auto&[uid,existing]:kernel_objects->message_pipes)if((existing.attributes&0x80)&&existing.name==name)
            fault(r[15],im.nid,"duplicate published message pipe name requires namespace lifetime support");
        KernelObjects::MessagePipe pipe{name,r[1],r[2],process_id(*this,c),caller,std::vector<uint8_t>(size_t(capacity))};
        int uid=next_id++;kernel_objects->message_pipes.emplace(uid,std::move(pipe));kernel_objects->pipe_bytes+=uint32_t(capacity);result=uint32_t(uid);
    }
    else if(n=="_sceKernelSendMsgPipeVector"||n=="_sceKernelTrySendMsgPipeVector"||n=="_sceKernelTryReceiveMsgPipeVector"||n=="_sceKernelReceiveMsgPipeVector"||
            n=="_sceKernelReceiveMsgPipeVectorCB"){
        // ThreadMgr 3.74 syscalls 0x8102ac94 / 0x8102ad2c / 0x8102ae0c / 0x8102ad74: copy 16 option bytes {mode, pResult,
        // pTimeout}, translate the handle (0xc0028221), then the cores 0x81013dfc (send), 0x810165e8 (try send),
        // 0x81016d30 (try receive) and 0x8101456c (receive). The pipe is a byte ring (obj+0x38): WAIT_ALL (bit 0) needs the
        // whole request, ASAP takes what is there, and receive bit 0x100 peeks.
        // A blocking receive drains the ring into its vectors, writes *pResult, and returns once WAIT_ALL is complete or
        // ASAP got anything; otherwise it queues with what it has (pipe+0x5c == 2). A sender first serves the queued
        // receivers in order (sender -> receiver, updating their *pResult; a short WAIT_ALL receiver stays queued, the
        // others wake with 0), then puts the rest in the ring. So the ring is empty while receivers wait. Queued senders
        // (a send that would block) are not modelled and stop.
        // _sceKernelReceiveMsgPipeVectorCB (0x8102adc0) runs the thread's pending callbacks first, then receives as above.
        const bool callbacks=n=="_sceKernelReceiveMsgPipeVectorCB";
        const bool receive=n=="_sceKernelTryReceiveMsgPipeVector"||n=="_sceKernelReceiveMsgPipeVector"||callbacks,send=!receive;
        const bool blocking=n=="_sceKernelSendMsgPipeVector"||n=="_sceKernelReceiveMsgPipeVector"||callbacks;
        auto& receivers=kernel_objects->pipe_receivers;
        auto queued=[&](int uid){
            std::vector<int> ids;for(auto& [id,w]:receivers)if(w.pipe==uid&&!w.woken&&!w.expired&&!w.callback_woken)ids.push_back(id);
            const bool priority=kernel_objects->message_pipes.at(uid).attributes&2;
            std::sort(ids.begin(),ids.end(),[&](int a,int b){auto& x=receivers.at(a);auto& y=receivers.at(b);
                return priority&&x.priority!=y.priority?x.priority<y.priority:x.sequence<y.sequence;});
            return ids;
        };
        // Copy into a receiver's vectors from its position on.
        auto deliver=[&](KernelObjects::PipeReceiver& w,uint32_t count,const std::function<uint8_t()>& next){
            for(uint32_t left=count;left;){
                while(w.index<w.parts.size()&&w.offset>=w.parts[w.index].second){w.index++;w.offset=0;}
                const auto [base,size]=w.parts.at(w.index);
                const auto run=std::min(left,size-w.offset);
                if(uint64_t(base)+w.offset+run>0x100000000ull)fault(r[15],base,"wrapping message pipe destination");
                if(w.process==kernel_objects->memory_process){
                    for(uint32_t i=0;i<run;i++)write(base+w.offset+i,next(),1);
                }else{
                    auto out=process_destination(*this,w.process,base+w.offset,run);
                    for(uint32_t i=0;i<run;i++)out[i]=next();
                }
                w.offset+=run;left-=run;
            }
            w.remaining-=count;
            if(w.result_address){
                const auto amount=w.total-w.remaining;
                std::memcpy(process_destination(*this,w.process,w.result_address,4),&amount,4);
            }
        };
        auto waiting=receivers.find(current);
        bool resumed=false;
        if(receive&&blocking&&waiting!=receivers.end()){
            auto ended=waiting->second;receivers.erase(waiting);
            if(!ended.callback_woken){
                if(!ended.woken&&!ended.expired)fault(r[15],im.nid,"pipe receiver resumed without delivery or expiry");
                if(ended.timeout_address)write(ended.timeout_address,ended.expired?0:ended.left,4);
                const uint32_t status=ended.expired?0x80028005u:0;
                if(ended.callbacks)finish_after_callbacks(*this,c,status);else finish_service(c,status);
                resumed=true;
            }
        }
        // Pending callbacks run with the PC on the import stub, so their return re-enters this receive.
        if(resumed||(callbacks&&run_callback(*this,c,[](Machine& m,Cpu&,int){m.service_redirected=true;}))){}
        else{
        ptr(r[3],16);const uint32_t mode=read(r[3],4),result_address=read(r[3]+4,4),timeout=read(r[3]+8,4);
        auto opened=kernel_objects->message_pipe_handles.find(int(r[0]));
        const int uid=opened==kernel_objects->message_pipe_handles.end()?int(r[0]):opened->second;
        auto found=kernel_objects->message_pipes.find(uid);
        const uint32_t allowed=blocking?(send?0x11u:0x111u):send?0x1u:0x101u;
        if(found==kernel_objects->message_pipes.end()||
           (opened==kernel_objects->message_pipe_handles.end()&&found->second.creator!=process_id(*this,c)))result=0xc0028221u;
        else if(!r[1])result=0x80020006u;
        else if(!r[2])result=0x8002000fu;
        else if(mode&~allowed)result=0x80020010u;
        else if(mode&0x10)fault(r[15],im.nid,"asynchronous message pipe transfers are not implemented");
        else{
            auto& pipe=found->second;const uint32_t capacity=uint32_t(pipe.buffer.size());
            uint32_t timeout_value=0;if(blocking&&timeout){ptr(timeout,4);timeout_value=read(timeout,4);}
            uint64_t total=0;std::vector<std::pair<uint32_t,uint32_t>> parts;
            for(uint32_t i=0;i<r[2]&&!result;i++){
                ptr(r[1]+i*8,8);const uint32_t address=read(r[1]+i*8,4),size=read(r[1]+i*8+4,4);
                if(!address)result=0x80020006u;
                else if(size>capacity||(total+=size)>capacity)result=0x8002000bu;
                else parts.emplace_back(address,size);
            }
            const auto queue=queued(uid);
            if(!queue.empty()&&pipe.used)fault(r[15],im.nid,"message pipe ring holds data while receivers wait");
            if(result){}
            else if(send){
                uint64_t wanting=0;for(int id:queue)wanting+=receivers.at(id).remaining;
                const uint32_t to_receivers=uint32_t(std::min<uint64_t>(total,wanting)),leftover=uint32_t(total)-to_receivers,free=capacity-pipe.used;
                const uint32_t to_ring=(mode&1)?(free>=leftover?leftover:0):std::min(free,leftover);
                const bool done=(mode&1)?to_receivers+to_ring==total:(!total||to_receivers+to_ring);
                if(!done){
                    if(blocking)fault(r[15],im.nid,"message pipe send must wait for room; queued senders are not modelled");
                    result=0x80028222u;
                }else{
                    size_t part=0;uint32_t offset=0;
                    auto next=[&]{while(offset>=parts[part].second){part++;offset=0;}return uint8_t(read(parts[part].first+offset++,1));};
                    uint32_t left=to_receivers;
                    for(int id:queue){
                        if(!left)break;
                        auto& w=receivers.at(id);const uint32_t count=std::min(left,w.remaining);deliver(w,count,next);left-=count;
                        if((w.mode&1)&&w.remaining)break; // stays queued, partially served
                        auto& thread=threads.at(id);w.woken=true;thread.state=Thread::ready;
                        if(w.deadline){w.left=uint32_t(w.deadline>microseconds?w.deadline-microseconds:0);thread.wake=0;}
                    }
                    uint32_t at=(pipe.head+pipe.used)%capacity;
                    for(uint32_t i=0;i<to_ring;i++){pipe.buffer[at]=next();at=(at+1)%capacity;}
                    pipe.used+=to_ring;
                    if(result_address){ptr(result_address,4,true);write(result_address,to_receivers+to_ring,4);}
                }
            }
            else{
                KernelObjects::PipeReceiver w{uid,mode,parts,uint32_t(total),uint32_t(total),result_address,blocking?threads.at(current).priority:0,blocking?kernel_objects->lw_sequence++:0};
                w.process=kernel_objects->memory_process;
                bool must_queue=false;
                if(!queue.empty()){
                    // A queued receiver is ahead: TryReceive fails (0x80028223) and Receive queues behind it, unless attribute 0x2
                    // lets a strictly higher priority caller pass an unserved head (pipe+0x4c clear).
                    auto& head=receivers.at(queue.front());
                    if((pipe.attributes&2)&&head.remaining==head.total&&threads.at(current).priority<head.priority)
                        fault(r[15],im.nid,"priority receive bypass of queued receivers is not modelled");
                    if(!blocking)result=0x80028223u;else must_queue=true;
                }
                else{
                    // TryReceive WAIT_ALL moves all or nothing; Receive always takes what the ring holds.
                    const uint32_t take=(mode&1)&&!blocking?(pipe.used>=total?uint32_t(total):0):std::min<uint32_t>(pipe.used,uint32_t(total));
                    if(!blocking&&total&&!take)result=0x80028223u;
                    else{
                        uint32_t at=pipe.head;
                        deliver(w,take,[&]{const uint8_t byte=pipe.buffer[at];at=(at+1)%capacity;return byte;});
                        if(!(mode&0x100)){pipe.used-=take;pipe.head=at;}
                        if(!total&&result_address){ptr(result_address,4,true);write(result_address,0,4);}
                        must_queue=blocking&&total&&((mode&1)?w.remaining>0:take==0);
                    }
                }
                if(must_queue&&!result){
                    if(mode&0x100)fault(r[15],im.nid,"a queued peeking receiver re-reads sender data; not modelled");
                    if(timeout&&!timeout_value)fault(r[15],im.nid,"zero pipe timeout depends on the unaudited deadline helper 0x8101ade0");
                    if(result_address){ptr(result_address,4,true);write(result_address,w.total-w.remaining,4);}
                    w.timeout_address=timeout;w.deadline=timeout?microseconds+timeout_value:0;w.callbacks=callbacks;
                    auto& thread=threads.at(current);if(timeout)thread.wake=w.deadline;
                    receivers[current]=std::move(w);thread.state=Thread::waiting;c.exclusive=false;service_redirected=true;
                }
            }
        }
        }
    }
    else if(n=="sceKernelDeleteMsgPipe"||n=="sceKernelGetMsgPipeInfo"||n=="_sceKernelGetMsgPipeInfo"){
        auto found=kernel_objects->message_pipes.find(int(r[0]));
        if(found!=kernel_objects->message_pipes.end()&&found->second.creator!=process_id(*this,c))found=kernel_objects->message_pipes.end();
        if(kernel_objects->message_pipe_handles.contains(int(r[0]))||(n=="sceKernelDeleteMsgPipe"&&found!=kernel_objects->message_pipes.end()&&found->second.opens))
            fault(r[15],im.nid,"info or deletion through an opened message pipe is not audited");
        if(found==kernel_objects->message_pipes.end())result=0xc0028221u;
        else if(n=="sceKernelDeleteMsgPipe"&&std::any_of(kernel_objects->pipe_receivers.begin(),kernel_objects->pipe_receivers.end(),[&](auto& w){return w.second.pipe==found->first;}))
            fault(r[15],im.nid,"deleting a message pipe with queued receivers is not modelled");
        else if(n=="sceKernelDeleteMsgPipe"){kernel_objects->pipe_bytes-=uint32_t(found->second.buffer.size());kernel_objects->message_pipes.erase(found);}
        else{
            uint32_t size;
            if(n=="_sceKernelGetMsgPipeInfo"){ptr(r[2],8);size=read(r[2],4);}else size=read(r[1],4);
            if(size!=60)fault(r[15],im.nid,"partial message pipe info layout is not implemented");
            // An unpublished pipe's attributes may have gained 0x4000 from the creating thread (thread[0xa8] bit 14), not audited.
            if(!(found->second.attributes&0x80))fault(r[15],im.nid,"info of an unpublished message pipe is not audited");
            auto& pipe=found->second;std::memset(ptr(r[1],60,true),0,60);write(r[1],60,4);write(r[1]+4,r[0],4);
            std::memcpy(ptr(r[1]+8,uint32_t(pipe.name.size()),true),pipe.name.data(),pipe.name.size());
            write(r[1]+40,pipe.attributes,4);write(r[1]+44,uint32_t(pipe.buffer.size()),4);write(r[1]+48,uint32_t(pipe.buffer.size())-pipe.used,4);
            // 0x810136e4: queued senders at +0x34 and receivers at +0x38.
            write(r[1]+56,uint32_t(std::count_if(kernel_objects->pipe_receivers.begin(),kernel_objects->pipe_receivers.end(),[&](auto& w){return w.second.pipe==found->first&&!w.second.woken&&!w.second.expired&&!w.second.callback_woken;})),4);
        }
    }
    else if(n=="sceKernelCreateEventFlag"||n=="_sceKernelCreateEventFlag"){
        // ThreadMgr 3.74 0x8102a348 copies the option size, 0x8102d150 the name; core 0x8100f714 then checks the user
        // attribute mask and the option size.
        const uint32_t option_size=r[3]?read(r[3],4):0;
        const auto name=kernel_name(*this,r[0]);
        if(name.null)result=0x80020006u;
        else if((r[1]&0x80)&&!name.terminated)result=0xc0024002u;
        else if(r[1]&~0x3080u)result=0x8002000eu;
        else if(option_size>4)result=0x8002000bu;
        else{
            if((r[1]&0x80)&&find_published(*this,name.text).first!=PublishedClass::none)
                fault(r[15],im.nid,"duplicate published event flag name requires namespace lifetime support");
            int uid=next_id++;kernel_objects->event_flags.emplace(uid,KernelObjects::EventFlag{name.text.substr(0,31),r[1],r[2],r[2],process_id(*this,c)});result=uint32_t(uid);
        }
    }
    else return false;
    return true;
}

// Service group 3/9: RTC, callbacks, threads, module open/load/start, kernel lwmutex/lwcond waits, timers, event flags, power and QA flags.
static int create_user_thread(Machine&,uint32_t entry,uint32_t stack_size,int priority,bool dialog,bool bare);
static void reset_thread(Machine&,Thread&);
bool Machine::services_threadmgr_scheduling(Cpu& c,ServiceCall& call){
    PSVN_SERVICE_LOCALS
    if(n=="_sceRtcGetCurrentTick"){
        // RTC 3.74: UTC base tick + system time, copied out as 8 bytes; a null output reaches the kernel check.
        if(!r[0])result=0x80251001u;
        else{
            if(!kernel_objects->rtc_base_tick)fault(r[15],im.nid,"console RTC has no base tick; D11 clock state is required");
            uint64_t tick=*kernel_objects->rtc_base_tick+microseconds;ptr(r[0],8,true);write(r[0],uint32_t(tick),4);write(r[0]+4,uint32_t(tick>>32),4);
        }
    }
    else if(im.library==0x2dd91812u&&n.starts_with("sceKernelLibc")&&n!="sceKernelLibcClock"){
        // ProcessMgr 3.74 0x81006c38..0x81006e24 hand these to the table SceRtc registers (0x810079e0). The time is unsigned
        // seconds since 1970; the 9-word tm holds the full year, a month from 0 and a day of the year from 0.
        auto& k=*kernel_objects;
        constexpr uint64_t epoch=62135596800000000ull;
        const int zone=k.rtc_time_zone_minutes+k.rtc_dst_minutes;
        auto now=[&]{if(!k.rtc_base_tick)fault(r[15],im.nid,"console RTC has no base tick; D11 clock state is required");return *k.rtc_base_tick+microseconds;};
        auto store=[&](uint32_t at,uint64_t tick){
            const auto date=sce_datetime(tick);uint16_t field[6];std::memcpy(field,date.data(),sizeof field);
            const uint64_t day=tick/86400000000ull;
            uint64_t first=day;for(auto probe=sce_datetime(first*86400000000ull);probe[0]==date[0]&&probe[1]==date[1]&&first;probe=sce_datetime(first*86400000000ull))first--;
            const uint32_t words[9]={field[5],field[4],field[3],field[2],field[1]-1u,field[0],uint32_t((day+1)%7),uint32_t(day-first-1),k.rtc_dst_minutes?1u:0u};
            std::memcpy(ptr(at,sizeof words,true),words,sizeof words);
        };
        result=0;
        if(n=="sceKernelLibcTime"){result=uint32_t((now()-epoch)/1000000);if(r[0])write(r[0],result,4);}
        else if(n=="sceKernelLibcGettimeofday"){
            const auto tick=now()-epoch;
            if(r[0]){ptr(r[0],8,true);write(r[0],uint32_t(tick/1000000),4);write(r[0]+4,uint32_t(tick%1000000),4);}
            if(r[1])std::memset(ptr(r[1],8,true),0,8);
        }
        else if(n=="sceKernelLibcGmtime_r"||n=="sceKernelLibcLocaltime_r"){
            auto tick=r[0]?epoch+uint64_t(read(r[0],4))*1000000:now();
            if(n=="sceKernelLibcLocaltime_r")tick+=uint64_t(int64_t(zone)*60000000);
            if(r[1])store(r[1],tick);
        }
        else if(n=="sceKernelLibcMktime"){
            // 0x810062f0 carries out-of-range fields upwards and returns the normalised local time.
            if(!r[0])result=0x80020005u;
            else{
                std::array<int32_t,9> tm;std::memcpy(tm.data(),ptr(r[0],36),36);
                int64_t month=int64_t(tm[5])*12+tm[4];
                const int64_t year=month>=0?month/12:-((11-month)/12);month-=year*12;
                const int64_t y=year-(month<2),era=(y>=0?y:y-399)/400,yoe=y-era*400,doy=(153*(month<2?month+10:month-2)+2)/5;
                const int64_t days=era*146097+yoe*365+yoe/4-yoe/100+doy-306; // days from 0001-01-01 to the first of the month
                const int64_t local=(((days+tm[3]-1)*24+tm[2])*60+tm[1])*60+tm[0];
                if(year<1||year>9999||local<0||local>=315537897600ll)result=0x80251000u;
                else{
                    store(r[0],uint64_t(local)*1000000);
                    if(r[1])write(r[1],uint32_t(local-int64_t(zone)*60-int64_t(epoch/1000000)),4);
                    if(r[2]){ptr(r[2],8,true);write(r[2],uint32_t(-zone),4);write(r[2]+4,0,4);}
                }
            }
        }
        else fault(r[15],im.nid,"unverified kernel libc time service");
    }
    else if(n=="_sceRtcGetCurrentNetworkTick"||n=="_sceRtcGetCurrentDebugNetworkTick"||
            n=="_sceRtcGetCurrentRetainedNetworkTick"||n=="_sceRtcGetCurrentAdNetworkTick"||n=="_sceRtcGetCurrentGpsTick"){
        // RTC 3.74: the ordinary (0x81001be0) and retained (0x81006984 -> 0x810067c0 ->
        // 0x81001d08) getters share the network valid bit at +0x78. Debug (0x81001ca0)
        // checks +0xf0. Module start clears both and the VshBridge setters are unsupported.
        // Ad (0x810068dc -> 0x810067c8 -> 0x81001d70) can try debug first, then ordinary.
        // GPS (0x810069d8 -> 0x81001ff0) checks +0xc8, which the console without a receiver never sets.
        // All wrappers copy out the 1980 tick even on the unsynchronised error.
        if(!r[0])result=0x80251001u;
        else{ptr(r[0],8,true);write(r[0],0xb3a14000u,4);write(r[0]+4,0x00dddef8u,4);result=0x80251002u;}
    }
    else if(n=="_sceRtcConvertLocalTimeToUtc"||n=="_sceRtcConvertUtcToLocalTime"){
        // RTC 3.74 0x81006c00 -> 0x810025cc -> 0x81004400: utc = local - (time zone + DST)
        // minutes in ticks; 0x81006b8c -> 0x810025a0 adds them instead. A null pointer fails with 0x80251001; the zeroed result is
        // still copied out when only the input tick is null.
        const uint64_t offset=uint64_t(int64_t(kernel_objects->rtc_time_zone_minutes+kernel_objects->rtc_dst_minutes)*60000000);
        uint64_t tick=0;
        if(r[0]){ptr(r[0],8);tick=uint64_t(read(r[0],4))|uint64_t(read(r[0]+4,4))<<32;}
        result=r[0]&&r[1]?0u:0x80251001u;
        if(!result)tick+=n=="_sceRtcConvertUtcToLocalTime"?offset:0-offset;else tick=0;
        if(r[1]){ptr(r[1],8,true);write(r[1],uint32_t(tick),4);write(r[1]+4,uint32_t(tick>>32),4);}
    }
    else if(n=="_sceRtcFormatRFC2822LocalTime"||n=="_sceRtcFormatRFC3339LocalTime"||n=="_sceRtcFormatRFC3339"){
        // RTC 3.74 0x81006c74 -> 0x810055f8: "Www, DD Mon YYYY HH:MM:SS +hhmm" of a UTC tick (null: the current one) in the
        // time zone plus DST; 0x81006d98 -> 0x81005c2c writes "YYYY-MM-DDTHH:MM:SS.cc+hh:mm", with Z for no offset, and
        // 0x81006e28 -> 0x81005f80 takes the caller's minutes instead. A failure still copies out the empty string.
        const bool own=n=="_sceRtcFormatRFC3339",internet=n!="_sceRtcFormatRFC2822LocalTime";
        ptr(r[own?3:2],8);uint64_t tick=0;
        if(r[1]){ptr(r[1],8);tick=uint64_t(read(r[1],4))|uint64_t(read(r[1]+4,4))<<32;}
        if(!r[0])result=0x80251001u;
        else{
            if(!r[1]&&!kernel_objects->rtc_base_tick)fault(r[15],im.nid,"console RTC has no base tick; D11 clock state is required");
            if(!r[1])tick=*kernel_objects->rtc_base_tick+microseconds;
            const int zone=own?int32_t(r[2]):kernel_objects->rtc_time_zone_minutes+kernel_objects->rtc_dst_minutes;
            tick+=uint64_t(int64_t(zone)*60000000);
            std::string text;
            if(zone<-1439||zone>1439||int64_t(tick)<0)result=0x80251000u;
            else{
                const auto date=sce_datetime(tick);auto field=[&](unsigned i){return unsigned(date[2*i]|date[2*i+1]<<8);};
                char line[48];const char sign=zone<0?'-':'+';const int hours=std::abs(zone)/60,minutes=std::abs(zone)%60;
                if(internet){
                    const int length=std::snprintf(line,sizeof line,"%04u-%02u-%02uT%02u:%02u:%02u.%02u",field(0),field(1),field(2),
                        field(3),field(4),field(5),unsigned(tick%1000000/10000));
                    if(zone)std::snprintf(line+length,sizeof line-size_t(length),"%c%02d:%02d",sign,hours,minutes);
                    else std::snprintf(line+length,sizeof line-size_t(length),"Z");
                }else std::snprintf(line,sizeof line,"%.3s, %02u %.3s %04u %02u:%02u:%02u %c%02d%02d",&"SunMonTueWedThuFriSat"[(tick/86400000000ull+1)%7*3],
                    field(2),&"JanFebMarAprMayJunJulAugSepOctNovDec"[(field(1)-1)*3],field(0),field(3),field(4),field(5),sign,hours,minutes);
                text=line;result=0;
            }
            std::memcpy(ptr(r[0],uint32_t(text.size()+1),true),text.c_str(),text.size()+1);
        }
    }
    else if(n=="sceRtcGetAccumulativeTime"){
        // RTC 3.74 0x81002490: the Syscon RTC counter read at boot plus the system time since. 0x81000ed8 keeps the sum
        // when the clock is set.
        if(!kernel_objects->rtc_counter)fault(r[15],im.nid,"console RTC has no counter; D11 clock state is required");
        const uint64_t time=*kernel_objects->rtc_counter+microseconds;result=uint32_t(time);r[1]=uint32_t(time>>32);
    }
    else if(n=="_sceRtcGetCurrentClockLocalTime"||n=="_sceRtcGetCurrentClock"){
        // RTC 3.74: base tick + system time + (time zone + DST) minutes, copied out as a 16-byte SceDateTime.
        // _sceRtcGetCurrentClock (0x81006ad4 -> 0x81002318) adds the caller's minutes instead.
        const int minutes=n=="_sceRtcGetCurrentClock"?int(r[1]):kernel_objects->rtc_time_zone_minutes+kernel_objects->rtc_dst_minutes;
        if(!r[0])result=0x80251001u;
        else{
            if(!kernel_objects->rtc_base_tick)fault(r[15],im.nid,"console RTC has no base tick; D11 clock state is required");
            uint64_t tick=*kernel_objects->rtc_base_tick+microseconds+uint64_t(int64_t(minutes)*60000000);
            const auto date=sce_datetime(tick);std::memcpy(ptr(r[0],16,true),date.data(),16);
        }
    }
    else if(n=="sceKernelCreateCallback"){
        // ThreadMgr 3.74: null name, then nonzero attributes, then a non-executable function are rejected.
        bool executable=std::any_of(memory.begin(),memory.end(),[&](auto& m){return (m.flags&5)==5&&(r[2]&~1u)>=m.base&&(r[2]&~1u)<m.base+m.size;});
        if(!r[0])result=0x80020006u;
        else if(r[1])result=0x8002000eu;
        else if(!r[2]||!executable)result=0x80020006u;
        else{auto name=string(r[0]);name.resize(std::min<std::size_t>(name.size(),31));
            int uid=next_id++;kernel_objects->callbacks.emplace(uid,KernelObjects::Callback{name,r[2],r[3],current});result=uint32_t(uid);}
    }
    else if(im.library==0x859a24b1u&&im.nid==0xd469676bu&&n=="sceKernelDeleteCallback"){
        // ThreadMgr 3.74 0x8102c678 translates the caller's PUID. The core
        // 0x8100c700 invalidates the callback even when it is running.
        // run_callback keeps its own continuation until the guest returns.
        auto& k=*kernel_objects;
        auto cb=k.callbacks.find(int(r[0]));
        if(cb==k.callbacks.end()||!k.thread_process.contains(cb->second.thread)||
           k.thread_process.at(cb->second.thread)!=int(process_id(*this,c)))result=0xc00280a1u;
        else k.callbacks.erase(cb);
    }
    else if(im.library==0x859a24b1u&&im.nid==0xa4683592u&&n=="sceKernelNotifyCallback"){
        // ThreadMgr 3.74 0x8102c698 -> 0x8100c820, the routine that kernel drivers reach too.
        auto& k=*kernel_objects;const auto cb=k.callbacks.find(int(r[0]));
        if(cb==k.callbacks.end()||!k.thread_process.contains(cb->second.thread)||
           k.thread_process.at(cb->second.thread)!=int(process_id(*this,c)))result=0xc00280a1u;
        else notify_callback(*this,cb->second,r[1]);
    }
    else if(n=="sceKernelCheckCallback")check_callbacks(*this,c,-1,0);
    else if(n=="sceKernelCreateThreadForUser"){
        // ThreadMgr 3.74: copy the 0x18-byte LibKernel parameters {size, stack, attributes, affinity, option, caller}; names truncate to 31 bytes.
        ptr(r[3],0x18);
        const uint32_t stack=read(r[3]+4,4),attributes=read(r[3]+8,4)|0x80000000u,affinity=read(r[3]+12,4),option=read(r[3]+16,4);
        uint32_t priority=r[2];
        const auto& capability=kernel_objects->processes.at(int(process_id(*this,c))).capability;
        if(!capability)fault(r[15],im.nid,"process has no prepared original SELF capabilities");
        const bool system_program=(*capability)[0]&0x40,system_caller=system_module_address(*this,read(r[3]+20,4));
        // ThreadMgr 3.74 0x8102e7ec copies only the declared bytes. The core
        // zeroes the 0x1c-byte record before copying them (0x810062a8, 0x8100647c).
        // A record without flags, even an empty one, selects the ordinary stack and TLS.
        const uint32_t option_size=option?read(option,4):0;
        // ThreadMgr 3.74 0x81006494..64ea tests bits 1 and 2 of
        // SceKernelThreadOptParam to select uStackMemType and uTLSMemType.
        // Both must name USER_CDIALOG_RW for the paired allocation. A selected USER_RW is the ordinary memory (0x8100649c, 0x810064c8).
        constexpr uint32_t dialog_rw=0x0e20d060,ordinary_rw=0x0c20d060;
        std::array<uint32_t,7> optional{};
        if(option_size>=4&&option_size<=0x1c)std::memcpy(optional.data(),ptr(option,option_size),option_size);
        const bool ordinary=!(optional[1]&~6u)&&(!(optional[1]&2u)||optional[3]==ordinary_rw)&&(!(optional[1]&4u)||optional[4]==ordinary_rw);
        const bool dialog=optional[1]==6&&optional[3]==dialog_rw&&optional[4]==dialog_rw;
        if(option_size>0x1c)result=0x8002000bu;
        else if(dialog&&process_budget!=ProcessBudget::full_game)fault(r[15],option,"no verified common dialog partition");
        else if(option&&!dialog&&!ordinary){
            std::ostringstream text;text<<"unsupported thread creation option"<<std::hex;for(const uint32_t word:optional)text<<' '<<word;
            fault(r[15],option,text.str().c_str());
        }
        else if(affinity&~0xf0000u)result=0x80028025u;
        // ThreadMgr 3.74 0x8100114c: in a full-game budget only common dialog threads may name core 3.
        else if((affinity&0x80000u)&&!dialog&&process_budget==ProcessBudget::full_game)result=0x80028025u;
        // ThreadMgr 3.74 0x81006422: system programs, system modules inside other programs and the programs' own
        // modules each have their own reserved bits. The caller is the LibKernel wrapper's return address.
        else if(attributes&(system_program?0x05785fffu:system_caller?0x797f5fffu:~0x85002000u))result=0x8002000eu;
        // 0x810064b4: only a system module may name the common dialog memory types.
        else if(dialog&&!system_program&&!system_caller)result=0x8002000cu;
        else if(attributes&0x05000000u)fault(r[15],attributes,"unsupported user thread attributes");
        else if(attributes&0x7887a000u)fault(r[15],attributes,"unsupported user thread attributes");
        else if((attributes&0x2000000u)&&!dialog&&kernel_objects->memory_process==1&&kernel_objects->processes.at(1).tls_template.size)
            fault(r[15],attributes,"a thread of the first process without the module TLS template is not implemented");
        else if(!priority)fault(r[15],im.nid,"inherited thread priority is not implemented");
        else if(process_budget==ProcessBudget::unspecified&&(priority&0x10000000u||priority>191))fault(r[15],im.nid,"current process budget descriptor is unspecified");
        else{
            // Only the built-in full-game budget has type 0x1000000 in ProcessMgr 3.74.
            priority=user_priority(process_budget,priority,dialog&&(affinity&0x80000u));
            if(!priority)result=0x80028023u;
            else if(stack>0x2000000u)fault(r[15],stack,"thread stacks above 32 MiB depend on the process SDK version");
            else if(!((stack+0xfffu)&~0xfffu))result=0x80028024u;
            else{
                const auto aligned=(stack+0xfffu)&~0xfffu;
                int id=(dialog||kernel_objects->memory_process!=1)?create_user_thread(*this,r[1],aligned,int(priority),dialog,(attributes&0x2000000u)!=0):
                    create_thread(r[1],aligned,int(priority));
                threads.at(id).state=Thread::dormant;
                // D42: bits 16-18 name user cores 0-2, bit 19 the system core. Zero lets the thread run on any of
                // the user cores (inferred, not hardware-verified).
                if(affinity)threads.at(id).cores=virtual_cores(affinity);
                // ThreadMgr 3.74 0x8100222a: a default mask reads as zero for SDK 2.10 and later. Older
                // programs would read their process mask, which is not modeled.
                write(threads.at(id).cpu.tls+36,affinity,4);
                Thread::Creation creation{{},attributes|(dialog?0x4000u:0u),affinity};
                if(r[0])while(creation.name.size()<31){
                    const char ch=char(read(r[0]+uint32_t(creation.name.size()),1));
                    if(!ch)break;
                    creation.name+=ch;
                }
                threads.at(id).creation=std::move(creation);
                result=uint32_t(id);
            }
        }
    }
    else if(n=="_sceKernelGetThreadInfo"){
        // ThreadMgr 3.74 0x81029c0c copies `size` bytes in, 0x810059cc fills an 0x80-byte record and as many
        // bytes go back, so the record's own size word is 0x80 whatever the caller wrote there.
        ptr(r[2],8);const uint32_t size=read(r[2],4),output=r[1];
        if(output&&size>0x80)result=0x8002710bu;
        else if(!output)result=0x80020006u;
        else{
            ptr(output,size,true);
            uint32_t declared=0;std::memcpy(&declared,ptr(output,size),std::min(size,4u));
            const auto target=threads.find(r[0]?int(r[0]):current);
            if(target==threads.end()||!kernel_objects->thread_process.contains(target->first)||
               kernel_objects->thread_process.at(target->first)!=int(process_id(*this,c))||
               kernel_objects->deleted_threads.contains(target->first))result=0xc0028021u;
            else if(declared>0x80)result=0x8002000bu;
            else{
                const auto& thread=target->second;
                // The wait type and wait object of other threads need every wait's original numbering, and a thread
                // that ran keeps cores this record does not track; one that never started has neither.
                const bool never_ran=thread.state==Thread::dormant;
                if((target->first!=current&&!never_ran)||!thread.creation)
                    fault(r[15],im.nid,"thread information is audited only for the calling thread or one that never started, with a recorded creation");
                std::array<uint32_t,32> info{0x80,process_id(*this,c)};
                std::memcpy(info.data()+2,thread.creation->name.data(),thread.creation->name.size());
                info[10]=thread.creation->attributes;
                info[11]=never_ran?0x10:1; // dormant or running
                info[12]=thread.entry;info[13]=thread.stack_base;info[14]=thread.stack_size;
                info[15]=uint32_t(thread.initial_priority);info[16]=uint32_t(thread.priority);
                info[17]=thread.creation->affinity;info[18]=read(thread.cpu.tls+36,4);
                info[19]=info[20]=uint32_t(thread.core);
                info[22]=~0u;           // no wait object
                info[23]=0x80028028u;   // 0x81009304 at creation, 0x81001dd2 at start
                const uint64_t clocks=uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(thread.run_time).count());
                info[24]=uint32_t(clocks);info[25]=uint32_t(clocks>>32);
                // Interrupts never preempt a guest thread here (word 26).
                info[27]=thread.preemptions;info[28]=thread.releases;info[29]=thread.core_changes;
                // Word 30: whether a callback was notified to the thread.
                info[30]=uint32_t(std::any_of(kernel_objects->callbacks.begin(),kernel_objects->callbacks.end(),
                    [&](const auto& cb){return cb.second.thread==target->first&&cb.second.notify_count;}));
                std::memcpy(ptr(output,std::min(declared,size),true),info.data(),std::min(declared,size));
            }
        }
    }
    else if(n=="_sceKernelStartThread"){
        auto thread=threads.find(int(r[0]));
        if(!r[0])result=0x80028022u;
        else if(thread==threads.end()||!kernel_objects->thread_process.contains(int(r[0]))||
                kernel_objects->thread_process.at(int(r[0]))!=int(process_id(*this,c))||
                kernel_objects->deleted_threads.contains(int(r[0])))result=0xc0028021u;
        else if(int(r[0])==current)result=0x80028022u;
        else if(kernel_objects->memory_process!=1&&
                !kernel_objects->processes.at(kernel_objects->memory_process).dialog_threads.contains(thread->first)&&
                !kernel_objects->processes.at(kernel_objects->memory_process).ordinary_threads.contains(thread->first))
            fault(r[15],r[0],"only ProcessMgr may release the process main thread");
        // ThreadMgr 3.74 0x81001ca4: status bit 0x10 (dormant) covers a thread that never ran and one
        // that ended. Each start restores the creation priority, registers and stack top; thread
        // memory outside the words that reset_thread writes keeps its contents.
        else if(thread->second.state!=Thread::dormant&&thread->second.state!=Thread::exited)result=0x80028028u;
        else if(r[1]>thread->second.stack_size)result=0x80020005u;
        else{
            auto& target=thread->second;auto& cpu=target.cpu;
            const bool copy=r[1]&&r[2];const uint32_t size=(r[1]+15)&~15u;
            if(target.state==Thread::exited){reset_thread(*this,target);target.last_run=++dispatches;}
            if(copy&&size>cpu.r[13]-target.stack_base)fault(r[15],r[1],"thread arguments fill the user stack");
            // The block is copied below the stack top, 16-byte aligned; r0/r1 carry its size and address.
            if(copy){
                const std::vector<uint8_t> arguments(ptr(r[2],r[1]),ptr(r[2],r[1])+r[1]);
                cpu.r[13]-=size;std::memcpy(ptr(cpu.r[13],r[1],true),arguments.data(),r[1]);
            }
            cpu.r[0]=copy?r[1]:0;cpu.r[1]=copy?cpu.r[13]:0;target.state=Thread::ready;
        }
    }
    else if(n=="_sceKernelOpenModule"){
        // LibKernel 3.74 0x8100a758: path, argument size and pointer, then {flags, option,
        // status}; the wrapper's caller return address is at sp+0x1c. ModuleMgr 3.74 0x81007fa8
        // -> 0x81008470 rejects flags outside 0x10 and 0x100000 with 0x8002000a before reading the
        // path, then loads and starts the module (0x81003000) with the caller's exact argument
        // bytes. A null status is allowed; otherwise it receives module_start's return, and the
        // result is the module UID (0x81001f0c, object +0x18).
        ptr(r[3],12);const uint32_t flags=read(r[3],4),option=read(r[3]+4,4),status=read(r[3]+8,4);
        char caller[16];std::snprintf(caller,sizeof caller,"%08x",read(r[13]+0x1c,4));
        auto stop=[&](const char* reason){fault(r[15],im.nid,(std::string(reason)+": "+string(r[0])+" args="+std::to_string(r[1])+" flags="+std::to_string(flags)+
                                         " option="+std::to_string(option)+" status="+std::to_string(status)+" caller="+caller).c_str());};
        if((flags&0xf000f0u)||((flags&~0x10u)&&flags!=0x100000u))result=0x8002000au;
        else{
            if(flags)stop("module open flags are not implemented");
            if(option)stop("module open options are not implemented");
            const auto path=module_path_key(string(r[0]));
            auto& paths=kernel_objects->module_paths;
            auto found=std::find_if(paths.begin(),paths.end(),[&](const auto& entry){return entry.second.path==path;});
            // Only prepared originals load; a path without one is a filesystem load outside D33.
            if(found==paths.end())stop("module open path has no prepared original module");
            auto& module=modules.at(found->first);
            if(module.state!=ModuleState::mapped)stop("repeated open of a loaded module is not audited");
            if(r[1]>65536)stop("module start arguments exceed copy budget");
            if(r[1])ptr(r[2],r[1]);
            if(status)ptr(status,4,true);
            KernelObjects::ModuleStart open;open.caller=current;open.result_address=status;open.return_uid=true;
            if(r[1]){auto bytes=ptr(r[2],r[1]);open.arguments.assign(bytes,bytes+r[1]);}
            if(!begin_module_start(*this,c,found->first,std::move(open))&&status)write(status,0,4);
            result=uint32_t(module.uid);
        }
    }
    else if((im.nid==0xb4c5ef9eu&&n=="_sceKernelLoadModule")||
            (im.nid==0x60647592u&&n=="_sceKernelLoadStartModule")){
        // LibKernel 3.74 0x8100a6e8 passes path, flags and option unchanged. ModuleMgr 3.74
        // 0x81007c78 copies only the option's size word, then 0x81008148 accepts flags 0 and 0x10
        // (0x8002000a) before the path copy (0x8002d01f from 0x400 bytes). The core 0x810021ec,
        // shared with open, rejects an option size other than 4 (0x80020005) and "host0:" without
        // the kernel load flag (0x8002d01c). Its load-class gate (process +0x1a & 0x30) is only set
        // by syscall 0x6ced1f63 (0x81008848 -> 0x81003708), which no 3.74 firmware image imports,
        // so every process loads unrestricted. A loaded module (state 1) gets its UID and heads the
        // process module list (0x810017a6), but exports and imports are linked only by start
        // (0x81001c2a/0x81001c34), so its code stays unreachable until then.
        // LibKernel 3.74 0x8100a728 packs {flags, load option, status}. ModuleMgr
        // 0x81007e58 copies 16 bytes, then 0x81008344 delegates to the same loader
        // (0x81008148) followed by 0x8100286c. A missing status uses a kernel local.
        const bool start_now=im.nid==0x60647592u;
        if(start_now)ptr(r[3],16);
        const uint32_t path_address=r[0],flags=start_now?read(r[3],4):r[1],option=start_now?read(r[3]+4,4):r[2];
        const uint32_t status=start_now?read(r[3]+8,4):0;
        uint32_t option_size=0;if(option)option_size=read(option,4);
        auto stop=[&](const char* reason){fault(r[15],im.nid,(std::string(reason)+": "+string(path_address)).c_str());};
        if(flags&~0x10u)result=0x8002000au;
        else{
            uint32_t length=0;while(length<0x400&&read(path_address+length,1))length++;
            if(length>=0x400)result=0x8002d01fu;
            else if(option&&option_size!=4)result=0x80020005u;
            else if(string(path_address).starts_with("host0:"))result=0x8002d01cu;
            else{
                auto path=module_path_key(string(path_address));
                auto& paths=kernel_objects->module_paths;
                auto named=[&]{return std::find_if(paths.begin(),paths.end(),[&](const auto& entry){return entry.second.path==path;});};
                auto found=named();
                // 0x810023fc opens the file for the process, so its private drives (sd<hex>:) name an original too.
                if(found==paths.end()){path=module_path_key(resolve_user_path(*this,c,im.nid,path));found=named();}
                // Only prepared originals load; a path without one is a filesystem load outside D33.
                if(found==paths.end())stop("module load path has no prepared original module");
                auto& module=modules.at(found->first);
                if(module.state!=ModuleState::mapped)stop("repeated load of a loaded module is not audited");
                KernelObjects::ModuleStart request;
                if(start_now){
                    if(r[1]>65536)stop("module start arguments exceed copy budget");
                    if(status)ptr(status,4,true);
                    request.caller=current;request.return_uid=true;request.result_address=status;
                    if(r[1]){auto bytes=ptr(r[2],r[1]);request.arguments.assign(bytes,bytes+r[1]);}
                }
                module.uid=next_id++;module.state=ModuleState::loaded;
                // shortcut: as for system modules, the prepared segments are not charged to the dialog partition.
                if(flags)kernel_objects->dialog_modules.insert(found->first);
                kernel_objects->module_loader_process[found->first]=int(process_id(*this,c));
                if(start_now&&!begin_module_start(*this,c,found->first,std::move(request))&&status)write(status,0,4);
                result=uint32_t(module.uid);
            }
        }
        if(status&&(result&0x80000000u))write(status,0,4);
    }
    else if(im.nid==0x8e4a7716u&&n=="_sceKernelUnloadModule"){
        // ModuleMgr 3.74 0x81007e09 -> 0x810082fc: flags other than 0 -> 0x8002000a. The unload core 0x810026bc wants a
        // module of this process (0x8002d017) that is loaded or stopped (0x8002d016).
        if(r[2]&&read(r[2],4)!=4)fault(r[15],im.nid,"module unload option size is not audited");
        if(r[1])result=0x8002000au;
        else{
            const auto index=loaded_module(*this,c,r[0]);
            const auto state=modules.at(index).state;
            if(kernel_objects->module_loader_process.at(index)!=int(process_id(*this,c)))result=0x8002d017u;
            else if(state==ModuleState::loaded||state==ModuleState::stopped)unload_module(*this,index);
            else if(state==ModuleState::started)result=0x8002d016u;
            else fault(r[15],r[0],"module unload in this lifecycle state is not audited");
        }
    }
    else if((im.nid==0x86eaea0au&&n=="_sceKernelStopUnloadModule")||(im.nid==0x086867a8u&&n=="_sceKernelStopModule")){
        // LibKernel 3.74 0x8100a740 packs {flags, option, status} for ModuleMgr 3.74 0x81007f00, which copies the
        // option's size word. 0x810083dc: flags other than 0 -> 0x8002000a; the stop core 0x81002b40 rejects a
        // module of another process (0x8002d017) and one not started (0x8002d015), runs module_stop on its own
        // thread and reports its return in the status; 1 keeps the module (0x8002d001). Then 0x810026bc unloads.
        // _sceKernelStopModule 0x81007d68 -> 0x8100828c ends after the stop core; its option is 0x10 bytes and the
        // status is required (0x80020005). Stopping a stopped module is 0x8002d022.
        const bool keep=im.nid==0x086867a8u;
        ptr(r[3],16);const uint32_t flags=read(r[3],4),option=read(r[3]+4,4),status=read(r[3]+8,4);
        if(option&&read(option,4)!=(keep?0x10u:4u))fault(r[15],im.nid,"module unload option size is not audited");
        if(status)ptr(status,4,true);
        if(flags)result=0x8002000au;
        else if(keep&&!status)result=0x80020005u;
        else{
            const auto index=loaded_module(*this,c,r[0]);
            const auto module=modules.begin()+std::ptrdiff_t(index);
            if(kernel_objects->module_loader_process.at(index)!=int(process_id(*this,c)))result=0x8002d017u;
            else if(module->state==ModuleState::loaded)result=0x8002d015u;
            else if(module->state==ModuleState::stopped)result=0x8002d022u;
            else if(module->state!=ModuleState::started||module->references!=1)fault(r[15],r[0],"module unload in this lifecycle state is not audited");
            else{
                if(r[1]>65536)fault(r[15],r[0],"module stop arguments exceed copy budget");
                KernelObjects::ModuleStart stop;stop.caller=current;stop.result_address=status;stop.keep=keep;
                if(r[1]){auto bytes=ptr(r[2],r[1]);stop.arguments.assign(bytes,bytes+r[1]);}
                if(!begin_module_stop(*this,c,index,std::move(stop))&&status)write(status,0,4);
            }
        }
        if(result&&status)write(status,0,4);
    }
    else if(im.nid==0x72cd301fu){
        // LibKernel 3.74 0x8100a6f0 packs {flags, option, status} for ModuleMgr 3.74 0x81007cc8:
        // the 16-byte block and a non-null 16-byte option are copied in; a non-null status is
        // zeroed and copied back whatever the result. 0x8100221c: flags other than 0 -> 0x8002000a,
        // a null status -> 0x80020005; core 0x8100286c: option size other than 0x10 -> 0x80020005,
        // a module of another process -> 0x8002d017 (no thread check); state 1 starts, a started
        // module -> 0x8002d014. Start returns 0 and stores module_start's return in the status.
        ptr(r[3],16);const uint32_t flags=read(r[3],4),option=read(r[3]+4,4),status=read(r[3]+8,4);
        uint32_t option_size=0;if(option){ptr(option,16);option_size=read(option,4);}
        if(status)ptr(status,4,true);
        auto module=std::find_if(modules.begin(),modules.end(),[&](const auto& entry){return entry.uid>0&&uint32_t(entry.uid)==r[0];});
        if(module==modules.end())fault(r[15],r[0],"module start of an unknown UID is not audited");
        const auto index=size_t(module-modules.begin());
        auto owner=kernel_objects->module_loader_process.find(index);
        if(flags)result=0x8002000au;
        else if(!status)result=0x80020005u;
        else if(option&&option_size!=0x10)result=0x80020005u;
        else if(owner==kernel_objects->module_loader_process.end())fault(r[15],r[0],"start of a module not loaded by sceKernelLoadModule is not audited");
        else if(owner->second!=int(process_id(*this,c)))result=0x8002d017u;
        else if(module->state==ModuleState::started)result=0x8002d014u;
        else if(module->state!=ModuleState::loaded)fault(r[15],r[0],"module start in this lifecycle state is not audited");
        else{
            if(r[1]>65536)fault(r[15],r[0],"module start arguments exceed copy budget");
            if(r[1])ptr(r[2],r[1]);
            write(status,0,4);
            KernelObjects::ModuleStart start;start.caller=current;start.result_address=status;
            if(r[1]){auto bytes=ptr(r[2],r[1]);start.arguments.assign(bytes,bytes+r[1]);}
            begin_module_start(*this,c,index,std::move(start));
            result=0;
        }
        if(result&&status)write(status,0,4);
    }
    else if(n=="sceKernelChangeThreadPriority"){
        // ThreadMgr 3.74 0x8102c58c -> 0x81003cdc: uid 0 names the current thread; relative
        // priorities outside 0x100000e0-0x1000011f fail before the lookup; the converted
        // priority is range-checked like thread creation. The user export returns 0 on success.
        const int id=r[0]?int(r[0]):current;
        auto thread=threads.find(id);
        const auto& process=kernel_objects->processes.at(kernel_objects->memory_process);
        if(!r[1])fault(r[15],im.nid,"changing to the thread's initial priority (0) is not implemented");
        else if(r[1]&0x10000000u&&r[1]-0x100000e0u>0x3fu)result=0x80028023u;
        else if(r[0]&&(thread==threads.end()||!kernel_objects->thread_process.contains(id)||
                       kernel_objects->thread_process.at(id)!=int(process_id(*this,c))))result=0xc0028021u;
        else if(process_budget==ProcessBudget::unspecified)fault(r[15],im.nid,"current process budget descriptor is unspecified");
        // ThreadMgr 3.74 0x81006494..64be sets bit 14 at +0xd0
        // for dialog-stack workers. ProcessMgr 0x81001b64 creates the
        // main thread with a normal user stack, like ordinary workers.
        // Bit 14 is clear and 0x81003e08 takes 0x81003f2c. A dialog-stack worker that may run on core 3 takes the
        // system placement instead (0x81003e0e), as at its creation.
        else if(process_budget==ProcessBudget::full_game&&(r[1]&0x10000000u)&&
                id!=process.main_thread&&!process.ordinary_threads.contains(id)&&!process.dialog_threads.contains(id))
            fault(r[15],im.nid,"full-game relative priority outside an ordinary or dialog user thread");
        else if(const uint32_t priority=user_priority(process_budget,r[1],process.dialog_threads.contains(id)&&
                                                      (read(thread->second.cpu.tls+36,4)&0x80000u));!priority)result=0x80028023u;
        else{
            // 0x81003e78: moving a thread into or out of the 128-251 band takes a
            // process-class check that is not modelled.
            auto band=[](uint32_t p){return p-0x80u<=0x7bu;};
            if(band(uint32_t(thread->second.priority))!=band(priority))fault(r[15],im.nid,"ThreadMgr priority band change checks (0x81003e78) are not modelled");
            thread->second.priority=int(priority);
            write(thread->second.cpu.tls+32,priority,4); // 0x81003a80
        }
    }
    else if(im.nid==0xcc18fbaeu&&n=="sceKernelChangeThreadVfpException"){
        // ThreadMgr 3.74 0x810089e8(clear, set): the caller's enabled VFP exceptions, 0 at every thread start (0x8100c0e0),
        // and the previous ones as the result. No thread can enable one here, so the mask stays 0.
        if(((r[0]|r[1])&~0x0800009fu)||(r[0]&r[1]))result=0x80020005u;
        else if(r[1])fault(r[15],r[1],"enabled VFP exceptions are not implemented");
    }
    else if(n=="sceKernelChangeThreadCpuAffinityMask"){
        // ThreadMgr 3.74 0x8102c514 -> 0x81007530 -> 0x810071b0: a full-game budget has cores 0-2 only (0x8100114c), except
        // for dialog threads. The result is the previous mask, and the thread's TLS word 9 receives the new one.
        const int id=r[0]?int(r[0]):current;const auto thread=threads.find(id);
        const auto owner=kernel_objects->thread_process.find(id);const int pid=int(process_id(*this,c));
        const auto& process=kernel_objects->processes.at(pid);
        if(r[0]&&(thread==threads.end()||owner==kernel_objects->thread_process.end()||owner->second!=pid))result=0xc0028021u;
        else if(r[1]&~0xf0000u)result=0x80028025u;
        else if(process_budget==ProcessBudget::unspecified)fault(r[15],im.nid,"current process budget descriptor is unspecified");
        else if((r[1]&0x80000u)&&process_budget==ProcessBudget::full_game&&!process.dialog_threads.contains(id))result=0x80028025u;
        // 0x8100725a..0x810072c2: programs older than SDK 1.80 are refused in the priority band 128-251.
        else if(!process.compiled_sdk||*process.compiled_sdk<0x2100000u)fault(r[15],im.nid,"thread affinity of a program older than SDK 2.10 is not audited");
        else{
            const uint32_t word=thread->second.cpu.tls+36;result=read(word,4);
            thread->second.cores=r[1]?virtual_cores(r[1]):7u;write(word,r[1],4);
        }
    }
    else if(n=="_sceKernelLockLwMutex"||n=="_sceKernelUnlockLwMutex"){
        // LibKernel 3.74 enters these only after its atomic fast path sees contention or kernel waiters (+4).
        // The kernel (0x810229c4 and 0x81022d68) then finds the mutex by the UID at work+16, compares its address and checks
        // the count. LEGO The Hobbit locks a voice slot that another of its threads has just released, and relies on the error.
        const auto work=r[0];const uint32_t uid=work?read(work+16,4):0;
        const auto found=std::find_if(lwmutexes.begin(),lwmutexes.end(),[&](const auto& item){return uint32_t(item.second)==uid;});
        const uint32_t owner=work?read(work,4):0,count=work?read(work+8,4):0;
        if(!work)result=0x80020006u;
        else if(!uid||found==lwmutexes.end())result=0xc0028181u;
        else if(found->first!=work)result=0xc0020006u;
        else if(int32_t(r[1])<=0)result=0x8002000fu;
        else if(n=="_sceKernelLockLwMutex"){
            if(r[2])fault(r[15],im.nid,"lwmutex lock timeout is not implemented");
            if(owner==uint32_t(current))fault(r[15],im.nid,"recursive kernel lwmutex lock is not audited");
            if(!owner){write(work,uint32_t(current),4);write(work+8,r[1],4);}
            else{write(work+4,read(work+4,4)+1,4);kernel_objects->lw_waiters[current]={0,work,r[1],kernel_objects->lw_sequence++};threads.at(current).state=Thread::waiting;}
        }
        else{
            if(owner!=uint32_t(current)||r[1]>count)fault(r[15],im.nid,"lwmutex ownership/count mismatch");
            write(work+8,count-r[1],4);if(count==r[1]){write(work,0,4);lw_mutex_handoff(*this,work);}
        }
    }
    else if(n=="_sceKernelWaitLwCond"||n=="_sceKernelSignalLwCond"||n=="_sceKernelSignalLwCondAll"){
        // ThreadMgr 3.74 copies the 16-byte work area and finds the condition by the UID in its first word.
        if(!r[0])result=0x80020006u;
        else{
            ptr(r[0],16);auto uid=read(r[0],4);
            auto condition=std::find_if(kernel_objects->lwconds.begin(),kernel_objects->lwconds.end(),[&](const auto& item){return item.second.uid==uid;});
            if(condition==kernel_objects->lwconds.end())result=0xc00281c1u;
            else if(n=="_sceKernelWaitLwCond"){
                auto work=condition->second.mutex_work;
                // 0x8102b13c passes a 32-bit timeout by value to 0x81023f60
                // and copies it out on return. Leave zero-timeout policy explicit.
                uint64_t deadline=0;
                if(r[1]){
                    ptr(r[1],4,true);const auto duration=read(r[1],4);
                    if(!duration||duration>UINT64_MAX-microseconds)fault(r[15],im.nid,"zero or overflowing lwcond timeout is not audited");
                    deadline=microseconds+duration;
                }
                if(read(work,4)!=uint32_t(current))fault(r[15],im.nid,"lwcond wait without owning its lwmutex is not audited");
                kernel_objects->lw_waiters[current]={uid,work,read(work+8,4),kernel_objects->lw_sequence++,r[1],0,deadline};
                auto& thread=threads.at(current);thread.wake=deadline;
                write(work,0,4);write(work+8,0,4);thread.state=Thread::waiting;lw_mutex_handoff(*this,work);
            }
            // 0x810243a8 releases the whole queue, in the same order as one signal at a time.
            else if(n=="_sceKernelSignalLwCondAll")
                while(auto thread=lw_waiter(*this,uid,0,condition->second.attributes&0x2000))lw_wake(*this,thread->id,false);
            // A signal without waiters succeeds.
            else if(auto thread=lw_waiter(*this,uid,0,condition->second.attributes&0x2000)){
                lw_wake(*this,thread->id,false);
            }
        }
    }
    else if(im.library==0x859a24b1u&&im.nid==0x9c187fadu){
        // ThreadMgr 3.74 0x8102ba1c copies the 4-byte option, then
        // 0x8102e6c4 copies the name. Core 0x81026200 checks the user
        // attributes, option size and initial event mask, in this order.
        const auto option=r[3]?read(r[3],4):0;
        auto name=kernel_name(*this,r[0]);
        const uint32_t pid=process_id(*this,c);
        if(name.null)result=0x80020006u;
        else if((r[1]&0x80)&&!name.terminated)result=0xc0024002u;
        else if(r[1]&~0x2980u)result=0x8002000eu;
        else if(option>4)result=0x8002000bu;
        else if(r[2]&0x00ffffffu)result=0x8002000du;
        else if(r[1]&~0x180u)fault(r[15],r[1],"simple event limit attributes are not audited");
        else{
            auto& events=kernel_objects->simple_events;
            // 0x810262a6 and 0x81026380 track public and private counts.
            const auto owned=std::count_if(events.begin(),events.end(),[&](const auto& pair){
                const auto& e=pair.second;
                return !e.io&&e.creator==pid&&!((e.attributes^r[1])&0x80);
            });
            if(owned>=((r[1]&0x80)?256:2048)){result=0xc002450du;return true;}
            if((r[1]&0x80)&&find_published(*this,name.text).first!=PublishedClass::none)
                fault(r[15],im.nid,"duplicate published simple event name");
            // 0x81026318 adds the creation event. The creation payload
            // contains the caller's PID and thread UID, high word last.
            name.text.resize(std::min<size_t>(31,name.text.size()));
            const int uid=next_id++;
            events.emplace(uid,KernelObjects::SimpleEvent{name.text,r[1],pid,r[2]|4u,pid|(uint64_t(current)<<32)});
            result=uint32_t(uid);
        }
    }
    else if(im.library==0x859a24b1u&&im.nid==0x324218cdu){
        // 0x8102cf48 translates the caller's PUID before checking bits.
        // 0x8101dae6 replaces the payload and accumulates posted events.
        auto& events=kernel_objects->simple_events;
        auto it=events.find(int(r[0]));
        if(it==events.end()||it->second.creator!=process_id(*this,c))result=0xc0028201u;
        else if(r[1]&0x00ffffffu)result=0x8002000du;
        else{
            it->second.data=r[2]|(uint64_t(r[3])<<32);
            it->second.events|=r[1];
        }
    }
    else if(const auto event=kernel_objects->simple_events.find(int(r[0]));im.library==0x859a24b1u&&(im.nid==0x4e0ea70du||im.nid==0x21c7913eu)&&
            event!=kernel_objects->simple_events.end()&&event->second.creator==process_id(*this,c)){
        // WaitEvent 0x8101d220 and PollEvent 0x8102a000 on a simple event with a wanted bit set: the matching bits, the
        // payload, and with attribute 0x100 the wanted bits are cleared (0x8101d43a).
        uint32_t data=r[3];
        if(im.nid==0x4e0ea70du)std::memcpy(&data,ptr(r[3],16),4);
        auto& object=event->second;
        const uint32_t matched=object.events&r[1];
        if(!matched)fault(r[15],r[0],"waiting for a simple event that is not set is not implemented");
        if(r[2])write(r[2],matched,4);
        if(data)std::memcpy(ptr(data,8,true),&object.data,8);
        if(object.attributes&0x100)object.events&=~(r[1]&~0x10000u);
    }
    else if(im.library==0x859a24b1u&&im.nid==0x4e0ea70du){
        // _sceKernelWaitEvent -> 0x8102c898 -> 0x8101d220. Support
        // the untimed timer bit, distinct from ThreadMgr event flags.
        auto packed=ptr(r[3],16,false);
        uint32_t data,timeout;
        std::memcpy(&data,packed,4);std::memcpy(&timeout,packed+4,4);
        auto it=kernel_objects->timers.find(int(r[0]));
        if(it==kernel_objects->timers.end())fault(r[15],r[0],"WaitEvent on a non-timer object is not audited");
        if(timeout||r[1]!=0x8000)fault(r[15],r[1],"timed or non-timer event mask is not audited");
        auto& timer=it->second;
        if(r[2])ptr(r[2],4,true);
        if(data)ptr(data,8,true);
        if(timer.signaled){
            timer_output(*this,current,r[2],data);
            if(timer.attributes&0x100)timer.signaled=false; // 0x8101d43a
        }else{
            if(timer.wait)fault(r[15],r[0],"multiple simultaneous timer event waiters are not audited");
            auto& thread=threads.at(current);
            timer.wait=KernelObjects::TimerWait{current,r[2],data};
            thread.wake=0;thread.state=Thread::waiting;
        }
    }
    else if(im.library==0x859a24b1u&&im.nid==0x29483405u){
        // _sceKernelCancelEvent, ThreadMgr 3.74 0x8102a080 -> 0x8101ead8: every waiter leaves with 0x80028007 and event 0x10, and
        // their number goes to the optional output, which an invalid object leaves at zero.
        if(r[1])ptr(r[1],4,true);
        const auto found=kernel_objects->timers.find(int(r[0]));uint32_t count=0;
        if(found==kernel_objects->timers.end()){
            if(r[0]&&r[0]<uint32_t(next_id))fault(r[15],r[0],"cancelling the waits of an event other than a timer is not audited");
            result=0x80028201u;
        }else{
            if(auto& wait=found->second.wait){
                const auto thread=threads.find(wait->thread);
                if(thread!=threads.end()&&thread->second.state==Thread::waiting){
                    timer_output(*this,wait->thread,wait->pattern_out,wait->data_out,0x10);
                    thread->second.cpu.r[0]=0x80028007u;thread->second.state=Thread::ready;count=1;
                }
                wait.reset();
            }
            result=0;
        }
        if(r[1])write(r[1],count,4);
    }
    else if(n=="_sceKernelCreateTimer"){
        // ThreadMgr 3.74 user path: attributes beyond 0x2980, then option sizes above 4, are rejected.
        if(r[1]&~0x2980u)result=0x8002000eu;
        else if(r[2]&&read(r[2],4)>4)result=0x8002000bu;
        else{
            auto name=string(r[0]);
            if(name.empty()||name.size()>31||(r[1]&~0x100u))fault(r[15],im.nid,"timer name/public or limit attributes are not audited");
            int uid=next_id++;kernel_objects->timers.emplace(uid,KernelObjects::Timer{name,r[1]});result=uint32_t(uid);
        }
    }
    else if(n=="sceKernelRegisterCallbackToEvent"){
        // ThreadMgr 3.74 checks the callback, then the event object, and inserts a node sorted by callback UID (duplicates allowed).
        // IoFileMgr makes each mount event an event object (0x25AB8F6B, type 0x100), so it takes the same sorted list.
        auto timer=kernel_objects->timers.find(int(r[0]));auto mount=kernel_objects->mount_events.find(int(r[0]));
        if(!kernel_objects->callbacks.contains(int(r[1])))result=0xc00280a1u;
        else if(timer==kernel_objects->timers.end()&&mount==kernel_objects->mount_events.end())fault(r[15],r[0],"callback events other than timers and mount events are not implemented");
        else{auto& list=timer!=kernel_objects->timers.end()?timer->second.callbacks:mount->second.callbacks;list.insert(std::upper_bound(list.begin(),list.end(),int(r[1])),int(r[1]));}
    }
    else if(n=="sceKernelUnregisterCallbackFromEvent"){
        // ThreadMgr 3.74 0x8102c764 translates the event first, then the callback; 0x8100d108 removes the first match.
        auto timer=kernel_objects->timers.find(int(r[0]));auto mount=kernel_objects->mount_events.find(int(r[0]));
        if(timer==kernel_objects->timers.end()&&mount==kernel_objects->mount_events.end()){
            if(r[0]&&r[0]<uint32_t(next_id))fault(r[15],r[0],"callback events other than timers and mount events are not implemented");
            result=0xc0028201u;
        }
        else if(!kernel_objects->callbacks.contains(int(r[1])))result=0xc00280a1u;
        else{
            auto& list=timer!=kernel_objects->timers.end()?timer->second.callbacks:mount->second.callbacks;
            if(const auto found=std::find(list.begin(),list.end(),int(r[1]));found!=list.end())list.erase(found);
            else result=0x800280a3u;
        }
    }
    else if(n=="sceKernelStartTimer"||n=="sceKernelStopTimer"||n=="sceKernelDeleteTimer"||n=="_sceKernelSetTimerEvent"){
        auto found=kernel_objects->timers.find(int(r[0]));
        if(found==kernel_objects->timers.end())result=0xc0028241u;
        else{
            auto& timer=found->second;
            // Start and stop return whether the timer was already running.
            if(n=="sceKernelStartTimer"){result=timer.running;if(!timer.running){timer.running=true;timer.started=microseconds;}}
            else if(n=="sceKernelStopTimer"){result=timer.running;if(timer.running){timer.running=false;timer.accumulated+=microseconds-timer.started;}}
            else if(n=="sceKernelDeleteTimer"){
                if(timer.wait)fault(r[15],r[0],"timer deletion with a pending wait is not audited");
                kernel_objects->timers.erase(found);
            }
            else if(r[1]>1)result=0x8002000cu;
            else if(!r[2])result=0x80020006u;
            else{
                const uint64_t interval=uint64_t(read(r[2],4))|(uint64_t(read(r[2]+4,4))<<32);
                const auto elapsed=timer.accumulated+(timer.running?microseconds-timer.started:0);
                if(interval>UINT64_MAX-elapsed)fault(r[15],r[0],"timer deadline overflow");
                timer.event=KernelObjects::TimerEvent{r[1],r[3],interval,elapsed+interval};
            }
        }
    }
    else if(const auto ended=kernel_objects->event_ended.find(current);n=="_sceKernelWaitEventFlagCB"&&ended!=kernel_objects->event_ended.end()){
        const auto status=ended->second;kernel_objects->event_ended.erase(ended);
        finish_after_callbacks(*this,c,status);
    }
    else if(n=="_sceKernelWaitEventFlag"||n=="_sceKernelWaitEventFlagCB"){
        // The CB entry 0x8102a448 differs only in the flag it passes to the core.
        const bool callbacks=n=="_sceKernelWaitEventFlagCB";
        // LibKernel 0x8100a8d4 packs output and timeout into a 16-byte block. ThreadMgr 3.74 0x8102a39c copies
        // the timeout value in before the UID check and copies both results back on every exit; the core
        // 0x8100f0e4 computes the deadline after its checks.
        ptr(r[3],16);
        const auto output=read(r[3],4),timeout=read(r[3]+4,4);
        uint32_t timeout_value=0;if(timeout){ptr(timeout,4);timeout_value=read(timeout,4);}
        auto found=kernel_objects->event_flags.find(event_flag_uid(*this,r[0]));
        if(found==kernel_objects->event_flags.end())result=0xc00280e1u;
        else if((r[2]&~7u)||(r[2]&6)==6)result=0x80020010u;
        else if(!r[1])result=0x80020005u;
        else if(event_taken(*this,found->second))result=0x800280e2u;
        else{
            auto& flag=found->second;
            KernelObjects::EventWait request{current,r[1],r[2],output,timeout,timeout?microseconds+timeout_value:0,callbacks};
            if(callbacks)wait_event_callbacks(*this,c,found->first,request);
            else if(!consume_event(*this,flag,request)){
                if(expire_event_at_once(*this,c,found->first,flag,request))result=0x80028005u;
                else{
                    flag.waiting.push_back(request);
                    auto& thread=threads.at(current);thread.state=Thread::waiting;if(timeout)thread.wake=request.deadline;
                }
            }
        }
        if(result&&result!=0x80028005u&&output)write(output,0,4);
    }
    else if(n=="_sceKernelPollEventFlag"){
        // ThreadMgr 3.74 0x8102a4f4/0x8100f9d8: the syscall copies out the whole
        // pattern even when the condition fails (0x800280e3), else zero.
        uint32_t pattern=0;
        auto found=kernel_objects->event_flags.find(event_flag_uid(*this,r[0]));
        if(found==kernel_objects->event_flags.end())result=0xc00280e1u;
        else if(!r[1])result=0x80020005u;
        else if((r[2]&~7u)||(r[2]&6)==6)result=0x80020010u;
        else if(event_taken(*this,found->second))result=0x800280e2u;
        else{
            pattern=found->second.pattern;
            if(!consume_event(*this,found->second,KernelObjects::EventWait{current,r[1],r[2],0}))result=0x800280e3u;
        }
        if(r[3]){ptr(r[3],4);write(r[3],pattern,4);}
    }
    else if(n=="sceKernelSetEventFlag"||n=="sceKernelClearEventFlag"||n=="sceKernelDeleteEventFlag"||n=="_sceKernelCancelEventFlag"||n=="sceKernelGetEventFlagInfo"||n=="_sceKernelGetEventFlagInfo"){
        auto found=kernel_objects->event_flags.find(event_flag_uid(*this,r[0]));
        if(found==kernel_objects->event_flags.end()){result=0xc00280e1u;if(n=="_sceKernelCancelEventFlag"&&r[2])write(r[2],0,4);}
        else if(n=="sceKernelDeleteEventFlag"||n=="_sceKernelCancelEventFlag"){
            const bool cancel=n=="_sceKernelCancelEventFlag";
            if(!cancel&&(found->first!=int(r[0])||found->second.opens))fault(r[15],im.nid,"deleting an opened event flag is not audited");
            // ksceKernelCancelEventFlag 0x8100fd04 sets the pattern, then ends every wait as deletion does (0x81010740).
            if(cancel)found->second.pattern=r[1];
            const auto count=uint32_t(found->second.waiting.size());
            for(auto& wait:found->second.waiting){
                // The class destructor 0x8100efc4 reports the pattern at deletion.
                if(wait.output)store_for_thread(*this,wait.thread,wait.output,found->second.pattern);
                if(wait.deadline)write_callback_timeout(*this,wait.thread,wait.timeout_address,wait.deadline);
                end_event_wait(*this,wait,cancel?0x80028007u:0x80028006u);
            }
            if(!cancel)kernel_objects->event_flags.erase(found);
            else{found->second.waiting.clear();if(r[2])write(r[2],count,4);}
        }
        else if(n=="sceKernelSetEventFlag"){
            auto& flag=found->second;
            flag.pattern|=r[1];
            if(flag.attributes&0x2000)std::stable_sort(flag.waiting.begin(),flag.waiting.end(),[&](auto& a,auto& b){
                return threads.at(a.thread).priority<threads.at(b.thread).priority;
            });
            std::erase_if(flag.waiting,[&](const auto& wait){
                if(!consume_event(*this,flag,wait))return false;
                // The wake's timer cancel 0x8101afb8 writes the time left (0x8101b032).
                if(wait.deadline)write_callback_timeout(*this,wait.thread,wait.timeout_address,wait.deadline);
                end_event_wait(*this,wait,0);
                return true;
            });
        }
        else if(n=="sceKernelClearEventFlag")found->second.pattern&=r[1];
        else{
            uint32_t size;
            if(n=="_sceKernelGetEventFlagInfo"){ptr(r[2],8);size=read(r[2],4);}else size=read(r[1],4);
            if(size!=56)fault(r[15],im.nid,"partial event flag info layout is not implemented");
            auto& flag=found->second;std::memset(ptr(r[1],56,true),0,56);write(r[1],56,4);write(r[1]+4,r[0],4);
            std::memcpy(ptr(r[1]+8,uint32_t(flag.name.size()),true),flag.name.data(),flag.name.size());
            write(r[1]+40,flag.attributes,4);write(r[1]+44,flag.initial,4);write(r[1]+48,flag.pattern,4);
            write(r[1]+52,uint32_t(flag.waiting.size()),4);
        }
    }
    else if(im.library==0x1082da7fu&&(im.nid==0x04b7766eu||im.nid==0xdfa8baf8u)){
        // Power 3.74 0x81000900/09ac translate the caller's UID and check
        // callback class before registration, removal or notification.
        auto& k=*kernel_objects;
        auto cb=k.callbacks.find(int(r[0]));
        const int pid=int(process_id(*this,c));
        if(cb==k.callbacks.end()||!k.thread_process.contains(cb->second.thread)||
           k.thread_process.at(cb->second.thread)!=pid)result=0xc00280a1u;
        else if(im.nid==0xdfa8baf8u){
            if(!cb->second.power_mask)result=0x802b0002u;
            else cb->second.power_mask=0;
        }else if(cb->second.power_mask)result=0x802b0001u;
        else{
            if(!k.power_state)fault(r[15],im.nid,"no D29 virtual power profile for this model_info");
            const auto mask=is_system_program(*this,c,im.nid)?0xfcf71f80u:0x00361180u;
            // Power 3.74 0x810008ac notifies status AND global enable AND caller class.
            notify_callback(*this,cb->second,k.power_state->status()&k.power_callback_enable&mask);
            cb->second.power_mask=mask;cb->second.power_pending=0;
        }
    }
    else if(im.library==0xe23fad62u&&im.nid==0x34bdfaceu){
        // Hid 3.74 0x81003434 bounds the slot scan, then copies only live IDs.
        if(!r[0])result=0x803b0001u;
        else{
            const auto& devices=kernel_objects->keyboards;
            std::array<uint32_t,8> ids{};
            const int limit=std::min(int32_t(r[1]),int(devices.size()));
            for(int i=0;i<limit;++i)if(devices[i])ids[result++]=*devices[i];
            if(result)std::memcpy(ptr(r[0],4*result,true),ids.data(),4*result);
        }
    }
    else if(im.library==0xe23fad62u&&(im.nid==0x743a066fu||im.nid==0x8068d61eu||
                                    im.nid==0x1c740a7au||im.nid==0xf73c5fbau)){
        // Hid 3.74 0x810051d4/5484: each list deduplicates the converted
        // callback UID. Keep membership on the object so deletion retires it.
        auto& k=*kernel_objects;
        auto cb=k.callbacks.find(int(r[0]));
        const int pid=int(process_id(*this,c));
        if(cb==k.callbacks.end()||!k.thread_process.contains(cb->second.thread)||
           k.thread_process.at(cb->second.thread)!=pid)result=0x80024501u;
        else{
            auto& callback=cb->second;
            const bool read_hint=im.nid==0x1c740a7au||im.nid==0xf73c5fbau;
            auto& subscribed=read_hint?callback.keyboard_read_hint:callback.keyboard_enum_hint;
            const bool enable=im.nid==0x743a066fu||im.nid==0x1c740a7au;
            // 0x81000350 tests bit 0x10 of the driver mask, cleared at
            // startup. An initial notification is independent of device count.
            if(enable&&!subscribed)notify_callback(*this,callback,0);
            subscribed=enable;
        }
    }
    else if(im.library==0xe23fad62u&&(im.nid==0x5d727742u||im.nid==0xcda9d24cu)){
        // sceHidKeyboardSetIntercept 0x81003dac takes 0 or 1 for the calling process, and
        // sceHidKeyboardGetIntercept 0x81003eb4 copies it back. The enumeration above decides whether a report exists.
        auto& processes=kernel_objects->keyboard_intercept;const int pid=int(process_id(*this,c));
        if(im.nid==0xcda9d24cu){
            if(!r[0])result=0x803b0001u;
            else write(r[0],processes.contains(pid),4);
        }
        else if(r[0]>1)result=0x803b0001u;
        else if(r[0])processes.insert(pid);
        else processes.erase(pid);
    }
    else if(im.library==0x35c5acd4u&&im.nid==0x334e9fd3u){
        // VshBridge 3.74 0x81000838 forwards directly to Motion 0x810070c0.
        const auto id=kernel_objects->motion_device_info_id;
        result=id>=0x1010&&id<0x1200;
    }
    else if(kernel_objects->genuine_dolce()&&dummy_motion(im)){
        const auto& answer=*dummy_motion(im);result=0;
        if(im.name=="sceMotionDevRead"){
            // 0x810021b0 checks only the upper limit; 0x8100153c clears the samples and a flag word, and returns the count.
            if(!r[0]||!r[2]||int(r[1])>64)result=0x80360001u;
            else if(int(r[1])<0)fault(r[15],r[1],"negative motion sample count");
            else{if(r[1])std::memset(ptr(r[0],r[1]*answer.size,true),0,r[1]*answer.size);write(r[2],0,4);result=r[1];}
        }
        else if(answer.size&&!r[0])result=0x80360001u;
        else if(answer.size){
            std::memset(ptr(r[0],answer.size,true),0,answer.size);
            if(answer.one)for(unsigned i=0;i<3;i++)write(r[0]+answer.one+20*i,0x3f800000u,4);
        }
    }
    else if(im.library==0x1f766ac7u&&im.nid==0xaab4b41fu){
        // sceMotionDevGetCurrentMagnCalibData 0x81007c9c -> 0x81006c68: 0x80360105 until the device start loads a calibration.
        if(!r[0])result=0x80360001u;
        else if(kernel_objects->motion_state)fault(r[15],im.nid,"magnetometer calibration of a started motion device (D27)");
        else result=0x80360105u;
    }
    else if(n=="sceMotionDevIsReady"){
        auto state=kernel_objects->motion_state;
        result=kernel_objects->genuine_dolce()||state==1||state==2?1u:state==128?0x80360006u:0u; // motion_dummy 0x8100144c
    }
    else if(n=="sceKernelDelayThread"){
        if(!r[0])fault(r[15],im.nid,"zero-delay scheduling contract is not implemented");
        poll();auto& thread=threads.at(current);
        thread.wake=microseconds+std::max(200u,r[0]);thread.state=Thread::waiting;kernel_objects->delayed.push_back(current);
    }
    else if(n=="sceKernelDelayThreadCB"||n=="sceDisplayWaitVblankStartCB"){
        poll();auto& waits=kernel_objects->delay_waits;
        if(const auto wait=waits.find(current);wait!=waits.end()){
            const auto delay=wait->second;waits.erase(wait);
            if(delay.notified)delay_with_callbacks(*this,c,delay.deadline);else result=0;
        }else if(n=="sceDisplayWaitVblankStartCB"){
            // Display 3.74 0x81006cec -> 0x810063a0 with a count of 1: sceDisplayWaitVblankStart below, whose waits run callbacks.
            auto& seen=kernel_objects->vblank_seen[current];seen=std::max(microseconds/16667+1,seen+1);
            delay_with_callbacks(*this,c,seen*16667);
        }else{
            if(!r[0])fault(r[15],im.nid,"zero-delay scheduling contract is not implemented");
            delay_with_callbacks(*this,c,microseconds+std::max(200u,r[0]));
        }
    }
    // SblSsMgr 3.74 0x810007e4: bit 1 of cached QA flag byte 13.
    else if(n=="sceSblQafMgrIsAllowNpTest"){
        // SblSsMgr 3.74 0x810008c4 -> 0x810007a4: QA flag byte 15 bit 0 allows it; otherwise the result is
        // ksceSysrootUtMgrHasNpTestFlag() != 0, which calls the hook SblPostSsMgr installs at start (0x8100b6b4).
        result=(kernel_objects->qa_flags[15]&1u)||update_token_flag(*this,c,im.nid)?1u:0u;
    }
    else if(n=="sceSblQafMgrIsAllowRemoteSysmoduleLoad")result=(kernel_objects->qa_flags[13]>>1)&1u;
    // SblSsMgr 3.74 user queries that only read one bit of the cached QA flags (0x810065c8), with no update token check:
    // {byte, bit} per export address.
    else if(static const std::map<std::string,std::pair<unsigned,unsigned>> qa_bits{
                {"sceSblQafManagerIsAllowKernelDebugForUser",{13,0}}, // 0x810007c4
                {"sceSblQafMgrIsAllowAllDebugMenuDisplay",{12,1}},    // 0x81000804
                {"sceSblQafMgrIsAllowLimitedDebugMenuDisplay",{6,1}}, // 0x81000824
                {"sceSblQafMgrIsAllowMinimumDebugMenuDisplay",{15,0}},// 0x81000844
                {"sceSblQafMgrIsAllowScreenShotAlways",{6,1}},        // 0x81000864
                {"sceSblQafMgrIsAllowNonQAPup",{15,0}},               // 0x81000884
                {"sceSblQafMgrIsAllowForceUpdate",{15,1}},            // 0x810008a4
                {"sceSblQafMgrIsAllowNpFullTest",{6,1}}};             // 0x810008dc
            qa_bits.contains(n)){
        auto [byte,bit]=qa_bits.at(n);result=(kernel_objects->qa_flags[byte]>>bit)&1u;
    }
    else return false;
    return true;
}

// Service group 4/9: thread/process ids, I/O priorities, AppMgr program queries, clocks, model and VshBridge console profile queries.
bool Machine::services_profile(Cpu& c,ServiceCall& call){
    PSVN_SERVICE_LOCALS
    if(n=="sceKernelGetThreadId")result=current;
    else if(n=="sceKernelGetProcessId")result=process_id(*this,c);
    else if(n=="sceIoSetPriorityForSystem"||n=="sceIoGetPriorityForSystem"){
        // IoFileMgr 3.74 0x810181d8/0x8101821c checks access before translating
        // the process UID. The two ioctls in 0x81011bd0 read and rewrite the
        // per-open record (+0x34, 0x810085b2/0x81008576), not the thread default.
        const auto access=syscall_access_level(*this,c,im.nid)&0x30;
        const uint32_t pid=process_id(*this,c);
        auto configure=[&](auto& handle){
            if(handle.owner!=pid)result=0xc0010009u;
            else if(n=="sceIoGetPriorityForSystem"){
                if(!handle.priority)fault(r[15],r[0],"initial file priority derivation is not audited");
                result=*handle.priority;
            }else if(access)fault(r[15],im.nid,"game I/O priority requires the caller's ThreadMgr flag");
            else if(r[1]>15)result=0x80010016u;
            else handle.priority=r[1];
        };
        auto& k=*kernel_objects;
        if(access==0x30)result=0x80010058u;
        else if(auto it=k.asset_handles.find(int(r[0]));it!=k.asset_handles.end())configure(it->second);
        else if(auto it=k.writable_handles.find(int(r[0]));it!=k.writable_handles.end())configure(it->second);
        else if(k.directory_handles.contains(int(r[0])))fault(r[15],r[0],"directory I/O priority is not audited");
        else result=0xc0010009u;
    }
    else if(n=="sceIoSetThreadDefaultPriorityForSystem"||n=="sceIoGetThreadDefaultPriorityForSystem"){
        // IoFileMgr 3.74 0x8101819c / 0x81011a34: ordinary guest thread state, then ACMgr capability bits 2/3.
        const auto& capability=kernel_objects->processes.at(int(process_id(*this,c))).capability;
        if(!capability)fault(r[15],im.nid,"I/O priority requires prepared process capabilities");
        // A game or non-game program has 1-3 and 6-14 only (0x81011a92, 0x81011b84), and 12-14 only on a thread with a
        // dialog stack (ThreadMgr 0x81006134 reads its attribute bit 14).
        const bool program=(*capability)[0]&0x30;
        const auto allowed=[&](uint32_t value){return program?value-1<3||value-6<9:value<16;};
        auto& priorities=kernel_objects->io_thread_priorities;
        if(n=="sceIoSetThreadDefaultPriorityForSystem"){
            if(program&&r[0]-12<3&&!kernel_objects->processes.at(int(process_id(*this,c))).dialog_threads.contains(current))result=0x80010001u;
            else if(!allowed(r[0]))result=0x80010016u;
            else priorities[current]=r[0];
        }else{
            auto priority=priorities.find(current);
            if(priority==priorities.end())fault(r[15],im.nid,"initial thread I/O priority derivation is not audited");
            result=allowed(priority->second)?priority->second:0x80010016u;
        }
    }
    else if(n=="sceAppMgrIsGameProgram"||n=="sceAppMgrIsNonGameProgram"){
        auto auth=kernel_objects->processes.at(int(process_id(*this,c))).auth_id;
        if(!auth)fault(r[15],im.nid,"process has no verified original SELF metadata");
        uint32_t category=uint32_t(*auth>>32)&0xfff00000u;
        result=n=="sceAppMgrIsGameProgram"?(category==0x21000000u||*auth==0x2f00000000000001ull):category==0x2f000000u;
    }
    else if(im.library==0x3e4f4a81u&&im.nid==0x609ea489u){
        // sceTouchSetProcessPrivilege, Touch 3.74 0x81004f40 -> 0x81003568: system programs store any value in their own record.
        if(!is_system_program(*this,c,im.nid))result=0x80350002u;
        else{kernel_objects->processes.at(int(process_id(*this,c))).touch_privilege=r[0];result=0;}
    }
    else if(im.library==0x3e4f4a81u&&(im.nid==0xf0704cf3u||im.nid==0x10a2ca25u||im.nid==0xbd59d652u||
                                    im.nid==0x6134dfbeu||im.nid==0x2d94eaeau||im.nid==0x08dd4c7cu||
                                    im.nid==0x1b9c5d14u||im.nid==0x26531526u||im.nid==0x04440622u||im.nid==0xff082df0u||
                                    im.nid==0x169a1d58u||im.nid==0xb18370c2u||im.nid==0x41194411u||
                                    im.nid==0x13cdfc43u||im.nid==0xdc8671eau||im.nid==0x2cf6d7e2u)){
        const bool density=im.nid==0xf0704cf3u;
        const bool activate=im.nid==0xbd59d652u;
        const bool set_region=im.nid==0x6134dfbeu,clear_region=im.nid==0x2d94eaeau,set_attribute=im.nid==0x08dd4c7cu;
        const bool region_call=activate||set_region||clear_region||set_attribute;
        // The Ext forms 0x810029d0, 0x81002c00 and 0x81002774 use the same samples, with their own sampling bits (record
        // byte 5, not 4) and force bits (byte 7, not 6).
        const bool extended=im.nid==0x13cdfc43u||im.nid==0xdc8671eau||im.nid==0x2cf6d7e2u;
        const bool set_sampling=im.nid==0x1b9c5d14u||im.nid==0x13cdfc43u;
        const bool get_sampling=im.nid==0x26531526u||im.nid==0xdc8671eau;
        // sceTouchPeek 0x81004900 and sceTouchRead 0x8100486c take region 0 alone. EnableTouchForce 0x81002ca0 and
        // DisableTouchForce 0x81002dd8 check only the port.
        const bool read_samples=im.nid==0x169a1d58u;
        const bool region_samples=im.nid==0x04440622u||im.nid==0x2cf6d7e2u;
        const bool peek_region=read_samples||region_samples||im.nid==0xff082df0u;
        const bool force=im.nid==0xb18370c2u||im.nid==0x41194411u;
        const uint32_t regions=region_samples?r[3]:1u;
        // Touch 3.74 0x81004d7c validates both pointers before the two ordered copies.
        // PeekRegion 0x81004a2c rejects a null buffer, counts outside 1..64 and
        // ports above 1; its filler 0x81002458 also rejects region bits above 7.
        const bool invalid_port=density?!r[0]:r[0]>1;
        const bool invalid_arg=region_call?(r[1]>7||(activate&&r[2]>1)||(set_region&&!r[2])):set_sampling?r[1]>1:
                               peek_region?(!r[1]||r[2]-1u>63u||(regions&~0xffu)):!force&&!r[1];
        if(invalid_port||invalid_arg)result=0x80350001u;
        else{
            auto& k=*kernel_objects;
            // Touch 3.74 0x8100164c: only boards 0x30 and 0x31 have other densities, and it reads no panel flag.
            // A PS TV loads touch_dummy.skprx instead: the same answers for two panels that never see a finger (0x810002d4).
            if(!k.audited_model()||k.swapped_heads()||k.idu_mode||k.dolce_override())
                fault(r[15],im.nid,"touch is only verified for the retail Wi-Fi handheld panels");
            if(force){
                auto& mask=k.processes.at(int(process_id(*this,c))).touch_force_mask;const auto bit=uint8_t(1u<<r[0]);
                mask=im.nid==0xb18370c2u?uint8_t(mask|bit):uint8_t(mask&~bit);result=0;
            }else if(peek_region){
                // 0x81003b84 without the read bit: copy min(count,64) samples
                // ending at the newest, without moving any read position.
                // Each record gets timestamp, status and reportNum 0; reports
                // are added only while sampling is on (flag bit 31).
                sample_touch_panels(k,microseconds);
                auto& process=k.processes.at(int(process_id(*this,c)));
                auto& ring=process.touch_rings[r[0]];
                // 0x81001f74: a read waits for a panel frame it has not returned yet. The filler then gives at most the new
                // frames, the newest last, and moves the position past all of them.
                if(read_samples&&ring.read==ring.next){
                    auto& thread=threads.at(current);thread.wake=(k.touch_frame+1)*16667;thread.state=Thread::waiting;
                    c.exclusive=false;service_redirected=true;return true;
                }
                // 0x810013a4: only another panel controller or Welcome Park gets measured force; others read 0x80 when enabled.
                // No program enables the extended force bits yet: EnableTouchForceExt is not implemented.
                const uint8_t pressure=!extended&&(process.touch_force_mask>>r[0])&1?0x80:0;
                if(pressure&&(!process.compiled_sdk||*process.compiled_sdk<0x2500000u||process.sysroot_title_id==std::string("NPXS10007")))
                    fault(r[15],im.nid,"touch force of this program is not audited");
                const bool sampling=((extended?process.touch_extended_sampling_mask:process.touch_sampling_mask)>>r[0])&1;
                const uint32_t count=std::min(r[2],read_samples?(ring.next-ring.read)&63u:64u);
                if(read_samples)ring.read=ring.next;
                uint32_t slot=ring.next;
                for(uint32_t i=count;i--;){
                    slot=slot?slot-1:63;
                    const auto& sample=ring.samples[slot];
                    uint8_t* record=k.touch_data_buffer.data()+i*0x90;
                    std::memcpy(record,&sample.timestamp,8);
                    std::memcpy(record+8,&sample.status,4);
                    std::memset(record+12,0,4);
                    // 3.74 0x81004438 filters by the region assigned at
                    // sampling, then copies a 16-byte report.
                    // A privileged process (0x81002578 -> 0x81003e72) also receives the
                    // contacts of other owners, whatever the requested regions.
                    // Attribute bit 0 hides them (0x81003e78), and their information word reads zero.
                    const bool own=sample.owner==int(process_id(*this,c))&&sample.region>=0&&(regions>>sample.region)&1;
                    if(sampling&&sample.contact&&(own||(process.touch_privilege&&!(sample.attribute&1)))){
                        record[12]=1;
                        std::memset(record+16,0,16);
                        record[16]=sample.id;record[17]=pressure;
                        std::memcpy(record+18,&sample.x,2);
                        std::memcpy(record+20,&sample.y,2);
                        if(own)std::memcpy(record+30,&sample.info,2);
                    }
                }
                // 0x81004a86 copies the whole shared records to the caller.
                std::memcpy(ptr(r[1],count*0x90,true),k.touch_data_buffer.data(),count*0x90);
                result=count;
            }else if(set_sampling||get_sampling){
                // 0x810028bc returns the previous bit even for a repeated
                // request. 0x81004c0c copies the current bit on success only.
                auto& process=k.processes.at(int(process_id(*this,c)));
                auto& mask=extended?process.touch_extended_sampling_mask:process.touch_sampling_mask;
                const auto bit=uint8_t(1u<<r[0]);
                const uint32_t previous=(mask&bit)!=0;
                if(get_sampling)write(r[1],previous,4);
                else{
                    result=previous;
                    if(r[1])mask|=bit;
                    else mask&=uint8_t(~bit);
                }
            }else if(region_call){
                // SetRegion 0x81002f10, ClearRegion 0x8100302c, SetRegionAttr 0x810030f0 and ActivateRegion 0x81003198.
                // A rectangle lies inside the panel's active area; an empty one can be activated but not set.
                auto& region=k.processes.at(int(process_id(*this,c))).touch_regions[r[0]][r[1]];
                const auto inside=[&](const std::array<int16_t,4>& rect){
                    return rect[0]>=0&&rect[1]>=(r[0]?108:0)&&rect[0]+rect[2]-1<=1919&&rect[1]+rect[3]-1<=(r[0]?889:1087);
                };
                result=0;
                if(set_region){
                    std::array<int16_t,4> rect;std::memcpy(rect.data(),ptr(r[2],8),8);
                    if(rect[2]<=0||rect[3]<=0||!inside(rect))result=0x80350001u;
                    else region={true,rect,r[3]};
                }else if(clear_region)region={};
                else if(set_attribute)region.attribute=r[2];
                else if(!r[2])region.active=false;
                else if(inside(region.rect))region.active=true;
                else result=0x80350001u;
            }else if(density){
                // 0x81001662..168a, 0x810034e8: front and rear horizontal density, F32 bits.
                write(r[0],0x418c51ec,4);write(r[1],0x418c51ec,4);
            }else{
                // 0x810015de..1648, 0x8100349c: rear active Y is narrower than display Y.
                std::array<uint16_t,24> panel{0,0,1919,1087,0,0,1919,1087,0x8001};
                if(r[0]){panel[1]=108;panel[3]=889;}
                std::memcpy(ptr(r[1],48,true),panel.data(),48);
            }
        }
    }
    else if(im.library==0x1082da7fu&&(im.nid==0x1db00f10u||im.nid==0xea3e3715u||
                                     im.nid==0x1e490401u||im.nid==0x2085d15du)){
        // ScePower 3.74 0x81007950 and 0x81007800. D29 uses the handheld
        // software scale (Baryon <= 0x01040104), without a critical event.
        // A controller supplying its own level pair is a different path.
        const auto& state=kernel_objects->power_state;
        if(!state||!state->battery_present||!state->battery_percent||*state->battery_percent>100)
            fault(r[15],im.nid,"battery level requires a virtual handheld charge");
        const uint32_t percent=*state->battery_percent;
        if(im.nid==0x1db00f10u)result=4;
        else if(im.nid==0xea3e3715u)result=percent<=34?1u:percent<=54?2u:percent<=69?3u:4u;
        else if(im.nid==0x2085d15du)result=percent; // 0x810076ec reads the same charge word.
        else{
            // 0x810072bc: without external power or a charge event, the charging bit is clear.
            if(state->external_power)fault(r[15],im.nid,"handheld charging events are not audited");
            result=0;
        }
    }
    else if(im.library==0x1082da7fu&&im.nid==0x87440f5eu){
        // scePowerIsPowerOnline 0x81007278: without a charge event, Syscon's external supply bit (0x81003444).
        if(!kernel_objects->power_state)fault(r[15],im.nid,"no D29 virtual power profile for this model_info");
        result=kernel_objects->power_state->external_power;
    }
    else if(n=="scePowerSetConfigurationMode"){
        // Power 3.74 0x810059cc. Each mode sets the caller's ARM, GPU crossbar and GPU requests and its flags at +0x38: bits
        // 0-1 for radio use (0x81003e10), bits 4-5 for the modes that give it up (0x81005728). The hardware follows the
        // highest request; the runtime has no clock or backlight limit to change.
        // shortcut: guest speed does not follow the clocks.
        struct Mode {uint32_t id,arm,xbar,gpu,clear,set;};
        static constexpr std::array<Mode,6> modes{{{0x80,333,111,111,0x30,3},{0x800,333,166,166,3,0x30},{0x1080,333,166,111,0x30,3},
            {0x10800,333,166,166,0x30,3},{0x10080,444,166,166,0x12,0x21},{0x10880,444,166,166,0x30,3}}};
        const auto mode=std::find_if(modes.begin(),modes.end(),[&](const auto& item){return item.id==r[0];});
        // 0x10880 exists only on PS TV (0x81005af6).
        if(!kernel_objects->audited_model()||kernel_objects->dolce_override())fault(r[15],r[0],"power configuration modes of this console model are not audited");
        if(mode==modes.end()||(mode->id==0x10880&&!kernel_objects->genuine_dolce()))result=0x802b0000u;
        else if(mode->id==0x10080)fault(r[15],r[0],"the process attribute that allows the 444 MHz mode (ProcessMgr +0x40a bit 1) is not modelled");
        else{
            auto& process=process_clocks(*this,c,im.nid);
            (*process.power_clocks)[1]=mode->arm;(*process.power_clocks)[2]=mode->xbar;(*process.power_clocks)[3]=mode->gpu;
            process.power_flags=(process.power_flags&~mode->clear)|mode->set;
            result=0;
        }
    }
    else if(n=="scePowerGetBusClockFrequency"||n=="scePowerGetArmClockFrequency"||n=="scePowerGetGpuXbarClockFrequency"||n=="scePowerGetGpuClockFrequency"){
        // Power 3.74 returns the caller's process-local request (+0x28 bus, +0x2c ARM, +0x30 GPU
        // crossbar, +0x34 GPU). 0x81004b80 sets 222/333/111 MHz at process creation, plus GPU 111
        // for a game program (ACMgr 3.74 0x81000738); other programs request no GPU clock.
        auto& process=process_clocks(*this,c,im.nid);
        result=(*process.power_clocks)[n=="scePowerGetBusClockFrequency"?0:n=="scePowerGetArmClockFrequency"?1:n=="scePowerGetGpuXbarClockFrequency"?2:3];
    }
    else if(n=="sceKernelGetModelForCDialog"||n=="sceKernelGetModel")result=kernel_objects->model_info&0xffff0000u;
    // AppMgr 3.74 0x81032044 -> 0x81014cfc calls ksceSblACMgrIsDevelopmentMode (ACMgr 0x81000b8c) with no caller check.
    else if(n=="sceAppMgrIsDevelopmentMode")result=(kernel_objects->dip_switches[159/32]>>(159%32))&1u;
    else if(im.library==0x5cd2cad1u&&im.nid==0xb94daa2fu){
        // _sceErrorHistorySetDefaultFormat, SceError 3.74 0x81000ce0 -> 0x81000768.
        // Copy both words before checking the flag. Only bit 0 is defined and required.
        if(!r[0])result=0x80010016u;
        else{
            std::array<uint32_t,2> format;
            std::memcpy(format.data(),ptr(r[0],sizeof format),sizeof format);
            if(format[1]!=1)result=0x80010016u;
            else{kernel_objects->error_history_format=format[0];result=0;}
        }
    }
    else if(im.library==0xd473f968u&&im.nid==0x6e283e2eu){
        // SblSsMgr 3.74 snapshots KBL+0x70 at 0x81003100. The user stub
        // 0x81003b38 copies all 16 bytes, with no alignment requirement.
        if(!r[0])result=0x800f0c16u;
        else if(!kernel_objects->open_psid)fault(r[15],im.nid,"console OpenPSID not provided (KBL +0x70)");
        else{
            const auto& id=*kernel_objects->open_psid;
            std::memcpy(ptr(r[0],id.size(),true),id.data(),id.size());
            result=0;
        }
    }
    else if(im.library==0xc436f916u&&im.nid==0x282027b7u){
        // RegMgr 3.74 sceRegMgrIsBlueScreen: the user wrapper at 0x8100d460
        // substitutes 0x80010058 for unprivileged callers. On an initialized
        // store, 0x810041fa normalizes only RegMgr errors and classifies their
        // low 15 bits. The optional kernel event does not change this result.
        auto error=is_system_program(*this,c,im.nid)?r[0]:0x80010058u;
        if((error>>16)==0x800du)error&=~0x8000u;
        result=error-0x800d2711u<=0x271au;
    }
    else if(im.library==0x35c5acd4u&&im.nid==0xf183726eu){
        // _vshSblAimgrGetConsoleId, VshBridge 3.74 0x81004024: system check, null output, then 16 bytes copied out.
        if(!is_system_program(*this,c,im.nid)){if(r[0])std::memset(ptr(r[0],16,true),0,16);result=0x80010058u;}
        else if(!r[0])result=0x800f0c16u;
        else if(!kernel_objects->console_id)fault(r[15],im.nid,"console ConsoleId not provided (secure module)");
        else{std::memcpy(ptr(r[0],16,true),kernel_objects->console_id->data(),16);result=0;}
    }
    else if(im.library==0x35c5acd4u&&(im.nid==0x70f1bd81u||im.nid==0xab49f6e3u||im.nid==0x8bf60888u||im.nid==0xc49d8699u||im.nid==0xfa280b0bu||im.nid==0xaf6a2745u)){
        // Secure clock and alarm, RTC 3.74 0x81001b78 and 0x81002058-0x81002310. Module start clears the secure-clock flag
        // (+0x50) unless the Syscon scratch holds a secure base, and only the setters, which are not implemented, raise it (D11).
        const bool get=im.nid==0xfa280b0bu||im.nid==0xaf6a2745u;
        if((get||im.nid==0xc49d8699u)&&r[0])ptr(r[0],8,get);
        uint64_t tick=0;
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(im.nid==0x70f1bd81u){
            auto callback=kernel_objects->callbacks.find(int(r[0]));
            if(callback==kernel_objects->callbacks.end())fault(r[15],r[0],"RTC callback UID conversion failure is not audited");
            if(kernel_objects->rtc_secure_callback)result=0x80251003u;
            else{notify_callback(*this,callback->second,0);kernel_objects->rtc_secure_callback=r[0];result=0;}
        }
        else if(im.nid==0xab49f6e3u){
            if(!kernel_objects->callbacks.contains(int(r[0])))fault(r[15],r[0],"RTC callback UID conversion failure is not audited");
            if(kernel_objects->rtc_secure_callback!=r[0])result=0x80251004u;
            else{kernel_objects->rtc_secure_callback.reset();result=0;}
        }
        else if(im.nid==0xaf6a2745u&&!r[0])result=0x80251001u;
        else{if(im.nid==0xaf6a2745u)tick=62451129600000000ull;result=0x80251002u;}
        if(get&&r[0]){write(r[0],uint32_t(tick),4);write(r[0]+4,uint32_t(tick>>32),4);}
    }
    else if(im.library==0x35c5acd4u&&(im.nid==0x8e7f67f1u||im.nid==0xaba88997u)){
        // vshCtrlSetIdleCancelKey/Threshold, Ctrl 3.74 0x81005164 and 0x810051f0. Distances are -1 (never) to 0x7f.
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(im.nid==0x8e7f67f1u){for(unsigned i=0;i<4;i++)kernel_objects->idle_cancel_keys[i]=r[i];result=0;}
        else if(r[0]+1>0x81||r[1]+1>0x81)result=0x80340001u;
        else{for(unsigned i=0;i<2;i++)kernel_objects->idle_cancel_threshold[i]=r[i]==0xffffffffu?0x81:r[i];result=0;}
    }
    else if(im.library==0x35c5acd4u&&im.nid==0x59f24c78u){
        // vshCtrlSetVibrationSetting, VshBridge 3.74 0x810006c4 -> Ctrl 0x81005dc0: Ctrl only keeps the value, for the
        // actuator requests that are not implemented here.
        result=is_system_program(*this,c,im.nid)?0u:0x80010058u;
    }
    else if(im.library==0x35c5acd4u&&im.nid==0x9dfa6d33u){
        // _vshSblSsGetNvsData(item, out, unit, {size, ?}), VshBridge 3.74 0x8100418c and SblSsMgr 0x8100013c: a zeroed 0x20-byte
        // buffer is copied out whatever the result. Item 5 is the byte at 0x486, whose bit 0 D13 deduces.
        ptr(r[3],8);const uint32_t size=read(r[3],4),unit=r[2];
        std::array<uint8_t,0x20> data{};
        if(!r[1])fault(r[15],im.nid,"the NVS getter's null output error is not audited");
        else if(size>0x20)result=0x8002710bu;
        else{
            if(!is_system_program(*this,c,im.nid))result=0x80010058u;
            else if(r[0]>5||(unit!=1&&unit!=2&&unit!=4&&unit!=8&&unit!=0x10&&unit!=0x20))result=0x800f0016u;
            else if(r[0]!=5)fault(r[15],r[0],"this Syscon NVS item has no imported or deduced value");
            else{data[0]=external_memory_card(*this,c,im.nid);result=0;}
            std::memcpy(ptr(r[1],size,true),data.data(),size);
        }
    }
    else if(im.library==0x35c5acd4u&&im.nid==0x74311638u){
        // _vshKernelGetCompiledSdkVersionByPid, VshBridge 3.74 0x81000120 -> ProcessMgr 0x81000a68: pid 0 is the caller.
        const int pid=r[0]?int(r[0]):int(process_id(*this,c));
        const auto process=kernel_objects->processes.find(pid);
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(process==kernel_objects->processes.end())result=0x80029001u;
        else if(!process->second.compiled_sdk||!r[1])fault(r[15],im.nid,"the SDK version of a program without process parameters is not audited");
        else{write(r[1],*process->second.compiled_sdk,4);result=0;}
    }
    else if(im.library==0x35c5acd4u&&im.nid==0x71d9db5cu){
        // vshKernelSendSysEvent, VshBridge 3.74 0x810000bc: event 0 is "shell ready". Its first call prints that line and runs
        // the sysroot +0x3a8 callback, whose setter (0xc5eaf5f7) no 3.74 kernel module imports.
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(r[0])result=0x80010016u;
        else{if(!kernel_objects->shell_ready)std::cerr<<"vshbridge : shell ready\n";kernel_objects->shell_ready=true;result=0;}
    }
    else if(im.library==0x35c5acd4u&&im.nid==0x99506729u){
        // _vshSblSsDecryptWithPortability(key type, iv, {size, data[32]}, output), VshBridge 3.74 0x8100433c -> 0x810019c0.
        // The output is copied out on every result: zeros, with the input's size once the arguments are accepted.
        std::array<uint8_t,0x24> in{},out{};
        if(r[1])ptr(r[1],16);
        if(r[2])std::memcpy(in.data(),ptr(r[2],in.size()),in.size());
        uint32_t size;std::memcpy(&size,in.data(),4);
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(r[0]>0x14||!r[1]||!r[2]||!r[3])result=0x800f0016u;
        else{
            std::memcpy(out.data(),&size,4);
            if(size>0x20||size&15)result=0x800f1716u; // SblSsMgr 0x81000394
            else if(!r[0]){std::memcpy(out.data()+4,in.data()+4,size);result=0;} // 0x81000378: type 0 has no key
            else{
                // Types 1-20 use keys inside a secure module. The runtime holds no key (D43), so that module never starts:
                // SblSmComm 0x81000488 reports a start status it does not know as 0x800f0016.
                kernel_objects->secure_key_refusals++;result=0x800f0016u;
            }
        }
        if(r[3])std::memcpy(ptr(r[3],out.size(),true),out.data(),out.size());
    }
    else if(im.library==0x35c5acd4u&&im.nid==0x04f5fc78u){
        // _vshLedSetMode(id, mode, config, {config size, ?}), VshBridge 3.74 0x81003a64 and 0x81000888, then ScePower 0x81007c04.
        // Mode 3 and, on handheld boards (hardware info byte 2 up to 0x7f), mode 0 of LED 2 take a fixed configuration.
        // shortcut: the host window has no LED, so its blinking is not simulated.
        const uint32_t size=read(r[3],4);read(r[3]+4,4);
        std::array<uint32_t,2> config{};
        if(r[2]&&size>8)result=0x8002710bu;
        else{
            if(r[2])std::memcpy(config.data(),ptr(r[2],size),size);
            uint32_t mode=r[1];
            if(!is_system_program(*this,c,im.nid))result=0x80010058u;
            else if(mode==3||(r[0]<8&&r[0]!=2))fault(r[15],im.nid,"only the PS button LED modes other than 3 are audited");
            else if(r[0]>7)result=0x803f0140u;
            else if(mode>4)result=0x803f0141u;
            else{
                if(!mode){
                    if(!kernel_objects->audited_model())fault(r[15],im.nid,"PS button LED of this model is not established");
                    if(!kernel_objects->slim_board()){mode=1;config={8,9};}
                }
                kernel_objects->ps_led={mode,config};result=0;
            }
        }
    }
    else if(im.library==0x35c5acd4u&&im.nid==0xcec8b917u){
        // VshBridge 3.74 0x81000e00: system check, then bit 1 of ksceSysconGetHardwareInfo.
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(!kernel_objects->audited_model())fault(r[15],im.nid,"WWAN profile for this model is not established");
        else result=kernel_objects->wwan_present;
    }
    else if(im.library==0xd197e3c7u&&(im.nid==0x0a06b7e4u||im.nid==0x103eb2b0u)){
        // Ctrl 3.74 0x81006adc/0x81006b00 translate the process UID before the
        // callback count check. Both operations return that count on success.
        auto& k=*kernel_objects;const int uid=int(r[0]),pid=int(process_id(*this,c));
        const auto cb=k.callbacks.find(uid);
        if(cb==k.callbacks.end()){
            if(!threads.contains(uid)||!k.thread_process.contains(uid)||k.thread_process.at(uid)!=pid)
                fault(r[15],r[0],"BD remote cannot translate this process UID");
            result=0x803400ffu;
        }else if(!k.thread_process.contains(cb->second.thread)||k.thread_process.at(cb->second.thread)!=pid)
            fault(r[15],r[0],"BD remote callback is not owned by the caller");
        else{
            // 0x810057b0/0x810058f0: the remote's separate table accepts duplicates,
            // fills the first free pair and removes only the first matching UID.
            auto& slots=k.bd_rmc_listeners;const bool add=im.nid==0x0a06b7e4u;
            auto slot=std::find_if(slots.begin(),slots.end(),[&](const auto& s){return add?!s:(s&&s->callback==uid&&s->process==pid);});
            const auto count=cb->second.notify_count;
            if((count>>31)||slot==slots.end())result=0x803400ffu;
            else{
                if(add)*slot=KernelObjects::CtrlListener{uid,pid};
                else slot->reset();
                result=count;
            }
        }
    }
    else if(im.library==0x35c5acd4u&&(im.nid==0xefcbc92cu||im.nid==0xf34e028au)){
        // _vshAppMgrCloudDataGetMcId/SetMcId 0x81004f30/0x81004f84 -> AppMgr 3.74 0x8102dc60/0x8102d9b4. Type 1 reads or
        // writes the card's media ID block, type 2 tm0:/clouddata/mcid.dat, and other types follow NVS item 5.
        // Without a card its open (sdstor0:xmc-lp-act-mediaid) fails: 0x80800087. Get copies its zeroed output anyway.
        // The virtual card (D45) keeps that partition's first sector in "<ux0>.mediaid"; without the file the card was never
        // given an ID, which Get answers 0x80800085. Set without a value generates a random one.
        const bool get=im.nid==0xefcbc92cu;std::array<uint8_t,8> card{};
        if(r[1]&&!get)ptr(r[1],8);
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(get&&!r[1])result=0x80800001u;
        else{
            if(r[0]==2||(r[0]!=1&&!external_memory_card(*this,c,im.nid)))fault(r[15],r[0],"cloud data ID in tm0 is not implemented");
            auto& k=*kernel_objects;constexpr std::array<uint8_t,8> none{};
            if(!k.ux0){empty_slot_error(*this,c,im.nid,"mcd");result=0x80800087u;}
            else{
                const auto file=k.ux0->root.string()+".mediaid";
                if(get&&k.memory_card_id==none){
                    std::ifstream input(file,std::ios::binary);const std::string sector((std::istreambuf_iterator<char>(input)),{});
                    if(sector.size()&&sector.size()!=512)fault(r[15],im.nid,"the media ID sector of the memory card is not 512 bytes");
                    uint32_t head[3]{};if(!sector.empty())std::memcpy(head,sector.data(),12);
                    if(head[0]==0x4d494400u&&head[1]==1&&(head[2]&1))std::memcpy(k.memory_card_id.data(),sector.data()+12,8);
                    else result=0x80800085u;
                }else if(!get){
                    std::array<uint8_t,8> value=k.memory_card_id;
                    if(r[1])std::memcpy(value.data(),ptr(r[1],8),8);
                    else if(value==none){std::random_device rng;for(auto& byte:value)byte=uint8_t(rng());}
                    std::string sector(512,'\0');const uint32_t head[3]{0x4d494400u,1,1}; // 0x8102dae6
                    std::memcpy(sector.data(),head,12);std::memcpy(sector.data()+12,value.data(),8);std::memset(sector.data()+20,0xff,8);
                    replace_file(file,sector);k.memory_card_id=value;
                }
                if(get&&result!=0x80800085u)card=k.memory_card_id;
                if(result!=0x80800085u)result=0;
            }
        }
        if(get&&r[1])std::memcpy(ptr(r[1],8,true),card.data(),8);
    }
    else if(im.library==0x35c5acd4u&&im.nid==0xe842333eu){
        // _vshAppMgrBgdlSetQueueStatus 0x81004c00 -> AppMgr 3.74 0x81025270 keeps the whole 0x700-byte block.
        if(r[0])ptr(r[0],0x700);
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(!r[0])result=0x80801001u;
        else{std::memcpy(kernel_objects->download_queue.data(),ptr(r[0],0x700),0x700);result=0;}
    }
    else if(im.library==0x35c5acd4u&&(im.nid==0x25b77e4fu||im.nid==0x64db80c8u)){
        // VshBridge 3.74 0x810007b0/0x810007f4 checks the system capability before PUID conversion.
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else{
            auto& k=*kernel_objects;const int uid=int(r[0]),pid=int(process_id(*this,c));
            auto cb=k.callbacks.find(uid);
            if(cb==k.callbacks.end()||!k.thread_process.contains(cb->second.thread)||k.thread_process.at(cb->second.thread)!=pid)
                fault(r[15],r[0],"Ctrl listener requires a callback owned by the caller");
            // Ctrl 0x810054c4 stores the first free pair, accepts duplicates and
            // returns zero even if all 16 slots are in use. 0x810055c8 clears all matches.
            if(im.nid==0x25b77e4fu){
                for(auto& slot:k.ctrl_listeners)if(!slot){slot=KernelObjects::CtrlListener{uid,pid};break;}
            }else for(auto& slot:k.ctrl_listeners)if(slot&&slot->callback==uid)slot.reset();
            result=0;
        }
    }
    else if(n=="vshSblSsIsDevelopmentMode"){
        // VshBridge 3.74 0x81001da4: a non-system caller gets IsSystemProgram's 0; otherwise ACMgr 0x81000b8c returns
        // ksceKernelCheckDipsw(159).
        result=is_system_program(*this,c,im.nid)?(kernel_objects->dip_switches[159/32]>>(159%32))&1u:0u;
    }
    else if(n=="vshKernelCheckModelCapability"||n=="vshNpDrmIsLooseAccountBind"||n=="vshRtcRegisterCallback"||n=="vshSblAimgrIsDolce"||n=="vshSblAimgrIsTest"||n=="vshSblAimgrIsTool"||n=="vshSblAimgrIsDEX"||n=="vshSblAimgrIsCEX"||n=="vshSblUtMgrHasStoreFlag"||n=="vshSblUtMgrHasComTestFlag"||n=="vshSblQafMgrIsAllowShowTitleUpgradeInfo"||n=="vshSblQafMgrIsAllowFakeACInstall"||n=="vshSblQafMgrIsAllowLiblocationChangeModel"||n=="vshSblQafMgrIsAllowKeepCoreFile"||n=="vshSblQafMgrIsAllowLoadMagicGate"||n=="vshSblQafMgrIsAllowSystemAppDebug"||n=="vshIoDeleteMountEvent"||n=="vshIoDeleteErrorEvent"||n=="vshPowerSetPowerSwMode"||n=="_vshRtcSetAlarmTick"||n=="_vshRtcSetCurrentTick"||n=="vshPowerGetWakeupFactor"||n=="sceRegMgrGetKeyInt"||n=="sceSblPmMgrGetCurrentMode"||n=="vshSysconIsIduMode"||n=="vshSysconIsMCEmuCapable"||n=="sceRegMgrRegisterCallback"||n=="sceRegMgrAddRegistryCallback"||n=="sceRegMgrStartCallback"||n=="sceRegMgrSetKeyInt"||n=="_vshAppMgrSystemParamDateTimeSetConf"||n=="vshRtcSetConf"||n=="vshIdStorageLookup"||n=="vshIoCreateMountEvent"||n=="vshIoCreateErrorEvent"||n=="_vshIoMount"||n=="vshIoUmount"||n=="vshDisplaySetInvertColors"||n=="vshDisplayRegisterFrameBufCallback"||n=="_vshDisplaySetViewportConf"){
        uint64_t alarm_tick=0;
        // VshBridge 3.74 copies the 20-byte configuration from user memory before its system-program check.
        std::array<uint8_t,20> date_time_conf{};
        if(n=="_vshAppMgrSystemParamDateTimeSetConf"&&r[0])std::memcpy(date_time_conf.data(),ptr(r[0],20),20);
        if((n=="_vshRtcSetAlarmTick"||n=="_vshRtcSetCurrentTick")&&r[0]){ptr(r[0],8);alarm_tick=uint64_t(read(r[0],4))|(uint64_t(read(r[0]+4,4))<<32);}
        // VshBridge 3.74 0x81003904 copies the 8-byte option, then option[0] (at most 20) bytes of the configuration.
        std::optional<std::array<uint32_t,5>> viewport;bool viewport_oversize=false;
        if(n=="_vshDisplaySetViewportConf"){
            ptr(r[3],8);const auto size=read(r[3],4);
            if(r[2]&&size>20)viewport_oversize=true;
            else if(r[2]){
                if(size!=20)fault(r[15],size,"partial viewport configuration copies leave kernel stack words unaudited");
                ptr(r[2],20);viewport.emplace();for(unsigned i=0;i<5;i++)(*viewport)[i]=read(r[2]+4*i,4);
            }
        }
        // VshBridge 3.74 0x81003df4 copies the last three arguments of a mount before the same check.
        if(n=="_vshIoMount")ptr(r[3],0x18);
        if(viewport_oversize)result=0x8002710bu;
        else if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        // VshBridge 3.74 returns bit 7 of the Syscon hardware info word.
        else if(n=="vshSysconIsIduMode")result=kernel_objects->idu_mode;
        // VshBridge 3.74 0x81000f40: bit 4 of the same word.
        else if(n=="vshSysconIsMCEmuCapable")result=kernel_objects->internal_memory_card;
        else if(n=="_vshDisplaySetViewportConf"){
            // Display 3.74 0x81003c88: head/plane check, 20-byte {size,x,y,w,h}; (0,0,960,544) is the identity.
            if(r[0]>1||r[1]>1)result=0x80290000u;
            else if(viewport&&((*viewport)[0]!=20||(*viewport)[1]>640||(*viewport)[2]>364))result=0x80290001u;
            else{
                const bool identity=!viewport||((*viewport)[1]==0&&(*viewport)[2]==0&&(*viewport)[3]==960&&(*viewport)[4]==544);
                auto& slot=kernel_objects->display_viewport[r[0]][r[1]];
                if(identity)slot.reset();else slot=std::array<uint32_t,4>{(*viewport)[1],(*viewport)[2],(*viewport)[3],(*viewport)[4]};
            }
        }
        else if(n=="vshDisplayRegisterFrameBufCallback"){
            // VshBridge 3.74 0x8100060c converts the caller's UID and sets bit 30 on
            // conversion errors. Display 0x81005cd8 replaces the default head's slot
            // after checking ThreadMgr class 8. Registration itself does not notify.
            auto& k=*kernel_objects;
            const int uid=int(r[0]),pid=int(process_id(*this,c));
            auto callback=k.callbacks.find(uid);
            const int owner=callback==k.callbacks.end()?uid:callback->second.thread;
            if(!k.thread_process.contains(owner)||k.thread_process.at(owner)!=pid)result=0xc0024501u;
            else if(callback==k.callbacks.end())result=0x800280a1u;
            else if(!k.audited_model()||k.swapped_heads())
                fault(r[15],im.nid,"default display callback head is not audited for this model");
            else k.framebuffer_callback[k.primary_head()]=uid;
        }
        else if(n=="vshDisplaySetInvertColors"){
            // VshBridge 3.74 0x81000568 -> Display 0x81002ff4: head check, raw enable stored, CSC reconfigured.
            if(r[0]>1)result=0x80290000u;
            else{kernel_objects->display_invert[r[0]]=r[1];kernel_objects->display_color_configured=true;}
        }
        else if(n=="sceRegMgrRegisterCallback"){
            require_own_callback(*this,c,im.nid);
            auto& slots=kernel_objects->registry_callbacks;
            if(std::any_of(slots.begin(),slots.end(),[&](auto& s){return s&&s->callback==int(r[0]);}))result=0x800d0025u;
            else{auto slot=std::find(slots.begin(),slots.end(),std::nullopt);
                if(slot==slots.end())result=0x800d0026u;else{*slot=KernelObjects::RegistryCallback{int(r[0]),{}};result=uint32_t(slot-slots.begin());}}
        }
        else if(n=="sceRegMgrStartCallback"){
            require_own_callback(*this,c,im.nid);
            auto& slots=kernel_objects->registry_callbacks;
            auto slot=std::find_if(slots.begin(),slots.end(),[&](auto& s){return s&&s->callback==int(r[0]);});
            if(slot==slots.end())result=0x800d0027u;
            else{if((*slot)->categories.empty())(*slot)->categories.push_back("");(*slot)->started=true;result=uint32_t(slot-slots.begin());}
        }
        else if(n=="sceRegMgrAddRegistryCallback"){
            require_own_callback(*this,c,im.nid);
            auto& slots=kernel_objects->registry_callbacks;
            auto slot=std::find_if(slots.begin(),slots.end(),[&](auto& s){return s&&s->callback==int(r[0]);});
            if(!r[1])result=0x800d0004u;
            else{
                std::string category;
                for(uint32_t i=0;i<256;i++){char ch=char(read(r[1]+i,1));if(!ch)break;category+=ch;}
                if(category.size()>255)result=0x800d000au;
                else if(slot==slots.end())result=0x800d0027u;
                else if((*slot)->categories.size()==5)result=0x800d0026u;
                else{
                    // RegMgr matches one key or a category's key range in its full key tree; only store keys, integer
                    // and D38 string alike, are known here.
                    const auto prefix=category+"/";
                    auto known=[&](const auto& values){auto key=values.lower_bound(prefix);
                        return values.count(category)||(key!=values.end()&&!key->first.compare(0,prefix.size(),prefix));};
                    if(!known(kernel_objects->registry)&&!known(kernel_objects->registry_strings))fault(r[15],im.nid,("registry callback category has no key in the console store: "+category).c_str());
                    (*slot)->categories.push_back(category);result=0;
                }
            }
        }
        else if(n=="sceSblPmMgrGetCurrentMode"){
            // SblPostSsMgr 3.74 caches KBL DIP switch 98 at initialization and copies that byte out.
            if(!r[0])result=0x800f0a16u;
            else write(r[0],(kernel_objects->dip_switches[98/32]>>(98%32))&1u,1);
        }
        else if(n=="sceRegMgrGetKeyInt"||n=="sceRegMgrSetKeyInt"){
            bool set=n=="sceRegMgrSetKeyInt";
            auto terminated=[&](uint32_t address,unsigned capacity){
                for(unsigned i=0;i<capacity;i++){
                    if(uint64_t(address)+i>0xffffffffu)fault(r[15],address,"registry name crosses guest address limit");
                    if(!read(address+i,1))return true;
                }
                return false;
            };
            if(!r[0]||!r[1]||(!set&&!r[2]))result=0x800d0004u;
            else if(!terminated(r[0],256))result=0x800d000au;
            else if(!terminated(r[1],26))result=0x800d0014u;
            else{
                auto path=string(r[0])+"/"+string(r[1]);
                auto value=kernel_objects->registry.find(path);
                const bool string_key=kernel_objects->registry_strings.contains(path);
                if(value==kernel_objects->registry.end()&&!string_key)fault(r[15],im.nid,("registry store has no value for "+path+"; its default depends on region/model context or it is not resolved").c_str());
                // System programs pass RegMgr's caller check; retail consoles run in mode 1, Dolce in mode 4.
                result=registry_access_error(*this,c,path,im.nid);
                if(!result&&string_key)result=0x800d000bu; // D38: the type check follows class and mode (0x81004e3e, 0x810046e6)
                unsigned access=kernel_objects->registry_attributes.at(path).access&~0x6000u;
                if(!result&&set)write_registry_int(*this,path,access,r[2]);
                if(!set&&!result)write(r[2],value->second,4);
            }
        }
        else if(n=="vshPowerSetPowerSwMode"){
            if(r[0]&~7u)result=0x802b0000u;
            else{
                // Power 3.74 0x8100252c: bit 2 also turns a panel off that was only dark.
                kernel_objects->power_switch_mode=r[0];
                if((r[0]&4u)&&kernel_objects->idle_expired[2])switch_panel(*this,false);
            }
        }
        else if(n=="_vshRtcSetAlarmTick"){
            if(r[1]!=1)fault(r[15],im.nid,"alternate RTC alarm modes require Syscon wake-up support");
            // A new compare value takes a raised signal down, which the driver reports after the change (0x81000d42).
            const bool raised=kernel_objects->rtc_alarm&&kernel_objects->rtc_alarm->fired;
            arm_rtc_alarm(*this,alarm_tick,r[1]);
            if(raised)notify_rtc_callback(*this);
        }
        else if(n=="_vshRtcSetCurrentTick"){
            // VshBridge 3.74 0x81003640 -> RTC 0x81000ed8: the new base is the tick minus the system time, Syscon keeps
            // it, the software alarm is armed again and the registered callback is notified.
            auto& k=*kernel_objects;
            if(!r[0])result=0x80251001u;
            else if(!k.rtc_base_tick)fault(r[15],im.nid,"console RTC has no base tick; D11 clock state is required");
            else{
                k.rtc_change+=alarm_tick-microseconds-*k.rtc_base_tick;k.rtc_base_tick=alarm_tick-microseconds;
                if(!k.rtc_change_file.empty()){
                    std::ofstream file(k.rtc_change_file,std::ios::trunc);file<<int64_t(k.rtc_change)<<"\n";
                    if(!file.flush())throw Fault("console RTC change cannot be stored");
                }
                if(k.rtc_alarm)arm_rtc_alarm(*this,k.rtc_alarm->tick,k.rtc_alarm->mode);
                notify_rtc_callback(*this);
            }
        }
        else if(n=="vshRtcRegisterCallback"){
            // VshBridge converts the process UID; RTC 3.74 accepts one callback and notifies it at once with
            // whether the armed alarm tick has passed (0 without an alarm tick).
            auto callback=kernel_objects->callbacks.find(int(r[0]));
            if(callback==kernel_objects->callbacks.end())fault(r[15],r[0],"RTC callback UID conversion failure is not audited");
            if(kernel_objects->rtc_callback)result=0x80251003u;
            else{kernel_objects->rtc_callback=r[0];notify_rtc_callback(*this);}
        }
        else if(n=="_vshAppMgrSystemParamDateTimeSetConf"){
            // A null pointer reaches AppMgr, which dereferences it in kernel mode.
            if(!r[0])fault(r[15],im.nid,"null date/time configuration faults in AppMgr 3.74");
            // AppMgr stores the copy under its mutex and returns the lock result; RTC is not changed here.
            kernel_objects->appmgr_date_time_conf=date_time_conf;
        }
        else if(n=="vshIoCreateMountEvent"){
            // ksceIoCreateMountEvent 3.74 (0x810192e9): ID 0, an unregistered mount point, or no event bit in 0x333 is 0x80010016.
            // IoFileMgr init (0x81018a20..0x81018f0e) registers mount points 0x100..0xe00 unconditionally; only their descriptors
            // depend on the model. Other IDs (0xf00 and later) are not audited.
            const uint32_t mount=r[0],mask=r[1]&0x333;
            if(!mount||!mask)result=0x80010016u;
            else if(mount>0xe00||(mount&0xff))fault(r[15],mount,"mount point registration for this ID is not audited");
            else{int uid=next_id++;kernel_objects->mount_events.emplace(uid,KernelObjects::MountEvent{mount,mask});result=uint32_t(uid);}
        }
        else if(n=="_vshIoMount"||n=="vshIoUmount"){
            // ksceIoMount (0x810191fc) and ksceIoUmount (0x8101927c) 3.74: mount point 0 or a nonzero reserved argument is
            // 0x80010016. Only imc0:, the internal memory card of D53 (record 0x8101df1c), is mounted by request here.
            auto& k=*kernel_objects;const bool mounting=n=="_vshIoMount";
            const auto reserved=mounting?read(r[3]+8,4)|read(r[3]+16,4):r[2]|r[3];
            if(!r[0]||reserved)result=0x80010016u;
            else{
                if(r[0]!=0xd00||!k.internal_memory_card)fault(r[15],r[0],"mounting or unmounting this mount point is not implemented");
                if(r[1]||(mounting&&(r[2]||read(r[3],4))))fault(r[15],r[0],"mount options other than the mount point's own are not audited");
                if(k.internal_card_mounted==mounting)fault(r[15],r[0],"repeating a mount or unmount is not audited");
                if(std::ranges::any_of(k.mount_events,[](const auto& event){return event.second.mount==0xd00;}))
                    fault(r[15],r[0],"events of the internal memory card's mount point are not implemented");
                k.internal_card_mounted=mounting;result=0;
            }
        }
        else if(n=="vshIoDeleteMountEvent"||n=="vshIoDeleteErrorEvent"){
            // VshBridge 3.74 0x8100202c and 0x81002154 -> IoFileMgr 0x8101941c and 0x810157c8 close the caller's event.
            const auto found=kernel_objects->mount_events.find(int(r[0]));
            if(found==kernel_objects->mount_events.end()||!found->second.mask!=(n=="vshIoDeleteErrorEvent"))
                fault(r[15],r[0],"deleting an unknown mount or error event is not audited");
            kernel_objects->mount_events.erase(found);
        }
        else if(n=="vshIoCreateErrorEvent"){
            // ksceIoCreateErrorEvent 3.74 (0x81015671): mount 0 or type other than 1 is 0x80010016; it copies 0x1c info bytes
            // whose words +8, +0xc, +0x14 and +0x18 must be 0, then needs a registered mount point.
            const uint32_t mount=r[0],info=r[2];
            if(!mount||r[1]!=1)result=0x80010016u;
            else{
                if(!info)fault(r[15],mount,"error event without an info block is not audited");
                ptr(info,0x1c);
                if(read(info+8,4)||read(info+12,4)||read(info+20,4)||read(info+24,4))result=0x80010016u;
                else if(mount>0xe00||(mount&0xff))fault(r[15],mount,"mount point registration for this ID is not audited");
                else{int uid=next_id++;kernel_objects->mount_events.emplace(uid,KernelObjects::MountEvent{mount,0,{},info});result=uint32_t(uid);}
            }
        }
        else if(n=="vshIdStorageLookup"){
            // VshBridge 3.74 bounds its kernel bounce buffer, then ksceIdStorageLookup checks the leaf and range.
            const uint32_t leaf=r[0],offset=r[1],size=r[3];
            if(size>0x200||offset>=0x200)result=0x80010016u;
            else if(leaf>0xffef)result=0x80230001u;
            else if(offset+size>0x200)result=0x80230000u;
            else{
                const auto& data=idstorage_leaf(*this,c,uint16_t(leaf));
                if(!data)result=0x80230005u;
                else if(size)std::memcpy(ptr(r[2],size,true),data->data()+offset,size);
            }
        }
        else if(n=="vshRtcSetConf"){
            // RTC 3.74 ksceRtcSetConf: date format 0-2, time format 0-1, time zone -1439..1439 and DST 0..1440 minutes.
            if(r[0]>2||r[1]>1||r[2]+0x59fu>0xb3eu||r[3]>0x5a0u)result=0x80251000u;
            else{
                auto& k=*kernel_objects;
                k.rtc_date_format=r[0];k.rtc_time_format=r[1];k.rtc_time_zone_minutes=int32_t(r[2]);k.rtc_dst_minutes=int32_t(r[3]);
            }
        }
        // VshBridge 3.74 0x81001d44: after the system-program check, ksceSblUtMgrHasStoreFlag() != 0 (D40 token state).
        // VshBridge 3.74 0x81001d14: ksceSblUtMgrHasComTestFlag() != 0; SblPostSsMgr's byte 0x81013a61 (0x8100b890) is
        // written only inside the token parser (0x8100b3d0..0x8100b4e0), so it follows the D40 token state.
        else if(n=="vshSblUtMgrHasStoreFlag"||n=="vshSblUtMgrHasComTestFlag")result=update_token_flag(*this,c,im.nid)?1u:0u;
        else if(n=="vshSblAimgrIsTest"||n=="vshSblAimgrIsTool"||n=="vshSblAimgrIsDEX"||n=="vshSblAimgrIsCEX"){
            // VshBridge 3.74 0x81001670/0x8100169c/0x810016c8/0x810016f4 -> Sysmem 0x8101f1f4/0x8101f210/0x8101f230/
            // 0x8101f28c on the big-endian product code at 0x810375b6 (the D10 store header's): TEST 0x100, TOOL 0x101,
            // DEX 0x102. CEX is 0x103..0x111 except code 0x103 with sub-code 0x10 and word 0x24 (0x8101f24c).
            if(!kernel_objects->registry_store)fault(r[15],im.nid,"product code needs the console's D10 registry store");
            const uint32_t product=kernel_objects->registry_product_code;
            if(n=="vshSblAimgrIsCEX"){
                if(product==0x103u)fault(r[15],im.nid,"CEX for product code 0x103 needs its product sub-code, which is not modeled");
                result=product-0x103u<=14u?1u:0u;
            }else result=product==(n=="vshSblAimgrIsTest"?0x100u:n=="vshSblAimgrIsTool"?0x101u:0x102u)?1u:0u;
        }
        // VshBridge 3.74 0x81001b30/0x81001b04/0x81001c90 call Sysmem QafMgr 0x8101f0a4 (KBL QA byte 6 bit 1) and
        // 0x81001b5c calls ksceSblQafMgrIsAllowKeepCoreFile 0x8101f124 (QA byte 15 bit 0). Sysmem reads the QA flags at
        // KBL param +0x20 (0x8101f8e4: sysroot +0x6c), the same bytes SblSsMgr caches.
        else if(n=="vshSblQafMgrIsAllowKeepCoreFile")result=kernel_objects->qa_flags[15]&1u;
        // VshBridge 3.74 0x81001aac -> Sysmem 0x8101f014.
        else if(n=="vshSblQafMgrIsAllowLoadMagicGate")result=(kernel_objects->qa_flags[11]>>4)&1u;
        // VshBridge 3.74 0x81001a54 -> Sysmem 0x8101efe4.
        else if(n=="vshSblQafMgrIsAllowSystemAppDebug")result=(kernel_objects->qa_flags[13]>>1)&1u;
        else if(n=="vshSblQafMgrIsAllowShowTitleUpgradeInfo"||n=="vshSblQafMgrIsAllowFakeACInstall"||n=="vshSblQafMgrIsAllowLiblocationChangeModel")
            result=(kernel_objects->qa_flags[6]>>1)&1u;
        // VshBridge 3.74 0x8100273c -> NpDrm 0x81009ef4 returns a flag that 0x8100a5d4/0x8100a6f0 set only when Sysmem's
        // QA byte 15 bit 0 (0x8101f144) and /CONFIG/NP2/debug_drm_loose_bind are both 1.
        else if(n=="vshNpDrmIsLooseAccountBind"){
            if(kernel_objects->qa_flags[15]&1u)fault(r[15],im.nid,"NpDrm debug settings of a QA-flagged console are not implemented");
            result=0;
        }
        else if(n=="vshPowerGetWakeupFactor"){
            if(!kernel_objects->wakeup_factor)fault(r[15],im.nid,"console wakeup factor is unspecified; an explicit startup descriptor is required");
            result=*kernel_objects->wakeup_factor;
        }
        else{
            if(!kernel_objects->audited_model())fault(r[15],im.nid,"model service profile is not implemented for this model_info");
            if(n=="vshSblAimgrIsDolce"){
                // Sysmem 3.74: a retail handheld is not Dolce; DIP 152 overrides it.
                result=kernel_objects->dolce();
            }else{
            unsigned index=r[0]&255;
            // KBL 3.74 combines the 0x604 mask of model_info 0x10100 and 0x10200 with the panel flags (0x400214c4).
            if(index==13)fault(r[15],im.nid,"secondary boot hardware flags are not established");
            const uint32_t mask=kernel_objects->genuine_dolce()?0x1232u:0x604u|((kernel_objects->panel_hardware_flags&9)?0x100u:0x80u);
            result=index<32?((mask>>index)&1u):0u;
            }
        }
    }
    else if(im.library==0x5cd2cad1u&&(im.nid==0x70f9d872u||im.nid==0xf16df981u||im.nid==0x6fbe4bdcu||im.nid==0xc88f479eu)){
        auto& k=*kernel_objects;auto& history=k.error_history;
        const auto word=[](const auto& record,size_t at){uint32_t value;std::memcpy(&value,record.data()+at,4);return value;};
        result=0x80010016u;
        if(im.nid==0x70f9d872u&&r[0]){
            // _sceErrorHistoryPostError, SceError 3.74 0x81000c9c -> 0x810003f8: the caller's 0x180 bytes rest at +0x30. The
            // same error of the same title replaces its older record.
            std::array<uint8_t,432> record{};
            std::memcpy(record.data()+0x30,ptr(r[0],0x180),0x160);
            std::erase_if(history,[&](const auto& old){return word(old,0x170)==word(record,0x170)&&word(old,0x174)==word(record,0x174)&&
                !std::memcmp(old.data()+0x180,record.data()+0x180,10);});
            if(!k.system_version||!k.rtc_base_tick)fault(r[15],im.nid,"the error history requires the console's version and clock");
            const auto put=[&](size_t at,const void* data,size_t size){std::memcpy(record.data()+at,data,size);};
            const uint32_t unnamed=0;const uint64_t tick=*k.rtc_base_tick+microseconds;
            const auto text=error_text(*this,c,im.nid,word(record,0x170));
            put(2,&k.error_history_id,1);put(8,&tick,8);put(0x10,text.data(),text.size());
            put(0x178,&*k.system_version,4);put(0x18c,&unnamed,4);
            if(k.error_history_format)put(0x17c,&*k.error_history_format,4);
            if(!++k.error_history_id)k.error_history_id=1;
            history.push_front(record);if(history.size()>10)history.pop_back();
            result=0;
        }else if(im.nid==0xf16df981u&&r[1]){
            // _sceErrorHistoryGetError, 0x81000d24 -> 0x81000798: the user buffer is written even on an error.
            std::array<uint8_t,432> record{};
            if(r[0]<=9){result=0;if(r[0]<history.size())record=history[r[0]];}
            std::memcpy(ptr(r[1],record.size(),true),record.data(),record.size());
        }else if(im.nid==0x6fbe4bdcu&&r[0]&&!r[1]){
            // _sceErrorHistoryUpdateSequenceInfo, 0x81000d84 -> 0x810007e8: a record is known by its number and time.
            std::array<uint8_t,32> info;std::memcpy(info.data(),ptr(r[0],info.size()),info.size());
            for(auto& record:history)if(record[2]==info[0]&&!std::memcmp(record.data()+8,info.data()+8,8)){record[1]=info[1];result=0;break;}
        }else if(im.nid==0xc88f479eu&&!r[0]){history.clear();result=0;} // _sceErrorHistoryClearError, 0x8100098c
    }
    else if(im.library==0x5cd2cad1u&&im.nid==0x85747003u){
        // _sceErrorGetExternalString, SceError 3.74 0x81000c40 -> 0x810001b8: the code shown to the user.
        if(r[0]){const auto text=error_text(*this,c,im.nid,r[1]);std::memcpy(ptr(r[0],16,true),text.data(),16);}
        result=0;
    }
    else if(im.library==0x79e0f03fu&&(im.nid==0x6aba67f4u||im.nid==0xe0c1b743u)){
        // sceAVConfigGetDisplayMaxBrightness and SetDisplayBrightness, AVConfig 3.74 0x810019e4 and 0x81001984. ScePower
        // starts with no lower limit than 0x10000 (0x81006362).
        constexpr uint32_t limit=0x10000;
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(im.nid==0x6aba67f4u){
            const bool mapped=r[0]&&std::any_of(memory.begin(),memory.end(),[&](const auto& region){
                return (region.flags&2)&&r[0]>=region.base&&uint64_t(r[0])+4<=uint64_t(region.base)+region.size;});
            if(mapped)write(r[0],limit,4);
            result=mapped?0u:0x803a0102u;
        }else{
            initialize_avconfig(*this,c);
            // 0x8100679c: up to 20 is the old scale of twentieths.
            const uint32_t value=std::min(r[0],limit);
            kernel_objects->avconfig->brightness=value<=20?value*0x10000/20:value;result=0;
        }
    }
    else if(im.library==0x79e0f03fu&&(im.nid==0x1dd86805u||im.nid==0x4d0ab59fu||im.nid==0x5910a9cbu)){
        // sceAVConfigHdmiGetMonitorInfo, GetCecInfo and GetOutScalingRatio, AVConfig 3.74 0x810024e0, 0x8100257c and
        // 0x81002444: the buffer is read before a console without HDMI refuses.
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(!r[0])result=0x803a0102u;
        else{
            if(!kernel_objects->audited_model()||kernel_objects->dolce_override())fault(r[15],im.nid,"HDMI profile for this model is not established");
            ptr(r[0],im.nid==0x1dd86805u?64:im.nid==0x4d0ab59fu?32:8);
            if(!kernel_objects->genuine_dolce())result=0x803a0109u;
            // D53: a PS TV has no television, so the driver never read a monitor description (0x810072ec, 0x81004954).
            else if(im.nid==0x1dd86805u)result=read(r[0],4)>64?0x803a0101u:0x803a010au;
            else if(im.nid==0x4d0ab59fu){
                // Hdmi 0x81004900: a size word, the time of the first event and counters. Only CEC messages change them, and
                // without a television there are none.
                if(read(r[0],4)>32)result=0x803a0101u;
                else{
                    std::memset(ptr(r[0],32,true),0,32);
                    if(const auto& cleared=kernel_objects->cec_cleared){write(r[0],32,4);write(r[0]+8,uint32_t(*cleared),4);write(r[0]+12,uint32_t(*cleared>>32),4);}
                }
            }
            else if(read(r[0],4)>8)result=0x803a0101u;
            else{
                // 0x81004834: the registry's scale in billionths, or 0.9 when it is unreadable or outside 0.8 to 1.2.
                const auto& registry=kernel_objects->registry;const auto ratio=registry.find("/CONFIG/DISPLAY/hdmi_out_scaling_ratio");
                write(r[0]+4,ratio!=registry.end()&&uint32_t(ratio->second)-800000000u<=400000000u?uint32_t(ratio->second):900000000u,4);
            }
        }
    }
    else if(kernel_objects->genuine_dolce()&&im.library==0x79e0f03fu&&n=="sceAVConfigHdmiSetOutScalingRatio"){
        // AVConfig 3.74 0x810023b8 -> 0x810047d8 -> Display 0x81002b38: how much a television crops. The host window shows the
        // whole frame at any scale.
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(!r[0])result=0x803a0102u;
        else{ptr(r[0],8);result=read(r[0],4)>8?0x803a0101u:read(r[0]+4,4)-800000000u<=400000000u?0u:0x80290001u;}
    }
    else if(im.library==0xd197e3c7u&&im.nid==0xa2a56685u){
        // sceCtrlGetProcessStatus, Ctrl 3.74 0x81006d9c -> 0x81005fa0: whether the process takes the PS button for itself.
        const auto process=kernel_objects->processes.find(int(r[0]));
        if(!r[1])result=0x80340001u;
        else if(process==kernel_objects->processes.end())result=0x80340002u;
        else{ptr(r[1],4,true);write(r[1],process->second.button_intercept,4);result=0;}
    }
    else if(im.library==0x35c5acd4u&&im.nid==0x77aa1e8bu&&kernel_objects->genuine_dolce()){
        // _vshTouchSetTouchEmulationData, VshBridge 3.74 0x81003a08 -> touch_dummy 0x81002b2c: the Shell turns a controller
        // into fingers. The frames replace what each panel sees until the next call (0x81000bc0).
        std::array<std::array<uint8_t,0x90>,2> frames{};
        for(int port=0;port<2;port++)if(r[port])std::memcpy(frames[size_t(port)].data(),ptr(r[port],0x90),0x90);
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(!r[0]&&!r[1])result=0;
        else if(!r[0]||!r[1])fault(r[15],im.nid,"touch emulation of one panel only is not audited");
        else{
            uint32_t front,rear;std::memcpy(&front,frames[0].data()+12,4);std::memcpy(&rear,frames[1].data()+12,4);
            if(front>1||rear)fault(r[15],im.nid,"touch emulation is only implemented for one finger on the front panel");
            auto& k=*kernel_objects;sample_touch_panels(k,microseconds);
            if(!front)k.front_contact.reset();
            else{
                const uint8_t id=frames[0][16];uint16_t x,y;std::memcpy(&x,frames[0].data()+18,2);std::memcpy(&y,frames[0].data()+20,2);
                if(!k.front_contact||k.front_contact->id!=id)k.front_contact=touch_hit(k,id,x,y);
                else{k.front_contact->x=x;k.front_contact->y=y;}
            }
            result=0;
        }
    }
    else if(im.library==0x35c5acd4u&&im.nid==0x85745035u){
        // vshPowerSetStandbyButtonPushTime, VshBridge 3.74 0x81000958 -> Power 0x81002584: how long the power button is held
        // for a shutdown. The host has no such hold, so the time only has to be accepted.
        result=is_system_program(*this,c,im.nid)?0u:0x80010058u;
    }
    else if(im.library==0x5ed8f994u&&im.nid==0x7178fadau&&kernel_objects->audited_model()&&!kernel_objects->swapped_heads()){
        result=kernel_objects->primary_head(); // sceDisplayGetPrimaryHead, Display 3.74 0x81002060
    }
    else if(im.library==0x5ed8f994u&&im.nid==0xfefeb240u&&kernel_objects->genuine_dolce()){
        // _sceDisplayGetResolutionInfoInternal, Display 3.74 0x81007b54: r2 points to the size. AVConfig turns head 1 on for
        // a television, and there is none (D53).
        const uint32_t size=read(r[2],4);
        if(size>28)result=0x8002710bu;
        else if(r[0]>2)result=0xc0290000u;
        else if(!r[1]||read(r[1],4)!=28)result=0xc0290001u;
        else if(r[0]!=1)fault(r[15],r[0],"resolution of a display head other than HDMI is not audited");
        else result=0xc0290009u;
    }
    else if(kernel_objects->genuine_dolce()&&im.library==0x79e0f03fu&&n=="sceAVConfigHdmiClearCecInfo"){
        // AVConfig 3.74 0x81002618 -> Hdmi 0x81004938.
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else{poll();kernel_objects->cec_cleared=microseconds;result=0;}
    }
    else if(kernel_objects->genuine_dolce()&&(n=="vshCtrlGetActiveControllerPort"||n=="vshCtrlIsBdRemoconConnected"||n=="sceCtrlGetBatteryInfo")){
        // VshBridge 3.74 0x81000724 and 0x81000750, Ctrl 0x81006ba4. SceDs3 0x81002ae4 gives one bit per port in use, and
        // 0x81002e14 the battery of the controller on a port: 0-5, or 0xef for a charged one on a cable, which D53 declares.
        if(n!="sceCtrlGetBatteryInfo")result=!is_system_program(*this,c,im.nid)?0x80010058u:n=="vshCtrlGetActiveControllerPort"?2u:0u;
        else if(!r[1])result=0x80340001u;
        else if(r[0]!=1)result=0x80340020u;
        else{write(r[1],0xef,1);result=0;}
    }
    else if(kernel_objects->genuine_dolce()&&im.library==0x79e0f03fu&&n=="sceAVConfigHdmiSetResolution"){
        // AVConfig 3.74 0x81002300 -> 0x81004204: the modes it knows, or automatic. Without a television nothing is
        // applied (0x810042d0).
        static constexpr std::array<uint32_t,9> modes{0x10000000,0x8300,0x8480,0x8500,0x8580,0x8600,0x8680,0x8710,0x8730};
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else result=std::ranges::find(modes,r[0])!=modes.end()?0u:0x803a0101u;
    }
    else if(im.library==0x79e0f03fu&&im.nid==0x32a0cecfu){
        // sceAVConfigGetConnectedAudioDevice, AVConfig 3.74 0x81002664, has no caller check. 0x810028ec: the built-in speaker
        // and microphone (0x100) are always there; no headset, HDMI or Bluetooth device ever is.
        // A PS TV has neither (0x810028f0).
        ptr(r[0],4,true);write(r[0],kernel_objects->genuine_dolce()?0u:0x100u,4);result=0;
    }
    else if(n=="scePowerCancelRequest"){
        // Power 3.74 0x81002654 returns and forgets the request its worker still holds. Requests here are carried out at once.
        result=0;
    }
    else if(n=="scePowerRequestStandby"){
        // Power 3.74 0x81001078 leaves the shutdown to its worker. Nothing survives a console switched off, so the session ends.
        if(is_system_program(*this,c,im.nid)){std::cout<<"console switched off"<<std::endl;running=false;}
        result=0;
    }
    else if(n=="scePowerRequestDisplayOff"||n=="scePowerRequestDisplayOn"){
        // Power 3.74 0x81002670 and 0x810026b4.
        if(is_system_program(*this,c,im.nid))switch_panel(*this,n=="scePowerRequestDisplayOn");
        result=0;
    }
    else return false;
    return true;
}

// Service group 5/9: random numbers, GcAuthMgr, SceNetPs sockets and controls (D36/D37) and DIP switches.
bool Machine::services_network(Cpu& c,ServiceCall& call){
    PSVN_SERVICE_LOCALS
    if(n=="_sceKernelGetRandomNumber"){
        // SblSsMgr 3.74: copy the 8-byte option, fill a zeroed 64-byte buffer with `size` hardware random
        // bytes (host CSPRNG here), then copy option[0] bytes out even when the fill was refused.
        const uint32_t length=read(r[2],4);ptr(r[2],8);
        if(!r[0])result=0x80010016u;
        else if(length>0x40)result=0x8002710bu;
        else{
            std::array<uint8_t,64> buffer{};
            if(r[1]>0x40)result=0x80010016u;
            else{std::random_device device;for(uint32_t i=0;i<r[1];i++)buffer[i]=uint8_t(device());}
            if(length)std::memcpy(ptr(r[0],length,true),buffer.data(),length);
        }
    }
    else if(n=="_sceSblGcAuthMgrAdhocBB224Init"){
        // GcAuthMgr 3.74 syscall 0x8100a470 -> 0x81007d60: arguments unused, no caller check. Under mutex 0x810149c0, an
        // initialised context returns 0; the first call zeroes 0x81014ac0 and keeps 20 bytes of SblSsMgr 0xac57f4f0
        // (0x81003bb8: 64 hardware random bytes, host CSPRNG here as for _sceKernelGetRandomNumber) at 0x81014b00.
        if(!kernel_objects->gcauth_adhoc_bb224){
            std::random_device device;std::array<uint8_t,20> context{};
            for(auto& byte:context)byte=uint8_t(device());
            kernel_objects->gcauth_adhoc_bb224=context;
        }
        result=0;
    }
    else if(n=="sceNetSyscallControl"){
        // SceNetPs 3.74 0x810068b0: pool headroom (0x81005708, -55) and a kernel buffer of len bytes (-12) come first;
        // the module-start "SceNetPs" pool is 1 MiB and nothing else has allocated from it here. fd < 0 goes to the
        // global dispatcher 0x810089ec, whose cmd 0x14 (0x81008e16) needs a buffer and len > 3 (-22), stores
        // ksceSblRngPseudoRandomNumber(4) (0x8102a284), copies len bytes out and returns 0. libnet's sceNetInit seeds
        // its private generator with it.
        // Commands with 0x30000000 bits copy len bytes in (0x81005e28) and 0x2xxxxxxx ones copy nothing out.
        // Global 0x20000020 (0x81008d32) stores the first word in the console word 0x8103119c and returns 0.
        if(int32_t(r[0])>=0)fault(r[15],r[0],"SceNetPs socket control is not audited");
        // SceNetPs global callback registration (0x81008e06 -> 0x81005498)
        // and removal (0x81008df6 -> 0x81005554). Both copy in, neither copies out.
        if(r[1]==0x20000003u||r[1]==0x20000007u){
            if(r[3]>0x800)fault(r[15],r[3],"large SceNetPs control buffers depend on the unaudited pool headroom");
            if(r[2]&&r[3])ptr(r[2],r[3]);
            if(!r[2]||r[3]<8)result=uint32_t(-22);
            else{
                auto& k=*kernel_objects;auto& events=k.net.events;
                const auto uid=read(r[2],4);
                auto match=std::find_if(events.begin(),events.end(),[&](const auto& e){return e.callback==uid;});
                if(r[1]==0x20000007u){
                    if(match==events.end())result=uint32_t(-5);
                    else{match->callback.reset();result=0;}
                }else if(match!=events.end())result=0;
                else{
                    auto slot=std::find_if(events.begin(),events.end(),[](const auto& e){return !e.callback;});
                    if(slot==events.end())result=uint32_t(-17);
                    else{
                        // 0x8102a5bc snapshots kscePUIDtoGUID(0,uid) for later notification.
                        auto cb=k.callbacks.find(int(uid));
                        if(cb==k.callbacks.end()||!k.thread_process.contains(cb->second.thread)||
                           k.thread_process.at(cb->second.thread)!=int(process_id(*this,c)))
                            fault(r[15],uid,"SceNetPs registration needs a callback owned by this process");
                        slot->callback=uid;
                        if(read(r[2]+4,4))slot->pending=0;
                        result=0;
                    }
                }
            }
        }
        // SceNetPs 3.74: 0x81008d12 -> 0x81005638 consumes one callback's pending bits.
        // 0x81008d22 -> 0x81005690 merges them back without posting a notification.
        else if(r[1]==0x10000002u||r[1]==0x20000005u){
            if(r[3]>0x800)fault(r[15],r[3],"large SceNetPs control buffers depend on the unaudited pool headroom");
            if(r[2]&&r[3])ptr(r[2],r[3]);
            if(!r[2]||r[3]<32)result=uint32_t(-22);
            else{
                auto& net=kernel_objects->net;
                const auto uid=read(r[2],4);
                auto slot=std::find_if(net.events.begin(),net.events.end(),[&](const auto& e){return e.callback==uid;});
                if(slot==net.events.end())result=uint32_t(-5);
                else if(r[1]==0x10000002u){
                    // 0x8100869c copies the complete input back, including unchanged fields and tail.
                    ptr(r[2],r[3],true);
                    write(r[2]+16,uint32_t(slot->pending),4);
                    write(r[2]+20,uint32_t(slot->pending>>32),4);
                    write(r[2]+24,net.event_word,4);
                    slot->pending=0;result=0;
                }else{
                    slot->pending|=read(r[2]+16,4)|(uint64_t(read(r[2]+20,4))<<32);
                    if(const auto word=read(r[2]+24,4))net.event_word=word;
                    result=0;
                }
            }
        }
        // Global 0x20000019 (0x81008ad2): len > 11 (-22), then kscePUIDtoGUID(0, word 0) (-22 when it fails) and
        // 0x810004c8 sets +0x50 of that thread's SceNetPs record, created on first use, to word 2 (any value); word 1 is
        // ignored. libnet's NID 0x9dbd2f60 sends {thread, 0, 0 or 1}; SceShell's NP worker threads exit when it fails.
        else if(r[1]==0x20000019u){
            if(!r[2])fault(r[15],r[1],"the copy-in error of a NULL SceNetPs control buffer is not audited");
            if(r[3]>0x800)fault(r[15],r[3],"large SceNetPs control buffers depend on the unaudited pool headroom");
            ptr(r[2],r[3]);
            if(r[3]<=11)result=uint32_t(-22);
            else{
                const int thread=int(read(r[2],4));auto owner=kernel_objects->thread_process.find(thread);
                if(!threads.contains(thread)||owner==kernel_objects->thread_process.end())result=uint32_t(-22);
                else if(owner->second!=int(process_id(*this,c)))fault(r[15],r[1],"PUIDtoGUID of another process's thread UID is not audited");
                else{kernel_objects->net.thread_flags[thread]=read(r[2]+8,4);result=0;}
            }
        }
        // Global 0x20000017 (0x81008b2e -> 0x81000b7c): stores the second word in the record of the process named by the
        // first, -22 when it has none. Only 0x16 and 0x10000017 read it back. libnet 0x81003518 sends {pid, 0..3}.
        else if(r[1]==0x20000017u){
            if(r[3]>0x800)fault(r[15],r[3],"large SceNetPs control buffers depend on the unaudited pool headroom");
            if(r[2]&&r[3])ptr(r[2],r[3]);
            if(!r[2]||r[3]<=7||!kernel_objects->processes.contains(int(read(r[2],4))))result=uint32_t(-22);
            else{kernel_objects->net.process_words[int(read(r[2],4))]=read(r[2]+4,4);result=0;}
        }
        // 0x81008b54 -> 0x81002ef0 copies out the whole console report, then clears it.
        // A longer request would expose the unaudited tail of the kernel allocation.
        else if(r[1]==0x22){
            auto& report=kernel_objects->net.control_report;
            if(!r[2]||r[3]<report.size())result=uint32_t(-22);
            else if(r[3]>report.size())fault(r[15],r[3],"SceNetPs report tail is not audited");
            else{
                std::memcpy(ptr(r[2],report.size(),true),report.data(),report.size());
                report.fill(0);result=0;
            }
        }
        else if(r[1]!=0x14&&r[1]!=0x20000020u)fault(r[15],r[1],"SceNetPs global control command is not audited");
        else if(!r[2]||r[3]<=3)result=uint32_t(-22);
        else if(r[3]>4)fault(r[15],r[3],"SceNetPs control beyond 4 bytes uses unaudited kernel buffer bytes");
        else if(r[1]==0x20000020u){kernel_objects->net.control=read(r[2],4);result=0;}
        else{std::random_device device;const uint32_t value=device();std::memcpy(ptr(r[2],4,true),&value,4);result=0;}
    }
    else if(n=="sceNetSyscallSocket"){
        // D36 SceNetPs 3.74 0x810061c8, core 0x81007488 under lock 0x8102e850: a NULL name is -22; then
        // 0x81000df0 takes the next free fd round-robin (non-game 128..1023 from [0x8102e004], game 0..127
        // from [0x8102e01c]), stores the cursor and counts the socket for the caller (0x81000cf4: an
        // unprivileged process past 31 sockets is -1), and both failures are -24. socreate 0x8100e574 then
        // finds the protosw (pffindtype for protocol 0; -43 for no entry) and attaches it. The AF_INET
        // type-6 attach 0x81027dd8 reserves 0x2400/0x1e780 socket bytes under sb_max 524288 and takes a
        // pcb; it needs no interface. A socreate failure only unlocks: the cursor and count stay advanced.
        // The name is a 31-character debug label whose copy result is ignored. The fd is the table index.
        auto& net=kernel_objects->net;const uint32_t pid=process_id(*this,c);
        auto& context=kernel_objects->processes.at(int(pid)).net;
        if(!context)fault(r[15],im.nid,"SceNetPs socket from a process without its process-create node");
        if(!r[0])result=uint32_t(-22);
        else{
            if(process_budget==ProcessBudget::unspecified)fault(r[15],im.nid,"current process budget descriptor is unspecified");
            const bool game=process_budget==ProcessBudget::full_game;
            auto& cursor=game?net.game_cursor:net.nongame_cursor;
            const uint32_t span=game?128:896,base=game?0:128;
            std::optional<uint32_t> index;
            for(uint32_t i=1;i<=span&&!index;i++)if(!net.sockets.contains(int(base+(cursor+i)%span)))index=(cursor+i)%span;
            if(!index)result=uint32_t(-24);
            else{
                cursor=*index;
                if(!game){
                    context->limit_checked=true;
                    if(context->sockets>31&&!is_system_program(*this,c,im.nid))fault(r[15],im.nid,"SceNetPs 32-socket limit needs the unaudited ACMgr root-program check");
                }
                context->sockets++;context->most_sockets=std::max(context->most_sockets,context->sockets);
                const uint32_t domain=r[1],type=r[2],protocol=r[3];
                if(protocol)fault(r[15],protocol,"SceNetPs pffindproto (nonzero protocol) is not audited");
                // Domains are route (17), arp (28, only a type-0 entry, which pffindtype skips) and inet (2).
                // UDP attach 0x81029346 reserves the same buffers and takes an in_pcb (zone 0x8102f134); its
                // 160 refusal needs a 'P' 0x801050d8 registration, which stops before it can exist.
                // The route protosw 0x8102e324 has only type 3: route_usrreq attach 0x810172e0 takes a rawcb
                // (family 17, protocol 0), reserves 0x2000/0x2000, connects the socket, sets SO_USELOOPBACK
                // and counts it in route_cb.any_count.
                bool created=false;
                if(domain==2){
                    if(type==0||type==4||type==5||type==8||type>10)result=uint32_t(-43);
                    else if(type!=6&&type!=2)fault(r[15],type,"SceNetPs AF_INET socket type other than 2 and 6 is not audited");
                    else created=true;
                }
                else if(domain==17&&type==3)created=true;
                else result=uint32_t(-43);
                if(created){
                    std::string label;
                    for(uint32_t i=0;i<31;i++){const auto byte=read(r[0]+i,1);if(!byte)break;label+=char(byte);}
                    net.sockets.emplace(int(base+*index),KernelObjects::NetSocket{pid,uint16_t(type),label,domain});
                    result=base+*index;
                }
            }
        }
    }
    else if(n=="sceNetSyscallIoctl"||n=="sceNetSyscallClose"||n=="sceNetSyscallIcmConnect"){
        // D36 SceNetPs 3.74 descriptor lookup 0x8100123c: fd >= 1024 (unsigned), an empty slot or a socket of
        // another pid (so+192) is -9. The abort bitmaps (-162/-163) are set only by abort calls, which stop.
        auto& net=kernel_objects->net;const uint32_t pid=process_id(*this,c);
        const auto socket=net.sockets.find(int(r[0]));
        if(r[0]>=0x400||socket==net.sockets.end()||socket->second.owner!=pid)result=uint32_t(-9);
        else if(n=="sceNetSyscallIcmConnect"){
            // 3.74 0x810062f0 -> 0x81007924. The driver list at 0x81033194 is populated by
            // 0x810034b8, not by loopattach. With no driver, 0x81002544 returns zero at
            // 0x810025b4 before the wait flag matters. There are no epoll watchers (0x81009930)
            // or pending errors on the supported sockets. This does not bring an interface up.
            if(std::any_of(net.interfaces.begin(),net.interfaces.end(),[](const auto& nic){return nic.name!="lo0";}))
                fault(r[15],r[0],"SceNetPs ICM driver selection and wait are not audited");
            socket->second.icm_complete=true;
            result=0;
        }
        else if(n=="sceNetSyscallClose"){
            // 0x810065b8 (no pool check) -> 0x810084e8: soclose runs the type-6 PRU_DETACH 0x81027e4e, which
            // frees only the pcb; 0x810010fc clears the slot and the caller's count. The P2P key and peer
            // records stay with the process until it ends.
            // An unconnected UDP socket detaches the same way (in_pcbdetach 0x8101b12c), without the linger wait.
            // A route socket disconnects, leaves route_cb.any_count and frees its rawcb and queued messages.
            if(socket->second.type!=6&&socket->second.type!=2&&socket->second.domain!=17)fault(r[15],socket->second.type,"SceNetPs close of this socket type is not audited");
            net.sockets.erase(socket);
            auto& context=kernel_objects->processes.at(int(pid)).net;if(context&&context->sockets)context->sockets--;
            result=0;
        }
        else{
            // 0x81006580 -> core 0x8100838c: BSD _IOC; a length above 0x1000 is -25; IN copies len bytes
            // (a NULL buffer is -14); groups 'i' and 'r' go to the interface and route ioctls, the rest to
            // the protosw usrreq PRU_CONTROL. Type 6 (0x81027c94) needs the caller's P2P context (-28).
            // 0x802450c9 (IN, 36 bytes, 'P' 0xc9) stores buf[16..31] as the process key, sets flag bit 0 and
            // adds or refreshes the peer 127.0.0.1:3658 with that key (0x810270c8, memory only). Returns 0.
            const uint32_t cmd=r[1],length=(cmd>>16)&0x1fff;
            if(length>0x1000)result=uint32_t(-25);
            else if((cmd&0x80000000u)&&length&&!r[2])result=uint32_t(-14);
            else{
                const uint8_t group=uint8_t(cmd>>8);
                if(group=='i'){
                    // ifioctl 0x8100fab8 for any socket type, with no privilege check. ifunit 0x8100f864 matches
                    // if_xname exactly over the ifnet list (no match is -6); an all-digit name is an index lookup.
                    if(cmd==0xc0086914u||cmd==0xc0086924u||cmd==0x80206979u||cmd==0x8020697au||cmd==0xc00c6978u)
                        fault(r[15],cmd,"SceNetPs interface list and cloner ioctls are not audited");
                    if((length!=32&&cmd!=0x8040691au)||!(cmd&0x80000000u))fault(r[15],cmd,"SceNetPs interface ioctl layout is not audited");
                    std::array<uint8_t,32> request;std::memcpy(request.data(),ptr(r[2],32),32);
                    std::string name;for(int i=0;i<16&&request[i];i++)name+=char(request[i]);
                    if(!name.empty()&&std::all_of(name.begin(),name.end(),[](char x){return x>='0'&&x<='9';}))
                        fault(r[15],cmd,"SceNetPs interface index lookup is not audited");
                    auto& interfaces=kernel_objects->net.interfaces;
                    auto nic=std::find_if(interfaces.begin(),interfaces.end(),[&](const auto& i){return i.name==name;});
                    if(nic==interfaces.end())result=uint32_t(-6);
                    else if(cmd==0xc0206911u){
                        // SIOCGIFFLAGS: the flags at +16; IN|OUT copies the 32 bytes back.
                        std::memcpy(request.data()+16,&nic->flags,4);std::memcpy(ptr(r[2],32,true),request.data(),32);result=0;
                    }
                    else if(cmd==0x80206919u||cmd==0x8040691au){
                        // SIOCDIFADDR / SIOCAIFADDR pass from ifioctl to the socket's PRU_CONTROL; UDP sends them
                        // to in_control 0x8101ac44 (core 0x8101a468). There is no privilege check (the cred is
                        // the static 0x8102e8bc) and no copyout.
                        if(socket->second.domain!=2||socket->second.type!=2)fault(r[15],cmd,"SceNetPs address ioctls on this socket type are not audited");
                        std::array<uint8_t,64> request64{};std::memcpy(request64.data(),ptr(r[2],length),length);
                        uint32_t address;std::memcpy(&address,request64.data()+20,4);
                        auto same=std::find_if(nic->addresses.begin(),nic->addresses.end(),[&](const auto& a){return a.address==address;});
                        if(cmd==0x80206919u){
                            // Family 2: the address hash (bucket sin_addr % 509) must hold it on this interface,
                            // otherwise 49. Another family takes the interface's first inet address, 49 if none.
                            if(request64[17]==2?same==nic->addresses.end():nic->addresses.empty())result=uint32_t(-49);
                            else fault(r[15],cmd,"SceNetPs address purge (0x8101a3ec) is not audited");
                        }
                        else{
                            // A new inet address: a 152-byte in_ifaddr appended to in_ifaddrhead and the interface,
                            // the new mask (ifra_mask, sin_len != 0) as subnet mask, then in_ifinit 0x8101a0b8: loioctl
                            // SIOCSIFADDR sets UP, a loopback's destination is its address, and rtinit adds a host
                            // route (flags 5, lortrequest mtu) unless an address already routes that key. 224.0.0.1 is
                            // joined without a packet. A route socket would receive RTM_NEWADDR and RTM_ADD here.
                            if(request64[17]!=2)fault(r[15],cmd,"SceNetPs SIOCAIFADDR without an AF_INET address is not audited");
                            if(same!=nic->addresses.end())fault(r[15],cmd,"SceNetPs change of an existing address is not audited");
                            if(!request64[48])fault(r[15],cmd,"SceNetPs SIOCAIFADDR without a mask is not audited");
                            if(nic->name!="lo0")fault(r[15],cmd,"SceNetPs address on a driver interface is not audited");
                            if(std::any_of(net.sockets.begin(),net.sockets.end(),[](const auto& s){return s.second.domain==17;}))
                                fault(r[15],cmd,"SceNetPs routing messages for a new address are not audited");
                            if(std::any_of(net.routes.begin(),net.routes.end(),[&](const auto& route){return route.key==address&&!route.mask;}))
                                fault(r[15],cmd,"SceNetPs host route replacement is not audited");
                            uint32_t mask;std::memcpy(&mask,request64.data()+52,4);
                            nic->addresses.push_back({address,address,mask});nic->flags|=1;
                            net.routes.push_back({address,std::nullopt,address,5,nic->name,nic->mtu});
                            result=0;
                        }
                    }
                    else if(cmd==0x80206910u){
                        // SIOCSIFFLAGS: if_up 0x8100f848 sets UP and notifies routing sockets (none exist yet),
                        // then flags = (cur & 0x18f52) | (new & ~0x18f52); loioctl returns 0 for this command.
                        uint32_t flags;std::memcpy(&flags,request.data()+16,4);
                        if(nic->name!="lo0")fault(r[15],cmd,"SceNetPs driver nic ioctl is not audited");
                        if((nic->flags&1)&&!(flags&1))fault(r[15],cmd,"SceNetPs if_down is not audited");
                        if(!(nic->flags&1)&&(flags&1))nic->flags|=1;
                        nic->flags=(nic->flags&0x18f52u)|(flags&~0x18f52u);result=0;
                    }
                    else fault(r[15],cmd,"SceNetPs interface ioctl is not audited");
                }
                else{
                if(group=='r')fault(r[15],cmd,"SceNetPs route ioctls are not audited");
                if(socket->second.type!=6||(cmd!=0x802450c9u&&cmd!=0x802450c8u))fault(r[15],cmd,"SceNetPs socket ioctl is not audited");
                std::array<uint8_t,36> buffer;std::memcpy(buffer.data(),ptr(r[2],36),36);
                auto& context=kernel_objects->processes.at(int(pid)).net;
                if(!context)result=uint32_t(-28);
                // 0x81028000 frees every peer of the kind at +0x23. Those below, the only ones, are of kind 0.
                else if(cmd==0x802450c8u){if(!buffer[35])context->peers.clear();result=0;}
                else{
                    std::memcpy(context->key.data(),buffer.data()+16,16);context->flags|=1;
                    // 0x81027064: 127.0.0.1 is found by address, port and flag 0 whatever the interface list holds.
                    auto peer=std::find_if(context->peers.begin(),context->peers.end(),[](const auto& p){return p.address==0x0100007fu&&p.port==0x4a0e;});
                    if(peer==context->peers.end())context->peers.insert(context->peers.begin(),{0x0100007fu,0x4a0e,context->port,context->key,1});
                    else if(peer->key==context->key)peer->references++;
                    else{peer->key=context->key;peer->references=1;}
                    result=0;
                }
                }
            }
        }
    }
    else if(n=="sceNetSyscallSendto"){
        // D36 SceNetPs 3.74 0x8100635c: a 24-byte argument block {s, msg, len, flags, to, tolen} (copy failure -8),
        // then core 0x81007b18: a NULL msg or flags beyond 0xc80 is -22, the descriptor lookup -9, then
        // sendit 0x81006ec0 and sosend. Only a connected PF_ROUTE socket with no address is modelled: raw_usrreq
        // PRU_SEND hands the message to route_output 0x8101740c, and the call returns the length sent.
        auto& net=kernel_objects->net;const uint32_t pid=process_id(*this,c);
        std::array<uint32_t,6> args;std::memcpy(args.data(),ptr(r[0],24),24);
        const auto socket=net.sockets.find(int(args[0]));
        if(!args[1]||(args[3]&~0xc80u))result=uint32_t(-22);
        else if(args[0]>=0x400||socket==net.sockets.end()||socket->second.owner!=pid)result=uint32_t(-9);
        else{
            if(socket->second.domain!=17)fault(r[15],socket->second.type,"SceNetPs send on this socket type is not audited");
            if(args[4]||args[5])fault(r[15],args[4],"SceNetPs route send with an address is not audited");
            if(args[3])fault(r[15],args[3],"SceNetPs send flags are not audited");
            const uint32_t length=args[2];
            if(int32_t(length)<0)result=uint32_t(-22);
            else if(length>0x2000)result=uint32_t(-40);
            else{
                std::vector<uint8_t> message(length);if(length)std::memcpy(message.data(),ptr(args[1],length),length);
                auto u32=[&](std::size_t offset){uint32_t value;std::memcpy(&value,message.data()+offset,4);return value;};
                auto u16=[&](std::size_t offset){uint16_t value;std::memcpy(&value,message.data()+offset,2);return value;};
                int error=0;
                // route_output: length >= 76 and equal to rtm_msglen (22), version 3 (43); rtm_pid is the
                // static cred word 0x8102e8bc, which nothing writes (0). rt_xaddrs takes sockaddrs in bit order
                // from +76, each ROUNDUP(sa_len,4) (4 when 0); one past the end or a short message is 22.
                if(length<76||u16(0)!=length)fault(r[15],length,"SceNetPs route message length refusal (before the copy) is not audited");
                if(message[2]!=3)error=43;
                else{
                    std::memset(message.data()+16,0,4);
                    const uint32_t addrs=u32(12);
                    if(addrs&~7u)fault(r[15],addrs,"SceNetPs route message sockaddrs beyond DST, GATEWAY and NETMASK are not audited");
                    std::array<std::optional<std::size_t>,3> at{};std::size_t cursor=76;
                    for(int i=0;i<3&&!error;i++)if(addrs&(1u<<i)){
                        if(cursor>=length){error=22;break;}
                        at[i]=cursor;const uint32_t size=message[cursor];cursor+=size?(size+3)&~3u:4;
                    }
                    if(!error&&cursor!=length)fault(r[15],uint32_t(cursor),"SceNetPs route message trailing bytes are not audited");
                    if(!error){
                        auto family=[&](int i){return at[i]?message[*at[i]+1]:0;};
                        auto in_address=[&](int i){return u32(*at[i]+4);};
                        if(!at[0]||family(0)>30||(at[1]&&family(1)>30))error=22;
                        else if(message[3]==2||message[3]==3||message[3]==4||message[3]==8)fault(r[15],message[3],"SceNetPs route message type is not audited");
                        else if(message[3]!=1)error=45;
                        else if(!at[1])error=22;
                        else{
                            // RTM_ADD -> rtrequest1 0x81016430. Only an inet gateway route is modelled: rt_getifa
                            // finds the interface by ifa_ifwithnet on the gateway (51 without one), rt_setgate takes
                            // the gateway's host route as gwroute, rt_key = dst & mask, and an identical key and mask
                            // is 17. lortrequest sets the loopback mtu. RTF_DONE (0x40) marks the reply.
                            const uint32_t flags=u32(8);
                            if(family(0)!=2||family(1)!=2||!at[2]||(family(2)!=2&&message[*at[2]]))fault(r[15],flags,"SceNetPs route with non-inet sockaddrs is not audited");
                            if((flags&6)!=2)fault(r[15],flags,"SceNetPs route without a gateway or with RTF_HOST is not audited");
                            const uint32_t destination=in_address(0),gateway=in_address(1),mask=in_address(2);
                            const KernelObjects::NetInterface* owner=nullptr;int matches=0;
                            for(const auto& nic:net.interfaces)for(const auto& a:nic.addresses)if(((gateway^a.address)&a.mask)==0){owner=&nic;matches++;}
                            if(matches>1)fault(r[15],gateway,"SceNetPs ifa_ifwithnet among several matching addresses is not audited");
                            if(!owner)error=51;
                            else if(owner->name!="lo0")fault(r[15],gateway,"SceNetPs route through a driver interface is not audited");
                            else if(!std::any_of(net.routes.begin(),net.routes.end(),[&](const auto& route){return route.key==gateway&&!route.mask;}))
                                fault(r[15],gateway,"SceNetPs gateway lookup without a host route is not audited");
                            else if(std::any_of(net.routes.begin(),net.routes.end(),[&](const auto& route){return route.key==(destination&mask)&&route.mask==mask;}))error=17;
                            else{net.routes.push_back({destination&mask,mask,gateway,flags,owner->name,owner->mtu});const uint32_t done=flags|0x40;std::memcpy(message.data()+8,&done,4);}
                        }
                    }
                }
                // The reply (rtm_errno on failure) goes to every route socket, the sender included (SO_USELOOPBACK),
                // within its 0x2000-byte receive buffer.
                const uint32_t error_word=uint32_t(error);if(error)std::memcpy(message.data()+24,&error_word,4);
                {
                    for(auto& [fd,s]:net.sockets)if(s.domain==17){
                        std::size_t queued=0;for(const auto& m:s.received)queued+=m.size();
                        if(queued+message.size()>0x2000)fault(r[15],uint32_t(fd),"SceNetPs full route socket queue is not audited");
                        s.received.push_back(message);
                    }
                }
                result=error?uint32_t(-error):length;
            }
        }
    }
    else if(n=="sceNetSyscallGetIfList"){
        // D36 SceNetPs 3.74 0x8100687c -> core 0x8100858c: a buffer with n == 0 is 0, a NULL buffer returns the
        // ifnet count; otherwise n*320 zeroed bytes (0x81002fc0, one record per ifnet in attach order through
        // 0x81001eb8) are copied out and the count of records is returned. A loopback record holds the name, if_index
        // at +32, up to two addresses at +40+16*slot (slot 1 for 169.254/16) with destination at +44/+48 and subnet
        // mask at +52, flags at +72 and the mtu at +88 and +92.
        auto& net=kernel_objects->net;
        if(r[0]&&!r[1])result=0;
        else if(!r[0])result=uint32_t(net.interfaces.size());
        else{
            if(r[1]>64)fault(r[15],r[1],"SceNetPs interface list beyond 64 records is not audited");
            std::vector<uint8_t> records(std::size_t(r[1])*320);uint32_t count=0;
            for(const auto& nic:net.interfaces){
                if(count==r[1])break;
                if(nic.name!="lo0")fault(r[15],count,"SceNetPs driver interface records are not audited");
                uint8_t* record=records.data()+std::size_t(count)*320;
                std::memcpy(record,nic.name.data(),std::min<std::size_t>(nic.name.size(),16));
                auto put=[&](std::size_t offset,uint32_t value){std::memcpy(record+offset,&value,4);};
                put(32,nic.index);
                int listed=0;for(const auto& a:nic.addresses){if(listed++==2)break;const int slot=(a.address&0xffff)==0xfea9;
                    put(40+16*slot,a.address);put(44+16*slot,a.destination);put(48+16*slot,a.destination);put(52+16*slot,a.mask);}
                put(72,nic.flags);put(88,nic.mtu);put(92,nic.mtu);count++;
            }
            std::memcpy(ptr(r[0],uint32_t(records.size()),true),records.data(),records.size());
            result=count;
        }
    }
    else if(n=="sceKernelCheckDipsw"){
        // Sysmem 3.74: bits 0x40-0xff need capability bit 1 (the system-program bit); every refusal is 0x80021001.
        const auto& capability=kernel_objects->processes.at(int(process_id(*this,c))).capability;
        const bool privileged=r[0]>0x3f&&r[0]<=0xff;
        if(privileged&&!capability)fault(r[15],im.nid,"process has no prepared original SELF capabilities");
        if(r[0]>0xff||(privileged&&!((*capability)[0]&0x40)))result=0x80021001u;
        else result=(kernel_objects->dip_switches[r[0]/32]>>(r[0]%32))&1u;
    }
    else if(im.library==0x22821ea3u){
        auto& k=*kernel_objects;
        if(!k.wlan)fault(r[15],im.nid,"Wi-Fi requires a console registry");
        auto& listeners=k.wlan->listeners;
        const auto own=std::find_if(listeners.begin(),listeners.end(),[&](const auto& l){return l&&l->thread==current;});
        if(im.nid==0x70af9bd6u)result=k.wlan->configuration();
        else if(im.nid==0xdbe8aef2u)result=configure_wlan(*this,r[0]);
        else if(im.nid==0x18e6afb2u)result=0xffffffffu; // 0x81009f2c: no process armed a wake-up over Wi-Fi
        else if(im.nid==0x826dc04fu){if(own!=listeners.end())own->reset();result=0;}
        else if(im.nid==0xaa2e46f6u){
            // 0x810007dc: two slots, one per thread.
            const auto found=k.callbacks.find(int(r[0]));
            if(found==k.callbacks.end()||k.thread_process.at(found->second.thread)!=int(process_id(*this,c)))result=0x800200d2u;
            else if(own!=listeners.end())result=0x80418002u;
            else if(const auto free=std::find(listeners.begin(),listeners.end(),std::nullopt);free==listeners.end())result=0x80418005u;
            else{*free=KernelObjects::Wlan::Listener{current,int(r[0])};result=0;}
        }
        else fault(r[15],im.nid,("unimplemented import: "+n).c_str());
    }
    else return false;
    return true;
}

// Service group 6/9: AppMgr launches by name, address and path, and the declaration of the Shell.
bool Machine::services_appmgr_launch(Cpu& c,ServiceCall& call){
    PSVN_SERVICE_LOCALS
    if(n=="_sceAppMgrLaunchAppByUri"||(n=="_sceAppMgrLaunchAppByNameForShell"&&im.nid==0x4c3b5bb8u)){
        // AppMgr 3.74 0x81035570 -> 0x8100dcf4: the entry is only reserved, with the address as its launch string. The Shell
        // hears about it through event 6 and starts the application that belongs to the address. The Shell reserves an entry
        // for a title of its choice in the same way: 0x81034ed0 -> 0x8100d998, where flag 0x100000 allows no name.
        const bool named=n!="_sceAppMgrLaunchAppByUri";
        ptr(r[named?3:2],named?16:8);std::string name,text;auto& k=*kernel_objects;
        const uint32_t source=r[named?2:1];
        if((named&&!copy_application_name(*this,r[1],name))||(source&&!copy_application_name(*this,source,text,named?0x400:2083)))result=0x8002710bu;
        else if(named&&!registered_shell(k,int(process_id(*this,c))))result=0x8080201fu;
        else if(named&&!(r[0]&0x100000)&&name.empty())result=r[1]?0x8080201au:0x80802016u;
        else{
            const auto free=std::find(k.applications.begin(),k.applications.end(),std::nullopt);
            if(free==k.applications.end())fault(r[15],im.nid,"AppMgr launch without a free application entry is not audited");
            const uint32_t id=(k.application_generation<<16)|uint32_t((free-k.applications.begin()+1)*2);
            k.application_generation=(k.application_generation+1)&0x7fff;
            KernelObjects::Application pending{id,0x301,int(id),name,{}};
            pending.parameters.emplace_back(text.substr(0,0x400));
            pending.launch_flags=named?r[0]:r[0]|0x100000u;pending.application_class=0;
            *free=std::move(pending);
            publish_shell_event(*this,{6,id,id});
            result=id;
        }
    }
    else if((n=="_sceAppMgrPeekLaunchParamForShell"&&im.nid==0x8cc3dc46u)||(n=="sceAppMgrLaunchAppCancel"&&im.nid==0x5369bc0au)){
        // AppMgr 3.74 0x81035b54 -> 0x81011e38 and 0x810324ac -> 0x8100df0c: the launch string of an entry not started yet,
        // or the end of that entry.
        const bool peek=im.nid==0x8cc3dc46u;auto& k=*kernel_objects;if(peek)ptr(r[2],8);
        const auto entry=std::find_if(k.applications.begin(),k.applications.end(),[&](const auto& app){return app&&app->id==r[0];});
        std::string address;
        if(!registered_shell(k,int(process_id(*this,c))))result=0x8080201fu;
        else if(peek&&!r[1])result=0x80802016u;
        else if(entry==k.applications.end())result=0x80802012u;
        else if(((*entry)->type&0xff0)!=0x300)result=0x80802013u;
        else{
            result=0;
            if(!peek)entry->reset();
            else if((*entry)->parameters.empty())fault(r[15],im.nid,"reserved application without a launch string is not audited");
            else address=(*entry)->parameters.front();
        }
        // The copy to the caller is made after an error too.
        if(peek&&r[1]){address.resize(std::min<size_t>(address.size()+1,0x400));std::memcpy(ptr(r[1],uint32_t(address.size()),true),address.data(),address.size());}
    }
    else if(n=="_sceAppMgrLaunchAppByName2ndStage"&&im.nid==0xdedd2aedu){
        // AppMgr 3.74 0x81035a18 -> 0x8100d08c starts the reserved entry, as Path4 starts a new one.
        ptr(r[3],16);const auto flags=read(r[3],4),params=read(r[3]+4,4);auto& k=*kernel_objects;std::string path;
        if(!copy_application_name(*this,r[1],path,0x124))result=0x8002710bu;
        else{
            if(params)ptr(params,0x80);
            const auto entry=std::find_if(k.applications.begin(),k.applications.end(),[&](const auto& app){return app&&app->id==r[0];});
            if(!registered_shell(k,int(process_id(*this,c))))result=0x8080201fu;
            else if((flags&~7u)||(params&&read(params+0x68,4)>0x6du))result=0x80802002u;
            else if(entry==k.applications.end())result=0x80802012u;
            else if((*entry)->type!=0x301)result=0x8080201au; // 0x8100c0ca
            else{
                std::string name;
                if(params&&read(params+4,4)&0x100000u)copy_application_name(*this,params+8,name);
                if(!name.empty())(*entry)->name=name;
                // Flag 0x400000 (0x8100c02a) first ends an application that has the same name.
                if((*entry)->launch_flags&0x400000u)fault(r[15],im.nid,"AppMgr start that replaces a running application is not audited");
                if((*entry)->name.empty())result=0x8080201au;
                else request_path_launch(*this,c,im.nid,std::move(path),(*entry)->name,r[2],flags,params,size_t(entry-k.applications.begin()));
            }
        }
    }
    else if(n=="_sceAppMgrLaunchAppByPath4"&&im.library==0x8af17416u&&im.nid==0x8fe4f651u){
        // AppMgr 3.74 0x81035918: copy the entire wrapper, then the bounded
        // strings and optional 0x80-byte argument before checking permissions.
        ptr(r[3],0x20);
        const auto extra=read(r[3],4),flags=read(r[3]+4,4),params=read(r[3]+8,4);
        std::string path,name,additional;
        if(!copy_application_name(*this,r[0],path,0x124)||!copy_application_name(*this,r[1],name)||
           !copy_application_name(*this,extra,additional,0x400))result=0x8002710bu;
        else{
            if(params)ptr(params,0x80);
            auto& k=*kernel_objects;const int pid=int(process_id(*this,c));
            const auto auth=k.processes.at(pid).auth_id;
            if(!auth)fault(r[15],im.nid,"process has no verified original SELF metadata");
            // 0x8100cea4..0x8100ceea: IsSceShell, registered shell PID,
            // three permitted flag bits and the option's maximum value.
            if(pid<0||!(pid&1)||!registered_shell(k,pid))result=0x8080201fu;
            else if((flags&~7u)||(params&&read(params+0x68,4)>0x6du))result=0x80802002u;
            else{
                if(name.empty()||extra)fault(r[15],im.nid,"AppMgr Path4 launch variant not yet audited");
                request_path_launch(*this,c,im.nid,std::move(path),std::move(name),r[2],flags,params);
            }
        }
    }
    else if(n=="_sceAppMgrDeclareShellProcess2"){
        // AppMgr 3.74 0x8103566c copies the ignored option before the bounded name and permission check.
        ptr(r[1],8);std::string name;
        if(!copy_application_name(*this,r[0],name))result=0x8002710bu;
        else{
            const auto pid=int(process_id(*this,c));auto& kernel=*kernel_objects;
            const auto& auth=kernel.processes.at(pid).auth_id;
            if(!auth)fault(r[15],im.nid,"process has no verified original SELF metadata");
            // ACMgr 3.74 0x8100082c compares the complete original SELF authority ID.
            if(*auth!=0x2800000000000001ull||kernel.shell_pid)result=0x8080201fu;
            else{
                if(std::any_of(kernel.applications.begin(),kernel.applications.end(),[](auto& app){return app.has_value();})||
                   std::any_of(kernel.running_applications.begin(),kernel.running_applications.end(),[](auto& app){return app.has_value();}))
                    fault(r[15],im.nid,"shell declaration with existing applications is not audited");
                // 0x8100320c / 0x81008628: reserved shell slot, then head of the running list.
                kernel.applications[0]=KernelObjects::Application{0x1002,0x12,pid,name,{}};
                kernel.running_applications[0]=KernelObjects::RunningApplication{0x1002,pid,name,1};
                kernel.shell_pid=pid;
                // 0x81008198: first foreground is the sole shell, no secondary/background application.
                kernel.audio_adopt_mode=1;set_foreground(*this,-1);
                kernel.shell_render_port=1;
                poll();kernel.shell_watchdog=KernelObjects::ShellWatchdog{microseconds,microseconds+15000000};
            }
        }
    }
    else if(im.library==0x8af17416u&&im.nid==0x7240375bu){
        // _sceAppMgrReceiveSystemEvent, AppMgr 3.74 0x81032f60 -> 0x81012d14: any program takes the next event of its own
        // application. The wrapper copies its cleared 64 bytes even on error. As in __sceAppMgrGetAppState, activation
        // (+0xad4) and deactivation (+0xad0) need +0x13c bit 1, which Path4 leaves clear, and stay pending; 0x20000001 is
        // for non-game programs; 0x10000004..6 (+0xae8..+0xaf0) are never raised.
        std::array<uint32_t,16> event{};
        if(!r[0])result=0x80802016u;
        else if(auto slot=application_slot(*this,c,0xfffffffeu)){
            auto& pending=kernel_objects->applications[*slot]->pending_events;
            if(pending[3])fault(r[15],im.nid,"the system event 0x20000001 is not audited");
            if(pending[2]){event[0]=0x10000003;pending[2]=0;}
            else result=0x80802013u;
        }else result=0x80802012u;
        if(r[0])std::memcpy(ptr(r[0],sizeof(event),true),event.data(),sizeof(event));
    }
    else if(n=="_sceAppMgrDrmOpen"||n=="_sceAppMgrDrmClose"){
        // AppMgr 3.74 0x81032e98 and 0x81034be4: {0x28, name of the content, ..., drive at +0x18}, and its size at r1. The
        // launch attaches addcont0: only to a title with "ux0:addcont/<title>" (0x8101e7b8). Without that drive the open
        // stops at 0x8101c440, and no content is open to close (0x81030416).
        const uint32_t size=read(r[1],4);ptr(r[1],8);
        std::array<uint8_t,40> param{};
        if(r[0]&&size<=param.size())std::memcpy(param.data(),ptr(r[0],size),size);
        const auto* drive=reinterpret_cast<const char*>(param.data()+24);
        if(r[0]&&size>param.size())result=0x8002710bu;
        else if(!r[0]||size<4||read(r[0],4)!=param.size()||(std::strncmp(drive,"addcont0:",16)&&std::strncmp(drive,"addcont1:",16)))result=0x80800001u;
        else if(size!=param.size())fault(r[15],im.nid,"a partially copied add-on content parameter is not audited");
        else{
            const auto& k=*kernel_objects;const auto& title=k.processes.at(int(process_id(*this,c))).appmgr_title_id;
            if(!title||title->size()!=9)fault(r[15],im.nid,"add-on content requires an adopted application");
            if(k.ux0&&k.ux0->find({"addcont",*title}))fault(r[15],im.nid,"installed add-on content is not audited");
            result=n=="_sceAppMgrDrmOpen"?0x80800002u:0x80010002u;
        }
    }
    else return false;
    return true;
}

// Service group 7/9: AppMgr shell/display/mount/path services and RegMgr keys.
bool Machine::services_appmgr_registry(Cpu& c,ServiceCall& call){
    PSVN_SERVICE_LOCALS
    if(n=="_sceAppMgrConvertVs0UserDrivePath"){
        // AppMgr 3.74 0x81034440 copies options and the bounded input before core 0x81018120.
        ptr(r[3],16);std::string path;
        if(r[0])for(unsigned i=0;i<0x124;i++){auto byte=read(r[0]+i,1);if(!byte)break;path+=char(byte);}
        if(path.size()==0x124)result=0x8002710bu;
        else{
            std::array<uint8_t,0x124> output{};auto size=std::min(r[2],uint32_t(output.size()));
            if(!r[0]||!r[1]||size<=0x3f)result=0x80800001u;
            else{
                const auto& process=kernel_objects->processes.at(int(process_id(*this,c)));const auto& attribute=process.attribute;
                if(!attribute)fault(r[15],im.nid,"process has no prepared original SELF attributes");
                // ACMgr 3.74 0x8100061a branches to the PAID/path table only
                // when attribute 0x81 is set. The clear-bit path returns 1.
                bool permitted=((*attribute)[16]&0x40)==0;
                if(!permitted){
                    if(!process.auth_id)fault(r[15],im.nid,"process has no prepared original SELF authority");
                    auto suffix=path.starts_with("vs0:")?path.substr(4):std::string{};if(suffix.starts_with('/'))suffix.erase(0,1);
                    switch(*process.auth_id){
                    case 0x2800000000008003ull:case 0x2800000000008005ull:
                        permitted=suffix.starts_with("data/external/cert/")||suffix.starts_with("data/external/webcore/");break;
                    case 0x2800c0101cd2000bull:case 0x210000101cd20007ull:case 0x210000101cd20008ull:
                    case 0x210000101cd2000aull:case 0x210000101cd20009ull:case 0x220000101cd2000cull:case 0x220000101cd2000dull:
                        permitted=suffix.starts_with("data/external")||suffix.starts_with("sys/external");break;
                    }
                }
                if(!permitted)result=0x80800009u;
                else{
                    const bool external=path.starts_with("vs0:sys/external")||path.starts_with("vs0:/sys/external")||
                        path.starts_with("vs0:data/external")||path.starts_with("vs0:/data/external");
                    if(external){
                        const auto pid=int(process_id(*this,c));auto& apps=kernel_objects->applications;
                        auto app=std::find_if(apps.begin(),apps.end(),[&](auto& app){return app&&app->pid==pid;});
                        // 0x81015ba0 consults the calling application's mount list; missing mount copies the input.
                        if(app==apps.end())result=0x80801002u;
                        else{
                            const uint32_t mount=path.starts_with("vs0:sys/")||path.starts_with("vs0:/sys/")?0x3ef:0x3f0;
                            auto drive=(*app)->user_drive_mounts.find(mount);
                            if(drive==(*app)->user_drive_mounts.end()){
                                std::memcpy(output.data(),path.data(),std::min(size_t(size),path.size()));output[size-1]=0;
                            }else{
                                // 0x81018202..18244 and 0x81018268..18296:
                                // retain the separator after external, reserving
                                // 16 bytes for the drive including its terminator.
                                const auto skip=(mount==0x3ef?16u:17u)+unsigned(path[4]=='/');
                                const auto& name=drive->second;
                                if(name.empty()||name.size()>15||name.back()!=':')
                                    fault(r[15],mount,"invalid vs0 user-drive name");
                                std::memcpy(output.data(),name.data(),name.size());
                                std::memcpy(output.data()+name.size(),path.data()+skip,std::min(size_t(size-16),path.size()-skip));
                            }
                        }
                    }else{
                        std::memcpy(output.data(),path.data(),std::min(size_t(size),path.size()));
                        if(output[size-1])result=0x80800001u;
                    }
                }
            }
            if(r[1]){auto end=std::find(output.begin(),output.end(),uint8_t(0));auto count=std::min(size_t(end-output.begin())+1,output.size());std::memcpy(ptr(r[1],uint32_t(count),true),output.data(),count);}
        }
    }
    else if(im.library==0x8af17416u&&im.nid==0x37e94672u){
        // 3.74 0x81011960 and 0x81035f4c copy a cleared temporary on denial.
        if(!is_system_program(*this,c,im.nid))result=0x8080201fu;
        else if(!r[0])result=0x80802016u;
        if(r[0])write(r[0],result?0:kernel_objects->recommended_orientation,4);
    }
    else if(im.library==0x8af17416u&&im.nid==0x3f7b9bb5u){
        // _sceAppMgrGetCurrentBgmState2, 3.74 0x81035744 -> 0x81007844. The wrapper
        // copies all 32 bytes of the cleared temporary even on a permission denial.
        if(!r[0])result=0x80802016u;
        else{
            const auto& k=*kernel_objects;
            std::array<uint32_t,8> state{};
            if(!registered_shell(k,int(process_id(*this,c))))result=0x8080201fu;
            else{
                // 0x810089d4 initializes 0x8107df84..8c to PID -1 and two 0xffff
                // fields. Without a BGM owner the application lookup yields ID -1.
                const auto owner=bgm_owner(k);
                state={owner.entry?uint32_t(owner.entry->pid):~0u,owner.priority,owner.sub_priority,owner.entry?owner.entry->id:~0u};
            }
            std::memcpy(ptr(r[0],sizeof(state),true),state.data(),sizeof(state));
        }
    }
    else if(im.library==0x8af17416u&&im.nid==0xf6b093bcu){
        // _sceAppMgrSetBgmProxyApp, 3.74 0x810358b4: the option pair is copied and unused, and a title
        // without a terminator in its 32 bytes fails before 0x81008050 checks the caller.
        ptr(r[1],8);
        std::string title;
        if(r[0])for(uint32_t i=0;i<32;i++){const char ch=char(read(r[0]+i,1));if(!ch)break;title+=ch;}
        auto& k=*kernel_objects;
        const int pid=int(process_id(*this,c));
        const auto entry=std::find_if(k.running_applications.begin(),k.running_applications.end(),[&](const auto& app){return app&&app->pid==pid;});
        if(title.size()==32)result=0x8002710bu;
        else if(!is_system_program(*this,c,im.nid))result=0x8080201fu;
        else if(entry==k.running_applications.end())result=0x80802012u;
        else (*entry)->bgm_proxy=title;
    }
    else if(im.library==0x8af17416u&&(im.nid==0xafceab96u||im.nid==0x44ec36fau||im.nid==0xaaed7419u||im.nid==0xf3717e37u)){
        // sceAppMgrAcquireBgmPort, ...ForMusicPlayer, ...WithPriority and sceAppMgrReleaseBgmPort: 3.74
        // 0x81007154, 0x81007248, 0x81007450 and 0x8100735c store the request in the caller's running entry.
        // A caller without one still succeeds.
        const bool music=im.nid==0x44ec36fau,chosen=im.nid==0xaaed7419u;
        if((music&&!(program_capabilities(*this,c,im.nid)&0x50))||(chosen&&!is_system_program(*this,c,im.nid)))result=0x8080201fu;
        else if(chosen&&r[0]>>31)result=0x8080201au;
        else{
            const uint32_t priority=chosen?r[0]:music?0x82u:im.nid==0xafceab96u?0x100u:0u;
            const int pid=int(process_id(*this,c));
            for(auto& entry:kernel_objects->running_applications)if(entry&&entry->pid==pid){entry->bgm_priority=priority;break;}
        }
    }
    else if(im.library==0x8af17416u&&im.nid==0x3e1fab92u){
        // sceAppMgrEnablePrioritizingSystemChat 3.74 0x81007e80 checks
        // AC Manager bits 1 (system) or 3 (non-game), numbered MSB first.
        if(!(program_capabilities(*this,c,im.nid)&0x50))result=0x8080201fu;
        else{
            auto& k=*kernel_objects;
            // 0x81005ef8 recomputes the foreground. An established sole
            // shell keeps the same audio and display owners in both modes.
            if(has_other_applications(k)||!k.shell_pid||!k.running_applications[0]||
               k.running_applications[0]->pid!=*k.shell_pid||
               k.foreground[2]!=-1)
                fault(r[15],im.nid,"AppMgr chat priority foreground transition is not audited");
            k.prioritize_system_chat=r[0];
        }
    }
    else if(im.library==0x8af17416u&&im.nid==0x55c60d20u){
        // AppMgr 3.74 0x8103585c/0x81008cdc: null fails first; otherwise the
        // zeroed 0x80-byte temporary is copied out even on a permission denial.
        if(!r[0])result=0x80802016u;
        else{
            std::array<uint32_t,32> state{};
            if(!is_system_program(*this,c,im.nid))result=0x8080201fu;
            else{
                const auto& k=*kernel_objects;
                // 0x81006e64 clears +0x70 on insertion. Activation alone
                // is insufficient for 0x81005e16..24 to select a chat owner,
                // and +0x134 is still -1 (0x810089f2). The null case at
                // 0x810067aa therefore stores zero at state+0xc via
                // 0x81006394 and 0x81005fba, even after the PID changes.
                if(!known_audio_routing(k,true))
                    fault(r[15],im.nid,"AppMgr audio routing state with other applications is not audited");
                // Module init 0x81008992: block 0x8107dee4 is zeroed, +8 is -1 and
                // orientation +0x10 starts at 1. Both impose states (+4, +0x14) start clear.
                state[0]=k.prioritize_system_chat;state[1]=k.impose_input;state[5]=k.impose_mute;
                state[2]=0xffffffffu;state[4]=k.recommended_orientation;
            }
            std::memcpy(ptr(r[0],sizeof(state),true),state.data(),sizeof(state));
        }
    }
    else if(im.library==0x8af17416u&&(im.nid==0x75876896u||im.nid==0x10e23253u)){
        // AppMgr 3.74 0x81011760 and 0x810119d4 share the notification
        // at 0x81014920. Only +0x23f8 requires a privileged enum value.
        const bool orientation=im.nid==0x10e23253u;
        const auto pid=int(process_id(*this,c));auto& k=*kernel_objects;
        auto app=std::find_if(k.applications.begin(),k.applications.end(),[&](const auto& a){return a&&a->pid==pid;});
        if(orientation&&(r[0]<1||r[0]>4))result=0x80802002u;
        else if(orientation&&!is_system_program(*this,c,im.nid))result=0x8080201fu;
        else if(app==k.applications.end())result=0x8080201cu;
        else{
            if(orientation)(*app)->shell_orientation=r[0];
            else (*app)->recommended_orientation_active=r[0];
            if(k.shell_pid&&k.applications[0]&&k.applications[0]->pid==*k.shell_pid&&
               std::none_of(k.shell_events.begin(),k.shell_events.end(),[](const auto& e){return e[0]==0x11;})){
                if(k.shell_events.size()>=180)fault(r[15],im.nid,"AppMgr orientation event queue overflow triggers kernel failure");
                k.shell_events.push_back({0x11});
            }
        }
    }
    else if(im.library==0x8af17416u&&(im.nid==0xad9022a1u||im.nid==0xd6758b4eu)){
        // sceAppMgrSetInfobarState and sceAppMgrSetInfobarStateForCommonDialog, AppMgr 3.74 0x81010f78 and 0x81011028:
        // three bytes of the caller's entry. Only the dialog may pass visibility 2, which withdraws its choice.
        const bool dialog=im.nid==0xd6758b4eu;auto& k=*kernel_objects;
        if(r[0]>(dialog?2u:1u)||r[1]>1||r[2]>1)result=0x8080201au;
        else if(auto slot=application_slot(*this,c,0xfffffffeu)){
            auto& state=dialog?k.applications[*slot]->dialog_infobar:k.applications[*slot]->option_30;
            state=(state&0xff000000u)|r[0]|r[1]<<8|r[2]<<16;result=0;
        }else result=0x80802012u;
    }
    else if(im.library==0x8af17416u&&(im.nid==0xd16b91b5u||im.nid==0x2163759au)){
        // sceAppMgrSetSystemImposeState and State2, AppMgr 3.74 0x81008810 and 0x81008850. The foreground update that follows
        // (0x81008198) hands touch and controls to the Shell (1) or has Ctrl report neutral controls to their owner (2).
        if(!is_system_program(*this,c,im.nid))result=0x8080201fu;
        else if(im.nid==0x2163759au&&r[0]>2)result=0x80802002u;
        else{
            auto& k=*kernel_objects;
            if(!k.shell_pid||k.foreground[0]!=*k.shell_pid)fault(r[15],im.nid,"impose state without a declared shell is not audited");
            if(im.nid==0xd16b91b5u)k.impose_input=r[0];
            else{k.impose_input=r[0]==1;k.impose_mute=r[0]==2;}
            set_foreground(*this,k.foreground[2]);result=0;
        }
    }
    else if(im.library==0x8af17416u&&im.nid==0xb0ecb9c2u){
        // _sceAppMgrSetPowerSaveMode(mode, flag), AppMgr 3.74 0x81009a78: only the declared shell sets the pair at 0x8104f05c,
        // which starts at zero. The Shell sets it while the panel is off. A nonzero mode leaves the back plane without an
        // owner (0x81005c74), covers the application (0x810115f8) and drops an inactive one from the music port
        // (0x8100674a), where only active ones count here. The flag matters on PS TV alone (0x8100e546).
        auto& k=*kernel_objects;
        if(!registered_shell(k,int(process_id(*this,c))))result=0x8080201cu;
        else{k.power_save_mode=r[0];set_foreground(*this,k.foreground[2]);result=0;}
    }
    else if(im.library==0x8af17416u&&im.nid==0xd9bcc50cu){
        // sceAppMgrRestoreBgmSettingForShell, AppMgr 3.74 0x81009670: lets the BGM port have an owner again (0x8107dfc0 = 1,
        // its value since module start) and recomputes that owner. Nothing implemented here clears it.
        result=registered_shell(*kernel_objects,int(process_id(*this,c)))?0:0x8080201cu;
    }
    else if(im.library==0x8af17416u&&im.nid==0xc648ea9bu){
        // sceAppMgrIsPidShellAndCrashed, AppMgr 3.74 0x81032645 -> 0x81009cec: no caller check, the pid by value. Under the
        // AppMgr mutex, the shell slot (0x810032c8: its pid recorded at 0x8104f028) whose pid equals the argument answers
        // state (+0xac0 & 0xff0) != 0x10; otherwise 0. Declaration stores 0x12 (0x81003262), and every path that changes it
        // (abort 0x200/0x700, terminate/exit 0x80, 0x800, suspend 0x20) is not implemented and stops before it runs, so a
        // declared, running shell answers 0.
        result=0;
    }
    else if(im.library==0x8af17416u&&im.nid==0xf42e27adu){
        // _sceAppMgrSendNotificationRequest 3.74 0x81035d90 -> 0x81012a28.
        // Only type zero is accepted. 0x81025544 initializes the registry
        // gate to zero on read failure. 0x81025910 tests it as a signed int.
        if(!r[0])result=0x80802016u;
        else{
            std::array<uint32_t,16> request;
            std::memcpy(request.data(),ptr(r[0],sizeof(request)),sizeof(request));
            auto& k=*kernel_objects;
            auto gate=k.registry.find("/CONFIG/SHELL/trc_check_notify");
            if(request[0])result=0x8080201au;
            else if(gate!=k.registry.end()&&int32_t(gate->second)>0){
                if(k.notification_requests.size()<4)k.notification_requests.push_back(request);
                // A full nonblocking send returns success without enqueuing.
                else if(r[1])fault(r[15],im.nid,"blocking AppMgr notification send on a full queue is not audited");
            }
        }
    }
    else if(im.library==0x8af17416u&&im.nid==0x21a86141u){
        // _sceAppMgrReceiveNotificationRequestForShell 3.74 0x81035d38 ->
        // 0x810128a4: only the registered shell polls. The syscall wrapper
        // copies a cleared temporary even when the poll or authorization fails.
        auto& k=*kernel_objects;
        std::array<uint32_t,16> request{};
        if(!registered_shell(k,int(process_id(*this,c))))result=0x8080201cu;
        else if(!r[0])result=0x80802016u;
        else if(k.notification_requests.empty())result=0x80802024u;
        else{
            request=k.notification_requests.front();
            k.notification_requests.pop_front();
        }
        if(r[0])std::memcpy(ptr(r[0],sizeof(request),true),request.data(),sizeof(request));
    }
    else if(im.library==0x8af17416u&&(im.nid==0x3eeec172u||im.nid==0xa90546f4u)){
        // 3.74 0x81012f00/0x81012fe8: pending fields belong to the caller's
        // application slot. Neither call consumes shell events or feeds its watchdog.
        const bool receive=im.nid==0xa90546f4u;
        std::array<uint32_t,16> event{};
        if(!is_system_program(*this,c,im.nid))result=0x8080201fu;
        else if(!r[0])result=0x80802016u;
        else if(auto slot=application_slot(*this,c,0xfffffffeu)){
            auto& pending=kernel_objects->applications[*slot]->pending_events;
            if(!receive)event[0]=uint32_t(std::count_if(pending.begin(),pending.end(),[](auto value){return value!=0;}));
            else{
                auto it=std::find_if(pending.begin(),pending.end(),[](auto value){return value!=0;});
                if(it==pending.end())result=0x80802020u;
                else{
                    constexpr uint32_t codes[]={0x10000001,0x10000002,0x10000003,0x20000001,0x20000004,0x10000101,0x20000010};
                    const auto index=size_t(it-pending.begin());
                    event[0]=index==5&&*it==2?0x10000102:codes[index];event[1]=0xffffffffu;*it=0;
                }
            }
        }else result=0x80802012u;
        // User wrappers 0x810350d4/0x81035128 copy zero-initialized output even on error.
        const uint32_t bytes=receive?64:4;
        if(r[0])std::memcpy(ptr(r[0],bytes,true),event.data(),bytes);
    }
    else if(im.library==0x8af17416u&&(im.nid==0xfb67babdu||im.nid==0xe0dadf51u)){
        // 0x81014a84, 0x81014b00, 0x81035afc: only count refreshes the
        // watchdog. Receive copies the zeroed temporary even on error.
        const auto pid=int(process_id(*this,c));auto& k=*kernel_objects;
        const bool receive=im.nid==0xe0dadf51u;
        std::array<uint32_t,16> event{};
        if(!registered_shell(k,pid))result=0x8080201fu;
        else if(!receive){
            result=uint32_t(k.shell_events.size());
            poll();if(k.shell_watchdog)k.shell_watchdog->refreshed=microseconds;
        }else if(!r[0])result=0x80802016u;
        else if(k.shell_events.empty())result=0x80802015u;
        else{
            // 0x81014bc6: creation (2), orientation (0x11) and startup
            // (0x12) return the FIFO entry without signalling a semaphore.
            // Only type 0xa signals one there.
            if(k.shell_events.front()[0]==0xa)
                fault(r[15],im.nid,"unaudited Shell event delivery");
            event=k.shell_events.front();k.shell_events.pop_front();
        }
        if(receive&&r[0])std::memcpy(ptr(r[0],sizeof(event),true),event.data(),sizeof(event));
    }
    else if(im.library==0x8af17416u&&(im.nid==0xeb318002u||im.nid==0x54368a0bu)){
        // _sceAppMgrDestroyAppByName 3.74 0x81035180 -> 0x8100fdd0 (a null name is the caller) and
        // sceAppMgrDestroyAppByAppId 0x8100fe64.
        const bool by_name=im.nid==0xeb318002u;
        std::string name;std::optional<size_t> slot;
        if(by_name)ptr(r[1],8);
        if(by_name&&!copy_application_name(*this,r[0],name))result=0x8002710bu;
        else if(!is_system_program(*this,c,im.nid))result=0x8080201fu;
        else{
            slot=!by_name?application_slot(*this,c,r[0]):r[0]?named_application_slot(*kernel_objects,name):application_slot(*this,c,0xfffffffeu);
            result=slot?destroy_application(*this,c,im.nid,*slot):0x80802012u;
        }
    }
    else if(n=="sceAppMgrRestoreDisplaySettingForShell"){
        const auto pid=int(process_id(*this,c));auto& kernel=*kernel_objects;
        const auto& auth=kernel.processes.at(pid).auth_id;
        if(!auth)fault(r[15],im.nid,"process has no verified original SELF metadata");
        // AppMgr 3.74 0x810095f4 requires both shell authority and the registered calling shell process.
        if(!registered_shell(kernel,pid))
            result=0x8080201cu;
        else{
            if(!kernel.running_applications[0]||kernel.running_applications[0]->pid!=pid||
               kernel.foreground[0]!=pid||kernel.foreground[1]!=-1||
               std::any_of(kernel.applications.begin()+1,kernel.applications.end(),[](auto& app){return app.has_value();})||
               std::any_of(kernel.running_applications.begin()+1,kernel.running_applications.end(),[](auto& app){return app.has_value();}))
                fault(r[15],im.nid,"display restoration with other foreground applications is not audited");
            // 0x81008e2c reapplies cached owners and render port 1; clearing override 0x140 leaves the sole-shell foreground unchanged.
            kernel.display_owner.fill({-1,pid});kernel.shell_render_port=1;
        }
    }
    else if(im.library==0x79e0f03fu&&(im.nid==0xfb5e3e74u||im.nid==0xdd78c3bau)){
        // AVConfig 3.74 0x810020a4 and 0x810020e8. Registration translates
        // the PUID without a class check. 0x81001594 replaces both words;
        // notifications only originate from later worker events (0x810015a8).
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else{
            auto& k=*kernel_objects;
            const bool add=im.nid==0xfb5e3e74u;
            const int uid=add?int(r[0]):0;
            if(add){
                const auto cb=k.callbacks.find(uid);
                if(cb==k.callbacks.end()&&uid>0&&!threads.contains(uid))
                    fault(r[15],r[0],"AVConfig PUID translation of other objects is not audited");
                const int thread=cb!=k.callbacks.end()?cb->second.thread:uid;
                if(uid<=0||!k.thread_process.contains(thread)||k.thread_process.at(thread)!=int(process_id(*this,c)))
                    result=0x80024501u;
            }
            if(!result){
                initialize_avconfig(*this,c);
                k.avconfig->callback=uid;
                k.avconfig->callback_mask=add?r[1]:0;
            }
        }
    }
    else if(im.library==0x79e0f03fu&&(im.nid==0x830b950bu||im.nid==0xfc227cc8u)){
        // AVConfig 3.74 0x81001db8 and 0x81001edc check the system-program
        // capability, then copy one word per destination in argument order.
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else{
            initialize_avconfig(*this,c);const auto& av=*kernel_objects->avconfig;
            if(av.mode||!av.sound)fault(r[15],im.nid,"AVConfig requires the mode-0 sound registry snapshot");
            const auto& sound=*av.sound;
            auto copy=[&](uint32_t address,std::optional<uint32_t> value){
                if(!address||std::none_of(memory.begin(),memory.end(),[&](const auto& region){
                    return (region.flags&2)&&address>=region.base&&uint64_t(address)+4<=uint64_t(region.base)+region.size;
                }))return false;
                if(value)write(address,*value,4);
                else ptr(address,4,true);
                return true;
            };
            if(im.nid==0xfc227cc8u){
                if(!copy(r[0],sound.main_volume))result=0x803a0102u;
            }else{
                // The mode-0 display request leaves the route masks and temporary
                // mute at zero. With speaker mute set, 0x8100154c defines route 0.
                // With no route, 0x81001552 leaves that kernel word indeterminate.
                // Preserve guest bytes in that case, never copy host stack data.
                std::optional<uint32_t> route;
                if(sound.speaker_mute==1)route=0;
                if(!copy(r[0],route)||!copy(r[1],0u)||!copy(r[2],sound.avls))result=0x803a0102u;
            }
        }
    }
    else if(im.library==0x79e0f03fu&&im.nid==0x764ca1b3u){
        // sceAVConfigSetAutoSuspend2, AVConfig 3.74 0x81001ab8.
        // PCH uses the same 64-bit interval for slots 0, 1 and 2; a PS TV skips slot 1 (0x81001aea).
        // Power 0x81005fbe writes only the interval, not the activity epoch.
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else{
            initialize_avconfig(*this,c);
            if(!kernel_objects->idle_intervals)kernel_objects->idle_intervals.emplace();
            auto& intervals=*kernel_objects->idle_intervals;const auto dimming=intervals[1];
            intervals.fill(uint64_t(r[0])*1000000u);if(kernel_objects->genuine_dolce())intervals[1]=dimming;
        }
    }
    else if(im.library==0x79e0f03fu&&(im.nid==0xbd9c52b1u||im.nid==0x5023700fu)){
        // sceAVConfigClearAutoSuspend2 and sceAVConfigSetAutoSuspend, AVConfig 3.74 0x81001b18 and 0x81001bf4: go back to
        // the stored setting, or store a new one, after marking activity in every slot.
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else{
            initialize_avconfig(*this,c);auto& k=*kernel_objects;
            if(im.nid==0x5023700fu)k.suspend_seconds=r[0];
            poll();mark_activity(*this);k.idle_intervals=suspend_intervals(k,k.suspend_seconds);result=0;
        }
    }
    else if(n=="sceAVConfigDisplayOn"){
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else{
            initialize_avconfig(*this,c);auto& config=*kernel_objects->avconfig;
            // AVConfig 3.74 0x8100214c: only a first request in mode 1 signals worker event 0x10.
            if(!config.display_on&&config.mode==1)fault(r[15],im.nid,"AVConfig mode-1 display worker event processing is not audited");
            config.display_on=true;
        }
    }
    else if(n=="sceAppMgrSetDisplayMergeConf"){
        // AppMgr 3.74 0x810088c0 caches the pair before Display validates alpha; identical retries return 0.
        const std::array<uint32_t,2> conf{{r[0],r[1]}};
        if(kernel_objects->appmgr_merge_conf!=conf){
            kernel_objects->appmgr_merge_conf=conf;
            // Display 0x81002be8: validate alpha before Lowio updates either destination's merge state.
            if(r[1]>256)result=0x80290001u;
            else{kernel_objects->display_merge_conf.fill(conf);kernel_objects->display_merge_configured=true;}
        }
    }
    else if(im.library==0x8af17416u&&im.nid==0xffa093d9u){
        // sceAppMgrDeactivateApp, AppMgr 3.74 0x81009980 -> 0x8100e5e0: the application leaves the foreground at once and
        // ProcessMgr suspends its process later (see advance_process_transitions). Path4 leaves +0x13c clear, so the
        // application gets no event 0x10000002 and no refusal.
        auto& k=*kernel_objects;
        if(!registered_shell(k,int(process_id(*this,c))))result=0x8080201fu;
        else if(auto slot=application_slot(*this,c,r[0])){
            auto& app=*k.applications[*slot];
            if((app.type&0xf)!=2)result=0x80802013u;
            else{
                if(!*slot||app.type!=0x12||!app.main_started||k.process_end)
                    fault(r[15],im.nid,"AppMgr can only deactivate a started Path4 application");
                app.type=(app.type&~0xff0u)|0x20u;app.suspended=true;
                k.running_applications[*slot]->flags=0;
                k.process_transitions.push_back({app.pid,false});
                leave_foreground(*this,app);result=0;
            }
        }else result=0x80802012u;
    }
    else if(im.library==0x8af17416u&&im.nid==0xdc2f23e0u){
        // _sceAppMgrLoadExec, AppMgr 3.74 0x81032ffc -> 0x8100f97c: ends the calling game, whose entry then starts another
        // program of the same package. The caller sleeps until it is killed.
        auto& k=*kernel_objects;std::string path,arguments;ptr(r[3],8);
        const auto slot=application_slot(*this,c,0xfffffffeu);
        size_t at=5;if(r[0]&&!copy_application_name(*this,r[0],path,0x124))result=0x8002710bu;
        else if(!r[0])result=0x80802016u;
        else if(r[2])result=0x8080201au;
        else if(k.direct_application)fault(r[15],im.nid,"LoadExec needs an application that the original Shell launched");
        else if(!slot||!*slot||k.applications[*slot]->application_class!=1)result=0x8080201cu;
        else if(k.applications[*slot]->stop_reason)result=0x80802013u;
        else if(!path.starts_with("app0:")||path.find_first_of("/\\:",at+=path.size()>at&&(path[at]=='/'||path[at]=='\\'))!=std::string::npos)
            result=0x8080201eu;
        else{
            auto& app=*k.applications[*slot];
            if(app.type!=0x12||!app.main_started||k.process_end||!k.path_launch||k.path_launch->slot!=*slot)
                fault(r[15],im.nid,"LoadExec outside a started foreground application");
            // The strings of argv are packed with their terminators into 1024 bytes (0x8100fb42).
            for(uint32_t list=r[1],text=0;list&&(text=read(list,4));list+=4)
                do if(arguments.size()==1024){result=0x8001005bu;return true;}
                else arguments+=char(read(text++,1));
                while(arguments.back());
            const auto& current_path=k.path_launch->path;
            path=current_path.substr(0,current_path.rfind('/')+1)+path.substr(at);
            if(prepared_image(k,path)==k.prepared_images.end())
                fault(r[15],im.nid,("AppMgr requires the prepared image of "+path+" ("+app.name+")").c_str());
            app.stop_reason=5;app.type=(app.type&~0xff0u)|0x80u;k.running_applications[*slot]->flags=0;
            publish_shell_event(*this,application_end_event(app,3,true,true));
            publish_shell_event(*this,{0x12});
            k.process_end=KernelObjects::ProcessEnd{app.pid,0,KernelObjects::NextProgram{std::move(path),std::move(arguments)}};
            threads.at(current).state=Thread::waiting;service_redirected=true;
            return true;
        }
    }
    else if(im.library==0x8af17416u&&im.nid==0xe8357021u){
        // _sceAppMgrSetBackRenderPortOwner, AppMgr 3.74 0x81008d84: -1 or a known application, stored as passed.
        auto& k=*kernel_objects;
        if(!registered_shell(k,int(process_id(*this,c))))result=0x8080201cu;
        else if(int32_t(r[0])!=-1&&!application_slot(*this,c,r[0]))result=0x80802012u;
        else{k.back_render_port=int32_t(r[0]);set_foreground(*this,k.foreground[2]);result=0;}
    }
    else if(im.library==0x8af17416u&&im.nid==0x43631508u){
        // sceAppMgrActivateApp, 3.74 0x8100988c, 0x8100356c.
        auto& k=*kernel_objects;
        if(!registered_shell(k,int(process_id(*this,c))))result=0x8080201fu;
        else if(!known_audio_routing(k,false))fault(r[15],im.nid,"AppMgr concurrent activation not audited");
        else if(auto slot=application_slot(*this,c,r[0])){
            auto& launch=k.path_launch;
            if(auto& app=*k.applications[*slot];app.suspended){
                // 0x8100e764 selects the application and its worker resumes the process: 0x8100e3e2 -> 0x810011dc -> 0x81001164.
                app.type=0x12;app.suspended=false;
                k.running_applications[*slot]->flags=1;
                enter_foreground(*this,app);
                k.process_transitions.push_back({app.pid,true});
                publish_shell_event(*this,{0x12});
                c.r[0]=0;r[15]=r[14];return true;
            }
            if(!launch||!launch->replied||launch->activation_caller||*slot!=launch->slot||
               k.applications[*slot]->id!=r[0]||!threads.contains(current)||threads.at(current).state!=Thread::ready)
                fault(r[15],im.nid,"AppMgr activation outside first Path4 creation");
            launch->activation_caller=current;
            threads.at(current).state=Thread::waiting;
            service_redirected=true; // the native batch still owns the caller's image
        }else result=0x80802012u;
    }
    else if(im.library==0x8af17416u&&im.nid==0x6c52a377u){
        // _sceAppMgrGetSaveDataInfo, AppMgr 3.74 0x81032c98 -> 0x81020da0: save data of the application installed at a
        // path. Three system programs may ask. 0x81017474 knows save data for ux0:, pd0: and gro0: installations
        // (or any path with option bit 0); the others, such as vs0:, answer 0x8080000b.
        ptr(r[3],0x10);const auto info=read(r[3],4);std::string path;uint32_t location=0;std::array<uint32_t,6> details{};
        const auto& auth=kernel_objects->processes.at(int(process_id(*this,c))).auth_id;
        if(!auth)fault(r[15],im.nid,"process has no verified original SELF metadata");
        if(!copy_application_name(*this,r[0],path,0x124))result=0x8002710bu;
        else{
            if(r[1])ptr(r[1],0x10);
            if(*auth!=0x2800000000000001ull&&*auth!=0x280000000000002dull&&*auth!=0x2800000000000039ull)result=0x80800009u;
            else if(!r[0]||!r[1]||!info)result=0x80800001u;
            else if((r[2]&1)||path.starts_with("ux0:")){
                // 0x810174c8 builds ux0:/user/<account>/savedata/<directory>; info+0 is 4 for the memory card. A directory
                // that does not exist ends at its getstat (0x81021096).
                std::array<char,0x11> name{};std::memcpy(name.data(),ptr(r[1],0x10),0x10);
                const auto source="ux0:/user/"+account_digits(*kernel_objects)+"/savedata/"+name.data();
                VfsPath target;
                if(auto error=unmounted_media(*this,c,im.nid,"ux0"))fault(r[15],*error,"save data information without a memory card is not audited");
                if(!name[0]||parse_vfs_path(source,target))fault(r[15],im.nid,"save data directory name is not audited");
                const FileAccessScope access(*kernel_objects,0x80);
                location=4;
                result=exfat_find(*this,c,im.nid,*kernel_objects->ux0,target.components)
                    ?savedata_information(*this,c,im.nid,path,source,target.components,details):0x80010002u;
            }
            else if(path.starts_with("pd0:")||path.starts_with("gro0:"))
                fault(r[15],im.nid,"AppMgr save data information of a pd0 or gro0 game is not implemented");
            else result=0x8080000bu;
            if(info){std::memcpy(ptr(info,0x1c,true)+4,details.data(),0x18);write(info,location,4);}
        }
    }
    else if(im.library==0x8af17416u&&im.nid==0x15d7ca34u){
        // _sceAppMgrCheckRifGD, AppMgr 3.74 0x81032d7c -> 0x81019b84: state and period of the licence of the title in a
        // path's last component. 0x81019a48 looks in <device>license/app/<title>; without that directory it answers
        // 0x80800004, the state of the vs0: system applications.
        ptr(r[2],8);std::string path;auto& k=*kernel_objects;
        if(!copy_application_name(*this,r[0],path,0x124))result=0x8002710bu;
        else{
            std::array<uint8_t,0x70> state{};
            if(!r[0]||!r[1])result=0x80800001u;
            else{
                const auto name=path.find_last_of("/\\:"),device=path.substr(0,16).find(':');
                if(name==std::string::npos||device==std::string::npos)result=0x8080000cu;
                else if(path.starts_with("ux0:")&&k.ux0){
                    const auto* license=license_file(*k.ux0,path.substr(name+1,9));
                    if(!license)result=0x80800004u;
                    else{
                        // NpDrm GetRifInfo 0x81009570 on the plain header: content ID, format version, DRM type, flags,
                        // account word, and a validity period that is open for a license without dates. The account check
                        // 0x81009838 and the content key at +0x60 (GetRifVitaKey) are left out (D44, D46): it stays zero.
                        std::array<uint8_t,0x200> rif{};
                        if(license->size!=rif.size())fault(r[15],im.nid,"application license size is not audited");
                        k.ux0->read(*license,0,rif.data(),rif.size());
                        if(rif[4]||rif[5]!=1||rif[6]||rif[7]!=2||std::any_of(rif.begin()+0x60,rif.begin()+0x70,[](uint8_t b){return b;})||
                           std::any_of(rif.begin()+0x98,rif.begin()+0xa0,[](uint8_t b){return b;})||std::any_of(rif.begin()+0xfc,rif.begin()+0x100,[](uint8_t b){return b;}))
                            fault(r[15],im.nid,"application license type, dates or flags are not audited");
                        std::memcpy(state.data(),rif.data()+0x10,0x30);state[0x30]=rif[1];state[0x31]=rif[0];state[0x34]=rif[7];
                        std::memcpy(state.data()+0x40,rif.data()+8,8);
                        const uint64_t start=0xe039bb591e1c00ull,end=0x7fffffffffffffffull;
                        std::memcpy(state.data()+0x50,&start,8);std::memcpy(state.data()+0x58,&end,8);
                    }
                }
                else if(!path.starts_with("vs0:")||k.vs0.empty())fault(r[15],im.nid,"AppMgr licence query outside the system volume is not implemented");
                else if(k.asset_directories.contains("vs0:"+asset_key("license/app/"+path.substr(name+1,9))))
                    fault(r[15],im.nid,"AppMgr licence files are not implemented");
                else result=0x80800004u;
            }
            if(r[1])std::memcpy(ptr(r[1],0x70,true),state.data(),0x70);
        }
    }
    else if(n=="sceRegMgrGetKeyStr"||n=="sceRegMgrSetKeyStr"||n=="sceRegMgrGetKeyBin"||
            n=="sceRegMgrUtilityGetStr"||n=="sceRegMgrUtilityGetBin"||
            (n=="sceRegMgrSystemParamGetStr"&&im.library==0x0b351269u)){
        // D38 RegMgr 3.74 SDK syscalls (category, name, buffer, size): GetKeyStr 0x8100c908, SetKeyStr 0x8100c80c. System
        // programs only. Get: buffer, then names NULL 0x800d0004; category > 0xff 0x800d000a; name > 0x19 0x800d0014; size
        // clamped to 0x800; the user buffer is not copied in. Set: names NULL; the length limits; buffer NULL or size > 0x7c0
        // 0x800d0004; exactly `size` bytes are copied in. Core: class <= 0xf 0x800d0015, mode 0x800d000e, type 0x800d000b,
        // then Get: key size > size 0x800d000c; Set: size 0 or > key size 0x800d000c, no NUL within size 0x800d001d.
        const bool set=n=="sceRegMgrSetKeyStr";
        // UtilityGetStr 0x8100deec -> 0x8100c354 and UtilityGetBin 0x8100dfa4 -> 0x8100c484 select
        // an enabled table path by ID. Both call the named core (0x810072d8 and 0x810076cc)
        // and copy from the shared pool (0x8100c42e and 0x8100c55e).
        // The 3.74 user SystemParamGetStr wrapper (0x8100d988) calls 0x8100c354 directly
        // with r3=0 for copy-out. The other library exporting this NID has a different wrapper.
        const bool by_id=n=="sceRegMgrUtilityGetStr"||n=="sceRegMgrUtilityGetBin"||n=="sceRegMgrSystemParamGetStr";
        const bool binary=n=="sceRegMgrGetKeyBin"||n=="sceRegMgrUtilityGetBin";
        auto terminated=[&](uint32_t address,unsigned capacity){
            for(unsigned i=0;i<capacity;i++){
                if(uint64_t(address)+i>0xffffffffu)fault(r[15],address,"registry name crosses guest address limit");
                if(!read(address+i,1))return true;
            }
            return false;
        };
        const uint32_t buffer=by_id?r[1]:r[2],size=set?r[3]:std::min(by_id?r[2]:r[3],0x800u);
        std::string path;
        result=0;
        if(by_id){
            const auto parameter=kernel_objects->registry_parameters.find(r[0]);
            if(parameter==kernel_objects->registry_parameters.end())fault(r[15],im.nid,"registry parameter has no verified firmware binding; explicit setting context is required");
            if(!buffer)result=0x800d0004u; // 0x8100c354 and 0x8100c484 raise the permission too (0x8100c3c6, 0x8100c4f6)
            else path=parameter->second;
        }else if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if((!set&&!buffer)||!r[1]||!r[0])result=0x800d0004u;
        else if(!terminated(r[0],256))result=0x800d000au;
        else if(!terminated(r[1],26))result=0x800d0014u;
        else if(set&&(!buffer||size>0x7c0))result=0x800d0004u;
        else if(!set)path=string(r[0])+"/"+string(r[1]);
        if(!result){
            auto& pool=kernel_objects->registry_pool;
            std::string bytes;
            if(set){
                // CopyFromUser(0x8102c9b0, buffer, size) at 0x8100c8b6, before the core's checks.
                const auto* source=ptr(buffer,size);bytes.assign(reinterpret_cast<const char*>(source),size);
                std::memcpy(pool.data(),source,size);
                path=string(r[0])+"/"+string(r[1]);
            }
            const auto stored=kernel_objects->registry_strings.find(path);
            if(stored==kernel_objects->registry_strings.end()&&!kernel_objects->registry.contains(path))
                fault(r[15],im.nid,("registry store has no value for "+path+"; its default is not resolved").c_str());
            result=registry_access_error(*this,c,path,im.nid);
            const auto& attributes=kernel_objects->registry_attributes.at(path);
            if(!result&&attributes.type!=(binary?2:1))result=0x800d000bu;
            else if(!result&&!set&&attributes.size>size)result=0x800d000cu;
            else if(!result&&set&&(!size||size>attributes.size))result=0x800d000cu;
            else if(!result&&set&&bytes.find('\0')==std::string::npos)result=0x800d001du; // strnlen+1 > size
            if(!result&&set)write_registry_string(*this,c,im.nid,path,bytes);
            else if(!result){
                read_registry_bytes(*this,c,im.nid,path,attributes,stored->second,pool.data(),size);
                std::memcpy(ptr(buffer,size,true),pool.data(),size);
            }
        }
    }
    else if(n=="sceRegMgrGetKeys"||(n=="sceRegMgrGetKeysInfo"&&im.library==0xc436f916u)){
        // GetKeysInfo 3.74 0x8100cc0c takes the same descriptor list, but snapshots only the
        // names. The core at 0x810078c4 fills type and size (+8,+10) from registry metadata.
        // Pointers and the last word are restored before the single copy-out at 0x8100cde6.
        const bool info=n=="sceRegMgrGetKeysInfo";
        // RegMgr 3.74 SDK syscall 0x8100ce8c: system programs only; copy-in 0x8100c090 checks the
        // category, count 1..32 and each 16-byte entry in order; core 0x81004b58 then resolves every
        // entry. Values reach user memory only when all entries succeed (copy-out 0x8100bfd8).
        auto terminated=[&](uint32_t address,unsigned capacity){
            for(unsigned i=0;i<capacity;i++){
                if(uint64_t(address)+i>0xffffffffu)fault(r[15],address,"registry name crosses guest address limit");
                if(!read(address+i,1))return true;
            }
            return false;
        };
        const uint32_t category=r[0],keys=r[1],count=r[2];
        result=0;
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(!category||!keys)result=0x800d0004u;
        else if(!terminated(category,256))result=0x800d000au;
        else if(count-1>31u)result=0x800d0004u;
        else{
            // RegMgr 0x8100c0da snapshots the whole descriptor list before copying buffers.
            // Keep the little-endian bytes intact even if a destination aliases this list.
            std::array<uint8_t,32*16> records;
            std::memcpy(records.data(),ptr(keys,count*16),count*16);
            auto word=[&](unsigned offset){
                const auto* p=records.data()+offset;
                return uint32_t(p[0])|uint32_t(p[1])<<8|uint32_t(p[2])<<16|uint32_t(p[3])<<24;
            };
            // 0x8100c15a handles types 1 and 2 identically. Check the total before the pointer.
            auto& pool=kernel_objects->registry_pool;uint32_t used=0;std::array<uint32_t,32> offsets;
            for(uint32_t i=0;i<count&&!result;i++){
                const uint32_t entry=16*i,name=word(entry+4),type=word(entry+8)&0xffff,size=word(entry+8)>>16,buffer=word(entry+12);
                if(word(entry)!=0x10)result=0x800d001cu;
                else if(!name)result=0x800d0004u;
                else if(!terminated(name,26))result=0x800d0014u;
                else if(info)continue;
                else if(type>2)result=0x800d0004u;
                else if(type){
                    if(size>pool.size()-used)result=0x800d000cu;
                    else if(!buffer)result=0x800d0004u;
                    else{
                        offsets[i]=used;
                        std::memcpy(pool.data()+used,ptr(buffer,size),size);
                        used+=size;
                    }
                }
            }
            for(uint32_t i=0;i<count&&!result;i++){
                const uint32_t entry=16*i,type=word(entry+8)&0xffff,size=word(entry+8)>>16;
                const auto path=string(category)+"/"+string(word(entry+4));
                if(info){
                    result=registry_access_error(*this,c,path,im.nid);
                    if(!result){
                        const auto& attributes=kernel_objects->registry_attributes.at(path);
                        records[entry+8]=attributes.type;
                        records[entry+9]=0;
                        records[entry+10]=uint8_t(attributes.size);
                        records[entry+11]=uint8_t(attributes.size>>8);
                    }
                    continue;
                }
                auto value=kernel_objects->registry.find(path);
                const auto stored=kernel_objects->registry_strings.find(path);
                if(value==kernel_objects->registry.end()&&stored==kernel_objects->registry_strings.end())
                    fault(r[15],im.nid,("registry store has no value for "+path+"; its name and record lookup are not audited").c_str());
                // 0x81004b58: access class and mode, then the record type (0x800d000b) and size (0x800d000c).
                result=registry_access_error(*this,c,path,im.nid);
                const auto& attributes=kernel_objects->registry_attributes.at(path);
                if(!result&&attributes.type!=type)result=0x800d000bu;
                else if(!result&&(!type?size!=4:attributes.size>size))result=0x800d000cu;
                else if(!result&&type)read_registry_bytes(*this,c,im.nid,path,attributes,stored->second,pool.data()+offsets[i],size);
                else if(!result)for(unsigned j=0;j<4;j++)records[entry+12+j]=uint8_t(value->second>>(8*j));
            }
            // 0x8100c064 writes the buffers in order. 0x8100c028 copies the entire list back last.
            if(!result){
                if(!info)for(uint32_t i=0;i<count;i++){
                    const uint32_t entry=16*i,size=word(entry+8)>>16;
                    if(word(entry+8)&0xffff)std::memcpy(ptr(word(entry+12),size,true),pool.data()+offsets[i],size);
                }
                std::memcpy(ptr(keys,count*16,true),records.data(),count*16);
            }
        }
    }
    else if(n=="sceRegMgrSetKeys"){
        // RegMgr 3.74 SDK syscall 0x8100cdfc: the GetKeys copy-in checks, then core 0x8100445c resolves,
        // checks and writes each entry before the next one; a later failure keeps earlier writes. No
        // copy-out.
        auto terminated=[&](uint32_t address,unsigned capacity){
            for(unsigned i=0;i<capacity;i++){
                if(uint64_t(address)+i>0xffffffffu)fault(r[15],address,"registry name crosses guest address limit");
                if(!read(address+i,1))return true;
            }
            return false;
        };
        const uint32_t category=r[0],keys=r[1],count=r[2];
        result=0;
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(!category||!keys)result=0x800d0004u;
        else if(!terminated(category,256))result=0x800d000au;
        else if(count-1>31u)result=0x800d0004u;
        else{
            ptr(keys,count*16);
            // Copy-in 0x8100c090: string and binary entries add their size to a 0x800-byte pool (0x8100c244) and copy the caller's
            // `size` bytes in, so a Get returns them where the stored value ends (D38).
            auto& pool=kernel_objects->registry_pool;uint32_t used=0;std::vector<uint32_t> offsets(count);
            for(uint32_t i=0;i<count&&!result;i++){
                const uint32_t entry=keys+16*i,name=read(entry+4,4),type=read(entry+8,2),size=read(entry+0xa,2),buffer=read(entry+0xc,4);
                if(read(entry,4)!=0x10)result=0x800d001cu;
                else if(!name)result=0x800d0004u;
                else if(!terminated(name,26))result=0x800d0014u;
                else if(type>2)result=0x800d0004u;
                else if(type&&(offsets[i]=used,used+=size)>0x800)result=0x800d000cu;
                else if(type&&!buffer)result=0x800d0004u;
                else if(type)std::memcpy(pool.data()+offsets[i],ptr(buffer,size),size); // stays in the pool if a later entry fails
            }
            for(uint32_t i=0;i<count&&!result;i++){
                const uint32_t entry=keys+16*i,type=read(entry+8,2),size=read(entry+0xa,2);
                const auto path=string(category)+"/"+string(read(entry+4,4));
                if(!kernel_objects->registry.count(path)&&!kernel_objects->registry_strings.count(path))
                    fault(r[15],im.nid,("registry store has no value for "+path+"; its name and record lookup are not audited").c_str());
                result=registry_access_error(*this,c,path,im.nid);
                const auto& attributes=kernel_objects->registry_attributes.at(path);
                if(!result&&attributes.type!=type)result=0x800d000bu;
                else if(!result&&!type&&size!=4)result=0x800d000cu;
                else if(!result&&type&&(!size||size>attributes.size))result=0x800d000cu;
                else if(!result&&type==1&&!std::memchr(pool.data()+offsets[i],0,size))result=0x800d001du;
                else if(!result&&type)write_registry_string(*this,c,im.nid,path,std::string(reinterpret_cast<const char*>(pool.data()+offsets[i]),size));
                else if(!result)write_registry_int(*this,path,attributes.access&~0x6000u,read(entry+0xc,4));
            }
        }
    }
    else if(n=="_sceAppMgrWorkDirMount"){
        // _sceAppMgrWorkDirMount 0x81033d74: r2 is never read. The 16-byte kernel name starts zeroed and is copied out
        // whatever the result when the buffer is not null. Gate 0x8101ec20: ids 0xc8..0xce with mask 0x5f (0x80800001),
        // 0xca first needs ksceSblACMgrIsAllowMsMount (0x80800009).
        const uint32_t id=r[0];std::array<uint8_t,16> name{};
        if(id==0xca&&!allow_ms_mount(*this,c))result=0x80800009u;
        else if(id==0xca){ // 0x8101ea26 mounts ux0:pspemu; 0x8101a9e0 names it "ms0:"
            if(auto error=unmounted_media(*this,c,im.nid,"ux0"))result=*error;
            else if(!kernel_objects->ux0)fault(r[15],id,"WorkDirMount of a memory card that is not declared");
            else result=app_directory_mount(*this,c,im.nid,id,"ux0",{"pspemu"},"ms0:",0x15,name);
        }else if(id-0xc8u>6||!((0x5fu>>(id-0xc8u))&1))result=0x80800001u;
        else if(id!=0xc8)fault(r[15],id,"WorkDirMount ids other than 0xc8 (ur0:temp/sqlite) are not audited");
        else result=app_directory_mount(*this,c,im.nid,id,"ur0",{"temp","sqlite"},"td",0x15,name);
        if(r[1])std::memcpy(ptr(r[1],16,true),name.data(),16);
    }
    else if(n=="_sceAppMgrAppDataMountById"){
        // AppMgr 3.74 syscall 0x81033d38 -> 0x810327bc: 8 unused option bytes at r3, up to 64 bytes of the name at r1, and
        // the 16-byte mount name in r2 copied out whatever the core 0x81020594 returns.
        const uint32_t id=r[0];std::array<uint8_t,16> name{};
        result=[&]()->uint32_t{
            ptr(r[3],8);
            std::optional<std::string> title;
            if(r[1]){
                title.emplace();
                for(;title->size()<64;){const auto byte=read(r[1]+uint32_t(title->size()),1);if(!byte)break;*title+=char(byte);}
                if(title->size()==64){r[2]=0;return 0x8002710bu;}
            }
            if(id-0x68u>6||!((0x4du>>(id-0x68u))&1))return 0x80800001u;
            if(id!=0x6e)fault(r[15],id,"AppDataMountById of this id is not audited");
            // 0x81015e34: only these two programs mount the metadata of an application (0x80800009 otherwise).
            const auto& process=kernel_objects->processes.at(int(process_id(*this,c)));
            if(!process.auth_id)fault(r[15],id,"AppDataMountById caller has no auth id");
            if(*process.auth_id!=0x2800000000000001ull&&*process.auth_id!=0x280000000000002dull)return 0x80800009u;
            if(!r[2]||!title||std::string("ux0:appmeta/").size()+title->size()>63)return 0x80800001u;
            VfsPath target;
            if(parse_vfs_path("ux0:appmeta/"+*title,target)||target.components.size()!=2)fault(r[15],id,"AppDataMountById name is not audited");
            // 0x81020912: "ux0:appmeta/<title>". 0x8101ce38 turns a folder without sce_pfs into an encrypted one, which D45
            // keeps as its drive shows it, and 0x8101adb6 mounts it in mode 5.
            if(auto error=unmounted_media(*this,c,im.nid,"ux0"))return *error;
            if(!kernel_objects->ux0)fault(r[15],id,"AppDataMountById of a memory card that is not declared");
            return app_directory_mount(*this,c,im.nid,id,"ux0",target.components,"ad",5,name);
        }();
        if(r[2])std::memcpy(ptr(r[2],16,true),name.data(),16);
    }
    else if(n=="_sceAppMgrGameDataMount"){
        // AppMgr 3.74 0x8103406d runs 0x81032a54 on its own stack. It copies 0x18 option bytes from r3 (word 0 is the
        // output) and up to 0x124 bytes of each non-null path (r0, r1, r2); a full copy without NUL is 0x8002710b.
        // With an output, the core gets a zeroed 16-byte name that is copied out whatever the result.
        ptr(r[3],0x18);const uint32_t output=read(r[3],4);
        std::optional<std::string> paths[3];bool unterminated=false;
        for(int i=0;i<3&&!unterminated;i++)if(r[i]){
            std::string path;
            for(unsigned j=0;j<0x124;j++){auto byte=read(r[i]+j,1);if(!byte)break;path+=char(byte);}
            if(path.size()==0x124)unterminated=true;else paths[i]=path;
        }
        if(unterminated)result=0x8002710bu;
        else{
            std::array<uint8_t,16> name{};
            result=game_data_mount(*this,c,im.nid,paths[0],paths[1].has_value(),paths[2].has_value(),output!=0,name);
            if(output)std::memcpy(ptr(output,16,true),name.data(),16);
        }
    }
    else if(n=="_sceAppMgrTrophyMount"){
        // AppMgr 3.74 0x81033edc -> 0x810328d4 -> 0x81032878: the zeroed 16-byte name is copied out whatever the result.
        std::array<uint8_t,16> name{};
        result=app_trophy_mount(*this,c,im.nid,r[0],r[1],r[2]!=0,name);
        if(r[2])std::memcpy(ptr(r[2],16,true),name.data(),16);
    }
    else if(n=="_sceAppMgrTrophyMountById"){
        // AppMgr 3.74 0x81033f14 -> 0x810328e0: 8 unused bytes from r3, the set ID as a string of at most 64 bytes, and the
        // zeroed 16-byte name copied out whatever the result.
        for(unsigned i=0;i<8;i++)read(r[3]+i,1);
        std::array<uint8_t,16> name{};std::string set;bool terminated=!r[1];
        if(r[1])for(unsigned i=0;i<64;i++){const auto byte=read(r[1]+i,1);if(!byte){terminated=true;break;}set+=char(byte);}
        if(!terminated)result=0x8002710bu;
        else{
            result=app_trophy_mount_by_id(*this,c,im.nid,r[0],r[1]?&set:nullptr,r[2]!=0,name);
            if(r[2])std::memcpy(ptr(r[2],16,true),name.data(),16);
        }
    }
    else if(n=="_sceAppMgrUmount"){
        // _sceAppMgrUmount 0x81034228 copies exactly 16 bytes of the mount name, then ksceAppMgrUmount 0x81019294:
        // null 0x80800001, no application 0x80801002, no node whose first 16 name bytes match 0x80800002.
        if(!r[0])result=0x80800001u;
        else{std::array<char,17> mount{};std::memcpy(mount.data(),ptr(r[0],16),16);result=app_umount(*this,c,im.nid,mount);}
    }
    else if(n=="_sceAppMgrAppDataMount"){
        // AppMgr 3.74 0x81033cdc -> 0x8103214c -> 0x8101deb0. The 16-byte mount name buffer starts
        // zeroed and is copied out whatever the result; a null output reaches the core as null.
        const uint32_t id=r[0];std::array<uint8_t,16> name{};
        if(id-0x64u>0xcu||!((0x1b2fu>>(id-0x64u))&1))result=0x80800001u; // 0x8101ebf4
        else if(id==0x6a||id==0x6b||id>=0x6e)fault(r[15],id,"AppDataMount caller pre-checks for this id are not audited");
        else if(!r[1])result=0x80800001u; // 0x8101df1c
        // 0x8101e30a: "ur0:user/<account digits>/<name>"; 0x8101ad82 mounts ids 0x64..0x6a in PFS mode 0x16.
        else if(id>=0x65&&id<=0x67){
            std::vector<std::string> directories{"user",account_digits(*kernel_objects)};
            if(id==0x65)directories.push_back("psnfriend");
            else if(id==0x66)directories.push_back("psnmsg");
            else{directories.push_back("near");directories.push_back("data_sys");}
            result=app_directory_mount(*this,c,im.nid,id,"ur0",directories,"ad",0x16,name);
        }else{
            const auto pid=int(process_id(*this,c));auto& k=*kernel_objects;
            auto app=std::find_if(k.applications.begin(),k.applications.end(),[&](auto& a){return a&&a->pid==pid;});
            if(app==k.applications.end())result=0x80801002u; // 0x8101e250
            else{
                // The shell's declared slot keeps entry+0x6e8 bits 0x10/0x20 clear, so the media-mount limit
                // (0x81014d14) and busy check (0x81025680) do not apply; other applications are not audited.
                if(app!=k.applications.begin()||!k.shell_pid||*k.shell_pid!=pid)fault(r[15],id,"AppDataMount flags of non-shell applications are not audited");
                // Fixed sources (0x8101e918 for 0x69). 0x81019698 getstats the source, then mkdirs it with
                // mode 6 when missing, and returns any error other than EEXIST before a PFS mount is made.
                // The mount name is fixed as well: "photo0:" 0x8101eb64, "music0:" 0x8101eb16, "video0:" 0x8101eb7a.
                const char* source=id==0x64?"ux0:picture":id==0x69?"ux0:music":id==0x6d?"ux0:video":nullptr;
                if(!source)fault(r[15],id,"AppDataMount source for this id is not audited");
                VfsPath target;parse_vfs_path(source,target);
                if(auto error=unmounted_media(*this,c,im.nid,target.device))result=*error;
                else if(!kernel_objects->ux0)fault(r[15],id,"AppDataMount of a memory card that is not declared");
                else result=app_directory_mount(*this,c,im.nid,id,"ux0",target.components,id==0x64?"photo0:":id==0x69?"music0:":"video0:",0x16,name);
            }
        }
        if(r[1])std::memcpy(ptr(r[1],16,true),name.data(),16);
    }
    else if(n=="sceFiosKernelOverlayGetList02")result=fios_overlay_list(*this,c,im.nid);
    else if(im.nid==0x7f26d4ddu){if(r[0])kernel_objects->overlays_disabled.insert(current);else kernel_objects->overlays_disabled.erase(current);}
    else if(im.nid==0xd6a4fdd6u)result=kernel_objects->overlays_disabled.contains(current);
    else if(im.nid==0x26b9d08au){
        // sceFiosKernelOverlayGetRecommendedScheduler02 0x810029fc: 1 only for a "host<digit>:" path.
        const auto path=r[1]?string(r[1]):std::string();
        result=int32_t(r[0])>1&&path.size()>5&&path.starts_with("host")&&path[4]>='0'&&path[4]<='9'&&path[5]==':';
    }
    else if(n=="_sceAppMgrUpdateSaveDataParam"){
        // AppMgr 3.74 syscall 0x81034821 -> 0x81032e24 (8 unused bytes from r1, the path as in GetRawPath) -> 0x81021790.
        result=[&]()->uint32_t{
            for(unsigned i=0;i<8;i++)read(r[1]+i,1);
            if(!r[0])return 0x80800001u;
            std::string path;bool terminated=false;
            for(unsigned i=0;i<0x124;i++){auto byte=read(r[0]+i,1);if(!byte){terminated=true;break;}path+=char(byte);}
            if(!terminated)return 0x8002710bu;
            auto& k=*kernel_objects;const int pid=int(process_id(*this,c));
            if(std::none_of(k.applications.begin(),k.applications.end(),[&](const auto& a){return a&&a->pid==pid;}))return 0x80801002u;
            if(!is_system_program(*this,c,im.nid))fault(r[15],im.nid,"save data parameter update by a non-system program is not audited");
            path=fios_normalise(*this,c,im.nid,path);
            if(auto error=fios_substitute(*this,c,im.nid,pid,path,0x124))return error;
            // 0x810219cc: the root of the card updates every directory below user/<account>/savedata. A directory that does
            // not open, or lists no other directory, is 0.
            if(path!="ux0:/")fault(r[15],im.nid,("save data parameter update of this path is not audited: "+path).c_str());
            const std::vector<std::string> saves{"user",account_digits(k),"savedata"};
            if(auto error=unmounted_media(*this,c,im.nid,"ux0"))return 0;
            if(!k.ux0)fault(r[15],im.nid,"save data parameter update of a memory card that is not declared");
            if(!exfat_find(*this,c,im.nid,*k.ux0,saves))return 0;
            const auto prefix=k.ux0->key(saves)+"/";
            // 0x81017c74 without other values only gives the console's account to a param.sfo of this console that names none
            // (0x81017f14), and the errors of a save are dropped. Here no save keeps its param.sfo on the card (D45).
            for(const auto& [key,entry]:k.ux0->entries)if(key.starts_with(prefix)&&key.ends_with(k.ux0->key({"sce_sys","param.sfo"})))
                fault(r[15],im.nid,"the parameter update of a save with its own param.sfo (0x81017c74) is not audited");
            return 0;
        }();
    }
    else if(n=="_sceAppMgrGetRawPath"){
        // AppMgr 3.74 syscall 0x810344fc: copies 16 unused bytes from r3, the path (at most 0x124 bytes,
        // unterminated is 0x8002710b), then core 0x810222a0 returns ksceFiosKernelOverlayResolveSync(pid, 0,
        // path, kbuf, min(size, 0x124)) unchanged. The wrapper always copies min(strnlen(kbuf)+1, 0x124) bytes out.
        result=[&]()->uint32_t{
            if(!r[3])fault(r[15],im.nid,"_sceAppMgrGetRawPath copy-in error codes are not audited");
            for(unsigned i=0;i<16;i++)read(r[3]+i,1);
            std::optional<std::string> path;
            if(r[0]){
                std::string copied;bool terminated=false;
                for(unsigned i=0;i<0x124;i++){auto byte=read(r[0]+i,1);if(!byte){terminated=true;break;}copied+=char(byte);}
                if(!terminated)return 0x8002710bu;
                path=copied;
            }
            if(!r[1])return 0x80820006u;
            uint32_t status;
            {
                const uint32_t max=std::min<uint32_t>(r[2],0x124);
                std::string out;
                if(!path)status=0x80820006u;
                else if(!max||path->size()>=max)status=0x80820018u;
                else{
                    out=*path;
                    // FIOS 0x8100135c: a system program reaches normalisation and the overlay list.
                    if(!is_system_program(*this,c,im.nid))fault(r[15],im.nid,"FIOS overlay resolution for a non-system program is not audited");
                    // AppMgr process setup 0x8101f7ac adds "dev: -> invalid:" overlays unless ACMgr 0x5f9af49c
                    // returns 1 at 0x81000182: auth id class neither 0x2f nor 0x21 and attribute byte 0x10 bit 6 clear.
                    // AppMgr's own mounts add the D39 overlays below.
                    const auto& process=kernel_objects->processes.at(int(process_id(*this,c)));
                    const auto cls=uint32_t(process.auth_id.value_or(0)>>32)&0xfff00000u;
                    if(!process.auth_id||!process.attribute||cls==0x2f000000u||cls==0x21000000u||((*process.attribute)[0x10]&0x40))
                        fault(r[15],im.nid,"FIOS device restriction overlays for this process are not audited");
                    std::string normal=fios_normalise(*this,c,im.nid,*path);
                    // D39: the caller's overlays substitute after normalisation; a result of max bytes or more is 0x80820018.
                    if(normal.size()>=max)status=0x80820005u;
                    else if(auto error=fios_substitute(*this,c,im.nid,int(process_id(*this,c)),normal,max))status=error;
                    else{out=normal;status=0;}
                }
                const auto count=std::min<size_t>(out.size()+1,0x124);
                auto destination=ptr(r[1],uint32_t(count),true);
                std::memcpy(destination,out.c_str(),count);
            }
            return status;
        }();
    }
    else if(n=="_sceAppMgrGetUserDirPath"){
        // AppMgr 3.74 0x81034994: copies 8 ignored bytes from r3, then core 0x81020be8 with the current user.
        // Null buffer or size < 0x20: 0x80801000; device other than 1 (ur0) or 2 (ux0): 0x80800001. The path
        // "%s/%s" of "ur0:user" (ux0 for device 2) and the cached digits of /CONFIG/NP2/current_account2
        // ("00" when absent or above 63) goes through 0x81019698: a missing directory is created as
        // ur0:user then the user directory, mode 6, under permission 0x80, results ignored. The copy-out is
        // min(length + 1, 0x20) bytes, or one NUL byte on an error.
        ptr(r[3],8);std::string path;
        if(!r[1]||int32_t(r[2])<0x20)result=0x80801000u;
        else if(r[0]!=1&&r[0]!=2)result=0x80800001u;
        else{
            auto& k=*kernel_objects;
            const std::string device=r[0]==1?"ur0":"ux0";path=device+":user/"+account_digits(k);
            VfsPath target;parse_vfs_path(path,target);
            bool exists=false;
            if(!unmounted_media(*this,c,im.nid,device)){
                exists=exfat_find(*this,c,im.nid,writable_mount(*this,c,im.nid,target,"user directory lookup"),target.components)!=nullptr;
            }
            // Permission 0x80 uses the same ACMgr attribute table as the shell's level 0x40.
            if(!exists){vfs_mkdir(*this,c,im.nid,device+":user",6);vfs_mkdir(*this,c,im.nid,path,6);}
        }
        if(r[1]){
            if(result)write(r[1],0,1);
            else{const auto size=std::min<std::size_t>(path.size()+1,0x20);std::memcpy(ptr(r[1],uint32_t(size),true),path.c_str(),size);}
        }
    }
    else if(im.library==0x8af17416u&&im.nid==0x63fac2a9u&&n=="sceAppMgrGetProcessIdByAppIdForShell"){
        // AppMgr 3.74 0x81032444 -> 0x81010474 checks Shell identity
        // before resolving the full ID or negative selector via 0x81002ff8.
        const auto& k=*kernel_objects;
        if(!registered_shell(k,int(process_id(*this,c))))result=0x8080201fu;
        else if(auto slot=application_slot(*this,c,r[0])){
            const auto pid=k.applications[*slot]->pid;
            if(pid==-1)fault(r[15],im.nid,"AppMgr lookup of an unassigned PID requires the Sysmem syscall marker");
            result=uint32_t(pid);
        }
        else result=0x80802012u;
    }
    else if(im.library==0x8af17416u&&im.nid==0xf29e0732u){
        // _sceAppMgrCaptureFrameBufIFTUByAppId, AppMgr 3.74 0x810357a8 -> 0x81010ae0: system programs name the application
        // whose plane is captured: plane 1 for the Shell and for an entry of class 0 (+0x138), plane 0 for the others.
        // Display 0x81004c00 checks the descriptor and waits for the next vblank before reading the plane.
        if(r[1])ptr(r[1],0x18);
        auto& k=*kernel_objects;
        if(!is_system_program(*this,c,im.nid))result=0x8080201fu;
        else if(const auto slot=application_slot(*this,c,r[0]);!slot)result=0x80802012u;
        else{
            const int owner=k.applications[*slot]->pid;
            const unsigned plane=(k.shell_pid&&owner==*k.shell_pid)||!k.applications[*slot]->application_class;
            const uint32_t base=r[1]?read(r[1]+4,4):0,stride=r[1]?read(r[1]+8,4):0,format=r[1]?read(r[1]+12,4):0,
                           w=r[1]?read(r[1]+16,4):0,h=r[1]?read(r[1]+20,4):0;
            const std::array<uint32_t,8> formats{0,0x8000,0x100000,0x108000,0x60800000,0x60808000,0x60900000,0x60908000};
            if(!r[1])result=0x80290002u;
            else if(read(r[1],4)!=0x18)result=0x80290001u;
            else if(base&0xff)result=0x80290002u;
            else if(std::find(formats.begin(),formats.end(),format)==formats.end())result=0x80290003u;
            else{
                // shortcut: 0x81004f28 also refuses a buffer that is not physically contiguous (0x80290002), which blocks
                // of ordinary user memory do not record here.
                if(format)fault(r[15],format,"framebuffer capture to this pixel format is not implemented");
                if(!base||!w||!h||w>960||h>544||stride<w||stride>2048)fault(r[15],base,"framebuffer capture geometry is not audited");
                if(process_id(*this,c)!=1)fault(r[15],im.nid,"framebuffer capture by a child process is not audited");
                ptr(base,stride*h*4,true);
                poll();auto& thread=threads.at(current);
                k.frame_captures[current]={owner,plane,base,stride,w,h};
                thread.wake=(microseconds/16667+1)*16667;thread.state=Thread::waiting;result=0;
            }
        }
    }
    else if(im.library==0x8af17416u&&im.nid==0xda66ae0eu&&n=="_sceAppMgrGetRunningAppIdListForShell"){
        // AppMgr 3.74 0x81035fa0 copies the descriptor independently of the
        // count. 0x81011a50 tests process startup, not the foreground nibble.
        ptr(r[2],8);const auto bytes=read(r[2],4);
        std::array<uint32_t,20> ids{};
        if(r[0]&&bytes>sizeof(ids))result=0x8002710bu;
        else{
            const auto& k=*kernel_objects;
            if(!registered_shell(k,int(process_id(*this,c))))result=0x8080201cu;
            else if(!r[0])result=0x80802016u;
            else for(const auto& app:k.applications){
                if(!app||app->pid<0||!(app->pid&1)||!app->main_started||app->suspended)continue;
                ids.at(result++)=app->id;
                if(result>=r[1])break;
            }
            if(r[0]&&bytes)std::memcpy(ptr(r[0],bytes,true),ids.data(),bytes);
        }
    }
    else if(im.library==0x8af17416u&&im.nid==0xef34ca42u&&n=="_sceAppMgrAppParamGetString"){
        // 3.74 0x8103344c copies the 16-byte descriptor and copies back
        // through the first NUL, including a single zero byte on error.
        // 0x81025e0a: selector 6 is CONTENT_ID, 8 CATEGORY, 9 TITLE, 10 STITLE
        // and 12 TITLE_ID, each with the least capacity it accepts. 0x810155cc
        // takes TITLE_<language> before TITLE. 0x81025e14 lets every program
        // except games name another process.
        const auto caller=int(process_id(*this,c)),pid=r[0]?int(r[0]):caller;
        ptr(r[3],16);
        const auto capacity=read(r[3],4);
        if((pid!=caller&&!is_system_program(*this,c,im.nid))||(r[1]!=6&&(r[1]<8||r[1]>10)&&r[1]!=12))fault(r[15],im.nid,"unverified AppMgr string target or selector");
        const auto& k=*kernel_objects;const auto process=k.processes.find(pid);
        const auto title=process==k.processes.end()?std::nullopt:process->second.appmgr_title_id;
        std::string value;uint32_t needed=0x30;
        if(title){
            const auto& info=*process->second.application_info;const std::string_view sfo(reinterpret_cast<const char*>(info.sfo.data()),info.sfo.size());
            if(r[1]==12){value=*title;needed=10;}
            else if(r[1]==8){value=info.category;needed=4;}
            else if(r[1]==6)value=sfo_text(sfo,"CONTENT_ID",0x30);
            else{
                const auto language=k.registry.find("/CONFIG/SYSTEM/language");
                if(language==k.registry.end())fault(r[15],im.nid,"AppMgr titles need the console language");
                const std::string key=r[1]==9?"TITLE":"STITLE";needed=r[1]==9?128:52;
                char suffix[8];std::snprintf(suffix,sizeof suffix,"_%02u",std::min(language->second,100u));
                if(language->second<100)value=sfo_text(sfo,key+suffix,needed);
                if(value.empty()&&language->second<100)value=sfo_text(sfo,key,needed);
            }
        }
        if(!r[2])result=0x80800001u;
        else if(!adopted_application(k,pid)||!title||title->size()!=9)
            fault(r[15],im.nid,"AppMgr string requires an adopted application");
        else if(capacity<needed)result=0x80801000u;
        else std::memcpy(ptr(r[2],uint32_t(value.size()+1),true),value.c_str(),value.size()+1);
        if(result&&r[2])write(r[2],0,1);
    }
    else if(n=="_sceAppMgrSaveDataSlotInit"){
        // AppMgr 3.74 0x81033554: r1 holds the size of the 0x3c-byte parameter at r0, {size, slot count, flags, ...,
        // mount name at +0x2c}. The core 0x81026780 works at permission 0x80 on <mount>sce_sys/sdslot.dat.
        const uint32_t size=read(r[1],4);ptr(r[1],8);
        std::array<uint32_t,15> param{};
        if(r[0]&&size<=0x3c)std::memcpy(param.data(),ptr(r[0],size),size);
        if(r[0]&&size>0x3c)result=0x8002710bu;
        else if(!r[0]||param[0]!=0x3c)result=0x80800001u;
        else if(size!=0x3c)fault(r[15],im.nid,"a partially copied save data slot parameter is not audited");
        else if(std::strncmp(reinterpret_cast<const char*>(&param[11]),"savedata0:",16))result=0x80800001u; // 0x8102ac60
        else{
            auto& k=*kernel_objects;const int pid=int(process_id(*this,c));
            if(std::none_of(k.app_mounts.begin(),k.app_mounts.end(),[&](const auto& mount){return mount.pid==pid&&mount.name=="savedata0:";}))
                fault(r[15],im.nid,"savedata0: is not mounted: the console has no memory card (D45)");
            const FileAccessScope access(k,0x80);
            auto resolve=[&](const char* path){k.file_access.drive_depth=0;return resolve_user_path(*this,c,im.nid,path);};
            auto find=[&](const std::string& path){VfsPath target;parse_vfs_path(path,target);return k.ux0->find(target.components);};
            const auto directory=resolve("savedata0:sce_sys"),file=resolve("savedata0:sce_sys/sdslot.dat");
            const uint32_t count=param[1];
            if(!find(directory))result=vfs_mkdir(*this,c,im.nid,directory,6);
            const auto* existing=find(file);
            if(!result&&existing&&!(param[2]&1)){
                std::array<uint32_t,3> header{};
                if(existing->directory)result=0x80801087u;
                else if(existing->size<0x400)result=0x80801088u;
                else{k.ux0->read(*existing,0,header.data(),sizeof header);result=header[2]==count?0u:0x80801085u;}
            }else if(!result){
                if(existing)result=vfs_remove(*this,c,im.nid,file);
                if(!result){
                    // A 0x400-byte header, then one zeroed 0x1000-byte block for every four slots.
                    if(count>0x100)fault(r[15],count,"more than 256 save data slots are not audited");
                    std::vector<uint8_t> bytes(0x400+size_t(count/4)*0x1000);
                    std::memcpy(bytes.data(),"SDSL",4);std::memcpy(bytes.data()+8,&count,4);
                    const auto error=write_service_file(*this,c,im.nid,file,0x186,bytes.data(),bytes.size());
                    result=!error||error==0x80010013u?error:error==WritableMount::enospc?0x80801089u:0x80801087u;
                }
            }
        }
    }
    else if(n=="_sceAppMgrSaveDataSlotCreate"||n=="_sceAppMgrSaveDataSlotDelete"||n=="_sceAppMgrSaveDataSlotSetParam"||
            n=="_sceAppMgrSaveDataSlotGetParam"||n=="_sceAppMgrSaveDataSlotSetStatus"||n=="_sceAppMgrSaveDataSlotGetStatus"){
        // AppMgr 3.74 0x810335b0..0x81033760: r1 holds the size of the parameter at r0, {size, slot, ..., mount name}.
        const std::string operation=n.substr(std::strlen("_sceAppMgrSaveDataSlot"));
        const bool get=operation.starts_with("Get"),whole=operation=="Create"||operation.ends_with("Param");
        const uint32_t expected=whole?0x418:operation=="Delete"?0x18:0x1c,name=whole?0x408:expected-0x10;
        const uint32_t size=read(r[1],4);ptr(r[1],8);
        std::array<uint8_t,0x418> param{};
        if(r[0]&&size<=expected)std::memcpy(param.data(),ptr(r[0],size,get),size);
        const auto word=[&](uint32_t at){uint32_t value;std::memcpy(&value,param.data()+at,4);return value;};
        const std::string mount(reinterpret_cast<const char*>(param.data()+name),strnlen(reinterpret_cast<const char*>(param.data()+name),16));
        if(r[0]&&size>expected)result=0x8002710bu;
        else if(!r[0]||word(0)!=expected)result=0x80800001u;
        else if(size!=expected&&!get)fault(r[15],im.nid,"a partially copied save data slot parameter is not audited");
        else if(get&&mount=="savedata1:")fault(r[15],im.nid,"save data slots of another title are not audited");
        else if(mount!="savedata0:")result=0x80800001u; // 0x8102ac60
        else{
            savedata_mounted(*this,c,im.nid);
            result=savedata_slot(*this,c,im.nid,operation,word(4),param.data()+8);
        }
        if(get&&r[0]&&size<=expected&&size)std::memcpy(ptr(r[0],size,true),param.data(),size); // copied back whatever the result
    }
    else if(im.library==0x8af17416u&&(im.nid==0xd366aa44u||im.nid==0xfaf3daaau)){
        // sceAppMgrSaveSafeMemory 0x8102ea48 and sceAppMgrLoadSafeMemory 0x8102eb64 (buffer, size, 64-bit offset) return the size.
        auto& process=kernel_objects->processes.at(int(process_id(*this,c)));
        const uint64_t limit=process.safe_memory.size(),offset=uint64_t(r[3])<<32|r[2];const uint32_t size=r[1];
        const bool save=im.nid==0xd366aa44u;
        if(!limit)fault(r[15],im.nid,"only a system application started by the Shell has a safe memory");
        else if(!r[0])result=0x80801001u;
        else if(offset>limit||size>limit||offset+size>limit)result=0x80801000u;
        else{
            if(size){
                auto* const at=process.safe_memory.data()+offset;
                if(save)std::memcpy(at,ptr(r[0],size),size);
                else std::memcpy(ptr(r[0],size,true),at,size);
            }
            if(save)process.safe_memory_changed=true;
            result=size;
        }
    }
    else if(n=="_sceAppMgrSaveDataDataSave"){
        // AppMgr 3.74 0x810337f0 -> 0x81028b30: r1 holds the size of the parameter at r0, which is copied back whatever the result.
        const uint32_t size=read(r[1],4);ptr(r[1],8);
        std::array<uint8_t,0x4c> param{};
        if(r[0]&&size<=param.size())std::memcpy(param.data(),ptr(r[0],size,true),size);
        uint32_t declared;std::memcpy(&declared,param.data(),4);
        if(r[0]&&size>param.size())result=0x8002710bu;
        else if(!r[0]||declared!=param.size()||std::strncmp(reinterpret_cast<const char*>(param.data()+0x34),"savedata0:",16))result=0x80800001u;
        else{
            savedata_mounted(*this,c,im.nid);
            result=savedata_save(*this,c,im.nid,param);
        }
        if(r[0]&&size&&size<=param.size())std::memcpy(ptr(r[0],size,true),param.data(),size);
    }
    else if(n=="_sceAppMgrGetBootParam"){
        // AppMgr 3.74 0x81033160 copies at most 0x2c bytes both ways; 0x81002870 only clears words 1 and 2.
        ptr(r[2],8);const uint32_t size=read(r[2],4);
        if(!r[1])result=0x80801001u;
        else if(size>0x2c)result=0x8002710bu;
        else{
            if(size)ptr(r[1],size,true);
            for(uint32_t offset=4;offset<12&&offset<size;offset++)write(r[1]+offset,0,1);
        }
    }
    else if(im.library==0x8af17416u&&im.nid==0xdc7f8de5u&&n=="_sceAppMgrAppParamGetInt"){
        // AppMgr 3.74 0x810333f8 -> 0x81025c48. Only Shell may read
        // ATTRIBUTE and ATTRIBUTE2. Selectors 15 and 17 at 0x81025d3e
        // and 0x81025d5a load the corresponding words at app+0x824/828.
        // The syscall copies a zero-initialized word even on lookup errors.
        auto& k=*kernel_objects;
        const int caller=int(process_id(*this,c)),pid=r[0]?int(r[0]):caller;
        uint32_t value=0;
        const bool terms=r[1]==1||r[1]==2;
        if(!terms&&(r[1]<15||r[1]>17))fault(r[15],im.nid,"unverified AppMgr integer parameter");
        if((terms||r[1]==16)&&caller!=pid&&!registered_shell(k,caller))fault(r[15],im.nid,"unverified foreign application parameter query");
        if(!terms&&r[1]!=16&&!registered_shell(k,caller))result=0x80800009u;
        else if(!r[2])result=0x80800001u;
        else if(auto app=std::find_if(k.applications.begin(),k.applications.end(),
                                     [pid](const auto& item){return item&&item->pid==pid;});app==k.applications.end())
            result=0x80802012u;
        else{
            const auto& process=k.processes.at(pid);
            // The Shell's own entry has no PARAM.SFO: its declaration (0x8100320c) leaves the attribute words at zero.
            const bool shell_buttons=r[1]==16&&registered_shell(k,pid);
            if(!shell_buttons&&(!adopted_application(k,pid)||!process.application_info))
                fault(r[15],im.nid,"AppMgr integer parameter requires an adopted application");
            const auto info=shell_buttons?std::decay_t<decltype(*process.application_info)>{}:*process.application_info;
            if(terms){
                // 0x81025cd0 and 0x81025d00: the license words at entry +0x868 and +0x86c, zero for an application without one.
                // The debug setting replaces the SKU and, outside "gdb" titles, bit 0 of the flags.
                const auto setting=k.registry.find("/CONFIG/NP/debug_upgradable");
                const uint32_t debug=setting==k.registry.end()||int32_t(setting->second)<0?0:setting->second;
                if(!process.appmgr_title_id)fault(r[15],im.nid,"license terms of an application without a title ID are not audited");
                const auto [flags,sku]=k.ux0&&license_file(*k.ux0,*process.appmgr_title_id)?license_terms(*this,c,im.nid,*process.appmgr_title_id):std::pair<uint32_t,uint32_t>{};
                if(r[1]==2)value=debug?debug:sku;
                else value=info.category=="gdb"||debug>1?flags&~1u:debug?flags|1u:flags;
            }
            else if(r[1]!=16)value=r[1]==15?info.attribute:info.attribute2;
            else{
                // 3.74 0x8101570e -> 0x81025d48: ATTRIBUTE_MINOR bits
                // 0..1 override the cached 0x229142 button preference.
                const auto mode=info.attribute_minor&3u;
                if(mode)value=mode>=2;
                else{
                    const auto binding=k.registry_parameters.find(0x229142);
                    if(binding==k.registry_parameters.end()||!k.registry.contains(binding->second))
                        fault(r[15],im.nid,"AppMgr requires the firmware button assignment");
                    value=k.registry.at(binding->second)!=0; // 0x8102557e
                }
            }
        }
        if(r[2])write(r[2],value,4);
    }
    else if(n=="_sceAppMgrGetStatusByName"){
        // 3.74 0x810353c8 -> 0x8101065c. Only a null name selects the caller by PID.
        ptr(r[2],8);std::string name;
        if(!copy_application_name(*this,r[0],name))result=0x8002710bu;
        else{
            std::array<uint8_t,128> status{};
            if(r[0]&&!is_system_program(*this,c,im.nid))result=0x8080201cu;
            else if(!r[1])result=0x80802016u;
            else if(auto slot=r[0]?named_application_slot(*kernel_objects,name):application_slot(*this,c,0xfffffffeu))
                application_status(*this,c,im.nid,*slot,status);
            else result=0x80802012u;
            if(r[1])std::memcpy(ptr(r[1],128,true),status.data(),128);
        }
    }
    else if(im.library==0x8af17416u&&im.nid==0x332c9d98u){
        // sceAppMgrGetAppIdByAppId, 3.74 0x81010314: a miss is -1, not an AppMgr error.
        const auto& k=*kernel_objects;
        if(!registered_shell(k,int(process_id(*this,c))))result=0x8080201fu;
        else if(auto slot=application_slot(*this,c,r[0]))result=k.applications[*slot]->id;
        else result=~0u;
    }
    else if(im.library==0x8af17416u&&im.nid==0x258c3e3cu){
        // _sceAppMgrGetAppParam, AppMgr 3.74 0x810351e4 -> 0x81012324: takes the oldest string queued for the caller's
        // own entry. The Shell's entry has no audited queue.
        ptr(r[1],8);const int pid=int(process_id(*this,c));auto& k=*kernel_objects;
        const auto app=std::find_if(k.applications.begin(),k.applications.end(),[&](const auto& a){return a&&a->pid==pid;});
        if(r[0])std::memset(ptr(r[0],0x400,true),0,0x400);
        if(!r[0])result=0x80802016u;
        else if(app==k.applications.end())result=0x80802012u;
        else if(((*app)->type&0xff0)==0x300)fault(r[15],im.nid,"AppMgr parameter of a process that is not a launched application is not audited");
        else if((*app)->parameters.empty())result=0x80802015u;
        else{
            const auto text=std::move((*app)->parameters.front());(*app)->parameters.pop_front();
            std::memcpy(ptr(r[0],0x400,true),text.data(),text.size());
        }
    }
    else if(im.library==0x8af17416u&&im.nid==0x210c0046u){
        // __sceAppMgrGetAppState(state, size, SDK version), AppMgr 3.74 0x81032f00 -> 0x81011508: pending system events,
        // queued launch strings and whether a system screen covers the caller. Empty strings leave the queue here
        // (0x81012268). Events 0x10000004..6 (+0xae8..+0xaf0) are never raised; 0x20000001 counts for non-game programs.
        std::array<uint32_t,32> state{};auto& k=*kernel_objects;
        if(r[2]>0x03740011u||r[1]!=128)result=0x8080201au;
        else if(!r[0])result=0x80802016u;
        else if(auto slot=application_slot(*this,c,0xfffffffeu)){
            auto& app=*k.applications[*slot];
            // 0x81011602 adds the suspend and resume events for launches with +0x13c bit 1, which Path4 leaves clear.
            if(app.pending_events[3])fault(r[15],im.nid,"the event 0x20000001 in an application state is not audited");
            std::erase_if(app.parameters,[](const auto& text){return text.empty();});
            state[0]=app.pending_events[2]!=0;state[1]=uint32_t(app.parameters.size());state[2]=k.impose_input||k.power_save_mode;
        }else result=0x80802012u;
        if(r[0])std::memcpy(ptr(r[0],128,true),state.data(),128);
    }
    else if(n=="_sceAppMgrGetStatusByAppId"||n=="_sceAppMgrGetStatusById"){
        // AppMgr 3.74 0x81036088 -> 0x81010518 finds the application by process ID (0x81002de8) and is otherwise the same.
        // AppMgr 3.74 0x81035460 -> 0x810105c0: system programs only (0x8080201f), a null buffer
        // 0x80802016; slot ((id & 0xfff) - 2) >> 1 within 0..0x13 must hold that id (0x81002ff8),
        // otherwise 0x80802012; then 0x81002a6c. The wrapper zeroes 0x80 bytes and copies them out
        // whenever the buffer is not null.
        std::array<uint8_t,128> status{};
        if(!is_system_program(*this,c,im.nid))result=0x8080201fu;
        else if(!r[1])result=0x80802016u;
        else if(auto slot=n=="_sceAppMgrGetStatusByAppId"||int32_t(r[0])<0?application_slot(*this,c,r[0]):process_application_slot(*kernel_objects,int(r[0])))application_status(*this,c,im.nid,*slot,status);
        else result=0x80802012u;
        if(r[1])std::memcpy(ptr(r[1],128,true),status.data(),128);
    }
    else return false;
    return true;
}

// Service group 8/9: budget, TLS, Clib, TTYs and IoFileMgr open/read/write/stat/devctl/remove/rename.
bool Machine::services_libkernel_io(Cpu& c,ServiceCall& call){
    PSVN_SERVICE_LOCALS
    if(im.library==0x2dd91812u&&im.nid==0x143bc4d6u&&n=="sceKernelIsCDialogAvailable"){
        // ProcessMgr 3.74 0x81008430 tests budget+0x1c. The built-in
        // full-game budget gets partition 0x10064 (9 MiB) from
        // 0x81008164 -> 0x81007d5e -> 0x81007dd2. Creation failure
        // aborts budget initialization. AppMgr gives a system application one
        // only for launch option +0x64 (0x8100cf66, 0x81002148), which Path4 refuses.
        if(const int pid=int(process_id(*this,c));process_budget==ProcessBudget::unspecified||
           (process_budget==ProcessBudget::other&&pid==1&&!registered_shell(*kernel_objects,pid)))
            fault(r[15],im.nid,"unknown process common dialog partition");
        result=process_budget==ProcessBudget::full_game;
    }
    else if(im.library==0x2dd91812u&&im.nid==0xec8ddaadu&&n=="sceKernelCDialogSetLeaseLimit"){
        // 0x81006fb0 compares the unsigned request against 0x800 and
        // the current loan at +0x468 before storing the limit at +0x464.
        auto& process=kernel_objects->processes.at(int(process_id(*this,c)));
        if(r[0]>0x800||r[0]<process.dialog_leased)result=0x80024b0bu;
        else process.dialog_lease_limit=r[0];
    }
    else if(im.library==0x2dd91812u&&im.nid==0xdb4cc1d0u&&n=="sceKernelCDialogSessionClose"){
        // 0x81006f34 has SceSysmem return the free pages of the process's kernel heap (0x810139f8 -> 0x81018720).
        // The runtime keeps no such heap, and the call reports only an absent one, which a live process never has.
        result=0;
    }
    else if(im.library==0x2dd91812u&&im.nid==0x03a48771u&&n=="sceKernelGetProcessTitleId"){
        // ProcessMgr 3.74 0x81006bb4 copies the title ID of the calling process with strncpy, which returns its length.
        const auto& title=kernel_objects->processes.at(int(process_id(*this,c))).sysroot_title_id;
        if(!r[0]||r[1]>32)result=0x80020005u;
        else if(!title)fault(r[15],im.nid,"title ID of this process is not retained");
        else{
            result=std::min(r[1],uint32_t(title->size()));
            if(r[1]){auto* out=ptr(r[0],r[1],true);std::memset(out,0,r[1]);std::memcpy(out,title->data(),result);}
        }
    }
    else if(n=="sceAppMgrIsPsNowClient"){
        // AppMgr 3.74 0x81014ce4 -> ACMgr 0x810009b0: the two program authorities of the streaming client.
        result=(kernel_objects->processes.at(int(process_id(*this,c))).auth_id.value_or(0)|1)==0x001022001cd2000dull;
    }
    else if(n=="sceKernelIsGameBudget"){
        if(process_budget==ProcessBudget::unspecified)fault(r[15],im.nid,"current process budget descriptor is unspecified");
        // Processmgr 3.74 compares the calling process descriptor to its built-in full-game descriptor.
        result=process_budget==ProcessBudget::full_game;
    }
    else if(n=="sceKernelGetTLSAddr"){if(r[0]>=256)fault(r[15],im.nid,"TLS slot out of range");result=c.tls+r[0]*4;}
    else if(n=="sceKernelGetThreadTLSAddr"){auto t=threads.find(r[0]?int(r[0]):current);if(t==threads.end()||r[1]>=256)fault(r[15],im.nid,"TLS thread/key unsupported");result=t->second.cpu.tls+r[1]*4;}
    else if(n=="sceClibMemset"){std::memset(ptr(r[0],r[2],true),r[1]&255,r[2]);result=r[0];}
    else if(n=="sceClibMemcpy"||n=="sceClibMemmove"){auto to=ptr(r[0],r[2],true),from=ptr(r[1],r[2]);std::memmove(to,from,r[2]);result=r[0];}
    else if(n=="sceKernelGetExtraTty"){
        int descriptor=kernel_objects->processes.at(int(process_id(*this,c))).extra_tty;
        // Processmgr 3.74 leaves this slot at -1 unless the extra debug TTY is opened.
        if(descriptor!=-1){
            if(!static_cast<Host*>(host)->tty[kernel_objects->memory_process].files.contains(descriptor))fault(r[15],im.nid,"extra TTY descriptor has no registered stream");
        }
        result=uint32_t(descriptor);
    }
    else if(n=="sceKernelGetStdin"||n=="sceKernelGetStdout"||n=="sceKernelGetStderr"){
        unsigned index=n=="sceKernelGetStdin"?0:n=="sceKernelGetStdout"?1:2;
        auto& tty=static_cast<Host*>(host)->tty[kernel_objects->memory_process];auto& uid=tty.standard_files[index];
        if(!uid){uid=next_id++;tty.files.emplace(uid,index==0?stdin:index==1?stdout:stderr);}
        result=uint32_t(uid);
    }
    else if(n=="_sceIoIoctl"&&(r[1]==0x1801||r[1]==0x1802)){
        // IoFileMgr 3.74 0x81016cfc admits bit 0x800 commands from system programs only (0x80010030), and vfsIoctl 0x810083b8 sets
        // (0x1801) or clears (0x1802) bit 0 of the file or directory object's +0x2c. That bit decides whether the object
        // turns invalid (state 0x800) while the system suspends file access (0x8100732a, 0x8100b8f4), which never happens here.
        auto owned=[&](const auto& handles){const auto found=handles.find(int(r[0]));return found!=handles.end()&&found->second.owner==process_id(*this,c);};
        const auto request=ptr(r[3],12);uint32_t arglen,output;std::memcpy(&arglen,request,4);std::memcpy(&output,request+4,4);
        if(!is_system_program(*this,c,im.nid))result=0x80010030u;
        else if(r[2]||output)fault(r[15],r[1],"descriptor flag ioctl with a buffer is not audited");
        else result=owned(kernel_objects->writable_handles)||owned(kernel_objects->directory_handles)||owned(kernel_objects->asset_handles)?0:0x80010009u;
    }
    else if(n=="_sceIoDevctl"){
        // IoFileMgr 3.74 0x810021d9: 0x18-byte {arglen,buf,buflen} block, device name up to 0x400 bytes, arg copied when <= 0x400.
        ptr(r[3],0x18);const uint32_t arglen=read(r[3],4),buf=read(r[3]+4,4),cmd=r[1];
        std::string device;bool long_name=r[0]!=0;
        if(r[0])for(unsigned i=0;i<0x400;i++){auto c=read(r[0]+i,1);if(!c){long_name=false;break;}device+=char(c);}
        if(!r[0])fault(r[15],cmd,"devctl without a device name is not audited");
        // Sysmem 0x81006c2d is nonzero only for thread state 0x30, which no guest thread here carries.
        if(long_name)result=0x8002710bu;
        else if(cmd&0xe00)fault(r[15],cmd,"access-checked devctl commands are not audited");
        else if(const auto absent=device.ends_with(':')&&device!="sdstor0:"?unmounted_media(*this,c,im.nid,device.substr(0,device.size()-1)):std::nullopt){
            // The worker 0x81007770 looks the device up among the mounts first and copies nothing out on an error.
            if(r[2])ptr(r[2],arglen);
            result=*absent;
        }
        else if((device=="ur0:"||device=="vd0:"||device=="ud0:"||device=="ux0:")&&cmd==0x3001){
            // D35 free-space query: user core 0x81016b10 prefills the kernel output with 0xff and copies all of it back
            // only on success; exFAT devctl 0x8100978d checks ACMgr "ur0:" (flags 0x106: access level 0x40/0x80 or self
            // capability bit 1), then outlen 0x18 or 0x28 (EINVAL otherwise, input unchecked). Filler 0x81008a90: +0 heap
            // bytes, +8 free clusters (no reserve: devctl 0x3004 is never issued here) times the cluster size, +0x10 the
            // cluster size; +0x14 keeps the prefill. ur0 (device 0x600) gets no ux0 32 MiB deduction;
            // the mount of ux0 (0x800) does, down to zero (0x81009a66).
            // D37: the FAT branch of the filler reports the same three fields (free clusters from the FAT scan 0x81014870);
            // ACMgr "vd0:" and "ud0:" have the same device flags 0x106, and neither gets a deduction.
            const auto& mount=writable_mount(*this,c,im.nid,VfsPath{device.substr(0,3),{}},"devctl 0x3001");
            const uint32_t outlen=read(r[3]+8,4);
            const auto level=syscall_access_level(*this,c,im.nid);
            if(!buf)fault(r[15],cmd,"writable-partition devctl without an output buffer is not audited");
            else if(level!=0x40&&level!=0x80)fault(r[15],level,"ACMgr writable-partition devctl self-capability check is not modelled");
            else if(outlen!=0x18&&outlen!=0x28)result=0x80010016u;
            else if(outlen==0x28)fault(r[15],cmd,"devctl 0x3001 long form reports the volume serial number, which the volume does not hold");
            else{
                std::array<uint8_t,0x18> out;out.fill(0xff);
                const uint64_t cluster=mount.volume.cluster_bytes(),total=cluster*mount.volume.cluster_count;
                uint64_t free=cluster*mount.free_clusters();
                if(device=="ux0:")free-=std::min<uint64_t>(free,0x2000000);
                const auto size=uint32_t(cluster);
                std::memcpy(out.data(),&total,8);std::memcpy(out.data()+8,&free,8);std::memcpy(out.data()+0x10,&size,4);
                std::memcpy(ptr(buf,0x18,true),out.data(),0x18);
                result=0;
            }
        }
        else if(device!="sdstor0:")fault(r[15],cmd,("devctl device is not audited: "+device).c_str());
        else if(!r[2]||arglen>0x400||buf)fault(r[15],cmd,"SdStor devctl argument shape is not audited");
        // SdStor 3.74 vfs_devctl 0x810035d1.
        else if(cmd!=6&&arglen>0x14)result=0x80010013u;
        else if(cmd-1>7)result=0x80010030u;
        else if(cmd!=3)fault(r[15],cmd,"SdStor devctl command is not audited");
        else{
            auto bytes=ptr(r[2],arglen);std::string name(reinterpret_cast<const char*>(bytes),std::find(bytes,bytes+arglen,0)-bytes);
            if(name!="xmc-lp-act-entire")fault(r[15],cmd,("SdStor devctl name is not audited: "+name).c_str());
            // ACMgr 0xBE5667C5 class 8 (0x810018c0) picks a mask nibble by auth-ID class; every nibble of mask ff 0f holds required bit 4.
            // Other IDs are refused unless the thread access level is 0x80, which is not modelled, so they stop.
            auto auth=kernel_objects->processes.at(int(process_id(*this,c))).auth_id;
            const uint64_t id=auth.value_or(0);
            const bool granted=auth&&((id>>51)==(0x2808000000000000ull>>51)||(id&~0xfull)==0x2800800000000000ull||id==0x2800000000000015ull||id==0x2800000000007001ull
                ||(id>>48)==0x2801||id==0x2800800000000018ull||id==0x2800800000000022ull
                ||((id>>16)==(0x2800000000000000ull>>16)&&id!=0x2800000000008003ull&&id!=0x2800000000008005ull&&id!=0x2800000000000025ull));
            if(!granted)fault(r[15],uint32_t(id),"SdStor ACMgr check refuses this program unless its access level is 0x80");
            // Command 3 on xmc marks the memory card (2) and usd (4) slots; Sysroot 0xF804F761 is 0 on 3.74, so never the game card.
            kernel_objects->sdstor_active|=(1u<<2)|(1u<<4);
        }
    }
    // IoFileMgr 3.74, 0x81011ee8 (open): before VFS lookup, a path without
    // a device separator must start with '/'. This includes the empty string.
    else if((n=="sceIoOpen"||n=="_sceIoOpen")&&[&]{
        const auto path=user_path(0);
        return path.size()<0x400&&!path.starts_with('/')&&path.find(':')==std::string::npos;
    }()){
        result=0x80010016u;
    }
    else if((n=="sceIoOpen"||n=="_sceIoOpen")&&
            ((kernel_objects->ux0&&user_path(0)=="sdstor0:xmc-lp-ign-entire")||(kernel_objects->internal_memory_card&&user_path(0)=="sdstor0:int-lp-ign-userext"))){
        // D53: SceShell opens the internal memory card partition and then the inserted card only to learn that they exist
        // (0x811c8e60, 0x811c8ea2), and closes both.
        if(r[1]!=1||!is_system_program(*this,c,im.nid))fault(r[15],im.nid,("raw partition access is not implemented: "+user_path(0)).c_str());
        if(n=="_sceIoOpen")ptr(r[3],8);
        const int fd=next_id++;kernel_objects->raw_partitions.emplace(fd,process_id(*this,c));result=uint32_t(fd);
    }
    else if((n=="sceIoRead"||n=="_sceIoPread"||n=="_sceIoLseek"||n=="sceIoLseek32"||n=="sceIoClose"||n=="sceIoWrite"||n=="_sceIoPwrite"||n=="_sceIoGetstatByFd"||n=="_sceIoIoctl")
            &&kernel_objects->raw_partitions.contains(int(r[0]))){
        if(n!="sceIoClose")fault(r[15],im.nid,"raw partition contents are not available");
        if(kernel_objects->raw_partitions.at(int(r[0]))!=process_id(*this,c))result=0x80010009u;
        else{kernel_objects->raw_partitions.erase(int(r[0]));result=0;}
    }
    else if((n=="sceIoOpen"||n=="_sceIoOpen")&&kernel_objects->internal_memory_card&&user_path(0).starts_with("imc0:")){
        // D53: the internal memory card is formatted and empty, so a mounted imc0: has no file to read.
        VfsPath target;const auto error=parse_vfs_path(user_path(0),target);
        if(n=="_sceIoOpen")ptr(r[3],8);
        if(!kernel_objects->internal_card_mounted)result=0x80010013u;
        else if(error||target.components.empty()||(r[1]&~io_close_on_suspend)!=1)
            fault(r[15],im.nid,("only reading files of the empty internal memory card is implemented: "+user_path(0)).c_str());
        else result=0x80010002u;
    }
    else if((n=="sceIoOpen"||n=="_sceIoOpen")&&user_path(0)=="sdstor0:xmc-lp-ign-entire"){
        // D13: SdStor 3.74 resolves xmc to the handheld memory card slot (0x81001566).
        // Without a medium the lookup has no partition (0x810014a6 -> 0x81003354 -> 0x8100342c).
        result=empty_slot_error(*this,c,im.nid,"mcd");
    }
    else if((n=="sceIoOpen"||n=="_sceIoOpen")&&user_path(0).rfind("sdstor0:",0)==0){
        // D14: the SdStor 3.74 lookup vop (0x810032e1) returns 0x80010013 when the eMMC partition table has no such partition;
        // IoFileMgr open (0x81001b29, 0x81016274, 0x81002cc0) passes it through. The generic VFS walk 0x81008b35 is not audited.
        const auto path=user_path(0);const std::string prefix="sdstor0:int-lp-ign-";
        if(path.rfind(prefix,0))fault(r[15],im.nid,("SdStor device name is not audited: "+path).c_str());
        result=absent_partition_error(*this,c,im.nid,path.substr(prefix.size()));
    }
    else if((n=="_sceIoGetstat"||n=="_sceIoOpen"||n=="sceIoOpen")&&
            (user_path(0).starts_with("sa0:")||user_path(0).starts_with("vs0:")||
             (!kernel_objects->pd0_data.empty()&&user_path(0).starts_with("pd0:")))){
        auto& k=*kernel_objects;
        const auto path=user_path(0);
        const bool vs0=path.starts_with("vs0:"),pd0=path.starts_with("pd0:");
        auto& files=pd0?k.pd0_data:vs0?k.vs0:k.sa0;
        if(files.empty())fault(r[15],im.nid,vs0?"vs0 installation missing (D30)":"sa0 installation missing (D19)");
        auto key=asset_key(path.substr(4));
        const bool absent=pd0&&n=="_sceIoGetstat"&&!key.starts_with("data/")&&pd0_getstat(*this,c,im.nid,path);
        if(pd0&&!absent){
            if(!key.starts_with("data/"))fault(r[15],im.nid,"pd0 only exposes installed data assets");
            key.erase(0,5);
        }
        auto file=absent?files.end():files.find(key);
        const auto directory=absent?k.asset_directories.end():k.asset_directories.find((pd0?"pd0:data/":vs0?"vs0:":"sa0:")+key);
        const bool folder=directory!=k.asset_directories.end();
        if(folder&&n!="_sceIoGetstat")fault(r[15],im.nid,("opening a system asset directory as a file is not audited: "+path).c_str());
        if(n!="_sceIoGetstat"&&file!=files.end()&&file->second.executable&&file->second.bytes.empty())fault(r[15],im.nid,("opening a system asset executable image is not supported: "+path).c_str());
        if(n=="_sceIoGetstat"){
            if(r[1]){
                auto out=ptr(r[1],0x58,true);
                if(folder)std::memcpy(out,directory->second.data(),0x58);
                else if(file==files.end())std::memset(out,0,0x58);
                else std::memcpy(out,file->second.stat.data(),0x58);
            }
            if(!folder&&file==files.end())result=0x80010002u;
        }else{
            if(n=="_sceIoOpen")ptr(r[3],8);
            if(r[1]&0x702)result=0x8001001eu;
            else if(r[1]!=1&&r[1]!=(io_close_on_suspend|1u))fault(r[15],r[1],"unsupported system asset open flags");
            else if(file==files.end())result=0x80010002u;
            else{
                auto owner=process_id(*this,c);
                result=next_id++;
                auto& bytes=pd0?k.pd0_bytes_read:vs0?k.vs0_bytes_read:k.sa0_bytes_read;
                k.asset_handles.emplace(int(result),KernelObjects::ReadHandle{&file->second,owner,&bytes});
            }
        }
    }
    else if((n=="_sceIoGetstat"||n=="_sceIoOpen"||n=="sceIoOpen")&&!kernel_objects->app0.empty()&&user_path(0).starts_with("app0:")){
        auto& k=*kernel_objects;
        const auto path=user_path(0);VfsPath target;
        if(parse_vfs_path(path,target)||target.components.empty())fault(r[15],im.nid,("application path is not audited: "+path).c_str());
        std::string key;
        for(const auto& component:target.components)key+=(key.empty()?"":"/")+component;
        // As in an installed package, names are found without regard to case.
        const auto folded=[](auto& items,const std::string& name){
            const auto exact=items.find(name);
            return exact!=items.end()?exact:std::find_if(items.begin(),items.end(),[wanted=fold_ascii(name)](const auto& item){return fold_ascii(item.first)==wanted;});
        };
        const auto file=folded(k.app0,key);const auto folder=folded(k.asset_directories,"app0:"+key);
        const bool missing=file==k.app0.end()&&folder==k.asset_directories.end();
        if(n=="_sceIoGetstat"){
            if(missing)result=0x80010002u;
            if(r[1]){
                auto out=ptr(r[1],0x58,true);
                if(missing)std::memset(out,0,0x58);
                else std::memcpy(out,(file!=k.app0.end()?file->second.stat:folder->second).data(),0x58);
            }
        }else{
            if(n=="_sceIoOpen")ptr(r[3],8);
            if(r[1]!=1&&r[1]!=(io_close_on_suspend|1u))fault(r[15],r[1],"unsupported application file open flags");
            if(folder!=k.asset_directories.end())fault(r[15],im.nid,("opening an application directory as a file is not audited: "+path).c_str());
            if(missing)result=0x80010002u;
            else if(file->second.executable)fault(r[15],im.nid,("opening an application executable image is not supported: "+path).c_str());
            else{
                result=next_id++;
                k.asset_handles.emplace(int(result),KernelObjects::ReadHandle{&file->second,process_id(*this,c),&k.app0_bytes_read});
            }
        }
    }
    else if(n=="_sceIoMkdir"){
        // IoFileMgr 3.74 0x81001da1 copies at most 0x400 bytes; an unterminated path is 0x8002710b.
        if(!r[0])fault(r[15],im.nid,"null mkdir path is not audited");
        std::string path=io_path[0];bool terminated=io_terminated[0];
        // No FIOS overlay is ever added in this runtime, so ksceFiosKernelOverlayResolveSync keeps the path.
        result=terminated?vfs_mkdir(*this,c,im.nid,path,r[1]):0x8002710bu;
    }
    else if((n=="sceIoOpen"||n=="_sceIoOpen")&&r[0]&&[&]{VfsPath target;return !parse_vfs_path(user_path(0),target)&&(writable_device(target.device)||target.device=="ux0"||target.device=="gro0"||target.device=="grw0"||target.device=="pd0"||released_mount_device(*this,target.device));}()){
        // IoFileMgr 3.74 _sceIoOpen 0x81001b29: the path copy is limited to 0x400 bytes; r3 is never read.
        std::string path=io_path[0];bool terminated=io_terminated[0];
        result=terminated?vfs_open(*this,c,im.nid,path,r[1],r[2]):0x8002710bu;
    }
    else if(n=="sceIoReadAsync"){
        // IoFileMgr 3.74 0x81017204 -> 0x81014550 queues the read and returns an event object of attribute 0x100. The worker
        // (0x8101a8b8) fills the 24-byte record {s64 result, the caller's word +8, 0 at +20} and sets bit 1 with the
        // record's address, or the result without a record, as payload. The read runs here, so the event is already set.
        const uint32_t record=r[3];const auto pid=process_id(*this,c);
        const auto writable=kernel_objects->writable_handles.find(int(r[0]));const auto asset=kernel_objects->asset_handles.find(int(r[0]));
        if(writable!=kernel_objects->writable_handles.end()?writable->second.owner!=pid:asset==kernel_objects->asset_handles.end()||asset->second.owner!=pid)result=0x80010009u;
        else{
            if(record)ptr(record,24,true);
            Import read_import{im.address,im.library,0xfdb32293u,"sceIoRead"};
            ServiceCall nested{read_import};
            if(!services_libkernel_io(c,nested))fault(r[15],im.nid,"asynchronous read of this descriptor is not implemented");
            const auto value=int64_t(int32_t(nested.result));
            if(record){std::memcpy(ptr(record,8,true),&value,8);write(record+20,0,4);}
            result=next_id++;
            kernel_objects->simple_events.emplace(int(result),KernelObjects::SimpleEvent{"SceIoAsyncEvent",0x100,pid,1,record?record:uint64_t(value),true});
        }
    }
    else if(n=="sceIoComplete"){
        // 0x81017b5c -> 0x81015510: a request whose event bits are still set is busy; otherwise it is released.
        const auto request=kernel_objects->simple_events.find(int(r[0]));
        if(request==kernel_objects->simple_events.end()||!request->second.io||request->second.creator!=process_id(*this,c))fault(r[15],r[0],"sceIoComplete on something other than a request of this process is not audited");
        if(request->second.events)result=0x80010010u;
        else kernel_objects->simple_events.erase(request);
    }
    else if(const auto foreign=kernel_objects->writable_handles.find(int(r[0]));foreign!=kernel_objects->writable_handles.end()&&
            foreign->second.owner!=process_id(*this,c)&&(n=="sceIoRead"||n=="sceIoWrite"||n=="_sceIoPread"||n=="_sceIoPwrite"||n=="_sceIoLseek"||n=="sceIoLseek32"||
            n=="sceIoClose"||n=="sceIoSyncByFd"||n=="_sceIoGetstatByFd"||n=="_sceIoChstatByFd"||n=="_sceIoIoctl"||n=="sceIoFlockForSystem")){
        // Descriptors belong to the process that opened them, as for the system assets below.
        if(n!="sceIoRead"&&n!="sceIoWrite"&&n!="_sceIoPread"&&n!="_sceIoPwrite"&&n!="_sceIoLseek"&&n!="sceIoLseek32"&&n!="sceIoClose")
            fault(r[15],im.nid,"this operation on another process's descriptor is not audited");
        result=0x80010009u;if(n=="_sceIoLseek")r[1]=0xffffffffu;
    }
    else if((n=="sceIoRead"||n=="sceIoWrite"||n=="_sceIoPread"||n=="_sceIoPwrite"||n=="_sceIoLseek"||n=="sceIoLseek32"||n=="sceIoClose"
             ||n=="sceIoSyncByFd"||n=="_sceIoGetstatByFd"||n=="_sceIoChstatByFd"||n=="_sceIoIoctl"||n=="sceIoFlockForSystem"||n=="vshIoFlock")&&kernel_objects->writable_handles.contains(int(r[0]))){
        auto& handles=kernel_objects->writable_handles;
        auto& handle=handles.at(int(r[0]));
        auto& mount=*kernel_objects->writable(handle.device);
        auto found=mount.entries.find(handle.key);
        if(found==mount.entries.end())fault(r[15],im.nid,"writable descriptor names a missing entry");
        const auto& file=found->second;
        if(n=="sceIoRead"){
            // vfsRead 0x81005f1d: zero bytes return 0; no read bit is EACCES; at or after the end returns 0.
            if(!r[2])result=0;
            else if(!(handle.flags&1))result=0x8001000du;
            else if(!acmgr_allows(*this,c,im.nid,handle.package?1:file.attribute,1))result=0x8001000du;
            else if(handle.position>=file.size)result=0;
            else{
                const auto count=std::min<uint64_t>(r[2],file.size-handle.position);
                result=uint32_t(mount.read(file,handle.position,ptr(r[1],uint32_t(count),true),count));
                handle.position+=result;
            }
        }
        else if(n=="sceIoWrite"){
            // vfsWrite 0x81006019: O_APPEND writes at the end through pwrite and keeps the position;
            // exFAT 0x81007668 zero-fills a gap before the data, and the write sets mtime.
            if(!r[2])result=0;
            else if(!r[1])fault(r[15],im.nid,"null write buffer mapping is not audited");
            else if(!(handle.flags&2))result=0x8001000du;
            else if(!acmgr_allows(*this,c,im.nid,file.attribute,2))result=0x8001000du;
            else{
                const bool append=handle.flags&0x100;
                const auto at=append?file.size:handle.position;
                if(mount.volume.fat16()&&at>file.size)fault(r[15],im.nid,"a FAT16 write after the end of the file (gap fill) is not audited");
                const auto tick=exfat_generated_tick;
                // D35: the pre-check 0x81003a4c returns ENOSPC before any byte is written.
                result=mount.write(file,at,ptr(r[1],r[2]),r[2],&tick);
                if(!result){if(!append)handle.position+=r[2];result=r[2];}
            }
        }
        else if(n=="_sceIoPread"||n=="_sceIoPwrite"){
            // IoFileMgr 3.74 0x81002b2a/0x81002b32 copy 16 bytes from r3 and take the s64 offset at +0. With zero bytes the
            // syscall returns max(result, 0) (0x81017d32/0x81017e2a), so it is 0 whatever the checks say. vfsPread/vfsPwrite
            // test only their access bit (pwrite ignores O_APPEND), ksceVopPread/Pwrite refuse a negative offset with
            // EINVAL, and the exFAT cores 0x810038f4/0x81003a4c save and restore the handle position.
            const bool reading=n=="_sceIoPread";
            int64_t offset;std::memcpy(&offset,ptr(r[3],16),8);
            if(!r[2])result=0;
            else if(!r[1])fault(r[15],im.nid,"null pread/pwrite buffer mapping is not audited");
            else if(!(handle.flags&(reading?1:2)))result=0x8001000du;
            else if(!acmgr_allows(*this,c,im.nid,handle.package?1:file.attribute,reading?1:2))result=0x8001000du;
            else if(offset<0)result=0x80010016u;
            else if(reading){
                if(uint64_t(offset)>=file.size)result=0;
                else{
                    const auto count=std::min<uint64_t>(r[2],file.size-uint64_t(offset));
                    result=uint32_t(mount.read(file,uint64_t(offset),ptr(r[1],uint32_t(count),true),count));
                }
            }
            else{
                const auto tick=exfat_generated_tick;
                if(mount.volume.fat16()&&uint64_t(offset)>file.size)fault(r[15],im.nid,"a FAT16 write after the end of the file (gap fill) is not audited");
                // D35: the same ENOSPC pre-check as sceIoWrite; a gap before the data reads as zeroes.
                result=mount.write(file,uint64_t(offset),ptr(r[1],r[2]),r[2],&tick);
                if(!result)result=r[2];
            }
        }
        else if(n=="_sceIoLseek"||n=="sceIoLseek32"){
            // ksceVopLseek 0x8100e939: SET/CUR/END; a negative or INT64_MAX result is EINVAL. exFAT
            // subtype 2 has no 4 GiB limit, and seeking past the end is allowed.
            const bool wide=n=="_sceIoLseek";
            int64_t delta=int32_t(r[1]);
            if(wide)std::memcpy(&delta,ptr(r[1],12),8);
            const uint32_t whence=wide?read(r[1]+8,4):r[2];
            const int64_t base=whence==0?0:whence==1?int64_t(handle.position):int64_t(file.size);
            const bool overflow=delta>0&&base>INT64_MAX-delta;
            const int64_t next=overflow?-1:base+delta;
            if(mount.volume.fat16()&&!(whence>2||next<0||next==INT64_MAX)&&next>=0x100000000ll)fault(r[15],im.nid,"FAT16 seek past 4 GiB is not audited");
            if(whence>2||next<0||next==INT64_MAX){result=0x80010016u;if(wide)r[1]=0xffffffffu;}
            else{handle.position=uint64_t(next);result=uint32_t(next);if(wide)r[1]=uint32_t(uint64_t(next)>>32);}
        }
        else if(n=="sceIoClose"){
            close_writable(*this,c,im.nid,int(r[0]));result=0;
        }
        // VshBridge 3.74 0x81002070 checks for a system program, then calls the same ksceIoFlock.
        else if(n=="vshIoFlock"&&!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(n=="sceIoFlockForSystem"||n=="vshIoFlock"){
            // IoFileMgr 3.74 0x8101825d -> ksceIoFlock 0x810015dd -> worker 0x810080dc -> core 0x81003214. Only r0 and r1
            // are read and nothing is copied. No access, directory or exFAT check. The record keyed by the file identity
            // is created and the descriptor registered before the operation (mode & 0x1f) is validated. Shared yields to
            // another process's reserved or exclusive lock and exclusive to any other lock: 0x100 returns 0x8002a005
            // with nothing changed (0x81003856, 0x81003998). Reserved never waits.
            auto& locks=kernel_objects->file_locks;
            auto& lock=locks[handle.identity()];
            if(!lock.owners.contains(handle.owner)&&lock.owners.size()==16)fault(r[15],im.nid,"flock record without a free owner slot is not audited");
            int& level=lock.owners[handle.owner];
            handle.registered=true;
            const uint32_t op=r[1]&0x1f;
            if(r[1]&~0x11fu)fault(r[15],r[1],"flock mode bits other than the operation and 0x100 are not audited");
            if(op!=1&&op!=2&&op!=4&&op!=0x10)result=0x80010016u;
            else if(op==0x10){
                // 0x810034f6: unlocking with no lock is EINVAL; otherwise the event flag call's result (0) is returned.
                if(!level)result=0x80010016u;
                else{level=0;handle.locked=false;result=0;}
            }
            else if(op==4&&(level==2||lock.others(handle.owner,2)))result=0x80010010u; // EBUSY even for its own holder
            else if(op==4&&level==3)fault(r[15],im.nid,"RESERVED while holding EXCLUSIVE leaves the record mutex locked (0x810038c6)");
            else if(op!=4&&lock.others(handle.owner,op==1?2:1)){
                if(!(r[1]&0x100))fault(r[15],im.nid,"flock waits between processes (event flag, 0x81003460/0x81003640) are not implemented");
                result=0x8002a005u;
            }
            else{level=op==1?1:op==4?2:3;handle.locked=true;result=0;}
        }
        else if(n=="_sceIoGetstatByFd"){
            // IoFileMgr 3.74 0x81002314 -> vfsGetstatByFd 0x81007c08: any open mode, the node's stat with st_attr cleared.
            if(!r[1])fault(r[15],im.nid,"null descriptor stat output unsupported");
            auto shown=file;if(handle.package)shown.attribute=1;
            std::array<uint8_t,0x58> stat{};exfat_stat(mount,shown,stat.data());
            std::memcpy(ptr(r[1],0x58,true),stat.data(),0x58);
        }
        else if(n=="_sceIoChstatByFd"){
            // IoFileMgr 3.74 0x81002370 copies in the 0x58-byte stat. vfsChstatByFd 0x81007d80 wants the write bit for a size
            // (EACCES) and the ACMgr write check; ksceVopChstat 0x8100f800 refuses a null stat. exFAT 0x81004644 frees the
            // clusters past the new size, or allocates the missing ones as for a path; the handle position stays.
            std::array<uint8_t,0x58> stat{};if(r[1])std::memcpy(stat.data(),ptr(r[1],0x58),0x58);
            uint64_t size;std::memcpy(&size,stat.data()+8,8);
            if(r[2]!=4)fault(r[15],r[2],"chstat by descriptor for anything but the size is not audited");
            else if(!(handle.flags&2)||!acmgr_allows(*this,c,im.nid,file.attribute,2))result=0x8001000du;
            else if(!r[1])result=0x80010016u;
            else{const auto tick=exfat_generated_tick;result=mount.resize(file,size,&tick);}
        }
        else if(n=="sceIoSyncByFd"){
            // Every D34 transaction is already durable; the exFAT sync flag (0x81005a84) is not audited.
            if(r[1])fault(r[15],r[1],"sceIoSyncByFd flag on ur0 is not audited");
            if(mount.volume.fat16())fault(r[15],im.nid,"sceIoSyncByFd on FAT16 (0x81005a84 FAT branch) is not audited");
            result=0;
        }
        else if(n=="_sceIoIoctl"&&r[1]==0x1001){
            // IoFileMgr 3.74 vfsIoctl 0x810083b9 -> 0x81008184 owns 0x1001 (buffer cache geometry). ksceVopOpen 0x8100db51
            // gave the vnode a cache (mount flags 0x50002 have no NOBUF; 0x10004000 is not in the open flags) of
            // T=0x2000 bytes, B=0x200 blocks, W=2 ways and a big-buffer unit U=M=min(cluster bytes, 0x8000). Only the
            // cache object changes, and a 0x1001 result never copies anything back. The unit is the only geometry this
            // runtime lets change, and only up to M, so later opens never meet vfsOpen's bc[4] > M write check.
            if(mount.volume.fat16())fault(r[15],im.nid,"buffer cache ioctl on a FAT16 mount (flags 0x10002) is not audited");
            const auto request=ptr(r[3],12);uint32_t arglen;std::memcpy(&arglen,request,4);
            if(!r[2])result=0x80010016u;
            else if(arglen<0x1c||arglen>0x400)fault(r[15],arglen,"buffer cache ioctl argument length is not audited");
            else if(read(r[2]+0x18,4))result=0x80010016u;
            else if(read(r[2]+0x14,4)!=8)fault(r[15],read(r[2]+0x14,4),"buffer cache ioctl fields other than the unit are not audited");
            else{
                const uint32_t unit=read(r[2]+0x0c,4);
                const uint32_t limit=uint32_t(std::min<uint64_t>(mount.volume.cluster_bytes(),0x8000));
                if(!unit||unit%0x200)result=0x80010016u;
                else if(unit<=limit)result=0x2000%unit?0x80010016u:0; // vfsBuffCacheCtl 0x81011450; allocator limits are not audited
                else if(std::any_of(handles.begin(),handles.end(),[&](const auto& other){return other.second.identity()==handle.identity()&&(other.second.flags&2);}))
                    result=0x80010016u; // 0x8100828e: a unit above M is refused while the file is open for writing
                else fault(r[15],unit,"a buffer cache unit above the mount limit without writers is not audited");
            }
        }
        else fault(r[15],im.nid,"this descriptor operation on a writable volume is not audited");
    }
    else if((n=="sceIoRead"||n=="_sceIoPread"||n=="_sceIoLseek"||n=="sceIoLseek32"||n=="sceIoClose"||n=="sceIoWrite"||n=="_sceIoGetstatByFd"||n=="_sceIoIoctl")
            &&kernel_objects->asset_handles.contains(int(r[0]))){
        auto& handles=kernel_objects->asset_handles;
        auto& handle=handles.at(int(r[0]));
        const auto& data=handle.file->bytes;
        uint64_t data_size=data.size();
        const bool on_disk=!handle.file->source.empty();
        if(handle.file->executable||on_disk)std::memcpy(&data_size,handle.file->stat.data()+8,8);
        bool wide=n=="_sceIoLseek";
        if(n=="_sceIoGetstatByFd"){
            // IoFileMgr 3.74 0x81002314 copies a zero-initialized SceIoStat even on lookup failure.
            if(!r[1])fault(r[15],im.nid,"null descriptor stat output unsupported");
            auto out=ptr(r[1],0x58,true);
            if(handle.owner!=process_id(*this,c)){std::memset(out,0,0x58);result=0x80010009u;}
            else std::memcpy(out,handle.file->stat.data(),0x58);
        }
        else if(handle.owner!=process_id(*this,c)){result=0x80010009u;if(wide)r[1]=0xffffffffu;}
        else if(n=="_sceIoIoctl"){
            // D31: IoFileMgr 3.74 0x810022b4 copies {arglen, buf, buflen} from r3; 0x81016cfc copies argp and a 0xff-filled
            // buf in, and 0x810083b9 owns 0x1001 (set) and 0x1002 (query) of the per-vnode VFS buffer cache itself. The input
            // record needs word 6 clear (0x80010016). 0x81008184 then fails with 0x80010030 on NOBUF mounts and 0x80010069
            // without a cache. The sa0, vs0 and pd0 (0x8101e05c) exFAT mount records carry flags 0x1002.
            // Only PfsMgr creates caches, so both commands end at 0x80010069 without writing the output.
            const auto request=ptr(r[3],12);uint32_t arglen,buf,buflen;
            std::memcpy(&arglen,request,4);std::memcpy(&buf,request+4,4);std::memcpy(&buflen,request+8,4);
            if(r[1]!=0x1001&&r[1]!=0x1002)fault(r[15],r[1],"system asset ioctl command is not audited");
            const uint32_t record=r[1]==0x1001?r[2]:buf,size=r[1]==0x1001?arglen:buflen;
            if(r[2])ptr(r[2],arglen);
            if(buf)ptr(buf,buflen);
            if(!record)result=0x80010016u;
            else if(size<0x1c)fault(r[15],size,"short buffer cache record reads unaudited kernel bytes");
            else if(read(record+0x18,4))result=0x80010016u;
            else result=0x80010069u;
        }
        else if(n=="sceIoClose")handles.erase(int(r[0]));
        else if(n=="sceIoWrite")result=0x80010009u;
        else if(wide||n=="sceIoLseek32"){
            // libkernel 3.74 0x8100a4bc packs a signed offset and whence in r1.
            int64_t delta=int32_t(r[1]);
            if(wide)std::memcpy(&delta,ptr(r[1],12),8);
            uint32_t whence=wide?read(r[1]+8,4):r[2];
            int64_t base=whence==0?0:whence==1?handle.position:int64_t(data_size);
            if(whence>2||delta< -base||delta>(wide?INT64_MAX:INT32_MAX)-base){result=0x80010016u;if(wide)r[1]=0xffffffffu;}
            else{
                handle.position=base+delta;
                result=uint32_t(handle.position);
                if(wide)r[1]=uint32_t(handle.position>>32);
            }
        }else{
            int64_t pos=handle.position;
            if(n=="_sceIoPread"){
                // libkernel 3.74 0x8100a678 passes the stacked SceOff through r3.
                std::memcpy(&pos,ptr(r[3],8),8);
            }
            if(pos<0||r[2]>INT32_MAX)result=0x80010016u;
            else if(uint64_t(pos)<data_size&&r[2]){
                result=uint32_t(std::min<uint64_t>(r[2],data_size-uint64_t(pos)));
                if(on_disk){
                    std::ifstream input(handle.file->source,std::ios::binary);
                    if(!input.seekg(pos)||!input.read(reinterpret_cast<char*>(ptr(r[1],result,true)),result))
                        fault(r[15],im.nid,("application file changed or unreadable: "+handle.file->source.filename().string()).c_str());
                }
                else if(uint64_t(pos)+result>data.size()){
                    const auto file=std::ranges::find_if(kernel_objects->vs0,[&](const auto& entry){return &entry.second==handle.file;});
                    fault(r[15],im.nid,("reading a system executable image past its SELF header is not supported"+
                          (file==kernel_objects->vs0.end()?std::string():": vs0:"+file->first)).c_str());
                }
                else std::memcpy(ptr(r[1],result,true),data.data()+pos,result);
                *handle.bytes_read+=result;
                if(n=="sceIoRead")handle.position+=result;
            }
        }
    }
    else if(n=="_sceIoChstat"){
        // IoFileMgr 3.74 0x81002070 copies the path (unterminated: 0x8002710b) and then the 0x58-byte stat.
        if(!r[0])fault(r[15],im.nid,"null chstat path is not audited");
        if(!io_terminated[0])result=0x8002710bu;
        else{
            std::optional<uint64_t> size;
            if(r[1]){size=0;std::memcpy(&*size,ptr(r[1],0x58)+8,8);}
            if(r[2]!=4)fault(r[15],r[2],"chstat by path for anything but the size is not audited");
            result=vfs_chstat_size(*this,c,im.nid,io_path[0],size);
        }
    }
    else if(n=="_sceIoDopen"){
        // IoFileMgr 3.74 _sceIoDopen 0x81001ead copies at most 0x400 bytes (unterminated: 0x8002710b) and r1 is never read.
        if(!r[0])fault(r[15],im.nid,"null directory path is not audited");
        result=io_terminated[0]?vfs_dopen(*this,c,im.nid,string(r[0]),io_path[0]):0x8002710bu;
    }
    else if(n=="_sceIoDread"||n=="sceIoDclose")result=vfs_directory(*this,c,im.nid,n=="_sceIoDread",int(r[0]),r[1]);
    else if(n=="_sceIoGetstat"){
        // IoFileMgr 3.74 0x81001fb5 zeroes a 0x58-byte stat and copies it out whatever the result. The mount walk 0x81004a30
        // returns 0x80010013 for a name with no mount. Handheld ux0 is sdstor0:xmc-lp-ign-userext (0x81018da8), gro0 is
        // sdstor0:gcd-lp-ign-gamero (0x8101de1c); an empty slot leaves them unmounted.
        const auto path=user_path(0);VfsPath target;
        if(parse_vfs_path(path,target))fault(r[15],im.nid,("getstat path is not audited: "+path).c_str());
        if(auto error=unmounted_media(*this,c,im.nid,target.device)){
            if(r[1])std::memset(ptr(r[1],0x58,true),0,0x58);
            result=*error;
        }else if(writable_device(target.device)&&target.components.empty()){
            // exFAT 3.74 0x8100cd80: the root node carries the device attribute, 2000-01-01 as its three times (0x81012a5c) and
            // the length of its cluster chain, or on FAT16 of its fixed entries (0x8100ceb2).
            const auto& mount=writable_mount(*this,c,im.nid,target,"getstat");
            WritableMount::Entry node;node.directory=true;node.attribute=volume_root_attribute;
            node.clusters=mount.root_clusters;node.created=node.modified=63082281600000000ull;
            std::array<uint8_t,0x58> stat{};exfat_stat(mount,node,stat.data());
            if(mount.volume.fat16()){const uint64_t size=mount.volume.root_entries*32;std::memcpy(stat.data()+8,&size,8);}
            if(r[1])std::memcpy(ptr(r[1],0x58,true),stat.data(),0x58);
        }else if(writable_device(target.device)){
            // D34: worker 0x81006874 walks every component (0x81004bb8 flag 3): a missing or read-refused entry is
            // 0x80010002, a file used as a directory 0x80010014. The zeroed stat is copied out on every result.
            // exFAT vop [14] 0x81009ead then fills it through exfat_stat (0x81006936 clears st_attr); st_private stays zero.
            const auto& mount=writable_mount(*this,c,im.nid,target,"getstat");
            exfat_separators(mount,target.components);
            exfat_check_path(*this,c,im.nid,target.components);
            std::array<uint8_t,0x58> stat{};
            const WritableMount::Entry* entry=nullptr;
            for(std::size_t depth=first_component(*this);depth<=target.components.size()&&!result;depth++){
                entry=exfat_find(*this,c,im.nid,mount,{target.components.begin(),target.components.begin()+depth});
                if(!entry)result=0x80010002u;
                else if(depth<target.components.size()&&!entry->directory)result=0x80010014u; // exFAT 0x810033b8: ENOTDIR
                else if(!acmgr_allows(*this,c,im.nid,entry->attribute,1))result=0x80010002u;
            }
            if(!result){
                auto shown=*entry;
                if(kernel_objects->file_access.drive_depth&&!(shown.attribute&6))shown.attribute|=1; // PfsMgr 0x81005790
                if(kernel_objects->file_access.drive_depth&&kernel_objects->file_access.sealed)shown.attribute=1;
                exfat_stat(mount,shown,stat.data());
            }
            if(r[1])std::memcpy(ptr(r[1],0x58,true),stat.data(),0x58);
        }else fault(r[15],im.nid,("getstat path is not audited: "+path).c_str());
    }
    else if(n=="sceIoOpen"||n=="_sceIoOpen"){
        if(n=="_sceIoOpen")ptr(r[3],8);
        auto path=user_path(0);if(path!="tty0:"&&path!="tty1:")fault(r[15],im.nid,("filesystem device/mount unsupported: "+path+" flags="+std::to_string(r[1])).c_str());
        auto& tty=static_cast<Host*>(host)->tty[kernel_objects->memory_process];result=next_id++;tty.files[int(result)]=(r[1]&3)==1?stdin:stdout;
    }
    else if(n=="sceIoWrite"){
        auto& files=static_cast<Host*>(host)->tty[kernel_objects->memory_process].files;
        auto f=files.find(int(r[0]));if(f==files.end())fault(r[15],im.nid,"unknown tty descriptor");
        result=uint32_t(std::fwrite(ptr(r[1],r[2]),1,r[2],f->second));std::fflush(f->second);
    }
    else if(n=="sceIoClose"){
        auto& tty=static_cast<Host*>(host)->tty[kernel_objects->memory_process];
        if(!tty.files.erase(int(r[0])))fault(r[15],im.nid,"unknown tty descriptor");
        for(auto& uid:tty.standard_files)if(uid==int(r[0]))uid=0;
    }
    else if(n=="_sceIoRemove"){
        // IoFileMgr 3.74 0x81001c20: 0x400-byte path copy (unterminated: 0x8002710b), then 0x81016598
        // (FIOS resolve, identity without overlays) -> ksceIoRemove 0x81000a58, whose 0x81011ee8 check
        // rejects a path with neither ':' nor a leading '/' (the empty string included) with 0x80010016.
        if(!r[0])fault(r[15],im.nid,"null remove path is not audited");
        std::string path=io_path[0];bool terminated=io_terminated[0];
        VfsPath target;
        if(!terminated)result=0x8002710bu;
        else if(!path.starts_with('/')&&path.find(':')==std::string::npos)result=0x80010016u;
        else if(auto error=parse_vfs_path(path,target))result=error;
        else result=vfs_remove(*this,c,im.nid,path);
    }
    else if(n=="_sceIoRmdir"){
        // IoFileMgr 3.74 _sceIoRmdir 0x81001e35: the user side of remove (0x400-byte copy, unterminated 0x8002710b, FIOS
        // identity), then ksceIoRmdir 0x81000b58 with the 0x81011ee8 check (neither ':' nor a leading '/': 0x80010016).
        if(!r[0])fault(r[15],im.nid,"null rmdir path is not audited");
        std::string path=io_path[0];bool terminated=io_terminated[0];
        VfsPath target;
        if(!terminated)result=0x8002710bu;
        else if(!path.starts_with('/')&&path.find(':')==std::string::npos)result=0x80010016u;
        else if(auto error=parse_vfs_path(path,target))result=error;
        else result=vfs_rmdir(*this,c,im.nid,target);
    }
    else if(n=="_sceIoSync"){
        // IoFileMgr 3.74 0x81002145: 0x400-byte device copy (unterminated: 0x8002710b), user core 0x81016a70 (process
        // gate, FIOS identity), ksceIoSync 0x81000ea1 with the 0x81011ee8 check (NULL 0x8001000e, neither ':' nor a
        // leading '/' 0x80010016), worker 0x810075c8: the parse result is returned when the path has no component.
        std::string path=io_path[0];bool terminated=!r[0]||io_terminated[0];
        VfsPath target;
        if(!terminated)result=0x8002710bu;
        else if(!r[0])result=0x8001000eu;
        else if(!path.starts_with('/')&&path.find(':')==std::string::npos)result=0x80010016u;
        else if(auto error=parse_vfs_path(path,target))result=error;
        else if(target.components.empty())result=0;
        else result=vfs_sync(*this,c,im.nid,target);
    }
    else if(n=="_sceIoRename"){
        // IoFileMgr 3.74 0x81001c98 copies the old path, then the new one (0x400 bytes each, unterminated: 0x8002710b),
        // resolves both through FIOS (identity without overlays), and ksceIoRename 0x81000cf0 pre-checks only the old
        // path with 0x81011ee8 (neither ':' nor a leading '/': 0x80010016).
        if(!r[0]||!r[1])fault(r[15],im.nid,"null rename path is not audited");
        const std::string& from=io_path[0];const std::string& to=io_path[1];
        if(!io_terminated[0]||!io_terminated[1])result=0x8002710bu;
        else if(!from.starts_with('/')&&from.find(':')==std::string::npos)result=0x80010016u;
        else result=vfs_rename(*this,c,im.nid,from,to);
    }
    else return false;
    return true;
}

// Service group 9/9: process time, power locks, process/thread exit, display, controller and audio.
bool Machine::services_process_devices(Cpu& c,ServiceCall& call){
    PSVN_SERVICE_LOCALS
    if(im.library==0x859a24b1u&&im.nid==0x47f6de49u){poll();result=uint32_t(microseconds);}
    else if(n=="sceKernelGetProcessTimeWide"||n=="sceKernelGetSystemTimeWide"||n=="sceKernelLibcClock"){
        // ProcessMgr 3.74 0x81006c1c: the libc clock is the process time (0x810085ac).
        poll();
        const auto time=microseconds-(n!="sceKernelGetSystemTimeWide"?kernel_objects->processes.at(int(process_id(*this,c))).suspended_time:0);
        r[1]=uint32_t(time>>32);result=uint32_t(time);
    }
    else if(n=="sceKernelGetRemoteProcessTime"){
        // ProcessMgr 3.74 0x810062a4 -> 0x8100622c: pid 0 is the caller; a suspended process reports where its clock stopped.
        poll();
        const auto& k=*kernel_objects;const int pid=r[0]?int(r[0]):int(process_id(*this,c));
        const auto process=k.processes.find(pid);
        if(process==k.processes.end())fault(r[15],r[0],"process time of an unknown process is not audited");
        const bool stopped=std::any_of(k.applications.begin(),k.applications.end(),[&](const auto& app){return app&&app->pid==pid&&app->suspended;});
        const uint64_t time=(stopped?process->second.suspended_at:microseconds)-process->second.suspended_time;
        std::memcpy(ptr(r[1],8,true),&time,8);
    }
    else if(im.library==0x9785db68u&&im.nid==0x9d619f35u){
        // sceBtGetConfiguration 0x810010bc returns the low byte after initialization
        // (0x81014692). No connection, radio traffic or configuration changes implied.
        const auto& k=*kernel_objects;
        // The board byte only changes the packet types of a connection (0x8100e2d8).
        // On a PS TV 0x81006336 sets bit 16, which this answer leaves out.
        if(!k.audited_model()||k.wwan_present||k.idu_mode||k.dolce_override())
            fault(r[15],im.nid,"Bluetooth setup is only audited for the retail Wi-Fi consoles");
        if(!k.bt_boot_configuration)fault(r[15],im.nid,"Bluetooth configuration requires the console boot settings");
        result=*k.bt_boot_configuration;
    }
    else if(im.library==0x9785db68u&&im.nid==0x26bac23du){
        // sceBtReadEvent(events, count), SceBt 3.74 0x81002314: the calling thread's own events, oldest first.
        auto& slots=kernel_objects->bt_listeners;
        const auto slot=std::find_if(slots.begin(),slots.end(),[&](const auto& s){return s&&s->thread==current;});
        result=0;
        if(slot==slots.end())result=0x802f0c03u;
        else if((*slot)->lost){(*slot)->lost=false;result=0x802f0c04u;}
        else for(auto& events=(*slot)->events;!events.empty()&&result!=r[1];result++){
            std::memcpy(ptr(r[0]+result*16,16,true),events.front().data(),16);events.pop_front();
        }
    }
    else if(im.library==0x9785db68u&&im.nid==0x9b1f2964u){
        // sceBtSetConfiguration, SceBt 3.74 0x81000f74: off, on, end of flight mode, flight mode. Bit 7 remembers a radio that
        // flight mode switched off. No device is paired, so nothing else changes.
        auto& k=*kernel_objects;
        if(!k.bt_boot_configuration)fault(r[15],im.nid,"Bluetooth configuration requires the console boot settings");
        uint32_t mode=*k.bt_boot_configuration;result=0;
        if(r[0]==0)mode=(mode&1u?mode&~0x80u:mode)&~1u;
        else if(r[0]==1)mode=(mode&1u?mode:mode&~0x80u)|1u;
        else if(r[0]==2)mode=((mode&0x82u)==0x82u?(mode&~0x80u)|1u:mode)&~2u;
        else if(r[0]==3)mode=((mode&3u)==1u?(mode&~1u)|0x80u:mode)|2u;
        else result=0x802f1502u;
        // 0x81002a94: bit 3 is the powered chip. The original also reports the change while it lasts (bits 4 and 5).
        const uint32_t before=mode&8u;mode=(mode&~8u)|(mode&1u?8u:0u);
        k.bt_boot_configuration=uint8_t(mode);
        if((mode&8u)!=before)raise_bt_event(*this,21,mode);
        // The start reads bit 7 back from bt_config (0x810146da). A session can end at any moment, so it is stored at once.
        const auto saved=k.registry.find("/CONFIG/BT/bt_config");
        if(const uint32_t value=mode>>7&1u;saved!=k.registry.end()&&(saved->second&1u)!=value){
            saved->second=(saved->second&~1u)|value;
            if(k.registry_store)persist_registry_value(*k.registry_store,saved->first,uint32_t(saved->second));
        }
    }
    else if(im.library==0x9785db68u&&(im.nid==0xa23fb154u||im.nid==0x605ef71fu)){
        // SceBt 3.74 0x8100209c/0x810021b0 in guest thread context. These are thread
        // slots (stride 0x130), not a set of callback UIDs. No Bluetooth traffic yet.
        auto& k=*kernel_objects;const int pid=int(process_id(*this,c));
        auto& slots=k.bt_listeners;
        auto slot=std::find_if(slots.begin(),slots.end(),[&](const auto& s){return s&&s->thread==current;});
        if(im.nid==0x605ef71fu){
            if(slot==slots.end())result=0x802f0c03u;
            else{slot->reset();result=0;}
        }else{
            // PUIDtoGUID checks ownership without a callback class test. The second
            // argument is discarded. Only r2 and r3 are retained with the translated UID.
            const int uid=int(r[0]);const auto cb=k.callbacks.find(uid);
            if(cb==k.callbacks.end()&&!threads.contains(uid))fault(r[15],r[0],"SceBt cannot translate this process UID");
            const int owner=cb==k.callbacks.end()?uid:cb->second.thread;
            if(!k.thread_process.contains(owner)||k.thread_process.at(owner)!=pid)
                fault(r[15],r[0],"SceBt UID is not owned by the caller");
            if(slot==slots.end())slot=std::find(slots.begin(),slots.end(),std::nullopt);
            if(slot==slots.end())result=0x802f0c02u;
            else{*slot=KernelObjects::BtListener{pid,current,uid,r[2],r[3]};result=0;}
        }
    }
    else if(im.library==0xc3aeab67u&&(im.nid==0x9a820167u||im.nid==0x0585ea80u)){
        // SceUsbd 3.74 0x81005168/0x810052b8. Translate the calling process's UID
        // before consulting the single slot. Registration requires ThreadMgr class 8.
        auto& k=*kernel_objects;auto& slot=k.usb_listener;
        const int uid=int(r[0]),pid=int(process_id(*this,c));
        auto cb=k.callbacks.find(uid);
        if(cb==k.callbacks.end()){
            if(!threads.contains(uid)||!k.thread_process.contains(uid)||k.thread_process.at(uid)!=pid)
                fault(r[15],r[0],"USBD cannot translate this process UID");
            result=im.nid==0x9a820167u?0x80240003u:0;
        }else if(!k.thread_process.contains(cb->second.thread)||k.thread_process.at(cb->second.thread)!=pid)
            fault(r[15],r[0],"USBD callback is not owned by the caller");
        else if(im.nid==0x0585ea80u){
            if(slot&&slot->process==pid&&slot->callback==uid)slot.reset();
            result=0;
        }else if(slot)result=0x80240005u;
        else{
            // Bit 0 requests enumeration of already attached USB devices (0x81005208).
            // The console has no attached peripherals, so no immediate event is queued.
            slot=KernelObjects::UsbListener{uid,pid,r[1]};result=0;
        }
    }
    else if(im.library==0xa84bde8au&&(im.nid==0xf1a3690bu||im.nid==0x59effaf1u||im.nid==0xfcd31220u)){
        // SceUdcd 3.74 0x810099d0 -> 0x81008aa4 ends the waits for a state of bus 2 and publishes its flags again to the
        // registered callback, of which there is none. sceUdcdWaitState 0x81009920 -> 0x81008938 waits until the named driver
        // has started and the bus has one of the requested flags (cable, connection, use and device state).
        auto& usb=kernel_objects->usb_mtp;
        if(!is_system_program(*this,c,im.nid))fault(r[15],im.nid,"alternate UDCD access checks are not audited");
        poll();
        if(im.nid==0xfcd31220u){
            // SceUdcd 3.74 0x81009a0c calls 0x81008cf0 on bus 2.
            if(!r[0])result=0x8024300au;
            else{
                const uint32_t state=usb.udcd_state;
                if(!state)fault(r[15],im.nid,"UDCD state before startup or after shutdown is not audited");
                // USB charging preference +0x11e8 starts in BSS. The setter
                // 0x81008e78 is not implemented. No call has enabled it.
                const uint32_t fields[]={state&0x3000,state&0x700,state&0x30,state&8?1u:state&7,0};
                // The wrapper copies 24 bytes but only defines the first five
                // words. Validate the full span and preserve the reserved tail
                // instead of exposing host stack contents.
                std::memcpy(ptr(r[0],0x18,true),fields,sizeof(fields));
            }
        }
        else if(im.nid==0xf1a3690bu){finish_usb_state_waits(*this,true);result=0;}
        else{
            ptr(r[0],24);const uint32_t masks[]={0x3000,0x700,0x30,7};uint32_t flags=0;bool valid=true;
            for(unsigned i=0;i<4;i++){const uint32_t mask=read(r[0]+4*i,4);flags|=mask;if(mask&~masks[i])valid=false;}
            const uint32_t driver=read(r[0]+20,4);std::string name;
            if(driver&&!copy_application_name(*this,driver,name,0x40))valid=false;
            if(!valid)result=0x8024300au;
            else if(!driver||(name!="USB_MTP_Driver"&&usb.udcd_state))fault(r[15],im.nid,"waiting for a USB bus state without its driver is not audited");
            else if(usb.udcd_state&&(!flags||usb.udcd_state&flags))result=0;
            else{
                usb.state_waiters[current]=flags;auto& thread=threads.at(current);
                thread.wake=r[1]?microseconds+r[1]:0;thread.state=Thread::waiting;
            }
        }
    }
    else if(im.library==0x5efa4138u&&im.nid==0x352f61b9u){
        // MtpIf 3.74 0x81000c40 -> 0x81000604. Only system programs can get the
        // static descriptor for index 1. Its identity survives across callers.
        // libmtp (0x810065e8) passes it straight back to StartPort. Use the console
        // handle namespace, never a host pointer or the driver's unrelocated address.
        if(!is_system_program(*this,c,im.nid)||r[0]!=1)result=0;
        else{
            auto& port=kernel_objects->mtp_usb_port;
            if(!port){
                if(next_id<=0||next_id==0x7fffffff)fault(r[15],im.nid,"no available MTP descriptor handle");
                port=uint32_t(next_id++);
            }
            result=port;
        }
    }
    else if(im.library==0x5efa4138u&&(im.nid==0xa9c97661u||im.nid==0x1e0156beu)){
        // MtpIf 0x81000590/0x81000558, driver table +0x28/+0x1c.
        // UsbMtp 0x810004d0 sets bit 0 and signals it together on attachment.
        // No connection is implied by the bus's CONNECTION_NEW (also bit 0).
        auto& usb=kernel_objects->usb_mtp;
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(!kernel_objects->mtp_usb_port||r[0]!=kernel_objects->mtp_usb_port)result=0x80543603u;
        else if(im.nid==0xa9c97661u)result=usb.events&1;
        else if(!usb.udcd_state)result=0x8054360cu;
        else if(usb.events&1)result=0;
        else if(!r[1])fault(r[15],im.nid,"zero MTP event flag timeout depends on the unaudited process version");
        else{
            poll();auto& thread=threads.at(current);
            thread.wake=microseconds+r[1];thread.state=Thread::waiting;
            usb.connection_waiters.insert(current);
        }
    }
    else if(im.library==0x5efa4138u&&im.nid==0x80d1ca60u){
        // sceMtpIfCancelTransfer, MtpIf 3.74 0x81000aa0 -> 0x81000520 -> UsbMtp 0x81002248 (table +0x18): stalls the
        // endpoints of a transfer in progress. Without a host there is none.
        auto& usb=kernel_objects->usb_mtp;
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(!kernel_objects->mtp_usb_port||r[0]!=kernel_objects->mtp_usb_port)result=0x80543603u;
        else if(!usb.udcd_state)result=0x8054360cu;
        else if(usb.events&1)fault(r[15],im.nid,"cancelling the transfers of a connected MTP host is not audited");
        else result=0;
    }
    else if(im.library==0x5efa4138u&&(im.nid==0x1624280eu||im.nid==0xd3c974d9u)){
        // MtpIf 3.74 0x81000b78/0x81000ba8. For user threads (ThreadMgr 0x8102e81a,
        // 0x81000c78), StartPort 0x81000618 claims by PID before descriptor validation.
        // StopPort 0x81000674 checks for an owner, not PID equality, and clears it first.
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else{
            const bool start=im.nid==0x1624280eu;
            const auto pid=process_id(*this,c);
            auto& owner=kernel_objects->mtp_owner;
            if(start?(owner&&*owner!=pid):!owner)result=0x80543602u;
            else{
                if(start)owner=pid;else owner.reset();
                if(!kernel_objects->mtp_usb_port||r[0]!=kernel_objects->mtp_usb_port)result=0x80543603u;
                else result=start?start_usb_mtp(*this,c):stop_usb_mtp(*this);
            }
        }
    }
    else if(n=="sceKernelPowerLock"||n=="sceKernelPowerUnlock"){
        if(r[0]||!threads.contains(current))fault(r[15],im.nid,"unsupported power lock type/calling thread");
        auto& process=kernel_objects->processes.at(int(process_id(*this,c)));
        if(n=="sceKernelPowerLock"){
            if(process.power_locks==0xffffffffu||process.power_suspend_locks==0xffffffffu||kernel_objects->power_locks==0xffffffffu)fault(r[15],im.nid,"power lock counter overflow is not implemented");
            ++process.power_locks;++process.power_suspend_locks;++kernel_objects->power_locks;
        }else if(process.power_locks){
            --process.power_locks;
            // ScePower owns a second count in process-local storage, shared across its threads.
            if(process.power_suspend_locks){
                if(!kernel_objects->power_locks)fault(r[15],im.nid,"inconsistent console power lock ownership");
                --kernel_objects->power_locks;--process.power_suspend_locks;
            }
        }
    }
    else if(n=="sceKernelPowerTick"){
        if(!threads.contains(current))fault(r[15],im.nid,"power tick requires a calling thread");
        auto& process=kernel_objects->processes.at(int(process_id(*this,c)));poll();
        // ScePower 3.74 0x81005d6c..0x81005ede. No callback links.
        // Slots 1 and 2 belong to the panel and rest while it is off
        // (0x81006440). Zero visits all eight slots.
        const uint32_t mask=r[0]?r[0]:0xffu;
        auto& slots=kernel_objects->pending_idle_activity;
        for(size_t i=0;i<slots.size();++i)
            if((mask&(1u<<i))&&!slots[i]&&!(kernel_objects->panel==KernelObjects::Panel::off&&idle_panel_slot(i)))slots[i]=microseconds;
        if((mask&1)&&!process.pending_power_activity)process.pending_power_activity=microseconds;
        ++kernel_objects->power_ticks;
    }
    else if(n=="sceKernelExitProcess"||n=="_sceKernelExitProcessForUser"){
        if(kernel_objects->memory_process!=1){
            // ProcessMgr's exit event runs the same AppMgr teardown as a kill (0x81000c18), without a prior request.
            auto& k=*kernel_objects;const auto slot=application_slot(*this,c,0xfffffffeu);
            if(!slot||k.process_end||k.applications[*slot]->type!=(k.applications[*slot]->suspended?0x21u:0x12u)||!k.applications[*slot]->main_started)
                fault(r[15],im.nid,"process exit outside a started application");
            k.process_end=KernelObjects::ProcessEnd{int(process_id(*this,c))};
            threads.at(current).state=Thread::waiting;service_redirected=true;
            return true;
        }
        if(kernel_objects->power_locks)fault(r[15],im.nid,"process exit with power locks requires original power/process-storage cleanup");
        // D36 SceNetPs exit handler 0x810019bc closes the pid's sockets, then frees its P2P context and node.
        const uint32_t pid=process_id(*this,c);std::erase_if(kernel_objects->net.sockets,[&](const auto& s){return s.second.owner==pid;});
        // D39 AppMgr teardown 0x81018470 releases the pid's mounts and removes their overlays.
        close_process_files(*this,c,int(pid));
        app_mount_teardown(*this,c,im.nid,int(pid));
        // MtpIf 3.74 process callbacks 0x81000028/0x81000050 release only the owner's slot.
        if(kernel_objects->mtp_owner==pid){
            stop_usb_mtp(*this);
            kernel_objects->mtp_owner.reset();
        }
        kernel_objects->processes.at(int(pid)).net.reset();
        for(auto&[id,t]:threads)t.state=Thread::exited;kernel_objects->io_thread_priorities.clear();threads.at(current).exit_status=int(r[0]);process_exit_status=int(r[0]);process_exited=true;running=false;result=r[0];
    }
    else if(const auto ended=kernel_objects->thread_end_waits.find(current);n=="_sceKernelWaitThreadEndCB"&&ended!=kernel_objects->thread_end_waits.end()&&!ended->second.target){
        kernel_objects->thread_end_waits.erase(ended);result=0;
    }
    else if(n=="_sceKernelWaitThreadEnd"||n=="_sceKernelWaitThreadEndCB"){
        // User wrapper 0x8102e8f4 copies the optional status only on success.
        // The unbounded wait parks the caller. Its service continuation is the
        // ordinary return PC and runs only after complete_thread releases it.
        auto& k=*kernel_objects;
        const auto uid=int(r[0]);auto target=threads.find(uid);
        if(!uid||uid==current)result=0x80028022u;
        else if(target==threads.end()||k.deleted_threads.contains(uid)||!k.thread_process.contains(uid)||
                k.thread_process.at(uid)!=int(process_id(*this,c)))result=0x80028021u;
        else if(r[2])fault(r[15],im.nid,"timed thread-end waits are not audited");
        else if(target->second.state==Thread::dormant)fault(r[15],r[0],"never-started thread exit status is not audited");
        else if(n=="_sceKernelWaitThreadEndCB")wait_thread_end_callbacks(*this,c,uid,r[1]);
        else if(target->second.state==Thread::exited){
            if(r[1])write(r[1],uint32_t(target->second.exit_status),4);
        }else{
            if(!k.thread_end_waits.emplace(current,KernelObjects::EndWait{uid,r[1]}).second)
                fault(r[15],r[0],"thread already waiting for termination");
            auto& caller=threads.at(current);caller.wake=0;caller.state=Thread::waiting;
        }
    }
    else if(im.nid==0xd4c367b2u||im.nid==0x50407bf4u){
        // ThreadMgr 3.74 sceKernelSendSignal 0x8102e404 -> 0x810030b4 ends the target's wait or leaves one pending signal.
        // _sceKernelWaitSignal 0x8102b94c -> 0x810054ec takes it or waits; its first two arguments are only recorded.
        auto& k=*kernel_objects;auto& waits=k.signal_waits;const int uid=int(r[0]);
        if(im.nid==0x50407bf4u){
            if(r[2])fault(r[15],im.nid,"timed signal wait is not audited");
            const auto wait=waits.find(current);
            if(wait!=waits.end()&&wait->second){waits.erase(wait);result=0;}
            else if(wait==waits.end()&&k.pending_signals.erase(current))result=0;
            else{
                waits.emplace(current,false);
                threads.at(current).state=Thread::waiting;c.exclusive=false;service_redirected=true;return true;
            }
        }else if(!uid)result=0x80028022u;
        else if(!threads.contains(uid)||threads.at(uid).state==Thread::exited||k.deleted_threads.contains(uid)||!k.thread_process.contains(uid)||
                k.thread_process.at(uid)!=int(process_id(*this,c)))result=0xc0028021u;
        else if(const auto wait=waits.find(uid);wait!=waits.end()&&!wait->second){wait->second=true;threads.at(uid).state=Thread::ready;result=0;}
        else result=k.pending_signals.insert(uid).second?0:0x80028121u;
    }
    else if((im.library==0xa166c96eu||im.library==0x5c9ee5b9u||im.library==0xe1825f41u)&&
            ((im.library==0xe1825f41u?ngs_service:audiodec_service)(*this,im.nid,process_id(*this,c),r.data(),result)||
            videodec_service(*this,im.nid,process_id(*this,c),r.data(),result))){}
    else if(im.nid==0x50f2f2aau)
        // SceUlobjMgr 3.74 0x810008c8 _sceUlobjMgrRegisterLibultProtocolRevision: checks the revision word, keeps nothing.
        result=r[0]<0x1800000u||!(r[0]&0xffffu)?0x80020005u:0;
    else if(n=="sceKernelDeleteThread"){
        // ThreadMgr 3.74 0x8102c4b4 -> 0x810031d8 -> 0x81000d78: only a dormant thread, started or not.
        auto& k=*kernel_objects;const int uid=int(r[0]);const auto target=threads.find(uid);
        if(!uid||uid==current)result=0x80028022u;
        else if(target==threads.end()||k.deleted_threads.contains(uid)||!k.thread_process.contains(uid)||
                k.thread_process.at(uid)!=int(process_id(*this,c)))result=0xc0028021u;
        else if(target->second.state!=Thread::dormant&&target->second.state!=Thread::exited)result=0x80028028u;
        else if(std::any_of(k.callbacks.begin(),k.callbacks.end(),[&](const auto& cb){return cb.second.thread==uid;}))
            fault(r[15],im.nid,"deleting a thread that still owns callbacks is not audited");
        else{target->second.state=Thread::exited;k.deleted_threads.insert(uid);}
    }
    else if(n=="sceKernelExitThread"||n=="sceKernelExitDeleteThread"){
        const uint32_t status=r[0];const bool remove=n=="sceKernelExitDeleteThread";
        run_thread_end_handlers(*this,c,[status,remove](Machine& m,Cpu& c){
            complete_thread(m,m.current,int(status),remove);m.finish_service(c,status);
        });
    }
    else if(n=="_sceKernelRegisterThreadEventHandler"){
        // ThreadMgr 3.74 0x8102ba70 -> 0x8102c7c0 -> 0x810211ec: name, target, mask, {handler, common}. Target 0x10027
        // takes the start (4) and end (8) events of every user thread; 0 names the caller and only its end.
        ptr(r[3],16);const uint32_t target=r[1],mask=r[2],function=read(r[3],4),argument=read(r[3]+4,4);
        if(!r[0])fault(r[15],im.nid,"unnamed thread event handler is not audited");
        read(r[0],1);
        if(target&&target!=0x10027)fault(r[15],target,"thread event handler of one other thread is not audited");
        if(target?mask&~12u:mask!=8)result=0x80020005u;
        else if(!function||!std::any_of(modules.begin(),modules.end(),[&](const auto& module){
                    return (function&~1u)>=module.code_base&&(function&~1u)-module.code_base<module.code_size;}))
            fault(r[15],function,"thread event handler outside prepared code");
        else if(mask&4)fault(r[15],mask,"thread start event handlers are not implemented");
        else{
            const int uid=next_id++;
            kernel_objects->thread_event_handlers.emplace(uid,KernelObjects::ThreadEventHandler{int(process_id(*this,c)),target?target:uint32_t(current),mask,function,argument});
            result=uint32_t(uid);
        }
    }
    else if(n=="sceKernelUnregisterThreadEventHandler"){
        // ThreadMgr 3.74 0x8102c848 -> 0x81021524
        const auto found=kernel_objects->thread_event_handlers.find(int(r[0]));
        if(found==kernel_objects->thread_event_handlers.end()||found->second.pid!=int(process_id(*this,c)))result=0x80028061u;
        else kernel_objects->thread_event_handlers.erase(found);
    }
    else if(n=="_sceDisplayGetMaximumFrameBufResolution"){
        const auto& process=kernel_objects->processes.at(int(process_id(*this,c)));
        if(!kernel_objects->audited_model()||kernel_objects->dolce_override()||!process.display_flags)
            fault(r[15],im.nid,"maximum framebuffer resolution requires an audited display profile and process launch flags");
        // Display 3.74 0x81004074; D18 direct entry has flags 0 and no Sysroot title lookup/override.
        // 0x810040bc..0x8100413a: the firmware's own list (0x81009854) of retail titles that also get flag 0.
        static constexpr std::string_view wide_titles[]={"PCSG80001","PCSG80007","PCSG00318","PCSG00319","PCSG00320","PCSG00321","PCSH00059"};
        auto flags=*process.display_flags;
        // 0x8100409e: every program of a PS TV that is not a game may use the largest size.
        if(kernel_objects->genuine_dolce()&&!game_program(process.auth_id.value_or(0)))flags|=3;
        if(process.sysroot_title_id&&std::ranges::find(wide_titles,std::string_view(*process.sysroot_title_id))!=std::end(wide_titles))flags|=1;
        const uint32_t maximum_width=flags&2?1920u:flags&1?1280u:960u,maximum_height=flags&2?1088u:flags&1?725u:544u;
        // The original user wrapper copies width before height, including when their destinations alias.
        if(r[0])write(r[0],maximum_width,4);if(r[1])write(r[1],maximum_height,4);
    }
    else if(n=="_sceDisplayGetFrameBufInternal"){
        // DriverUser +0x4270 -> Display 3.74 +0x79b4/+0x77f4/+0x48e4.
        // Both timing values read the caller's last descriptor, even before
        // vblank. The syscall copies exactly the original option length.
        const auto head=r[0],plane=r[1],a=r[2],opt=r[3];
        ptr(opt,16);
        const auto timing=read(opt,4),bytes=read(opt+4,4);
        if(a&&bytes>28)result=0x8002710bu;
        else{
            if(a&&bytes){ptr(a,bytes);ptr(a,bytes,true);}
            const auto size=a&&bytes>=4?read(a,4):0;
            if(head>1||plane>1)result=0xc0290000u;
            else if(!a)result=0xc0290002u;
            else if(size!=24&&size!=28)result=0xc0290001u;
            else if(timing>1)result=0xc0290006u;
            else{
                const auto& words=kernel_objects->processes.at(int(process_id(*this,c))).display_frames[head][plane];
                for(unsigned i=0;i<std::min(size,bytes);i++)write(a+i,words[i/4]>>(8*(i%4)),1);
                result=0;
            }
        }
    }
    else if(n=="_sceDisplaySetFrameBufInternal"||(im.library==0x5ed8f994u&&im.nid==0xf51523cbu)){
        // DriverUser 3.74 +0x4230 supplies timing and descriptor size on the stack. _sceDisplaySetFrameBuf 0x81007a5c
        // takes the descriptor, the timing and its size, and sets plane 0 of both heads (0x81004988).
        const bool internal=im.nid!=0xf51523cbu;
        const auto a=internal?r[2]:r[0],opt=internal?r[3]:r[2];
        const auto timing=internal?(opt?read(opt,4):0):r[1],bytes=opt?read(opt+(internal?4:0),4):0;
        auto& k=*kernel_objects;
        for(uint32_t head=internal?r[0]:0,last=internal?head:1;head<=last;head++){
        const auto pid=int(process_id(*this,c));
        // Paf 3.74 +0x8e6b0 selects the caller's plane on both heads. The
        // application owns plane 0 and the Shell retains plane 1.
        const auto plane=internal?r[1]:0;
        if(head>1||plane>1)fault(r[15],head,"unsupported internal display head or plane");
        // 0x810043ba: a frame for a plane of another owner stays in the caller's record alone.
        const bool owned=k.display_owner[head][plane]==pid;
        auto& pending=plane?k.pending_overlay[head]:k.pending_base[head];
        // Display 3.74 0x810041b8 accepts 24- and 28-byte descriptors; a 24-byte one
        // uses scanout word 0x100000, which a 28-byte one carries at +0x18 (0x81004542).
        if(!a){
            // Syscall 0x810078b8 copies the 16-byte option and no descriptor; core 0x810041b8 -> 0x81004628 records base,
            // pitch, size and format 0 (scanout 0x100000) for the plane. With sync 1 that applies at the next vblank
            // and the plane shows nothing. The immediate form (0x810048b6 -> 0x81004376) refuses a process that has already
            // set a frame on the plane, and otherwise applies now.
            if(timing>1||(!timing&&k.processes.at(pid).display_frames[head][plane][2])){
                if(internal)fault(r[15],head,"refused internal framebuffer disable is not audited");
                result=0x80290006u;break;
            }
            latch_overlays(*this);
            if(owned){pending=KernelObjects::Overlay{pid,0,0,0,0,timing?(microseconds/16667+1)*16667:microseconds};latch_overlays(*this);}
            k.processes.at(pid).display_shown[head][plane]=false;
        }
        else{
        const auto size=read(a,4);
        if(timing!=1||(size!=24&&size!=28)||bytes!=size||read(a+12,4)!=0||(size==28&&read(a+24,4)!=0x100000u)){
            char reason[176];
            std::snprintf(reason,sizeof reason,"unsupported internal framebuffer format or timing (option %08x %08x, size %u, format %08x, scanout %08x)",
                          timing,bytes,size,a?read(a+12,4):0,size==28?read(a+24,4):0x100000u);
            fault(r[15],a,reason);
        }
        const auto base=read(a+4,4),stride=read(a+8,4),w=read(a+16,4),h=read(a+20,4);
        if(!base||!w||!h||w>960||h>544||stride<w||stride>2048)
            fault(r[15],a,"invalid internal framebuffer geometry");
        ptr(base,stride*h*4);
        latch_overlays(*this);
        // A second frame before the vblank takes the place of the first: 0x810002cc keeps no queue and writes the plane's
        // input registers again (ksceIftuSetInputFrameBuffer), which the display takes over at the vblank.
        if(owned)pending=KernelObjects::Overlay{pid,base,stride,w,h,(microseconds/16667+1)*16667};
        // Display +0x43e6..+0x4426 and +0x45e2: a disable retains this
        // process-local record. A short descriptor gains the default scanout word.
        k.processes.at(pid).display_frames[head][plane]={size,base,stride,0,w,h,0x100000};
        k.processes.at(pid).display_shown[head][plane]=true;
        framebuffer_submitted(*this,pid,head,plane);
        }
        if(!plane)k.processes.at(pid).set_frame_vcount[head]=uint32_t(microseconds/16667+timing);
        }
    }
    else if(n=="sceDisplaySetFrameBuf"){auto a=r[0];if(r[1]>1)fault(r[15],im.nid,"unsupported framebuffer sync mode");
        const unsigned head=kernel_objects->primary_head();
        if(kernel_objects->active_overlay[head]||kernel_objects->pending_overlay[head]||kernel_objects->active_base[head]||kernel_objects->pending_base[head])fault(r[15],a,"base plane with active IFTU overlay is not implemented");
        if(!a){if(r[1])fault(r[15],im.nid,"deferred framebuffer disable is not implemented");framebuffer=pitch=width=height=0;present();}
        else{if(read(a,4)!=24||read(a+12,4)!=0)fault(r[15],im.nid,"unsupported framebuffer contract");framebuffer=read(a+4,4);pitch=read(a+8,4);width=read(a+16,4);height=read(a+20,4);if(width>960||height>544||pitch<width||pitch>2048)fault(r[15],im.nid,"invalid framebuffer geometry");
            framebuffer_submitted(*this,int(process_id(*this,c)),head,0);present();}
        // Display 3.74 0x810043e4/0x8100452e: a frame set with sync shows at the next vblank, an immediate one now.
        poll();kernel_objects->processes[int(process_id(*this,c))].set_frame_vcount[head]=uint32_t(microseconds/16667)+r[1];}
    else if(n=="sceDisplayWaitSetFrameBuf"||n=="sceDisplayWaitSetFrameBufMulti"){
        // Display 3.74 0x81006588: the count starts at the vblank that shows the process's last frame, compared in 16 bits.
        const uint32_t count=n=="sceDisplayWaitSetFrameBuf"?1:r[0];
        if(count-1>0xfffeu)result=0x80290001u;
        else{
            poll();const auto now=uint32_t(microseconds/16667),shown=kernel_objects->processes[int(process_id(*this,c))].set_frame_vcount[kernel_objects->primary_head()];
            uint32_t left=0;
            if(shown==now+1)left=count;else if(const auto passed=uint16_t(now-shown);passed<count-1)left=count-1-passed;
            if(left){auto& thread=threads.at(current);thread.wake=(microseconds/16667+left)*16667;thread.state=Thread::waiting;}
            result=0;
        }
    }
    else if(n=="sceDisplayRegisterVblankStartCallback"||n=="sceDisplayUnregisterVblankStartCallback"){
        // Display 3.74 0x81006e9c/0x81006f40 -> ThreadMgr 0x8100cfcc/0x8100d108: a list sorted by UID that keeps duplicates.
        auto& k=*kernel_objects;auto& list=k.vblank_callbacks;const int uid=int(r[0]);result=0;
        if(!k.callbacks.contains(uid))result=0xc00280a1u;
        else if(n=="sceDisplayRegisterVblankStartCallback"){
            poll();if(list.empty())k.vblank_delivered=microseconds/16667;
            list.insert(std::upper_bound(list.begin(),list.end(),uid),uid);
        }else if(const auto found=std::find(list.begin(),list.end(),uid);found!=list.end())list.erase(found);
        else result=0x800280a3u;
    }
    else if(n=="sceDisplayGetRefreshRate"){
        // Display 3.74 0x81003fc4: the head's rate at +0x40, 59.94 Hz for the internal panel (0x810017dc).
        if(!r[0])result=0x80290002u;else{write(r[0],0x426fc29eu,4);result=0;}
    }
    else if(n=="sceDisplayWaitVblankStart"||(im.library==0x5ed8f994u&&im.nid==0xdd0a13b8u)){
        // sceDisplayWaitVblankStartMulti passes a count of 1..0xffff: the wait always takes the next vblank, then ends once
        // that many have passed since the thread left its previous wait.
        // shortcut: vblanks are the 60 Hz session grid, not a modeled display controller.
        const uint32_t count=im.nid==0xdd0a13b8u?r[0]:1;
        if(count-1>0xfffeu)result=0x80290001u;
        else{
            poll();auto& thread=threads.at(current);auto& seen=kernel_objects->vblank_seen[current];
            seen=std::max(microseconds/16667+1,seen+count);thread.wake=seen*16667;thread.state=Thread::waiting;result=0;
        }
    }
    else if(im.library==0x5ed8f994u&&im.nid==0xb6fde0bau){
        // sceDisplayGetVcount, Display 3.74 0x81006bd8: 16 bits of the vblanks since the process started (0x81000a18),
        // without those that passed while it was suspended (0x81000e1c).
        poll();result=uint32_t(microseconds/16667-kernel_objects->processes.at(int(process_id(*this,c))).suspended_time/16667)&0xffffu;
    }
    else if(n=="sceCtrlSetSamplingMode"){
        // Ctrl 3.74 0x81002ae8 reads the PID, then fetches its process
        // record. The old and new mode at +8 are private to this client.
        if(r[0]>3)result=0x80340001u;
        else if(r[0]==3)fault(r[15],im.nid,"controller mode 3 requires process flags at +0x20");
        else{result=sampling_mode;sampling_mode=int(r[0]);}
    }
    else if(n=="sceCtrlSetSamplingModeExt"||n=="sceCtrlGetSamplingModeExt"){
        // 0x81002b98 and 0x81002cf0: the extended reads have a mode of their own at +12 of the same record.
        auto& mode=kernel_objects->processes.at(int(process_id(*this,c))).extended_sampling_mode;
        const bool set=n=="sceCtrlSetSamplingModeExt";
        if(set?r[0]>3:!r[0])result=0x80340001u;
        else if(!set){write(r[0],mode,4);result=0;}
        else if(r[0]==3)fault(r[15],im.nid,"controller mode 3 requires process flags at +0x20");
        else result=std::exchange(mode,r[0]);
    }
    else if(im.library==0xd197e3c7u&&im.nid==0x324f1b66u){
        // Ctrl 3.74 0x81006c0c/0x81005e10: null fails; with no virtual controller
        // driver (only PS TV's psp2config loads ds3.skprx) the 16 bytes are
        // cleared and port 0 reports the built-in controller (type 1).
        // SceDs3 0x81002ca0 answers on a PS TV: no built-in controls (type 2), then the controller on each port.
        // D53: the host's controls are a DualShock 4 (type 8) on port 1.
        if(!r[0])result=0x80340001u;
        else{
            if(!kernel_objects->audited_model()||kernel_objects->dolce_override())fault(r[15],im.nid,"controller ports for this model_info are not implemented");
            std::array<uint8_t,16> info{};info[0]=1;
            if(kernel_objects->genuine_dolce()){info[0]=2;info[1]=8;}
            std::memcpy(ptr(r[0],16,true),info.data(),16);
        }
    }
    else if(n=="sceCtrlSetButtonRemappingInfo"){
        // Ctrl 3.74 0x81006e54 / 0x810061a0: null disables remapping without reading r1 or erasing the map.
        if(r[0])fault(r[15],im.nid,"non-null controller remapping table is not audited");
        kernel_objects->ctrl_remapping_enabled=false;
    }
    else if(n=="sceCtrlSetButtonIntercept"||n=="sceCtrlGetButtonIntercept"){
        // Ctrl 3.74 0x81005380 and 0x81005434. A change by the process with the input waits until no button is held.
        auto& process=kernel_objects->processes.at(int(process_id(*this,c)));
        const bool set=n=="sceCtrlSetButtonIntercept";
        if(set?r[0]>1:!r[0])result=0x80340001u;
        else if(!set){write(r[0],process.button_intercept,4);result=0;}
        else{
            if(process.button_intercept==(r[0]!=0))process.pending_button_intercept.reset();
            else if(kernel_objects->input_owner()==int(process_id(*this,c)))process.pending_button_intercept=r[0]!=0;
            else process.button_intercept=r[0]!=0;
            result=0;
        }
    }
    else if(n=="sceCtrlPeekBufferPositive"||n=="sceCtrlPeekBufferPositive2"||n=="sceCtrlPeekBufferPositiveExt2"||n=="sceCtrlReadBufferPositive"||n=="sceCtrlReadBufferPositive2"){
        // Ctrl 3.74 0x81002d78/0x81003ef8: with remapping disabled the handheld
        // sample is zeroed apart from centered sticks (0x81002346), so both
        // report zero pressure and reserved bytes. Positive folds the raw L1/R1
        // shoulders into L/R (0x100/0x200); Positive2 returns them raw.
        // Ctrl 3.74 0x810063f0/0x810067d0 reject a null buffer or a count outside
        // 1..64, and ports 1-4 unless SysrootCheckModelCapability(1); the
        // handheld capability mask (0x604 with panel bits 7/8) lacks bit 1. On a PS TV port 0 adds the controls of
        // port 1 to its own (0x810010b4, 0x81001b98), and a port without a controller reads as untouched (0x81001a88).
        if(!r[1]||r[2]-1u>63u){result=0x80340001u;}
        else if(r[0]&&!kernel_objects->audited_model())fault(r[15],im.nid,"controller ports for this model_info are not implemented");
        else if(r[0]>(kernel_objects->genuine_dolce()?4u:0u))result=0x80340001u;
        else{
        const bool connected=r[0]<2;
        uint32_t samples=1;
        if(n=="sceCtrlReadBufferPositive"||n=="sceCtrlReadBufferPositive2"){
            // 0x810032c4 and 0x8100449c, which share the count of a port: waits until the process has a sample that it did not read, one per vblank, then returns the newest.
            poll();const uint64_t tick=microseconds/16667;auto& seen=kernel_objects->processes.at(int(process_id(*this,c))).controls_read;
            if(seen>tick){auto& thread=threads.at(current);thread.wake=(tick+1)*16667;thread.state=Thread::waiting;c.exclusive=false;service_redirected=true;return true;}
            samples=seen?uint32_t(std::min<uint64_t>(r[2],tick+1-seen)):1;seen=tick+1;ptr(r[1],samples*32,true);
        }
        if(kernel_objects->ctrl_remapping_enabled)fault(r[15],im.nid,"enabled controller remapping is not implemented");poll();auto a=r[1];std::memset(ptr(a,32,true),0,32);write(a,uint32_t(microseconds),4);write(a+4,uint32_t(microseconds>>32),4);
        // Ctrl 3.74 0x81001934: the muted owner keeps key bit 17 alone.
        const auto& k=*kernel_objects;
        // Ctrl 3.74 0x8100142c drops the PS button from every program's buffer. ScePower hides START from
        // the others while PS is held (0x81000d6c, ksceCtrlUpdateMaskForNonShell).
        uint32_t visible=connected?buttons&~0x10000u:0;
        if(k.ps_button.start_hidden&&int(process_id(*this,c))!=k.shell_pid)visible&=~8u;
        // 0x81001904..0x810016ae still samples for the processes without the input, marked as intercepted
        // (bit 16), and 0x810040cc hides their keys.
        const int owner=k.input_owner();const bool owns=owner==int(process_id(*this,c));
        uint32_t keys=owner!=-1&&!owns?0x10000u|(visible&0x20000u):owns&&k.foreground[6]?visible&0x20000u:visible;
        // 0x810017fc applies a waiting intercept once every button is up. While the owner intercepts (bit 31 of the
        // sample) only the extended reads, which Paf uses inside a game's common dialog, see its keys: the others report
        // them as intercepted (0x810041aa, 0x81004dfa). Until an intercept starts both report that (bit 25, 0x810041b8).
        if(owns&&!k.foreground[6]){
            auto& process=kernel_objects->processes.at(owner);
            if(process.pending_button_intercept&&!buttons)process.button_intercept=*std::exchange(process.pending_button_intercept,{});
            if(process.pending_button_intercept.value_or(false))keys|=0x10000u;
            else if(process.button_intercept&&n!="sceCtrlPeekBufferPositiveExt2")keys=0x10000u|(keys&0x20000u);
        }
        write(a+8,n=="sceCtrlPeekBufferPositive"||n=="sceCtrlReadBufferPositive"?keys:(keys&~0x300u)|((keys&0x300u)<<2),4);
        // Ctrl 3.74 0x81003f84: the digital mode reports centred sticks. Modes 1 and 2 read two calibrations of the same
        // position, which are equal in the oldest sample formats (0x8100266a). 0x8100168a also centres them for the muted
        // owner and for a system program that waits for its first turn with the controls; hidden keys do not (0x810040cc).
        const auto& reader=k.processes.at(int(process_id(*this,c)));
        const uint32_t mode=n=="sceCtrlPeekBufferPositiveExt2"?reader.extended_sampling_mode:uint32_t(sampling_mode);
        const bool centred=!connected||!mode||(owns&&k.foreground[6])||
            (owner!=-1&&!owns&&!reader.owned_input&&is_system_program(*this,c,im.nid));
        for(unsigned j=0;j<4;j++)write(a+12+j,centred?128:k.sticks[j],1);
        input_reads++;input_nonzero_reads+=buttons!=0;seen_buttons|=buttons;result=samples;
        // shortcut: the controls are sampled when they are read, so older samples repeat the newest with their own times.
        for(uint32_t older=1;older<samples;older++){
            const auto at=a+32*older;const uint64_t time=microseconds-16667ull*(samples-1-older);
            std::memcpy(ptr(at,32,true),ptr(a,32),32);write(at,uint32_t(time),4);write(at+4,uint32_t(time>>32),4);
        }
        if(samples>1){const uint64_t time=microseconds-16667ull*(samples-1);write(a,uint32_t(time),4);write(a+4,uint32_t(time>>32),4);}}}
    else if(im.library==0xf8dc61a3u&&im.nid==0x1dfe7698u){
        // AudioIn 3.74 0x81004684: commands 1 and 2 return the updated
        // flags at 0x8100e058 (atomic OR/AND). Other arguments pass through.
        auto& flags=kernel_objects->audio_in_flags;
        if(r[0]==1)flags|=1u;
        else if(r[0]==2)flags&=~1u;
        result=r[0]==1||r[0]==2?flags:r[0];
    }
    else if(n=="sceAudioOutOpenPort"||n=="sceAudioOutOpenExtPort"||n=="sceAudioOutSetConfig"){
        auto& ports=static_cast<Host*>(host)->audio;
        const int pid=int(process_id(*this,c));
        Host::AudioPort* h=nullptr;
        uint32_t port=r[0];
        if(n=="sceAudioOutOpenPort"){
            // SceAudio 3.74 0x81000fb0: r0 type, r1 frames, r2 rate, r3 mode.
            // MAIN (0) takes the highest free of eight slots, ID = slot (0x810010ea..11a8,
            // 0x810012ce..1332); BGM (1) and VOICE (2) own one port each, ID = (index + 1) << 8
            // with indices 0 and 1 (0x810006a0, 0x81000692, 0x8100123e..1244).
            static constexpr uint32_t rates[]{48000,44100,32000,24000,22050,16000,12000,11025,8000};
            const uint32_t mode=r[3]&0xffu;
            auto busy=[&](uint32_t id){return ports.contains({pid,id});};
            port=0;
            if((r[1]&0x3fu)||r[1]-1u>0xffbfu)result=0x80260006u;
            else if(r[0]>3)result=0xc026000au;
            else if(r[0]==3)fault(r[15],r[0],"audio port type 3 depends on AcMgr and is not audited");
            else if(r[0]==0&&r[2]!=48000)result=0x80260008u;
            else if(r[0]==0){
                for(uint32_t slot=8;slot--&&!port;)if(!busy(slot))port=slot|0x80000000u;
                if(!port)result=0x80260005u;
                else if(mode>1){result=0x80260007u;port=0;}
            }
            else if(std::find(std::begin(rates),std::end(rates),r[2])==std::end(rates)){
                if(r[2]==44184)fault(r[15],r[2],"AcMgr-dependent audio rate is not audited");
                result=0x80260008u;
            }
            else if(mode>1)result=0x80260007u;
            else if(busy(r[0]<<8))result=0x80260005u;
            else port=(r[0]<<8)|0x80000000u;
            if(!port)return true;
            port&=0x7fffffffu;
            h=&ports[{pid,port}];
        }
        else if(n=="sceAudioOutOpenExtPort"){
            // 0x81001338: r0 frames, r1 mode. The one extended port of a process is the ninth MAIN slot, at 48000 Hz.
            const uint32_t mode=r[1]&0xffu;
            if((r[0]&0x3fu)||r[0]-1u>0xffbfu){result=0x80260006u;return true;}
            if(ports.contains({pid,8})){result=0x80260005u;return true;}
            if(mode>1){result=0x80260007u;return true;}
            r[1]=r[0];r[2]=48000;r[3]=mode;port=8;h=&ports[{pid,port}];
        }
        else{
            const auto found=ports.find({pid,port});
            if(found==ports.end()||!found->second.stream.opened())fault(r[15],im.nid,"unknown audio port");
            h=&found->second;
        }
        const bool open=n!="sceAudioOutSetConfig";
        auto frames=r[1]==~0u?h->frames:r[1],rate=r[2]==~0u?h->rate:r[2],channels=open?(r[3]&0xffu)+1:r[3]==~0u?h->channels:r[3]+1;
        if(frames<64||frames>65472||frames%64||channels<1||channels>2||rate<8000||rate>48000)fault(r[15],im.nid,"unsupported audio configuration");
        if(h->stream.opened()){drain_audio(*this,*h);h->stream.close();}
        if(!h->stream.open(rate))fault(r[15],im.nid,"host audio playback device unavailable");
        h->frames=frames;h->rate=rate;h->channels=channels;
        result=open?port:0;
    }
    else if(n=="sceAudioOutGetAdopt"){
        // SceAudio 3.74 0x81002168: whether the caller holds the MAIN (0), BGM (1) or VOICE (2) port type.
        // Type 3 is VOICE for non-game programs only; a closed port may be adopted.
        if(r[0]>3||(r[0]==3&&!(program_capabilities(*this,c,im.nid)&0x50)))result=0xc026000au;
        else result=audio_adopted(*kernel_objects,int(process_id(*this,c)),r[0]?std::min(r[0],2u)<<8:0u);
    }
    else if(n=="sceAudioOutSetEffectType"||n=="sceAudioOutSetAlcMode"){
        // SceAudio 3.74 0x810030a4 stores one of five equalizer words for the BGM port, type 0 being the flat
        // 0x03333333 every port opens with (0x810011ea); 0x81003070 stores its automatic level control mode.
        // With both at 0 the mixer copies the samples unchanged (0x8100301c).
        if(r[0]>(n=="sceAudioOutSetAlcMode"?1u:4u))result=0x80260200u;
        else if(r[0])fault(r[15],r[0],"audio equalizer types and level control other than 0 are not implemented");
    }
    else if(n=="sceAudioOutSetVolume"){
        const auto found=static_cast<Host*>(host)->audio.find({int(process_id(*this,c)),r[0]});
        if(found==static_cast<Host*>(host)->audio.end()||!found->second.stream.opened()||(r[1]&~3u))fault(r[15],im.nid,"invalid audio volume request");
        auto h=&found->second;
        for(int j=0;j<2;j++)if(r[1]&(1u<<j)){auto v=read(r[2]+j*4,4);if(v>32768)fault(r[15],im.nid,"volume outside supported range");h->volume[j]=int(v);}
        // Guest port gain is applied to its PCM; never change the host device volume.
    }
    else if(im.library==0x438bb957u&&im.nid==0x9a5370c4u){
        // sceAudioOutGetRestSample, SceAudio 3.74 0x810023a8: the samples still to play, with the block that waits.
        const uint32_t type=(r[0]>>8)&0xff;
        const auto found=static_cast<Host*>(host)->audio.find({int(process_id(*this,c)),r[0]});
        if(type>2)result=0x8026000au;
        else if(!type&&(r[0]&0xff)>8)result=0x80260003u;
        else if(found==static_cast<Host*>(host)->audio.end()||!found->second.stream.opened())result=0xc0260001u;
        else{
            auto& h=found->second;
            if(audio_playing(h)){
                // play_audio sets the deadline two seconds after the end of the block.
                const auto left=std::chrono::duration<double>(h.deadline-std::chrono::steady_clock::now()).count()-2;
                result=uint32_t(std::clamp(left*h.rate,1.0,double(h.frames)));
            }
            if(h.waiter)result+=h.frames;
        }
    }
    else if(n=="sceAudioOutOutput"||n=="sceAudioOutReleasePort"){
        const auto found=static_cast<Host*>(host)->audio.find({int(process_id(*this,c)),r[0]});
        if(found==static_cast<Host*>(host)->audio.end()||!found->second.stream.opened())fault(r[15],im.nid,"unknown audio port");
        auto h=&found->second;
        if(n=="sceAudioOutReleasePort"){
            drain_audio(*this,*h);
            static_cast<Host*>(host)->audio.erase(found);
        }
        else{
            if(h->waiter)fault(r[15],im.nid,"concurrent output on one audio port is not implemented");
            // shortcut: the samples are taken when the call starts, not when the port accepts them.
            if(r[1]){
                const bool adopted=audio_adopted(*kernel_objects,found->first.first,r[0]);const auto input=ptr(r[1],h->frames*h->channels*2);
                h->queued.resize(h->frames*2);
                for(unsigned frame=0;frame<h->frames;frame++)for(unsigned channel=0;channel<2;channel++){
                    const auto at=(frame*h->channels+(h->channels==1?0:channel))*2;
                    const auto sample=std::bit_cast<int16_t>(uint16_t(uint16_t(input[at])|(uint16_t(input[at+1])<<8)));
                    nonzero_pcm+=sample!=0;h->queued[frame*2+channel]=adopted?int16_t((int32_t(sample)*h->volume[channel])>>15):int16_t(0);
                }
            }
            if(audio_playing(*h)){h->waiter=current;threads.at(current).state=Thread::waiting;}
            else play_audio(*this,*h);
        }
    }
    else return false;
    return true;
}
#undef PSVN_SERVICE_LOCALS
// No wait queues, callbacks or deferred guest writes can escape the active
// process. The first unverified kernel service stops at its actual import.
static bool active_child_thread(const Machine& m,const Cpu& cpu){
    const auto& k=*m.kernel_objects;
    return scheduled_child_thread(m,k.memory_process,m.current)&& &m.threads.at(m.current).cpu==&cpu;
}
// 3.74 LibKernel module_start 0x810011f8. Reuse the same HLE and
// validate the library, NID and dispatch name before passing it the child.
// A simple thread delay stores only a wake time. run_ready restores the
// child mapping before resuming. Module completion writes the status in
// the requesting process before leaving the worker's mapping.
static bool private_child_service(const Import& im){
    // RegMgr serves the common console store. Its wrappers check the calling
    // image's system capability and copy only through the active mapping. A write
    // notifies the watching callbacks of any process (see write_callback_timeout).
    if(im.library==0xc436f916u)
        return (im.nid==0x16ddf3dcu&&im.name=="sceRegMgrGetKeyInt")||
               (im.nid==0xe188382fu&&im.name=="sceRegMgrGetKeyStr")||
               (im.nid==0x5b161504u&&im.name=="sceRegMgrGetKeys")||
               (im.nid==0x58421dd1u&&im.name=="sceRegMgrGetKeysInfo")||
               (im.nid==0x0b98d646u&&im.name=="sceRegMgrGetKeyBin")||
               (im.nid==0xd72ea399u&&im.name=="sceRegMgrSetKeyInt")||
               (im.nid==0x41d320c5u&&im.name=="sceRegMgrSetKeyStr")||
               (im.nid==0x34e550dau&&im.name=="sceRegMgrSetKeys")||
               // The caller must own the callback (see require_own_callback).
               (im.nid==0x82a4464du&&im.name=="sceRegMgrRegisterCallback")||
               (im.nid==0xa86f0a71u&&im.name=="sceRegMgrAddRegistryCallback")||
               (im.nid==0xce84fe2fu&&im.name=="sceRegMgrStartCallback")||
               (im.nid==0x282027b7u&&im.name=="sceRegMgrIsBlueScreen");
    if(im.library==0x23a10d9bu)
        return (im.nid==0xbec3f77au&&im.name=="sceRegMgrSrvGetRegion")||
               (im.nid==0xbc3fe639u&&im.name=="sceRegMgrSrvGetRegionStr");
    // GXM's client mappings and callback thread follow the selected image.
    // VSH initialization and access to a published fence retain the original
    // per-caller permission and ownership checks.
    if(im.library==0xc98aeb79u)
        return (im.nid==0xa04f5facu&&im.name=="sceGxmVshInitialize")||
               (im.nid==0x2a956594u&&im.name=="sceGxmVshSyncObjectCreate")||
               (im.nid==0x9b8fc52fu&&im.name=="sceGxmVshSyncObjectDestroy")||
               (im.nid==0xad3fe572u&&im.name=="sceGxmVshSyncObjectOpen")||
               (im.nid==0xbeb4f93du&&im.name=="sceGxmVshSyncObjectClose");
    // libgxm's internal and public target entry points share the size
    // calculation and validate any supplied block against the active PID.
    if(im.library==0x3fe654e6u)
        return (im.nid==0x88b424fbu&&im.name=="sceGxmCheckMemoryInternal")||
               (im.nid==0x5694b569u&&im.name=="sceGxmMapVertexUsseMemoryInternal")||
               (im.nid==0xd7506735u&&im.name=="sceGxmUnmapVertexUsseMemoryInternal")||
               (im.nid==0xb9391d22u&&im.name=="sceGxmMapFragmentUsseMemoryInternal")||
               (im.nid==0xc29b9b82u&&im.name=="sceGxmUnmapFragmentUsseMemoryInternal")||
               (im.nid==0xab1d9466u&&im.name=="sceGxmGetDisplayQueueThreadIdInternal")||
               (im.nid==0xb56413bbu&&im.name=="sceGxmRenderingContextIsWithinSceneInternal")||
               (im.nid==0xec82db20u&&im.name=="sceGxmIsInitializationInternal")||
               (im.nid==0x4dd98588u&&im.name=="sceGxmGetRenderTargetMemSizeInternal")||
               (im.nid==0xc8a0f04eu&&im.name=="sceGxmCreateRenderTargetInternal");
    // Every SceGxm call resolves its addresses, contexts, mappings and display queue in the active process. The rest is
    // shared by design: published fences (D22) and the programs lowered during preparation.
    if(im.library==0xf76b66bdu)return true;
    // Paf queries the console profile in its own module_start. VshBridge
    // still checks the calling SELF before returning capability bits.
    if(im.library==0xf2ff276eu)
        return (im.nid==0xb9c9c9cfu&&im.name=="sceIoSetThreadDefaultPriorityForSystem")||
               (im.nid==0x8e7e11f2u&&im.name=="_sceIoGetstat")||
               (im.nid==0xcc67b6fdu&&im.name=="_sceIoOpen")||
               (im.nid==0xfdb32293u&&im.name=="sceIoRead")||
               (im.nid==0x539fd5c4u&&im.name=="_sceIoPread")||
               (im.nid==0xa604764au&&im.name=="_sceIoLseek")||
               (im.nid==0xe6c53567u&&im.name=="_sceIoGetstatByFd")||
               (im.nid==0x1d2988f1u&&im.name=="_sceIoIoctl")||
               // Settings asks for the free space of its partitions, checked against the caller's own access level.
               (im.nid==0x515ac017u&&im.name=="_sceIoDevctl")||
               (im.nid==0x34efd876u&&im.name=="sceIoWrite")||
               (im.nid==0x9654094bu&&im.name=="_sceIoPwrite")||
               (im.nid==0x49252b9bu&&im.name=="sceIoLseek32")||
               (im.nid==0x16512f59u&&im.name=="sceIoSyncByFd")||
               (im.nid==0x3e98e422u&&im.name=="sceIoFlockForSystem")||
               (im.nid==0xe0be2a30u&&im.name=="_sceIoChstatByFd")||
               (im.nid==0x8f1acc32u&&im.name=="_sceIoMkdir")||
               (im.nid==0x78955c65u&&im.name=="_sceIoRemove")||
               (im.nid==0x4912f748u&&im.name=="_sceIoRename")||
               (im.nid==0x5dd867f7u&&im.name=="_sceIoSync")||
               (im.nid==0xe6e614b5u&&im.name=="_sceIoDopen")||
               (im.nid==0x8713d662u&&im.name=="_sceIoDread")||
               (im.nid==0x422a221au&&im.name=="sceIoDclose")||
               (im.nid==0xc70b8886u&&im.name=="sceIoClose");
    // SceError keeps one history for the console and copies through the caller's own buffers.
    if(im.library==0x5cd2cad1u)
        return im.nid==0xf16df981u|| // _sceErrorHistoryGetError
               im.nid==0x6fbe4bdcu|| // _sceErrorHistoryUpdateSequenceInfo
               im.nid==0xc88f479eu|| // _sceErrorHistoryClearError
               im.nid==0x85747003u;  // _sceErrorGetExternalString
    // D36 resolves descriptors against the caller's process node and
    // keeps the loopback interface in the console's SceNetPs instance.
    if(im.library==0x7b13bcf7u)return im.nid==0x5ab126a7u&&im.name=="_sceSblGcAuthMgrAdhocBB224Init";
    if(im.library==0x2cbed2c6u)
        return (im.nid==0xea0c1b71u&&im.name=="sceNetSyscallControl")||
               (im.nid==0x81a120beu&&im.name=="sceNetSyscallSocket")||
               (im.nid==0x310f0725u&&im.name=="sceNetSyscallIoctl")||
               (im.nid==0x1ebc2e28u&&im.name=="sceNetSyscallClose")||
               (im.nid==0x8c3fbc87u&&im.name=="sceNetSyscallIcmConnect")||
               (im.nid==0x878274ceu&&im.name=="sceNetSyscallGetIfList");
    if(im.library==0x0b351269u)return im.nid==0x347c1bdbu&&im.name=="sceRegMgrSystemParamGetInt";
    if(im.library==0x35c5acd4u)
        return (im.nid==0x9b38eaecu&&im.name=="vshKernelCheckModelCapability")||
               (im.nid==0x334e9fd3u&&im.name=="vshMotionNoiseFilterIsAvailable")||
               // Console profile queries.
               (im.nid==0xb0132625u&&im.name=="vshCtrlGetActiveControllerPort")||
               (im.nid==0x58ba5a8du&&im.name=="vshIdStorageLookup")||
               (im.nid==0xe493eff4u&&im.name=="vshSysconIsIduMode")||
               (im.nid==0x32d0951du&&im.name=="vshSysconIsMCEmuCapable")||
               (im.nid==0x31aacdd2u&&im.name=="vshSblQafMgrIsAllowSystemAppDebug")||
               (im.nid==0x74311638u&&im.name=="_vshKernelGetCompiledSdkVersionByPid")||
               (im.nid==0x9dfa6d33u&&im.name=="_vshSblSsGetNvsData")||
               (im.nid==0xaf6a2745u&&im.name=="_vshRtcGetCurrentSecureTick")||
               // Mount and error events belong to their creator; the mount points are the console's.
               (im.nid==0x025ad398u&&im.name=="vshIoCreateMountEvent")||
               (im.nid==0x3c522c35u&&im.name=="_vshIoMount")||
               (im.nid==0x35bc26acu&&im.name=="vshIoUmount")||
               (im.nid==0x57f63369u&&im.name=="vshIoDeleteMountEvent")||
               (im.nid==0x0d2a63ddu&&im.name=="vshIoCreateErrorEvent")||
               (im.nid==0x86ebb9fdu&&im.name=="vshIoDeleteErrorEvent")||
               (im.nid==0x06ad7cbbu&&im.name=="vshSblUtMgrHasComTestFlag")||
               (im.nid==0x4a004b05u&&im.name=="vshSblUtMgrHasStoreFlag")||
               (im.nid==0x27216a82u&&im.name=="vshSblAimgrIsCEX")||
               (im.nid==0xbafac501u&&im.name=="vshSblAimgrIsDEX")||
               (im.nid==0x3bbd5935u&&im.name=="vshSblAimgrIsTool")||
               (im.nid==0x2c28b1b0u&&im.name=="vshSblAimgrIsDolce")||
               // The console clock and its formats are shared; VshBridge checks each caller.
               (im.nid==0xc4ddac72u&&im.name=="_vshRtcSetCurrentTick")||
               (im.nid==0xe35889ffu&&im.name=="vshRtcSetConf")||
               (im.nid==0xba0385a2u&&im.name=="_vshAppMgrSystemParamDateTimeSetConf");
    // SblSsMgr's cached QA flags belong to the console.
    if(im.library==0x756b7e89u)
        return (im.nid==0x66843305u&&im.name=="sceSblQafMgrIsAllowAllDebugMenuDisplay")||
               (im.nid==0xc456212du&&im.name=="sceSblQafMgrIsAllowLimitedDebugMenuDisplay")||
               (im.nid==0xa156bbd2u&&im.name=="sceSblQafMgrIsAllowMinimumDebugMenuDisplay")||
               (im.nid==0xb5621615u&&im.name=="sceSblQafMgrIsAllowNonQAPup")||
               (im.nid==0xf45aa706u&&im.name=="sceSblQafMgrIsAllowRemoteSysmoduleLoad")|| // ss_mgr 0x810007e4: a QA flag
               (im.nid==0x72168c6eu&&im.name=="sceSblQafMgrIsAllowNpFullTest")||
               (im.nid==0xa9ebcbacu&&im.name=="sceSblQafMgrIsAllowNpTest");
    // The radio belongs to the console; its two listeners are callbacks of the calling thread.
    if(im.library==0x22821ea3u)
        return im.nid==0x70af9bd6u||im.nid==0xdbe8aef2u||im.nid==0x826dc04fu||im.nid==0xaa2e46f6u;
    // The console clock, its time zone and network offsets are shared; results go to the active mapping.
    if(im.library==0x3503487eu)
        return (im.nid==0x247ee33bu&&im.name=="_sceRtcGetCurrentTick")||
               (im.nid==0x41a6c861u&&im.name=="_sceRtcGetCurrentClockLocalTime")||
               (im.nid==0x24947354u&&im.name=="_sceRtcGetCurrentClock")||
               (im.nid==0x258be8ecu&&im.name=="sceRtcGetAccumulativeTime")||
               (im.nid==0x4c7ed349u&&im.name=="_sceRtcFormatRFC2822LocalTime")||
               (im.nid==0x7ee2cbefu&&im.name=="_sceRtcFormatRFC3339")||
               (im.nid==0x4836474du&&im.name=="_sceRtcFormatRFC3339LocalTime")||
               (im.nid==0x0fc8ac41u&&im.name=="_sceRtcConvertLocalTimeToUtc")||
               (im.nid==0x1e61dda4u&&im.name=="_sceRtcConvertUtcToLocalTime")||
               (im.nid==0x06f734feu&&im.name=="_sceRtcGetCurrentNetworkTick")||
               (im.nid==0x76efa8feu&&im.name=="_sceRtcGetCurrentAdNetworkTick")||
               (im.nid==0xbf639b21u&&im.name=="_sceRtcGetCurrentDebugNetworkTick")||
               (im.nid==0x3ba820e5u&&im.name=="_sceRtcGetCurrentGpsTick")||
               (im.nid==0xc17ea809u&&im.name=="_sceRtcGetCurrentRetainedNetworkTick");
    if(im.library==0xeaed1616u)
        return (im.nid==0xb4c5ef9eu&&im.name=="_sceKernelLoadModule")||
               (im.nid==0xf5798c7cu&&im.name=="sceKernelGetModuleIdByAddr")||
               (im.nid==0x36585dafu&&im.name=="sceKernelGetModuleInfo")||
               (im.nid==0x5182e212u&&im.name=="sceKernelGetSystemSwVersion")||
               (im.nid==0x60647592u&&im.name=="_sceKernelLoadStartModule")||
               (im.nid==0x72cd301fu&&im.name=="_sceKernelStartModule")||
               (im.nid==0x086867a8u&&im.name=="_sceKernelStopModule")||
               (im.nid==0x8e4a7716u&&im.name=="_sceKernelUnloadModule")||
               (im.nid==0x86eaea0au&&im.name=="_sceKernelStopUnloadModule");
    if(im.library==0x03fcf19du)
        return (im.nid==0x2399bf45u&&im.name=="sceSysmoduleLoadModuleInternal")||
               (im.nid==0xc3c26339u&&im.name=="sceSysmoduleLoadModuleInternalWithArg")||
               (im.nid==0x79a0160au&&im.name=="sceSysmoduleLoadModule")||
               (im.nid==0x31d87805u&&im.name=="sceSysmoduleUnloadModule")||
               (im.nid==0xff206b19u&&im.name=="sceSysmoduleUnloadModuleInternal")||
               (im.nid==0xa2f40c4cu&&im.name=="sceSysmoduleUnloadModuleInternalWithArg")||
               (im.nid==0x53099b7au&&im.name=="sceSysmoduleIsLoaded")||
               (im.nid==0x09a4af1du&&im.name=="sceSysmoduleIsLoadedInternal");
    if(im.library==0x2dd91812u)
        return (im.nid==0x2252890cu&&im.name=="sceKernelPowerTick")||
               (im.nid==0x03a48771u&&im.name=="sceKernelGetProcessTitleId")||
               (im.nid==0xe5aa625cu&&im.name=="sceKernelGetStdout")||
               (im.nid==0xc1727f59u&&im.name=="sceKernelGetStdin")||
               (im.nid==0xfa5e3adau&&im.name=="sceKernelGetStderr")||
               (im.nid==0x0039be45u&&im.name=="sceKernelLibcTime")||
               (im.nid==0x4b879059u&&im.name=="sceKernelLibcGettimeofday")||
               (im.nid==0x890bdc39u&&im.name=="sceKernelLibcMktime")||
               (im.nid==0x94f041edu&&im.name=="sceKernelLibcLocaltime_r")||
               (im.nid==0xbca437cdu&&im.name=="sceKernelLibcGmtime_r")||
               (im.nid==0x9e45da09u&&im.name=="sceKernelLibcClock")||
               (im.nid==0x2d635a00u&&im.name=="sceKernelGetExtraTty")||
               (im.nid==0x56c2e8ffu&&im.name=="_sceKernelRegisterLibkernelAddresses")||
               (im.nid==0x2f73d72fu&&im.name=="_sceKernelGetTimer5Reg")||
               (im.nid==0x2be3e066u&&im.name=="sceKernelGetProcessParam")||
               (im.nid==0xc053dc6bu&&im.name=="_sceKernelExitProcessForUser")||
               (im.nid==0xec8ddaadu&&im.name=="sceKernelCDialogSetLeaseLimit")||
               (im.nid==0xdb4cc1d0u&&im.name=="sceKernelCDialogSessionClose")||
               (im.nid==0x143bc4d6u&&im.name=="sceKernelIsCDialogAvailable")||
               (im.nid==0xce0f02f0u&&im.name=="sceKernelIsGameBudget")||
               (im.nid==0x7aa73378u&&im.name=="sceKernelPowerLock")||
               (im.nid==0x466c0cbdu&&im.name=="sceKernelPowerUnlock");
    // DriverUser reads the shared motion state. Its lwmutex work areas
    // and UID lookup belong to the selected address space.
    if(im.library==0x37fe725au)
        return (im.nid==0xa2cb322fu&&im.name=="sceKernelGetModelForCDialog")||
               (im.nid==0x832b4a65u&&im.name=="sceKernelGetSubbudgetInfo")||
               (im.nid==0xb9d5ebdeu&&im.name=="sceKernelAllocMemBlock")||
               (im.nid==0x87cc580bu&&im.name=="sceKernelGetFreeMemorySize")||
               (im.nid==0xa91e15eeu&&im.name=="sceKernelFreeMemBlock")||
               (im.nid==0xb680e3a0u&&im.name=="sceKernelCloseMemBlock")||
               (im.nid==0x8eb8dfbbu&&im.name=="sceKernelOpenMemBlock")||
               im.nid==0xa33b99d1u|| // sceKernelFindMemBlockByAddr
               im.nid==0x4010ad65u||im.nid==0x1453a5e5u|| // sceKernelGetMemBlockInfoByAddr, sceKernelIsPSVitaTV
               (im.nid==0xb8ef5818u&&im.name=="sceKernelGetMemBlockBase");
    if(im.library==0xdb18bb68u)return im.nid==0x50f2f2aau; // _sceUlobjMgrRegisterLibultProtocolRevision
    // The decoders and the memory of the codecs belong to the calling process.
    if(im.library==0xe1825f41u)return true; // SceNgsInternal: every object belongs to the calling process
    if(im.library==0xa166c96eu)
        return im.nid==0x780a3ed6u||im.nid==0x4a9cda20u||im.nid==0x38fe5c91u||im.nid==0x5c548173u||im.nid==0x7f5dd597u||im.nid==0x914cc7a7u||
               im.nid==0x74a9fa86u||im.nid==0x82710faeu||im.nid==0x7aa7d478u||im.nid==0xce1ab19au||
               im.nid==0xaf9bdda7u||im.nid==0x3a8f0e2bu||im.nid==0x07b26b00u||im.nid==0x0b47ebc1u||im.nid==0x95ef1a0cu||
               im.nid==0x1fad5c13u||im.nid==0x9d576e7eu||im.nid==0xcdb74e5du||im.nid==0xd390d6e9u||im.nid==0x80c78430u;
    if(im.library==0x5c9ee5b9u)
        return im.nid==0xb0e654eeu||im.nid==0xad30912du||im.nid==0x03dcbdcau||im.nid==0x489ff965u;
    if(im.library==0x5ed8f994u)
        return (im.nid==0x2ebfc7cbu&&im.name=="_sceDisplayGetMaximumFrameBufResolution")||
               (im.nid==0x86a8e436u&&im.name=="_sceDisplayGetFrameBufInternal")||
               (im.nid==0x7a8cb78eu&&im.name=="_sceDisplaySetFrameBufInternal")||
               im.nid==0xf51523cbu|| // _sceDisplaySetFrameBuf
               // The registered callback runs in the thread that owns it.
               (im.nid==0x6bdf4c4du&&im.name=="sceDisplayRegisterVblankStartCallback")||
               (im.nid==0x98436a80u&&im.name=="sceDisplayUnregisterVblankStartCallback")||
               // Waits use the caller's own frames and the common vblank grid.
               (im.nid==0x9423560cu&&im.name=="sceDisplayWaitSetFrameBuf")||
               (im.nid==0x7d9864a8u&&im.name=="sceDisplayWaitSetFrameBufMulti")||
               (im.nid==0xa08ca60du&&im.name=="sceDisplayGetRefreshRate")||
               im.nid==0xdd0a13b8u||im.nid==0xb6fde0bau|| // sceDisplayWaitVblankStartMulti, sceDisplayGetVcount
               (im.nid==0x78b41b92u&&im.name=="sceDisplayWaitVblankStartCB")||
               (im.nid==0x5795e898u&&im.name=="sceDisplayWaitVblankStart");
    // The overlay list is that of the calling process.
    if(im.library==0xe83e40a6u)return (im.nid==0xd90fc293u&&im.name=="sceFiosKernelOverlayGetList02")||
        im.nid==0x7f26d4ddu||im.nid==0xd6a4fdd6u||im.nid==0x26b9d08au; // OverlayThreadSetDisabled02, IsDisabled02, GetRecommendedScheduler02
    if(im.library==0x1843f124u)return im.nid==0xc37e818cu&&im.name=="_sceKernelGetRandomNumber";
    // The client side of a shared framebuffer works on the caller's own entry.
    if(im.library==0x32a0442eu)
        return im.nid==0xb358e1b6u||im.nid==0x819954fbu||im.nid==0x72067c6bu||im.nid==0xfc5a62b6u||im.nid==0x33da3428u;
    if(im.library==0x67e45817u)return im.nid==0x8154d696u&&im.name=="sceRegMgrUtilityGetInt";
    if(im.library==0x8af17416u)
        return (im.nid==0x19b76d11u&&im.name=="_sceAppMgrConvertVs0UserDrivePath")||
               (im.nid==0x5f22e192u&&im.name=="sceAppMgrIsNonGameProgram")||
               (im.nid==0xfff8f7f0u&&im.name=="sceAppMgrIsGameProgram")||
               // 0x81014ce4 compares the caller's own program authority.
               (im.nid==0x972ea7bau&&im.name=="sceAppMgrIsPsNowClient")||
               // 0x81008050 changes only the caller's own running entry.
               (im.nid==0xf6b093bcu&&im.name=="_sceAppMgrSetBgmProxyApp")||
               (im.nid==0xafceab96u&&im.name=="sceAppMgrAcquireBgmPort")||
               (im.nid==0x44ec36fau&&im.name=="sceAppMgrAcquireBgmPortForMusicPlayer")||
               (im.nid==0xaaed7419u&&im.name=="sceAppMgrAcquireBgmPortWithPriority")||
               (im.nid==0xf3717e37u&&im.name=="sceAppMgrReleaseBgmPort")||
               // AppMgr 3.74 0x81009cec has no caller check and reads only the shell slots.
               (im.nid==0xc648ea9bu&&im.name=="sceAppMgrIsPidShellAndCrashed")||
               // 0x81012324 and 0x8101b4c0 look up the caller's own application slot; the status needs the system attribute.
               (im.nid==0x258c3e3cu&&im.name=="_sceAppMgrGetAppParam")||
               (im.nid==0x210c0046u&&im.name=="__sceAppMgrGetAppState")||
               (im.nid==0x7240375bu&&im.name=="_sceAppMgrReceiveSystemEvent")||
               (im.nid==0xeefbc756u&&im.name=="_sceAppMgrGetBootParam")||
               (im.nid==0x79689a1du&&im.name=="_sceAppMgrSaveDataSlotInit")||
               // Slots of the caller's own savedata0: (0x81033610..0x81033760).
               (im.nid==0xc48833aau&&im.name=="_sceAppMgrSaveDataSlotCreate")||
               (im.nid==0xaa5b3a37u&&im.name=="_sceAppMgrDrmOpen")||
               (im.nid==0xe4ce4a0cu&&im.name=="_sceAppMgrDrmClose")||
               (im.nid==0x191cf6b1u&&im.name=="_sceAppMgrSaveDataSlotDelete")||
               (im.nid==0x0e216486u&&im.name=="_sceAppMgrSaveDataSlotSetParam")||
               (im.nid==0x74d789e2u&&im.name=="_sceAppMgrSaveDataSlotGetParam")||
               (im.nid==0x030c0ca4u&&im.name=="_sceAppMgrSaveDataSlotSetStatus")||
               (im.nid==0xaf8258d4u&&im.name=="_sceAppMgrSaveDataSlotGetStatus")||
               (im.nid==0xb81777b7u&&im.name=="_sceAppMgrSaveDataDataSave")||
               (im.nid==0x84b138bfu&&im.name=="_sceAppMgrGetUserDirPath")||
               (im.nid==0x0c49659eu&&im.name=="_sceAppMgrWorkDirMount")||
               (im.nid==0x15d7ca34u&&im.name=="_sceAppMgrCheckRifGD")|| // reads the licence files of the console
               (im.nid==0xffca54e0u&&im.name=="_sceAppMgrUmount")|| // of the caller's own mounts
               (im.nid==0xd366aa44u&&im.name=="sceAppMgrSaveSafeMemory")||
               (im.nid==0xfaf3daaau&&im.name=="sceAppMgrLoadSafeMemory")||
               (im.nid==0xbf4213a3u&&im.name=="_sceAppMgrGetStatusByAppId")||
               // Resolves through the caller's own overlays.
               (im.nid==0x9fb3e2c8u&&im.name=="_sceAppMgrGetRawPath")||
               (im.nid==0x454eb183u&&im.name=="_sceAppMgrGameDataMount")||
               (im.nid==0xdc7f8de5u&&im.name=="_sceAppMgrAppParamGetInt")||
               (im.nid==0x46998afcu&&im.name=="_sceAppMgrGetStatusByName")||
               (im.nid==0xf42e27adu&&im.name=="_sceAppMgrSendNotificationRequest")||
               (im.nid==0x3eeec172u&&im.name=="_sceAppMgrReceiveEventNum")||
               (im.nid==0xa90546f4u&&im.name=="_sceAppMgrReceiveEvent")||
               (im.nid==0xeb318002u&&im.name=="_sceAppMgrDestroyAppByName")||
               (im.nid==0xdc2f23e0u&&im.name=="_sceAppMgrLoadExec")||
               (im.nid==0x54368a0bu&&im.name=="sceAppMgrDestroyAppByAppId")||
               (im.nid==0x37e94672u&&im.name=="_sceAppMgrGetRecommendedScreenOrientation")||
               (im.nid==0x10e23253u&&im.name=="_sceAppMgrSetShellScreenOrientation")||
               (im.nid==0x75876896u&&im.name=="sceAppMgrSetRecommendedScreenOrientationActivated")||
               (im.nid==0xad9022a1u&&im.name=="sceAppMgrSetInfobarState")||
               (im.nid==0xd6758b4eu&&im.name=="sceAppMgrSetInfobarStateForCommonDialog")||
               (im.nid==0xef34ca42u&&im.name=="_sceAppMgrAppParamGetString");
    if(im.library==0x438bb957u)
        return (im.nid==0x5bc341e4u&&im.name=="sceAudioOutOpenPort")||
               (im.nid==0x6184b939u&&im.name=="sceAudioOutOpenExtPort")||
               (im.nid==0x64167f11u&&im.name=="sceAudioOutSetVolume")||
               (im.nid==0x02db3f5fu&&im.name=="sceAudioOutOutput")||
               im.nid==0x9a5370c4u|| // sceAudioOutGetRestSample
               (im.nid==0x12fb1767u&&im.name=="sceAudioOutGetAdopt")||
               (im.nid==0xb41facceu&&im.name=="sceAudioOutSetEffectType")||
               (im.nid==0x940ce469u&&im.name=="sceAudioOutSetAlcMode")||
               (im.nid==0x69e2e6b5u&&im.name=="sceAudioOutReleasePort");
    // Per-caller power preferences and owner-checked notifications.
    if(im.library==0x1082da7fu)
        return (im.nid==0x3ce187b6u&&im.name=="scePowerSetConfigurationMode")|| // the caller's own clock requests
               (im.nid==0x04b7766eu&&im.name=="scePowerRegisterCallback")||
               (im.nid==0xdfa8baf8u&&im.name=="scePowerUnregisterCallback")||
               (im.nid==0xdb62c9cfu&&im.name=="scePowerCancelRequest")||
               (im.nid==0x1b04a1d6u&&im.name=="scePowerGetGpuClockFrequency")||
               // The supply and the charge belong to the console.
               (im.nid==0x87440f5eu&&im.name=="scePowerIsPowerOnline")||
               (im.nid==0x2085d15du&&im.name=="scePowerGetBatteryLifePercent");
    if(im.library==0xa84bde8au)return im.nid==0xfcd31220u; // the state of the USB bus, for system programs
    // Device subscriptions translate the requesting thread or callback
    // back to the registering PID. Only its thread can dispatch a hint.
    if(im.library==0xe23fad62u)
        return (im.nid==0x743a066fu&&im.name=="sceHidKeyboardRegisterEnumHintCallback")||
               (im.nid==0x8068d61eu&&im.name=="sceHidKeyboardUnregisterEnumHintCallback")||
               (im.nid==0x1c740a7au&&im.name=="sceHidKeyboardRegisterReadHintCallback")||
               (im.nid==0xf73c5fbau&&im.name=="sceHidKeyboardUnregisterReadHintCallback")||
               (im.nid==0x34bdfaceu&&im.name=="sceHidKeyboardEnumerate")||
               (im.nid==0x5d727742u&&im.name=="sceHidKeyboardSetIntercept")||
               (im.nid==0xcda9d24cu&&im.name=="sceHidKeyboardGetIntercept");
    if(im.library==0x9785db68u)
        return (im.nid==0xa23fb154u&&im.name=="sceBtRegisterCallback")||
               (im.nid==0x605ef71fu&&im.name=="sceBtUnregisterCallback")||
               (im.nid==0x9d619f35u&&im.name=="sceBtGetConfiguration")||
               (im.nid==0x26bac23du&&im.name=="sceBtReadEvent")||
               (im.nid==0x9b1f2964u&&im.name=="sceBtSetConfiguration");
    // The console's single audio and video configuration.
    if(im.library==0x79e0f03fu)
        return (im.nid==0x1dd86805u&&im.name=="sceAVConfigHdmiGetMonitorInfo")||
               (im.nid==0x0de7ceabu&&im.name=="sceAVConfigHdmiSetOutScalingRatio");
    // Ordinary handheld input. Touch rings belong to the current PID.
    if(im.library==0xd197e3c7u)
        return (im.nid==0xa497b150u&&im.name=="sceCtrlSetSamplingMode")||
               (im.nid==0xb1dc4378u&&im.name=="sceCtrlSetSamplingModeExt")||
               (im.nid==0xbd27f830u&&im.name=="sceCtrlGetSamplingModeExt")||
               (im.nid==0x0a06b7e4u&&im.name=="sceCtrlRegisterBdRMCCallback")||
               (im.nid==0x103eb2b0u&&im.name=="sceCtrlUnregisterBdRMCCallback")||
               (im.nid==0x324f1b66u&&im.name=="sceCtrlGetControllerPortInfo")||
               (im.nid==0x433d71f4u&&im.name=="sceCtrlSetButtonIntercept")||
               (im.nid==0x6fafad05u&&im.name=="sceCtrlGetButtonIntercept")||
               (im.nid==0x860bf292u&&im.name=="sceCtrlPeekBufferPositiveExt2")||
               (im.nid==0xc4226a3eu&&im.name=="sceCtrlReadBufferPositive2")||
               (im.nid==0x67e7ab83u&&im.name=="sceCtrlReadBufferPositive")||
               (im.nid==0xa9c3ced6u&&im.name=="sceCtrlPeekBufferPositive")||
               (im.nid==0x15f81e8cu&&im.name=="sceCtrlPeekBufferPositive2");
    if(im.library==0x3e4f4a81u)
        return (im.nid==0x04440622u&&im.name=="sceTouchPeekRegion")||
               (im.nid==0xff082df0u&&im.name=="sceTouchPeek")||
               (im.nid==0x169a1d58u&&im.name=="sceTouchRead")||
               (im.nid==0xb18370c2u&&im.name=="sceTouchEnableTouchForce")||
               (im.nid==0x41194411u&&im.name=="sceTouchDisableTouchForce")||
               (im.nid==0x10a2ca25u&&im.name=="sceTouchGetPanelInfo")||
               (im.nid==0xf0704cf3u&&im.name=="sceTouchGetPixelDensity")||
               (im.nid==0xbd59d652u&&im.name=="sceTouchActivateRegion")||
               (im.nid==0x6134dfbeu&&im.name=="sceTouchSetRegion")||
               (im.nid==0x2d94eaeau&&im.name=="sceTouchClearRegion")||
               (im.nid==0x08dd4c7cu&&im.name=="sceTouchSetRegionAttr")||
               (im.nid==0x609ea489u&&im.name=="sceTouchSetProcessPrivilege")||
               (im.nid==0x1b9c5d14u&&im.name=="sceTouchSetSamplingState")||
               (im.nid==0x13cdfc43u&&im.name=="sceTouchSetSamplingStateExt")||
               (im.nid==0xdc8671eau&&im.name=="sceTouchGetSamplingStateExt")||
               (im.nid==0x2cf6d7e2u&&im.name=="sceTouchPeekRegionExt");
    if(im.library==0x1f766ac7u)return (im.nid==0xe8a3e48eu&&im.name=="sceMotionDevIsReady")||dummy_motion(im);
    if(im.library==0x859a24b1u)
        return (im.nid==0xce6b49d8u&&im.name=="_sceKernelRegisterThreadEventHandler")||
               (im.nid==0xb373d8a1u&&im.name=="_sceKernelGetThreadInfo")||
               (im.nid==0xb19cf7e9u&&im.name=="sceKernelCreateCallback")||
               (im.nid==0xd469676bu&&im.name=="sceKernelDeleteCallback")||
               (im.nid==0xa4683592u&&im.name=="sceKernelNotifyCallback")||
               (im.nid==0xe53e41f6u&&im.name=="sceKernelCheckCallback")||
               (im.nid==0xbd0139f2u&&im.name=="sceKernelChangeThreadPriority")||
               (im.nid==0x15129174u&&im.name=="sceKernelChangeThreadCpuAffinityMask")||
               (im.nid==0xcc18fbaeu&&im.name=="sceKernelChangeThreadVfpException")||
               (im.nid==0x2c8ed6f0u&&im.name=="sceKernelUnregisterThreadEventHandler")||
               (im.nid==0x9c0180e1u&&im.name=="sceKernelDelayThreadCB")||
               (im.nid==0x4bb3154au&&im.name=="__sceKernelCreateLwMutex")||
               (im.nid==0x91262c5fu&&im.name=="_sceKernelDeleteLwMutex")||
               (im.nid==0x940b9ebeu&&im.name=="_sceKernelCreateLwCond")||
               (im.nid==0x75fcf058u&&im.name=="_sceKernelDeleteLwCond")||
               (im.nid==0xc37f6983u&&im.name=="_sceKernelSignalLwCond")||
               (im.nid==0x07d2584au&&im.name=="_sceKernelSignalLwCondAll")||
               (im.nid==0xea5c52f5u&&im.name=="_sceKernelWaitThreadEnd")||
               (im.nid==0xfa3d4491u&&im.name=="_sceKernelWaitThreadEndCB")||
               (im.nid==0x1bbde3d9u&&im.name=="sceKernelDeleteThread")||
               (im.nid==0x1d17decfu&&im.name=="sceKernelExitDeleteThread")||
               (im.nid==0x18c65756u&&im.name=="_sceKernelWaitLwCond")||
               (im.nid==0x9c572180u&&im.name=="_sceKernelLockLwMutex")||
               (im.nid==0x2abc41dfu&&im.name=="_sceKernelUnlockLwMutex")||
               (im.nid==0x4b675d05u&&im.name=="sceKernelDelayThread")||
               (im.nid==0xcbe235c7u&&im.name=="sceKernelOpenSema")||
               (im.nid==0xbc19f8a1u&&im.name=="sceKernelOpenEventFlag")||
               (im.nid==0x52e17182u&&im.name=="sceKernelOpenMutex")||
               (im.nid==0x76fb37e9u&&im.name=="sceKernelRegisterCallbackToEvent")||
               (im.nid==0x18462b11u&&im.name=="sceKernelUnregisterCallbackFromEvent")||
               (im.nid==0x9dcb4b7au&&im.name=="sceKernelGetProcessId")||
               (im.nid==0x9c187fadu&&im.name=="_sceKernelCreateSimpleEvent")||
               (im.nid==0x324218cdu&&im.name=="sceKernelSetEvent")||
               (im.nid==0x92667ae5u&&im.name=="_sceKernelCreateMutex")||
               (im.nid==0x2aac8bfdu&&im.name=="_sceKernelCreateMsgPipeWithLR")||
               (im.nid==0x0d76458eu&&im.name=="_sceKernelCreateSema")||
               (im.nid==0x38aa5e8eu&&im.name=="_sceKernelCreateEventFlag")||
               (im.nid==0xfce2f728u&&im.name=="_sceKernelWaitEventFlag")||
               (im.nid==0x401e0c68u&&im.name=="_sceKernelWaitEventFlagCB")||
               (im.nid==0xdab1b1c8u&&im.name=="_sceKernelPollEventFlag")||
               (im.nid==0xec94dff7u&&im.name=="sceKernelSetEventFlag")||
               (im.nid==0x4cb87ca7u&&im.name=="sceKernelClearEventFlag")||
               (im.nid==0x5840162cu&&im.name=="sceKernelDeleteEventFlag")||
               (im.nid==0xf76f3056u&&im.name=="_sceKernelCancelEventFlag")||
               (im.nid==0x7fa945adu&&im.name=="_sceKernelLockMutex")||
               (im.nid==0x72fc1f54u&&im.name=="sceKernelTryLockMutex")||
               (im.nid==0xf4ee4fa9u&&im.name=="sceKernelGetSystemTimeWide")||
               im.nid==0x47f6de49u|| // ksceKernelGetSystemTimeLow
               (im.nid==0xcc14fa59u&&im.name=="_sceKernelCreateCond")||
               (im.nid==0x040795c7u&&im.name=="_sceKernelWaitCond")||
               (im.nid==0x6ed2e2dcu&&im.name=="sceKernelSignalCond")||
               (im.nid==0x879e6ebdu&&im.name=="sceKernelDeleteCond")||
               im.nid==0xd4c367b2u||im.nid==0x50407bf4u|| // sceKernelSendSignal, _sceKernelWaitSignal
               (im.nid==0x1a372ec8u&&im.name=="sceKernelUnlockMutex")||
               (im.nid==0x0e1cb9f6u&&im.name=="sceKernelOpenMsgPipe")||
               (im.nid==0xe6b761d1u&&im.name=="sceKernelSignalSema")||
               (im.nid==0x866ef048u&&im.name=="sceKernelPollSema")||
               (im.nid==0xcb78710du&&im.name=="sceKernelDeleteMutex")||
               (im.nid==0xdb32948au&&im.name=="sceKernelDeleteSema")||
               (im.nid==0xe78bccf7u&&im.name=="sceKernelDeleteMsgPipe")||
               (im.nid==0xa2d81f9eu&&im.name=="sceKernelCloseSema")||
               (im.nid==0x9a68f547u&&im.name=="sceKernelCloseEventFlag")||
               (im.nid==0x03e23af6u&&im.name=="sceKernelCloseMutex")||
               (im.nid==0x1305a065u&&im.name=="sceKernelCloseMsgPipe")||
               (im.nid==0xc0faf6a3u&&im.name=="sceKernelCreateThreadForUser")||
               (im.nid==0xc30b1745u&&im.name=="_sceKernelStartThread")||
               (im.nid==0x45389b6bu&&im.name=="_sceKernelWaitSema")||
               (im.nid==0x03cfcf00u&&im.name=="_sceKernelTryReceiveMsgPipeVector")||
               (im.nid==0x3dd9e4abu&&im.name=="_sceKernelReceiveMsgPipeVector")||
               (im.nid==0xb3d600abu&&im.name=="_sceKernelTrySendMsgPipeVector")||
               (im.nid==0x5e65e454u&&im.name=="_sceKernelSendMsgPipeVector")||
               (im.nid==0x70e2a6d2u&&im.name=="sceKernelGetMsgPipeCreatorId");
    if(im.library==0xb07b6a3fu)return im.nid==0xbf371a98u&&im.name=="_sceKernelBacktrace";
    return im.library==0x5e8d0e22u&&im.nid==0x0c8a38e1u&&im.name=="sceKernelExitThread";
}
uint32_t(*gxm_direct_service(std::string_view name))(Machine&,Cpu&,const Import&);
bool Machine::service_call(Cpu& c){
    if(const auto& child=kernel_objects->running_child;kernel_objects->memory_process!=1&&
       (child.cpu!=&c||child.thread!=current||child.process!=kernel_objects->memory_process)&&!active_child_thread(*this,c))
        throw Fault("guest service during process image staging");
    const uint32_t address=c.r[15]&~1u;service_page(address);
    auto& site=service_sites[(address>>1)%service_sites.size()];
    if(site.address!=address){
        const auto bound=bindings.find(address);const auto found=imports.find(address);
        if(bound==bindings.end()&&found==imports.end())return false;
        site={address,bound==bindings.end()?nullptr:&bound->second,found==imports.end()?nullptr:&found->second,-1,found==imports.end()?nullptr:gxm_direct_service(found->second.name)};
    }
    if(site.bound){c.r[15]=*site.bound;return true;}
    auto& im=*site.import;const ServiceName n{im.name};auto&r=c.r;
    // Reading the host clock costs as much as the short services: after the first calls one in 16 stands for all.
    struct Account {
        Import& im;const uint64_t weight=im.calls<16?1:im.calls%16?0:16;
        const std::chrono::steady_clock::time_point start=weight?std::chrono::steady_clock::now():std::chrono::steady_clock::time_point{};
        ~Account(){im.calls++;if(weight)im.host_microseconds+=weight*uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-start).count());}
    } account{im};
    if(kernel_objects->memory_process!=1){
        if(im.child_service<0)im.child_service=private_child_service(im);
        if(!im.child_service)fault(r[15],im.nid,("child process service not audited: "+n).c_str());
        // The libnet bootstrap seed is a synchronous copy into the active image, and the process and thread
        // words are plain records. Other controls can register callbacks or affect the stack.
        if(n=="sceNetSyscallControl"&&r[1]!=0x14&&r[1]!=0x20000017u&&r[1]!=0x20000019u)fault(r[15],r[1],"child network control is not audited");
        // The active image owns the backing. D20 validates the private
        // or published main-memory option before allocating a block.
        if(n=="sceKernelAllocMemBlock"&&process_budget!=ProcessBudget::full_game&&r[1]!=0x0e20d060u&&r[1]!=0x0c20d060u&&
           r[1]!=0x0c208060u&&(r[1]!=0x09408060u||r[3]))
            fault(r[15],im.nid,"unverified child memory partition or options");
    }
    if(site.direct){
        const uint32_t result=site.direct(*this,c,im);
        c.exclusive=false;
        if(service_redirected)service_redirected=false;else{r[0]=result;r[15]=r[14];kernel_objects->direct_return=true;}
        return true;
    }
    ServiceCall call{im};
    // D39: IoFileMgr copies a user path (at most 0x400 bytes) and resolves it through FIOS (ksceIoOpenForPid ->
    // ksceFiosKernelOverlayResolveSync) before the VFS; the path services below read that copy. With no overlay or PFS
    // drive for the caller the bytes are unchanged; a null path keeps each service's own handling.
    auto& io_path=call.io_path;auto& io_terminated=call.io_terminated;
    if(n=="sceIoOpen"||n=="_sceIoOpen"||n=="_sceIoGetstat"||n=="_sceIoMkdir"||n=="_sceIoRemove"||n=="_sceIoRmdir"||n=="_sceIoSync"||n=="_sceIoRename"||
       n=="_sceIoDopen"||n=="_sceIoChstat")
        for(unsigned k=0;k<(n=="_sceIoRename"?2u:1u);k++){
            if(!r[k])continue;
            for(unsigned i=0;i<0x400;i++){auto byte=read(r[k]+i,1);if(!byte){io_terminated[k]=true;break;}io_path[k]+=char(byte);}
            if(io_terminated[k])io_path[k]=resolve_user_path(*this,c,im.nid,io_path[k]);
        }
    // A child reaches the read-only system partitions, D34 ur0 and the D45 card, the last two also through its own D39 mounts. ACMgr
    // checks its capabilities on each entry, and its descriptors are its own.
    if(kernel_objects->memory_process!=1&&im.library==0xf2ff276eu){
        bool path_service=false;
        for(unsigned k=0;k<2;k++)if(!io_path[k].empty()){
            path_service=true;VfsPath target;
            const bool audited=io_terminated[k]&&(io_path[k].starts_with("vs0:")||io_path[k].starts_with("sa0:")||io_path[k].starts_with("pd0:")||
                (!parse_vfs_path(io_path[k],target)&&(target.device=="ur0"||target.device=="ux0"||target.device=="ud0")));
            if(!audited)fault(r[15],r[k],("unverified child file path: "+io_path[k]).c_str());
        }
        const int fd=int(r[0]);
        if(!path_service&&n!="sceIoSetThreadDefaultPriorityForSystem"&&n!="_sceIoDevctl"&&!kernel_objects->asset_handles.contains(fd)&&
           !kernel_objects->writable_handles.contains(fd)&&!kernel_objects->directory_handles.contains(fd)&&
           // The process's own standard streams take writes only.
           !(n=="sceIoWrite"&&static_cast<Host*>(host)->tty[kernel_objects->memory_process].files.contains(fd)))
            fault(r[15],r[0],("unverified child file descriptor: "+n).c_str());
    }
    // Which group handles an import depends on its identity alone, so later calls ask that group first.
    static constexpr bool(Machine::*const groups[])(Cpu&,ServiceCall&){&Machine::services_modules,&Machine::services_threadmgr_objects,&Machine::services_threadmgr_scheduling,
        &Machine::services_profile,&Machine::services_network,&Machine::services_appmgr_launch,&Machine::services_appmgr_registry,&Machine::services_libkernel_io,&Machine::services_process_devices};
    const int8_t last=site.group;bool handled=last>=0&&(this->*groups[last])(c,call);
    for(size_t i=0;i<std::size(groups)&&!handled;i++)if((this->*groups[i])(c,call)){
        handled=true; // the service may have emptied the cache or reached another process's
        if(service_sites.empty())break;
        if(auto& now=service_sites[(address>>1)%service_sites.size()];now.address==address&&now.import==&im)now.group=int8_t(i);
    }
    if(!handled)fault(r[15],im.nid,("unimplemented import: "+n).c_str());
    c.exclusive=false;
    if(service_redirected){service_redirected=false;return true;}
    r[0]=call.result;r[15]=r[14];return true;
}
void Machine::call_guest(Cpu& c,uint32_t function,std::array<uint32_t,4> arguments,GuestReturn next){
    if(!function)fault(c.r[15],0,"HLE service guest callback is null");
    if(!guest_frames.emplace(current,GuestFrame{c.r,std::move(next)}).second)fault(c.r[15],function,"nested HLE guest callbacks are not implemented");
    std::copy(arguments.begin(),arguments.end(),c.r.begin());
    c.r[14]=guest_return_address;c.r[15]=function;service_redirected=true;
}
void Machine::finish_service(Cpu& c,uint32_t result){c.exclusive=false;c.r[0]=result;c.r[15]=c.r[14];service_redirected=true;}
void gxm_display_step(Machine&,Cpu&);
void Machine::dispatch(Cpu& c,unsigned budget){
    if(kernel_objects->memory_process!=1&&!active_child_thread(*this,c))throw Fault("guest dispatch during process image staging");
    struct Child {
        KernelObjects& k;const KernelObjects::RunningChild before=k.running_child;
        ~Child(){k.running_child=before;}
    } child{*kernel_objects};
    kernel_objects->running_child=kernel_objects->memory_process==1?KernelObjects::RunningChild{}:KernelObjects::RunningChild{&c,current,kernel_objects->memory_process};
    const Thread* self=nullptr;int known=0;
    while(budget&&running){
    if(!self||known!=current){const auto found=threads.find(current);self=found==threads.end()?nullptr:&found->second;known=current;}
    if(self&&self->state!=Thread::ready)return;
    if(kernel_objects->memory_process!=1&&
       (c.r[15]==0xfffffffdu||
        (c.r[15]==host_thread_address&&current!=gxm.display_thread)))
        fault(c.r[15],c.r[0],"preload thread return or callback is not audited");
    if(c.r[15]==0xfffffffdu&&threads.contains(current)){
        const int status=int(c.r[0]);
        run_thread_end_handlers(*this,c,[status](Machine& m,Cpu&){complete_thread(m,m.current,status);m.service_redirected=true;});
        service_redirected=false;budget--;continue;
    }
    // The active child check above binds both the CPU and its thread UID
    // to the selected image. Only that thread may resume its allocator.
    if(c.r[15]==guest_return_address){
        auto frame=guest_frames.find(current);
        if(frame==guest_frames.end())fault(c.r[15],0,"guest returned to the HLE callback address without a pending service");
        auto result=c.r[0];auto next=std::move(frame->second.next);
        c.r=frame->second.registers;guest_frames.erase(frame);
        next(*this,c,result);
        if(!service_redirected)fault(c.r[15],0,"HLE service continuation neither returned nor called the guest");
        service_redirected=false;
        budget--;continue;
    }
    if(c.r[15]==host_thread_address){gxm_display_step(*this,c);budget--;continue;}
    const uint32_t pc=c.r[15]&~1u;const auto owns=[pc](const Module& m){return m.execute&&pc>=m.code_base&&uint64_t(pc)<uint64_t(m.code_base)+m.code_size;};
    const auto recent=std::find_if(recent_modules.begin(),recent_modules.end(),[&](size_t index){return index<modules.size()&&owns(modules[index]);});
    auto module=recent!=recent_modules.end()?modules.begin()+ptrdiff_t(*recent):std::find_if(modules.begin(),modules.end(),owns);
    if(recent==recent_modules.end()){std::shift_right(recent_modules.begin(),recent_modules.end(),1);recent_modules[0]=size_t(module-modules.begin());}
    if(module==modules.end())fault(c.r[15],0,"AOT_MISS: no prepared module owns entry/mode");
    if(module->state==ModuleState::mapped||module->state==ModuleState::loaded||module->state==ModuleState::failed)fault(c.r[15],uint32_t(module->uid),"prepared module entry used before an original start request");
    if(kernel_objects->native_batch)fault(c.r[15],0,"nested host native dispatch is not implemented");
    auto before=c.instructions;kernel_objects->native_batch=KernelObjects::NativeBatch{size_t(module-modules.begin()),&c,before};
    // Only a service can add imports or bindings, and translated code returns here after each one.
    lend_stubs();
    auto& returned=kernel_objects->direct_return;
    // A direct GXM service changes no thread, module or stub: its caller goes on at once.
    try{do{returned=false;module->execute(*this,c,budget-unsigned(c.instructions-before));}while(returned&&c.instructions-before<budget&&owns(*module));}catch(...){lend_stubs(false);module->instructions+=c.instructions-before;kernel_objects->native_batch.reset();throw;}
    lend_stubs(false);kernel_objects->native_batch.reset();auto used=c.instructions-before;module->instructions+=used;
    if(used>budget)throw Fault("native module exceeded instruction budget");budget-=unsigned(used?used:1);
}}
// Allocate in the selected image. The owner and runnable state are published
// only after the complete stack and thread-local record exist.
// ThreadMgr 3.74 0x81001dc2..0x810021dc, at every start: registers, stack top, creation priority and
// the TLS words that LibKernel reads back: +8/+12 stack top and base, +32 current priority.
static void reset_thread(Machine& m,Thread& t){
    const uint32_t tls=t.cpu.tls;const uint64_t instructions=t.cpu.instructions;
    t.cpu=Cpu{};t.cpu.instructions=instructions;t.cpu.tls=tls;t.cpu.tpidruro=tls+0x800;
    t.cpu.r[13]=(t.stack_base+t.stack_size-16)&~15u;t.cpu.r[14]=t.link;t.cpu.r[15]=t.entry;
    t.priority=t.initial_priority;t.wake=0;
    m.write(tls+8,t.stack_base+t.stack_size,4);m.write(tls+12,t.stack_base,4);m.write(tls+32,uint32_t(t.priority),4);
}
static Thread thread_context(Machine& m,int id,uint32_t entry,uint32_t stack_size,int priority,bool guard=false,bool bare=false){
    if(m.threads.contains(id)||stack_size<4096||stack_size>16*1024*1024)throw Fault("invalid initial thread identity/stack");
    Thread t{};t.id=id;t.initial_priority=priority;t.stack_size=stack_size;
    // D42: a new thread queues behind every thread that has already run.
    t.last_run=++m.dispatches;
    if(guard){
        // 0x81006b28..6b60 reserves the stack plus one protected page.
        // Reserve a contiguous VA range before mapping its writable part.
        t.stack_base=allocate_main(m,stack_size+4096,0,true)+4096;
        m.memory.back().size=4096;m.memory.back().data.resize(4096);
        m.map(t.stack_base,stack_size,6);
    }else t.stack_base=m.allocate(stack_size);
    t.entry=entry;t.link=m.libkernel_addresses[0]?m.libkernel_addresses[0]:0xfffffffdu;
    // ThreadMgr 3.74 0x81006df2 rounds 0x800 bytes plus the main module's TLS to pages, and 0x81006ee8 copies
    // its initialized bytes from user memory to +0x800, where TPIDRURO points. A restart keeps them. Attribute bit 25
    // selects one page without them (0x81006bc6, 0x81006ed6).
    const auto tls=bare?KernelObjects::Process::TlsTemplate{}:m.kernel_objects->processes.at(m.kernel_objects->memory_process).tls_template;
    t.cpu.tls=m.allocate((tls.size+0x17ffu)&~0xfffu);reset_thread(m,t);
    if(tls.count)std::memcpy(m.ptr(t.cpu.tls+0x800,tls.count,true),m.ptr(tls.address,tls.count),tls.count);
    m.write(t.cpu.tls+4,uint32_t(id),4);
    m.write(t.cpu.tls+28,std::random_device{}(),4);
    return t;
}
int create_gxm_display_thread(Machine& m){
    auto& k=*m.kernel_objects;
    if(k.memory_process==1)return m.create_thread(Machine::host_thread_address,4096,64);
    if(!scheduled_child_thread(m,k.memory_process,m.current)||!m.gxm.initialized||m.gxm.display_thread)
        throw Fault("invalid process display queue worker");
    const int id=m.next_id++;
    auto t=thread_context(m,id,Machine::host_thread_address,4096,64,true);
    k.thread_process.emplace(id,k.memory_process);m.threads.emplace(id,std::move(t));
    return id;
}
static int create_user_thread(Machine& m,uint32_t entry,uint32_t stack_size,int priority,bool dialog,bool bare){
    auto& k=*m.kernel_objects;
    auto& process=k.processes.at(k.memory_process);
    auto& users=dialog?process.dialog_threads:process.ordinary_threads;
    if(dialog)require_dialog_space(m,stack_size+8192u);
    const auto pc=entry&~1u;
    if(std::none_of(m.modules.begin(),m.modules.end(),[pc](const Module& module){
        return pc>=module.code_base&&pc-module.code_base<module.code_size&&module.execute&&
               (module.state==ModuleState::started||module.state==ModuleState::starting);
    }))throw Fault("user thread entry outside an active AOT module");
    const int id=m.next_id++;
    auto t=thread_context(m,id,entry,stack_size,priority,true,bare);
    t.state=Thread::dormant;
    k.thread_process.emplace(id,k.memory_process);users.insert(id);m.threads.emplace(id,std::move(t));
    return id;
}
int Machine::create_thread(uint32_t entry,uint32_t stack_size,int priority,int id){
    if(kernel_objects->memory_process!=1)throw Fault("thread creation during process image staging");
    if(!id)id=next_id++;
    auto t=thread_context(*this,id,entry,stack_size,priority);
    kernel_objects->thread_process[id]=int(process_id(*this,t.cpu));threads.emplace(id,t);return id;
}
// Runs a module_start or module_stop on its own thread, with the argument bytes on its stack, while the caller waits.
static void begin_module_thread(Machine& machine,Cpu& caller,size_t index,uint32_t entry,KernelObjects::ModuleStart request){
    auto& module=machine.modules.at(index);
    const auto size=uint32_t(request.arguments.size());
    auto& k=*machine.kernel_objects;
    const int priority=initial_priority(machine,0x10000100);
    int id;
    if(k.memory_process==1)id=machine.create_thread(entry,1024*1024,priority);
    else{
        // ModuleMgr 3.74 0x810018f8..1926 with default start options: 16 KiB, or 256 KiB for a module that a game
        // loaded by path. Keep the stack, TLS and copied args in this image.
        const auto& process=k.processes.at(k.memory_process);
        const auto pc=entry&~1u;
        const bool loaded=module.state==(request.stopping?ModuleState::started:ModuleState::loaded)&&k.module_loader_process.contains(index)&&
                          k.module_loader_process.at(index)==k.memory_process;
        const bool game=process.auth_id&&game_program(*process.auth_id);
        const uint32_t stack=game&&!request.system?0x40000:0x4000;
        if((!request.system&&!loaded)||!process.auth_id||(!game&&((*process.auth_id>>32)&0xfff00000u)!=0x28000000u)||
           k.thread_process.at(request.caller)!=k.memory_process||!module.execute||
           pc<module.code_base||pc-module.code_base>=module.code_size||size>stack-16)
            machine.fault(caller.r[15],uint32_t(module.uid),"unsupported child system module start context");
        id=machine.next_id++;
        // 0x81001568 marks the module and 0x81001aec gives its threads the dialog stack and TLS types.
        const bool dialog=k.dialog_modules.contains(index);
        if(dialog)require_dialog_space(machine,stack+8192u);
        auto worker=thread_context(machine,id,entry,stack,priority,dialog);
        if(dialog)k.processes.at(k.memory_process).dialog_threads.insert(id);
        k.thread_process.emplace(id,k.memory_process);machine.threads.emplace(id,std::move(worker));
    }
    auto& cpu=machine.threads.at(id).cpu;
    if(size){cpu.r[13]=(cpu.r[13]-size)&~7u;std::memcpy(machine.ptr(cpu.r[13],size,true),request.arguments.data(),size);}
    cpu.r[0]=size;cpu.r[1]=size?cpu.r[13]:0;
    request.module=index;machine.threads.at(request.caller).state=Thread::waiting;
    machine.kernel_objects->module_starts.emplace(id,std::move(request));
}
// A demand module is loaded here: it receives its UID and its exports become reachable while
// module_start runs (ModuleMgr links a library at load, before the start). Returns whether the
// caller waits for a module_start.
static bool begin_module_start(Machine& machine,Cpu& caller,size_t index,KernelObjects::ModuleStart request){
    auto& module=machine.modules.at(index);
    if(!machine.threads.contains(machine.current)||machine.kernel_objects->module_starts.size()>=16)machine.fault(caller.r[15],module.uid,"module start caller/nesting outside supported contract");
    if(!module.uid)module.uid=machine.next_id++;
    // SceSysmodule 3.74 0x81000044: records without flag bit 5 load in ModuleMgr class 0x8000.
    if(request.system)module.load_flags=0x8000;
    if(request.dialog)machine.kernel_objects->dialog_modules.insert(index);
    if(request.return_uid)request.caller_result=uint32_t(module.uid);
    if(!module.entry){module.state=ModuleState::started;module.references=1;return false;}
    begin_module_thread(machine,caller,index,module.entry,std::move(request));
    module.state=ModuleState::starting;
    return true;
}
// ModuleMgr 3.74 0x810026bc frees the image. AOT code is bound to its prepared address, so the segments return to
// their prepared bytes: an entry into the module stops as before its load, and a later load starts from a fresh image.
static void unload_module(Machine& machine,size_t index){
    auto& module=machine.modules.at(index);
    for(const auto& segment:module.segments){
        auto* bytes=machine.ptr(segment.base,segment.size);
        if(segment.count)std::memcpy(bytes,segment.data,segment.count);
        std::memset(bytes+segment.count,0,segment.size-segment.count);
    }
    module.state=ModuleState::mapped;module.uid=0;module.load_flags=0;module.references=0;
    machine.kernel_objects->module_loader_process.erase(index);
    machine.kernel_objects->dialog_modules.erase(index);
}
static void end_module_stop(Machine& machine,size_t index,bool keep){
    if(keep)machine.modules.at(index).state=ModuleState::stopped;
    else unload_module(machine,index);
}
// Runs module_stop, then unloads the module unless the request keeps it; returns whether the caller waits for it.
static bool begin_module_stop(Machine& machine,Cpu& caller,size_t index,KernelObjects::ModuleStart request){
    auto& module=machine.modules.at(index);
    if(module.segments.empty())machine.fault(caller.r[15],uint32_t(module.uid),"module without prepared segments cannot be unloaded");
    if(!module.stop){end_module_stop(machine,index,request.keep);return false;}
    request.stopping=true;
    begin_module_thread(machine,caller,index,module.stop,std::move(request));
    module.state=ModuleState::stopping;
    return true;
}
// Releases the rest of a system-module list; returns whether a module_stop is pending.
static bool continue_system_unload(Machine& machine,Cpu& caller,KernelObjects::ModuleStart request){
    while(!request.remaining.empty()){
        const auto index=request.remaining.front();request.remaining.erase(request.remaining.begin());
        auto& module=machine.modules.at(index);
        if(module.state!=ModuleState::started||!module.references)machine.fault(caller.r[15],uint32_t(module.uid),"system module unload in this lifecycle state is not audited");
        if(--module.references)continue;
        request.stop_status=0;
        if(begin_module_stop(machine,caller,index,request))return true;
    }
    if(request.result_address)machine.write(request.result_address,request.stop_status,4);
    return false;
}
// Loads the rest of a system-module list; returns whether a module_start is pending.
static bool continue_system_load(Machine& machine,Cpu& caller,KernelObjects::ModuleStart request){
    while(!request.remaining.empty()){
        const auto index=request.remaining.front();request.remaining.erase(request.remaining.begin());
        auto& module=machine.modules.at(index);
        if(module.state==ModuleState::started){
            if(module.references>=65535)machine.fault(caller.r[15],uint32_t(module.uid),"module reference count exceeds supported range");
            module.references++;continue;
        }
        if(module.state!=ModuleState::mapped)machine.fault(caller.r[15],uint32_t(module.uid),"concurrent or failed module start requires explicit lifecycle handling");
        if(begin_module_start(machine,caller,index,request))return true;
    }
    machine.kernel_objects->system_modules.at(request.system_id).references=1;
    if(request.result_address)machine.write(request.result_address,0,4);
    return false;
}
static void finish_module_starts(Machine& machine){
    auto& starts=machine.kernel_objects->module_starts;
    for(auto start=starts.begin();start!=starts.end();){
        // UIDs are console-wide. Module indices, pointers and reference
        // counts belong to the caller's currently selected address space.
        auto& k=*machine.kernel_objects;
        if(k.thread_process.at(start->first)!=k.memory_process){++start;continue;}
        if(k.thread_process.at(start->second.caller)!=k.memory_process)
            throw Fault("module start caller belongs to a different process");
        auto& thread=machine.threads.at(start->first);
        if(thread.state!=Thread::exited){++start;continue;}
        auto& module=machine.modules.at(start->second.module);
        if(start->second.stopping){
            // 0x81002e74: a module_stop return of 1 keeps the module.
            if(thread.exit_status==1){module.state=ModuleState::started;machine.fault(thread.cpu.r[15],uint32_t(module.uid),"module_stop refused the unload; the kept module is not audited");}
            auto request=std::move(start->second);start=starts.erase(start);
            auto& caller=machine.threads.at(request.caller);
            end_module_stop(machine,request.module,request.keep);
            request.stop_status=uint32_t(thread.exit_status);
            if(request.system){
                if(continue_system_unload(machine,caller.cpu,std::move(request))){start=starts.begin();continue;}
            }else if(request.result_address)machine.write(request.result_address,request.stop_status,4);
            caller.cpu.r[0]=0;caller.state=Thread::ready;continue;
        }
        if(thread.exit_status){module.state=ModuleState::failed;machine.fault(thread.cpu.r[15],uint32_t(thread.exit_status),"original module start returned a nonresident/failure status; unload semantics not implemented");}
        module.state=ModuleState::started;module.references=1;
        auto request=std::move(start->second);k.processes.at(k.memory_process).dialog_threads.erase(start->first);start=starts.erase(start);
        auto& caller=machine.threads.at(request.caller);
        if(request.system){
            if(continue_system_load(machine,caller.cpu,std::move(request))){start=starts.begin();continue;}
            caller.cpu.r[0]=0;
        }else{
            if(request.result_address)machine.write(request.result_address,uint32_t(thread.exit_status),4);
            caller.cpu.r[0]=request.caller_result;
        }
        caller.state=Thread::ready;
    }
}
// ThreadMgr 3.74 0x8101a1e8/0x8101a32e: set and pulse both notify with
// the event UID and zero argument. Repeats advance from the previous deadline
// with a 200 us minimum (0x8101a29e).
// ScePower 3.74 0x81000380: every registered callback receives the status, the events it has not
// consumed and the new one, inside the global enable mask and its caller class mask.
static void notify_power(Machine& m,uint32_t event,uint32_t clear=0,uint32_t set=0){
    auto& k=*m.kernel_objects;
    if(k.power_state)k.power_state->transition=(k.power_state->transition&~clear)|set;
    for(auto& [uid,callback]:k.callbacks)if(callback.power_mask){
        callback.power_pending=(callback.notify_count?callback.power_pending&~clear:0)|event;
        notify_callback(m,callback,((k.power_state?k.power_state->status():0)|callback.power_pending)&k.power_callback_enable&callback.power_mask);
    }
}
static bool idle_panel_slot(size_t slot){return slot==1||slot==2;}
static void mark_activity(Machine& m){
    auto& k=*m.kernel_objects;
    for(size_t i=0;i<k.pending_idle_activity.size();i++)
        if(!k.pending_idle_activity[i]&&!(k.panel==KernelObjects::Panel::off&&idle_panel_slot(i)))k.pending_idle_activity[i]=m.microseconds;
    ++k.power_ticks;
}
// ScePower 3.74 0x8100644c.
static void switch_panel(Machine& m,bool on){
    using Panel=KernelObjects::Panel;using Power=KernelObjects::PowerState;
    auto& k=*m.kernel_objects;
    if((k.panel!=Panel::off)==on)return;
    if(on){
        k.panel=Panel::on;
        notify_power(m,Power::display_on,Power::display_off);
        mark_activity(m);
        return;
    }
    k.panel=Panel::off;
    k.front_contact.reset();
    for(const size_t slot:{1,2}){k.idle_expired[slot]=true;k.pending_idle_activity[slot].reset();}
    notify_power(m,0,Power::display_on,Power::display_off);
}
// The worker 0x81001120 with 0x202. It announces the sleep, then waits in steps of 10 ms until every callback has taken the
// announcement (0x81000bec) and stops the console. The wake-up runs the same way back.
static void advance_sleep(Machine& m){
    using Sleep=KernelObjects::Sleep;using Power=KernelObjects::PowerState;
    auto& k=*m.kernel_objects;
    if(k.sleep==Sleep::entering&&m.microseconds>=k.sleep_step){
        k.sleep_step=m.microseconds+10000;
        for(const auto& [uid,callback]:k.callbacks)if((callback.power_mask&Power::suspending)&&callback.notify_count){
            const auto thread=m.threads.find(callback.thread);
            if(thread!=m.threads.end()&&thread->second.state!=Thread::exited&&!thread->second.suspended)return;
        }
        k.sleep=Sleep::asleep;k.power_button=false;
        m.present();
    }else if(k.sleep==Sleep::leaving&&m.microseconds>=k.sleep_step){
        k.sleep=Sleep::awake;
        notify_power(m,Power::resumed,Power::resuming);
    }
}
static void fall_asleep(Machine& m){
    auto& k=*m.kernel_objects;
    k.sleep=KernelObjects::Sleep::entering;k.sleep_step=m.microseconds+10000;
    notify_power(m,0,0,KernelObjects::PowerState::suspending);
}
// Returns whether the console still sleeps.
// shortcut: an RTC alarm due meanwhile does not wake the console. It goes off once the user does.
bool keep_asleep(Machine& m){
    using Sleep=KernelObjects::Sleep;using Power=KernelObjects::PowerState;
    auto& k=*m.kernel_objects;
    if(k.sleep!=Sleep::asleep)return false;
    const bool ps=(m.buttons&0x10000u)&&!(k.ps_button.sample&0x10000u);
    if(!(m.buttons&0x10000u))k.ps_button={};
    if(!ps&&!std::exchange(k.power_button,false))return true;
    // The low seven bits of the factor give the reason. The Shell treats 0 like a wake-up by the user.
    k.wakeup_factor=0;
    k.sleep=Sleep::leaving;
    // inferred, not hardware-verified: the drivers' own resume work, which separates both notifications, is not modeled.
    k.sleep_step=m.microseconds+100000;
    if(ps)k.ps_button.waking=true;
    notify_power(m,0,Power::suspending,Power::resuming);
    switch_panel(m,true);
    mark_activity(m);
    // Event 0x40000, AppMgr 0x81000b42: the running application receives 0x10000003.
    for(auto& app:k.applications)if(app&&app->pid==k.foreground[2]&&app->main_started&&!app->suspended)app->pending_events[2]=1;
    return false;
}
static void sample_ps_button(Machine& m){
    using Ps=KernelObjects::PsButton;
    constexpr uint32_t ps=0x10000,start=8;
    auto& button=m.kernel_objects->ps_button;
    const uint32_t sample=m.buttons&(ps|start);
    if(sample!=button.sample){
        // 0x81000d30 updates the START mask on every PS change, before the thread runs.
        if((sample^button.sample)&ps)button.start_hidden=sample==ps;
        if(sample&~button.sample&ps){
            button.waking|=m.kernel_objects->panel==KernelObjects::Panel::off;
            if(button.waking)switch_panel(m,true);
        }
        button.sample=sample;
        const bool waking=button.waking;
        if(!(sample&ps))button.waking=false;
        if(button.state==Ps::latched&&sample)return;
        if(sample==(ps|start)){button.state=Ps::latched;notify_power(m,0x04000000);}
        else if(button.state==Ps::timing){button.state=Ps::armed;if(!(sample&ps)&&!waking)notify_power(m,0x20000000);}
        else if(sample&ps){button.state=Ps::timing;button.deadline=m.microseconds+KernelObjects::ps_push_time;}
        else button.state=Ps::armed;
    }else if(button.state==Ps::timing&&m.microseconds>=button.deadline){button.state=Ps::latched;notify_power(m,0x10000000);}
}
void expire_timers(Machine& machine){
    auto& kernel=*machine.kernel_objects;
    // 0x81001d08: a dark panel takes the power button for itself.
    if(std::exchange(kernel.power_button,false))switch_panel(machine,true);
    advance_sleep(machine);
    sample_ps_button(machine);
    // The control sampler (Ctrl 3.74 0x8100246c) and the touch driver (0x81001842) call ksceKernelPowerTick(0) for keys inside
    // the idle-cancel masks, for a stick beyond its distance (0x810024b4) and for a front contact.
    {
        const auto& masks=kernel.idle_cancel_keys;const unsigned pair=(machine.buttons>>17)&1?2:0;
        const uint32_t keys=((machine.buttons^kernel.idle_keys)&masks[pair])|(machine.buttons&masks[pair+1]);
        kernel.idle_keys=machine.buttons;
        const uint32_t distance=kernel.idle_cancel_threshold[pair/2];
        const bool tilted=std::ranges::any_of(kernel.sticks,[&](int value){value=std::abs(value-128);return uint32_t(value==127?128:value)>distance;});
        // 0x8100644c takes the buttons 0x400ffff out of that mask while the panel is off.
        if((keys&(kernel.panel==KernelObjects::Panel::off?0x703f0000u:0x743fffffu))||tilted||kernel.front_contact)mark_activity(machine);
    }
    // ScePower 0x81000712..716 registers slots 1, 2 and 0. The worker
    // (0x81005ba6) consumes pending activity before testing elapsed time.
    // shortcut: the dimmed brightness (0x81006726) is not reproduced on the host window.
    if(kernel.power_ticks||kernel.idle_intervals){
        for(size_t i=0;i<kernel.idle_epoch.size();++i){
            auto& pending=kernel.pending_idle_activity[i];
            auto& epoch=kernel.idle_epoch[i];
            if(pending){
                epoch=*pending;pending.reset();kernel.idle_expired[i]=false;
                if(idle_panel_slot(i)&&kernel.panel==KernelObjects::Panel::dark){
                    kernel.panel=KernelObjects::Panel::on;
                    notify_power(machine,KernelObjects::PowerState::display_on,KernelObjects::PowerState::display_off);
                }
                continue;
            }
            const uint64_t interval=kernel.idle_intervals?(*kernel.idle_intervals)[i]:0;
            if(!interval||kernel.idle_expired[i]||machine.microseconds<epoch||machine.microseconds-epoch<interval)continue;
            // The suspend request waits until no process holds a power lock.
            if(!i&&(kernel.power_locks||kernel.sleep!=KernelObjects::Sleep::awake))continue;
            kernel.idle_expired[i]=true;
            if(!i)fall_asleep(machine);
            else if(i==2){
                if(kernel.power_switch_mode&4u)switch_panel(machine,false);
                else{
                    kernel.panel=KernelObjects::Panel::dark;
                    notify_power(machine,0,KernelObjects::PowerState::display_on,KernelObjects::PowerState::display_off);
                }
            }
        }
    }
    // The Syscon counter reaching its compare value raises the alarm; the RTC interrupt 0x81000020 notifies with 1.
    if(auto& alarm=kernel.rtc_alarm;alarm&&!alarm->fired&&alarm->syscon_counter!=0xffffffffu&&
       (*kernel.rtc_counter+machine.microseconds)/500000>=alarm->syscon_counter){alarm->fired=true;notify_rtc_callback(machine);}
    // Display 3.74 0x8100608c pulses the vblank event; each pulse adds one notification with argument 0 and no source.
    if(!kernel.vblank_callbacks.empty())if(const auto vblank=machine.microseconds/16667;vblank>kernel.vblank_delivered){
        std::erase_if(kernel.vblank_callbacks,[&](int id){return !kernel.callbacks.contains(id);});
        for(const int id:kernel.vblank_callbacks)notify_callback(machine,kernel.callbacks.at(id),0,0xffffffffu,uint32_t(vblank-kernel.vblank_delivered));
        kernel.vblank_delivered=vblank;
    }
    for(auto& [uid,timer]:kernel.timers){
        if(!timer.running||!timer.event)continue;
        const auto elapsed=timer.accumulated+(machine.microseconds-timer.started);
        auto& event=*timer.event;
        if(elapsed<event.deadline)continue;
        // Set (0x8101dcf8) latches 0x8000. Pulse (0x8101e370) only
        // delivers to a current waiter. Auto-clear consumes one occurrence.
        timer.signaled=!event.type; // Pulse also clears an older set bit (0x8101e4bc).
        bool consumed=false;
        if(timer.wait){
            const auto wait=*timer.wait;
            auto thread=machine.threads.find(wait.thread);
            if(thread!=machine.threads.end()&&thread->second.state==Thread::waiting){
                timer_output(machine,wait.thread,wait.pattern_out,wait.data_out);
                thread->second.cpu.r[0]=0;thread->second.state=Thread::ready;
                if(timer.attributes&0x100){timer.signaled=false;consumed=true;}
            }
            timer.wait.reset();
        }
        uint64_t count=1;
        if(event.repeat){
            const auto period=std::max<uint64_t>(200,event.interval);
            count+=(elapsed-event.deadline)/period;
            if(!event.type&&consumed&&count>1)timer.signaled=true;
            if(count>(UINT64_MAX-event.deadline)/period)machine.fault(0,uint32_t(uid),"timer repeat overflow");
            event.deadline+=period*count;
        }else timer.event.reset();
        for(auto id:timer.callbacks){
            auto cb=kernel.callbacks.find(id);
            if(cb!=kernel.callbacks.end())notify_callback(machine,cb->second,0,uint32_t(uid),uint32_t(count));
        }
    }
}
static KernelObjects::Startup process_startup(Machine& m,uint32_t entry){
    // ProcessMgr 3.74 0x81001a8c..0x81001ab8, no launch overrides:
    // nonpositive signed priorities and zero stack sizes keep the defaults.
    KernelObjects::Startup startup{entry};
    const auto process_param=m.process_param;
    if(process_param&&m.read(process_param+4,4)==0x32505350u&&m.read(process_param,4)>=0x1c){
        // ModuleMgr 3.74 0x81003a9e/0x81003bbe takes PSP2 +0xc once at load.
        // ProcessMgr 0x81001a44 passes the process field as the fifth argument.
        const auto size=m.read(process_param,4);
        if(size>=0x34||(size>=0x20&&!(size&3)))
            m.kernel_objects->processes.at(m.kernel_objects->memory_process).compiled_sdk=m.read(process_param+12,4);
        if(auto value=m.read(process_param+0x14,4))
            if(auto priority=m.read(value,4);int32_t(priority)>0)startup.priority=priority;
        if(auto value=m.read(process_param+0x18,4))
            if(auto stack=m.read(value,4))startup.stack=stack;
        // ModuleMgr 0x81003b04..0x81003b70 only accepts records of 0x20-0x34 bytes; words past the record are zero.
        if(size>=0x34||(size>=0x20&&!(size&3))){
            const auto field=[&](uint32_t offset){return offset<size?m.read(process_param+offset,4):0u;};
            if(auto value=field(0x1c))startup.attributes=m.read(value,4);
            if(auto value=field(0x28))startup.affinity=m.read(value,4);
            if(auto value=field(0x10))while(startup.name.size()<31){
                const char ch=char(m.read(value+uint32_t(startup.name.size()),1));
                if(!ch)break;
                startup.name+=ch;
            }
        }
    }
    return startup;
}
// ProcessMgr 3.74 0x81001aba..0x81001b64 -> ThreadMgr 0x81007118: name, attributes and affinity of a full-game main thread.
static void describe_main_thread(Machine& m,Thread& thread,const KernelObjects::Startup& startup,const std::string& launch_name){
    if(m.process_budget!=ProcessBudget::full_game)return;
    const auto& process=m.kernel_objects->processes.at(m.kernel_objects->memory_process);
    uint32_t affinity=startup.affinity?startup.affinity:7; // ThreadMgr 0x810061c6
    if((affinity&~0xf000fu)||((affinity&0xf0000u)&&(affinity&0xfu)))throw Fault("main thread affinity mask is invalid");
    if(!(affinity&0xf0000u))affinity<<=16;
    if(affinity==0x80000u)throw Fault("main thread affinity to core 3 alone is not modeled");
    // 0x81001b0c: programs built for SDK 1.64 or older do not choose attributes.
    const uint32_t attributes=process.compiled_sdk.value_or(0)>0x0164ffffu?startup.attributes:0;
    thread.cores=(affinity>>16)&7u;
    thread.creation=Thread::Creation{startup.name.empty()?launch_name.substr(0,31):startup.name,attributes|0x80000000u,affinity};
}
// First Path4 on a retail system SELF. AppMgr reads the directory supplied
// by the original path (0x8101be50), then mounts it before resolving
// app0:/sce_sys/param.sfo (0x8101f5fa). Only this read-only branch is traced.
static void mount_path_application(Machine& m,const KernelObjects::PathLaunch& launch){
    auto& k=*m.kernel_objects;
    auto& process=k.processes.at(launch.staged_pid);
    if(launch.path.starts_with("ux0:")){
        // D46: a game the import placed on the memory card. The same steps as below, with the package mount of an
        // installed application (0x8101f39c, PFS mode 2) and the patch directory looked up over it (0x8101f59c).
        auto& c=m.threads.at(launch.caller).cpu;
        const auto last=launch.path.rfind('/');
        if(!process.application_info||!process.auth_id||!process.attribute||!game_program(*process.auth_id)||((*process.attribute)[0x10]&0x40)||
           m.development_mode||!launch.application_class||!k.ux0||process.application_info->category!="gd"||
           (process.application_info->attribute&0x60000008u)||process.application_info->title!=launch.name)
            m.fault(launch.pc,launch.nid,"Path4 launch of this installed application is not audited");
        const auto& info=*process.application_info;
        const auto* param=k.ux0->find({"app",info.title,"sce_sys","param.sfo"});
        std::vector<uint8_t> installed(info.sfo.size()+1);
        if(param)installed.resize(k.ux0->read(*param,0,installed.data(),installed.size()));
        if((!launch.replacement&&launch.path.substr(last)!="/eboot.bin")||installed!=info.sfo)
            m.fault(launch.pc,launch.nid,"the application on the memory card does not match its prepared image");
        if(k.ux0->find({"patch",info.title}))m.fault(launch.pc,launch.nid,"the patch overlay of app0: is not implemented (D44)");
        if(auto error=mount_installed(m,c,launch.nid,launch.staged_pid,launch.path.substr(0,last),"app0:",*process.auth_id,nullptr))
            m.fault(launch.pc,error,"Path4 application mount failed");
        process.appmgr_title_id=process.sysroot_title_id=info.title;
        process.display_flags=0;
        return;
    }
    if(!process.application_info||!process.auth_id||!process.capability||!process.attribute||
       (uint32_t(*process.auth_id>>32)&0xfff00000u)!=0x28000000u||!((*process.capability)[0]&0x40)||
       ((*process.attribute)[0x10]&0x40)||m.development_mode||!launch.path.starts_with("vs0:"))
        m.fault(launch.pc,launch.nid,"Path4 requires an audited retail system application and PARAM.SFO");
    const auto& info=*process.application_info;
    const auto last=launch.path.rfind('/');
    // AppMgr 3.74 reads only ATTRIBUTE bit 3 (0x81024e32) and bits 29:30 (0x81001ebe, 0x810022dc).
    if(last==std::string::npos||last<=4||info.category!="gda"||(info.attribute&0x60000008u)||info.title!=launch.name)
        m.fault(launch.pc,launch.nid,"Path4 launch name, application category or attribute outside the audited branch");
    auto& caller=m.threads.at(launch.caller).cpu;
    const auto source=fios_normalise(m,caller,launch.nid,launch.path.substr(0,last));
    const auto image=k.vs0.find(asset_key(launch.path.substr(4)));
    const auto param=k.vs0.find(asset_key(source.substr(4)+"/sce_sys/param.sfo"));
    if(image==k.vs0.end()||!image->second.executable||param==k.vs0.end()||param->second.executable||param->second.bytes!=info.sfo)
        m.fault(launch.pc,launch.nid,"Path4 installed vs0 application does not match prepared metadata");
    // 0x8101f39c id 0x3e8, 0x8101a884 app%1u: with index 0. For vs0:
    // 0x81019df0 returns zero, selecting redirect mode 0x14 at 0x8101ad92.
    if(auto error=mount_redirect(m,caller,launch.nid,launch.staged_pid,0x3e8,source,"app0:",*process.auth_id,0x14))
        m.fault(launch.pc,error,"Path4 application mount failed");
    // 0x81015144 TITLE_ID, then 0x8101ee18 copies nine bytes to PLS.
    process.appmgr_title_id=info.title;
    // AppMgr 3.74 0x81002514 -> 0x81001ebe reads ATTRIBUTE bits
    // 29:30 for options+0x38. ProcessMgr 0x81004810 -> 0x81001902
    // stores them at +0x408. Its +0x4c0 name comes from the original
    // launch descriptor (0x8100191a), also read by Sysroot 0x81000aea.
    process.display_flags=uint16_t((info.attribute>>29)&3u);
    process.sysroot_title_id=launch.name;
}
// 3.74 0x810174f4 / 0x810175e2: category gda uses the account on ur0.
// The companion has no separate INSTALL_DIR_SAVEDATA (0x810153aa).
static std::string prepare_system_savedata(Machine& m,Cpu& caller,uint32_t nid,const std::string& title){
    auto& k=*m.kernel_objects;
    if(!k.ur0)m.fault(caller.r[15],nid,"Path4 system savedata requires the console ur0");
    const auto& account=account_digits(k);
    const std::vector<std::string> path{"user",account,"savedata",title};
    const auto source="ur0:/user/"+account+"/savedata/"+title;
    auto& mount=*k.ur0;
    auto find=[&](const std::vector<std::string>& parts){return exfat_find(m,caller,nid,mount,parts);};
    if(auto entry=find(path)){
        // Existing save trees are never migrated or repaired by the loader.
        auto sys=path;sys.push_back("sce_sys");
        auto pfs=path;pfs.push_back("sce_pfs");
        const auto* metadata=find(sys);
        if(!entry->directory||!metadata||!metadata->directory||find(pfs))
            m.fault(caller.r[15],nid,"Path4 existing savedata needs an unaudited layout");
        return source;
    }
    auto tmp=path;tmp.back()+="_TMP";
    if(find(tmp))m.fault(caller.r[15],nid,"Path4 savedata scratch already exists");
    // 0x8101f8dc creates the hierarchy, then 0x8101ffc4 stages it as
    // <title>_TMP. Only an absent destination and an absent scratch qualify.
    std::string dir="ur0:";
    for(const auto& component:path){
        dir+="/"+component;
        if(auto error=vfs_mkdir(m,caller,nid,dir,6);error&&error!=0x80010011u)
            m.fault(caller.r[15],error,"Path4 savedata directory creation failed");
    }
    // 0x81017854 checks 2 MiB via devctl 0x3001. Check before the rename
    // so an unsupported low-space branch cannot strand the temporary name.
    if(uint64_t(mount.volume.cluster_bytes())*mount.free_clusters()<0x200000)
        m.fault(caller.r[15],0x80800016,"Path4 insufficient savedata space");
    const auto staging=source+"_TMP";
    if(auto error=vfs_rename(m,caller,nid,source,staging))
        m.fault(caller.r[15],error,"Path4 staging fresh savedata failed");
    // 0x810178c6 creates sce_sys. For ID 0x3ee and ur0 the function
    // returns at 0x81017996 without writing any file. 0x8101fc7c commits.
    if(auto error=vfs_mkdir(m,caller,nid,staging+"/sce_sys",6))
        m.fault(caller.r[15],error,"Path4 savedata metadata creation failed");
    if(auto error=vfs_rename(m,caller,nid,staging,source))
        m.fault(caller.r[15],error,"Path4 savedata commit failed");
    return source;
}
// ksceIoOpen for writing, ksceIoWrite and ksceIoClose of one whole file written by a kernel service.
static uint32_t write_service_file(Machine& m,Cpu& c,uint32_t nid,const std::string& path,uint32_t mode,const void* data,size_t size){
    const auto fd=vfs_open(m,c,nid,path,0x602,mode);
    if(int32_t(fd)<0)return fd;
    auto& k=*m.kernel_objects;
    const auto handle=k.writable_handles.at(int(fd));
    k.writable_handles.erase(int(fd));
    auto& mount=*k.writable(handle.device);
    const auto tick=exfat_generated_tick;
    return mount.write(mount.entries.at(handle.key),0,data,size,&tick);
}
// Save data of a game on the card. AppMgr 3.74 0x81017474 names it, 0x8101f8dc creates the directories and looks for
// <save>/sce_pfs. Without it the directory is staged as <save>_TMP, 0x810177d8 fills sce_sys and a rename commits it.
// D45: the drive's encrypted form (sce_pfs), sealedkey and param.sfo depend on the console's keys and OpenPSID, so they
// are not created; sce_sys marks a committed save instead.
static std::string prepare_application_savedata(Machine& m,Cpu& c,const std::string& title){
    auto& k=*m.kernel_objects;auto& mount=*k.ux0;
    const FileAccessScope access(k,0x80);
    auto check=[&](uint32_t error,const char* step){if(error)m.fault(c.r[15],error,(std::string("save data ")+step+" failed").c_str());};
    const std::vector<std::string> path{"user",account_digits(k),"savedata",title};
    std::string source="ux0:";
    for(const auto& component:path){
        source+="/"+component;
        if(auto error=vfs_mkdir(m,c,0,source,6);error!=0x80010011u)check(error,"directory creation");
    }
    const auto app=k.app0.find("sce_sys/keystone");
    const auto* installed=k.direct_application?nullptr:mount.find({"app",title,"sce_sys","keystone"});
    std::array<uint8_t,0x60> keystone{},saved{};
    std::ifstream input;
    if(k.direct_application&&app!=k.app0.end())input.open(app->second.source,std::ios::binary);
    if(installed?mount.read(*installed,0,keystone.data(),keystone.size())!=keystone.size():
       !input.read(reinterpret_cast<char*>(keystone.data()),keystone.size()))
        m.fault(c.r[15],0,"save data of an application without sce_sys/keystone is not audited");
    auto child=[&](std::vector<std::string> base,std::initializer_list<const char*> names){base.insert(base.end(),names.begin(),names.end());return base;};
    if(!mount.find(child(path,{"sce_sys"}))){
        auto scratch=path;scratch.back()+="_TMP";
        const auto staging=source+"_TMP";
        if(mount.find(scratch)){
            // 0x81031c48 removes what an interrupted creation left.
            const auto prefix=mount.key(scratch);
            std::vector<std::string> left;
            for(const auto& [key,entry]:mount.entries)if(key==prefix||key.starts_with(prefix+"/"))left.push_back(entry.path);
            for(auto entry=left.rbegin();entry!=left.rend();++entry){
                VfsPath target;parse_vfs_path("ux0:/"+*entry,target);
                check(mount.find(target.components)->directory?vfs_rmdir(m,c,0,target):vfs_remove(m,c,0,"ux0:/"+*entry),"scratch removal");
            }
        }
        // 0x81015c48 asks devctl 0x3001, which holds back 32 MiB on the card, for 2 MiB.
        if(uint64_t(mount.volume.cluster_bytes())*mount.free_clusters()<0x2000000+0x200000)
            m.fault(c.r[15],0x80800016u,"the memory card has no room for the save data");
        check(vfs_rename(m,c,0,source,staging),"staging");
        check(vfs_mkdir(m,c,0,staging+"/sce_sys",6),"metadata directory creation");
        check(write_service_file(m,c,0,staging+"/sce_sys/keystone",0x100006,keystone.data(),keystone.size()),"keystone creation");
        check(vfs_rename(m,c,0,staging,source),"commit");
    }
    // 0x8101fd62: a keystone that is missing passes, a different one is 0x80800006.
    if(const auto* entry=mount.find(child(path,{"sce_sys","keystone"}));entry&&
       (mount.read(*entry,0,saved.data(),saved.size())!=saved.size()||saved!=keystone))
        m.fault(c.r[15],0x80800006u,"the save data belongs to another application (keystone mismatch)");
    return source;
}
// AppMgr 3.74 0x8102e2c8, at launch: without SAFEMEMORY_MODE an application outside the "gd" categories (0x81018380) has
// 64 KiB, read from savedata0:sce_sys/safemem.dat when the file has that size, else zero and written at once (0x8102e0e4).
static void prepare_safe_memory(Machine& m,Cpu& c,uint32_t nid,KernelObjects::Process& process,const std::string& savedata){
    const auto& sfo=process.application_info->sfo;
    if(sfo_value({reinterpret_cast<const char*>(sfo.data()),sfo.size()},"SAFEMEMORY_MODE",4))
        m.fault(c.r[15],nid,"the safe memory sizes of a system application are not audited");
    auto& mount=*m.kernel_objects->ur0;
    process.safe_memory.assign(0x10000,0);process.safe_memory_path=savedata+"/sce_sys/safemem.dat";
    VfsPath path;parse_vfs_path(process.safe_memory_path,path);
    if(const auto* file=exfat_find(m,c,nid,mount,path.components);file&&!file->directory&&file->size==process.safe_memory.size()){
        if(mount.read(*file,0,process.safe_memory.data(),process.safe_memory.size())!=process.safe_memory.size())
            m.fault(c.r[15],0x80800014u,"the safe memory of a system application cannot be read");
    }
    else if(auto error=write_service_file(m,c,nid,process.safe_memory_path,6,process.safe_memory.data(),process.safe_memory.size()))
        m.fault(c.r[15],error,"the safe memory of a system application cannot be created");
}
// 0x81000a0c, the ProcessMgr stop handler -> 0x8102e6fc: a changed safe memory goes to its file.
static void store_safe_memory(Machine& m,Cpu& c,KernelObjects::Process& process){
    if(!process.safe_memory_changed)return;
    if(auto error=write_service_file(m,c,0,process.safe_memory_path,6,process.safe_memory.data(),process.safe_memory.size()))
        m.fault(c.r[15],error,"the safe memory of a system application cannot be written");
    process.safe_memory_changed=false;
}
static void adopt_path_process(Machine& m,const KernelObjects::PathLaunch& launch){
    auto& k=*m.kernel_objects;
    auto& app=*k.applications.at(launch.slot);
    auto& caller=m.threads.at(launch.caller).cpu;
    const int pid=launch.staged_pid;
    auto& process=k.processes.at(pid);
    if(!(pid&1)||!process.appmgr_title_id||!process.auth_id||app.pid!=(launch.replacement?-1:int(app.id&~0x1000u))||app.type!=(launch.replacement?0x602u:0x301u)||
       k.running_applications.at(launch.slot)||!k.running_applications[0]||k.running_applications[0]->name==app.name)
        m.fault(launch.pc,launch.nid,"Path4 first application adoption requires a unique registered shell");
    // A game keeps its save data on the memory card, id 0x3ed in PFS mode 5.
    const bool game=process.application_info&&process.application_info->category=="gd";
    // 0x8101f8a0..0x8101f930 selects ID 0x3ee for ur0. The name
    // is savedata%1u: at index zero, redirect mode 0x15 at 0x8101ad5e.
    for(const auto* root:{"sys/external/","data/external/"}){
        const auto file=k.vs0.lower_bound(root);
        if(file==k.vs0.end()||!file->first.starts_with(root))m.fault(launch.pc,launch.nid,"Path4 external asset tree missing");
    }
    const auto savedata=game?prepare_application_savedata(m,caller,*process.appmgr_title_id):prepare_system_savedata(m,caller,launch.nid,*process.appmgr_title_id);
    if(auto error=mount_redirect(m,caller,launch.nid,pid,game?0x3ed:0x3ee,savedata,"savedata0:",*process.auth_id,game?5:0x15))
        m.fault(launch.pc,error,"Path4 savedata mount failed");
    if(!game&&process.application_info)prepare_safe_memory(m,caller,launch.nid,process,savedata);
    // 0x8101f160, ACMgr 0x81000616: attribute bit 0x81 clear allows
    // sys/external. 0x8101f276 adds data/external. The same redirect
    // mode as app0, two private sd<hex>: names (0x8101a8f0).
    for(uint32_t id:{0x3efu,0x3f0u}){
        const auto name=random_hex_name("sd",':');
        const auto* source=id==0x3ef?"vs0:/sys/external":"vs0:/data/external";
        if(auto error=mount_redirect(m,caller,launch.nid,pid,id,source,name,*process.auth_id,0x14))
            m.fault(launch.pc,error,"Path4 external mount failed");
        app.user_drive_mounts.emplace(id,name);
    }
    // 0x81002622 / 0x810032f8: replace +0x578 with the real PID,
    // replace only bits 4..11 at +0xac0. 0x81006ffa updates the matching
    // list entry with that PID. Foreground ownership is a separate step.
    app.pid=pid;
    app.type=(app.type&~0xff0u)|0x30u;
    k.running_applications[launch.slot]=KernelObjects::RunningApplication{app.id,pid,app.name,0};
}
static void create_path_process(Machine& m,KernelObjects::PathLaunch& launch){
    auto& k=*m.kernel_objects;
    // Keep an internal staging key distinct from the guest-visible slot.
    // Publish neither a slot nor a generation if the image cannot be read.
    const int pid=m.next_id|1; // odd process UID, distinct from even provisional AppMgr IDs
    if(pid<=1||pid>0x7ffffffd||k.thread_process.contains(pid)||k.thread_process.contains(pid+1)||m.threads.contains(pid+1))
        throw Fault("unavailable process launch identifiers");
    const int tid=pid+1;
    stage_process_image_by_path(m,pid,launch.path);
    try{
        ProcessMemoryScope child(m,pid);
        // AppMgr 3.74 0x8100d04c..0x8100d072 selects class 1 for r2=0.
        // 0x8100269a -> 0x81001f04 creates a process of type 0x01000000.
        // Class 0 goes to 0x810020e4: type 0x02000000 with a budget of its own.
        m.process_budget=launch.application_class?ProcessBudget::full_game:ProcessBudget::other;
        // ModuleMgr 0x810032be reads object+0xbc (module record+0xb4,
        // export 0x935cd196). ProcessMgr 0x81001b64 creates, not starts,
        // this thread. Only the preload worker starts it at 0x81003210.
        const auto& main=m.modules.front();
        const auto pc=main.entry&~1u;
        if(pc<main.code_base||pc-main.code_base>=main.code_size)
            throw Fault("process entry outside its main AOT module");
        const auto startup=process_startup(m,main.entry);
        auto thread=thread_context(m,tid,startup.entry,startup.stack,initial_priority(m,startup.priority));
        thread.state=Thread::dormant;
        describe_main_thread(m,thread,startup,launch.name);
        k.processes.at(pid).main_thread=tid;
        k.thread_process.emplace(tid,pid);
        m.threads.emplace(tid,thread);
        launch.startup=startup;
    }catch(...){
        k.thread_process.erase(tid);k.processes.erase(pid);throw;
    }
    launch.staged_pid=pid;
    k.processes.at(pid).suspended_time=m.microseconds; // 0x810036de: its clock starts here
    m.next_id=pid+2;
}
// The calling module can still own native references during a service.
// Only the scheduler may select another image once that batch has ended.
static void prepare_path_launch(Machine& m){
    auto& k=*m.kernel_objects;auto& launch=*k.path_launch;
    if(k.native_batch||launch.caller!=m.current||m.threads.at(m.current).state!=Thread::waiting||launch.staged_pid)
        m.fault(launch.pc,launch.nid,"invalid AppMgr Path4 scheduling boundary");
    // 0x810033d8..0x81003550 scans the 20 slots for the first free
    // entry. Only the first launch from the sole shell is audited here.
    // 0x8100b824..0x8100b8b6 stores the name, status 0x300 | 1 and
    // the even application ID in +0x578 until a process is adopted.
    // The second stage of a launch by name starts the entry that the first one reserved, with its launch string.
    auto free=launch.reserved?k.applications.begin()+std::ptrdiff_t(*launch.reserved):std::find(k.applications.begin(),k.applications.end(),std::nullopt);
    if(free==k.applications.end()||has_other_applications(k)||launch.reserved.has_value()!=free->has_value())
        m.fault(launch.pc,launch.nid,"AppMgr Path4 concurrent launch is not implemented");
    const auto slot=size_t(free-k.applications.begin());
    const uint32_t id=launch.reserved?(*free)->id:(k.application_generation<<16)|uint32_t((slot+1)*2);
    KernelObjects::Application pending{id,0x301,int(id),launch.name,{}};
    if(launch.reserved)pending=**free;
    else pending.parameters.emplace_back(); // Path4 refuses a launch string
    pending.application_class=launch.application_class;pending.option_30=launch.option_30;pending.option_34=launch.option_34;pending.expansion=launch.expansion;
    create_path_process(m,launch);
    launch.slot=slot;
    // 0x8100c196 promotes the reservation before insertion in the
    // running list. +0x578 still holds the original even ID until adoption.
    pending.id|=0x1000u;
    *free=std::move(pending);
    if(!launch.reserved)k.application_generation=(k.application_generation+1)&0x7fff;
    mount_path_application(m,launch);
    adopt_path_process(m,launch);
    auto& app=*k.applications[slot];
    launch.replied=true;
    if(launch.status){
        // 0x8100ec26 fills the status and 0x8100c230 copies it to option +0x28 of the caller.
        std::array<uint8_t,128> status{};
        application_status(m,m.threads.at(launch.caller).cpu,launch.nid,slot,status);
        std::memcpy(m.ptr(launch.status,0x80,true),status.data(),status.size());
    }
    // 3.74 0x81002680 -> 0x81013e38 -> 0x81013d80 queues a 64-byte
    // shell event. Type 2 is neither filtered nor coalesced.
    if(k.shell_events.size()>=180)m.fault(launch.pc,launch.nid,"AppMgr process event queue overflow triggers kernel failure");
    k.shell_events.push_back({2,uint32_t(app.pid),app.id});
    // 0x8100ebd4: a registered Shell skips the direct StartProcess path.
    // The no-option launch instead sets 0x20000004 on the child at
    // 0x8100ec60 -> 0x81012cd6. No foreground or thread activation yet.
    app.pending_events[4]=1;
    // 0x8100ecd0 returns +0x578 (PID). The alternate error at
    // 0x8100d022 is only written on failed setup (0x81002056/2072).
    auto& caller=m.threads.at(launch.caller);
    caller.cpu.r[0]=uint32_t(app.pid);
    caller.cpu.r[15]=caller.cpu.r[14];
    caller.state=Thread::ready;
}
// ModuleMgr 3.74 0x8100363e..0x810036a2 consumes the load list in
// reverse (already ordered during preparation). A successful module_start
// releases this worker before the next entry receives a fresh stack and TLS.
static bool schedule_preload(Machine& m,KernelObjects::PathLaunch& launch,size_t cursor){
    auto& k=*m.kernel_objects;
    const int pid=launch.staged_pid;
    const auto& order=k.processes.at(pid).preload_order;
    for(;cursor<order.size();++cursor){
        auto& module=m.modules.at(order[cursor]);
        if(!module.uid||module.state!=ModuleState::mapped)
            throw Fault("invalid process preload transition");
        if(!module.entry){
            module.state=ModuleState::started;module.references=1;
            continue;
        }
        const int tid=m.next_id++;
        auto thread=thread_context(m,tid,module.entry,0x4000,initial_priority(m,0x10000100));
        module.state=ModuleState::starting;
        k.thread_process.emplace(tid,pid);
        m.threads.emplace(tid,std::move(thread));
        launch.preload_module=order[cursor];launch.preload_thread=tid;
        return true;
    }
    return false;
}
static void start_process_preload(Machine& m,KernelObjects::PathLaunch& launch){
    auto& k=*m.kernel_objects;
    const int pid=launch.staged_pid;
    auto& process=k.processes.at(pid);
    auto& app=*k.applications.at(launch.slot);
    auto& caller=m.threads.at(launch.activation_caller).cpu;
    constexpr uint32_t nid=0x43631508;
    // AppMgr 0x81001286..0x810012b6 passes both development flags to
    // ProcessMgr. Only the retail default-library path was prepared.
    auto flag=[&](const char* key){auto it=k.registry.find(key);return it!=k.registry.end()&&it->second;};
    if(flag("/DEVENV/TOOL/vsh_uses_gxmdbg")||!flag("/DEVENV/TOOL/use_default_lib")||
       process.preload_order.empty()||process.preload_order.size()>15||!k.shell_pid||
       k.display_owner[0]!=std::array<int,2>{-1,*k.shell_pid}||k.display_owner[1]!=k.display_owner[0])
        m.fault(caller.r[15],nid,"unsupported preload policy or foreground for first activation");
    const auto& order=process.preload_order;
    const auto& space=process.address_space;
    for(auto i:order){
        auto& module=space.modules.at(i);
        if(!module.dependency||module.uid||module.state!=ModuleState::mapped||space.module_paths.at(i).demand)
            m.fault(caller.r[15],nid,"invalid process preload table");
        const uint32_t pc=module.entry&~1u;
        if(module.entry&&(pc<module.code_base||pc-module.code_base>=module.code_size||!module.execute))
            m.fault(caller.r[15],nid,"preload entry outside the mapped AOT module");
    }
    auto first=std::find_if(order.begin(),order.end(),[&](size_t i){return space.modules.at(i).entry!=0;});
    if(first==order.end())m.fault(caller.r[15],nid,"no preload entry prepared for activation");
    // 0x8100e83c, 0x8100e8a4 and 0x81008198: selected app and previous
    // rendering app now coincide. The Shell keeps the overlay plane.
    app.type=(app.type&~0xfu)|2u;
    k.running_applications[launch.slot]->flags=1;
    enter_foreground(m,app);
    // Activation signals the AppMgr worker (0x8100e8be -> 0x8100e434).
    // 0x8100e3e2 starts ProcessMgr. ModuleMgr 0x8100360c reverses
    // the load list and uses a 16 KiB stack for this non-game program.
    ProcessMemoryScope child(m,pid,ProcessMemoryScope::Access::preload);
    m.modules.front().uid=m.next_id++;
    for(auto i:order)m.modules.at(i).uid=m.next_id++;
    schedule_preload(m,launch,0);
    m.native=[](Machine& machine,Cpu& cpu,unsigned budget){machine.dispatch(cpu,budget);};
}
static void finish_process_preload(Machine& m,KernelObjects::PathLaunch& launch){
    auto& k=*m.kernel_objects;
    auto& process=k.processes.at(launch.staged_pid);
    auto& app=*k.applications.at(launch.slot);
    auto& main=m.threads.at(process.main_thread);
    auto& image=m.modules.front();
    if(app.main_started||!launch.startup||app.type!=0x32||app.pid!=launch.staged_pid||
       main.state!=Thread::dormant||main.cpu.instructions||main.cpu.r[15]!=launch.startup->entry||
       !image.uid||image.state!=ModuleState::mapped||image.entry!=launch.startup->entry||
       std::any_of(process.preload_order.begin(),process.preload_order.end(),
                   [&](size_t i){return m.modules.at(i).state!=ModuleState::started;}))
        throw Fault("invalid process startup transition");
    // AppMgr 3.74 0x81014a14 publishes a cleared type-0x12 event.
    // 0x81013bea..13c50 coalesces pending instances, preserving FIFO order.
    if(std::none_of(k.shell_events.begin(),k.shell_events.end(),[](const auto& e){return e[0]==0x12;})){
        if(k.shell_events.size()>=180)throw Fault("AppMgr startup event queue overflow");
        k.shell_events.push_back({0x12});
    }
    // ProcessMgr 0x810031d4..3210 releases the existing thread only
    // after ModuleMgr returns. The no-option Path4 argument length and
    // pointer at +0x144/+0x544 are both zero (AppMgr 0x8100c152..c166).
    image.state=ModuleState::started;image.references=1;
    main.cpu.r[0]=main.cpu.r[1]=0;
    if(const auto size=uint32_t(launch.arguments.size())){
        // LoadExec: the start (0x81003770) copies them below the stack top, 16-byte aligned, like any thread's.
        main.cpu.r[13]-=(size+15)&~15u;std::memcpy(m.ptr(main.cpu.r[13],size,true),launch.arguments.data(),size);
        main.cpu.r[0]=size;main.cpu.r[1]=main.cpu.r[13];
    }
    main.state=Thread::ready;
    // AppMgr 0x8100131a sets +0xaa0 to two, then 0x81001346 changes
    // the lifecycle bits while retaining the active foreground nibble.
    app.main_started=true;
    app.type=(app.type&~0xff0u)|0x10;
}
static void close_audio_ports(Machine& m,int pid){
    std::erase_if(static_cast<Host*>(m.host)->audio,[&](const auto& port){return port.first.first==pid;});
}
// ProcessMgr 3.74 deletes the threads of a killed process before the objects it owns. A published object that
// another process still has open outlives it. A shared mutex that a dead thread holds has no audited fate and stops.
static void release_process_objects(Machine& m,int pid){
    auto& k=*m.kernel_objects;auto& space=k.processes.at(pid).address_space;
    const auto mine=[&](int thread){const auto owner=k.thread_process.find(thread);return owner!=k.thread_process.end()&&owner->second==pid;};
    for(const auto& [thread,wait]:k.thread_end_waits)
        if(!mine(thread)&&mine(wait.target))throw Fault("another process waits for a thread of the ending process");
    std::erase_if(k.thread_end_waits,[&](const auto& w){return mine(w.first);});
    std::erase_if(k.sema_waiters,[&](const auto& w){return mine(w.first);});
    std::erase_if(k.mutex_waiters,[&](const auto& w){return mine(w.first);});
    std::erase_if(k.cond_waiters,[&](const auto& w){return mine(w.first);});
    std::erase_if(k.pipe_receivers,[&](const auto& w){return mine(w.first);});
    std::erase_if(k.module_starts,[&](const auto& w){return mine(w.first);});
    std::erase_if(k.io_thread_priorities,[&](const auto& w){return mine(w.first);});
    k.net.process_words.erase(pid);
    std::erase_if(k.net.thread_flags,[&](const auto& w){return mine(w.first);});
    std::erase_if(m.guest_frames,[&](const auto& w){return mine(w.first);});
    for(auto& [uid,flag]:k.event_flags)std::erase_if(flag.waiting,[&](const auto& w){return mine(w.thread);});
    std::erase_if(k.event_ended,[&](const auto& w){return mine(w.first);});
    std::erase_if(k.delay_waits,[&](const auto& w){return mine(w.first);});
    std::erase_if(k.signal_waits,[&](const auto& w){return mine(w.first);});
    std::erase_if(k.pending_signals,mine);
    for(auto& listener:k.bt_listeners)if(listener&&listener->process==pid)listener.reset();
    for(auto& listener:k.ctrl_listeners)if(listener&&listener->process==pid)listener.reset();
    for(auto& listener:k.bd_rmc_listeners)if(listener&&listener->process==pid)listener.reset();
    if(k.usb_listener&&k.usb_listener->process==pid)k.usb_listener.reset();
    for(auto& [uid,timer]:k.timers)
        if((timer.wait&&mine(timer.wait->thread))||std::any_of(timer.callbacks.begin(),timer.callbacks.end(),
           [&](int id){const auto cb=k.callbacks.find(id);return cb!=k.callbacks.end()&&mine(cb->second.thread);}))
            throw Fault("process end with ThreadMgr timers is not audited");
    // Slots that name a callback (RegMgr, AVConfig, Display) tolerate a UID that no longer exists.
    std::erase_if(k.callbacks,[&](const auto& cb){return mine(cb.second.thread);});
    for(const auto* handles:{&space.semaphore_handles,&space.mutex_handles,&space.event_flag_handles,&space.message_pipe_handles})
        for(const auto& [handle,uid]:*handles)close_object(m,uid);
    std::erase_if(k.conds,[&](const auto& cond){return int(cond.second.process)==pid;});
    std::vector<int> created;
    for(int uid:space.semaphore_creators)if(m.semaphores.contains(uid))created.push_back(uid);
    for(const auto& [uid,mutex]:m.mutexes){
        const bool own=int(mutex.process)==pid;
        if(own)created.push_back(uid);
        if(mutex.owner&&mine(mutex.owner)&&(!own||mutex.opens))throw Fault("the ending process holds a mutex that another process uses");
    }
    for(const auto& [uid,flag]:k.event_flags)if(int(flag.creator)==pid)created.push_back(uid);
    for(const auto& [uid,pipe]:k.message_pipes)if(int(pipe.creator)==pid)created.push_back(uid);
    for(int uid:created)if(object_opens(m,uid))k.orphaned_objects.insert(uid);else destroy_object(m,uid);
    std::erase_if(k.simple_events,[&](const auto& item){return int(item.second.creator)==pid;});
    for(const auto& [uid,view]:k.block_views)if(int(view.owner)==pid&&int(view.process)!=pid)
        throw Fault("another process still maps memory of the ending process");
    std::erase_if(k.shared_fb_waits,[&](const auto& item){return mine(item.first);});
    for(size_t slot=0;slot<k.shared_fb.size();slot++)if(k.shared_fb[slot])
        if(const auto entry=shared_fb_client(*k.shared_fb[slot],pid))close_shared_fb(m,slot,*entry);
    std::erase_if(k.block_views,[&](const auto& item){return int(item.second.process)==pid;});
    std::erase_if(k.named_blocks,[&](const auto& item){return int(item.second.owner)==pid;});
    // D22: a fence that another process opened outlives its creator.
    for(auto item=k.gxm_sync_access.begin();item!=k.gxm_sync_access.end();){
        item->second.opens.erase(pid);
        if(item->second.owner==pid)item->second.owner=0;
        if(!item->second.owner&&item->second.opens.empty())item=k.gxm_sync_access.erase(item);else ++item;
    }
    if(auto& shared=k.shared_gxm_parameter_buffer){
        if(space.gxm.initialized&&(space.gxm.parameters[0]&8))shared->references--;
        if(shared->owner==pid){
            if(shared->references!=1)throw Fault("another process still uses the ending process's GXM parameter buffer");
            shared.reset();
        }
    }
    if(std::any_of(k.shared_fb.begin(),k.shared_fb.end(),[&](const auto& fb){return fb&&int(fb->owner)==pid;}))
        throw Fault("process end with an AppMgr shared framebuffer is not audited");
    // Without its owner the base plane shows nothing below the Shell's overlay.
    for(auto* planes:{&k.pending_base,&k.active_base,&k.pending_overlay,&k.active_overlay})
        for(auto& plane:*planes)if(plane&&plane->owner==pid)plane.reset();
    const unsigned head=k.primary_head();
    if(const auto& plane=k.active_overlay[head]?k.active_overlay[head]:k.active_base[head]){
        m.framebuffer=plane->base;m.pitch=plane->pitch;m.width=plane->width;m.height=plane->height;
    }else m.framebuffer=m.pitch=m.width=m.height=0;
    if(k.front_contact&&k.front_contact->owner==pid)k.front_contact.reset();
    close_audio_ports(m,pid);
    static_cast<Host*>(m.host)->tty.erase(pid);
    std::erase_if(m.threads,[&](const auto& thread){return mine(thread.first);});
    std::erase_if(k.thread_process,[&](const auto& thread){return thread.second==pid;});
}
// AppMgr 3.74: the ProcessMgr exit and kill events run 0x81000c18 (mounts, running list, foreground), and
// the destroyed process object calls 0x81000860 (event 4) and its hook 0x8100e048, which frees the slot.
// AppMgr 3.74 0x8100e048, once the process that called LoadExec is gone: its entry keeps the ID and the foreground nibble,
// 0x81002504 creates the next process in it and the worker starts that one (0x8100f098) without asking the Shell.
static void start_next_program(Machine& m,size_t slot,const KernelObjects::NextProgram& next){
    auto& k=*m.kernel_objects;auto& app=*k.applications.at(slot);
    app.pid=-1;app.type=0x602;app.main_started=false;app.stop_reason.reset();app.pending_events={};app.user_drive_mounts.clear();
    k.path_launch=KernelObjects::PathLaunch{m.current,0,0xdc2f23e0u,next.path,app.name};
    auto& launch=*k.path_launch;
    launch.application_class=app.application_class;launch.option_30=app.option_30;launch.option_34=app.option_34;launch.expansion=app.expansion;
    launch.slot=slot;launch.replacement=launch.replied=true;launch.arguments=next.arguments;
    create_path_process(m,launch);
    mount_path_application(m,launch);
    adopt_path_process(m,launch);
    publish_shell_event(m,{2,uint32_t(app.pid),app.id});
    launch.activation_caller=m.current;
    start_process_preload(m,launch);
}
void finish_process_end(Machine& m){
    auto& k=*m.kernel_objects;const auto end=*k.process_end;const int pid=end.pid;
    auto& process=k.processes.at(pid);
    if(k.native_batch||k.memory_process!=1||pid==1||!k.path_launch||k.path_launch->staged_pid!=pid||!k.shell_pid)
        throw Fault("invalid process end boundary");
    // ScePower 3.74 registers 0x810002f4 (exit) and 0x8100064c (kill): both return the pid's suspend locks through 0x810025a4.
    if(k.power_locks<process.power_suspend_locks)throw Fault("inconsistent console power lock ownership");
    k.power_locks-=process.power_suspend_locks;
    const auto slot=k.path_launch->slot;auto& app=*k.applications.at(slot);
    auto& cpu=m.threads.at(process.main_thread).cpu;
    // D36 SceNetPs exit handler 0x810019bc closes the pid's sockets, then frees its P2P context and node.
    std::erase_if(k.net.sockets,[&](const auto& s){return int(s.second.owner)==pid;});
    store_safe_memory(m,cpu,process);
    close_process_files(m,cpu,pid);
    app_mount_teardown(m,cpu,0,pid);
    if(k.mtp_owner==uint32_t(pid)){stop_usb_mtp(m);k.mtp_owner.reset();}
    release_process_objects(m,pid);
    // The process destructor 0x81000f3c first notifies the termination callbacks, newest first, with the pid.
    // A callback that died with its own process is no longer found.
    for(const int uid:process.termination_callbacks)
        if(const auto callback=k.callbacks.find(uid);callback!=k.callbacks.end())notify_callback(m,callback->second,uint32_t(pid));
    if(!app.stop_reason)leave_foreground(m,app);
    publish_shell_event(m,application_end_event(app,4,false,end.next.has_value()));
    // 0x8100abbc: an entry still in state 2 was never stopped through AppMgr.
    if(!app.stop_reason&&!app.suspended)publish_shell_event(m,{0x12});
    std::erase_if(k.process_transitions,[&](const auto& transition){return transition.pid==pid;});
    k.keyboard_intercept.erase(pid); // SceHid 0x81004218 clears the record of a new process
    if(!end.next)k.applications[slot].reset();
    k.running_applications[slot].reset();
    set_foreground(m,-1); // the back render port of a removed entry has no owner
    k.path_launch.reset();k.process_end.reset();
    if(k.gpu)k.gpu->settle();
    k.processes.erase(pid);
    m.current=k.processes.at(1).main_thread;
    if(end.caller){
        auto& caller=m.threads.at(end.caller);
        caller.cpu.r[0]=0;caller.cpu.r[15]=caller.cpu.r[14];caller.state=Thread::ready;
    }
    if(end.next)start_next_program(m,slot,*end.next);
}
// ProcessMgr 3.74 suspends (0x81002248) and resumes (0x81003db4) a process in its worker, between the stop and start
// events of the drivers, whose order this keeps. Effects outside this model are left out: the audio port halts at 0x201
// (a port with no writer is silent), the power clocks at 0x800, and the touch driver's wait of up to 34 ms for a sample.
void advance_process_transitions(Machine& m){
    using Turn=KernelObjects::SharedFb::Turn;
    auto& k=*m.kernel_objects;
    while(!k.process_transitions.empty()){
        auto& transition=k.process_transitions.front();
        const int pid=transition.pid;
        // Both directions leave the drivers 5 ms (0x81002328, 0x81003e20) before they ask whether all of them are ready.
        if(!transition.started)transition.started=m.microseconds;
        if(m.microseconds-*transition.started<5000)return;
        auto& process=k.processes.at(pid);
        const auto clients=[&](auto&& change){
            for(size_t slot=0;slot<k.shared_fb.size();slot++)if(k.shared_fb[slot])
                if(const auto entry=shared_fb_client(*k.shared_fb[slot],pid))change(slot,*entry,*k.shared_fb[slot]->clients[*entry]);
        };
        const auto set_threads=[&](bool suspended){
            for(auto& [id,thread]:m.threads)if(k.thread_process.at(id)==pid)thread.suspended=suspended;
        };
        if(!transition.resume){
            // Event 0x202, AppMgr 0x81036458: a client that is drawing refuses, and the worker asks everyone again.
            bool drawing=false;
            clients([&](size_t,unsigned,auto& client){drawing|=client.state==Turn::drawing;});
            if(drawing){transition.started=m.microseconds;return;}
            clients([&](size_t slot,unsigned entry,auto& client){
                const bool offered=client.state==Turn::offered;
                client.state=Turn::suspended;client.opaque=0;
                if(offered)signal_shared_fb(m,slot,true,1u<<entry); // 0x8103696e gives the owner its turn back
            });
            set_threads(true);
            store_safe_memory(m,m.threads.at(process.main_thread).cpu,process); // event 0x800, AppMgr 0x81000ab0
            process.suspended_at=m.microseconds;
        }else{
            clients([](size_t,unsigned,auto& client){client.state=Turn::idle;}); // event 0x20000, AppMgr 0x81036410
            // Event 0x40000, AppMgr 0x81000b8c: the application receives 0x10000003.
            for(auto& app:k.applications)if(app&&app->pid==pid)app->pending_events[2]=1;
            const uint64_t pause=m.microseconds-process.suspended_at;
            process.suspended_time+=pause;
            set_threads(false);
            // 0x81003ec0 rewrites the clock base that the original LibKernel subtracts from the timer.
            const int current=std::exchange(m.current,process.main_thread);
            m.exclusive_outstanding=true;m.watch_writes(true);process.address_space.exclusive_outstanding=true;
            {
                ProcessMemoryScope child(m,pid,ProcessMemoryScope::Access::preload);
                if(const uint32_t base=m.libkernel_addresses[4]){
                    const uint64_t value=(m.read(base,4)|uint64_t(m.read(base+4,4))<<32)+pause;
                    m.write(base,uint32_t(value),4);m.write(base+4,uint32_t(value>>32),4);
                }
            }
            m.current=current;
        }
        k.process_transitions.pop_front();
    }
}
// D42: three virtual user cores, and core 3 for the threads that name it alone, share one host thread. Each holds the
// highest-priority ready thread its affinity allows, taken in priority order
// with the least recently run first among equals; ready threads beyond the
// cores wait. A thread leaves its core only when it waits or for a higher priority:
// ThreadMgr 3.74 0x8100a7a4 keeps it against equals and has no time slices.
// The cores then take turns, one dispatch budget at a time, in
// least-recently-run order. The greedy core assignment is inferred, not
// hardware-verified; ThreadMgr keeps a run queue per core.
static KernelObjects::ThreadIndex& thread_index(Machine& machine){
    auto& index=machine.kernel_objects->thread_index;
    if(index.census!=ThreadCensus::changes){
        const size_t count=machine.threads.size();size_t at=0;
        index.states.assign(count,Thread::ready);index.wakes.assign(count,0);index.threads.clear();
        for(auto& [id,thread]:machine.threads){thread.state.index(&index.states[at]);thread.wake.index(&index.wakes[at++]);index.threads.push_back(&thread);}
        index.census=ThreadCensus::changes;
    }
    return index;
}
static int select_thread(Machine& machine){
    std::array<int,4> running{},cores{};uint32_t used=0;
    static thread_local std::vector<std::pair<int,const Thread*>> ready;ready.clear();
    const auto& index=thread_index(machine);
    for(size_t i=0;i<index.states.size();i++)if(index.states[i]==Thread::ready&&!index.threads[i]->suspended)ready.emplace_back(index.threads[i]->id,index.threads[i]);
    auto& holders=machine.kernel_objects->core_threads;
    const auto holds=[&](int id){return std::find(holders.begin(),holders.end(),id)!=holders.end();};
    for(auto& slot:running){
        size_t best=ready.size();
        for(size_t i=0;i<ready.size();i++){
            const auto& thread=*ready[i].second;
            if(!(thread.cores&~used))continue;
            if(best==ready.size())best=i;
            else if(const auto& other=*ready[best].second;thread.priority<other.priority||
                    (thread.priority==other.priority&&(holds(ready[i].first)!=holds(ready[best].first)?holds(ready[i].first):thread.last_run<other.last_run)))best=i;
        }
        if(best==ready.size())break;
        const uint32_t free=ready[best].second->cores&~used;
        used|=free&-free;slot=ready[best].first;cores[size_t(&slot-running.data())]=std::countr_zero(free);
        ready.erase(ready.begin()+ptrdiff_t(best));
    }
    holders=running;
    int selected=0;
    for(int id:running)if(id&&(!selected||machine.threads.at(id).last_run<machine.threads.at(selected).last_run))selected=id;
    if(selected){
        auto& thread=machine.threads.at(selected);thread.last_run=++machine.dispatches;
        const int core=cores[size_t(std::find(running.begin(),running.end(),selected)-running.begin())];
        if(thread.core!=-1&&thread.core!=core)++thread.core_changes;
        thread.core=core;
    }
    return selected;
}
static void run_native(Machine& machine,Thread& thread,unsigned budget){
    const auto start=std::chrono::steady_clock::now();
    resume_light_wait(machine,thread);
    if(thread.state==Thread::ready)machine.native(machine,thread.cpu,budget);
    thread.run_time+=std::chrono::steady_clock::now()-start;
    if(thread.state==Thread::ready)++thread.preemptions;
    else{
        if(thread.state==Thread::waiting)++thread.releases;
        auto& holders=machine.kernel_objects->core_threads;std::replace(holders.begin(),holders.end(),thread.id,0);
    }
}
void run_ready(Machine& machine,unsigned budget){
    machine.poll();
    if(keep_asleep(machine)){
        machine.present();
        std::this_thread::sleep_for(std::chrono::milliseconds(16));
        return;
    }
    if(machine.kernel_objects->process_end)finish_process_end(machine);
    advance_process_transitions(machine);
    check_shell_watchdog(machine,machine.microseconds);
    expire_timers(machine);
    // The host also brings sound: whether a block has played is asked every 200 us.
    const auto look_at_host=[&]{
        machine.kernel_objects->waits_checked=machine.microseconds;
        expire_audio_waits(machine);
        if(!machine.kernel_objects->usb_mtp.state_waiters.empty())finish_usb_state_waits(machine,false);
    };
    const bool host_due=machine.microseconds-machine.kernel_objects->waits_checked>=200;
    if(host_due)look_at_host();
    // Every timed wait also keeps its deadline in its thread, so the walks over the waiting threads are for the moment one
    // passes. That thread runs again only after its wait was marked, unless it asked for a plain delay.
    auto& delayed=machine.kernel_objects->delayed;
    bool due=false,waits_due=false;
    const auto wakes=[&](auto&& found){
        const auto& index=thread_index(machine);
        for(size_t i=0;i<index.wakes.size();i++)if(index.wakes[i]&&machine.microseconds>=index.wakes[i]&&index.states[i]==Thread::waiting&&found(*index.threads[i]))return;
    };
    wakes([&](const Thread& thread){due=true;return waits_due=std::find(delayed.begin(),delayed.end(),thread.id)==delayed.end();});
    if(waits_due){
        expire_semaphore_waits(machine);
        expire_mutex_waits(machine);
        expire_cond_waits(machine);
        expire_pipe_waits(machine);
        expire_event_flag_waits(machine);
    }
    finish_frame_captures(machine);
    finish_module_starts(machine);
    if(due)wakes([](Thread& thread){thread.wake=0;thread.state=Thread::ready;return false;});
    int selected=select_thread(machine);
    if(!selected&&!host_due){look_at_host();selected=select_thread(machine);}
    if(!selected){
        // Until the first thread that asked for a time, but not for long: the host also brings sound, input and files.
        uint64_t rest=1000;const auto& index=thread_index(machine);
        for(size_t i=0;i<index.wakes.size();i++)if(index.wakes[i]&&index.states[i]==Thread::waiting)
            rest=std::min(rest,index.wakes[i]>machine.microseconds?index.wakes[i]-machine.microseconds:0);
        const auto start=std::chrono::steady_clock::now();host::rest(unsigned(std::max<uint64_t>(rest,50)));
        machine.idle_host_microseconds+=uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-start).count());
        return;
    }
    if(selected!=machine.current){auto previous=machine.threads.find(machine.current);if(previous!=machine.threads.end())previous->second.cpu.exclusive=false;}
    auto& k=*machine.kernel_objects;
    const int owner=k.thread_process.at(selected);
    machine.current=selected;std::erase(delayed,selected);
    if(owner!=1){
        if(!scheduled_child_thread(machine,owner,selected))
            throw Fault("ready thread requires its own process mapping");
        ProcessMemoryScope child(machine,owner,ProcessMemoryScope::Access::preload);
        auto& thread=machine.threads.at(selected);
        run_native(machine,thread,budget);
        if(thread.state==Thread::exited&&k.module_starts.contains(selected))finish_module_starts(machine);
        else if(thread.state==Thread::exited&&selected==k.path_launch->preload_thread){
            auto& module=machine.modules.at(k.path_launch->preload_module);
            if(thread.exit_status){
                module.state=ModuleState::failed;
                machine.fault(thread.cpu.r[15],uint32_t(thread.exit_status),"process preload initializer failed");
            }
            module.state=ModuleState::started;module.references=1;
            auto& launch=*k.path_launch;
            const auto& order=k.processes.at(owner).preload_order;
            const auto it=std::find(order.begin(),order.end(),launch.preload_module);
            if(it==order.end())throw Fault("missing active preload module");
            if(!schedule_preload(machine,launch,size_t(it-order.begin())+1))
                finish_process_preload(machine,launch);
        }
        return;
    }
    run_native(machine,machine.threads.at(selected),budget);
    if(auto& launch=k.path_launch;launch){
        if(!launch->replied)prepare_path_launch(machine);
        else if(launch->activation_caller&&!launch->preload_thread){
            start_process_preload(machine,*launch);
            // AppMgr 3.74 signals its worker (0x8100e8be). With zero
            // Path4 flags, +0x13c bit 1 is clear, so 0x8100e8d6 and
            // 0x81009930..9948 release the application reference and
            // return immediately, without waiting for process startup.
            auto& caller=machine.threads.at(launch->activation_caller);
            caller.cpu.r[0]=0;
            caller.cpu.r[15]=caller.cpu.r[14];
            caller.state=Thread::ready;
        }
    }
}
void Machine::run(uint32_t entry,unsigned seconds){
    if(kernel_objects->memory_process!=1)throw Fault("process start during image staging");
    const auto startup=process_startup(*this,entry);
    adopt_direct_application(*this);
    // The process image and its preloaded modules are loaded before the main thread starts;
    // demand modules receive their UID when an original request loads them.
    for(size_t index=0;index<modules.size();index++)if(!modules[index].uid&&!(modules[index].dependency&&demand_module(*this,index)))modules[index].uid=next_id++;
    kernel_objects->processes.at(1).main_thread=create_thread(entry,startup.stack,initial_priority(*this,startup.priority),1);
    if(kernel_objects->direct_application)describe_main_thread(*this,threads.at(1),startup,kernel_objects->processes.at(1).sysroot_title_id.value_or(""));
    mount_application_savedata(*this);
    auto until=seconds?std::chrono::steady_clock::now()+std::chrono::seconds(seconds):std::chrono::steady_clock::time_point::max();uint64_t last=0;
    for(size_t index=0;index<modules.size();index++)if(auto& module=modules[index];module.dependency&&!demand_module(*this,index)){
        module.state=ModuleState::starting;
        if(module.entry){threads.at(1).state=Thread::waiting;current=create_thread(module.entry,1024*1024,initial_priority(*this,0x10000100));auto& thread=threads.at(current);auto& cpu=thread.cpu;
            while(running&&thread.state!=Thread::exited&&cpu.r[15]!=0xfffffffdu){if(std::chrono::steady_clock::now()>=until)fault(cpu.r[15],0,"module initialization exceeded session deadline");run_ready(*this,1);}
            if(thread.state==Thread::ready)complete_thread(*this,current,int(cpu.r[0]));
            if(!running||thread.exit_status){module.state=ModuleState::failed;fault(cpu.r[15],uint32_t(thread.exit_status),"original module initialization did not succeed");}
            current=1;threads.at(1).state=Thread::ready;
        }module.state=ModuleState::started;module.references=1;
    }
    for(auto& module:modules)if(!module.dependency){module.state=ModuleState::started;module.references=1;}
    start_direct_application(*kernel_objects);
    auto& cpu=threads.at(1).cpu;
    cpu.r[0]=0;cpu.r[1]=0;cpu.r[14]=0xfffffffdu;cpu.r[15]=entry;
    while(running&&std::chrono::steady_clock::now()<until){run_ready(*this,20000);if(std::ranges::all_of(thread_index(*this).states,[](auto state){return state==Thread::exited||state==Thread::dormant;}))running=false;if(microseconds-last>=16667){present();last=microseconds;}}
    auto summary=[&](std::ostream& out){uint64_t instructions=0;for(auto&[id,thread]:threads)instructions+=thread.cpu.instructions;
        if(process_exited)out<<"guest_process_exit status="<<process_exit_status;else out<<"bounded_session_end";
        out<<" instructions="<<instructions<<" frames="<<frames<<" pcm_frames="<<pcm_frames<<" nonzero_pcm="<<nonzero_pcm<<" input_reads="<<input_reads<<" input_nonzero_reads="<<input_nonzero_reads<<" seen_buttons=0x"<<std::hex<<seen_buttons<<std::dec<<" input_source="<<(input_replay.empty()?"keyboard":"replay")<<"\n";};
    std::ofstream receipt("session.txt");summary(receipt);summary(std::cout);
    receipt<<"process_budget="<<budget_name(process_budget)<<"\n";
    record_startup(receipt,*this);
    receipt<<"message_pipes="<<kernel_objects->message_pipes.size()<<" message_pipe_bytes="<<kernel_objects->pipe_bytes<<"\n";
    receipt<<"secure_key_refusals="<<kernel_objects->secure_key_refusals<<"\n";
    receipt<<"power_locks="<<kernel_objects->power_locks<<" power_lock_processes="<<std::count_if(kernel_objects->processes.begin(),kernel_objects->processes.end(),[](const auto& process){return process.second.power_suspend_locks!=0;})<<"\n";
    for(size_t index=0;index<modules.size();index++){auto& module=modules[index];auto path=kernel_objects->module_paths.find(index);
        receipt<<"module_sha256="<<module.identity<<" path="<<(path==kernel_objects->module_paths.end()?"-":path->second.path)<<" initialized="<<module.initialized()<<" state="<<module_state(module.state)<<" references="<<module.references<<" instructions="<<module.instructions<<" uid="<<module.uid<<" load_flags="<<module.load_flags<<"\n";}
    receipt<<"exclusive_loads="<<exclusive_loads<<" exclusive_successes="<<exclusive_successes<<" exclusive_failures="<<exclusive_failures<<" barriers="<<barriers<<"\n";
    receipt<<"gxm_fills="<<gxm.fills<<" gxm_copies="<<gxm.copies<<" gxm_pixels="<<gxm.pixels<<" gxm_finishes="<<gxm.finishes<<"\n";
    receipt<<"renderer="<<kernel_objects->renderer<<"\n";
    if(const auto* gpu=kernel_objects->gpu.get())receipt<<"gpu_draws="<<gpu->draws<<" gpu_declined="<<gpu->declined<<" gpu_readbacks="<<gpu->readbacks<<" gpu_uploads="<<gpu->uploads
        <<" gpu_pipelines="<<gpu->pipelines<<" gpu_first_declined="<<gpu->first_declined<<"\n";
    receipt<<"gxm_scenes="<<gxm.scenes<<" gxm_draws="<<gxm.draws<<" gxm_vertices="<<gxm.vertices<<" gxm_fragments="<<gxm.fragments<<" gxm_displayed="<<gxm.displayed<<"\n";
    receipt<<"module_list_queries="<<module_list_queries<<" module_list_type="<<module_list_type<<" module_list_matches="<<module_list_matches<<" module_list_returned="<<module_list_returned<<"\n";
    write_frame(*this);
}
// D53: the console's hardware model, fixed before the guest starts.
void select_console_model(KernelObjects& kernel,std::string_view name){
    const auto& models=KernelObjects::console_models;
    const auto model=std::ranges::find(models,name,&KernelObjects::ConsoleModel::name);
    if(model==models.end())throw Fault("unknown console model: "+std::string(name));
    if(model->internal_memory_card&&kernel.emmc_absent&&kernel.emmc_absent->contains("userext"))
        throw Fault("this console model has an internal memory card, but its partition map declares userext absent (D53)");
    kernel.model_info=model->model_info;kernel.panel_hardware_flags=model->panel_hardware_flags;kernel.internal_memory_card=model->internal_memory_card;
    kernel.power_state=KernelObjects::PowerState::initial(kernel.model_info);
}
int run_app(int argc,char** argv,void(*load)(Machine&),void(*code)(Machine&,Cpu&,unsigned),uint32_t entry){try{for(auto name:{"session.txt","aot-stop.txt","frame.ppm","clock-change.txt"})std::remove(name);std::ofstream stages("runtime-stages.txt");
    if(argc>29)throw Fault("unexpected runtime arguments");
    auto startup=StartupContext::unspecified;
    if(argc>4){std::string context=argv[4];if(context=="direct-entry")startup=StartupContext::direct_entry;else if(context!="unspecified")throw Fault("unsupported console startup context");}
    Machine m(startup);stages<<"runtime created\n"<<std::flush;
    if(argc>5&&argv[5][0])load_registry_store(m,argv[5],argc>7?argv[7]:"");
    if(argc>8&&argv[8][0])load_idstorage(m,argv[8]);
    if(argc>9&&argv[9][0])load_declarations(m.kernel_objects->emmc_absent,argv[9],"psvn-emmc","absent");
    if(argc>10&&argv[10][0])load_declarations(m.kernel_objects->media_empty,argv[10],"psvn-media","empty");
    if(argc>26&&argv[26][0])select_console_model(*m.kernel_objects,argv[26]);
    if(argc>11&&argv[11][0])load_assets(*m.kernel_objects,m.kernel_objects->sa0,"sa0:",argv[11],false);
    if(argc>12&&argv[12][0])load_assets(*m.kernel_objects,m.kernel_objects->vs0,"vs0:",argv[12],true);
    if(argc>27&&argv[27][0]){
        std::ifstream list(std::filesystem::path(reinterpret_cast<const char8_t*>(argv[27])),std::ios::binary);
        m.kernel_objects->launch_list.assign(std::istreambuf_iterator<char>(list),{});
    }
    if(argc>13&&argv[13][0]){
        auto ur0=WritableMount::open(argv[13],fold_ascii);
        if(ur0.volume.fat16())throw Fault("ur0 metadata does not describe an exFAT volume (D35)");
        m.kernel_objects->ur0=std::move(ur0);
    }
    if(argc>25&&argv[25][0])load_error_table(*m.kernel_objects,std::filesystem::path(reinterpret_cast<const char8_t*>(argv[25])));
    if(argc>23&&argv[23][0]){
        if(!m.kernel_objects->media_empty||m.kernel_objects->media_empty->contains("mcd"))throw Fault("the memory card slot is declared empty (D13, D45)");
        auto ux0=WritableMount::open(argv[23],fold_ascii);
        if(ux0.volume.fat16())throw Fault("ux0 metadata does not describe an exFAT volume (D45)");
        m.kernel_objects->ux0=std::move(ux0);
    }
    if(argc>15&&argv[15][0])load_declarations(m.kernel_objects->tm0_absent,argv[15],"psvn-tm0","absent",64);
    if(argc>16&&argv[16][0])load_system_version(m,argv[16]);
    if(argc>17&&argv[17][0])load_sa0_version(m,argv[17],argv[11]);
    if(argc>18&&argv[18][0])load_open_psid(m,argv[18]);
    if(argc>21&&argv[21][0])load_console_id(m,argv[21]);
    if(argc>22&&argv[22][0])load_application(m,std::filesystem::path(reinterpret_cast<const char8_t*>(argv[22])));
    if(argc>19&&argv[19][0]){
        const auto& absent=m.kernel_objects->emmc_absent;
        if(absent&&absent->contains("pidata"))throw Fault("pd0 conflicts with absent pidata (D14)");
        const std::filesystem::path root=argv[19];
        if(root.filename()!="pd0")throw Fault("invalid pre-install partition root");
        if(host::linked(root)||host::linked(root/"data"))throw Fault("invalid pd0 data installation");
        load_assets(*m.kernel_objects,m.kernel_objects->pd0_data,"pd0:data/",root/"data",true);
        // D43: the rest of the installation is listed by name only, so absence answers are not invented.
        namespace fs=std::filesystem;
        for(auto item=fs::recursive_directory_iterator(root);item!=fs::recursive_directory_iterator();++item){
            if(item->path()==root/"data"){item.disable_recursion_pending();continue;}
            if(host::linked(item->path()))throw Fault("invalid pd0 installation entry");
            if(m.kernel_objects->pd0_entries.size()>=4096)throw Fault("oversized pd0 installation");
            m.kernel_objects->pd0_entries.insert(asset_key(item->path().lexically_relative(root).generic_string())+(item->is_directory()?"/":""));
        }
    }
    for(auto [index,name]:{std::pair{14,"vd0"},std::pair{20,"ud0"},std::pair{28,"tm0"}})if(argc>index&&argv[index][0]){
        auto volume=WritableMount::open(argv[index],fold_ascii);
        if(!volume.volume.fat16())throw Fault(std::string(name)+" metadata does not describe a FAT16 volume (D37, D53)");
        m.kernel_objects->writable(name)=std::move(volume);
    }
    if(argc>6&&argv[6][0]){
        // <UTC base tick>,<RTC counter in microseconds>
        std::string tick=argv[6];const auto comma=tick.find(',');std::string counter=comma==std::string::npos?"":tick.substr(comma+1);tick.resize(std::min(comma,tick.size()));
        for(const auto* value:{&tick,&counter})
            if(value->empty()||value->size()>19||!std::all_of(value->begin(),value->end(),[](char c){return c>='0'&&c<='9';}))throw Fault("invalid console RTC base tick or counter");
        m.kernel_objects->rtc_base_tick=std::stoull(tick);m.kernel_objects->rtc_counter=std::stoull(counter);m.kernel_objects->rtc_change_file="clock-change.txt";}
    if(argc>3){std::string budget=argv[3];if(budget=="full-game")m.process_budget=ProcessBudget::full_game;else if(budget=="other")m.process_budget=ProcessBudget::other;else if(budget!="unspecified")throw Fault("unknown process budget descriptor class");}
    load(m);stages<<"module loaded\n"<<std::flush;m.native=code;static_cast<Host*>(m.host)->windowed=true;host::library_folder(std::filesystem::absolute(std::filesystem::path(argv[0])).parent_path());unsigned seconds=argc>1?unsigned(std::stoul(argv[1])):10;if(seconds>300)throw Fault("session limit is 300 seconds");
    if(argc>2&&argv[2][0]){std::ifstream input(argv[2]);if(!input)throw Fault("input replay missing");uint64_t milliseconds;std::string mask;bool touches=false;
        while(input>>milliseconds>>mask){
            if(milliseconds>300000||m.input_replay.size()>=1000||(!m.input_replay.empty()&&milliseconds*1000<m.input_replay.back().first))throw Fault("input replay outside limits/order");
            m.input_replay.emplace_back(milliseconds*1000,uint32_t(std::stoul(mask,nullptr,0)));
            KernelObjects::ReplayedTouch touch{milliseconds*1000,{}};
            if((input>>std::ws).peek()=='@'){
                int x,y;char at,comma;
                if(!(input>>at>>x>>comma>>y)||comma!=','||x<0||x>=960||y<0||y>=544)throw Fault("invalid input replay touch");
                touch.point.emplace(x,y);touches=true;
            }
            m.kernel_objects->touch_replay.push_back(touch);
        }
        if(!input.eof())throw Fault("invalid input replay");
        if(!touches)m.kernel_objects->touch_replay.clear(); // the mouse keeps the touch screen
    }
    // D49: the GPU draws when this host has a usable device, unless the session names a renderer.
    const std::string renderer=argc>24?argv[24]:"";
    if(renderer!=""&&renderer!="auto"&&renderer!="vulkan"&&renderer!="software")throw Fault("unknown renderer");
    if(renderer!="software"){
        std::string reason;m.kernel_objects->gpu=GpuRenderer::create(reason);
        if(!m.kernel_objects->gpu&&renderer=="vulkan")throw Fault("Vulkan renderer is not available: "+reason);
        m.kernel_objects->renderer=m.kernel_objects->gpu?"vulkan "+m.kernel_objects->gpu->device():"software ("+reason+")";
    }else m.kernel_objects->renderer="software";
    std::cout<<"renderer="<<m.kernel_objects->renderer<<std::endl;
    stages<<"run entered: "<<seconds<<" seconds\n"<<std::flush;m.run(entry,seconds);stages<<"run returned\n"<<std::flush;return m.process_exited?m.process_exit_status:0;}catch(const std::exception&e){std::cerr<<"PSVN_BLOCKED: "<<e.what()<<"\n";return 3;}}
}
