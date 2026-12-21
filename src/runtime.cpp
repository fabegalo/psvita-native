#include <psvn/runtime.hpp>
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
#include <atomic>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <mmsystem.h>
#endif

namespace psvn {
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
            const unsigned mode=(kernel.dip_switches[152/32]>>(152%32))&1u?4:1;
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
void load_open_psid(Machine& m,const std::string& file){
    if(m.kernel_objects->open_psid||!m.threads.empty())throw Fault("OpenPSID must be loaded once before guest threads exist");
    std::ifstream input(file,std::ios::binary);
    std::array<uint8_t,16> id{};
    if(!input.read(reinterpret_cast<char*>(id.data()),id.size())||input.peek()!=EOF||!input.eof()||input.bad())
        throw Fault("the console OpenPSID must be exactly 16 bytes");
    m.kernel_objects->open_psid=id;
}
void load_system_version(Machine& m,const std::string& file){load_installed_version(m,file,nullptr);}
void load_sa0_version(Machine& m,const std::string& file,const std::string& mount){
    const std::filesystem::path path(mount);load_installed_version(m,file,&path);
}
// Replaces exactly one store record and swaps the file in whole, so a failed write keeps the previous store.
static void persist_registry_record(const std::string& file,const char* type,const std::string& path,const std::string& value,bool pending){
    std::ifstream input(file,std::ios::binary);std::string data((std::istreambuf_iterator<char>(input)),std::istreambuf_iterator<char>());
    auto needle="\n"+std::string(type)+" "+path+" ";auto at=data.find(needle);auto end=at==std::string::npos?at:data.find('\n',at+1);
    if(!input||end==std::string::npos||data.find(needle,at+1)!=std::string::npos)throw Fault("registry store record cannot be updated");
    input.close();
    if(pending&&data.compare(at+needle.size(),end-at-needle.size(),"@80")!=0)throw Fault("registry generator already consumed");
    data.replace(at+needle.size(),end-at-needle.size(),value);
    auto temporary=file+".tmp";
    {std::ofstream output(temporary,std::ios::binary|std::ios::trunc);output<<data;if(!output.flush())throw Fault("registry store write failed");}
    std::error_code error;
    // Windows scanners briefly hold freshly written files without delete sharing: retry the whole-file swap, never skip it.
    for(int attempt=0;attempt<=50;attempt++){
        std::filesystem::rename(temporary,file,error);
        if(!error)break;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    if(error)throw Fault(("registry store replace failed: "+error.message()).c_str());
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
void initialize_application_info(Machine& m,const char* title,const char* category,uint32_t attribute,uint32_t attribute2,uint32_t attribute_minor,const uint8_t* data,uint32_t size){
    auto& k=*m.kernel_objects;
    auto& process=k.processes.at(k.memory_process);
    if(k.memory_process==1||!process.auth_id||process.application_info||!title||!category||!data||!size||size>65536)
        throw Fault("invalid linked application metadata");
    process.application_info=KernelObjects::ApplicationInfo{title,category,attribute,attribute2,attribute_minor,{data,data+size}};
}
// The inventory stores vs0:sys/... while callers may use vs0:/sys/...
// (3.74 InitialSetup 0x8100001e). Match only the optional root separator,
// preserving every component and the exact prepared provider.
static std::string module_path_key(std::string path){
    if((path.starts_with("vs0:/")||path.starts_with("os0:/"))&&(path.size()==5||path[5]!='/'))path.erase(4,1);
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
    if(late_image_load(machine)||!count||count>64||machine.kernel_objects->system_modules.contains(identifier))throw Fault("invalid or late system module registration");
    KernelObjects::SystemModule entry{flags,{},0};
    for(uint32_t i=0;i<count;i++){
        auto path=paths.find(list[i]);
        if(path==paths.end()||!path->second.demand)throw Fault("system module list names a module outside the demand-loaded set");
        entry.modules.push_back(list[i]);
    }
    machine.kernel_objects->system_modules.emplace(identifier,std::move(entry));
}
static bool demand_module(const Machine& machine,size_t index){
    auto found=machine.kernel_objects->module_paths.find(index);
    return machine.modules.at(index).system_id||(found!=machine.kernel_objects->module_paths.end()&&found->second.demand);
}
static bool begin_module_start(Machine&,Cpu&,size_t,KernelObjects::ModuleStart);
static bool continue_system_load(Machine&,Cpu&,KernelObjects::ModuleStart);
static const char* module_state(ModuleState state){switch(state){case ModuleState::mapped:return "mapped";case ModuleState::starting:return "starting";case ModuleState::started:return "started";case ModuleState::loaded:return "loaded";default:return "failed";}}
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
    const auto& capability=m.kernel_objects->processes.at(int(process_id(m,c))).capability;
    if(!capability)m.fault(c.r[15],nid,"process has no prepared original SELF capabilities");
    uint32_t level;std::memcpy(&level,capability->data(),4);
    return level;
}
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
    if(level==0x10||level==0x20)m.fault(c.r[15],nid,"application-level attribute permission check 0x8100131c is not audited");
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
static uint32_t absent_partition_error(Machine& m,Cpu& c,uint32_t nid,const std::string& partition){
    const auto& absent=m.kernel_objects->emmc_absent;
    if(!absent)m.fault(c.r[15],nid,"console has no internal partition map (D14)");
    if(!absent->contains(partition))m.fault(c.r[15],nid,("internal partition is not declared absent (D14): "+partition).c_str());
    return 0x80010013u;
}
static std::optional<uint32_t> unmounted_media(Machine& m,Cpu& c,uint32_t nid,const std::string& device){
    // The IoFileMgr 3.74 mount record at 0x8101e05c binds pd0: to sdstor0:int-lp-ign-pidata.
    if(device=="pd0"&&m.kernel_objects->pd0_data.empty())return absent_partition_error(m,c,nid,"pidata");
    if(released_mount_device(m,device))return 0x80010013u;
    const char* slot=device=="ux0"?"mcd":device=="gro0"?"gcd":nullptr;
    if(!slot)return std::nullopt;
    return empty_slot_error(m,c,nid,slot);
}
// D34/D37 writable mounts: ur0 (exFAT) and vd0 (FAT16). Any other device stops for the named operation.
static bool writable_device(const std::string& device){return device=="ur0"||device=="vd0";}
// D37: the console registry (D10) is the only representation of vd0:registry. FAT names fold ASCII a-z only, so every
// spelling of that directory, and everything below it, stops until its storage format is audited and unified.
static void registry_guard(Machine& m,Cpu& c,uint32_t nid,const VfsPath& path){
    if(path.device=="vd0"&&!path.components.empty()&&fold_ascii(path.components.front())=="REGISTRY")
        m.fault(c.r[15],nid,"direct vd0:registry access: the registry is kept by D10 and its vd0 storage format is not audited");
}
static WritableMount& writable_mount(Machine& m,Cpu& c,uint32_t nid,const VfsPath& path,const char* operation){
    auto& k=*m.kernel_objects;
    if(!writable_device(path.device))m.fault(c.r[15],nid,(std::string(operation)+" on this device is not audited: "+path.device).c_str());
    registry_guard(m,c,nid,path);
    auto& mount=path.device=="ur0"?k.ur0:k.vd0;
    if(!mount)m.fault(c.r[15],nid,path.device=="ur0"?"console has no writable ur0 partition (D34)":"console has no writable vd0 partition (D37)");
    return *mount;
}
// IoFileMgr 3.74 ksceIoMkdir (0x81000ad5 -> 0x810090b5) on the D34 writable partition.
// SceDateTime {u16 year, month, day, hour, minute, second; u32 microsecond} for an SceRtc tick
// (microseconds since 0001-01-01): H. Hinnant's civil-date algorithm with March-based years.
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
    const auto level=syscall_access_level(m,c,nid);
    uint32_t granted=0;
    if(level==0x40||level==0x80)granted=system[attribute&7];
    else if(level==0x10||level==0x20)granted=user[attribute&7];
    return (granted&mask)==mask;
}
// The mount-root vnode of ur0 and vd0 carries ACMgr attribute 0x14 (exfat "set root" 0x81008e31 with 0x810002bc: the
// device mode 0x106 converted at the mounting thread's level, | 0x10). Its attr & 7 is 4 at levels 0x40/0x80 and 1 at
// 0x10/0x20; both grant mask 1 at every level and mask 3 only at system level, so 4 models either.
static constexpr uint32_t mount_root_attribute=4;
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
    const auto accessed=fat?entry.created-entry.created%86400000000ull:entry.created;
    std::memcpy(stat,&mode,4);std::memcpy(stat+4,&attribute,4);std::memcpy(stat+8,&size,8);
    for(auto [offset,tick]:{std::pair{0x10,entry.created},std::pair{0x20,accessed},std::pair{0x30,entry.modified}}){
        const auto date=sce_datetime(seconds(tick));std::memcpy(stat+offset,date.data(),16);
    }
}
static uint32_t vfs_mkdir(Machine& m,Cpu& c,uint32_t nid,const std::string& path,uint32_t mode){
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
    uint32_t parent_attribute=mount_root_attribute;
    for(std::size_t depth=1;depth<target.components.size();depth++){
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
    for(std::size_t depth=1;depth<=target.components.size();depth++){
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
    VfsPath target;
    if(auto error=parse_vfs_path(path,target))return error;
    if(auto error=unmounted_media(m,c,nid,target.device))return *error;
    auto& k=*m.kernel_objects;
    auto& mount=writable_mount(m,c,nid,target,"file removal");
    exfat_check_path(m,c,nid,target.components);
    uint32_t parent_attribute=mount_root_attribute;
    for(std::size_t depth=1;depth<target.components.size();depth++){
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
    if(auto error=unmounted_media(m,c,nid,target.device))return *error;
    if(target.components.empty())return 0;
    auto& mount=writable_mount(m,c,nid,target,"rmdir");
    exfat_check_path(m,c,nid,target.components);
    uint32_t parent_attribute=mount_root_attribute;
    for(std::size_t depth=1;depth<target.components.size();depth++){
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
    VfsPath source;
    if(auto error=parse_vfs_path(from,source))return error;
    if(auto error=unmounted_media(m,c,nid,source.device))return *error;
    auto& k=*m.kernel_objects;
    auto& mount=writable_mount(m,c,nid,source,"rename");
    if(source.components.empty())return 0;
    exfat_check_path(m,c,nid,source.components);
    auto walk=[&](const std::vector<std::string>& components)->uint32_t{
        uint32_t parent_attribute=mount_root_attribute;
        for(std::size_t depth=1;depth<components.size();depth++){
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
        registry_guard(m,c,nid,destination);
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
    exfat_check_path(m,c,nid,target.components);
    uint32_t parent_attribute=mount_root_attribute;
    for(std::size_t depth=1;depth<target.components.size();depth++){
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
    k.writable_handles.emplace(fd,KernelObjects::WritableHandle{mount.key(target.components),flags&0x4103u,0,process_id(m,c),false,std::nullopt,target.device});
    return uint32_t(fd);
}
// IoFileMgr 3.74 directory open (user layer 0x81016844, core 0x81002dfc). The core takes one of two branches on a word
// (0x8102100c) that iofilemgr never stores and whose writer is not established: the VFS worker 0x81007248 through
// ksceIoDopen, or FIOS dir-open (Fios2 0x810025fd), which resolves overlays itself and translates its own errors. Only
// what both branches return alike is served: a successful open of an existing ur0 directory whose path no overlay
// changes. Worker order: parse, walk every component (0x81004bb8 flag 6: missing or read-refused ENOENT, a file used
// as a directory ENOTDIR), ACMgr read check of the target (ENOENT), a file target ENOTDIR; then the file object
// (vnode[0x94]++, which makes rmdir EBUSY) and exfatfs dopen 0x8100916c, which starts the iterator at the first slot.
// The descriptor comes from the same per-process space as files; the per-process limit is not modelled.
static uint32_t vfs_dopen(Machine& m,Cpu& c,uint32_t nid,const std::string& raw,const std::string& path){
    if(raw!=path)m.fault(c.r[15],nid,("directory open through a FIOS overlay depends on the unaudited FIOS gate: "+raw).c_str());
    auto failed=[&](uint32_t error)->uint32_t{
        char text[96];std::snprintf(text,sizeof text,"directory open error 0x%08x: the FIOS dir-open translation is not audited: ",error);
        m.fault(c.r[15],nid,(text+path).c_str());
    };
    VfsPath target;
    if(auto error=parse_vfs_path(path,target))return failed(error);
    if(auto error=unmounted_media(m,c,nid,target.device))return failed(*error);
    if(target.components.empty())m.fault(c.r[15],nid,("directory open of a mount root (parse result without components) is not audited: "+path).c_str());
    auto& mount=writable_mount(m,c,nid,target,"directory open");
    if(mount.volume.fat16())m.fault(c.r[15],nid,"FAT16 directory reads (0x8100f580) are not audited");
    exfat_check_path(m,c,nid,target.components);
    const WritableMount::Entry* entry=nullptr;
    for(std::size_t depth=1;depth<=target.components.size();depth++){
        entry=exfat_find(m,c,nid,mount,{target.components.begin(),target.components.begin()+depth});
        if(!entry)return failed(0x80010002u);
        if(depth<target.components.size()&&!entry->directory)return failed(0x80010014u);
        if(!acmgr_allows(m,c,nid,entry->attribute,1))return failed(0x80010002u);
    }
    if(!entry->directory)return failed(0x80010014u);
    const int fd=m.next_id++;
    m.kernel_objects->directory_handles.emplace(fd,KernelObjects::DirectoryHandle{target.device,mount.key(target.components),0,process_id(m,c)});
    return uint32_t(fd);
}
// IoFileMgr 3.74 sceIoDread (syscall 0x81001f25: 0x160-byte SceIoDirent copied in, then out whatever the result) and
// sceIoDclose (0x81016871). A file descriptor reaches the worker (0x810073c8, 0x8100749c) with file[0] == 0: ENOTDIR on
// both FIOS branches. exFAT dread 0x810093dc scans 32-byte slots from the cursor (0x8100ee4c): each entry set is one
// entry, in physical slot order, and the 0x00 marker ends the listing (0, cursor kept); "." and ".." do not exist on
// exFAT. An SCEDEL~ name whose node is still open (a silly-renamed file) is skipped. The entry fills st_* through
// exfat_stat and the name at +0x58. The bytes it leaves (st_private, the rest of the name, d_private and the tail, and
// the whole dirent at the end) keep the caller's bytes on the VFS branch but are cleared by the FIOS branch, so they are
// served only when the caller's bytes are already zero. Dclose frees the iterator; the descriptor goes on success.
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
    auto& mount=*(directory.device=="ur0"?k.ur0:k.vd0);
    uint8_t* out=m.ptr(dirent,0x160,true);
    auto cleared=[&](size_t from,size_t to){return std::all_of(out+from,out+to,[](uint8_t b){return b==0;});};
    const auto prefix=directory.key+'/';
    for(;;){
        const WritableMount::Entry* next=nullptr;
        for(const auto& [key,entry]:mount.entries)
            if(key.starts_with(prefix)&&key.find('/',prefix.size())==std::string::npos&&entry.slot>=directory.cursor&&(!next||entry.slot<next->slot))next=&entry;
        if(!next){
            if(!cleared(0,0x160))m.fault(c.r[15],nid,"end of directory over a non-zero dirent depends on the unaudited FIOS gate");
            return 0;
        }
        const std::string name=next->path.substr(next->path.rfind('/')+1);
        directory.cursor=next->slot+mount.entry_slots(name);
        if(name.starts_with("SCEDEL~")){
            const auto identity=directory.device+':'+prefix+mount.fold(name);
            if(k.deferred_removals.contains(identity))continue;
            m.fault(c.r[15],nid,("listing an SCEDEL~ entry with no open node (exfatfs 0x810032d8) is not audited: "+name).c_str());
        }
        if(!acmgr_allows(m,c,nid,next->attribute,1))m.fault(c.r[15],nid,("dread of an ACMgr-refused entry (0x8100010c skip) is not audited: "+name).c_str());
        if(name.size()>=0x100)m.fault(c.r[15],nid,"dirent name of 256 bytes or more (0x8100462c) is not audited");
        if(!cleared(0x40,0x58)||!cleared(0x58+name.size()+1,0x160))
            m.fault(c.r[15],nid,"dread over a dirent with non-zero bytes it does not fill depends on the unaudited FIOS gate");
        exfat_stat(mount,*next,out);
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
static bool has_other_applications(const KernelObjects& k){
    return std::any_of(k.applications.begin()+1,k.applications.end(),[](const auto& app){return app.has_value();})||
           std::any_of(k.running_applications.begin()+1,k.running_applications.end(),[](const auto& app){return app.has_value();});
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
    const bool preload=allow_activation&&k.path_launch->preload_thread;
    const std::array<int32_t,7> expected=preload?std::array<int32_t,7>{*k.shell_pid,pid,pid,pid,0,-1,0}:
        std::array<int32_t,7>{*k.shell_pid,-1,-1,-1,0,-1,0};
    if(k.foreground!=expected)return false;
    for(size_t i=1;i<k.applications.size();++i){
        const auto& app=k.applications[i];const auto& entry=k.running_applications[i];
        if(i==k.path_launch->slot){
            if(!app||!entry||app->type!=(preload?(app->main_started?0x12u:0x32u):0x31u)||app->pid!=pid||
               entry->pid!=pid||entry->id!=app->id||entry->flags!=unsigned(preload))return false;
        }else if(app||entry)return false;
    }
    return true;
}
// AppMgr 3.74 0x81002ff8 uses the full ID to reject stale handles after indexing.
// Negative selectors go through 0x81002bd8 instead, over the same 20 slots.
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
        const auto pid=selector==-2?int(process_id(m,c)):selector;
        for(size_t i=0;i<apps.size();i++)if(apps[i]&&apps[i]->pid==pid)return i;
        return {};
    }
    const bool shell=apps[0]&&apps[0]->pid>=0&&(apps[0]->pid&1)&&k.shell_pid==apps[0]->pid;
    for(size_t i=shell?1:0;i<apps.size();i++){
        if(!apps[i]||apps[i]->pid==-1)continue;
        const auto& app=*apps[i];
        if(selector==-3){
            if(app.pid>=0&&(app.pid&1)&&(app.type&0xff0)!=0x800){
                // 0x81002dac selects a class-1 application.
                if(k.path_launch&&k.path_launch->slot==i&&k.path_launch->staged_pid==app.pid)return i;
                m.fault(c.r[15],id,"AppMgr selector requires the application's +0x138 field");
            }
        }else if((app.type&0xf)==2){
            if(selector==-5)m.fault(c.r[15],id,"AppMgr selector requires the application's +0x138 field");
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
// +0x1ba4 because +0x1ba8 and +0x1bac reset to 2, and the running-list copy +0x50 is entry +0x3c,
// which 0x81008628 zeroes.
static void application_status(Machine& m,Cpu& c,uint32_t nid,size_t slot,std::array<uint8_t,128>& status){
    auto& k=*m.kernel_objects;const auto& app=*k.applications[slot];
    auto put=[&](std::size_t offset,uint32_t value){std::memcpy(status.data()+offset,&value,4);};
    if(!slot&&k.shell_pid&&*k.shell_pid==app.pid&&app.type==0x12)status[0x71]=2;
    else if(slot&&k.path_launch&&k.path_launch->replied&&k.path_launch->slot==slot&&
            k.path_launch->staged_pid==app.pid&&k.applications[0]&&k.shell_pid==k.applications[0]->pid&&
            (app.type==0x31||(app.type==(app.main_started?0x12u:0x32u)&&k.path_launch->preload_thread))){
        // No-option Path4, 0x8100b7b8 -> 0x8100b864 records the caller PID
        // and app ID. 0x81002a6c also copies +0x548 (descriptor +0x44,
        // set at 0x8100d070), +0x138 (class 1) and zeroed extra arguments.
        put(0,uint32_t(k.applications[0]->pid));put(0x44,k.applications[0]->id);
        // 0x81002ab0..2ae6 sets +0x38 from the foreground nibble.
        // +0x3c tests the separate process-start state (+0xaa0), still
        // one during preload and set to two only after ProcessMgr returns.
        put(0x3c,app.main_started);put(0x4c,1);status[0x71]=1;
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
static void timer_output(Machine& m,uint32_t pattern,uint32_t data){
    if(pattern)m.write(pattern,0x8000,4);
    if(data){m.write(data,0,4);m.write(data+4,0,4);}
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
    unsigned access=found->second.access&~0x6000u,mode=(kernel.dip_switches[152/32]>>(152%32))&1u?4:1,modes=found->second.modes;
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
    if(stored==value)return;
    stored=value;
    if(access==0x1000)return;
    persist_registry_value(*kernel.registry_store,path,value);
    notify_registry_change(machine,path);
}
// D38 string write (core 0x8100445c after its type, size and NUL checks): `size` bytes become the stored value, NULs and
// bytes after them included (0x8100039a). The equality test 0x8100038a compares `size` bytes with the stored value read
// into scratch 0x81019160: a longer stored value fails that read (0x800d2723) and is rewritten; a shorter one leaves
// stale scratch bytes in the comparison, which is not modelled when its own bytes match. Cached (rec+0x15 == 2) and
// class-0x1000 keys go through RAM slots whose boot state is not audited.
static void write_registry_string(Machine& machine,Cpu& cpu,uint32_t nid,const std::string& path,const std::string& bytes){
    auto& kernel=*machine.kernel_objects;
    const auto& attributes=kernel.registry_attributes.at(path);
    if(attributes.cached||(attributes.access&~0x6000u)==0x1000)machine.fault(cpu.r[15],nid,("registry string key kept in a RegMgr RAM slot is not modelled: "+path).c_str());
    auto& stored=kernel.registry_strings.at(path);
    if(stored==bytes)return;
    if(stored.size()<bytes.size()&&!bytes.compare(0,stored.size(),stored))
        machine.fault(cpu.r[15],nid,("registry string equality over stale RegMgr scratch bytes (0x8100038a) is not modelled: "+path).c_str());
    stored=bytes;
    persist_registry_record(*kernel.registry_store,"str",path,registry_hex(bytes));
    notify_registry_change(machine,path);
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
static void initialize_avconfig(Machine& machine,Cpu& cpu){
    auto& kernel=*machine.kernel_objects;
    if(kernel.avconfig)return;
    if(kernel.startup_context!=StartupContext::direct_entry||kernel.model_info!=0x10100||kernel.panel_hardware_flags||kernel.idu_mode||
       (kernel.dip_switches[152/32]&(1u<<(152%32))))machine.fault(cpu.r[15],0,"AVConfig startup profile is not audited");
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
}
// ThreadMgr 3.74 user priorities: relative 0x100000e0-0x1000011f are based on 160 for the full-game budget (type 0x1000000)
// and 96 otherwise; the result must lie in 64-191 (game) or 64-251. Returns 0 for an invalid priority.
static uint32_t user_priority(ProcessBudget budget,uint32_t raw){
    const bool game=budget==ProcessBudget::full_game;
    if(raw&0x10000000u)raw=raw-0x10000000u-0xe0u<=0x3fu?raw-0x10000000u-(game?0x60u:0xa0u):0u;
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
        if(waiter.cond_uid!=cond_uid||(!cond_uid&&waiter.mutex_work!=mutex_work))continue;
        auto& thread=m.threads.at(id);
        if(!best||(priority_order&&thread.priority<selected->priority)||((!priority_order||thread.priority==selected->priority)&&waiter.sequence<best->sequence)){selected=&thread;best=&waiter;}
    }
    return selected;
}
// A free lwmutex with kernel waiters passes ownership and the saved count to the next waiter.
static void lw_mutex_handoff(Machine& m,uint32_t work){
    if(m.read(work,4)||!m.read(work+4,4))return;
    auto thread=lw_waiter(m,0,work,m.read(work+12,4)&0x2000);
    if(!thread)m.fault(0,work,"lwmutex waiter count has no kernel waiter");
    m.write(work+4,m.read(work+4,4)-1,4);m.write(work,uint32_t(thread->id),4);m.write(work+8,m.kernel_objects->lw_waiters.at(thread->id).count,4);
    const auto& waiter=m.kernel_objects->lw_waiters.at(thread->id);
    if(waiter.timeout_address){
        // ThreadMgr copies the timeout back only after taking the mutex again.
        m.write(waiter.timeout_address,waiter.remaining,4);
        thread->cpu.r[0]=waiter.expired?0x80028005u:0;
    }
    m.kernel_objects->lw_waiters.erase(thread->id);thread->state=Thread::ready;
}
// ThreadMgr 3.74 0x81024094 waits on the condition. Signal and timeout
// (0x8102412c) both enter the untimed mutex acquisition at 0x81024172.
static void lw_relock(Machine& m,int id,bool expired){
    auto& waiter=m.kernel_objects->lw_waiters.at(id);
    waiter.cond_uid=0;waiter.expired=expired;
    if(waiter.deadline){
        waiter.remaining=waiter.deadline>m.microseconds?uint32_t(waiter.deadline-m.microseconds):0;
        waiter.deadline=0;
    }
    const uint32_t work=waiter.mutex_work;
    m.write(work+4,m.read(work+4,4)+1,4);
    lw_mutex_handoff(m,work);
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
    for(auto& [uid,flag]:m.kernel_objects->event_flags){
        std::erase_if(flag.waiting,[&](const auto& wait){
            if(!wait.deadline||m.microseconds<wait.deadline)return false;
            auto& thread=m.threads.at(wait.thread);
            m.write(wait.timeout_address,0,4);if(wait.output)m.write(wait.output,flag.pattern,4);
            thread.cpu.r[0]=0x80028005u;thread.wake=0;thread.state=Thread::ready;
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
void expire_cond_waits(Machine& m){
    auto& light=m.kernel_objects->lw_waiters;
    for(auto it=light.begin();it!=light.end();){
        if(!it->second.deadline||m.microseconds<it->second.deadline){++it;continue;}
        // Handoff can erase a different waiter on the same work area.
        const int id=it->first;
        lw_relock(m,id,true);
        it=light.upper_bound(id);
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
    if(wait.output)m.write(wait.output,flag.pattern,4);
    if(wait.mode&4)flag.pattern&=~wait.bits;
    if(wait.mode&2)flag.pattern=0;
    return true;
}
static const char* budget_name(ProcessBudget budget){return budget==ProcessBudget::full_game?"full-game":budget==ProcessBudget::other?"other":"unspecified";}
static void record_startup(std::ostream& out,const Machine& m){
    const auto& kernel=*m.kernel_objects;
    out<<"startup_context="<<(kernel.startup_context==StartupContext::direct_entry?"direct-entry":"unspecified")<<" wakeup_factor=";
    if(kernel.wakeup_factor)out<<"0x"<<std::hex<<*kernel.wakeup_factor<<std::dec;
    else out<<"unspecified";
    if(kernel.power_state)out<<" power_status=0x"<<std::hex<<kernel.power_state->status()<<std::dec;
    out<<"\nregistry_store="<<(kernel.registry_store?"loaded":"none")<<" registry_values="<<kernel.registry.size()<<" idstorage_leaves=";
    if(kernel.idstorage)out<<std::count_if(kernel.idstorage->begin(),kernel.idstorage->end(),[](auto& leaf){return leaf.second.has_value();})
        <<" idstorage_absent="<<std::count_if(kernel.idstorage->begin(),kernel.idstorage->end(),[](auto& leaf){return !leaf.second;});
    else out<<"none";
    out<<" sdstor_active=0x"<<std::hex<<unsigned(kernel.sdstor_active)<<std::dec<<" emmc_absent="<<(kernel.emmc_absent?std::to_string(kernel.emmc_absent->size()):"none")<<" media_empty="<<(kernel.media_empty?std::to_string(kernel.media_empty->size()):"none")
        <<" ur0_entries="<<(kernel.ur0?std::to_string(kernel.ur0->entries.size()):"none")<<"\n";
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
    if(kernel.auto_suspend_interval)out<<"auto_suspend_us="<<*kernel.auto_suspend_interval<<" power_ticks="<<kernel.power_ticks<<"\n";
    const auto& initial_process=kernel.processes.at(1);
    out<<"process_display_flags="<<(initial_process.display_flags?std::to_string(*initial_process.display_flags):"unspecified")
       <<" sysroot_title_id="<<(initial_process.sysroot_title_id?"present":"absent")<<"\n";
    out<<"shared_gxm_parameter_buffer="<<(kernel.shared_gxm_parameter_buffer?std::to_string(kernel.shared_gxm_parameter_buffer->block):"none")
       <<" shared_gxm_parameter_references="<<(kernel.shared_gxm_parameter_buffer?kernel.shared_gxm_parameter_buffer->references:0)<<"\n";
}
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
// For vs0 and the pd0 data subtree, SCE/ELF images are listed but their bytes are never served.
static void load_assets(std::map<std::string,KernelObjects::SystemFile>& files,const std::filesystem::path& root,bool exclude_images){
#ifdef _WIN32
    namespace fs=std::filesystem;
    uint64_t total=0;
    for(const auto& item:fs::recursive_directory_iterator(root)){
        WIN32_FILE_ATTRIBUTE_DATA info{};
        if(!GetFileAttributesExW(item.path().c_str(),GetFileExInfoStandard,&info)||
           (info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))throw Fault("invalid system asset installation entry");
        if(item.is_directory())continue;
        uint64_t size=item.file_size();
        if(!item.is_regular_file()||size>(128u<<20)||(total+=size)>(256u<<20)||files.size()>=4096)
            throw Fault("invalid or oversized system asset installation");
        auto key=asset_key(item.path().lexically_relative(root).generic_string());
        auto [it,inserted]=files.try_emplace(key);
        if(!inserted)throw Fault("ambiguous system asset file name");
        auto& file=it->second;
        file.bytes.resize(size);
        std::ifstream input(item.path(),std::ios::binary);
        if(!input.read(reinterpret_cast<char*>(file.bytes.data()),std::streamsize(size))||input.peek()!=EOF)
            throw Fault("system asset file changed or unreadable");
        if(exclude_images&&size>=4&&(!std::memcmp(file.bytes.data(),"SCE\0",4)||!std::memcmp(file.bytes.data(),"\x7f" "ELF",4))){
            total-=size;file.executable=true;file.bytes.clear();file.bytes.shrink_to_fit();
        }
        // SceIoStat, exfatfs 3.74 0x81001af8. Regular file, user/system read, installation dates.
        uint32_t mode=0020000|0400|04;
        std::memcpy(file.stat.data(),&mode,4);
        uint32_t attr=info.dwFileAttributes&0x27;
        std::memcpy(file.stat.data()+4,&attr,4);
        std::memcpy(file.stat.data()+8,&size,8);
        auto date=[&](unsigned offset,const FILETIME& time){
            SYSTEMTIME t{};
            if(!FileTimeToSystemTime(&time,&t))throw Fault("invalid system asset installation date");
            uint16_t fields[]={t.wYear,t.wMonth,t.wDay,t.wHour,t.wMinute,t.wSecond};
            std::memcpy(file.stat.data()+offset,fields,sizeof fields);
        };
        date(16,info.ftCreationTime);date(32,info.ftLastAccessTime);date(48,info.ftLastWriteTime);
    }
    if(files.empty())throw Fault("empty system asset installation");
#else
    throw Fault("system asset installation metadata adapter unavailable");
#endif
}

void FrontPointer::release(KernelObjects& k,uint64_t now){
    if(owner<0)return;
    if(auto it=k.processes.find(owner);it!=k.processes.end()){
        auto& ring=it->second.touch_rings[0];
        ring.samples[ring.next]={now};
        ring.next=(ring.next+1)%64;
    }
    owner=-1;
}
void FrontPointer::update(KernelObjects& k,uint64_t now,bool press,int x,int y,int width,int height){
    // AppMgr activation selects the application while Shell keeps its overlay.
    const int pid=k.foreground[1]>0?k.foreground[1]:k.foreground[0]>0?k.foreground[0]:1;
    if(press||owner!=pid)release(k,now);
    if(!press&&owner<0)return;
    const auto it=k.processes.find(pid);
    if(it==k.processes.end()||width<=0||height<=0||x<0||x>=width||y<0||y>=height||
       !(it->second.touch_sampling_mask&1)||!(it->second.active_touch_regions[0]&1)){
        release(k,now);
        return;
    }
    if(press){owner=pid;id=(id+1)&0x7f;}
    // StretchDIBits uses the full client rectangle. Map both endpoints to
    // the same inclusive PCH-1000 panel bounds returned by GetPanelInfo.
    auto map_axis=[](int v,int size,int last){
        return uint16_t(size>1?(int64_t(v)*last+(size-1)/2)/(size-1):0);
    };
    auto& ring=it->second.touch_rings[0];
    ring.samples[ring.next]={now,0,true,id,map_axis(x,width,1919),map_axis(y,height,1087)};
    ring.next=(ring.next+1)%64;
}
struct Host {
#ifdef _WIN32
    FrontPointer pointer;
    HWND window=nullptr;
    struct AudioPort {
        HWAVEOUT wave=nullptr;
        WAVEHDR header{};
        std::vector<int16_t> samples;
        unsigned rate=0,channels=0,frames=0;
        int volume[2]={32768,32768};
    };
    // Ports by {process, port ID}: SceAudio 3.74 keeps them in process-local
    // storage (0x81000646). WinMM retains the addresses of the header and PCM
    // while queued, so live ports must never move.
    std::map<std::pair<int,uint32_t>,AudioPort> audio;
    // Host streams are shared, Vita descriptors are process-local.
    struct Tty {std::map<int,FILE*> files;std::array<int,3> standard_files{};};
    std::map<int,Tty> tty;
#endif
    std::chrono::steady_clock::time_point started=std::chrono::steady_clock::now();
};
#ifdef _WIN32
static LRESULT CALLBACK wndproc(HWND w,UINT msg,WPARAM wp,LPARAM lp){
    if(msg==WM_NCCREATE){
        auto* creation=reinterpret_cast<CREATESTRUCTW*>(lp);
        SetWindowLongPtrW(w,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(creation->lpCreateParams));
    }
    auto* m=reinterpret_cast<Machine*>(GetWindowLongPtrW(w,GWLP_USERDATA));
    if(m&&(msg==WM_LBUTTONDOWN||msg==WM_MOUSEMOVE||msg==WM_LBUTTONUP||
           msg==WM_CAPTURECHANGED||msg==WM_CANCELMODE||msg==WM_KILLFOCUS||msg==WM_DESTROY)){
        auto& h=*static_cast<Host*>(m->host);
        auto& pointer=h.pointer;
        const bool press=msg==WM_LBUTTONDOWN;
        if(press||pointer.owner>=0){
            const auto now=std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now()-h.started).count();
            if(press||(msg==WM_MOUSEMOVE&&(wp&MK_LBUTTON))){
                RECT client{};
                GetClientRect(w,&client);
                pointer.update(*m->kernel_objects,now,press,short(LOWORD(lp)),short(HIWORD(lp)),client.right,client.bottom);
            }else pointer.release(*m->kernel_objects,now);
            if(press&&pointer.owner>=0)SetCapture(w);
            if(pointer.owner<0&&GetCapture()==w)ReleaseCapture();
        }
    }
    if(msg==WM_CLOSE){DestroyWindow(w);return 0;}return DefWindowProcW(w,msg,wp,lp);
}
static void wait_audio(Machine& m,Host::AudioPort& h){
    auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(2000+(h.rate?uint64_t(h.frames)*1000/h.rate:0));
    while(!(h.header.dwFlags&WHDR_DONE)&&h.header.dwBufferLength){
        if(std::chrono::steady_clock::now()>deadline)throw Fault("host audio playback stalled");
        m.poll();std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}
#endif
KernelObjects::KernelObjects(StartupContext context):startup_context(context){
    switch(context){
    // D9/D18 virtual startup: no wake event, display override or Sysroot launch title.
    case StartupContext::direct_entry: wakeup_factor=0;processes.at(1).display_flags=0;break;
    case StartupContext::unspecified: break;
    default: throw Fault("unsupported console startup context");
    }
}
Machine::Machine(StartupContext startup):kernel_objects(std::make_unique<KernelObjects>(startup)){host=new Host;}
Machine::~Machine(){auto h=static_cast<Host*>(host);
#ifdef _WIN32
    for(auto& [key,port]:h->audio)if(port.wave){
        waveOutReset(port.wave);
        if(port.header.dwFlags&WHDR_PREPARED)waveOutUnprepareHeader(port.wave,&port.header,sizeof(port.header));
        waveOutClose(port.wave);
    }
    if(h->window&&IsWindow(h->window))DestroyWindow(h->window);
#endif
    delete h;
}
void KernelObjects::AddressSpace::exchange(Machine& m) noexcept{
    memory.swap(m.memory);
    recent_regions.swap(m.recent_regions);
    blocks.swap(m.blocks);
    lwmutexes.swap(m.lwmutexes);
    std::swap(next_memory,m.next_memory);
    std::swap(timer_base,m.timer_base);
    std::swap(exclusive_outstanding,m.exclusive_outstanding);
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
    service_pages.swap(m.service_pages);
    std::swap(service_pages_keys,m.service_pages_keys);
    service_host_time.swap(m.service_host_time);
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
               m.current!=launch->activation_caller||m.threads.at(m.current).state!=Thread::waiting))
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
void stage_process_image_by_path(Machine& m,int pid,const std::string& path){
    const auto& images=m.kernel_objects->prepared_images;
    auto found=images.find(path);
    if(pid<=1||found==images.end())throw Fault("secondary process path was not prepared");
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
void Machine::map(uint32_t base,uint32_t size,uint32_t flags,const uint8_t* data,uint32_t count){
    if(!size||count>size||uint64_t(base)+size>0x100000000ull)throw Fault("invalid memory mapping");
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
// ARM ARM DDI0406C A3.4: the global monitor matches physical storage.
// Within this runtime a publisher and offset uniquely identify the bytes.
// The 32-byte reservation granule never straddles a page-aligned view.
static void invalidate_reservations(Machine& m,uint32_t owner,uint32_t address,uint32_t bytes){
    auto& k=*m.kernel_objects;
    bool held=false;
    for(auto& [id,t]:m.threads)if(t.cpu.exclusive){
        if(id!=m.current){
            auto thread=k.thread_process.find(id);
            uint32_t process=thread==k.thread_process.end()?1u:uint32_t(thread->second);
            uint32_t granule=t.cpu.exclusive_address&~31u;
            for(const auto& [uid,v]:k.block_views)if(v.process==process&&granule-v.base<v.size){
                process=v.owner;granule=v.source_base+(granule-v.base);break;
            }
            if(process==owner&&uint64_t(address)<uint64_t(granule)+32&&uint64_t(granule)<uint64_t(address)+bytes)
                t.cpu.exclusive=false;
        }
        held|=t.cpu.exclusive;
    }
    m.exclusive_outstanding=held;
    k.view_reservations=held&&!k.block_views.empty();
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
        return r.data.data()+(address-r.base);
    }
    m.fault(pc,address,"unmapped process destination");
}
uint8_t* Machine::ptr(uint32_t a,uint32_t n,bool write){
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
    if(!write&&!(r.flags&4))throw Fault("memory is not readable");return r.data.data()+a-r.base;}
    fault(pc_of(),a,"unmapped guest memory");
}
uint32_t Machine::read(uint32_t a,unsigned n){auto p=ptr(a,n);uint32_t v=0;for(unsigned j=0;j<n;j++)v|=uint32_t(p[j])<<(j*8);return v;}
void Machine::write(uint32_t a,uint32_t v,unsigned n){auto p=ptr(a,n,true);for(unsigned j=0;j<n;j++)p[j]=uint8_t(v>>(j*8));}
uint64_t Machine::load_exclusive(Cpu& cpu,uint32_t address,unsigned bytes){
    if((bytes!=1&&bytes!=2&&bytes!=4&&bytes!=8)||address%bytes||(timer_base&&address>=timer_base&&address<timer_base+4096))fault(cpu.r[15],address,"unsupported exclusive load size/alignment/device");
    uint64_t value=read(address,bytes==8?4:bytes);if(bytes==8)value|=uint64_t(read(address+4,4))<<32;
    if(!kernel_objects->block_views.empty())kernel_objects->view_reservations=true;
    cpu.exclusive=true;exclusive_outstanding=true;cpu.exclusive_address=address;cpu.exclusive_size=bytes;exclusive_loads++;return value;
}
uint32_t Machine::store_exclusive(Cpu& cpu,uint32_t address,unsigned bytes,uint64_t value){
    if((bytes!=1&&bytes!=2&&bytes!=4&&bytes!=8)||address%bytes)fault(cpu.r[15],address,"unsupported exclusive store size/alignment");
    if(!std::any_of(memory.begin(),memory.end(),[&](auto&r){return r.flags&2&&address>=r.base&&uint64_t(address)+bytes<=uint64_t(r.base)+r.size;}))fault(cpu.r[15],address,"exclusive store to protected or unmapped memory");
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
    if(!size||size>128*1024*1024)throw Fault("invalid main memory allocation size");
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
uint32_t Machine::allocate_cdram(uint32_t size,uint32_t flags){
    if(!size||size%0x40000||size>128*1024*1024)throw Fault("invalid CDRAM allocation size/alignment");
    // CDRAM VAs can overlap across processes, the physical budget cannot.
    // A selected child parks the Shell in its own AddressSpace slot.
    uint64_t used=size;
    auto count=[&](const auto& regions){
        for(const auto& region:regions)if(region.base>=0xa0000000u&&region.base<0xa8000000u)
            used+=region.size;
    };
    count(memory);
    for(const auto& [pid,process]:kernel_objects->processes)if(pid!=1)count(process.address_space.memory);
    if(used>128*1024*1024)throw Fault("CDRAM allocation budget exhausted");
    uint64_t candidate=0xa0000000;
    while(candidate+size<=0xa8000000ull){auto overlap=std::find_if(memory.begin(),memory.end(),[&](auto& r){return candidate<uint64_t(r.base)+r.size&&uint64_t(r.base)<candidate+size;});
        if(overlap==memory.end()){map(uint32_t(candidate),size,flags);return uint32_t(candidate);}
        candidate=(uint64_t(overlap->base)+overlap->size+0x3ffff)&~uint64_t(0x3ffff);
    }throw Fault("CDRAM allocation budget exhausted");
}
// The last composed panel frame: written at session end and with a stop's evidence.
static void write_frame(const Machine& m){
    if(m.scanout.empty())return;
    std::ofstream frame("frame.ppm",std::ios::binary);frame<<"P6\n"<<m.scanout_width<<" "<<m.scanout_height<<"\n255\n";
    frame.write(reinterpret_cast<const char*>(m.scanout.data()),std::streamsize(m.scanout.size()));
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
        const auto service=owner!=kernel_objects->thread_process.end()&&owner->second==kernel_objects->memory_process?
            imports.find(thread.cpu.r[15]&~1u):imports.end();
        evidence<<std::dec<<"guest_thread="<<id<<" state="<<states[thread.state]<<" wake="<<thread.wake<<std::hex<<" priority=0x"<<thread.priority
                <<" pc=0x"<<thread.cpu.r[15]<<" lr=0x"<<thread.cpu.r[14]<<" sp=0x"<<thread.cpu.r[13]
                <<" service="<<(service!=imports.end()?service->second.name:std::string("-"))<<std::dec<<"\n";
    }
    // Threads parked on a kernel lwmutex or lwcond: the work area's owner, count and kernel waiter count.
    for(const auto& [id,waiter]:kernel_objects->lw_waiters){
        evidence<<std::dec<<"lw_waiter thread="<<id<<std::hex<<" cond=0x"<<waiter.cond_uid<<" work=0x"<<waiter.mutex_work<<" count="<<std::dec<<waiter.count;
        if(auto owner=lwmutexes.find(waiter.mutex_work);owner!=lwmutexes.end()&&kernel_objects->memory_process==1)
            evidence<<" owner="<<read(waiter.mutex_work,4)<<" held="<<read(waiter.mutex_work+8,4)<<" waiters="<<read(waiter.mutex_work+4,4);
        evidence<<"\n";
    }
    {
        std::vector<std::pair<uint64_t,uint32_t>> costly;uint64_t total=0,calls=0;
        for(const auto& [address,account]:service_host_time){costly.emplace_back(account.first,address);total+=account.first;calls+=account.second;}
        std::sort(costly.rbegin(),costly.rend());
        evidence<<std::dec<<"host_service_microseconds="<<total<<" service_calls="<<calls<<"\n";
        for(size_t i=0;i<costly.size()&&i<12;i++){
            const auto service=imports.find(costly[i].second);const auto& account=service_host_time.at(costly[i].second);
            evidence<<"host_service="<<(service!=imports.end()?service->second.name:std::string("bound"))<<std::hex<<" address=0x"<<costly[i].second<<std::dec
                    <<" microseconds="<<account.first<<" calls="<<account.second<<"\n";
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
void Machine::poll(){auto h=static_cast<Host*>(host);microseconds=std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-h->started).count();
#ifdef _WIN32
    MSG msg;while(PeekMessageW(&msg,nullptr,0,0,PM_REMOVE)){TranslateMessage(&msg);DispatchMessageW(&msg);}
    if(h->window&&!IsWindow(h->window))running=false;
    buttons=0;if(h->window&&GetForegroundWindow()==h->window)for(auto [key,mask]:{std::pair<int,uint32_t>{VK_UP,16},{VK_RIGHT,32},{VK_DOWN,64},{VK_LEFT,128},{'Z',0x4000},{'X',0x2000},{'C',0x8000},{'V',0x1000},{VK_RETURN,8},{VK_SPACE,1},{'Q',256},{'E',512}})if(GetAsyncKeyState(key)&0x8000)buttons|=mask;
#endif
    if(!input_replay.empty()){buttons=0;for(auto [at,mask]:input_replay){if(at>microseconds)break;buttons=mask;}}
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
        it=k.thread_end_waits.erase(it);
    }
}
// D16: retain each destination independently. Only the built-in panel
// feeds the host window. Latch descriptors, not copies of guest pixels.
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
        if(head||(!base&&!overlay))continue;
        // Apply both flips before selecting a plane. Disabling one leaves the other intact.
        if(k.active_base[0]&&k.active_overlay[0])m.fault(0,head,"simultaneous IFTU planes need merge composition");
        const auto& plane=k.active_base[0]?k.active_base[0]:k.active_overlay[0];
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
        return r.data.data()+(address-r.base);
    }
    m.fault(0,address,"unmapped display plane");
}

void compose_panel(Machine& m){
    auto& k=*m.kernel_objects;
    if(k.display_viewport[0][0]||k.display_viewport[0][1])m.fault(0,0,"display viewport scaling is not implemented");
    int owner=k.memory_process;
    if(k.display_merge_configured||k.display_color_configured||k.active_overlay[0]||k.active_base[0]){
        const bool base=k.active_base[0].has_value();
        const auto& plane=base?k.active_base[0]:k.active_overlay[0];
        if(!plane||(base&&k.active_overlay[0])||
           k.display_owner[0][base?0:1]!=plane->owner||plane->base!=m.framebuffer||
           k.display_merge_conf[0]!=std::array<uint32_t,2>{2,256})
            m.fault(0,0,"IFTU merge/color-conversion requires a sole full-alpha plane");
        if(k.display_invert[0]>1)m.fault(0,k.display_invert[0],"unsupported panel color-conversion mode");
        owner=plane->owner;
    }
    // Display 3.74 0x810030be/0x810031c8: full-range RGB has diagonal
    // coefficients 512/512. Inversion negates them and adds full scale.
    const auto mask=k.display_invert[0]==1?255u:0u;
    const auto* source=panel_source(m,owner,m.framebuffer,m.pitch*m.height*4);
    m.scanout.resize(size_t(m.width)*m.height*3);m.scanout_width=m.width;m.scanout_height=m.height;
    for(unsigned y=0;y<m.height;y++)for(unsigned x=0;x<m.width;x++){
        auto p=source+(size_t(y)*m.pitch+x)*4;
        auto out=&m.scanout[(size_t(y)*m.width+x)*3];
        for(unsigned i=0;i<3;i++)out[i]=uint8_t(p[i]^mask);
    }
}
void Machine::present(){auto h=static_cast<Host*>(host);
    latch_overlays(*this);
    if(!framebuffer){
#ifdef _WIN32
        if(h->window){RECT rect;GetClientRect(h->window,&rect);auto dc=GetDC(h->window);FillRect(dc,&rect,static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH)));ReleaseDC(h->window,dc);}
#endif
        return;
    }
    compose_panel(*this);
#ifdef _WIN32
    if(!h->window){WNDCLASSW wc{};wc.lpfnWndProc=wndproc;wc.hInstance=GetModuleHandleW(nullptr);wc.lpszClassName=L"psvita-native";wc.hbrBackground=static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH));RegisterClassW(&wc);
        h->window=CreateWindowW(wc.lpszClassName,L"psvita-native | original software | arrows, Z/X/C/V",WS_OVERLAPPEDWINDOW,CW_USEDEFAULT,CW_USEDEFAULT,980,590,nullptr,nullptr,wc.hInstance,this);if(!h->window)throw Fault("window creation failed");ShowWindow(h->window,SW_SHOW);}
    std::vector<uint32_t> rgb(width*height);
    for(unsigned y=0;y<height;y++)for(unsigned x=0;x<width;x++){auto p=scanout.data()+(y*width+x)*3;rgb[y*width+x]=(uint32_t(p[0])<<16)|(uint32_t(p[1])<<8)|p[2];}
    BITMAPINFO bi{};bi.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);bi.bmiHeader.biWidth=width;bi.bmiHeader.biHeight=-int(height);bi.bmiHeader.biPlanes=1;bi.bmiHeader.biBitCount=32;
    RECT rect;GetClientRect(h->window,&rect);auto dc=GetDC(h->window);StretchDIBits(dc,0,0,rect.right,rect.bottom,0,0,width,height,rgb.data(),&bi,DIB_RGB_COLORS,SRCCOPY);ReleaseDC(h->window,dc);
#endif
    frames++;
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
    k.view_reservations=true;
    return uid;
}
// ---- D39: FIOS overlays, PFS redirect drives and AppMgr work-directory mounts ----
// FIOS 3.74 normaliser 0x8100014c mode 2, traced for an alphanumeric device followed by plain components: separators
// ('/' or '\\') collapse and one follows the colon.
static std::string fios_normalise(Machine& m,Cpu& c,uint32_t nid,const std::string& path){
    const auto colon=path.find(':');
    if(colon==std::string::npos||colon==0||colon>=0x10||colon==5||
       !std::all_of(path.begin(),path.begin()+ptrdiff_t(colon),[](char ch){return std::isalnum(uint8_t(ch));}))
        m.fault(c.r[15],nid,("FIOS path normalisation is not audited: "+path).c_str());
    std::string normal=path.substr(0,colon+1);
    bool separator=true; // a virtual separator follows the colon
    for(size_t i=colon+1;i<path.size();i++){
        const char ch=path[i];
        if(ch=='/'||ch=='\\'){separator=true;continue;}
        if(separator&&ch=='.')m.fault(c.r[15],nid,("FIOS dot component normalisation is not audited: "+path).c_str());
        if(separator){normal+='/';separator=false;}
        normal+=ch;
    }
    // 0x81000440 turns an overlay's bare "dev:" into "dev:/"; a device root as a path to resolve is not traced.
    if(normal.size()==colon+1)m.fault(c.r[15],nid,("FIOS normalisation of a device root is not audited: "+path).c_str());
    return normal;
}
// FIOS 3.74 ksceFiosKernelOverlayAddForProcess core 0x81000a50 for a privileged caller: type above 3 is 0x8082001a, a
// normalised path of 0x124 bytes or more 0x80820005, and more than 64 low-order (< 0x80) entries or a full view (0x80)
// 0x80820019. There is no duplicate check.
static uint32_t fios_add_overlay(Machine& m,int pid,uint8_t type,uint8_t order,const std::string& dst,const std::string& src,uint32_t& id){
    auto& overlays=m.kernel_objects->fios_overlays;id=0;
    if(type>3)return 0x8082001au;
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
// FIOS 3.74 resolver 0x8100135c after normalisation: one pass in list order, byte-exact and case-sensitive prefix
// matches at a component boundary; each match substitutes and the scan continues on the new path. OPAQUE (type 0) is
// pure substitution; the probing types stop. A result of max bytes or more is 0x80820018.
static uint32_t fios_substitute(Machine& m,Cpu& c,uint32_t nid,int pid,std::string& path,uint32_t max){
    for(const auto& overlay:m.kernel_objects->fios_overlays){
        if(overlay.pid!=pid||path.compare(0,overlay.dst.size(),overlay.dst))continue;
        if(overlay.dst.back()!='/'&&path.size()>overlay.dst.size()&&path[overlay.dst.size()]!='/')continue;
        if(overlay.type)m.fault(c.r[15],nid,"TRANSLUCENT, WRITABLE and NEWER FIOS overlays are not implemented");
        std::string rest=path.substr(overlay.dst.size()),out=overlay.src;
        if(!rest.empty()){
            if(out.back()=='/'&&rest.front()=='/')rest.erase(0,1);
            else if(out.back()!='/'&&rest.front()!='/')out+='/';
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
// source within 62 bytes (else 0x80010016); an existing drive is 0x80010011. At 0x81000198..0x810001fc both
// modes select PFS_REDIRECT_INF. Mode 0x14 sets mount flags 0x1001 and only exposes immutable vs0 assets.
static uint32_t pfs_mount(Machine& m,Cpu& c,uint32_t nid,const std::string& source,const std::string& drive,uint64_t authid,uint32_t mode){
    if(drive.empty()||drive.size()>0x1f||source.size()>62)return 0x80010016u;
    if(m.kernel_objects->pfs_drives.contains(drive))return 0x80010011u;
    if(!((mode==0x15&&source.starts_with("ur0:/"))||(mode==0x14&&source.starts_with("vs0:/"))))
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
        const auto prefix=m.kernel_objects->ur0?m.kernel_objects->ur0->key(source.components)+"/":std::string();
        for(const auto& [fd,handle]:m.kernel_objects->writable_handles)
            if(handle.device=="ur0"&&handle.key.starts_with(prefix))m.fault(c.r[15],nid,"PFS unmount with files open under its source is not audited");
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
    const auto rest=resolved.substr(at+1);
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
    if(auto error=fios_add_overlay(m,pid,0,0x81,dst,src,mount.overlay)){app_mount_release(m,c,nid,mount);return error;}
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
// AppMgr 3.74 WorkDirMount core 0x8101deb0 for id 0xc8 and mount engine 0x81019e94 with a generated name.
static uint32_t work_dir_mount(Machine& m,Cpu& c,uint32_t nid,uint32_t id,std::array<uint8_t,16>& out){
    auto& k=*m.kernel_objects;const int pid=int(process_id(m,c));
    auto app=std::find_if(k.applications.begin(),k.applications.end(),[&](auto& a){return a&&a->pid==pid;});
    if(app==k.applications.end())return 0x80801002u; // 0x8101e250
    // The shell's declared slot keeps entry+0x6e8 bits 0x10/0x20 clear: no media-mount limit or busy check.
    if(app!=k.applications.begin()||!k.shell_pid||*k.shell_pid!=pid)m.fault(c.r[15],id,"WorkDirMount flags of non-shell applications are not audited");
    // 0x81019698("ur0:temp/sqlite", 1): getstat, then mkdir "ur0:temp" and "ur0:temp/sqlite" with mode 6 under permission
    // 0x80 (the shell's level-0x40 table); EEXIST continues and any other error returns.
    if(!k.ur0)m.fault(c.r[15],id,"WorkDirMount needs the D34 ur0");
    if(!exfat_find(m,c,nid,*k.ur0,{"temp","sqlite"}))
        for(const char* directory:{"ur0:temp","ur0:temp/sqlite"})
            if(auto error=vfs_mkdir(m,c,nid,directory,6);error&&error!=0x80010011u)return error;
    // 0x8101a834: "td" + 12 hex digits of ksceSblRngPseudoRandomNumber + ':'.
    const std::string name=random_hex_name("td",':');
    const uint64_t authid=k.processes.at(pid).auth_id.value_or(0);
    if(!authid)m.fault(c.r[15],id,"WorkDirMount caller has no auth id");
    // A node of this process for the id returns its existing name with 0x80800003 after approving the caller again.
    for(const auto& mount:k.app_mounts)if(mount.pid==pid&&mount.id==id){
        std::memcpy(out.data(),mount.name.c_str(),std::min<size_t>(mount.name.size()+1,16));
        if(mount.drive.empty())return 0x80800003u;
        const auto error=pfs_approve(m,c,nid,mount.drive,authid);
        return int32_t(error)>=0||error==0x80010011u?0x80800003u:error;
    }
    const std::string source="ur0:/temp/sqlite";
    if(auto error=mount_redirect(m,c,nid,pid,id,source,name,authid,0x15))return error;
    std::memcpy(out.data(),name.c_str(),name.size()+1);
    return 0;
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
// D43: kernel getstat of a pd0 path. Installed data assets are known; an entry outside data/ that exists in the
// installation is ciphertext and stops until a bound decrypted tree is implemented. Anything else is absent (exFAT).
static uint32_t pd0_kernel_getstat(Machine& m,Cpu& c,uint32_t nid,const std::string& path){
    auto& k=*m.kernel_objects;
    if(k.pd0_data.empty())return absent_partition_error(m,c,nid,"pidata");
    const auto key=asset_key(path.substr(4));
    if(key.starts_with("data/")){
        if(k.pd0_data.contains(key.substr(5)))m.fault(c.r[15],nid,"kernel read of a pd0 data asset is not audited");
        return 0x80010002u;
    }
    // Directories are listed with a trailing '/'. A file used as a directory is not audited.
    for(size_t end=key.find('/');end!=std::string::npos;end=key.find('/',end+1))
        if(k.pd0_entries.contains(key.substr(0,end)))m.fault(c.r[15],nid,("pd0 path through a file is not audited: "+path).c_str());
    if(k.pd0_entries.contains(key)||k.pd0_entries.contains(key+"/"))
        m.fault(c.r[15],nid,("pd0 entry outside data/ needs a bound decrypted tree (D43): "+path).c_str());
    return 0x80010002u;
}
// AppMgr 3.74 GameDataMount core 0x8101b4c0. Only the branch that ends at the missing PARAM.SFO is implemented;
// the second and third paths are read only after it.
static uint32_t game_data_mount(Machine& m,Cpu& c,uint32_t nid,const std::optional<std::string>& path,bool output){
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
    if(!param.starts_with("pd0:"))m.fault(c.r[15],nid,("GameDataMount source device is not audited: "+*path).c_str());
    const auto error=pd0_kernel_getstat(m,c,nid,param);
    if(!error)m.fault(c.r[15],nid,"GameDataMount of an installed title is not implemented");
    return error==0x80010002u?0x8080000du:error;
}
// AppMgr 3.74 ksceAppMgrUmount 0x81019294 -> 0x810191c4: release, then the overlay, then the process node.
static uint32_t app_umount(Machine& m,Cpu& c,uint32_t nid,const std::array<char,17>& name){
    auto& k=*m.kernel_objects;const int pid=int(process_id(m,c));
    auto app=std::find_if(k.applications.begin(),k.applications.end(),[&](auto& a){return a&&a->pid==pid;});
    if(app==k.applications.end())return 0x80801002u;
    if(app!=k.applications.begin()||!k.shell_pid||*k.shell_pid!=pid)m.fault(c.r[15],nid,"Umount busy checks of non-shell applications are not audited");
    auto mount=std::find_if(k.app_mounts.begin(),k.app_mounts.end(),[&](const auto& a){return a.pid==pid&&!std::strncmp(a.name.c_str(),name.data(),16);});
    if(mount==k.app_mounts.end())return 0x80800002u;
    if(auto error=app_mount_release(m,c,nid,*mount))return error;
    fios_remove_overlay(m,pid,mount->overlay);
    k.app_mounts.erase(mount);return 0;
}
// AppMgr 3.74 process teardown 0x81018470: every mount of the pid is released and its overlay removed, results ignored.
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
// (set at 0x8100b2fe, 0x8100b312) and ksceSblUtMgrHasStoreFlag (0x8100b89c) byte 0x81013951 (0x8100b23c). tm0 is exFAT on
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
bool Machine::service(Cpu& c){
    const uint32_t address=c.r[15]&~1u;
    if(service_pages_keys!=imports.size()+bindings.size()){
        service_pages.assign((1u<<20)/64,0);
        for(const auto& entry:imports)service_pages[(entry.first>>12)>>6]|=uint64_t(1)<<((entry.first>>12)&63);
        for(const auto& entry:bindings)service_pages[(entry.first>>12)>>6]|=uint64_t(1)<<((entry.first>>12)&63);
        service_pages_keys=imports.size()+bindings.size();
    }
    if(!(service_pages[(address>>12)>>6]>>((address>>12)&63)&1))return false;
    const auto start=std::chrono::steady_clock::now();
    const bool handled=service_call(c);
    if(handled){
        auto& account=service_host_time[address];
        account.first+=uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-start).count());account.second++;
    }
    return handled;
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
#define PSVN_SERVICE_LOCALS [[maybe_unused]] auto& im=call.import;[[maybe_unused]] auto& n=im.name;[[maybe_unused]] auto& r=c.r;\
    [[maybe_unused]] uint32_t& result=call.result;[[maybe_unused]] auto& io_path=call.io_path;[[maybe_unused]] auto& io_terminated=call.io_terminated;\
    [[maybe_unused]] auto user_path=[&](unsigned k){return r[k]?call.io_path[k]:string(r[k]);};
// Service group 1/8: registry system parameters, SceSysmodule, GXM, libkernel registration, ModuleMgr and process parameters.
bool Machine::services_modules(Cpu& c,ServiceCall& call){
    PSVN_SERVICE_LOCALS
    if(n=="sceRegMgrSystemParamGetInt"||n=="sceRegMgrUtilityGetInt"){
        auto parameter=kernel_objects->registry_parameters.find(r[0]);
        if(parameter==kernel_objects->registry_parameters.end())fault(r[15],im.nid,"registry parameter has no verified firmware binding; explicit setting context is required");
        if(n=="sceRegMgrUtilityGetInt"){
            // RegMgr 3.74 0x8100de38 -> 0x8100c24c -> the same named integer lookup, with a user copy-out.
            if(!is_system_program(*this,c,im.nid))fault(r[15],im.nid,"non-system utility registry caller permissions are not audited");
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
        KernelObjects::ModuleStart load;load.caller=current;load.system=true;load.system_id=key;
        if(with_argument){
            ptr(r[3],16);if(read(r[3],4))fault(r[15],im.nid,"system module start flags are not implemented");load.result_address=read(r[3]+4,4);if(load.result_address)ptr(load.result_address,4,true);
            if(r[1]>65536)fault(r[15],im.nid,"module start arguments exceed copy budget");
            if(r[1]){auto bytes=ptr(r[2],r[1]);load.arguments.assign(bytes,bytes+r[1]);}
        }
        if(entry->second.references){
            if(entry->second.references>=65535)fault(r[15],im.nid,"system module reference count exceeds supported range");
            entry->second.references++;if(load.result_address)write(load.result_address,0,4);
        }else{load.remaining=entry->second.modules;continue_system_load(*this,c,std::move(load));}
    }
    else if(n=="sceSysmoduleIsLoaded"){
        // SceSysmodule 3.74 0x81000bec keeps the low 16 bits, so the request is public. 0x81000a2c: an ID
        // above 0x55 is 0xc05a1000. Prepared IDs carry no flag in 0x3c; with flag 1 alone, the process-local
        // entry answers 0 once its list has loaded and 0x805a1001 otherwise. Flag 2 consults AcMgr.
        const uint32_t id=r[0]&0xffffu;
        auto entry=kernel_objects->system_modules.find(id);
        char identifier[16];std::snprintf(identifier,sizeof identifier,"%08x",id);
        if(id>0x55)result=0xc05a1000u;
        else if(entry==kernel_objects->system_modules.end())fault(r[15],im.nid,("system module ID has no verified prepared provider: "+std::string(identifier)).c_str());
        else if(entry->second.flags!=1)fault(r[15],im.nid,"AcMgr-dependent system module query is not audited");
        else result=entry->second.references?0:0x805a1001u;
    }
    else if(n.starts_with("sceGxm"))result=gxm.service(*this,c,im);
    else if(n=="_sceKernelRegisterLibkernelAddresses"){
        if(read(r[0],4)!=28)fault(r[15],im.nid,"unsupported LibKernel registration size");
        for(unsigned j=0;j<6;j++)if(!libkernel_addresses[j]){
            auto address=read(r[0]+4+j*4,4);
            if(address){if(j<4){if(!std::any_of(modules.begin(),modules.end(),[&](auto&m){return m.execute&&(address&~1u)>=m.code_base&&uint64_t(address&~1u)<uint64_t(m.code_base)+m.code_size;}))fault(r[15],im.nid,"LibKernel trampoline outside prepared code");}
                else{ptr(address,j==4?8:4,true);if(j==4){write(address,0,4);write(address+4,0,4);}}}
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
    else if(im.library==0x23a10d9bu&&im.nid==0xbec3f77au){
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
        // count is the client entries (+0x70) found in the rendering list; with
        // no opened clients every entry is -1, so no handoff is required.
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
                    write(r[2],0,4);
                    k.shared_fb_update=size_t(slot-k.shared_fb.begin());
                }
            }
        }
    }
    else if(im.library==0x32a0442eu&&im.nid==0x565a9ab6u){
        // AppMgr 3.74 0x81038694 signals each opened client missing from the
        // rendering list, then clears the slot event flag; none are opened here.
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(!kernel_objects->shared_fb_update)fault(r[15],im.nid,"shared framebuffer update end without a successful begin");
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
        if(!is_system_program(*this,c,im.nid))fault(r[15],im.nid,"shared framebuffer client access is not audited");
        auto& slots=kernel_objects->shared_fb;
        auto slot=std::find_if(slots.begin(),slots.end(),[&](const auto& fb){return fb&&fb->block==uid;});
        if(slot==slots.end())result=0x80200004u;
        else{
            const auto [base,size]=blocks.at(uid);
            std::memset(ptr(r[1],0x58,true),0,0x58);
            write(r[1],base,4);write(r[1]+4,size,4);
            if((*slot)->render_info)std::memcpy(ptr(r[1]+8,0x40,true),(*slot)->render_info->data(),0x40);
        }
    }
    else return false;
    return true;
}

// Service group 2/8: SysMem blocks, system version (D41), ThreadMgr mutexes, conds, lwmutexes, lwconds, semaphores, message pipes and event flag creation.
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
        const bool dialog=r[1]==0x0e20d060u;
        if(dialog){
            if(r[3])fault(r[15],im.nid,"unverified dialog block options");
            require_dialog_space(*this,r[2]);
        }
        bool main_rw=dialog||r[1]==0x0c20d060u||r[1]==0x0c208060u;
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
            if(!main_rw||(attributes&~0x200004u))fault(r[15],attributes,"unsupported private memory block option");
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
        // of two not above the size, kept between the 4 KiB granule and 1 MiB.
        uint32_t alignment=0x100000;
        while(alignment>0x1000&&alignment>r[2])alignment>>=1;
        // 0x8100bab2 -> 0x8100b9d4: an explicit alignment can raise the
        // natural one, up to the 16 MiB ceiling applied at 0x8100b9ee.
        alignment=std::max(alignment,std::min(requested_alignment,0x1000000u));
        if(cdram)a=allocate_cdram(r[2]);
        else a=allocate_main(*this,r[2],6,false,alignment);
        int id=next_id++;blocks[id]={a,r[2]};result=id;
        if(dialog)kernel_objects->processes.at(kernel_objects->memory_process).dialog_blocks.emplace(id,r[2]);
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
        }else if(fb!=k.shared_fb.end())fault(r[15],r[0],"shared framebuffer requires AppMgr deletion");
        if(!result){
            if(gxm.pins(a,b->second.second))fault(r[15],im.nid,"memory block is still used by GXM");
            for(auto& [id,v]:k.block_views)if(v.source==b->first)fault(r[15],r[0],"named block still has open views");
            if(fb!=k.shared_fb.end())fb->reset();
            k.block_views.erase(b->first);
            std::erase_if(k.named_blocks,[&](const auto& entry){return entry.second.source==b->first;});
            k.processes.at(k.memory_process).dialog_blocks.erase(b->first);
            memory.erase(std::remove_if(memory.begin(),memory.end(),[a](auto&x){return x.base==a;}),memory.end());blocks.erase(b);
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
    else if(n=="sceSblUsGetSpkgInfo"){
        // UpdateMgr 3.74 0x81000b94 checks ACMgr capability bit 1 before the
        // destination. Type 0x17 (system data) has no extra status at 0x8100831e.
        if(!is_system_program(*this,c,im.nid))result=0x800f022cu;
        else if(!r[1])result=0x800f0216u;
        else if(r[0]!=0x17)fault(r[15],im.nid,"installed package type is not audited");
        else if(!kernel_objects->sa0_version)fault(r[15],im.nid,"no verified system-data version for the sa0 installation");
        else{
            ptr(r[1],16,true);
            write(r[1],16,4);write(r[1]+4,*kernel_objects->sa0_version,4);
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
            auto cond=kernel_objects->conds.find(int(r[0]));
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
        if(!kernel_objects->conds.contains(int(r[0])))result=0xc00281a1u;
        else if(n=="sceKernelSignalCond"){if(auto head=cond_head(*this,int(r[0])))signal_cond_waiter(*this,*head);}
        else while(auto head=cond_head(*this,int(r[0])))signal_cond_waiter(*this,*head);
    }
    else if(n=="sceKernelSignalCondTo"){
        // ThreadMgr 3.74 0x8102da44 -> 0x810206e0: thread 0 0x80028022; unknown cond 0xC00281A1; unknown thread 0xC0028021;
        // the caller 0x80028022; a waiting target wakes with 0. A target not waiting returns 0x80028022 or 0 by the
        // process SDK version (0xCAE820B2), which is not modelled.
        auto target=threads.find(int(r[1]));
        if(!r[1])result=0x80028022u;
        else if(!kernel_objects->conds.contains(int(r[0])))result=0xc00281a1u;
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
        auto cond=kernel_objects->conds.find(int(r[0]));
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
        else{
            // Creation accepts no options, so neither the creator's open limit nor the pipe's ACMgr
            // requirement (obj+0x68 bit 0) is set. The pipe open notification 0x8101df14 has no observer.
            uint32_t& opens=pipe?kernel_objects->message_pipes.at(uid).opens:flag?kernel_objects->event_flags.at(uid).opens:mutex?mutexes.at(uid).opens:semaphores.at(uid).opens;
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
        if(pipe)--kernel_objects->message_pipes.at(opened->second).opens;
        else if(flag)--kernel_objects->event_flags.at(opened->second).opens;
        else if(mutex)--mutexes.at(opened->second).opens;
        else --semaphores.at(opened->second).opens;
        handles.erase(opened);
    }
    else if(n=="sceKernelRegisterProcessTerminationCallback"||n=="sceKernelUnregisterProcessTerminationCallback"){
        // ProcessMgr 3.74 0x81006b18 / 0x81006b24 -> 0x81000d44: pid or callback 0 is 0x80020005, an unknown
        // process 0x80029001 (0x81000838), a handle of another class 0x80020005. Registration pushes the
        // callback onto the target's list with no permission, duplicate or count check; unregistration
        // removes the first match (0x80029005 when none). The process destructor 0x810011c0 would notify each
        // with the pid; processes are never destroyed here yet.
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
        auto name=string(r[0]);
        if(name.empty()||name.size()>31||(r[1]&~0x3080u)||r[3])fault(r[15],im.nid,"event flag name/attributes/options unsupported");
        if(r[1]&0x80)for(auto&[uid,existing]:kernel_objects->event_flags)if((existing.attributes&0x80)&&existing.name==name)
            fault(r[15],im.nid,"duplicate published event flag name requires namespace lifetime support");
        int uid=next_id++;kernel_objects->event_flags.emplace(uid,KernelObjects::EventFlag{name,r[1],r[2],r[2],process_id(*this,c)});result=uint32_t(uid);
    }
    else return false;
    return true;
}

// Service group 3/8: RTC, callbacks, threads, module open/load/start, kernel lwmutex/lwcond waits, timers, event flags, power and QA flags.
static int create_user_thread(Machine&,uint32_t entry,uint32_t stack_size,int priority,bool dialog);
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
    else if(n=="_sceRtcGetCurrentNetworkTick"||n=="_sceRtcGetCurrentDebugNetworkTick"||
            n=="_sceRtcGetCurrentRetainedNetworkTick"||n=="_sceRtcGetCurrentAdNetworkTick"){
        // RTC 3.74: the ordinary (0x81001be0) and retained (0x81006984 -> 0x810067c0 ->
        // 0x81001d08) getters share the network valid bit at +0x78. Debug (0x81001ca0)
        // checks +0xf0. Module start clears both and the VshBridge setters are unsupported.
        // Ad (0x810068dc -> 0x810067c8 -> 0x81001d70) can try debug first, then ordinary.
        // All wrappers copy out the 1980 tick even on the unsynchronised error.
        if(!r[0])result=0x80251001u;
        else{ptr(r[0],8,true);write(r[0],0xb3a14000u,4);write(r[0]+4,0x00dddef8u,4);result=0x80251002u;}
    }
    else if(n=="_sceRtcConvertLocalTimeToUtc"){
        // RTC 3.74 0x81006c00 -> 0x810025cc -> 0x81004400: utc = local - (time zone + DST)
        // minutes in ticks. A null pointer fails with 0x80251001; the zeroed result is
        // still copied out when only the local tick is null.
        const uint64_t offset=uint64_t(int64_t(kernel_objects->rtc_time_zone_minutes+kernel_objects->rtc_dst_minutes)*60000000);
        uint64_t tick=0;
        if(r[0]){ptr(r[0],8);tick=uint64_t(read(r[0],4))|uint64_t(read(r[0]+4,4))<<32;}
        result=r[0]&&r[1]?0u:0x80251001u;
        if(!result)tick-=offset;else tick=0;
        if(r[1]){ptr(r[1],8,true);write(r[1],uint32_t(tick),4);write(r[1]+4,uint32_t(tick>>32),4);}
    }
    else if(n=="_sceRtcGetCurrentClockLocalTime"){
        // RTC 3.74: base tick + system time + (time zone + DST) minutes, copied out as a 16-byte SceDateTime.
        if(!r[0])result=0x80251001u;
        else{
            if(!kernel_objects->rtc_base_tick)fault(r[15],im.nid,"console RTC has no base tick; D11 clock state is required");
            uint64_t tick=*kernel_objects->rtc_base_tick+microseconds+uint64_t(int64_t(kernel_objects->rtc_time_zone_minutes+kernel_objects->rtc_dst_minutes)*60000000);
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
    else if(n=="sceKernelCheckCallback")check_callbacks(*this,c,-1,0);
    else if(n=="sceKernelCreateThreadForUser"){
        // ThreadMgr 3.74: copy the 0x18-byte LibKernel parameters {size, stack, attributes, affinity, option, caller}; names truncate to 31 bytes and are not retained.
        ptr(r[3],0x18);
        const uint32_t stack=read(r[3]+4,4),attributes=read(r[3]+8,4)|0x80000000u,affinity=read(r[3]+12,4),option=read(r[3]+16,4);
        uint32_t priority=r[2];
        const auto& capability=kernel_objects->processes.at(int(process_id(*this,c))).capability;
        if(!capability)fault(r[15],im.nid,"process has no prepared original SELF capabilities");
        // ThreadMgr 3.74 0x8102e7ec copies only the declared bytes. The core
        // zeroes the 0x1c-byte record before copying them (0x810062a8, 0x8100647c).
        // A size/attribute pair with no flags selects the ordinary stack and TLS.
        const uint32_t option_size=option?read(option,4):0;
        // ThreadMgr 3.74 0x81006494..64ea tests bits 1 and 2 of
        // SceKernelThreadOptParam to select uStackMemType and uTLSMemType.
        // Both must name USER_CDIALOG_RW for the paired allocation.
        constexpr uint32_t dialog_rw=0x0e20d060;
        if(option_size==0x1c)ptr(option,0x1c);
        const bool dialog=option_size==0x1c&&read(option+4,4)==6&&
                          read(option+12,4)==dialog_rw&&read(option+16,4)==dialog_rw;
        if(option_size>0x1c)result=0x8002000bu;
        else if(dialog&&process_budget!=ProcessBudget::full_game)fault(r[15],option,"no verified common dialog partition");
        else if(!dialog&&option&&kernel_objects->memory_process!=1)fault(r[15],option,"unverified process thread memory types");
        else if(option&&!dialog&&(option_size!=8||read(option+4,4)))fault(r[15],option,"unsupported thread creation option size or attributes");
        else if(affinity&~0xf0000u)result=0x80028025u;
        // ThreadMgr 3.74 0x8100114c lets only some budgets name core 3. The virtual cores cover 0-2,
        // so a mask naming core 3 alone stops; with other cores it runs only on those.
        else if((affinity&0xf0000u)==0x80000u)fault(r[15],affinity,"thread affinity to core 3 alone is not modeled");
        else if(!((*capability)[0]&0x40))fault(r[15],im.nid,"non-system-program thread attribute contract is not audited");
        else if(attributes&0x05785fffu)result=0x8002000eu;
        // ThreadMgr 3.74 0x81006bc6 and 0x81006ed6: bit 25 selects the
        // existing 4 KiB TLS layout, skipping the module template copy.
        else if(attributes&0x7887a000u)fault(r[15],attributes,"unsupported user thread attributes");
        else if(!priority)fault(r[15],im.nid,"inherited thread priority is not implemented");
        else if(process_budget==ProcessBudget::unspecified&&(priority&0x10000000u||priority>191))fault(r[15],im.nid,"current process budget descriptor is unspecified");
        else{
            // Only the built-in full-game budget has type 0x1000000 in ProcessMgr 3.74.
            priority=user_priority(process_budget,priority);
            if(!priority)result=0x80028023u;
            else if(stack>0x2000000u)fault(r[15],stack,"thread stacks above 32 MiB depend on the process SDK version");
            else if(!((stack+0xfffu)&~0xfffu))result=0x80028024u;
            else{
                const auto aligned=(stack+0xfffu)&~0xfffu;
                int id=(dialog||kernel_objects->memory_process!=1)?create_user_thread(*this,r[1],aligned,int(priority),dialog):
                    create_thread(r[1],aligned,int(priority));
                threads.at(id).state=Thread::dormant;
                // D42: bits 16-18 name user cores 0-2. Zero lets the thread run on any of
                // them (inferred, not hardware-verified); bit 19 (core 3) is not modeled.
                if(affinity)threads.at(id).cores=(affinity>>16)&7u;
                result=uint32_t(id);
            }
        }
    }
    else if(n=="_sceKernelStartThread"){
        auto thread=threads.find(int(r[0]));
        if(!r[0])result=0x80028022u;
        else if(thread==threads.end()||!kernel_objects->thread_process.contains(int(r[0]))||
                kernel_objects->thread_process.at(int(r[0]))!=int(process_id(*this,c)))result=0xc0028021u;
        else if(kernel_objects->memory_process!=1&&
                !kernel_objects->processes.at(kernel_objects->memory_process).dialog_threads.contains(thread->first)&&
                !kernel_objects->processes.at(kernel_objects->memory_process).ordinary_threads.contains(thread->first))
            fault(r[15],r[0],"only ProcessMgr may release the process main thread");
        else if(thread->second.state!=Thread::dormant)fault(r[15],r[0],"starting a thread that is not dormant is not audited");
        else{
            // The argument block is copied to the top of the new thread's stack; r0/r1 carry its size and address.
            auto& cpu=thread->second.cpu;
            if(r[1]>cpu.r[13]-thread->second.stack_base)fault(r[15],r[1],"thread arguments exceed user stack");
            if(r[1]){std::vector<uint8_t> arguments(ptr(r[2],r[1]),ptr(r[2],r[1])+r[1]);
                cpu.r[13]=(cpu.r[13]-r[1])&~7u;std::memcpy(ptr(cpu.r[13],r[1],true),arguments.data(),r[1]);}
            cpu.r[0]=r[1];cpu.r[1]=r[1]?cpu.r[13]:0;thread->second.state=Thread::ready;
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
                if(flags)stop("module load flag 0x10 is not audited");
                const auto path=module_path_key(string(path_address));
                auto& paths=kernel_objects->module_paths;
                auto found=std::find_if(paths.begin(),paths.end(),[&](const auto& entry){return entry.second.path==path;});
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
                kernel_objects->module_loader_process[found->first]=int(process_id(*this,c));
                if(start_now&&!begin_module_start(*this,c,found->first,std::move(request))&&status)write(status,0,4);
                result=uint32_t(module.uid);
            }
        }
        if(status&&(result&0x80000000u))write(status,0,4);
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
        // Bit 14 is clear and 0x81003e08 takes 0x81003f2c.
        else if(process_budget==ProcessBudget::full_game&&(r[1]&0x10000000u)&&
                id!=process.main_thread&&!process.ordinary_threads.contains(id))
            fault(r[15],im.nid,"full-game relative priority outside an ordinary user thread");
        else if(const uint32_t priority=user_priority(process_budget,r[1]);!priority)result=0x80028023u;
        else{
            // 0x81003e78: moving a thread into or out of the 128-251 band takes a
            // process-class check that is not modelled.
            auto band=[](uint32_t p){return p-0x80u<=0x7bu;};
            if(band(uint32_t(thread->second.priority))!=band(priority))fault(r[15],im.nid,"ThreadMgr priority band change checks (0x81003e78) are not modelled");
            thread->second.priority=int(priority);
        }
    }
    else if(n=="_sceKernelLockLwMutex"||n=="_sceKernelUnlockLwMutex"){
        // LibKernel 3.74 enters these only after its atomic fast path sees contention or kernel waiters (+4).
        auto work=r[0];auto found=lwmutexes.find(work);
        if(found==lwmutexes.end()||read(work+16,4)!=uint32_t(found->second)||!r[1]||r[1]>0x7fffffffu)fault(r[15],im.nid,"invalid lwmutex work area or count");
        auto owner=read(work,4),count=read(work+8,4);
        if(n=="_sceKernelLockLwMutex"){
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
    else if(n=="_sceKernelWaitLwCond"||n=="_sceKernelSignalLwCond"){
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
                write(work,0,4);write(work+8,0,4);threads.at(current).state=Thread::waiting;lw_mutex_handoff(*this,work);
            }
            // A signal without waiters succeeds; the woken thread then reacquires the lwmutex with its saved count.
            else if(auto thread=lw_waiter(*this,uid,0,condition->second.attributes&0x2000)){
                lw_relock(*this,thread->id,false);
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
                return e.creator==pid&&!((e.attributes^r[1])&0x80);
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
            timer_output(*this,r[2],data);
            if(timer.attributes&0x100)timer.signaled=false; // 0x8101d43a
        }else{
            if(timer.wait)fault(r[15],r[0],"multiple simultaneous timer event waiters are not audited");
            auto& thread=threads.at(current);
            timer.wait=KernelObjects::TimerWait{current,r[2],data};
            thread.wake=0;thread.state=Thread::waiting;
        }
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
    else if(n=="_sceKernelWaitEventFlag"){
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
        else if(!(found->second.attributes&0x1000)&&!found->second.waiting.empty())result=0x800280e2u;
        else{
            auto& flag=found->second;
            KernelObjects::EventWait request{current,r[1],r[2],output,timeout,timeout?microseconds+timeout_value:0};
            if(!consume_event(*this,flag,request)){
                // Child waiters on private flags are completed by their own
                // process. A timeout or a published flag could instead write
                // through another process's selected mapping.
                if(kernel_objects->memory_process!=1&&(timeout||((flag.attributes&0x80)&&output)))
                    fault(r[15],timeout,"child event wait needs cross-process copy-out");
                // Even the modern immediate path (0x8101041e) keeps the single-waiter ownership.
                if(timeout&&!timeout_value)fault(r[15],im.nid,"zero event flag timeout is not audited");
                flag.waiting.push_back(request);
                auto& thread=threads.at(current);thread.state=Thread::waiting;if(timeout)thread.wake=request.deadline;
            }
        }
        if(result&&output)write(output,0,4);
    }
    else if(n=="_sceKernelPollEventFlag"){
        // ThreadMgr 3.74 0x8102a4f4/0x8100f9d8: the syscall copies out the whole
        // pattern even when the condition fails (0x800280e3), else zero.
        uint32_t pattern=0;
        auto found=kernel_objects->event_flags.find(event_flag_uid(*this,r[0]));
        if(found==kernel_objects->event_flags.end())result=0xc00280e1u;
        else if(!r[1])result=0x80020005u;
        else if((r[2]&~7u)||(r[2]&6)==6)result=0x80020010u;
        else if(!(found->second.attributes&0x1000)&&!found->second.waiting.empty())result=0x800280e2u;
        else{
            pattern=found->second.pattern;
            if(!consume_event(*this,found->second,KernelObjects::EventWait{current,r[1],r[2],0}))result=0x800280e3u;
        }
        if(r[3]){ptr(r[3],4);write(r[3],pattern,4);}
    }
    else if(n=="sceKernelSetEventFlag"||n=="sceKernelClearEventFlag"||n=="sceKernelDeleteEventFlag"||n=="sceKernelGetEventFlagInfo"||n=="_sceKernelGetEventFlagInfo"){
        auto found=kernel_objects->event_flags.find(event_flag_uid(*this,r[0]));
        if(found==kernel_objects->event_flags.end())result=0xc00280e1u;
        else if((n=="sceKernelSetEventFlag"||n=="sceKernelDeleteEventFlag")&&
                std::any_of(found->second.waiting.begin(),found->second.waiting.end(),[&](const auto& wait){
                    return (wait.output||wait.deadline)&&kernel_objects->thread_process.at(wait.thread)!=kernel_objects->memory_process;
                }))fault(r[15],r[0],"event completion needs cross-process copy-out");
        else if(n=="sceKernelDeleteEventFlag"){
            if(found->first!=int(r[0])||found->second.opens)fault(r[15],im.nid,"deleting an opened event flag is not audited");
            for(auto& wait:found->second.waiting){
                auto& thread=threads.at(wait.thread);
                // The class destructor 0x8100efc4 reports the pattern at deletion.
                if(wait.output)write(wait.output,found->second.pattern,4);
                if(wait.deadline){write(wait.timeout_address,uint32_t(wait.deadline>microseconds?wait.deadline-microseconds:0),4);thread.wake=0;}
                thread.cpu.r[0]=0x80028006u;thread.state=Thread::ready;
            }
            kernel_objects->event_flags.erase(found);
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
                auto& thread=threads.at(wait.thread);thread.state=Thread::ready;
                if(wait.deadline){write(wait.timeout_address,uint32_t(wait.deadline>microseconds?wait.deadline-microseconds:0),4);thread.wake=0;}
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
            cb->second.power_mask=mask;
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
    else if(im.library==0x35c5acd4u&&im.nid==0x334e9fd3u){
        // VshBridge 3.74 0x81000838 forwards directly to Motion 0x810070c0.
        const auto id=kernel_objects->motion_device_info_id;
        result=id>=0x1010&&id<0x1200;
    }
    else if(n=="sceMotionDevIsReady"){
        auto state=kernel_objects->motion_state;
        result=(state==1||state==2)?1u:state==128?0x80360006u:0u;
    }
    else if(n=="sceKernelDelayThread"){
        if(!r[0])fault(r[15],im.nid,"zero-delay scheduling contract is not implemented");
        poll();auto& thread=threads.at(current);
        thread.wake=microseconds+std::max(200u,r[0]);thread.state=Thread::waiting;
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

// Service group 4/8: thread/process ids, I/O priorities, AppMgr program queries, clocks, model and VshBridge console profile queries.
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
        if((*capability)[0]&0x30)fault(r[15],im.nid,"game/non-game program I/O priority translation and thread flag checks are not audited");
        auto& priorities=kernel_objects->io_thread_priorities;
        if(n=="sceIoSetThreadDefaultPriorityForSystem"){
            if(r[0]>15)result=0x80010016u;else priorities[current]=r[0];
        }else{
            auto priority=priorities.find(current);
            if(priority==priorities.end())fault(r[15],im.nid,"initial thread I/O priority derivation is not audited");
            result=priority->second;
        }
    }
    else if(n=="sceAppMgrIsGameProgram"||n=="sceAppMgrIsNonGameProgram"){
        auto auth=kernel_objects->processes.at(int(process_id(*this,c))).auth_id;
        if(!auth)fault(r[15],im.nid,"process has no verified original SELF metadata");
        uint32_t category=uint32_t(*auth>>32)&0xfff00000u;
        result=n=="sceAppMgrIsGameProgram"?(category==0x21000000u||*auth==0x2f00000000000001ull):category==0x2f000000u;
    }
    else if(im.library==0x3e4f4a81u&&(im.nid==0xf0704cf3u||im.nid==0x10a2ca25u||im.nid==0xbd59d652u||
                                    im.nid==0x1b9c5d14u||im.nid==0x26531526u||im.nid==0x04440622u)){
        const bool density=im.nid==0xf0704cf3u;
        const bool activate=im.nid==0xbd59d652u;
        const bool set_sampling=im.nid==0x1b9c5d14u;
        const bool get_sampling=im.nid==0x26531526u;
        const bool peek_region=im.nid==0x04440622u;
        // Touch 3.74 0x81004d7c validates both pointers before the two ordered copies.
        // PeekRegion 0x81004a2c rejects a null buffer, counts outside 1..64 and
        // ports above 1; its filler 0x81002458 also rejects region bits above 7.
        const bool invalid_port=density?!r[0]:r[0]>1;
        const bool invalid_arg=activate?(r[1]>7||r[2]>1):set_sampling?r[1]>1:
                               peek_region?(!r[1]||r[2]-1u>63u||(r[3]&~0xffu)):!r[1];
        if(invalid_port||invalid_arg)result=0x80350001u;
        else{
            auto& k=*kernel_objects;
            if(k.model_info!=0x10100||k.panel_hardware_flags||k.idu_mode||(k.dip_switches[152/32]&(1u<<(152%32))))
                fault(r[15],im.nid,"touch is only verified for the retail PCH-1000 Wi-Fi panel");
            if(peek_region){
                // 0x81003b84 without the read bit: copy min(count,64) samples
                // ending at the newest, without moving any read position.
                // Each record gets timestamp, status and reportNum 0; reports
                // are added only while sampling is on (flag bit 31).
                auto& process=k.processes.at(int(process_id(*this,c)));
                const auto& ring=process.touch_rings[r[0]];
                const bool sampling=(process.touch_sampling_mask>>r[0])&1;
                const uint32_t count=std::min(r[2],64u);
                uint32_t slot=ring.next;
                for(uint32_t i=count;i--;){
                    slot=slot?slot-1:63;
                    const auto& sample=ring.samples[slot];
                    uint8_t* record=k.touch_data_buffer.data()+i*0x90;
                    std::memcpy(record,&sample.timestamp,8);
                    std::memcpy(record+8,&sample.status,4);
                    std::memset(record+12,0,4);
                    // 3.74 0x81004438 filters by the region assigned at
                    // sampling, then copies a 16-byte report. Force is off.
                    if(sampling&&sample.contact&&(r[3]&1)){
                        record[12]=1;
                        std::memset(record+16,0,16);
                        record[16]=sample.id;
                        std::memcpy(record+18,&sample.x,2);
                        std::memcpy(record+20,&sample.y,2);
                    }
                }
                // 0x81004a86 copies the whole shared records to the caller.
                std::memcpy(ptr(r[1],count*0x90,true),k.touch_data_buffer.data(),count*0x90);
                result=count;
            }else if(set_sampling||get_sampling){
                // 0x810028bc returns the previous bit even for a repeated
                // request. 0x81004c0c copies the current bit on success only.
                auto& mask=k.processes.at(int(process_id(*this,c))).touch_sampling_mask;
                const auto bit=uint8_t(1u<<r[0]);
                const uint32_t previous=(mask&bit)!=0;
                if(get_sampling)write(r[1],previous,4);
                else{
                    result=previous;
                    if(r[1])mask|=bit;
                    else mask&=uint8_t(~bit);
                }
            }else if(activate){
                // 0x81003198..32a6: disabling needs no rectangle. Only the
                // default rectangle has verified bounds until DefineRegion.
                auto& mask=k.processes.at(int(process_id(*this,c))).active_touch_regions[r[0]];
                if(!r[2])mask&=uint8_t(~(1u<<r[1]));
                else if(!r[1])mask|=1;
                else fault(r[15],r[1],"custom touch region bounds are not implemented");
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
    else if(n=="scePowerGetBusClockFrequency"||n=="scePowerGetArmClockFrequency"||n=="scePowerGetGpuXbarClockFrequency"||n=="scePowerGetGpuClockFrequency"){
        // Power 3.74 returns the caller's process-local request (+0x28 bus, +0x2c ARM, +0x30 GPU
        // crossbar, +0x34 GPU). 0x81004b80 sets 222/333/111 MHz at process creation, plus GPU 111
        // for a game program (ACMgr 3.74 0x81000738); other programs request no GPU clock.
        auto& process=kernel_objects->processes.at(process_id(*this,c));
        if(!process.power_clocks){
            if(!process.auth_id)fault(r[15],im.nid,"process has no verified original SELF metadata");
            const bool game=(*process.auth_id>>52)==0x210u||*process.auth_id==0x2f00000000000001ull;
            process.power_clocks=std::array<uint32_t,4>{222,333,111,game?111u:0u};
        }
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
    else if(im.library==0x35c5acd4u&&im.nid==0xcec8b917u){
        // VshBridge 3.74 0x81000e00: system check, then bit 1 of ksceSysconGetHardwareInfo.
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else if(kernel_objects->model_info!=0x10100)fault(r[15],im.nid,"WWAN profile for this model is not established");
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
    else if(n=="vshKernelCheckModelCapability"||n=="vshRtcRegisterCallback"||n=="vshSblAimgrIsDolce"||n=="vshSblAimgrIsTest"||n=="vshSblAimgrIsTool"||n=="vshSblAimgrIsDEX"||n=="vshSblAimgrIsCEX"||n=="vshSblUtMgrHasStoreFlag"||n=="vshSblUtMgrHasComTestFlag"||n=="vshSblQafMgrIsAllowShowTitleUpgradeInfo"||n=="vshSblQafMgrIsAllowFakeACInstall"||n=="vshSblQafMgrIsAllowLiblocationChangeModel"||n=="vshSblQafMgrIsAllowKeepCoreFile"||n=="vshPowerSetPowerSwMode"||n=="_vshRtcSetAlarmTick"||n=="vshPowerGetWakeupFactor"||n=="sceRegMgrGetKeyInt"||n=="sceSblPmMgrGetCurrentMode"||n=="vshSysconIsIduMode"||n=="sceRegMgrRegisterCallback"||n=="sceRegMgrAddRegistryCallback"||n=="sceRegMgrStartCallback"||n=="sceRegMgrSetKeyInt"||n=="_vshAppMgrSystemParamDateTimeSetConf"||n=="vshRtcSetConf"||n=="vshIdStorageLookup"||n=="vshIoCreateMountEvent"||n=="vshIoCreateErrorEvent"||n=="vshDisplaySetInvertColors"||n=="vshDisplayRegisterFrameBufCallback"||n=="_vshDisplaySetViewportConf"){
        uint64_t alarm_tick=0;
        // VshBridge 3.74 copies the 20-byte configuration from user memory before its system-program check.
        std::array<uint8_t,20> date_time_conf{};
        if(n=="_vshAppMgrSystemParamDateTimeSetConf"&&r[0])std::memcpy(date_time_conf.data(),ptr(r[0],20),20);
        if(n=="_vshRtcSetAlarmTick"&&r[0]){ptr(r[0],8);alarm_tick=uint64_t(read(r[0],4))|(uint64_t(read(r[0]+4,4))<<32);}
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
        if(viewport_oversize)result=0x8002710bu;
        else if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        // VshBridge 3.74 returns bit 7 of the Syscon hardware info word.
        else if(n=="vshSysconIsIduMode")result=kernel_objects->idu_mode;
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
            else if(k.model_info!=0x10100||k.panel_hardware_flags)
                fault(r[15],im.nid,"default display callback head is not audited for this model");
            else k.framebuffer_callback[0]=uid;
        }
        else if(n=="vshDisplaySetInvertColors"){
            // VshBridge 3.74 0x81000568 -> Display 0x81002ff4: head check, raw enable stored, CSC reconfigured.
            if(r[0]>1)result=0x80290000u;
            else{kernel_objects->display_invert[r[0]]=r[1];kernel_objects->display_color_configured=true;}
        }
        else if(n=="sceRegMgrRegisterCallback"){
            if(!kernel_objects->callbacks.count(int(r[0])))fault(r[15],im.nid,"registry callback UID is not a callback object; PUID translation of other objects is not audited");
            auto& slots=kernel_objects->registry_callbacks;
            if(std::any_of(slots.begin(),slots.end(),[&](auto& s){return s&&s->callback==int(r[0]);}))result=0x800d0025u;
            else{auto slot=std::find(slots.begin(),slots.end(),std::nullopt);
                if(slot==slots.end())result=0x800d0026u;else{*slot=KernelObjects::RegistryCallback{int(r[0]),{}};result=uint32_t(slot-slots.begin());}}
        }
        else if(n=="sceRegMgrStartCallback"){
            if(!kernel_objects->callbacks.count(int(r[0])))fault(r[15],im.nid,"registry callback UID is not a callback object; PUID translation of other objects is not audited");
            auto& slots=kernel_objects->registry_callbacks;
            auto slot=std::find_if(slots.begin(),slots.end(),[&](auto& s){return s&&s->callback==int(r[0]);});
            if(slot==slots.end())result=0x800d0027u;
            else{if((*slot)->categories.empty())(*slot)->categories.push_back("");(*slot)->started=true;result=uint32_t(slot-slots.begin());}
        }
        else if(n=="sceRegMgrAddRegistryCallback"){
            if(!kernel_objects->callbacks.count(int(r[0])))fault(r[15],im.nid,"registry callback UID is not a callback object; PUID translation of other objects is not audited");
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
            // Fresh idle slots cannot be expired; callback registration/expiry remains unsupported.
            else kernel_objects->power_switch_mode=r[0];
        }
        else if(n=="_vshRtcSetAlarmTick"){
            if(alarm_tick||r[1]!=1)fault(r[15],im.nid,"RTC alarm arming/alternate modes require clock, Syscon and callback support");
            // RTC 3.74 disarms with a zero software tick and Syscon counter -1 in both wire formats.
            kernel_objects->rtc_alarm=KernelObjects::RtcAlarm{0,r[1],0xffffffffu};
        }
        else if(n=="vshRtcRegisterCallback"){
            // VshBridge converts the process UID; RTC 3.74 accepts one callback and notifies it at once with
            // whether the armed alarm tick has passed (0 without an alarm tick).
            auto callback=kernel_objects->callbacks.find(int(r[0]));
            if(callback==kernel_objects->callbacks.end())fault(r[15],r[0],"RTC callback UID conversion failure is not audited");
            if(kernel_objects->rtc_callback)result=0x80251003u;
            else if(kernel_objects->rtc_alarm&&kernel_objects->rtc_alarm->tick)fault(r[15],im.nid,"RTC alarm-tick callback notification is not implemented");
            else{notify_callback(*this,callback->second,0);kernel_objects->rtc_callback=r[0];}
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
        else if(n=="vshSblQafMgrIsAllowShowTitleUpgradeInfo"||n=="vshSblQafMgrIsAllowFakeACInstall"||n=="vshSblQafMgrIsAllowLiblocationChangeModel")
            result=(kernel_objects->qa_flags[6]>>1)&1u;
        else if(n=="vshPowerGetWakeupFactor"){
            if(!kernel_objects->wakeup_factor)fault(r[15],im.nid,"console wakeup factor is unspecified; an explicit startup descriptor is required");
            result=*kernel_objects->wakeup_factor;
        }
        else{
            if(kernel_objects->model_info!=0x10100)fault(r[15],im.nid,"model service profile is not implemented for this model_info");
            if(n=="vshSblAimgrIsDolce"){
                // Sysmem 3.74: the retail PCH-1000 product is not Dolce; DIP 152 overrides it.
                result=(kernel_objects->dip_switches[152/32]>>(152%32))&1u;
            }else{
            unsigned index=r[0]&255;
            // KBL 3.74 combines model_info 0x10100's 0x604 mask with its panel flags.
            if(index==13)fault(r[15],im.nid,"PCH-1000 secondary boot hardware flags are not established");
            uint32_t mask=0x604u|((kernel_objects->panel_hardware_flags&9)?0x100u:0x80u);
            result=index<32?((mask>>index)&1u):0u;
            }
        }
    }
    else return false;
    return true;
}

// Service group 5/8: random numbers, GcAuthMgr, SceNetPs sockets and controls (D36/D37) and DIP switches.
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
                if(socket->second.type!=6||cmd!=0x802450c9u)fault(r[15],cmd,"SceNetPs socket ioctl is not audited");
                std::array<uint8_t,36> buffer;std::memcpy(buffer.data(),ptr(r[2],36),36);
                auto& context=kernel_objects->processes.at(int(pid)).net;
                if(!context)result=uint32_t(-28);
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
    else return false;
    return true;
}

// Service group 6/8: AppMgr shell/display/mount/path services, RegMgr keys and IoFileMgr remove/rmdir/sync/rename.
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
                if(!known_audio_routing(k,true))fault(r[15],im.nid,"AppMgr BGM ownership with other applications is not audited");
                // 0x810089d4 initializes 0x8107df84..8c to PID -1 and two 0xffff
                // fields. Without a BGM owner the application lookup yields ID -1.
                state={~0u,0xffff,0xffff,~0u};
            }
            std::memcpy(ptr(r[0],sizeof(state),true),state.data(),sizeof(state));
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
               k.foreground!=std::array<int32_t,7>{*k.shell_pid,-1,-1,-1,0,-1,0})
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
                state[0]=k.prioritize_system_chat;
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
            if(k.shell_events.front()[0]!=0x11&&k.shell_events.front()[0]!=2&&k.shell_events.front()[0]!=0x12)
                fault(r[15],im.nid,"unaudited Shell event delivery");
            event=k.shell_events.front();k.shell_events.pop_front();
        }
        if(receive&&r[0])std::memcpy(ptr(r[0],sizeof(event),true),event.data(),sizeof(event));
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
               kernel.foreground!=std::array<int32_t,7>{pid,-1,-1,-1,0,-1,0}||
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
        // PCH uses the same 64-bit interval for slots 0, 1 and 2.
        // Power 0x81005fbe writes only the interval, not the activity epoch.
        if(!is_system_program(*this,c,im.nid))result=0x80010058u;
        else{
            initialize_avconfig(*this,c);
            kernel_objects->auto_suspend_interval=uint64_t(r[0])*1000000u;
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
    else if(im.library==0x8af17416u&&im.nid==0x43631508u){
        // sceAppMgrActivateApp, 3.74 0x8100988c, 0x8100356c. A second
        // foreground application would require deactivation and resume.
        auto& k=*kernel_objects;
        if(!registered_shell(k,int(process_id(*this,c))))result=0x8080201fu;
        else if(!known_audio_routing(k,false))fault(r[15],im.nid,"AppMgr concurrent activation not audited");
        else if(auto slot=application_slot(*this,c,r[0])){
            auto& launch=k.path_launch;
            if(!launch||!launch->replied||launch->activation_caller||*slot!=launch->slot||
               k.applications[*slot]->id!=r[0]||!threads.contains(current)||threads.at(current).state!=Thread::ready)
                fault(r[15],im.nid,"AppMgr activation outside first Path4 creation");
            launch->activation_caller=current;
            threads.at(current).state=Thread::waiting;
            service_redirected=true; // the native batch still owns the caller's image
        }else result=0x80802012u;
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
                if(path.empty()||name.empty()||extra||r[2]||flags||params||has_other_applications(k))
                    fault(r[15],im.nid,"AppMgr Path4 launch variant not yet audited");
                if(!k.prepared_images.contains(path))
                    fault(r[15],im.nid,"AppMgr Path4 requires the exact offline --firmware-process image");
                if(k.path_launch||!threads.contains(current)||threads.at(current).state!=Thread::ready)
                    fault(r[15],im.nid,"AppMgr Path4 requires a single ready caller");
                k.path_launch=KernelObjects::PathLaunch{current,r[15],im.nid,std::move(path),std::move(name),0,{}};
                threads.at(current).state=Thread::waiting;
                service_redirected=true; // the scheduler completes creation outside this native batch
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
                kernel.display_owner.fill({-1,pid});kernel.audio_adopt_mode=1;kernel.foreground[0]=pid;
                kernel.shell_render_port=1;
                poll();kernel.shell_watchdog=KernelObjects::ShellWatchdog{microseconds,microseconds+15000000};
            }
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
            if(!is_system_program(*this,c,im.nid))fault(r[15],im.nid,"non-system utility registry caller permissions are not audited");
            if(!buffer)result=0x800d0004u;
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
            // Copy-in 0x8100c090: string entries add their size to a 0x800-byte pool (0x8100c244) and copy the caller's
            // `size` bytes in, so a Get returns them where the stored value ends (D38).
            auto& pool=kernel_objects->registry_pool;uint32_t used=0;std::vector<uint32_t> offsets(count);
            for(uint32_t i=0;i<count&&!result;i++){
                const uint32_t entry=keys+16*i,name=read(entry+4,4),type=read(entry+8,2),size=read(entry+0xa,2),buffer=read(entry+0xc,4);
                if(read(entry,4)!=0x10)result=0x800d001cu;
                else if(!name)result=0x800d0004u;
                else if(!terminated(name,26))result=0x800d0014u;
                else if(type==2)fault(r[15],im.nid,"binary registry writes through SetKeys are not modelled");
                else if(type==1&&(offsets[i]=used,used+=size)>0x800)result=0x800d000cu;
                else if(type==1&&!buffer)result=0x800d0004u;
                else if(type==1)std::memcpy(pool.data()+offsets[i],ptr(buffer,size),size); // stays in the pool if a later entry fails
                else if(type)result=0x800d0004u;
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
                else if(!result&&type&&!std::memchr(pool.data()+offsets[i],0,size))result=0x800d001du;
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
        if(id==0xca)fault(r[15],id,"WorkDirMount 0xca (ux0:pspemu) memory-card permission is not audited");
        else if(id-0xc8u>6||!((0x5fu>>(id-0xc8u))&1))result=0x80800001u;
        else if(id!=0xc8)fault(r[15],id,"WorkDirMount ids other than 0xc8 (ur0:temp/sqlite) are not audited");
        else result=work_dir_mount(*this,c,im.nid,id,name);
        if(r[1])std::memcpy(ptr(r[1],16,true),name.data(),16);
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
            result=game_data_mount(*this,c,im.nid,paths[0],output!=0);
            if(output)std::memset(ptr(output,16,true),0,16);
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
        else{
            const auto pid=int(process_id(*this,c));auto& k=*kernel_objects;
            auto app=std::find_if(k.applications.begin(),k.applications.end(),[&](auto& a){return a&&a->pid==pid;});
            if(app==k.applications.end())result=0x80801002u; // 0x8101e250
            else{
                // The shell's declared slot keeps entry+0x6e8 bits 0x10/0x20 clear, so the media-mount limit
                // (0x81014d14) and busy check (0x81025680) do not apply; other applications are not audited.
                if(app!=k.applications.begin()||!k.shell_pid||*k.shell_pid!=pid)fault(r[15],id,"AppDataMount flags of non-shell applications are not audited");
                // Fixed sources (0x8101e918 for 0x69). 0x81019698 getstats the source, then mkdirs it with
                // mode 6 when missing, and returns any error other than EEXIST before a PFS mount is made.
                const char* source=id==0x64?"ux0:picture":id==0x69?"ux0:music":id==0x6d?"ux0:video":nullptr;
                if(!source)fault(r[15],id,"AppDataMount source for this id is not audited");
                VfsPath target;parse_vfs_path(source,target);
                if(auto error=unmounted_media(*this,c,im.nid,target.device))result=*error;
                else fault(r[15],id,"AppDataMount PFS mount (kscePfsMount mode 0x16) and Fios2 overlay are not implemented");
            }
        }
        if(r[1])std::memcpy(ptr(r[1],16,true),name.data(),16);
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
                if(device!="ur0"||!k.ur0)fault(r[15],im.nid,"user directory lookup on this device is not audited");
                exists=exfat_find(*this,c,im.nid,*k.ur0,target.components)!=nullptr;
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
                if(!app||app->pid<0||!(app->pid&1)||!app->main_started)continue;
                ids.at(result++)=app->id;
                if(result>=r[1])break;
            }
            if(r[0]&&bytes)std::memcpy(ptr(r[0],bytes,true),ids.data(),bytes);
        }
    }
    else if(im.library==0x8af17416u&&im.nid==0xef34ca42u&&n=="_sceAppMgrAppParamGetString"){
        // 3.74 0x8103344c copies the 16-byte descriptor and copies back
        // through the first NUL, including a single zero byte on error.
        // Selector 12 at 0x81025eb4 reads +0x900 (TITLE_ID at metadata
        // +0x378, 0x81015144..0x81015182). Nonzero foreign PIDs have
        // separate permissions at 0x81025e14.
        const auto pid=int(process_id(*this,c));
        ptr(r[3],16);
        const auto capacity=read(r[3],4);
        if((r[0]&&int(r[0])!=pid)||r[1]!=12)fault(r[15],im.nid,"unverified AppMgr string target or selector");
        const auto& k=*kernel_objects;
        const auto& title=k.processes.at(pid).appmgr_title_id;
        if(!r[2])result=0x80800001u;
        else if(!k.path_launch||k.path_launch->staged_pid!=pid||!k.path_launch->replied||!title||title->size()!=9)
            fault(r[15],im.nid,"AppMgr string requires adopted Path4 metadata");
        else if(capacity<10)result=0x80801000u;
        else std::memcpy(ptr(r[2],10,true),title->c_str(),10);
        if(result&&r[2])write(r[2],0,1);
    }
    else if(im.library==0x8af17416u&&im.nid==0xdc7f8de5u&&n=="_sceAppMgrAppParamGetInt"){
        // AppMgr 3.74 0x810333f8 -> 0x81025c48. Only Shell may read
        // ATTRIBUTE and ATTRIBUTE2. Selectors 15 and 17 at 0x81025d3e
        // and 0x81025d5a load the corresponding words at app+0x824/828.
        // The syscall copies a zero-initialized word even on lookup errors.
        auto& k=*kernel_objects;
        const int caller=int(process_id(*this,c)),pid=r[0]?int(r[0]):caller;
        uint32_t value=0;
        if(r[1]<15||r[1]>17)fault(r[15],im.nid,"unverified AppMgr integer parameter");
        if(r[1]==16&&caller!=pid)fault(r[15],im.nid,"unverified foreign button assignment query");
        if(r[1]!=16&&!registered_shell(k,caller))result=0x80800009u;
        else if(!r[2])result=0x80800001u;
        else if(auto app=std::find_if(k.applications.begin(),k.applications.end(),
                                     [pid](const auto& item){return item&&item->pid==pid;});app==k.applications.end())
            result=0x80802012u;
        else{
            const auto& process=k.processes.at(pid);
            if(!k.path_launch||!k.path_launch->replied||k.path_launch->staged_pid!=pid||!process.application_info)
                fault(r[15],im.nid,"AppMgr integer parameter requires adopted Path4 metadata");
            const auto& info=*process.application_info;
            if(r[1]!=16)value=r[1]==15?info.attribute:info.attribute2;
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
    else if(n=="_sceAppMgrGetStatusByAppId"){
        // AppMgr 3.74 0x81035460 -> 0x810105c0: system programs only (0x8080201f), a null buffer
        // 0x80802016; slot ((id & 0xfff) - 2) >> 1 within 0..0x13 must hold that id (0x81002ff8),
        // otherwise 0x80802012; then 0x81002a6c. The wrapper zeroes 0x80 bytes and copies them out
        // whenever the buffer is not null.
        std::array<uint8_t,128> status{};
        if(!is_system_program(*this,c,im.nid))result=0x8080201fu;
        else if(!r[1])result=0x80802016u;
        else if(auto slot=application_slot(*this,c,r[0]))application_status(*this,c,im.nid,*slot,status);
        else result=0x80802012u;
        if(r[1])std::memcpy(ptr(r[1],128,true),status.data(),128);
    }
    else return false;
    return true;
}

// Service group 7/8: budget, TLS, Clib, TTYs and IoFileMgr open/read/write/stat/devctl.
bool Machine::services_libkernel_io(Cpu& c,ServiceCall& call){
    PSVN_SERVICE_LOCALS
    if(im.library==0x2dd91812u&&im.nid==0x143bc4d6u&&n=="sceKernelIsCDialogAvailable"){
        // ProcessMgr 3.74 0x81008430 tests budget+0x1c. The built-in
        // full-game budget gets partition 0x10064 (9 MiB) from
        // 0x81008164 -> 0x81007d5e -> 0x81007dd2. Creation failure
        // aborts budget initialization. Other descriptors may differ.
        if(process_budget==ProcessBudget::unspecified||
           (process_budget==ProcessBudget::other&&!registered_shell(*kernel_objects,int(process_id(*this,c)))))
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
#ifdef _WIN32
            if(!static_cast<Host*>(host)->tty[kernel_objects->memory_process].files.contains(descriptor))fault(r[15],im.nid,"extra TTY descriptor has no registered stream");
#else
            fault(r[15],im.nid,"extra TTY adapter unavailable");
#endif
        }
        result=uint32_t(descriptor);
    }
    else if(n=="sceKernelGetStdin"||n=="sceKernelGetStdout"||n=="sceKernelGetStderr"){
#ifdef _WIN32
        unsigned index=n=="sceKernelGetStdin"?0:n=="sceKernelGetStdout"?1:2;
        auto& tty=static_cast<Host*>(host)->tty[kernel_objects->memory_process];auto& uid=tty.standard_files[index];
        if(!uid){uid=next_id++;tty.files.emplace(uid,index==0?stdin:index==1?stdout:stderr);}
        result=uint32_t(uid);
#else
        fault(r[15],im.nid,"host tty adapter unavailable");
#endif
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
        else if((device=="ur0:"||device=="vd0:")&&cmd==0x3001){
            // D35 free-space query: user core 0x81016b10 prefills the kernel output with 0xff and copies all of it back
            // only on success; exFAT devctl 0x8100978d checks ACMgr "ur0:" (flags 0x106: access level 0x40/0x80 or self
            // capability bit 1), then outlen 0x18 or 0x28 (EINVAL otherwise, input unchecked). Filler 0x81008a90: +0 heap
            // bytes, +8 free clusters (no reserve: devctl 0x3004 is never issued here) times the cluster size, +0x10 the
            // cluster size; +0x14 keeps the prefill. ur0 (device 0x600) gets no ux0 32 MiB deduction.
            // D37: the FAT branch of the filler reports the same three fields (free clusters from the FAT scan 0x81014870);
            // ACMgr "vd0:" has the same device flags 0x106, and vd0 (device 0x400) gets no deduction either.
            const auto& mount=writable_mount(*this,c,im.nid,VfsPath{device.substr(0,3),{}},"devctl 0x3001");
            const uint32_t outlen=read(r[3]+8,4);
            const auto level=syscall_access_level(*this,c,im.nid);
            if(!buf)fault(r[15],cmd,"writable-partition devctl without an output buffer is not audited");
            else if(level!=0x40&&level!=0x80)fault(r[15],level,"ACMgr writable-partition devctl self-capability check is not modelled");
            else if(outlen!=0x18&&outlen!=0x28)result=0x80010016u;
            else if(outlen==0x28)fault(r[15],cmd,"devctl 0x3001 long form reports the volume serial number, which the volume does not hold");
            else{
                std::array<uint8_t,0x18> out;out.fill(0xff);
                const uint64_t cluster=mount.volume.cluster_bytes(),total=cluster*mount.volume.cluster_count,free=cluster*mount.free_clusters();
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
        if(pd0){
            if(!key.starts_with("data/"))fault(r[15],im.nid,"pd0 only exposes installed data assets");
            key.erase(0,5);
        }
        auto file=files.find(key);
        if(n!="_sceIoGetstat"&&file!=files.end()&&file->second.executable)fault(r[15],im.nid,("opening a system asset executable image is not supported: "+path).c_str());
        if(n=="_sceIoGetstat"){
            if(r[1]){
                auto out=ptr(r[1],0x58,true);
                if(file==files.end())std::memset(out,0,0x58);
                else std::memcpy(out,file->second.stat.data(),0x58);
            }
            if(file==files.end())result=0x80010002u;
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
    else if(n=="_sceIoMkdir"){
        // IoFileMgr 3.74 0x81001da1 copies at most 0x400 bytes; an unterminated path is 0x8002710b.
        if(!r[0])fault(r[15],im.nid,"null mkdir path is not audited");
        std::string path=io_path[0];bool terminated=io_terminated[0];
        // No FIOS overlay is ever added in this runtime, so ksceFiosKernelOverlayResolveSync keeps the path.
        result=terminated?vfs_mkdir(*this,c,im.nid,path,r[1]):0x8002710bu;
    }
    else if((n=="sceIoOpen"||n=="_sceIoOpen")&&r[0]&&[&]{VfsPath target;return !parse_vfs_path(user_path(0),target)&&(writable_device(target.device)||target.device=="ux0"||target.device=="gro0"||target.device=="pd0"||released_mount_device(*this,target.device));}()){
        // IoFileMgr 3.74 _sceIoOpen 0x81001b29: the path copy is limited to 0x400 bytes; r3 is never read.
        std::string path=io_path[0];bool terminated=io_terminated[0];
        result=terminated?vfs_open(*this,c,im.nid,path,r[1],r[2]):0x8002710bu;
    }
    else if((n=="sceIoRead"||n=="sceIoWrite"||n=="_sceIoPread"||n=="_sceIoPwrite"||n=="_sceIoLseek"||n=="sceIoLseek32"||n=="sceIoClose"
             ||n=="sceIoSyncByFd"||n=="_sceIoGetstatByFd"||n=="_sceIoIoctl"||n=="sceIoFlockForSystem")&&kernel_objects->writable_handles.contains(int(r[0]))){
        auto& handles=kernel_objects->writable_handles;
        auto& handle=handles.at(int(r[0]));
        auto& mount=handle.device=="ur0"?*kernel_objects->ur0:*kernel_objects->vd0;
        auto found=mount.entries.find(handle.key);
        if(found==mount.entries.end())fault(r[15],im.nid,"writable descriptor names a missing entry");
        const auto& file=found->second;
        if(n=="sceIoRead"){
            // vfsRead 0x81005f1d: zero bytes return 0; no read bit is EACCES; at or after the end returns 0.
            if(!r[2])result=0;
            else if(!(handle.flags&1))result=0x8001000du;
            else if(!acmgr_allows(*this,c,im.nid,file.attribute,1))result=0x8001000du;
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
            else if(!acmgr_allows(*this,c,im.nid,file.attribute,reading?1:2))result=0x8001000du;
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
            // vfsClose 0x8100643d: no pending operation exists here; the exFAT close writes nothing new. Flock cleanup
            // (0x810064c0/0x810065d4): the file's last close drops its lock record; an earlier close of a registered
            // descriptor whose last lock call succeeded releases the owner's lock.
            auto& locks=kernel_objects->file_locks;
            if(const auto lock=locks.find(handle.identity());lock!=locks.end()){
                const bool last=std::count_if(handles.begin(),handles.end(),[&](const auto& other){return other.second.identity()==handle.identity();})==1;
                if(last)locks.erase(lock);
                else if(handle.registered){
                    if(!handle.locked)fault(r[15],im.nid,"closing a descriptor whose first flock failed depends on the unaudited initial file[0x26]");
                    if(*handle.locked)lock->second.level=0;
                }
            }
            // 0x8100654c..0x8100655a, 0x8100661e: a removed-while-open vnode (state 0x500) loses its SCEDEL~ entry on the
            // last close (ksceVopRemove with the 0x400 state allowed).
            const auto identity=handle.identity();
            const bool last=std::count_if(handles.begin(),handles.end(),[&](const auto& other){return other.second.identity()==identity;})==1;
            handles.erase(int(r[0]));result=0;
            if(last&&kernel_objects->deferred_removals.erase(identity))mount.remove_file(file);
        }
        else if(n=="sceIoFlockForSystem"){
            // IoFileMgr 3.74 0x8101825d -> ksceIoFlock 0x810015dd -> worker 0x810080dc -> core 0x81003214. Only r0 and r1
            // are read and nothing is copied. No access, directory or exFAT check. The record keyed by the file identity
            // is created and the descriptor registered before the operation (mode & 0x1f) is validated; 0x100 only means
            // "do not wait", which cannot matter while a single owner holds the record.
            auto& locks=kernel_objects->file_locks;
            auto& lock=locks.try_emplace(handle.identity(),KernelObjects::FileLock{handle.owner}).first->second;
            if(lock.owner!=handle.owner)fault(r[15],im.nid,"flock contention between processes (event flag waits, 0x8002a005) is not audited");
            handle.registered=true;
            const uint32_t op=r[1]&0x1f;
            if(r[1]&~0x11fu)fault(r[15],r[1],"flock mode bits other than the operation and 0x100 are not audited");
            if(op!=1&&op!=2&&op!=4&&op!=0x10)result=0x80010016u;
            else if(op==0x10){
                // 0x810034f6: unlocking with no lock is EINVAL; otherwise the event flag call's result (0) is returned.
                if(!lock.level)result=0x80010016u;
                else{lock.level=0;handle.locked=false;result=0;}
            }
            else if(op==4&&lock.level==2)result=0x80010010u; // RESERVED never waits: EBUSY even for its own holder
            else if(op==4&&lock.level==3)fault(r[15],im.nid,"RESERVED while holding EXCLUSIVE leaves the record mutex locked (0x810038c6)");
            else{lock.level=op==1?1:op==4?2:3;handle.locked=true;result=0;}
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
            if(mount.volume.fat16())fault(r[15],im.nid,"buffer cache ioctl on the vd0 mount (flags 0x10002) is not audited");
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
        else fault(r[15],im.nid,"this descriptor operation on ur0 is not audited (getstat by descriptor, other ioctls)");
    }
    else if((n=="sceIoRead"||n=="_sceIoPread"||n=="_sceIoLseek"||n=="sceIoLseek32"||n=="sceIoClose"||n=="sceIoWrite"||n=="_sceIoGetstatByFd"||n=="_sceIoIoctl")
            &&kernel_objects->asset_handles.contains(int(r[0]))){
        auto& handles=kernel_objects->asset_handles;
        auto& handle=handles.at(int(r[0]));
        const auto& data=handle.file->bytes;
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
            int64_t base=whence==0?0:whence==1?handle.position:int64_t(data.size());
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
            else if(uint64_t(pos)<data.size()&&r[2]){
                result=std::min(r[2],uint32_t(data.size()-pos));
                std::memcpy(ptr(r[1],result,true),data.data()+pos,result);
                *handle.bytes_read+=result;
                if(n=="sceIoRead")handle.position+=result;
            }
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
        }else if(writable_device(target.device)&&!target.components.empty()){
            // D34: worker 0x81006874 walks every component (0x81004bb8 flag 3): a missing or read-refused entry is
            // 0x80010002, a file used as a directory 0x80010014. The zeroed stat is copied out on every result.
            // exFAT vop [14] 0x81009ead then fills it through exfat_stat (0x81006936 clears st_attr); st_private stays zero.
            const auto& mount=writable_mount(*this,c,im.nid,target,"getstat");
            exfat_check_path(*this,c,im.nid,target.components);
            std::array<uint8_t,0x58> stat{};
            const WritableMount::Entry* entry=nullptr;
            for(std::size_t depth=1;depth<=target.components.size()&&!result;depth++){
                entry=exfat_find(*this,c,im.nid,mount,{target.components.begin(),target.components.begin()+depth});
                if(!entry)result=0x80010002u;
                else if(depth<target.components.size()&&!entry->directory)result=0x80010014u; // exFAT 0x810033b8: ENOTDIR
                else if(!acmgr_allows(*this,c,im.nid,entry->attribute,1))result=0x80010002u;
            }
            if(!result)exfat_stat(mount,*entry,stat.data());
            if(r[1])std::memcpy(ptr(r[1],0x58,true),stat.data(),0x58);
        }else fault(r[15],im.nid,("getstat path is not audited: "+path).c_str());
    }
    else if(n=="sceIoOpen"||n=="_sceIoOpen"){
#ifdef _WIN32
        if(n=="_sceIoOpen")ptr(r[3],8);
        auto path=user_path(0);if(path!="tty0:"&&path!="tty1:")fault(r[15],im.nid,("filesystem device/mount unsupported: "+path+" flags="+std::to_string(r[1])).c_str());
        auto& tty=static_cast<Host*>(host)->tty[kernel_objects->memory_process];result=next_id++;tty.files[int(result)]=(r[1]&3)==1?stdin:stdout;
#else
        fault(r[15],im.nid,"host tty adapter unavailable");
#endif
    }
    else if(n=="sceIoWrite"){
#ifdef _WIN32
        auto& files=static_cast<Host*>(host)->tty[kernel_objects->memory_process].files;
        auto f=files.find(int(r[0]));if(f==files.end())fault(r[15],im.nid,"unknown tty descriptor");
        result=uint32_t(std::fwrite(ptr(r[1],r[2]),1,r[2],f->second));std::fflush(f->second);
#else
        fault(r[15],im.nid,"host tty adapter unavailable");
#endif
    }
    else if(n=="sceIoClose"){
#ifdef _WIN32
        auto& tty=static_cast<Host*>(host)->tty[kernel_objects->memory_process];
        if(!tty.files.erase(int(r[0])))fault(r[15],im.nid,"unknown tty descriptor");
        for(auto& uid:tty.standard_files)if(uid==int(r[0]))uid=0;
#else
        fault(r[15],im.nid,"host tty adapter unavailable");
#endif
    }
    else return false;
    return true;
}

// Service group 8/8: process time, power locks, process/thread exit, display, controller and audio.
bool Machine::services_process_devices(Cpu& c,ServiceCall& call){
    PSVN_SERVICE_LOCALS
    if(im.library==0x859a24b1u&&im.nid==0x47f6de49u){poll();result=uint32_t(microseconds);}
    else if(n=="sceKernelGetProcessTimeWide"||n=="sceKernelGetSystemTimeWide"){poll();r[1]=uint32_t(microseconds>>32);result=uint32_t(microseconds);}
    else if(im.library==0x9785db68u&&im.nid==0x9d619f35u){
        // sceBtGetConfiguration 0x810010bc returns the low byte after initialization
        // (0x81014692). No connection, radio traffic or configuration changes implied.
        const auto& k=*kernel_objects;
        if(k.model_info!=0x10100||k.wwan_present||k.idu_mode||(k.dip_switches[152/32]&(1u<<(152%32))))
            fault(r[15],im.nid,"Bluetooth setup is only audited for retail Wi-Fi PCH-1000");
        if(!k.bt_boot_configuration)fault(r[15],im.nid,"Bluetooth configuration requires the console boot settings");
        result=*k.bt_boot_configuration;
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
    else if(im.library==0xa84bde8au&&im.nid==0xfcd31220u){
        // SceUdcd 3.74 0x81009a0c calls 0x81008cf0 on bus 2.
        if(!is_system_program(*this,c,im.nid))fault(r[15],im.nid,"alternate UDCD access checks are not audited");
        if(!r[0])result=0x8024300au;
        else{
            const uint32_t state=kernel_objects->usb_mtp.udcd_state;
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
        // The handheld panel starts enabled (0x8100636e), allowing slots
        // 1 and 2 through 0x81006440. Zero visits all eight slots.
        const uint32_t mask=r[0]?r[0]:0xffu;
        auto& slots=kernel_objects->pending_idle_activity;
        for(size_t i=0;i<slots.size();++i)
            if((mask&(1u<<i))&&!slots[i])slots[i]=microseconds;
        if((mask&1)&&!process.pending_power_activity)process.pending_power_activity=microseconds;
        ++kernel_objects->power_ticks;
    }
    else if(n=="sceKernelExitProcess"||n=="_sceKernelExitProcessForUser"){
        if(kernel_objects->power_locks)fault(r[15],im.nid,"process exit with power locks requires original power/process-storage cleanup");
        // D36 SceNetPs exit handler 0x810019bc closes the pid's sockets, then frees its P2P context and node.
        const uint32_t pid=process_id(*this,c);std::erase_if(kernel_objects->net.sockets,[&](const auto& s){return s.second.owner==pid;});
        // D39 AppMgr teardown 0x81018470 releases the pid's mounts and removes their overlays.
        app_mount_teardown(*this,c,im.nid,int(pid));
        // MtpIf 3.74 process callbacks 0x81000028/0x81000050 release only the owner's slot.
        if(kernel_objects->mtp_owner==pid){
            stop_usb_mtp(*this);
            kernel_objects->mtp_owner.reset();
        }
        kernel_objects->processes.at(int(pid)).net.reset();
        for(auto&[id,t]:threads)t.state=Thread::exited;kernel_objects->io_thread_priorities.clear();threads.at(current).exit_status=int(r[0]);process_exit_status=int(r[0]);process_exited=true;running=false;result=r[0];
    }
    else if(n=="_sceKernelWaitThreadEnd"){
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
        else if(target->second.state==Thread::exited){
            if(r[1])write(r[1],uint32_t(target->second.exit_status),4);
        }else{
            if(!k.thread_end_waits.emplace(current,KernelObjects::EndWait{uid,r[1]}).second)
                fault(r[15],r[0],"thread already waiting for termination");
            auto& caller=threads.at(current);caller.wake=0;caller.state=Thread::waiting;
        }
    }
    else if(n=="sceKernelExitThread"||n=="sceKernelExitDeleteThread"){
        result=r[0];complete_thread(*this,current,int(result),n=="sceKernelExitDeleteThread");
    }
    else if(n=="_sceDisplayGetMaximumFrameBufResolution"){
        const auto& process=kernel_objects->processes.at(int(process_id(*this,c)));
        if(kernel_objects->model_info!=0x10100||(kernel_objects->dip_switches[152/32]&(1u<<(152%32)))||!process.display_flags)
            fault(r[15],im.nid,"maximum framebuffer resolution requires an audited display profile and process launch flags");
        // Display 3.74 0x810040bc..0x81004138 compares seven retail
        // identifiers (all PC-prefixed). Only verified system launches
        // outside that namespace can rule out every override here.
        if(process.sysroot_title_id&&(!process.application_info||process.application_info->category!="gda"||
           process.appmgr_title_id!=process.sysroot_title_id||process.sysroot_title_id->starts_with("PC")))
            fault(r[15],im.nid,"Sysroot title-specific display resolution policy is not implemented");
        // Display 3.74 0x81004074; D18 direct entry has flags 0 and no Sysroot title lookup/override.
        const auto flags=*process.display_flags;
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
    else if(n=="_sceDisplaySetFrameBufInternal"){
        // DriverUser 3.74 +0x4230 supplies timing and descriptor size on the stack.
        const auto head=r[0],a=r[2],opt=r[3];
        auto& k=*kernel_objects;
        const auto pid=int(process_id(*this,c));
        // Paf 3.74 +0x8e6b0 selects the caller's plane on both heads. The
        // application owns plane 0 and the Shell retains plane 1.
        const auto plane=r[1];
        if(head>1||plane>1||k.display_owner[head][plane]!=pid)
            fault(r[15],head,"unsupported internal display head, plane or ownership");
        auto& pending=plane?k.pending_overlay[head]:k.pending_base[head];
        // Display 3.74 0x810041b8 accepts 24- and 28-byte descriptors; a 24-byte one
        // uses scanout word 0x100000, which a 28-byte one carries at +0x18 (0x81004542).
        if(!a){
            // Syscall 0x810078b8 copies the 16-byte option and no descriptor; core 0x810041b8 -> 0x81004628 records base,
            // pitch, size and format 0 (scanout 0x100000) for the plane. With sync 1 that applies at the next vblank
            // and the plane shows nothing. The immediate form (0x810048b6) is not audited.
            if(!opt||read(opt,4)!=1)fault(r[15],head,"immediate internal framebuffer disable is not audited");
            latch_overlays(*this);
            if(pending)fault(r[15],head,"multiple submissions on one plane before vblank are not audited");
            pending=KernelObjects::Overlay{pid,0,0,0,0,(microseconds/16667+1)*16667};
        }
        else{
        const auto size=read(a,4);
        if(!opt||read(opt,4)!=1||(size!=24&&size!=28)||read(opt+4,4)!=size||read(a+12,4)!=0||(size==28&&read(a+24,4)!=0x100000u)){
            char reason[176];
            std::snprintf(reason,sizeof reason,"unsupported internal framebuffer format or timing (option %08x %08x, size %u, format %08x, scanout %08x)",
                          opt?read(opt,4):0,opt?read(opt+4,4):0,size,a?read(a+12,4):0,size==28?read(a+24,4):0x100000u);
            fault(r[15],a,reason);
        }
        const auto base=read(a+4,4),stride=read(a+8,4),w=read(a+16,4),h=read(a+20,4);
        if(!base||!w||!h||w>960||h>544||stride<w||stride>2048)
            fault(r[15],a,"invalid internal framebuffer geometry");
        ptr(base,stride*h*4);
        latch_overlays(*this);
        if(pending)fault(r[15],head,"multiple submissions on one plane before vblank are not audited");
        pending=KernelObjects::Overlay{pid,base,stride,w,h,(microseconds/16667+1)*16667};
        // Display +0x43e6..+0x4426 and +0x45e2: a disable retains this
        // process-local record. A short descriptor gains the default scanout word.
        k.processes.at(pid).display_frames[head][plane]={size,base,stride,0,w,h,0x100000};
        framebuffer_submitted(*this,pid,head,plane);
        }
    }
    else if(n=="sceDisplaySetFrameBuf"){auto a=r[0];if(r[1]>1)fault(r[15],im.nid,"unsupported framebuffer sync mode");
        if(kernel_objects->active_overlay[0]||kernel_objects->pending_overlay[0]||kernel_objects->active_base[0]||kernel_objects->pending_base[0])fault(r[15],a,"base plane with active IFTU overlay is not implemented");
        if(!a){if(r[1])fault(r[15],im.nid,"deferred framebuffer disable is not implemented");framebuffer=pitch=width=height=0;present();}
        else{if(read(a,4)!=24||read(a+12,4)!=0)fault(r[15],im.nid,"unsupported framebuffer contract");framebuffer=read(a+4,4);pitch=read(a+8,4);width=read(a+16,4);height=read(a+20,4);if(width>960||height>544||pitch<width||pitch>2048)fault(r[15],im.nid,"invalid framebuffer geometry");
            framebuffer_submitted(*this,int(process_id(*this,c)),0,0);present();}}
    else if(n=="sceDisplayWaitVblankStart"){
        // shortcut: vblanks are the 60 Hz session grid, not a modeled display controller.
        poll();auto& thread=threads.at(current);thread.wake=(microseconds/16667+1)*16667;thread.state=Thread::waiting;
    }
    else if(n=="sceCtrlSetSamplingMode"){
        // Ctrl 3.74 0x81002ae8 reads the PID, then fetches its process
        // record. The old and new mode at +8 are private to this client.
        if(r[0]>3)result=0x80340001u;
        else if(r[0]==3)fault(r[15],im.nid,"controller mode 3 requires process flags at +0x20");
        else{result=sampling_mode;sampling_mode=int(r[0]);}
    }
    else if(im.library==0xd197e3c7u&&im.nid==0x324f1b66u){
        // Ctrl 3.74 0x81006c0c/0x81005e10: null fails; with no virtual controller
        // driver (only PS TV's psp2config loads ds3.skprx) the 16 bytes are
        // cleared and port 0 reports the built-in controller (type 1).
        if(!r[0])result=0x80340001u;
        else{
            if(kernel_objects->model_info!=0x10100)fault(r[15],im.nid,"controller ports for this model_info are not implemented");
            std::array<uint8_t,16> info{};info[0]=1;
            std::memcpy(ptr(r[0],16,true),info.data(),16);
        }
    }
    else if(n=="sceCtrlSetButtonRemappingInfo"){
        // Ctrl 3.74 0x81006e54 / 0x810061a0: null disables remapping without reading r1 or erasing the map.
        if(r[0])fault(r[15],im.nid,"non-null controller remapping table is not audited");
        kernel_objects->ctrl_remapping_enabled=false;
    }
    else if(n=="sceCtrlPeekBufferPositive"||n=="sceCtrlPeekBufferPositive2"){
        // Ctrl 3.74 0x81002d78/0x81003ef8: with remapping disabled the handheld
        // sample is zeroed apart from centered sticks (0x81002346), so both
        // report zero pressure and reserved bytes. Positive folds the raw L1/R1
        // shoulders into L/R (0x100/0x200); Positive2 returns them raw.
        // Ctrl 3.74 0x810063f0/0x810067d0 reject a null buffer or a count outside
        // 1..64, and ports 1-4 unless SysrootCheckModelCapability(1); the
        // PCH-1000 capability mask (0x604 with panel bits 7/8) lacks bit 1.
        if(!r[1]||r[2]-1u>63u){result=0x80340001u;}
        else if(r[0]){if(kernel_objects->model_info!=0x10100)fault(r[15],im.nid,"controller ports for this model_info are not implemented");result=0x80340001u;}
        else{
        if(kernel_objects->ctrl_remapping_enabled)fault(r[15],im.nid,"enabled controller remapping is not implemented");poll();auto a=r[1];std::memset(ptr(a,32,true),0,32);write(a,uint32_t(microseconds),4);write(a+4,uint32_t(microseconds>>32),4);
        write(a+8,n=="sceCtrlPeekBufferPositive"?buttons:(buttons&~0x300u)|((buttons&0x300u)<<2),4);for(int j=12;j<16;j++)write(a+j,128,1);input_reads++;input_nonzero_reads+=buttons!=0;seen_buttons|=buttons;result=1;}}
    else if(im.library==0xf8dc61a3u&&im.nid==0x1dfe7698u){
        // AudioIn 3.74 0x81004684: commands 1 and 2 return the updated
        // flags at 0x8100e058 (atomic OR/AND). Other arguments pass through.
        auto& flags=kernel_objects->audio_in_flags;
        if(r[0]==1)flags|=1u;
        else if(r[0]==2)flags&=~1u;
        result=r[0]==1||r[0]==2?flags:r[0];
    }
    else if(n=="sceAudioOutOpenPort"||n=="sceAudioOutSetConfig"){
#ifdef _WIN32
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
        else{
            const auto found=ports.find({pid,port});
            if(found==ports.end()||!found->second.wave)fault(r[15],im.nid,"unknown audio port");
            h=&found->second;
        }
        const bool open=n=="sceAudioOutOpenPort";
        auto frames=r[1]==~0u?h->frames:r[1],rate=r[2]==~0u?h->rate:r[2],channels=open?(r[3]&0xffu)+1:r[3]==~0u?h->channels:r[3]+1;
        if(frames<64||frames>65472||frames%64||channels<1||channels>2||rate<8000||rate>48000)fault(r[15],im.nid,"unsupported audio configuration");
        if(h->wave){
            wait_audio(*this,*h);
            if((h->header.dwFlags&WHDR_PREPARED)&&waveOutUnprepareHeader(h->wave,&h->header,sizeof(h->header))!=MMSYSERR_NOERROR)
                fault(r[15],im.nid,"host audio buffer is still in use");
            if(waveOutClose(h->wave)!=MMSYSERR_NOERROR)fault(r[15],im.nid,"host audio device still busy");
            h->wave=nullptr;
        }
        WAVEFORMATEX fmt{};fmt.wFormatTag=WAVE_FORMAT_PCM;fmt.nChannels=2;fmt.nSamplesPerSec=rate;fmt.wBitsPerSample=16;fmt.nBlockAlign=4;fmt.nAvgBytesPerSec=rate*4;
        if(waveOutOpen(&h->wave,WAVE_MAPPER,&fmt,0,0,CALLBACK_NULL)!=MMSYSERR_NOERROR)fault(r[15],im.nid,"host audio playback device unavailable");
        h->frames=frames;h->rate=rate;h->channels=channels;h->header={};h->samples.resize(frames*2);
        result=open?port:0;
#else
        fault(r[15],im.nid,"host audio adapter unavailable");
#endif
    }
    else if(n=="sceAudioOutSetVolume"){
#ifdef _WIN32
        const auto found=static_cast<Host*>(host)->audio.find({int(process_id(*this,c)),r[0]});
        if(found==static_cast<Host*>(host)->audio.end()||!found->second.wave||(r[1]&~3u))fault(r[15],im.nid,"invalid audio volume request");
        auto h=&found->second;
        for(int j=0;j<2;j++)if(r[1]&(1u<<j)){auto v=read(r[2]+j*4,4);if(v>32768)fault(r[15],im.nid,"volume outside supported range");h->volume[j]=int(v);}
        // Guest port gain is applied to its PCM; never change the host device volume.
#else
        fault(r[15],im.nid,"host audio adapter unavailable");
#endif
    }
    else if(n=="sceAudioOutOutput"||n=="sceAudioOutReleasePort"){
#ifdef _WIN32
        const auto found=static_cast<Host*>(host)->audio.find({int(process_id(*this,c)),r[0]});
        if(found==static_cast<Host*>(host)->audio.end()||!found->second.wave)fault(r[15],im.nid,"unknown audio port");
        auto h=&found->second;
        wait_audio(*this,*h);
        if((h->header.dwFlags&WHDR_PREPARED)&&waveOutUnprepareHeader(h->wave,&h->header,sizeof(h->header))!=MMSYSERR_NOERROR)
            fault(r[15],im.nid,"host audio buffer is still in use");
        h->header={};
        if(n=="sceAudioOutReleasePort"){
            if(waveOutClose(h->wave)!=MMSYSERR_NOERROR)fault(r[15],im.nid,"host audio device still busy");
            static_cast<Host*>(host)->audio.erase(found);
        }
        else if(r[1]){auto count=h->frames*h->channels;auto input=ptr(r[1],count*2);
            for(unsigned frame=0;frame<h->frames;frame++)for(unsigned channel=0;channel<2;channel++){auto at=(frame*h->channels+(h->channels==1?0:channel))*2;int16_t sample=std::bit_cast<int16_t>(uint16_t(uint16_t(input[at])|(uint16_t(input[at+1])<<8)));nonzero_pcm+=sample!=0;h->samples[frame*2+channel]=int16_t((int32_t(sample)*h->volume[channel])>>15);}
            h->header={};h->header.lpData=reinterpret_cast<char*>(h->samples.data());h->header.dwBufferLength=h->frames*4;
            if(waveOutPrepareHeader(h->wave,&h->header,sizeof(h->header))!=MMSYSERR_NOERROR||waveOutWrite(h->wave,&h->header,sizeof(h->header))!=MMSYSERR_NOERROR)fault(r[15],im.nid,"host audio queue failed");pcm_frames+=h->frames;}
#else
        fault(r[15],im.nid,"host audio adapter unavailable");
#endif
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
    // RegMgr reads the common console store. Its wrappers check the calling
    // image's system capability and copy out only through the active mapping.
    if(im.library==0xc436f916u)
        return (im.nid==0x16ddf3dcu&&im.name=="sceRegMgrGetKeyInt")||
               (im.nid==0xe188382fu&&im.name=="sceRegMgrGetKeyStr")||
               (im.nid==0x5b161504u&&im.name=="sceRegMgrGetKeys")||
               (im.nid==0x282027b7u&&im.name=="sceRegMgrIsBlueScreen");
    if(im.library==0x23a10d9bu)
        return im.nid==0xbec3f77au&&im.name=="sceRegMgrSrvGetRegion";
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
        return (im.nid==0x4dd98588u&&im.name=="sceGxmGetRenderTargetMemSizeInternal")||
               (im.nid==0xc8a0f04eu&&im.name=="sceGxmCreateRenderTargetInternal");
    if(im.library==0xf76b66bdu)
        return (im.nid==0x6a6013e1u&&im.name=="sceGxmSyncObjectCreate")||
               (im.nid==0x889ae88cu&&im.name=="sceGxmSyncObjectDestroy")||
               (im.nid==0x8bde825au&&im.name=="sceGxmGetNotificationRegion")||
               // Immediate context buffers, shader patcher objects and
               // their allocators use the current image's mappings.
               (im.nid==0xe84ce5b4u&&im.name=="sceGxmCreateContext")||
               (im.nid==0xeddc5fb2u&&im.name=="sceGxmDestroyContext")||
               (im.nid==0x05032658u&&im.name=="sceGxmShaderPatcherCreate")||
               (im.nid==0xeaa5b100u&&im.name=="sceGxmShaderPatcherDestroy")||
               (im.nid==0x2b528462u&&im.name=="sceGxmShaderPatcherRegisterProgram")||
               (im.nid==0xf103af8au&&im.name=="sceGxmShaderPatcherUnregisterProgram")||
               (im.nid==0xa949a803u&&im.name=="sceGxmShaderPatcherGetProgramFromId")||
               (im.nid==0xb7bba6d5u&&im.name=="sceGxmShaderPatcherCreateVertexProgram")||
               (im.nid==0x4ed2e49du&&im.name=="sceGxmShaderPatcherCreateFragmentProgram")||
               (im.nid==0xac1ff2dau&&im.name=="sceGxmShaderPatcherReleaseVertexProgram")||
               (im.nid==0xbe2743d1u&&im.name=="sceGxmShaderPatcherReleaseFragmentProgram")||
               (im.nid==0x1997dc17u&&im.name=="sceGxmProgramParameterGetCategory")||
               (im.nid==0x277794c4u&&im.name=="sceGxmProgramFindParameterByName")||
               (im.nid==0x5c79d59au&&im.name=="sceGxmProgramParameterGetResourceIndex")||
               (im.nid==0x633caa54u&&im.name=="sceGxmProgramFindParameterBySemantic")||
               (im.nid==0x65dd0c84u&&im.name=="sceGxmSetUniformDataF")||
               (im.nid==0xa4297e57u&&im.name=="sceGxmProgramIsNativeColorUsed")||
               (im.nid==0xbc52320eu&&im.name=="sceGxmVertexProgramGetProgram")||
               (im.nid==0x207af96bu&&im.name=="sceGxmCreateRenderTarget")||
               (im.nid==0x0b94c50au&&im.name=="sceGxmDestroyRenderTarget")||
               (im.nid==0x49553737u&&im.name=="sceGxmRenderTargetGetDriverMemBlock")||
               (im.nid==0xed0f6e25u&&im.name=="sceGxmColorSurfaceInit")||
               (im.nid==0x86456f7bu&&im.name=="sceGxmColorSurfaceSetClip")||
               (im.nid==0xca9d41d1u&&im.name=="sceGxmDepthStencilSurfaceInit")||
               (im.nid==0xa41db0d6u&&im.name=="sceGxmDepthStencilSurfaceInitDisabled")||
               // The texture descriptor and all stack arguments belong
               // to the selected client. These calls never queue a draw.
               (im.nid==0x4811aecbu&&im.name=="sceGxmTextureInitLinear")||
               (im.nid==0x6679bef0u&&im.name=="sceGxmTextureInitLinearStrided")||
               (im.nid==0x126a3eb3u&&im.name=="sceGxmTextureGetWidth")||
               (im.nid==0x5420a086u&&im.name=="sceGxmTextureGetHeight")||
               (im.nid==0xe868d2b3u&&im.name=="sceGxmTextureGetFormat")||
               (im.nid==0xf65d4917u&&im.name=="sceGxmTextureGetType")||
               (im.nid==0xf7b7b1e4u&&im.name=="sceGxmTextureGetMipmapCount")||
               (im.nid==0x126cdaa3u&&im.name=="sceGxmTextureSetVAddrMode")||
               (im.nid==0x4281763eu&&im.name=="sceGxmTextureSetUAddrMode")||
               (im.nid==0x1ca9fe0bu&&im.name=="sceGxmTextureSetMipFilter")||
               (im.nid==0x416764e3u&&im.name=="sceGxmTextureSetMinFilter")||
               (im.nid==0xfa695fd7u&&im.name=="sceGxmTextureSetMagFilter")||
               (im.nid==0xb65ee6f7u&&im.name=="sceGxmTextureSetLodBias")||
               (im.nid==0xdd6aabfau&&im.name=="sceGxmTextureSetPalette")||
               // Scene state, uniform rings and draws resolve against the active process GXM.
               (im.nid==0x8734ff4eu&&im.name=="sceGxmBeginScene")||
               (im.nid==0xfe300e2fu&&im.name=="sceGxmEndScene")||
               (im.nid==0xbc059afcu&&im.name=="sceGxmDraw")||
               (im.nid==0x0733d8aeu&&im.name=="sceGxmFinish")||
               (im.nid==0x31ff8abdu&&im.name=="sceGxmSetVertexProgram")||
               (im.nid==0xad2f48d9u&&im.name=="sceGxmSetFragmentProgram")||
               (im.nid==0x895df2e9u&&im.name=="sceGxmSetVertexStream")||
               (im.nid==0x29c34df5u&&im.name=="sceGxmSetFragmentTexture")||
               (im.nid==0x9eb4380fu&&im.name=="sceGxmSetVertexTexture")||
               (im.nid==0x97118913u&&im.name=="sceGxmReserveVertexDefaultUniformBuffer")||
               (im.nid==0x7b1fabb6u&&im.name=="sceGxmReserveFragmentDefaultUniformBuffer")||
               (im.nid==0x70c86868u&&im.name=="sceGxmSetRegionClip")||
               (im.nid==0x3eb3380bu&&im.name=="sceGxmSetViewport")||
               (im.nid==0x814f61ebu&&im.name=="sceGxmSetViewportEnable")||
               (im.nid==0xe1ca72aeu&&im.name=="sceGxmSetCullMode")||
               (im.nid==0x14bd831fu&&im.name=="sceGxmSetFrontDepthFunc")||
               (im.nid==0xb042a4d2u&&im.name=="sceGxmSetBackDepthFunc")||
               (im.nid==0xc18b706bu&&im.name=="sceGxmSetBackDepthWriteEnable")||
               (im.nid==0xf32cbf34u&&im.name=="sceGxmSetFrontDepthWriteEnable")||
               (im.nid==0x8dcb0edbu&&im.name=="sceGxmSetBackPointLineWidth")||
               (im.nid==0x06752183u&&im.name=="sceGxmSetFrontPointLineWidth")||
               (im.nid==0xf66ec6feu&&im.name=="sceGxmSetBackPolygonMode")||
               (im.nid==0xfd93209du&&im.name=="sceGxmSetFrontPolygonMode")||
               (im.nid==0xb32917f0u&&im.name=="sceGxmSetYuvProfile")||
               (im.nid==0xec5c26b5u&&im.name=="sceGxmDisplayQueueAddEntry")||
               (im.nid==0xb98c5b0du&&im.name=="sceGxmDisplayQueueFinish")||
               (im.nid==0xc61e34fcu&&im.name=="sceGxmMapMemory")||
               (im.nid==0x828c68e8u&&im.name=="sceGxmUnmapMemory")||
               (im.nid==0xfa437510u&&im.name=="sceGxmMapVertexUsseMemory")||
               (im.nid==0x099134f5u&&im.name=="sceGxmUnmapVertexUsseMemory")||
               (im.nid==0x008402c6u&&im.name=="sceGxmMapFragmentUsseMemory")||
               (im.nid==0x80ccedbbu&&im.name=="sceGxmUnmapFragmentUsseMemory");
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
               (im.nid==0xc70b8886u&&im.name=="sceIoClose");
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
               (im.nid==0x334e9fd3u&&im.name=="vshMotionNoiseFilterIsAvailable");
    if(im.library==0x3503487eu)return im.nid==0x247ee33bu&&im.name=="_sceRtcGetCurrentTick";
    if(im.library==0xeaed1616u)
        return (im.nid==0xb4c5ef9eu&&im.name=="_sceKernelLoadModule")||
               (im.nid==0x72cd301fu&&im.name=="_sceKernelStartModule");
    if(im.library==0x03fcf19du)
        return (im.nid==0x2399bf45u&&im.name=="sceSysmoduleLoadModuleInternal")||
               (im.nid==0xc3c26339u&&im.name=="sceSysmoduleLoadModuleInternalWithArg")||
               (im.nid==0x79a0160au&&im.name=="sceSysmoduleLoadModule")||
               (im.nid==0x53099b7au&&im.name=="sceSysmoduleIsLoaded");
    if(im.library==0x2dd91812u)
        return (im.nid==0xe5aa625cu&&im.name=="sceKernelGetStdout")||
               (im.nid==0xc1727f59u&&im.name=="sceKernelGetStdin")||
               (im.nid==0x2d635a00u&&im.name=="sceKernelGetExtraTty")||
               (im.nid==0x56c2e8ffu&&im.name=="_sceKernelRegisterLibkernelAddresses")||
               (im.nid==0x2f73d72fu&&im.name=="_sceKernelGetTimer5Reg")||
               (im.nid==0x2be3e066u&&im.name=="sceKernelGetProcessParam")||
               (im.nid==0xec8ddaadu&&im.name=="sceKernelCDialogSetLeaseLimit")||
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
               (im.nid==0xa91e15eeu&&im.name=="sceKernelFreeMemBlock")||
               (im.nid==0xb680e3a0u&&im.name=="sceKernelCloseMemBlock")||
               (im.nid==0x8eb8dfbbu&&im.name=="sceKernelOpenMemBlock")||
               (im.nid==0xb8ef5818u&&im.name=="sceKernelGetMemBlockBase");
    if(im.library==0x5ed8f994u)
        return (im.nid==0x2ebfc7cbu&&im.name=="_sceDisplayGetMaximumFrameBufResolution")||
               (im.nid==0x86a8e436u&&im.name=="_sceDisplayGetFrameBufInternal")||
               (im.nid==0x7a8cb78eu&&im.name=="_sceDisplaySetFrameBufInternal")||
               (im.nid==0x5795e898u&&im.name=="sceDisplayWaitVblankStart");
    if(im.library==0x67e45817u)return im.nid==0x8154d696u&&im.name=="sceRegMgrUtilityGetInt";
    if(im.library==0x8af17416u)
        return (im.nid==0x19b76d11u&&im.name=="_sceAppMgrConvertVs0UserDrivePath")||
               (im.nid==0x5f22e192u&&im.name=="sceAppMgrIsNonGameProgram")||
               (im.nid==0xfff8f7f0u&&im.name=="sceAppMgrIsGameProgram")||
               // AppMgr 3.74 0x81009cec has no caller check and reads only the shell slots.
               (im.nid==0xc648ea9bu&&im.name=="sceAppMgrIsPidShellAndCrashed")||
               // 0x8101b4c0 looks up the caller's own application slot.
               (im.nid==0x454eb183u&&im.name=="_sceAppMgrGameDataMount")||
               (im.nid==0xdc7f8de5u&&im.name=="_sceAppMgrAppParamGetInt")||
               (im.nid==0x46998afcu&&im.name=="_sceAppMgrGetStatusByName")||
               (im.nid==0xf42e27adu&&im.name=="_sceAppMgrSendNotificationRequest")||
               (im.nid==0x3eeec172u&&im.name=="_sceAppMgrReceiveEventNum")||
               (im.nid==0xa90546f4u&&im.name=="_sceAppMgrReceiveEvent")||
               (im.nid==0x37e94672u&&im.name=="_sceAppMgrGetRecommendedScreenOrientation")||
               (im.nid==0x10e23253u&&im.name=="_sceAppMgrSetShellScreenOrientation")||
               (im.nid==0x75876896u&&im.name=="sceAppMgrSetRecommendedScreenOrientationActivated")||
               (im.nid==0xef34ca42u&&im.name=="_sceAppMgrAppParamGetString");
    if(im.library==0x438bb957u)
        return (im.nid==0x5bc341e4u&&im.name=="sceAudioOutOpenPort")||
               (im.nid==0x64167f11u&&im.name=="sceAudioOutSetVolume")||
               (im.nid==0x02db3f5fu&&im.name=="sceAudioOutOutput")||
               (im.nid==0x69e2e6b5u&&im.name=="sceAudioOutReleasePort");
    // Per-caller power preferences and owner-checked notifications.
    if(im.library==0x1082da7fu)
        return (im.nid==0x04b7766eu&&im.name=="scePowerRegisterCallback")||
               (im.nid==0xdfa8baf8u&&im.name=="scePowerUnregisterCallback")||
               (im.nid==0x1b04a1d6u&&im.name=="scePowerGetGpuClockFrequency");
    // Device subscriptions translate the requesting thread or callback
    // back to the registering PID. Only its thread can dispatch a hint.
    if(im.library==0xe23fad62u)
        return (im.nid==0x743a066fu&&im.name=="sceHidKeyboardRegisterEnumHintCallback")||
               (im.nid==0x8068d61eu&&im.name=="sceHidKeyboardUnregisterEnumHintCallback")||
               (im.nid==0x1c740a7au&&im.name=="sceHidKeyboardRegisterReadHintCallback")||
               (im.nid==0xf73c5fbau&&im.name=="sceHidKeyboardUnregisterReadHintCallback")||
               (im.nid==0x34bdfaceu&&im.name=="sceHidKeyboardEnumerate");
    if(im.library==0x9785db68u)
        return (im.nid==0xa23fb154u&&im.name=="sceBtRegisterCallback")||
               (im.nid==0x605ef71fu&&im.name=="sceBtUnregisterCallback");
    // Ordinary handheld input. Touch rings belong to the current PID.
    if(im.library==0xd197e3c7u)
        return (im.nid==0xa497b150u&&im.name=="sceCtrlSetSamplingMode")||
               (im.nid==0x0a06b7e4u&&im.name=="sceCtrlRegisterBdRMCCallback")||
               (im.nid==0x103eb2b0u&&im.name=="sceCtrlUnregisterBdRMCCallback")||
               (im.nid==0x324f1b66u&&im.name=="sceCtrlGetControllerPortInfo")||
               (im.nid==0x15f81e8cu&&im.name=="sceCtrlPeekBufferPositive2");
    if(im.library==0x3e4f4a81u)
        return (im.nid==0x04440622u&&im.name=="sceTouchPeekRegion")||
               (im.nid==0x10a2ca25u&&im.name=="sceTouchGetPanelInfo")||
               (im.nid==0xf0704cf3u&&im.name=="sceTouchGetPixelDensity")||
               (im.nid==0xbd59d652u&&im.name=="sceTouchActivateRegion")||
               (im.nid==0x1b9c5d14u&&im.name=="sceTouchSetSamplingState");
    if(im.library==0x1f766ac7u)return im.nid==0xe8a3e48eu&&im.name=="sceMotionDevIsReady";
    if(im.library==0x859a24b1u)
        return (im.nid==0xb19cf7e9u&&im.name=="sceKernelCreateCallback")||
               (im.nid==0xd469676bu&&im.name=="sceKernelDeleteCallback")||
               (im.nid==0xe53e41f6u&&im.name=="sceKernelCheckCallback")||
               (im.nid==0xbd0139f2u&&im.name=="sceKernelChangeThreadPriority")||
               (im.nid==0x4bb3154au&&im.name=="__sceKernelCreateLwMutex")||
               (im.nid==0x91262c5fu&&im.name=="_sceKernelDeleteLwMutex")||
               (im.nid==0x940b9ebeu&&im.name=="_sceKernelCreateLwCond")||
               (im.nid==0x75fcf058u&&im.name=="_sceKernelDeleteLwCond")||
               (im.nid==0xc37f6983u&&im.name=="_sceKernelSignalLwCond")||
               (im.nid==0x18c65756u&&im.name=="_sceKernelWaitLwCond")||
               (im.nid==0x9c572180u&&im.name=="_sceKernelLockLwMutex")||
               (im.nid==0x2abc41dfu&&im.name=="_sceKernelUnlockLwMutex")||
               (im.nid==0x4b675d05u&&im.name=="sceKernelDelayThread")||
               (im.nid==0xcbe235c7u&&im.name=="sceKernelOpenSema")||
               (im.nid==0x9dcb4b7au&&im.name=="sceKernelGetProcessId")||
               (im.nid==0x9c187fadu&&im.name=="_sceKernelCreateSimpleEvent")||
               (im.nid==0x324218cdu&&im.name=="sceKernelSetEvent")||
               (im.nid==0x92667ae5u&&im.name=="_sceKernelCreateMutex")||
               (im.nid==0x2aac8bfdu&&im.name=="_sceKernelCreateMsgPipeWithLR")||
               (im.nid==0x0d76458eu&&im.name=="_sceKernelCreateSema")||
               (im.nid==0x38aa5e8eu&&im.name=="_sceKernelCreateEventFlag")||
               (im.nid==0xfce2f728u&&im.name=="_sceKernelWaitEventFlag")||
               (im.nid==0xdab1b1c8u&&im.name=="_sceKernelPollEventFlag")||
               (im.nid==0xec94dff7u&&im.name=="sceKernelSetEventFlag")||
               (im.nid==0x4cb87ca7u&&im.name=="sceKernelClearEventFlag")||
               (im.nid==0x5840162cu&&im.name=="sceKernelDeleteEventFlag")||
               (im.nid==0x7fa945adu&&im.name=="_sceKernelLockMutex")||
               (im.nid==0x1a372ec8u&&im.name=="sceKernelUnlockMutex")||
               (im.nid==0x0e1cb9f6u&&im.name=="sceKernelOpenMsgPipe")||
               (im.nid==0xe6b761d1u&&im.name=="sceKernelSignalSema")||
               (im.nid==0x866ef048u&&im.name=="sceKernelPollSema")||
               (im.nid==0xcb78710du&&im.name=="sceKernelDeleteMutex")||
               (im.nid==0xdb32948au&&im.name=="sceKernelDeleteSema")||
               (im.nid==0xe78bccf7u&&im.name=="sceKernelDeleteMsgPipe")||
               (im.nid==0xa2d81f9eu&&im.name=="sceKernelCloseSema")||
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
bool Machine::service_call(Cpu& c){
    if(kernel_objects->memory_process!=1&&!active_child_thread(*this,c))throw Fault("guest service during process image staging");
    auto bound=bindings.find(c.r[15]&~1u);if(bound!=bindings.end()){c.r[15]=bound->second;return true;}
    auto found=imports.find(c.r[15]&~1u);if(found==imports.end())return false;
    auto& im=found->second;auto& n=im.name;auto&r=c.r;ServiceCall call{im};
    if(kernel_objects->memory_process!=1){
        if(!private_child_service(im))fault(r[15],im.nid,("child process service not audited: "+n).c_str());
        if(n=="sceCtrlPeekBufferPositive2"&&kernel_objects->foreground[1]!=kernel_objects->memory_process)
            fault(r[15],im.nid,"controller delivery outside the foreground application is not audited");
        // The libnet bootstrap seed is a synchronous copy into the active
        // image. Other controls can register callbacks or affect the stack.
        if(n=="sceNetSyscallControl"&&r[1]!=0x14)fault(r[15],r[1],"child network control is not audited");
        // The active image owns the backing. D20 validates the private
        // or published main-memory option before allocating a block.
        if(n=="sceKernelAllocMemBlock"&&r[1]!=0x0e20d060u&&r[1]!=0x0c20d060u&&
           r[1]!=0x0c208060u&&(r[1]!=0x09408060u||r[3]))
            fault(r[15],im.nid,"unverified child memory partition or options");
        if(n=="_sceKernelLockMutex"||n=="sceKernelUnlockMutex"){
            // ShellSvc serializes private objects. A contended lock can
            // queue a guest address, which cannot outlive this mapping.
            const auto id=mutex_uid(*this,c,r[0]);
            auto mutex=mutexes.find(id);
            if(mutex==mutexes.end()||(mutex->second.attributes&0x80)||
               (mutex->second.owner&&mutex->second.owner!=current)||mutex_head(*this,id))
                fault(r[15],im.nid,"shared or contended preload mutex");
        }
        // Expiry runs outside the selected image. An untimed condition
        // releases and reacquires the lock entirely within its own process.
        if(n=="_sceKernelWaitLwCond"&&r[1])fault(r[15],im.nid,"child timed condition wait is not audited");
        if(n=="sceKernelExitThread"&&std::any_of(kernel_objects->thread_end_waits.begin(),kernel_objects->thread_end_waits.end(),
           [&](const auto& wait){return wait.second.target==current;}))
            fault(r[15],im.nid,"preload worker has an unaudited thread-end waiter");
    }
    // D39: IoFileMgr copies a user path (at most 0x400 bytes) and resolves it through FIOS (ksceIoOpenForPid ->
    // ksceFiosKernelOverlayResolveSync) before the VFS; the path services below read that copy. With no overlay or PFS
    // drive for the caller the bytes are unchanged; a null path keeps each service's own handling.
    auto& io_path=call.io_path;auto& io_terminated=call.io_terminated;
    if(n=="sceIoOpen"||n=="_sceIoOpen"||n=="_sceIoGetstat"||n=="_sceIoMkdir"||n=="_sceIoRemove"||n=="_sceIoRmdir"||n=="_sceIoSync"||n=="_sceIoRename"||
       n=="_sceIoDopen")
        for(unsigned k=0;k<(n=="_sceIoRename"?2u:1u);k++){
            if(!r[k])continue;
            for(unsigned i=0;i<0x400;i++){auto byte=read(r[k]+i,1);if(!byte){io_terminated[k]=true;break;}io_path[k]+=char(byte);}
            if(io_terminated[k])io_path[k]=resolve_user_path(*this,c,im.nid,io_path[k]);
        }
    // PAF loads fonts through the caller's resolved system drive. Only
    // immutable data and synchronous copies belong to this child path.
    if(kernel_objects->memory_process!=1&&im.library==0xf2ff276eu){
        if(n=="_sceIoOpen"||n=="_sceIoGetstat"){
            if(!io_terminated[0]||(!io_path[0].starts_with("vs0:")&&!io_path[0].starts_with("sa0:")))
                fault(r[15],r[0],"unverified child asset path");
        }else if(n!="sceIoSetThreadDefaultPriorityForSystem"&&!kernel_objects->asset_handles.contains(int(r[0])))
            fault(r[15],r[0],"unverified child file descriptor");
    }
    if(services_modules(c,call)||services_threadmgr_objects(c,call)||services_threadmgr_scheduling(c,call)||services_profile(c,call)||services_network(c,call)||services_appmgr_registry(c,call)||services_libkernel_io(c,call)||services_process_devices(c,call)){}
    else fault(r[15],im.nid,("unimplemented import: "+n).c_str());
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
    while(budget&&running){
    if(threads.contains(current)&&threads.at(current).state!=Thread::ready)return;
    if(kernel_objects->memory_process!=1&&
       (c.r[15]==0xfffffffdu||
        (c.r[15]==host_thread_address&&current!=gxm.display_thread)))
        fault(c.r[15],c.r[0],"preload thread return or callback is not audited");
    if(c.r[15]==0xfffffffdu&&threads.contains(current)){
        complete_thread(*this,current,int(c.r[0]));return;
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
    uint32_t pc=c.r[15]&~1u;auto module=std::find_if(modules.begin(),modules.end(),[&](auto& m){return m.execute&&pc>=m.code_base&&uint64_t(pc)<uint64_t(m.code_base)+m.code_size;});
    if(module==modules.end())fault(c.r[15],0,"AOT_MISS: no prepared module owns entry/mode");
    if(module->state==ModuleState::mapped||module->state==ModuleState::loaded||module->state==ModuleState::failed)fault(c.r[15],uint32_t(module->uid),"prepared module entry used before an original start request");
    if(kernel_objects->native_batch)fault(c.r[15],0,"nested host native dispatch is not implemented");
    auto before=c.instructions;kernel_objects->native_batch=KernelObjects::NativeBatch{size_t(module-modules.begin()),&c,before};
    try{module->execute(*this,c,budget);}catch(...){module->instructions+=c.instructions-before;kernel_objects->native_batch.reset();throw;}
    kernel_objects->native_batch.reset();auto used=c.instructions-before;module->instructions+=used;
    if(used>budget)throw Fault("native module exceeded instruction budget");budget-=unsigned(used?used:1);
}}
// Allocate in the selected image. The owner and runnable state are published
// only after the complete stack and thread-local record exist.
static Thread thread_context(Machine& m,int id,uint32_t entry,uint32_t stack_size,int priority,bool guard=false){
    if(m.threads.contains(id)||stack_size<4096||stack_size>16*1024*1024)throw Fault("invalid initial thread identity/stack");
    Thread t{};t.id=id;t.priority=priority;t.stack_size=stack_size;
    // D42: a new thread queues behind every thread that has already run.
    t.last_run=++m.dispatches;
    if(guard){
        // 0x81006b28..6b60 reserves the stack plus one protected page.
        // Reserve a contiguous VA range before mapping its writable part.
        t.stack_base=allocate_main(m,stack_size+4096,0,true)+4096;
        m.memory.back().size=4096;m.memory.back().data.resize(4096);
        m.map(t.stack_base,stack_size,6);
    }else t.stack_base=m.allocate(stack_size);
    t.cpu.r[13]=(t.stack_base+stack_size-16)&~7u;t.cpu.r[14]=m.libkernel_addresses[0]?m.libkernel_addresses[0]:0xfffffffdu;t.cpu.r[15]=entry;
    t.cpu.tls=m.allocate(4096);t.cpu.tpidruro=t.cpu.tls+0x800;
    m.write(t.cpu.tls+4,uint32_t(id),4);m.write(t.cpu.tls+8,t.stack_base,4);m.write(t.cpu.tls+12,stack_size,4);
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
static int create_user_thread(Machine& m,uint32_t entry,uint32_t stack_size,int priority,bool dialog){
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
    auto t=thread_context(m,id,entry,stack_size,priority,true);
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
// A demand module is loaded here: it receives its UID and its exports become reachable while
// module_start runs (ModuleMgr links a library at load, before the start). Returns whether the
// caller waits for a module_start.
static bool begin_module_start(Machine& machine,Cpu& caller,size_t index,KernelObjects::ModuleStart request){
    auto& module=machine.modules.at(index);
    if(!machine.threads.contains(machine.current)||machine.kernel_objects->module_starts.size()>=16)machine.fault(caller.r[15],module.uid,"module start caller/nesting outside supported contract");
    if(!module.uid)module.uid=machine.next_id++;
    // SceSysmodule 3.74 0x81000044: records without flag bit 5 load in ModuleMgr class 0x8000.
    if(request.system)module.load_flags=0x8000;
    if(request.return_uid)request.caller_result=uint32_t(module.uid);
    if(!module.entry){module.state=ModuleState::started;module.references=1;return false;}
    const auto size=uint32_t(request.arguments.size());
    auto& k=*machine.kernel_objects;
    const int priority=initial_priority(machine,0x10000100);
    int id;
    if(k.memory_process==1)id=machine.create_thread(module.entry,1024*1024,priority);
    else{
        // ModuleMgr 3.74 0x810018f8..1926, system program with default
        // start options. Keep the stack, TLS and copied args in this image.
        const auto& process=k.processes.at(k.memory_process);
        const auto pc=module.entry&~1u;
        const bool loaded=module.state==ModuleState::loaded&&k.module_loader_process.contains(index)&&
                          k.module_loader_process.at(index)==k.memory_process;
        if((!request.system&&!loaded)||!process.auth_id||((*process.auth_id>>32)&0xfff00000u)!=0x28000000u||
           k.thread_process.at(request.caller)!=k.memory_process||!module.execute||
           pc<module.code_base||pc-module.code_base>=module.code_size||size>0x4000-16)
            machine.fault(caller.r[15],uint32_t(module.uid),"unsupported child system module start context");
        id=machine.next_id++;
        auto worker=thread_context(machine,id,module.entry,0x4000,priority);
        k.thread_process.emplace(id,k.memory_process);machine.threads.emplace(id,std::move(worker));
    }
    auto& cpu=machine.threads.at(id).cpu;
    if(size){cpu.r[13]=(cpu.r[13]-size)&~7u;std::memcpy(machine.ptr(cpu.r[13],size,true),request.arguments.data(),size);}
    cpu.r[0]=size;cpu.r[1]=size?cpu.r[13]:0;
    request.module=index;machine.threads.at(request.caller).state=Thread::waiting;
    machine.kernel_objects->module_starts.emplace(id,std::move(request));
    module.state=ModuleState::starting;
    return true;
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
        if(thread.exit_status){module.state=ModuleState::failed;machine.fault(thread.cpu.r[15],uint32_t(thread.exit_status),"original module start returned a nonresident/failure status; unload semantics not implemented");}
        module.state=ModuleState::started;module.references=1;
        auto request=std::move(start->second);start=starts.erase(start);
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
void expire_timers(Machine& machine){
    auto& kernel=*machine.kernel_objects;
    // ScePower 0x81000712..716 registers slots 1, 2 and 0. The worker
    // (0x81005ba6) consumes pending activity before testing elapsed time.
    // Only explicit AVConfig intervals have an audited expiry boundary.
    if(kernel.power_ticks||kernel.auto_suspend_interval){
        for(size_t i=0;i<kernel.idle_epoch.size();++i){
            auto& pending=kernel.pending_idle_activity[i];
            auto& epoch=kernel.idle_epoch[i];
            if(pending){epoch=*pending;pending.reset();continue;}
            if(kernel.auto_suspend_interval&&*kernel.auto_suspend_interval&&machine.microseconds>=epoch&&
               machine.microseconds-epoch>=*kernel.auto_suspend_interval)
                machine.fault(0,uint32_t(i),"ScePower idle timeout callback is not implemented");
        }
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
                timer_output(machine,wait.pattern_out,wait.data_out);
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
    }
    return startup;
}
// First Path4 on a retail system SELF. AppMgr reads the directory supplied
// by the original path (0x8101be50), then mounts it before resolving
// app0:/sce_sys/param.sfo (0x8101f5fa). Only this read-only branch is traced.
static void mount_path_application(Machine& m,const KernelObjects::PathLaunch& launch){
    auto& k=*m.kernel_objects;
    auto& process=k.processes.at(launch.staged_pid);
    if(!process.application_info||!process.auth_id||!process.capability||!process.attribute||
       (uint32_t(*process.auth_id>>32)&0xfff00000u)!=0x28000000u||!((*process.capability)[0]&0x40)||
       ((*process.attribute)[0x10]&0x40)||m.development_mode||!launch.path.starts_with("vs0:"))
        m.fault(launch.pc,launch.nid,"Path4 requires an audited retail system application and PARAM.SFO");
    const auto& info=*process.application_info;
    const auto last=launch.path.rfind('/');
    if(last==std::string::npos||last<=4||info.category!="gda"||info.attribute!=0x1000||info.title!=launch.name)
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
static void adopt_path_process(Machine& m,const KernelObjects::PathLaunch& launch){
    auto& k=*m.kernel_objects;
    auto& app=*k.applications.at(launch.slot);
    auto& caller=m.threads.at(launch.caller).cpu;
    const int pid=launch.staged_pid;
    auto& process=k.processes.at(pid);
    if(!(pid&1)||!process.appmgr_title_id||!process.auth_id||app.pid!=int(app.id&~0x1000u)||app.type!=0x301||
       k.running_applications.at(launch.slot)||!k.running_applications[0]||k.running_applications[0]->name==app.name)
        m.fault(launch.pc,launch.nid,"Path4 first application adoption requires a unique registered shell");
    // 0x8101f8a0..0x8101f930 selects ID 0x3ee for ur0. The name
    // is savedata%1u: at index zero, redirect mode 0x15 at 0x8101ad5e.
    for(const auto* root:{"sys/external/","data/external/"}){
        const auto file=k.vs0.lower_bound(root);
        if(file==k.vs0.end()||!file->first.starts_with(root))m.fault(launch.pc,launch.nid,"Path4 external asset tree missing");
    }
    const auto savedata=prepare_system_savedata(m,caller,launch.nid,*process.appmgr_title_id);
    if(auto error=mount_redirect(m,caller,launch.nid,pid,0x3ee,savedata,"savedata0:",*process.auth_id,0x15))
        m.fault(launch.pc,error,"Path4 savedata mount failed");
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
    auto free=std::find(k.applications.begin(),k.applications.end(),std::nullopt);
    if(free==k.applications.end()||has_other_applications(k))
        m.fault(launch.pc,launch.nid,"AppMgr Path4 concurrent launch is not implemented");
    const auto slot=size_t(free-k.applications.begin());
    const uint32_t id=(k.application_generation<<16)|uint32_t((slot+1)*2);
    KernelObjects::Application pending{id,0x301,int(id),launch.name,{}};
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
        m.process_budget=ProcessBudget::full_game;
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
        k.processes.at(pid).main_thread=tid;
        k.thread_process.emplace(tid,pid);
        m.threads.emplace(tid,thread);
        launch.startup=startup;
    }catch(...){
        k.thread_process.erase(tid);k.processes.erase(pid);throw;
    }
    launch.staged_pid=pid;
    launch.slot=slot;
    m.next_id=pid+2;
    // 0x8100c196 promotes the reservation before insertion in the
    // running list. +0x578 still holds the original even ID until adoption.
    pending.id|=0x1000u;
    *free=std::move(pending);
    k.application_generation=(k.application_generation+1)&0x7fff;
    mount_path_application(m,launch);
    adopt_path_process(m,launch);
    auto& app=*k.applications[slot];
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
    launch.replied=true;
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
    k.display_owner.fill({pid,*k.shell_pid});
    k.foreground={*k.shell_pid,pid,pid,pid,0,-1,0};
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
    main.state=Thread::ready;
    // AppMgr 0x8100131a sets +0xaa0 to two, then 0x81001346 changes
    // the lifecycle bits while retaining the active foreground nibble.
    app.main_started=true;
    app.type=(app.type&~0xff0u)|0x10;
}
// D42: three virtual user cores share one host thread. Each core holds the
// highest-priority ready thread its affinity allows, taken in priority order
// with the least recently run first among equals; ready threads beyond the
// cores wait. The cores then take turns, one dispatch budget at a time, in
// least-recently-run order. The greedy core assignment is inferred, not
// hardware-verified; ThreadMgr keeps a run queue per core.
static int select_thread(Machine& machine){
    std::array<int,3> running{};uint32_t used=0;
    for(auto& slot:running){
        int best=0;
        for(auto&[id,thread]:machine.threads){
            if(thread.state!=Thread::ready||!(thread.cores&~used)||std::find(running.begin(),running.end(),id)!=running.end())continue;
            if(!best)best=id;
            else if(const auto& other=machine.threads.at(best);thread.priority<other.priority||
                    (thread.priority==other.priority&&thread.last_run<other.last_run))best=id;
        }
        if(!best)break;
        const uint32_t free=machine.threads.at(best).cores&~used;
        used|=free&-free;slot=best;
    }
    int selected=0;
    for(int id:running)if(id&&(!selected||machine.threads.at(id).last_run<machine.threads.at(selected).last_run))selected=id;
    if(selected)machine.threads.at(selected).last_run=++machine.dispatches;
    return selected;
}
static void run_ready(Machine& machine,unsigned budget){
    machine.poll();
    check_shell_watchdog(machine,machine.microseconds);
    expire_timers(machine);
    expire_semaphore_waits(machine);
    expire_mutex_waits(machine);
    expire_cond_waits(machine);
    expire_pipe_waits(machine);
    expire_event_flag_waits(machine);
    finish_module_starts(machine);
    for(auto&[id,thread]:machine.threads){
        if(thread.state==Thread::exited)machine.kernel_objects->io_thread_priorities.erase(id);
        if(thread.state==Thread::waiting&&thread.wake&&machine.microseconds>=thread.wake){thread.wake=0;thread.state=Thread::ready;}
    }
    const int selected=select_thread(machine);
    if(!selected){
        const auto start=std::chrono::steady_clock::now();std::this_thread::sleep_for(std::chrono::milliseconds(1));
        machine.idle_host_microseconds+=uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-start).count());
        return;
    }
    if(selected!=machine.current){auto previous=machine.threads.find(machine.current);if(previous!=machine.threads.end())previous->second.cpu.exclusive=false;}
    auto& k=*machine.kernel_objects;
    const int owner=k.thread_process.at(selected);
    machine.current=selected;
    if(owner!=1){
        if(!scheduled_child_thread(machine,owner,selected))
            throw Fault("ready thread requires its own process mapping");
        ProcessMemoryScope child(machine,owner,ProcessMemoryScope::Access::preload);
        auto& thread=machine.threads.at(selected);
        machine.native(machine,thread.cpu,budget);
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
    machine.native(machine,machine.threads.at(selected).cpu,budget);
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
    // The process image and its preloaded modules are loaded before the main thread starts;
    // demand modules receive their UID when an original request loads them.
    for(size_t index=0;index<modules.size();index++)if(!modules[index].uid&&!(modules[index].dependency&&demand_module(*this,index)))modules[index].uid=next_id++;
    kernel_objects->processes.at(1).main_thread=create_thread(entry,startup.stack,initial_priority(*this,startup.priority),1);
    auto until=std::chrono::steady_clock::now()+std::chrono::seconds(seconds);uint64_t last=0;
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
    auto& cpu=threads.at(1).cpu;
    cpu.r[0]=0;cpu.r[1]=0;cpu.r[14]=0xfffffffdu;cpu.r[15]=entry;
    while(running&&std::chrono::steady_clock::now()<until){run_ready(*this,20000);if(std::all_of(threads.begin(),threads.end(),[](auto& pair){return pair.second.state==Thread::exited||pair.second.state==Thread::dormant;}))running=false;if(microseconds-last>=16667){present();last=microseconds;}}
    auto summary=[&](std::ostream& out){uint64_t instructions=0;for(auto&[id,thread]:threads)instructions+=thread.cpu.instructions;
        if(process_exited)out<<"guest_process_exit status="<<process_exit_status;else out<<"bounded_session_end";
        out<<" instructions="<<instructions<<" frames="<<frames<<" pcm_frames="<<pcm_frames<<" nonzero_pcm="<<nonzero_pcm<<" input_reads="<<input_reads<<" input_nonzero_reads="<<input_nonzero_reads<<" seen_buttons=0x"<<std::hex<<seen_buttons<<std::dec<<" input_source="<<(input_replay.empty()?"keyboard":"replay")<<"\n";};
    std::ofstream receipt("session.txt");summary(receipt);summary(std::cout);
    receipt<<"process_budget="<<budget_name(process_budget)<<"\n";
    record_startup(receipt,*this);
    receipt<<"message_pipes="<<kernel_objects->message_pipes.size()<<" message_pipe_bytes="<<kernel_objects->pipe_bytes<<"\n";
    receipt<<"power_locks="<<kernel_objects->power_locks<<" power_lock_processes="<<std::count_if(kernel_objects->processes.begin(),kernel_objects->processes.end(),[](const auto& process){return process.second.power_suspend_locks!=0;})<<"\n";
    for(size_t index=0;index<modules.size();index++){auto& module=modules[index];auto path=kernel_objects->module_paths.find(index);
        receipt<<"module_sha256="<<module.identity<<" path="<<(path==kernel_objects->module_paths.end()?"-":path->second.path)<<" initialized="<<module.initialized()<<" state="<<module_state(module.state)<<" references="<<module.references<<" instructions="<<module.instructions<<" uid="<<module.uid<<" load_flags="<<module.load_flags<<"\n";}
    receipt<<"exclusive_loads="<<exclusive_loads<<" exclusive_successes="<<exclusive_successes<<" exclusive_failures="<<exclusive_failures<<" barriers="<<barriers<<"\n";
    receipt<<"gxm_fills="<<gxm.fills<<" gxm_copies="<<gxm.copies<<" gxm_pixels="<<gxm.pixels<<" gxm_finishes="<<gxm.finishes<<"\n";
    receipt<<"gxm_scenes="<<gxm.scenes<<" gxm_draws="<<gxm.draws<<" gxm_vertices="<<gxm.vertices<<" gxm_fragments="<<gxm.fragments<<" gxm_displayed="<<gxm.displayed<<"\n";
    receipt<<"module_list_queries="<<module_list_queries<<" module_list_type="<<module_list_type<<" module_list_matches="<<module_list_matches<<" module_list_returned="<<module_list_returned<<"\n";
    write_frame(*this);
}
int run_app(int argc,char** argv,void(*load)(Machine&),void(*code)(Machine&,Cpu&,unsigned),uint32_t entry){try{for(auto name:{"session.txt","aot-stop.txt","frame.ppm"})std::remove(name);std::ofstream stages("runtime-stages.txt");
    if(argc>20)throw Fault("unexpected runtime arguments");
    auto startup=StartupContext::unspecified;
    if(argc>4){std::string context=argv[4];if(context=="direct-entry")startup=StartupContext::direct_entry;else if(context!="unspecified")throw Fault("unsupported console startup context");}
    Machine m(startup);stages<<"runtime created\n"<<std::flush;
    if(argc>5&&argv[5][0])load_registry_store(m,argv[5],argc>7?argv[7]:"");
    if(argc>8&&argv[8][0])load_idstorage(m,argv[8]);
    if(argc>9&&argv[9][0])load_declarations(m.kernel_objects->emmc_absent,argv[9],"psvn-emmc","absent");
    if(argc>10&&argv[10][0])load_declarations(m.kernel_objects->media_empty,argv[10],"psvn-media","empty");
    if(argc>11&&argv[11][0])load_assets(m.kernel_objects->sa0,argv[11],false);
    if(argc>12&&argv[12][0])load_assets(m.kernel_objects->vs0,argv[12],true);
    if(argc>13&&argv[13][0]){
        auto ur0=WritableMount::open(argv[13],fold_ascii);
        if(ur0.volume.fat16())throw Fault("ur0 metadata does not describe an exFAT volume (D35)");
        m.kernel_objects->ur0=std::move(ur0);
    }
    if(argc>15&&argv[15][0])load_declarations(m.kernel_objects->tm0_absent,argv[15],"psvn-tm0","absent",64);
    if(argc>16&&argv[16][0])load_system_version(m,argv[16]);
    if(argc>17&&argv[17][0])load_sa0_version(m,argv[17],argv[11]);
    if(argc>18&&argv[18][0])load_open_psid(m,argv[18]);
    if(argc>19&&argv[19][0]){
        const auto& absent=m.kernel_objects->emmc_absent;
        if(absent&&absent->contains("pidata"))throw Fault("pd0 conflicts with absent pidata (D14)");
        const std::filesystem::path root=argv[19];
        if(root.filename()!="pd0")throw Fault("invalid pre-install partition root");
#ifdef _WIN32
        if((GetFileAttributesW(root.c_str())|GetFileAttributesW((root/"data").c_str()))&FILE_ATTRIBUTE_REPARSE_POINT)
            throw Fault("invalid pd0 data installation");
#endif
        load_assets(m.kernel_objects->pd0_data,root/"data",true);
#ifdef _WIN32
        // D43: the rest of the installation is listed by name only, so absence answers are not invented.
        namespace fs=std::filesystem;
        for(auto item=fs::recursive_directory_iterator(root);item!=fs::recursive_directory_iterator();++item){
            if(item->path()==root/"data"){item.disable_recursion_pending();continue;}
            if(GetFileAttributesW(item->path().c_str())&FILE_ATTRIBUTE_REPARSE_POINT)throw Fault("invalid pd0 installation entry");
            if(m.kernel_objects->pd0_entries.size()>=4096)throw Fault("oversized pd0 installation");
            m.kernel_objects->pd0_entries.insert(asset_key(item->path().lexically_relative(root).generic_string())+(item->is_directory()?"/":""));
        }
#endif
    }
    if(argc>14&&argv[14][0]){
        auto vd0=WritableMount::open(argv[14],fold_ascii);
        if(!vd0.volume.fat16())throw Fault("vd0 metadata does not describe a FAT16 volume (D37)");
        m.kernel_objects->vd0=std::move(vd0);
    }
    if(argc>6&&argv[6][0]){std::string tick=argv[6];
        if(tick.size()>20||!std::all_of(tick.begin(),tick.end(),[](char c){return c>='0'&&c<='9';}))throw Fault("invalid console RTC base tick");
        m.kernel_objects->rtc_base_tick=std::stoull(tick);}
    if(argc>3){std::string budget=argv[3];if(budget=="full-game")m.process_budget=ProcessBudget::full_game;else if(budget=="other")m.process_budget=ProcessBudget::other;else if(budget!="unspecified")throw Fault("unknown process budget descriptor class");}
    load(m);stages<<"module loaded\n"<<std::flush;m.native=code;unsigned seconds=argc>1?unsigned(std::stoul(argv[1])):10;if(seconds>300)throw Fault("session limit is 300 seconds");
    if(argc>2&&argv[2][0]){std::ifstream input(argv[2]);if(!input)throw Fault("input replay missing");uint64_t milliseconds;std::string mask;while(input>>milliseconds>>mask){if(milliseconds>300000||m.input_replay.size()>=1000||(!m.input_replay.empty()&&milliseconds*1000<m.input_replay.back().first))throw Fault("input replay outside limits/order");m.input_replay.emplace_back(milliseconds*1000,uint32_t(std::stoul(mask,nullptr,0)));}if(!input.eof())throw Fault("invalid input replay");}
    stages<<"run entered: "<<seconds<<" seconds\n"<<std::flush;m.run(entry,seconds);stages<<"run returned\n"<<std::flush;return m.process_exited?m.process_exit_status:0;}catch(const std::exception&e){std::cerr<<"PSVN_BLOCKED: "<<e.what()<<"\n";return 3;}}
}
