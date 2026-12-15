#include "storage.hpp"
#include <psvn/runtime.hpp>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <set>
#include <sstream>
#include <thread>

namespace psvn {

uint32_t parse_vfs_path(const std::string& input,VfsPath& out){
    // 0x81004718 skips leading spaces before any check.
    const auto first=input.find_first_not_of(' ');
    const std::string path=first==std::string::npos?std::string():input.substr(first);
    // 0x810116d0: UTF-8 validation within 0x400 bytes. Lead bytes 0x80..0xc1 and sequences with
    // more than six leading ones are invalid, as is any non-continuation byte inside a sequence.
    // Characters are counted from the first ':' (or the start when there is none).
    std::size_t bytes=0,after=0;bool colon=false;
    for(;;){
        if(bytes>=0x400)return 0x8001005bu;
        const auto lead=uint8_t(bytes<path.size()?path[bytes]:0);
        if(lead<0x80){
            if(!lead)break;
            ++bytes;
            if(lead==':'&&!colon){colon=true;after=0;}else ++after;
            continue;
        }
        if(lead<=0xc1)return 0x80010016u;
        unsigned ones=0;while(ones<8&&(lead&(0x80u>>ones)))++ones;
        if(ones>6)return 0x80010016u;
        for(unsigned i=1;i<ones;i++){
            const auto next=uint8_t(bytes+i<path.size()?path[bytes+i]:0);
            if((next&0xc0)!=0x80)return 0x80010016u;
        }
        bytes+=ones;++after;
    }
    if(after>0x104)return 0x8001005bu;
    if(!path.empty()&&path[0]=='/')throw Fault("device-less absolute VFS path is not audited");
    const auto separator=path.find(':');
    if(separator==std::string::npos)return 0x80010016u;
    if(separator>0x1e)return 0x8001005bu;
    out.device=path.substr(0,separator);
    // 0x8100464c: one leading '/' is dropped, empty components and "." are skipped, ".." removes
    // the previous component but never climbs above the mount root, and three or more dots form
    // an ordinary name. A seventeenth slot, or a sixteenth component followed by '/', is EINVAL.
    std::vector<std::string> slots;
    const std::string rest=path.substr(separator+1,bytes-separator-1);
    std::size_t at=!rest.empty()&&rest[0]=='/'?1:0;
    for(;;){
        if(at>=rest.size())break;
        if(rest[at]=='/'){++at;continue;}
        std::size_t length=0,dots=0;bool all_dots=false;
        const auto start=at;
        while(at<rest.size()&&rest[at]!='/'){
            if(rest[at]=='.'){all_dots=length==dots;++dots;}else all_dots=false;
            ++length;++at;
        }
        const bool slash=at<rest.size();
        if(!all_dots||dots>2)slots.push_back(rest.substr(start,length));
        else if(dots==2&&!slots.empty())slots.pop_back();
        if(!slash)break;
        ++at;
        if(slots.size()>15)return 0x80010016u;
    }
    out.components=std::move(slots);
    return 0;
}

std::string storage_key(const std::vector<std::string>& components){
    std::string key;
    for(const auto& component:components){
        if(!key.empty())key+='/';
        for(char c:component)key+=c>='a'&&c<='z'?char(c-32):c;
    }
    return key;
}

static std::vector<std::string> split(const std::string& path){
    std::vector<std::string> parts;std::stringstream stream(path);std::string part;
    while(std::getline(stream,part,'/'))parts.push_back(part);
    return parts;
}

WritableMount WritableMount::open(const std::filesystem::path& root){
    namespace fs=std::filesystem;
    WritableMount mount;
    mount.root=root;mount.manifest=root.parent_path()/(root.filename().string()+".entries");
    std::error_code error;
    const auto status=fs::symlink_status(root,error);
    if(error||!fs::is_directory(status))throw Fault("writable partition root is missing or not a directory; it is never recreated here");
    std::ifstream input(mount.manifest,std::ios::binary);
    std::string magic;unsigned version=0;
    if(!input||!(input>>magic>>version)||magic!="psvn-exfat-entries"||version!=1)
        throw Fault("writable partition metadata is missing or unsupported; the partition is left untouched");
    std::string line;std::getline(input,line);
    while(std::getline(input,line)){
        if(line.empty())continue;
        std::istringstream fields(line);Entry entry;char type=0;std::string attribute;
        if(!(fields>>type>>attribute>>entry.created>>entry.modified)||(type!='d'&&type!='f'))
            throw Fault("writable partition metadata record is invalid");
        fields.get();std::getline(fields,entry.path);
        entry.directory=type=='d';entry.attribute=uint32_t(std::stoul(attribute,nullptr,16));
        for(char c:entry.path)if(uint8_t(c)>=0x80||c=='\\')throw Fault("writable partition name outside the audited ASCII set");
        const auto parts=split(entry.path);
        if(entry.path.empty()||std::any_of(parts.begin(),parts.end(),[](const std::string& p){return p.empty()||p=="."||p=="..";}))
            throw Fault("writable partition metadata path is invalid");
        if(!mount.entries.emplace(storage_key(parts),entry).second)throw Fault("writable partition metadata names one entry twice");
    }
    if(input.bad())throw Fault("writable partition metadata read failed");
    // Every host entry must be listed with the same case and type, and vice versa.
    std::set<std::string> seen;
    for(fs::recursive_directory_iterator it(root,fs::directory_options::none,error),end;!error&&it!=end;it.increment(error)){
        const auto entry_status=it->symlink_status();
        if(fs::is_symlink(entry_status)||(!fs::is_directory(entry_status)&&!fs::is_regular_file(entry_status)))
            throw Fault("writable partition holds a link or special file");
        const auto relative=fs::relative(it->path(),root).generic_string();
        auto found=mount.entries.find(storage_key(split(relative)));
        if(found==mount.entries.end()||found->second.path!=relative||found->second.directory!=fs::is_directory(entry_status))
            throw Fault(("writable partition tree and metadata disagree at "+relative).c_str());
        seen.insert(found->first);
    }
    if(error)throw Fault("writable partition tree cannot be read; it is left untouched");
    if(seen.size()!=mount.entries.size())throw Fault("writable partition metadata lists entries missing from the tree");
    for(const auto& [key,entry]:mount.entries){
        const auto parent=key.rfind('/');
        if(parent!=std::string::npos){
            auto owner=mount.entries.find(key.substr(0,parent));
            if(owner==mount.entries.end()||!owner->second.directory)throw Fault("writable partition metadata parent is not a directory");
        }
    }
    return mount;
}

const WritableMount::Entry* WritableMount::find(const std::vector<std::string>& components) const{
    auto found=entries.find(storage_key(components));
    return found==entries.end()?nullptr:&found->second;
}

void WritableMount::make_directory(const std::vector<std::string>& components,uint32_t attribute,uint64_t tick){
    namespace fs=std::filesystem;
    if(components.empty()||find(components))throw Fault("writable partition directory creation precondition failed");
    std::vector<std::string> parent(components.begin(),components.end()-1);
    std::string path;
    if(!parent.empty()){
        const auto* owner=find(parent);
        if(!owner||!owner->directory)throw Fault("writable partition directory creation precondition failed");
        path=owner->path+'/';
    }
    path+=components.back();
    std::error_code error;
    if(!fs::create_directory(root/fs::path(path),error)||error)throw Fault(("writable partition host directory creation failed: "+path).c_str());
    entries.emplace(storage_key(components),Entry{path,true,attribute,tick,tick});
    persist();
}

void WritableMount::persist() const{
    auto temporary=manifest;temporary+=".tmp";
    {
        std::ofstream output(temporary,std::ios::binary|std::ios::trunc);
        output<<"psvn-exfat-entries 1\n";
        for(const auto& [key,entry]:entries){
            char attribute[16];std::snprintf(attribute,sizeof attribute,"%x",entry.attribute);
            output<<(entry.directory?'d':'f')<<' '<<attribute<<' '<<entry.created<<' '<<entry.modified<<' '<<entry.path<<'\n';
        }
        if(!output.flush())throw Fault("writable partition metadata write failed");
    }
    std::error_code error;
    // Windows scanners briefly hold freshly written files: retry the whole-file swap, never skip it.
    for(int attempt=0;attempt<=50;attempt++){
        std::filesystem::rename(temporary,manifest,error);
        if(!error)break;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    if(error)throw Fault(("writable partition metadata replace failed: "+error.message()).c_str());
}

}
