#include "storage.hpp"
#include <psvn/runtime.hpp>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cerrno>
#include <cstring>
#include <iterator>
#include <ratio>
#include <type_traits>
#include <utility>
#include <fstream>
#include <set>
#include <sstream>
#include <thread>
#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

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

std::string fold_ascii(const std::string& name){
    std::string key=name;
    for(auto& c:key)if(c>='a'&&c<='z')c=char(c-32);
    return key;
}

namespace fs=std::filesystem;

static std::FILE* open_host(const fs::path& path,const char* mode){
#ifdef _WIN32
    std::wstring wide(mode,mode+std::strlen(mode));
    // Windows scanners briefly hold a file that was just written or renamed (a sharing violation is
    // EACCES): retry the open like the swap below, and fail on anything else at once.
    for(int attempt=0;;attempt++){
        if(auto file=_wfopen(path.c_str(),wide.c_str()))return file;
        if(errno!=EACCES||attempt==50)return nullptr;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
#else
    return std::fopen(path.c_str(),mode);
#endif
}

struct HostFile {
    std::FILE* file=nullptr;
    HostFile(const fs::path& path,const char* mode):file(open_host(path,mode)){
        if(!file)throw Fault(("writable partition host file cannot be opened: "+path.filename().string()).c_str());
    }
    ~HostFile(){if(file)std::fclose(file);}
    void seek(uint64_t offset){
#ifdef _WIN32
        if(_fseeki64(file,int64_t(offset),SEEK_SET))throw Fault("writable partition host seek failed");
#else
        if(fseeko(file,off_t(offset),SEEK_SET))throw Fault("writable partition host seek failed");
#endif
    }
    void put(const void* data,std::size_t size){if(size&&std::fwrite(data,1,size,file)!=size)throw Fault("writable partition host write failed");}
    // Data reaches the device before the transaction moves on.
    void durable(){
        if(std::fflush(file))throw Fault("writable partition host flush failed");
#ifdef _WIN32
        if(_commit(_fileno(file)))throw Fault("writable partition host commit failed");
#else
        if(fsync(fileno(file)))throw Fault("writable partition host commit failed");
#endif
    }
    void close(){if(std::fclose(std::exchange(file,nullptr)))throw Fault("writable partition host close failed");}
};

// Windows counts file times in 100 ns units since 1601. The metadata uses that count on every host, because the
// clocks of the C++ libraries start at different years: a console moves between hosts and the scripts write it too.
#ifdef _MSC_VER
static_assert(std::is_same_v<fs::file_time_type::period,std::ratio<1,10000000>>);
int64_t host_time(const fs::path& path){return fs::last_write_time(path).time_since_epoch().count();}
void host_time(const fs::path& path,int64_t time,std::error_code& error){
    fs::last_write_time(path,fs::file_time_type(fs::file_time_type::duration(time)),error);
}
#else
using HostTicks=std::chrono::duration<int64_t,std::ratio<1,10000000>>;
constexpr int64_t unix_epoch=116444736000000000;
int64_t host_time(const fs::path& path){
    return std::chrono::floor<HostTicks>(std::chrono::file_clock::to_sys(fs::last_write_time(path)).time_since_epoch()).count()+unix_epoch;
}
void host_time(const fs::path& path,int64_t time,std::error_code& error){
    const std::chrono::sys_time<std::chrono::nanoseconds> known{HostTicks(time-unix_epoch)};
    fs::last_write_time(path,std::chrono::time_point_cast<fs::file_time_type::duration>(std::chrono::file_clock::from_sys(known)),error);
}
#endif

// Windows scanners briefly hold freshly written files: retry a rename, never skip it.
static void rename_host(const fs::path& from,const fs::path& to,const char* what){
    std::error_code error;
    for(int attempt=0;attempt<=50;attempt++){
        fs::rename(from,to,error);
        if(!error)return;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    throw Fault((std::string(what)+": "+error.message()).c_str());
}

// Writes a whole file beside its final name, makes it durable, then swaps it in.
static void replace_durable(const fs::path& target,const std::string& bytes){
    auto temporary=target;temporary+=".tmp";
    {HostFile output(temporary,"wb");output.put(bytes.data(),bytes.size());output.durable();output.close();}
    rename_host(temporary,target,"writable partition metadata replace failed");
}

// Removed objects wait beside the partition, never inside it: whatever a host scanner leaves while a
// parked file is deleted stays out of the directory verify() checks.
static fs::path parked(const fs::path& object){
    const auto root=object.parent_path();
    return root.parent_path()/(root.filename().string()+".removed")/object.filename();
}

static std::string read_all(const fs::path& path){
    std::ifstream input(path,std::ios::binary);
    if(!input)throw Fault(("writable partition metadata cannot be read: "+path.filename().string()).c_str());
    return std::string(std::istreambuf_iterator<char>(input),{});
}

static std::vector<std::string> split(const std::string& path){
    std::vector<std::string> parts;std::size_t at=0;
    for(;;){auto next=path.find('/',at);parts.push_back(path.substr(at,next-at));if(next==std::string::npos)break;at=next+1;}
    return parts;
}

static bool valid_name(const std::string& name){
    return !name.empty()&&name!="."&&name!=".."&&std::none_of(name.begin(),name.end(),[](char c){return uint8_t(c)<0x20||c=='/';});
}

std::string WritableMount::key(const std::vector<std::string>& components) const{
    std::string joined;
    for(const auto& component:components){if(!joined.empty())joined+='/';joined+=fold(component);}
    return joined;
}

const WritableMount::Entry* WritableMount::find(const std::vector<std::string>& components) const{
    auto found=entries.find(key(components));
    return found==entries.end()?nullptr:&found->second;
}

fs::path WritableMount::object_path(uint64_t object) const{
    char name[17];std::snprintf(name,sizeof name,"%016llx",static_cast<unsigned long long>(object));
    return root/name;
}

std::string WritableMount::serialize() const{
    std::ostringstream output;
    const auto& v=volume;
    output<<"psvn-exfat-entries 3\nvolume "<<v.format<<' '<<v.origin<<' '<<v.partition_offset<<' '<<v.partition_sectors<<' '<<v.bytes_per_sector<<' '<<v.sectors_per_cluster<<' '<<v.cluster_count;
    if(v.fat16())output<<' '<<v.reserved_sectors<<' '<<v.fat_sectors<<' '<<v.root_entries;
    else output<<' '<<v.system_clusters<<' '<<v.root_reserved;
    output<<"\nroot "<<root_clusters<<' '<<root_end<<"\nnext "<<next_object<<'\n';
    // FAT16 records carry the 8.3 alias before the path; it never holds a space.
    const auto alias=[&](const Entry& entry){return v.fat16()?entry.short_name+' ':std::string();};
    for(const auto& [k,entry]:entries){
        char attribute[16];std::snprintf(attribute,sizeof attribute,"%x",entry.attribute);
        if(entry.directory)output<<"d "<<attribute<<' '<<entry.created<<' '<<entry.modified<<' '<<entry.slot<<' '<<entry.clusters<<' '<<entry.end<<' '<<alias(entry)<<entry.path<<'\n';
        else output<<"f "<<attribute<<' '<<entry.created<<' '<<entry.modified<<' '<<entry.slot<<' '<<entry.object<<' '<<entry.size<<' '<<entry.host_time<<' '<<alias(entry)<<entry.path<<'\n';
    }
    return output.str();
}

// UTF-16 units of a name the exFAT driver already accepted (0x81000e34): standard UTF-8 only.
static std::u16string utf16(const std::string& name){
    std::u16string out;
    for(std::size_t i=0;i<name.size();){
        const auto lead=uint8_t(name[i]);
        const std::size_t length=lead<0x80?1:lead<0xe0?2:lead<0xf0?3:4;
        uint32_t point=length==1?lead:lead&(0x7fu>>length);
        for(std::size_t k=1;k<length&&i+k<name.size();k++)point=point<<6|(uint8_t(name[i+k])&0x3fu);
        if(point>=0x10000){point-=0x10000;out+=char16_t(0xd800+(point>>10));out+=char16_t(0xdc00+(point&0x3ff));}
        else out+=char16_t(point);
        i+=length;
    }
    return out;
}

// FAT 8.3 basis of exfatfs 3.74 (writer 0x810110a8, FAT branch 0x810110d8, part converter 0x8100bd20). Spaces are
// dropped and surrogates become '_' (lossy); a-z is upper-cased (lower); characters outside the 8.3 set (0x81006954,
// table 0x810153e0) are replaced by ksceKernelGetSystemTimeLow() % 36 (0x81006a1c), which is not reproducible, so
// such names stop. A part longer than 8/3 characters is lossy.
struct ShortBasis {std::string base,ext;bool lossy=false,lower=false;};
static ShortBasis short_basis(const std::string& name){
    const auto units=utf16(name);
    ShortBasis basis;
    if(units.empty()||units[0]=='.'||units[0]==' ')throw Fault("FAT16 8.3 basis of a name with leading dots or spaces (0x810110f0) is not modelled");
    const auto dot=units.find(u'.');
    // 0x81011c46: the extension is the last segment after a run of dots or spaces; only one plain dot is modelled.
    if(dot!=std::u16string::npos&&units.find_first_of(u". ",dot+1)!=std::u16string::npos)
        throw Fault("FAT16 8.3 extension of a name with several dots or a space after the dot (0x81011c46) is not modelled");
    auto convert=[&](std::size_t from,std::size_t limit,std::string& out){
        std::size_t at=from;
        for(;at<units.size()&&units[at]!='.';at++){
            const auto unit=units[at];
            if(out.size()==limit){basis.lossy=true;break;}
            if(unit==' '){basis.lossy=true;continue;}
            if(unit>=0xd800&&unit<=0xdfff){out+='_';basis.lossy=true;if(unit<0xdc00)at++;continue;}
            if(unit>='a'&&unit<='z'){out+=char(unit-32);basis.lower=true;continue;}
            static constexpr std::u16string_view valid=u"$%'-_@~`!(){}^#&";
            if((unit>='A'&&unit<='Z')||(unit>='0'&&unit<='9')||valid.find(unit)!=std::u16string_view::npos){out+=char(unit);continue;}
            throw Fault("FAT16 8.3 alias of this name takes pseudo-random characters (0x81006a1c); it is not reproducible");
        }
    };
    convert(0,8,basis.base);
    if(dot!=std::u16string::npos)convert(dot+1,3,basis.ext);
    return basis;
}

uint64_t WritableMount::entry_slots(const std::string& name) const{
    const auto units=utf16(name).size();
    // exFAT 3.74 entry set (0x81011cbe): a file entry, a stream extension and one name entry per 15 UTF-16 units.
    if(!volume.fat16())return 2+(units+14)/15;
    // FAT16 (0x810111aa, 0x81011260): a valid upper-case 8.3 name is one short entry; anything else adds one long-name
    // entry per 13 units.
    const auto basis=short_basis(name);
    return !basis.lossy&&!basis.lower?1:(units+12)/13+1;
}

static std::string parent_key(const std::string& key){
    const auto at=key.rfind('/');
    return at==std::string::npos?std::string():key.substr(0,at);
}

static uint64_t clusters_for(uint64_t bytes,uint64_t cluster){return (bytes+cluster-1)/cluster;}

uint64_t WritableMount::used_clusters() const{
    uint64_t used=volume.system_clusters+root_clusters;
    for(const auto& [k,entry]:entries)used+=entry.directory?entry.clusters:clusters_for(entry.size,volume.cluster_bytes());
    return used;
}

uint64_t WritableMount::free_clusters() const{return volume.cluster_count-used_clusters();}

uint64_t WritableMount::data_length(const Entry& entry) const{return entry.directory?entry.clusters*volume.cluster_bytes():entry.size;}

// Entry-set placement of 0x810110a8 in the parent of `components`: first fit over contiguous free slots (deleted
// entries) before the 0x00 end marker; otherwise the set starts at the free run ending at the marker and a new
// marker is written after it. Growth is one cluster per slot written past the directory (0x8100ffd4).
WritableMount::Placement WritableMount::place(const std::vector<std::string>& components,const std::string& moving) const{
    const auto parent=key({components.begin(),components.end()-1});
    uint64_t clusters=root_clusters,end=root_end;
    std::vector<std::pair<uint64_t,uint64_t>> used;
    if(parent.empty()){if(volume.root_reserved)used.emplace_back(0,volume.root_reserved);}
    else{const auto& owner=entries.at(parent);clusters=owner.clusters;end=owner.end;if(volume.fat16())used.emplace_back(0,2);} // FAT "." and ".."
    for(const auto& [k,entry]:entries)if(k!=key(components)&&k!=moving&&parent_key(k)==parent)used.emplace_back(entry.slot,entry.slot+entry_slots(split(entry.path).back()));
    std::sort(used.begin(),used.end());
    const auto need=entry_slots(components.back());
    uint64_t cursor=0;
    for(const auto& [first,last]:used){
        if(first>=cursor+need)return {cursor,end,clusters};
        cursor=std::max(cursor,last);
    }
    if(end>=cursor+need)return {cursor,end,clusters};
    const auto marker=cursor+need;
    // The FAT16 root is RootEntCnt slots and never grows (0x8100d37a): a set past it is ENOSPC (0x8100de7a); a
    // terminator that would land just past it is not written (its failure is ignored at 0x81011bdc).
    if(volume.fat16()&&parent.empty())return {cursor,std::min(marker,volume.root_entries),0,marker>volume.root_entries};
    return {cursor,marker,std::max(clusters,(marker+1+volume.slots_per_cluster()-1)/volume.slots_per_cluster())};
}

uint32_t WritableMount::insertion(const std::vector<std::string>& components) const{
    const auto at=place(components);
    if(!at.full)return 0;
    // The long-name entries that fit are written before the failing slot with no rollback (0x81011aae); whether they
    // reach the medium is not established, so only a set that writes nothing is modelled.
    if(at.slot<volume.root_entries)throw Fault("FAT16 root-full ENOSPC after part of an entry set is written (0x81011aae) is not established");
    return enospc;
}

// FAT short name of a new entry set: the basis, "~1" at min(base length, 6) when lossy, then the collision scan
// 0x81011328 over the siblings' short entries in slot order: every hit bumps the counter, whose digits are written
// least significant first after '~' at min(first '~' or ' ', 7 - digits); passes repeat until one has no hit.
std::string WritableMount::short_name(const std::vector<std::string>& components,const std::string& moving) const{
    const auto basis=short_basis(components.back());
    auto joined=[](const std::string& base,const std::string& ext){
        auto trimmed=base.substr(0,base.find(' '));
        return ext.empty()?trimmed:trimmed+'.'+ext;
    };
    if(!basis.lossy&&!basis.lower)return joined(basis.base,basis.ext);
    std::string base=basis.base;base.resize(8,' ');
    if(basis.lossy){const auto at=std::min<std::size_t>(basis.base.size(),6);base[at]='~';base[at+1]='1';}
    const auto parent=key({components.begin(),components.end()-1});
    std::vector<std::pair<uint64_t,std::string>> siblings;
    for(const auto& [k,entry]:entries)if(k!=moving&&parent_key(k)==parent)siblings.emplace_back(entry.slot,entry.short_name);
    std::sort(siblings.begin(),siblings.end());
    unsigned counter=1;
    for(bool hit=true;hit;){
        hit=false;
        for(const auto& [slot,other]:siblings){
            if(other!=joined(base,basis.ext))continue;
            hit=true;
            if(++counter>999999)throw Fault("FAT16 short-name collision counter overflow is not established");
            auto digits=std::to_string(counter);std::reverse(digits.begin(),digits.end());
            const auto mark=std::min(base.find_first_of("~ "),7-digits.size());
            base[mark]='~';base.replace(mark+1,digits.size(),digits);
        }
    }
    return joined(base,basis.ext);
}

const WritableMount::Entry* WritableMount::alias(const std::vector<std::string>& components) const{
    if(!volume.fat16())return nullptr;
    const auto parent=key({components.begin(),components.end()-1}),wanted=fold_ascii(components.back()),self=key(components);
    for(const auto& [k,entry]:entries)if(k!=self&&parent_key(k)==parent&&entry.short_name==wanted)return &entry;
    return nullptr;
}

// Write and truncate pre-checks 0x81003a4c / 0x81004644: the end must fit in the cluster heap and the clusters it
// adds must be free. Both stop before any byte changes.
uint32_t WritableMount::space_for(const Entry& file,uint64_t end) const{
    const auto cluster=volume.cluster_bytes();
    if(volume.fat16()&&end>=0x100000000ull)return 0x8001001bu; // FAT 0x81003ae2: EFBIG
    if(end>cluster*volume.cluster_count)return enospc;
    const auto need=clusters_for(end,cluster),have=clusters_for(file.size,cluster);
    return need>have&&need-have>free_clusters()?enospc:0;
}

void WritableMount::own(Entry& file) const{
    const auto host=object_path(file.object);
    std::error_code error;
    if(fs::hard_link_count(host,error)<=1&&!error)return;
    auto copy=root;copy+=".own.tmp"; // beside the directory: an interruption leaves the listed object in place
    if(!error)fs::copy_file(host,copy,fs::copy_options::overwrite_existing,error);
    if(!error)host_time(copy,file.host_time,error);
    if(error)throw Fault("writable partition cannot separate an installed file from its source");
    {HostFile output(copy,"r+b");output.durable();output.close();}
    host_time(copy,file.host_time,error);
    rename_host(copy,host,"writable partition cannot separate an installed file from its source");
}

// Journal: the manifest before the transaction and, per touched object, how to undo it.
void WritableMount::begin(const std::vector<Undo>& undo) const{
    std::ostringstream output;
    const auto previous=serialize();
    output<<"psvn-exfat-journal 1\nmanifest "<<previous.size()<<'\n'<<previous;
    for(const auto& step:undo){
        if(step.unremove)output<<"unremove "<<step.object<<'\n';
        else if(step.remove)output<<"remove "<<step.object<<'\n';
        else output<<"restore "<<step.object<<' '<<step.size<<' '<<step.host_time<<' '<<step.offset<<' '<<step.bytes.size()<<'\n'<<step.bytes;
    }
    output<<"end\n";
    replace_durable(journal,output.str());
    if(checkpoint)checkpoint(1);
}

void WritableMount::commit() const{
    if(checkpoint)checkpoint(2);
    replace_durable(manifest,serialize());
    if(checkpoint)checkpoint(3);
    std::error_code error;
    if(!fs::remove(journal,error)||error)throw Fault("writable partition journal cannot be retired");
}

void WritableMount::recover(){
    const auto text=read_all(journal);
    std::istringstream input(text);
    std::string word;unsigned version=0;std::size_t length=0;
    auto broken=[]{throw Fault("writable partition journal is damaged; the partition is left untouched");};
    if(!(input>>word>>version)||word!="psvn-exfat-journal"||version!=1)broken();
    if(!(input>>word>>length)||word!="manifest"||input.get()!='\n')broken();
    std::string previous(length,'\0');
    if(!input.read(previous.data(),std::streamsize(length)))broken();
    std::vector<Undo> undo;
    for(;;){
        if(!(input>>word))broken();
        if(word=="end")break;
        Undo step{};
        if(word=="remove"){step.remove=true;if(!(input>>step.object))broken();}
        else if(word=="unremove"){step.unremove=true;if(!(input>>step.object))broken();}
        else if(word=="restore"){
            if(!(input>>step.object>>step.size>>step.host_time>>step.offset>>length)||input.get()!='\n')broken();
            step.bytes.resize(length);
            if(!input.read(step.bytes.data(),std::streamsize(length)))broken();
        }else broken();
        undo.push_back(std::move(step));
    }
    for(auto step=undo.rbegin();step!=undo.rend();++step){
        const auto path=object_path(step->object);
        std::error_code error;
        if(step->remove){fs::remove(path,error);if(error)throw Fault("writable partition rollback cannot remove a created object");continue;}
        if(step->unremove){
            // A parked object goes back; one never parked is still in place.
            const auto held=parked(path);
            if(fs::exists(held)){
                if(fs::exists(path))throw Fault("writable partition rollback finds a removed object twice");
                rename_host(held,path,"writable partition rollback cannot restore a removed object");
            }else if(!fs::is_regular_file(path))throw Fault("writable partition rollback finds its object missing");
            continue;
        }
        if(!fs::is_regular_file(path))throw Fault("writable partition rollback finds its object missing");
        fs::resize_file(path,step->size,error);
        if(error)throw Fault("writable partition rollback cannot restore an object size");
        {HostFile file(path,"r+b");file.seek(step->offset);file.put(step->bytes.data(),step->bytes.size());file.durable();file.close();}
        host_time(path,step->host_time,error);
        if(error)throw Fault("writable partition rollback cannot restore an object time");
    }
    replace_durable(manifest,previous);
    std::error_code error;
    if(!fs::remove(journal,error)||error)throw Fault("writable partition journal cannot be retired");
}

WritableMount WritableMount::open(const fs::path& root,Fold fold){
    WritableMount mount;
    mount.root=root;mount.fold=fold;
    mount.manifest=root.parent_path()/(root.filename().string()+".entries");
    mount.journal=root.parent_path()/(root.filename().string()+".journal");
    std::error_code error;
    const auto status=fs::symlink_status(root,error);
    if(error||!fs::is_directory(status))throw Fault("writable partition root is missing or not a directory; it is never recreated here");
    // A swap that never happened leaves only its own temporary file behind.
    for(auto path:{mount.manifest,mount.journal}){path+=".tmp";fs::remove(path,error);}
    if(fs::exists(mount.journal))mount.recover();
    const auto text=[&]{
        if(!fs::is_regular_file(mount.manifest))throw Fault("writable partition metadata is missing; the partition is left untouched");
        return read_all(mount.manifest);
    }();
    std::istringstream input(text);
    std::string magic,word,kind;unsigned version=0;
    if(!(input>>magic>>version)||magic!="psvn-exfat-entries")
        throw Fault("writable partition metadata is missing or unsupported; the partition is left untouched");
    if(version==2)throw Fault("writable partition metadata predates the D35 volume geometry; migrate it explicitly (scripts/ur0_volume.py)");
    auto& v=mount.volume;
    if(version!=3||!(input>>word>>v.format>>v.origin>>v.partition_offset>>v.partition_sectors>>v.bytes_per_sector>>v.sectors_per_cluster>>v.cluster_count)
       ||word!="volume"||(v.format!="exfat"&&v.format!="fat16")||(v.origin!="virtual"&&v.origin!="imported")
       ||!(v.fat16()?bool(input>>v.reserved_sectors>>v.fat_sectors>>v.root_entries):bool(input>>v.system_clusters>>v.root_reserved))
       ||!(input>>word>>mount.root_clusters>>mount.root_end)||word!="root"||!(input>>word>>mount.next_object)||word!="next")
        throw Fault("writable partition metadata is missing or unsupported; the partition is left untouched");
    if(v.fat16()){
        // exfatfs 3.74 FAT mount (0x81013f00): 512-byte sectors only; the root starts after the reserved sectors and two
        // FATs (the 3.74 formatter writes two); the heap holds (TotSec - root start - root sectors) / SecPerClus clusters,
        // clamped to what the FAT can address (0x810142a6). The root has no clusters and RootEntCnt slots.
        const auto root_sectors=v.root_entries*32/512,start=v.reserved_sectors+2*v.fat_sectors+root_sectors;
        const bool cluster=v.sectors_per_cluster&&!(v.sectors_per_cluster&(v.sectors_per_cluster-1))&&v.sectors_per_cluster<=128;
        if(v.bytes_per_sector!=512||!cluster||!v.reserved_sectors||!v.fat_sectors||!v.root_entries||v.root_entries*32%512||start>=v.partition_sectors
           ||v.cluster_count!=std::min((v.partition_sectors-start)/v.sectors_per_cluster,v.fat_sectors*256-2)||!v.cluster_count
           ||mount.root_clusters||mount.root_end>v.root_entries)
            throw Fault("writable partition volume geometry is invalid; the partition is left untouched");
    }else{
        // exFAT 3.74 mount (0x81013f00) accepts 512..2048-byte sectors and a cluster shift sum of at most 25.
        const bool sector=v.bytes_per_sector==512||v.bytes_per_sector==1024||v.bytes_per_sector==2048;
        const bool cluster=v.sectors_per_cluster&&!(v.sectors_per_cluster&(v.sectors_per_cluster-1))&&v.cluster_bytes()<=(1u<<25);
        if(!sector||!cluster||!v.cluster_count||v.cluster_count*v.sectors_per_cluster*(v.bytes_per_sector/512)>v.partition_sectors
           ||!mount.root_clusters||mount.root_end<v.root_reserved||mount.root_end>=mount.root_clusters*v.slots_per_cluster())
            throw Fault("writable partition volume geometry is invalid; the partition is left untouched");
    }
    std::string line;std::getline(input,line);
    std::set<uint64_t> objects;
    while(std::getline(input,line)){
        std::istringstream fields(line);Entry entry;char type=0;std::string attribute;
        if(!(fields>>type>>attribute>>entry.created>>entry.modified>>entry.slot)||(type!='d'&&type!='f'))
            throw Fault("writable partition metadata record is invalid");
        entry.directory=type=='d';entry.attribute=uint32_t(std::stoul(attribute,nullptr,16));
        if(entry.directory&&(!(fields>>entry.clusters>>entry.end)||!entry.clusters||entry.clusters*v.cluster_bytes()>0x10000000u||entry.end>=entry.clusters*v.slots_per_cluster()
                             ||(v.fat16()&&entry.end<2)))
            throw Fault("writable partition metadata directory record is invalid");
        if(!entry.directory&&(!(fields>>entry.object>>entry.size>>entry.host_time)||!entry.object||entry.object>=mount.next_object||!objects.insert(entry.object).second))
            throw Fault("writable partition metadata file record is invalid");
        if(v.fat16()&&(!(fields>>entry.short_name)||entry.short_name.size()>12||!std::all_of(entry.short_name.begin(),entry.short_name.end(),[](char c){
            return (c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='.'||std::string_view("$%'-_@~`!(){}^#&").find(c)!=std::string_view::npos;})))
            throw Fault("writable partition metadata short name is invalid");
        if(fields.get()!=' ')throw Fault("writable partition metadata record is invalid");
        std::getline(fields,entry.path);
        const auto parts=split(entry.path);
        if(!std::all_of(parts.begin(),parts.end(),valid_name))throw Fault("writable partition metadata path is invalid");
        if(!mount.entries.emplace(mount.key(parts),entry).second)throw Fault("writable partition metadata names one entry twice");
    }
    // A parked object without a journal belongs to a committed removal whose final delete did not happen:
    // it is deleted when its id was issued and is no longer listed. Other names there are left alone.
    const auto removed=parked(mount.object_path(1)).parent_path();
    if(fs::is_directory(removed,error)){
        for(fs::directory_iterator it(removed,error),end;!error&&it!=end;it.increment(error)){
            const auto name=it->path().filename().string();
            if(name.size()!=16||!std::all_of(name.begin(),name.end(),[](char c){return (c>='0'&&c<='9')||(c>='a'&&c<='f');}))continue;
            const auto object=std::stoull(name,nullptr,16);
            std::error_code ignored;
            if(object&&object<mount.next_object&&!objects.contains(object)&&fs::is_regular_file(it->symlink_status()))fs::remove(it->path(),ignored);
        }
    }
    error.clear();
    for(const auto& [k,entry]:mount.entries){
        const auto parent=k.rfind('/');
        if(parent==std::string::npos)continue;
        auto owner=mount.entries.find(k.substr(0,parent));
        if(owner==mount.entries.end()||!owner->second.directory)throw Fault("writable partition metadata parent is not a directory");
    }
    // Entry sets lie before their directory's end marker and never overlap; the clusters fit the heap.
    std::map<std::string,std::vector<std::pair<uint64_t,uint64_t>>> sets;
    if(v.root_reserved)sets[""].emplace_back(0,v.root_reserved);
    for(const auto& [k,entry]:mount.entries){
        if(v.fat16()&&entry.directory)sets[k].emplace_back(0,2);
        sets[parent_key(k)].emplace_back(entry.slot,entry.slot+mount.entry_slots(split(entry.path).back()));
    }
    // FAT16: a lookup matches long names and 8.3 aliases, so no alias may name another entry of its directory.
    for(const auto& [k,entry]:mount.entries)
        if(v.fat16()&&(mount.alias(split(entry.path))||std::any_of(mount.entries.begin(),mount.entries.end(),[&](const auto& other){
            return other.first!=k&&parent_key(other.first)==parent_key(k)&&other.second.short_name==entry.short_name;})))
            throw Fault("writable partition metadata short names are ambiguous");
    for(auto& [parent,used]:sets){
        const auto end=parent.empty()?mount.root_end:mount.entries.at(parent).end;
        std::sort(used.begin(),used.end());
        for(std::size_t i=0;i<used.size();i++)
            if(used[i].second>end||(i&&used[i].first<used[i-1].second))throw Fault("writable partition metadata entry slots are invalid");
    }
    if(mount.used_clusters()>v.cluster_count)throw Fault("writable partition metadata uses more clusters than the volume holds");
    mount.verify();
    return mount;
}

static bool transient(const fs::path& path){
    for(int attempt=0;attempt<50;attempt++){
        std::error_code error;
        if(!fs::exists(fs::symlink_status(path,error)))return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return false;
}

// The directory must hold exactly the listed objects, each as the last transaction left it.
void WritableMount::verify() const{
    std::map<uint64_t,const Entry*> files;
    for(const auto& [k,entry]:entries)if(!entry.directory)files.emplace(entry.object,&entry);
    std::error_code error;std::size_t seen=0;
    for(fs::directory_iterator it(root,error),end;!error&&it!=end;it.increment(error)){
        const auto name=it->path().filename().string();
        const auto status=it->symlink_status();
        uint64_t object=0;
        const bool numeric=name.size()==16&&std::all_of(name.begin(),name.end(),[](char c){return (c>='0'&&c<='9')||(c>='a'&&c<='f');});
        if(numeric)object=std::stoull(name,nullptr,16);
        auto found=numeric?files.find(object):files.end();
        if(!fs::is_regular_file(status)||fs::is_symlink(status)||found==files.end()){
            // Windows scanners briefly drop their own copies beside a file: only an entry that stays is foreign.
            if(!error&&transient(it->path()))continue;
            throw Fault(("writable partition directory holds an entry its metadata does not list: "+name).c_str());
        }
        if(fs::file_size(it->path())!=found->second->size||host_time(it->path())!=found->second->host_time)
            throw Fault(("writable partition file was changed outside the runtime: "+found->second->path).c_str());
        ++seen;
    }
    if(error)throw Fault("writable partition directory cannot be read; it is left untouched");
    if(seen!=files.size())throw Fault("writable partition metadata lists files missing from the directory");
}

WritableMount::Entry& WritableMount::entry(const Entry& file){
    auto found=entries.find(key(split(file.path)));
    if(found==entries.end()||&found->second!=&file||file.directory)throw Fault("writable partition file handle is stale: "+file.path);
    return found->second;
}

// mkdir 0x810086d8: one zeroed cluster for the new directory (ENOSPC when none is free), then its entry set in the
// parent. When the parent cannot grow, 3.74 frees the new cluster and returns ENOSPC, but whether the slots already
// written stay on disk is not established (0x810123b2), so that case stops.
uint32_t WritableMount::make_directory(const std::vector<std::string>& components,uint32_t attribute,uint64_t tick){
    if(components.empty()||find(components)||!std::all_of(components.begin(),components.end(),valid_name))
        throw Fault("writable partition directory creation precondition failed");
    std::string path;
    if(components.size()>1){
        const auto* owner=find({components.begin(),components.end()-1});
        if(!owner||!owner->directory)throw Fault("writable partition directory creation precondition failed");
        path=owner->path+'/';
    }
    path+=components.back();
    if(!free_clusters())return enospc;
    // FAT16 mkdir 0x810089b0: a root that cannot take the set frees the new cluster again and returns ENOSPC.
    if(auto error=insertion(components))return error;
    const auto at=place(components);
    grow(components,at,1);
    const auto alias=volume.fat16()?short_name(components,{}):std::string();
    begin({});
    commit_placement(components,at);
    // A FAT directory starts with "." and ".." in slots 0 and 1 (0x810087dc, 0x81008886) of its zeroed cluster.
    auto& made=entries.emplace(key(components),Entry{path,true,attribute,tick,tick,0,0,0,at.slot,1,volume.fat16()?2u:0u}).first->second;
    made.short_name=alias;
    commit();
    return 0;
}

const WritableMount::Entry& WritableMount::create_file(const std::vector<std::string>& components,uint32_t attribute,uint64_t tick){
    if(components.empty()||find(components)||!std::all_of(components.begin(),components.end(),valid_name))
        throw Fault("writable partition file creation precondition failed");
    std::string path;
    if(components.size()>1){
        const auto* owner=find({components.begin(),components.end()-1});
        if(!owner||!owner->directory)throw Fault("writable partition file creation precondition failed");
        path=owner->path+'/';
    }
    path+=components.back();
    const auto at=place(components);
    if(at.full)throw Fault("writable partition file creation precondition failed");
    grow(components,at,0);
    const auto alias=volume.fat16()?short_name(components,{}):std::string();
    const auto object=next_object;
    begin({Undo{object,true}});
    const auto host=object_path(object);
    if(fs::exists(host))throw Fault("writable partition object id is already in use");
    {HostFile file(host,"wb");file.durable();file.close();}
    ++next_object;
    commit_placement(components,at);
    auto& created=entries.emplace(key(components),Entry{path,false,attribute,tick,tick,object,0,host_time(host),at.slot}).first->second;
    created.short_name=alias;
    commit();
    return created;
}

// Directory growth that cannot be allocated, or that reaches the 256 MiB exFAT directory limit (0x8100dd34), is
// ENOSPC in 3.74 with an unestablished partial entry set on disk: it stops instead.
void WritableMount::grow(const std::vector<std::string>& components,const Placement& at,uint64_t reserved) const{
    const auto parent=key({components.begin(),components.end()-1});
    const auto clusters=parent.empty()?root_clusters:entries.at(parent).clusters;
    if(at.clusters==clusters)return;
    // FAT directory growth (0x8100daac) clears only the cursor sector of the new cluster; its on-disk result is not established.
    if(volume.fat16())throw Fault("FAT16 directory growth (0x8100daac) is not established");
    if(at.clusters*volume.cluster_bytes()>=0x10000000u||at.clusters-clusters+reserved>free_clusters())
        throw Fault("exFAT directory growth without space leaves an unestablished partial entry set (0x810123b2)");
}

void WritableMount::commit_placement(const std::vector<std::string>& components,const Placement& at){
    const auto parent=key({components.begin(),components.end()-1});
    if(parent.empty()){root_clusters=at.clusters;root_end=at.end;return;}
    auto& owner=entries.at(parent);owner.clusters=at.clusters;owner.end=at.end;
}

void WritableMount::remove_file(const Entry& file){
    auto& target=entry(file);
    const auto object=target.object;const auto name=key(split(target.path));
    Undo step{object,false};step.unremove=true;
    begin({step});
    const auto host=object_path(object);
    std::error_code error;fs::create_directory(parked(host).parent_path(),error);
    if(error)throw Fault("writable partition removal area cannot be created");
    rename_host(host,parked(host),"writable partition object cannot be parked for removal");
    entries.erase(name);
    commit();
    fs::remove(parked(host),error); // a leftover is deleted by the next open
}

void WritableMount::remove_directory(const std::vector<std::string>& components){
    const auto* target=find(components);
    if(!target||!target->directory)throw Fault("writable partition directory removal precondition failed");
    const auto prefix=key(components)+'/';
    for(const auto& [k,entry]:entries)if(k.starts_with(prefix))throw Fault("writable partition directory removal precondition failed");
    begin({});
    entries.erase(key(components));
    commit();
}

const WritableMount::Entry& WritableMount::rename(const std::vector<std::string>& from,const std::vector<std::string>& to){
    const auto* source=find(from);
    const auto old_key=key(from),new_key=key(to);
    if(!source||to.empty()||find(to)||!std::all_of(to.begin(),to.end(),valid_name))throw Fault("writable partition rename precondition failed");
    std::string path;
    if(to.size()>1){
        const auto* owner=find({to.begin(),to.end()-1});
        if(!owner||!owner->directory)throw Fault("writable partition rename precondition failed");
        path=owner->path+'/';
    }
    path+=to.back();
    const auto old_path=source->path;
    // exFAT 3.74 has no check against moving a directory below itself; its on-disk outcome is not established.
    if(new_key.starts_with(old_key+'/'))throw Fault("moving a directory into its own subtree is not established (0x810056a8)");
    // The old set's slots are free before the insert (delete first, 0x810123f0, then 0x810110a8).
    const auto at=place(to,old_key);
    if(at.full)throw Fault("writable partition rename precondition failed");
    grow(to,at,0);
    const auto alias=volume.fat16()?short_name(to,old_key):std::string();
    begin({});
    std::vector<std::pair<std::string,Entry>> moved;
    for(auto it=entries.begin();it!=entries.end();){
        if(it->first==old_key||it->first.starts_with(old_key+'/')){
            auto entry=it->second;
            entry.path=path+entry.path.substr(old_path.size());
            moved.emplace_back(new_key+it->first.substr(old_key.size()),entry);
            it=entries.erase(it);
        }else ++it;
    }
    for(auto& [k,entry]:moved){if(k==new_key){entry.slot=at.slot;entry.short_name=alias;}entries.emplace(k,std::move(entry));}
    commit_placement(to,at);
    commit();
    return entries.at(new_key);
}

uint64_t WritableMount::read(const Entry& file,uint64_t offset,void* buffer,uint64_t length) const{
    if(offset>=file.size||!length)return 0;
    length=std::min(length,file.size-offset);
    HostFile host(object_path(file.object),"rb");
    host.seek(offset);
    if(std::fread(buffer,1,std::size_t(length),host.file)!=length)throw Fault("writable partition host read failed");
    return length;
}

uint32_t WritableMount::write(const Entry& file,uint64_t offset,const void* data,uint64_t length,const uint64_t* modified){
    auto& target=entry(file);
    if(auto error=space_for(target,offset+length))return error;
    own(target);
    std::string previous;
    if(offset<target.size){previous.resize(std::size_t(std::min(length,target.size-offset)));read(target,offset,previous.data(),previous.size());}
    begin({Undo{target.object,false,target.size,target.host_time,offset,std::move(previous)}});
    const auto host=object_path(target.object);
    {
        HostFile output(host,"r+b");
        if(offset>target.size){
            output.seek(target.size);
            const std::string zeros(std::size_t(std::min<uint64_t>(offset-target.size,1<<20)),'\0');
            for(uint64_t left=offset-target.size;left;){const auto step=std::min<uint64_t>(left,zeros.size());output.put(zeros.data(),std::size_t(step));left-=step;}
        }
        output.seek(offset);output.put(data,std::size_t(length));output.durable();output.close();
    }
    target.size=std::max(target.size,offset+length);
    target.host_time=host_time(host);
    if(modified)target.modified=*modified;
    commit();
    return 0;
}

uint32_t WritableMount::resize(const Entry& file,uint64_t size,const uint64_t* modified){
    auto& target=entry(file);
    if(size>target.size)if(auto error=space_for(target,size))return error;
    own(target);
    std::string previous;
    if(size<target.size){previous.resize(std::size_t(target.size-size));read(target,size,previous.data(),previous.size());}
    begin({Undo{target.object,false,target.size,target.host_time,size,std::move(previous)}});
    const auto host=object_path(target.object);
    std::error_code error;
    if(size>target.size){
        // Growing writes zeroes explicitly so the host never supplies the new bytes.
        HostFile output(host,"r+b");output.seek(target.size);
        const std::string zeros(std::size_t(std::min<uint64_t>(size-target.size,1<<20)),'\0');
        for(uint64_t left=size-target.size;left;){const auto step=std::min<uint64_t>(left,zeros.size());output.put(zeros.data(),std::size_t(step));left-=step;}
        output.durable();output.close();
    }else if(size<target.size){
        fs::resize_file(host,size,error);
        if(error)throw Fault("writable partition host truncate failed");
        HostFile output(host,"r+b");output.durable();output.close();
    }
    target.size=size;
    target.host_time=host_time(host);
    if(modified)target.modified=*modified;
    commit();
    return 0;
}

void WritableMount::set_modified(const Entry& file,uint64_t tick){
    // Directories have a time too, unlike the contents that entry() guards.
    const auto found=entries.find(key(split(file.path)));
    if(found==entries.end()||&found->second!=&file)throw Fault("writable partition entry is stale: "+file.path);
    begin({});
    found->second.modified=tick;
    commit();
}

}
