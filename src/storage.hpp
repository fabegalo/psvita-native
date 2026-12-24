#pragma once
#include <cstdint>
#include <filesystem>
#include <map>
#include <string>
#include <system_error>
#include <vector>

namespace psvn {

// IoFileMgr 3.74 path after the generic VFS parse (0x81004718): device name with its
// colon removed and the normalised components (0x8100464c).
struct VfsPath {std::string device;std::vector<std::string> components;};

// Returns 0 or the original IoFileMgr error for the path parse. Throws Fault for branches
// that are not audited (paths without a device).
uint32_t parse_vfs_path(const std::string& path,VfsPath& out);

// D35/D37: geometry of one writable volume, held with the partition's metadata. The origin says where the numbers come
// from: "virtual" is a storage profile configured for the logical console (laid out by the audited 3.74 formatter
// rules), "imported" a real volume's boot sector. Virtual numbers are never measurements of a real console.
// `format` is "exfat" (ur0, D35) or "fat16" (vd0, D37: fixed root directory, FAT and root outside the cluster heap).
struct ExfatVolume {
    std::string format="exfat",origin;
    uint64_t partition_offset=0;      // partition start on the device (exFAT PartitionOffset, FAT HiddenSectors), 512-byte sectors
    uint64_t partition_sectors=0;     // physical partition size (exFAT VolumeLength, FAT TotSec), 512-byte sectors
    uint32_t bytes_per_sector=0,sectors_per_cluster=0;
    uint64_t cluster_count=0;         // clusters in the cluster heap: the usable capacity
    uint64_t system_clusters=0;       // exFAT: allocation bitmaps and up-case table, in use from the format
    uint64_t root_reserved=0;         // exFAT: root directory slots the format filled (bitmap, up-case and label entries)
    uint64_t reserved_sectors=0,fat_sectors=0,root_entries=0; // FAT16: BPB_RsvdSecCnt, BPB_FATSz16, BPB_RootEntCnt
    bool fat16() const{return format=="fat16";}
    uint64_t cluster_bytes() const{return uint64_t(bytes_per_sector)*sectors_per_cluster;}
    uint64_t slots_per_cluster() const{return cluster_bytes()/32;}
};

// Write time of a host file in 100 ns units since 1601, on every host.
int64_t host_time(const std::filesystem::path& path);
void host_time(const std::filesystem::path& path,int64_t time,std::error_code& error);

// A writable partition of one logical console (D34). The namespace and the filesystem metadata
// live in a manifest beside the partition directory; the directory holds only file contents,
// one host file per partition file, named by a numeric object id. Partition names therefore
// never meet host naming rules. Every mutation is one transaction: an undo journal is made
// durable before the first host change and removed after the new manifest replaces the old one,
// so an interrupted transaction is rolled back on the next open, while any other disagreement
// between the directory and the manifest is an external change that stops.
struct WritableMount {
    struct Entry {
        std::string path;           // original names joined by '/', as created
        bool directory=false;
        uint32_t attribute=0;
        uint64_t created=0,modified=0;
        uint64_t object=0,size=0;   // files only
        int64_t host_time=0;        // files only: host write time recorded by the last transaction
        uint64_t slot=0;            // first 32-byte entry slot of its entry set in the parent directory
        uint64_t clusters=0,end=0;  // directories only: allocated clusters and the slot of the 0x00 end marker
        std::string short_name;     // FAT16 only: the 8.3 entry as "BASE.EXT" without padding (lookups also match it)
    };
    static constexpr uint32_t enospc=0x8001001cu;
    // Name equivalence of the partition's filesystem: returns the lookup key of one name.
    using Fold=std::string(*)(const std::string&);
    std::filesystem::path root,manifest,journal;
    std::map<std::string,Entry> entries; // key: folded components joined by '/'
    uint64_t next_object=1;
    Fold fold=nullptr;
    ExfatVolume volume;
    uint64_t root_clusters=0,root_end=0; // the root directory has no entry of its own
    // Regression hook: called after the journal is durable (1), after the host change (2) and
    // after the new manifest is in place (3); a throw there models an abrupt termination.
    static inline void(*checkpoint)(int stage)=nullptr;

    // Opens an existing partition, first rolling back an interrupted transaction. Everything
    // else that disagrees stops: nothing is repaired, recreated or reformatted.
    static WritableMount open(const std::filesystem::path& root,Fold fold);
    std::string key(const std::vector<std::string>& components) const;
    const Entry* find(const std::vector<std::string>& components) const;
    // exFAT 3.74 accounting (D35): files own ceil(size/cluster) clusters, directories their DataLength.
    uint64_t used_clusters() const;
    uint64_t free_clusters() const;
    uint64_t data_length(const Entry& entry) const;
    // 32-byte directory slots of one name's entry set on this volume.
    uint64_t entry_slots(const std::string& name) const;
    // FAT16 entry-set insertion (0x810110a8) in a fixed root that cannot take the set: 0 or ENOSPC. Callers check it
    // before make_directory/create_file/rename, which treat a full root as a failed precondition.
    uint32_t insertion(const std::vector<std::string>& components) const;
    // FAT16: an existing sibling whose 8.3 alias equals `name` (FAT search 0x8100f9f4 also matches short entries).
    const Entry* alias(const std::vector<std::string>& components) const;
    // Preconditions (absent name, existing directory parent) are the caller's audited checks;
    // a violation here is a Fault. Returns 0 or ENOSPC when the new directory's cluster is not available.
    uint32_t make_directory(const std::vector<std::string>& components,uint32_t attribute,uint64_t tick);
    const Entry& create_file(const std::vector<std::string>& components,uint32_t attribute,uint64_t tick);
    // Reads up to length bytes at offset; returns the count (0 at or after the end).
    uint64_t read(const Entry& file,uint64_t offset,void* buffer,uint64_t length) const;
    // Writes bytes at offset; a gap after the old end reads as zeroes. The tick, when given,
    // becomes the modification time in the same transaction. Returns 0, or ENOSPC with nothing changed.
    uint32_t write(const Entry& file,uint64_t offset,const void* data,uint64_t length,const uint64_t* modified);
    uint32_t resize(const Entry& file,uint64_t size,const uint64_t* modified);
    void set_modified(const Entry& file,uint64_t tick);
    // Removes a file: its object is parked in "<root>.removed/<id>" under the journal and deleted only
    // after the journal is retired, so an interruption either restores it or leaves a committed leftover.
    void remove_file(const Entry& file);
    // Removes an empty directory (metadata only).
    void remove_directory(const std::vector<std::string>& components);
    // exFAT rename 0x810056a8: the old entry set is deleted, then a set under the new name is inserted in the
    // destination directory with the same size, clusters, attribute and times; a directory moves with its contents.
    // Returns the moved entry.
    const Entry& rename(const std::vector<std::string>& from,const std::vector<std::string>& to);

private:
    struct Placement {uint64_t slot,end,clusters;bool full=false;};
    std::string short_name(const std::vector<std::string>& components,const std::string& moving) const;
    Placement place(const std::vector<std::string>& components,const std::string& moving={}) const;
    uint32_t space_for(const Entry& file,uint64_t end) const;
    void grow(const std::vector<std::string>& components,const Placement& at,uint64_t reserved) const;
    void commit_placement(const std::vector<std::string>& components,const Placement& at);
    struct Undo {uint64_t object;bool remove;uint64_t size=0;int64_t host_time=0;uint64_t offset=0;std::string bytes;bool unremove=false;};
    std::string serialize() const;
    std::filesystem::path object_path(uint64_t object) const;
    // D46: an object may be a hard link into an installation tree. It becomes the card's own copy before it changes.
    void own(Entry& file) const;
    void begin(const std::vector<Undo>& undo) const;
    void commit() const;
    Entry& entry(const Entry& file);
    void recover();
    void verify() const;
};

// FAT-family names compared without ASCII case (used until a partition's own rule says more).
std::string fold_ascii(const std::string& name);

}
