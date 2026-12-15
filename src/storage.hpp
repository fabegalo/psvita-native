#pragma once
#include <cstdint>
#include <filesystem>
#include <map>
#include <string>
#include <vector>

namespace psvn {

// IoFileMgr 3.74 path after the generic VFS parse (0x81004718): device name with its
// colon removed and the normalised components (0x8100464c).
struct VfsPath {std::string device;std::vector<std::string> components;};

// Returns 0 or the original IoFileMgr error for the path parse. Throws Fault for branches
// that are not audited (paths without a device).
uint32_t parse_vfs_path(const std::string& path,VfsPath& out);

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
    };
    // Name equivalence of the partition's filesystem: returns the lookup key of one name.
    using Fold=std::string(*)(const std::string&);
    std::filesystem::path root,manifest,journal;
    std::map<std::string,Entry> entries; // key: folded components joined by '/'
    uint64_t next_object=1;
    Fold fold=nullptr;
    // Regression hook: called after the journal is durable (1), after the host change (2) and
    // after the new manifest is in place (3); a throw there models an abrupt termination.
    static inline void(*checkpoint)(int stage)=nullptr;

    // Opens an existing partition, first rolling back an interrupted transaction. Everything
    // else that disagrees stops: nothing is repaired, recreated or reformatted.
    static WritableMount open(const std::filesystem::path& root,Fold fold);
    std::string key(const std::vector<std::string>& components) const;
    const Entry* find(const std::vector<std::string>& components) const;
    // Preconditions (absent name, existing directory parent) are the caller's audited checks;
    // a violation here is a Fault.
    void make_directory(const std::vector<std::string>& components,uint32_t attribute,uint64_t tick);
    const Entry& create_file(const std::vector<std::string>& components,uint32_t attribute,uint64_t tick);
    // Reads up to length bytes at offset; returns the count (0 at or after the end).
    uint64_t read(const Entry& file,uint64_t offset,void* buffer,uint64_t length) const;
    // Writes bytes at offset; a gap after the old end reads as zeroes. The tick, when given,
    // becomes the modification time in the same transaction.
    void write(const Entry& file,uint64_t offset,const void* data,uint64_t length,const uint64_t* modified);
    void resize(const Entry& file,uint64_t size,const uint64_t* modified);
    void set_modified(const Entry& file,uint64_t tick);
    // Removes a file: its object is parked in "<root>.removed/<id>" under the journal and deleted only
    // after the journal is retired, so an interruption either restores it or leaves a committed leftover.
    void remove_file(const Entry& file);
    // Removes an empty directory (metadata only).
    void remove_directory(const std::vector<std::string>& components);

private:
    struct Undo {uint64_t object;bool remove;uint64_t size=0;int64_t host_time=0;uint64_t offset=0;std::string bytes;bool unremove=false;};
    std::string serialize() const;
    std::filesystem::path object_path(uint64_t object) const;
    void begin(const std::vector<Undo>& undo) const;
    void commit() const;
    Entry& entry(const Entry& file);
    void recover();
    void verify() const;
};

// FAT-family names compared without ASCII case (used until a partition's own rule says more).
std::string fold_ascii(const std::string& name);

}
