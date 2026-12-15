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

// D34: one writable exFAT partition per logical console, backed by a host directory that holds
// only the partition tree. The exFAT metadata that has no faithful host form (SCE attribute,
// creation time) lives in a manifest beside the tree, never inside it.
struct WritableMount {
    struct Entry {std::string path;bool directory=false;uint32_t attribute=0;uint64_t created=0,modified=0;};
    std::filesystem::path root,manifest;
    std::map<std::string,Entry> entries; // key: ASCII-uppercased relative path (exFAT lookups ignore case)

    // Opens an existing partition. The tree and the manifest must agree exactly; a mismatch
    // stops instead of repairing or reformatting anything.
    static WritableMount open(const std::filesystem::path& root);
    // Lookup of normalised components; nullptr when absent.
    const Entry* find(const std::vector<std::string>& components) const;
    // Creates a directory whose parent exists and whose name is absent, then persists the manifest.
    void make_directory(const std::vector<std::string>& components,uint32_t attribute,uint64_t tick);
    void persist() const;
};

std::string storage_key(const std::vector<std::string>& components);

}
