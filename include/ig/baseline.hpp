#pragma once

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace ig {

struct FileRecord {
    std::string hash;        // hex SHA-256, empty for symlinks
    std::uint64_t size = 0;
    std::uint32_t mode = 0;  // permission bits + type
    std::int64_t mtime = 0;  // seconds since epoch
    std::string link_target; // for symlinks

    bool operator==(const FileRecord&) const = default;
};

// path (relative to the scanned root, always with '/') -> record
using Snapshot = std::map<std::string, FileRecord>;

struct ScanOptions {
    std::vector<std::string> excludes;  // glob patterns: * ? and ** for any depth
    bool follow_symlinks = false;
    unsigned threads = 0;               // 0 = hardware concurrency
};

struct ScanStats {
    std::size_t files = 0;
    std::size_t skipped = 0;
    std::uint64_t bytes = 0;
    std::vector<std::string> errors;
};

bool glob_match(const std::string& pattern, const std::string& path);

Snapshot scan(const std::filesystem::path& root, const ScanOptions& opts, ScanStats* stats = nullptr);

std::string hash_file(const std::filesystem::path& p);

// --- baseline file -------------------------------------------------------------
// Text format, one record per line, signed with HMAC-SHA256 when a key is given:
//
//   #integrity-guard v1
//   #root /etc
//   <hash>\t<size>\t<mode-octal>\t<mtime>\t<path>[\t-> target]
//   #hmac <hex>
//
struct Baseline {
    std::string root;
    Snapshot files;
};

std::string serialize(const Baseline& b, const std::optional<std::string>& key);

enum class Verify { Ok, Unsigned, BadSignature, MissingKey };

struct LoadResult {
    Baseline baseline;
    Verify verify = Verify::Unsigned;
};

LoadResult parse(const std::string& text, const std::optional<std::string>& key);

// --- comparing -------------------------------------------------------------------
enum class Change { Added, Removed, Modified, Permissions, Metadata };

struct Diff {
    Change kind;
    std::string path;
    std::string detail;
};

std::vector<Diff> compare(const Snapshot& before, const Snapshot& after);

const char* change_name(Change c);

}  // namespace ig
