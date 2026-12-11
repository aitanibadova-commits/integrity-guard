#include "ig/baseline.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <fstream>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <thread>

#include <sys/stat.h>

#include "ig/sha256.hpp"

namespace fs = std::filesystem;

namespace ig {

// ---------------------------------------------------------------------------------
// glob: '*' matches within one path segment, '**' across segments, '?' one char.
static bool glob_at(const char* p, const char* s) {
    if (*p == '\0') return *s == '\0';
    if (p[0] == '*' && p[1] == '*') {
        p += 2;
        if (*p == '/') ++p;               // "**/" also matches zero directories
        for (const char* t = s;; ++t) {
            if (glob_at(p, t)) return true;
            if (*t == '\0') return false;
        }
    }
    if (*p == '*') {
        for (const char* t = s;; ++t) {
            if (glob_at(p + 1, t)) return true;
            if (*t == '\0' || *t == '/') return false;
        }
    }
    if (*s == '\0') return false;
    if (*p == '?') return *s != '/' && glob_at(p + 1, s + 1);
    return *p == *s && glob_at(p + 1, s + 1);
}

bool glob_match(const std::string& pattern, const std::string& path) {
    return glob_at(pattern.c_str(), path.c_str());
}

static bool excluded(const std::string& rel, const std::vector<std::string>& excludes) {
    for (const auto& pat : excludes) {
        if (glob_match(pat, rel)) return true;
        // a pattern without '/' also matches the file name alone: "*.log"
        if (pat.find('/') == std::string::npos) {
            auto slash = rel.rfind('/');
            if (glob_match(pat, slash == std::string::npos ? rel : rel.substr(slash + 1))) return true;
        }
    }
    return false;
}

std::string hash_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open " + p.string());
    Sha256 h;
    std::vector<char> buf(1 << 16);
    while (in) {
        in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        h.update(buf.data(), static_cast<std::size_t>(in.gcount()));
    }
    return to_hex(h.finish());
}

Snapshot scan(const fs::path& root, const ScanOptions& opts, ScanStats* stats) {
    ScanStats local;
    ScanStats& st = stats ? *stats : local;

    struct Job {
        std::string rel;
        fs::path path;
        FileRecord rec;
    };
    std::vector<Job> jobs;

    std::error_code ec;
    auto options = fs::directory_options::skip_permission_denied;
    if (opts.follow_symlinks) options |= fs::directory_options::follow_directory_symlink;

    fs::recursive_directory_iterator it(root, options, ec), end;
    if (ec) throw std::runtime_error("cannot read " + root.string() + ": " + ec.message());

    for (; it != end; it.increment(ec)) {
        if (ec) {
            st.errors.push_back(ec.message());
            ec.clear();
            continue;
        }
        const fs::path& p = it->path();
        // lexical, not fs::relative(): that one resolves symlinks and would turn "link" into its target
        std::string rel = p.lexically_relative(root).generic_string();

        if (excluded(rel, opts.excludes)) {
            ++st.skipped;
            if (it->is_directory(ec)) it.disable_recursion_pending();
            continue;
        }

        struct stat sb {};
        if (::lstat(p.c_str(), &sb) != 0) {
            st.errors.push_back("stat failed: " + rel);
            continue;
        }
        FileRecord rec;
        rec.mode = static_cast<std::uint32_t>(sb.st_mode);
        rec.mtime = static_cast<std::int64_t>(sb.st_mtime);

        if (S_ISLNK(sb.st_mode)) {
            rec.link_target = fs::read_symlink(p, ec).generic_string();
            jobs.push_back({rel, p, rec});
        } else if (S_ISREG(sb.st_mode)) {
            rec.size = static_cast<std::uint64_t>(sb.st_size);
            jobs.push_back({rel, p, rec});
        }
        // directories, sockets, devices: not tracked
    }

    // Hash in parallel: disk reads and SHA-256 both benefit from several threads.
    unsigned n = opts.threads ? opts.threads : std::max(1u, std::thread::hardware_concurrency());
    std::atomic<std::size_t> next{0};
    std::mutex err_mu;
    auto worker = [&] {
        for (std::size_t i; (i = next.fetch_add(1)) < jobs.size();) {
            Job& j = jobs[i];
            if (!j.rec.link_target.empty() || S_ISLNK(j.rec.mode)) continue;
            try {
                j.rec.hash = hash_file(j.path);
            } catch (const std::exception& e) {
                std::lock_guard lock(err_mu);
                st.errors.push_back(e.what());
                j.rec.hash = "unreadable";
            }
        }
    };
    std::vector<std::thread> pool;
    for (unsigned t = 1; t < n; ++t) pool.emplace_back(worker);
    worker();
    for (auto& t : pool) t.join();

    Snapshot snap;
    for (auto& j : jobs) {
        st.bytes += j.rec.size;
        ++st.files;
        snap.emplace(std::move(j.rel), std::move(j.rec));
    }
    return snap;
}

// ---------------------------------------------------------------------------------
static std::string body_of(const Baseline& b) {
    std::ostringstream out;
    out << "#integrity-guard v1\n#root " << b.root << "\n";
    for (const auto& [path, r] : b.files) {
        char mode[16];
        std::snprintf(mode, sizeof mode, "%o", r.mode);
        out << (r.hash.empty() ? "-" : r.hash) << '\t' << r.size << '\t' << mode << '\t' << r.mtime << '\t'
            << path;
        if (!r.link_target.empty()) out << "\t-> " << r.link_target;
        out << '\n';
    }
    return out.str();
}

std::string serialize(const Baseline& b, const std::optional<std::string>& key) {
    std::string body = body_of(b);
    if (key) body += "#hmac " + to_hex(hmac_sha256(*key, body)) + "\n";
    return body;
}

LoadResult parse(const std::string& text, const std::optional<std::string>& key) {
    LoadResult res;
    std::string body = text;
    std::string mac;

    auto pos = text.rfind("#hmac ");
    if (pos != std::string::npos && (pos == 0 || text[pos - 1] == '\n')) {
        body = text.substr(0, pos);
        mac = text.substr(pos + 6);
        while (!mac.empty() && (mac.back() == '\n' || mac.back() == '\r')) mac.pop_back();
    }

    if (mac.empty()) {
        res.verify = Verify::Unsigned;
    } else if (!key) {
        res.verify = Verify::MissingKey;
    } else {
        res.verify = constant_time_equal(to_hex(hmac_sha256(*key, body)), mac) ? Verify::Ok : Verify::BadSignature;
    }

    std::istringstream in(body);
    std::string line;
    bool header = false;
    while (std::getline(in, line)) {
        if (line.rfind("#integrity-guard", 0) == 0) { header = true; continue; }
        if (line.rfind("#root ", 0) == 0) { res.baseline.root = line.substr(6); continue; }
        if (line.empty() || line[0] == '#') continue;

        std::vector<std::string> f;
        std::size_t start = 0;
        for (int i = 0; i < 4; ++i) {
            auto tab = line.find('\t', start);
            if (tab == std::string::npos) throw std::runtime_error("malformed baseline line: " + line);
            f.push_back(line.substr(start, tab - start));
            start = tab + 1;
        }
        std::string rest = line.substr(start);
        FileRecord r;
        r.hash = f[0] == "-" ? "" : f[0];
        r.size = std::stoull(f[1]);
        r.mode = static_cast<std::uint32_t>(std::stoul(f[2], nullptr, 8));
        r.mtime = std::stoll(f[3]);
        auto arrow = rest.find("\t-> ");
        if (arrow != std::string::npos) {
            r.link_target = rest.substr(arrow + 4);
            rest = rest.substr(0, arrow);
        }
        res.baseline.files.emplace(rest, r);
    }
    if (!header) throw std::runtime_error("not an integrity-guard baseline");
    return res;
}

// ---------------------------------------------------------------------------------
const char* change_name(Change c) {
    switch (c) {
        case Change::Added: return "added";
        case Change::Removed: return "removed";
        case Change::Modified: return "modified";
        case Change::Permissions: return "permissions";
        case Change::Metadata: return "metadata";
    }
    return "?";
}

static std::string octal(std::uint32_t m) {
    char buf[8];
    std::snprintf(buf, sizeof buf, "%04o", m & 07777);
    return buf;
}

std::vector<Diff> compare(const Snapshot& before, const Snapshot& after) {
    std::vector<Diff> out;
    auto a = before.begin(), b = after.begin();
    // both maps are sorted by path: a single merge pass
    while (a != before.end() || b != after.end()) {
        if (b == after.end() || (a != before.end() && a->first < b->first)) {
            out.push_back({Change::Removed, a->first, ""});
            ++a;
        } else if (a == before.end() || b->first < a->first) {
            out.push_back({Change::Added, b->first, ""});
            ++b;
        } else {
            const FileRecord& x = a->second;
            const FileRecord& y = b->second;
            if (x.hash != y.hash || x.link_target != y.link_target) {
                std::string d = x.link_target != y.link_target
                                    ? "link " + x.link_target + " -> " + y.link_target
                                    : "sha256 " + x.hash.substr(0, 12) + "… -> " + y.hash.substr(0, 12) + "…";
                out.push_back({Change::Modified, a->first, d});
            }
            if ((x.mode & 07777) != (y.mode & 07777)) {
                std::string d = octal(x.mode) + " -> " + octal(y.mode);
                if ((y.mode & S_ISUID) && !(x.mode & S_ISUID)) d += " (setuid added!)";
                if ((y.mode & S_IWOTH) && !(x.mode & S_IWOTH)) d += " (world-writable!)";
                out.push_back({Change::Permissions, a->first, d});
            }
            if (x.hash == y.hash && x.link_target == y.link_target && x.mtime != y.mtime) {
                out.push_back({Change::Metadata, a->first, "mtime changed, content identical"});
            }
            ++a;
            ++b;
        }
    }
    return out;
}

}  // namespace ig
