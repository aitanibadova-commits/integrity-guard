// integrity-guard: detect unexpected changes to files (a small Tripwire / AIDE).
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include <unistd.h>

#include "ig/baseline.hpp"
#include "ig/sha256.hpp"

namespace fs = std::filesystem;
using namespace ig;

namespace {

constexpr const char* kVersion = "1.1.0";

void usage() {
    std::cout <<
        R"(integrity-guard — detect unexpected changes to files

usage:
  ig init  <dir> -o <baseline>   [options]   record the current state
  ig check <dir> -b <baseline>   [options]   compare against the baseline
  ig hash  <file>...                         print SHA-256 of files

options:
  -x, --exclude <glob>   skip paths matching the pattern (repeatable), e.g. "*.log" "cache/**"
  -k, --key-env <VAR>    sign / verify the baseline with HMAC-SHA256, key read from $VAR
  -j, --threads <n>      hashing threads (default: all cores)
      --json             machine-readable output (check)
      --follow           follow directory symlinks

exit codes: 0 no changes · 1 changes found · 2 error · 3 baseline signature invalid
)";
}

std::string json_escape(const std::string& s) {
    std::string out;
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", c);
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

struct Args {
    std::string command;
    std::vector<std::string> positional;
    std::string output, baseline, key_env;
    ScanOptions scan;
    bool json = false;
};

Args parse_args(int argc, char** argv) {
    Args a;
    if (argc < 2) return a;
    a.command = argv[1];
    for (int i = 2; i < argc; ++i) {
        std::string s = argv[i];
        auto value = [&]() -> std::string {
            if (i + 1 >= argc) throw std::runtime_error("missing value for " + s);
            return argv[++i];
        };
        if (s == "-o" || s == "--output") a.output = value();
        else if (s == "-b" || s == "--baseline") a.baseline = value();
        else if (s == "-x" || s == "--exclude") a.scan.excludes.push_back(value());
        else if (s == "-k" || s == "--key-env") a.key_env = value();
        else if (s == "-j" || s == "--threads") a.scan.threads = static_cast<unsigned>(std::stoul(value()));
        else if (s == "--json") a.json = true;
        else if (s == "--follow") a.scan.follow_symlinks = true;
        else if (!s.empty() && s[0] == '-') throw std::runtime_error("unknown option " + s);
        else a.positional.push_back(s);
    }
    return a;
}

std::optional<std::string> read_key(const std::string& var) {
    if (var.empty()) return std::nullopt;
    const char* v = std::getenv(var.c_str());
    if (!v || !*v) throw std::runtime_error("environment variable " + var + " is empty");
    if (std::strlen(v) < 16) throw std::runtime_error("HMAC key in " + var + " is too short (min 16 chars)");
    return std::string(v);
}

int cmd_init(const Args& a) {
    if (a.positional.size() != 1 || a.output.empty()) throw std::runtime_error("usage: ig init <dir> -o <baseline>");
    fs::path root = fs::canonical(a.positional[0]);
    ScanStats st;
    Baseline b{root.string(), scan(root, a.scan, &st)};
    std::ofstream(a.output, std::ios::binary) << serialize(b, read_key(a.key_env));
    std::cerr << "baseline: " << st.files << " files, " << st.bytes / 1024 << " KiB, " << st.skipped
              << " excluded -> " << a.output << (a.key_env.empty() ? " (unsigned)" : " (signed)") << "\n";
    for (const auto& e : st.errors) std::cerr << "warning: " << e << "\n";
    return 0;
}

int cmd_check(const Args& a) {
    if (a.positional.size() != 1 || a.baseline.empty()) throw std::runtime_error("usage: ig check <dir> -b <baseline>");
    std::ifstream in(a.baseline, std::ios::binary);
    if (!in) throw std::runtime_error("cannot read baseline " + a.baseline);
    std::stringstream buf;
    buf << in.rdbuf();

    auto key = read_key(a.key_env);
    LoadResult loaded = parse(buf.str(), key);
    if (loaded.verify == Verify::BadSignature) {
        std::cerr << "ALERT: baseline signature is INVALID — the baseline itself was tampered with\n";
        return 3;
    }
    if (loaded.verify == Verify::MissingKey) {
        std::cerr << "error: baseline is signed, pass the key with --key-env\n";
        return 2;
    }
    if (loaded.verify == Verify::Unsigned && key) {
        std::cerr << "ALERT: a key was given but the baseline is not signed\n";
        return 3;
    }

    fs::path root = fs::canonical(a.positional[0]);
    ScanStats st;
    Snapshot now = scan(root, a.scan, &st);
    auto diffs = compare(loaded.baseline.files, now);

    if (a.json) {
        std::cout << "{\"root\":\"" << json_escape(root.string()) << "\",\"files\":" << st.files
                  << ",\"signature\":\"" << (loaded.verify == Verify::Ok ? "valid" : "unsigned")
                  << "\",\"changes\":[";
        for (std::size_t i = 0; i < diffs.size(); ++i) {
            const auto& d = diffs[i];
            std::cout << (i ? "," : "") << "{\"type\":\"" << change_name(d.kind) << "\",\"path\":\""
                      << json_escape(d.path) << "\",\"detail\":\"" << json_escape(d.detail) << "\"}";
        }
        std::cout << "]}\n";
    } else {
        const bool tty = ::isatty(1);
        auto color = [&](Change c) -> const char* {
            if (!tty) return "";
            switch (c) {
                case Change::Added: return "\033[32m";
                case Change::Removed: return "\033[31m";
                case Change::Modified: return "\033[33m";
                case Change::Permissions: return "\033[35m";
                default: return "\033[90m";
            }
        };
        for (const auto& d : diffs) {
            std::cout << color(d.kind) << "[" << change_name(d.kind) << "]" << (tty ? "\033[0m" : "") << " "
                      << d.path << (d.detail.empty() ? "" : "  " + d.detail) << "\n";
        }
        std::cerr << st.files << " files checked, " << diffs.size() << " change(s)"
                  << (loaded.verify == Verify::Ok ? ", baseline signature valid" : "") << "\n";
    }
    bool real_change = false;
    for (const auto& d : diffs) real_change |= d.kind != Change::Metadata;
    return real_change ? 1 : 0;
}

int cmd_hash(const Args& a) {
    if (a.positional.empty()) throw std::runtime_error("usage: ig hash <file>...");
    for (const auto& f : a.positional) std::cout << hash_file(f) << "  " << f << "\n";
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    try {
        Args a = parse_args(argc, argv);
        if (a.command == "init") return cmd_init(a);
        if (a.command == "check") return cmd_check(a);
        if (a.command == "hash") return cmd_hash(a);
        if (a.command == "--version") { std::cout << "integrity-guard " << kVersion << "\n"; return 0; }
        usage();
        return a.command.empty() || a.command == "-h" || a.command == "--help" ? 0 : 2;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 2;
    }
}
