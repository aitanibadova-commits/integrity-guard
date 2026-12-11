// Minimal self-contained test runner: no external framework needed.
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#include <sys/stat.h>

#include "ig/baseline.hpp"
#include "ig/sha256.hpp"

namespace fs = std::filesystem;
using namespace ig;

static int failures = 0;
static std::vector<std::pair<const char*, std::function<void()>>>& registry() {
    static std::vector<std::pair<const char*, std::function<void()>>> r;
    return r;
}
struct Register {
    Register(const char* n, std::function<void()> f) { registry().emplace_back(n, std::move(f)); }
};
#define TEST(name) static void name(); static Register reg_##name(#name, name); static void name()
#define CHECK(cond) do { if (!(cond)) { std::cerr << "  FAIL " << __FILE__ << ":" << __LINE__ << ": " #cond "\n"; ++failures; } } while (0)
#define CHECK_EQ(a, b) do { auto _a = (a); auto _b = (b); if (!(_a == _b)) { std::cerr << "  FAIL " << __FILE__ << ":" << __LINE__ << ": " #a " == " #b "\n    got: " << _a << "\n    exp: " << _b << "\n"; ++failures; } } while (0)

struct TempDir {
    fs::path path;
    TempDir() {
        path = fs::temp_directory_path() / ("ig-test-" + std::to_string(std::rand()) + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()));
        fs::create_directories(path);
    }
    ~TempDir() { std::error_code ec; fs::remove_all(path, ec); }
    void write(const std::string& rel, const std::string& data) const {
        fs::create_directories((path / rel).parent_path());
        std::ofstream(path / rel, std::ios::binary) << data;
    }
};

// --- SHA-256 / HMAC against official test vectors ------------------------------

TEST(sha256_nist_vectors) {
    CHECK_EQ(to_hex(Sha256::hash("")), std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    CHECK_EQ(to_hex(Sha256::hash("abc")), std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    CHECK_EQ(to_hex(Sha256::hash("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
             std::string("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
}

TEST(sha256_million_a_streamed_in_odd_chunks) {
    Sha256 h;
    std::string chunk(997, 'a');
    std::size_t left = 1'000'000;
    while (left) {
        std::size_t n = std::min(left, chunk.size());
        h.update(chunk.data(), n);
        left -= n;
    }
    CHECK_EQ(to_hex(h.finish()), std::string("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
}

TEST(hmac_rfc4231) {
    // test case 2
    CHECK_EQ(to_hex(hmac_sha256("Jefe", "what do ya want for nothing?")),
             std::string("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    // test case 6: key longer than the block size
    std::string key(131, '\xaa');
    CHECK_EQ(to_hex(hmac_sha256(key, "Test Using Larger Than Block-Size Key - Hash Key First")),
             std::string("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));
}

TEST(constant_time_compare) {
    CHECK(constant_time_equal("abc", "abc"));
    CHECK(!constant_time_equal("abc", "abd"));
    CHECK(!constant_time_equal("abc", "ab"));
}

// --- glob ------------------------------------------------------------------------

TEST(glob_patterns) {
    CHECK(glob_match("*.log", "app.log"));
    CHECK(!glob_match("*.log", "logs/app.log"));
    CHECK(glob_match("logs/*.log", "logs/app.log"));
    CHECK(glob_match("**/*.log", "a/b/c/app.log"));
    CHECK(glob_match("**/*.log", "app.log"));
    CHECK(glob_match("cache/**", "cache/x/y/z"));
    CHECK(glob_match("file?.txt", "file1.txt"));
    CHECK(!glob_match("file?.txt", "file/.txt"));
    CHECK(!glob_match("*.log", "app.log.gz"));
}

// --- scanning and comparing ------------------------------------------------------

TEST(detects_every_kind_of_change) {
    TempDir d;
    d.write("etc/passwd", "root:x:0:0\n");
    d.write("etc/hosts", "127.0.0.1 localhost\n");
    d.write("bin/tool", "binary");
    d.write("tmp/cache.log", "noise");

    ScanOptions opts;
    opts.excludes = {"*.log"};
    Snapshot before = scan(d.path, opts);
    CHECK_EQ(before.size(), std::size_t(3));

    d.write("etc/passwd", "root:x:0:0\nevil:x:0:0\n");      // modified
    fs::remove(d.path / "etc/hosts");                        // removed
    d.write("etc/cron.d/backdoor", "* * * * * nc -e sh");    // added
    ::chmod((d.path / "bin/tool").c_str(), 04755);           // setuid added
    d.write("tmp/other.log", "still excluded");

    Snapshot after = scan(d.path, opts);
    auto diffs = compare(before, after);

    auto has = [&](Change c, const std::string& path) {
        for (auto& x : diffs) if (x.kind == c && x.path == path) return true;
        return false;
    };
    CHECK(has(Change::Modified, "etc/passwd"));
    CHECK(has(Change::Removed, "etc/hosts"));
    CHECK(has(Change::Added, "etc/cron.d/backdoor"));
    CHECK(has(Change::Permissions, "bin/tool"));
    for (auto& x : diffs) {
        if (x.path == "bin/tool") CHECK(x.detail.find("setuid") != std::string::npos);
        CHECK(x.path.find(".log") == std::string::npos);
    }
}

TEST(identical_trees_have_no_diff) {
    TempDir d;
    for (int i = 0; i < 50; ++i) d.write("dir" + std::to_string(i % 5) + "/f" + std::to_string(i), std::string(i * 100, 'x'));
    ScanOptions opts;
    opts.threads = 4;
    CHECK(compare(scan(d.path, opts), scan(d.path, opts)).empty());
}

TEST(symlink_retarget_is_detected) {
    TempDir d;
    d.write("real", "a");
    d.write("other", "b");
    fs::create_symlink("real", d.path / "link");
    Snapshot before = scan(d.path, {});
    fs::remove(d.path / "link");
    fs::create_symlink("other", d.path / "link");
    auto diffs = compare(before, scan(d.path, {}));
    CHECK_EQ(diffs.size(), std::size_t(1));
    CHECK(diffs[0].detail.find("real -> other") != std::string::npos);
}

// --- baseline file and signature -------------------------------------------------

TEST(baseline_roundtrip_with_tricky_names) {
    TempDir d;
    d.write("name with spaces.txt", "1");
    d.write("unicode/файл.txt", "2");
    Baseline b{d.path.string(), scan(d.path, {})};
    LoadResult r = parse(serialize(b, std::nullopt), std::nullopt);
    CHECK(r.verify == Verify::Unsigned);
    CHECK(r.baseline.files == b.files);
    CHECK_EQ(r.baseline.root, b.root);
}

TEST(signed_baseline_detects_tampering) {
    TempDir d;
    d.write("a", "1");
    Baseline b{d.path.string(), scan(d.path, {})};
    std::string key = "correct horse battery staple";
    std::string text = serialize(b, key);

    CHECK(parse(text, key).verify == Verify::Ok);
    CHECK(parse(text, std::string("wrong key 123456")).verify == Verify::BadSignature);
    CHECK(parse(text, std::nullopt).verify == Verify::MissingKey);

    // an attacker edits the stored hash to hide a change
    std::string forged = text;
    forged[forged.find('\n', forged.find("#root")) + 1] ^= 1;
    CHECK(parse(forged, key).verify == Verify::BadSignature);
}

int main() {
    for (auto& [name, fn] : registry()) {
        int before = failures;
        fn();
        std::cout << (failures == before ? "  ok   " : "  FAIL ") << name << "\n";
    }
    std::cout << registry().size() << " tests, " << failures << " failure(s)\n";
    return failures ? 1 : 0;
}
