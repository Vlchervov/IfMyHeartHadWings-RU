#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;

struct Entry {
    std::string name_utf16le;
    std::vector<std::uint8_t> data;
    std::uint32_t size = 0, offset = 0;
};

static std::vector<std::uint8_t> read_file(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("Cannot open: " + p.string());
    f.seekg(0, std::ios::end);
    auto n = f.tellg();
    if (n < 0) throw std::runtime_error("Cannot determine size: " + p.string());
    f.seekg(0);
    std::vector<std::uint8_t> b((size_t)n);
    if (!b.empty() && !f.read((char*)b.data(), (std::streamsize)b.size()))
        throw std::runtime_error("Cannot read: " + p.string());
    return b;
}

static void write_file(const fs::path& p, const std::vector<std::uint8_t>& b) {
    std::ofstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("Cannot create: " + p.string());
    if (!b.empty()) f.write((const char*)b.data(), (std::streamsize)b.size());
    if (!f) throw std::runtime_error("Write failed: " + p.string());
}

static std::uint32_t u32(const std::vector<std::uint8_t>& b, size_t p) {
    if (p + 4 > b.size()) throw std::runtime_error("Unexpected end of ARC header.");
    return uint32_t(b[p]) | (uint32_t(b[p + 1]) << 8) |
           (uint32_t(b[p + 2]) << 16) | (uint32_t(b[p + 3]) << 24);
}

static void put32(std::vector<std::uint8_t>& b, uint32_t v) {
    for (int i = 0; i < 4; i++) b.push_back(uint8_t(v >> (8 * i)));
}

static std::string lower(std::string s) {
    for (char& c : s) if (c >= 'A' && c <= 'Z') c = char(c - 'A' + 'a');
    return s;
}

static std::string entry_name(const std::string& raw) {
    std::string s;
    for (size_t i = 0; i + 1 < raw.size(); i += 2) {
        unsigned char c = raw[i], hi = raw[i + 1];
        if (c == 0 && hi == 0) break;
        if (hi != 0 || c < 32 || c > 126)
            throw std::runtime_error("Non-ASCII resource name; refusing ambiguous replacement.");
        s.push_back((char)c);
    }
    return s;
}

struct Arc {
    uint32_t count = 0, first_value = 0, first_reserved = 0;
    std::vector<Entry> e;
};

static Arc parse(const std::vector<uint8_t>& b) {
    if (b.size() < 16) throw std::runtime_error("File too small for supported ARC format.");
    Arc a;
    a.count = u32(b, 0);
    if (!a.count || a.count > 10000) throw std::runtime_error("Unexpected ARC entry count.");
    size_t p = 4;
    a.e.reserve(a.count);
    for (uint32_t i = 0; i < a.count; i++) {
        Entry e;
        if (i == 0) {
            a.first_value = u32(b, p);
            e.size = u32(b, p + 4);
            a.first_reserved = u32(b, p + 8);
            p += 12;
        } else {
            e.size = u32(b, p);
            e.offset = u32(b, p + 4);
            p += 8;
        }
        size_t st = p;
        bool end = false;
        while (p + 1 < b.size()) {
            if (!b[p] && !b[p + 1]) { p += 2; end = true; break; }
            p += 2;
        }
        if (!end) throw std::runtime_error("Unterminated UTF-16LE resource name.");
        e.name_utf16le.assign((const char*)b.data() + st, p - st);
        (void)entry_name(e.name_utf16le);
        a.e.push_back(std::move(e));
    }
    if (a.first_value != p - 8) throw std::runtime_error("Unsupported ARC header/table layout.");
    uint64_t total = 0;
    for (size_t i = 0; i < a.e.size(); i++) {
        if (i && a.e[i].offset != total)
            throw std::runtime_error("Non-contiguous ARC payload; refusing unsafe rebuild.");
        total += a.e[i].size;
        if (total > b.size()) throw std::runtime_error("ARC payload sizes exceed file size.");
    }
    if (p + total != b.size())
        throw std::runtime_error("Unexpected trailing data or inconsistent ARC sizes.");
    size_t q = p;
    for (auto& e : a.e) {
        e.data.assign(b.begin() + q, b.begin() + q + e.size);
        q += e.size;
    }
    return a;
}

static std::vector<uint8_t> build(const Arc& a) {
    std::vector<uint8_t> o;
    put32(o, a.count);
    uint64_t off = 0;
    for (size_t i = 0; i < a.e.size(); i++) {
        const auto& e = a.e[i];
        if (e.data.size() > UINT32_MAX) throw std::runtime_error("Resource exceeds 4 GiB.");
        uint32_t sz = (uint32_t)e.data.size();
        if (!i) {
            put32(o, a.first_value);
            put32(o, sz);
            put32(o, a.first_reserved);
        } else {
            if (off > UINT32_MAX) throw std::runtime_error("ARC offset exceeds 32-bit range.");
            put32(o, sz);
            put32(o, (uint32_t)off);
        }
        o.insert(o.end(), e.name_utf16le.begin(), e.name_utf16le.end());
        off += sz;
    }
    for (const auto& e : a.e) o.insert(o.end(), e.data.begin(), e.data.end());
    return o;
}

static std::string trim(std::string s) {
    const char* ws = " \t\r\n";
    size_t first = s.find_first_not_of(ws);
    if (first == std::string::npos) return {};
    size_t last = s.find_last_not_of(ws);
    return s.substr(first, last - first + 1);
}

struct Replacement {
    std::string target;
    fs::path file;
};

// Manifest format: TARGET_ENTRY_NAME|REPLACEMENT_FILE_PATH
// Relative replacement paths are resolved from the manifest's directory.
static std::vector<Replacement> read_manifest(const fs::path& manifest) {
    std::ifstream f(manifest);
    if (!f) throw std::runtime_error("Cannot open manifest: " + manifest.string());

    std::vector<Replacement> items;
    std::string line;
    size_t line_no = 0;
    while (std::getline(f, line)) {
        ++line_no;
        if (line_no == 1 && line.size() >= 3 &&
            (unsigned char)line[0] == 0xEF && (unsigned char)line[1] == 0xBB &&
            (unsigned char)line[2] == 0xBF) line.erase(0, 3);
        line = trim(line);
        if (line.empty() || line[0] == '#') continue;

        size_t sep = line.find('|');
        if (sep == std::string::npos || line.find('|', sep + 1) != std::string::npos)
            throw std::runtime_error("Invalid manifest line " + std::to_string(line_no) +
                                     ": expected TARGET_ENTRY_NAME|FILE_PATH");
        std::string target = trim(line.substr(0, sep));
        std::string file = trim(line.substr(sep + 1));
        if (target.empty() || file.empty())
            throw std::runtime_error("Empty target or file path in manifest line " +
                                     std::to_string(line_no));

        fs::path replacement_path(file);
        if (replacement_path.is_relative()) replacement_path = manifest.parent_path() / replacement_path;
        items.push_back({lower(target), replacement_path.lexically_normal()});
    }
    if (items.empty()) throw std::runtime_error("Manifest contains no replacement entries.");

    for (size_t i = 0; i < items.size(); ++i) {
        for (size_t j = i + 1; j < items.size(); ++j) {
            if (items[i].target == items[j].target)
                throw std::runtime_error("Duplicate target in manifest: " + items[i].target);
        }
    }
    return items;
}

static void replace_one(Arc& a, const fs::path& file, const std::string& target) {
    auto bytes = read_file(file);
    size_t found = 0;
    for (auto& e : a.e) {
        if (lower(entry_name(e.name_utf16le)) == lower(target)) {
            e.data = bytes;
            ++found;
        }
    }
    if (found != 1)
        throw std::runtime_error("Target entry must match exactly once; matches=" +
                                 std::to_string(found) + "; requested=" + target);
}

static void print_usage() {
    std::cout <<
        "Safe ARC Packer Universal (for inspected UTF-16LE ARC layout)\n\n"
        "Usage:\n"
        "  safe_arc_packer.exe INPUT.arc OUTPUT.arc [REPLACEMENT_FILE [TARGET_ENTRY_NAME]]\n"
        "  safe_arc_packer.exe INPUT.arc OUTPUT.arc --manifest MANIFEST.txt\n"
        "\n"
        "If TARGET_ENTRY_NAME is omitted, the replacement file basename is used.\n"
        "Manifest format (one replacement per line):\n"
        "  TARGET_ENTRY_NAME|REPLACEMENT_FILE_PATH\n"
        "Lines starting with # and empty lines are ignored. Relative file paths\n"
        "are resolved relative to the manifest file.\n\n"
        "Examples:\n"
        "  safe_arc_packer.exe Rio.arc Rio_RU.arc --manifest replacements.txt\n"
        "  safe_arc_packer.exe SysGraphic.arc test.arc new_resource.bin Sys_ConfigP1.pna\n"
        "  safe_arc_packer.exe SysGraphic.arc list.arc\n";
}

int main(int argc, char** argv) {
    try {
        if (argc < 3 || argc > 5) { print_usage(); return 0; }

        fs::path in = argv[1], out = argv[2];
        if (fs::absolute(in) == fs::absolute(out))
            throw std::runtime_error("Input and output paths must differ.");
        if (fs::exists(out))
            throw std::runtime_error("Output already exists; choose a new filename.");

        auto raw = read_file(in);
        Arc a = parse(raw);
        bool did_replace = false;
        size_t replacements_done = 0;

        if (argc >= 4) {
            if (std::string(argv[3]) == "--manifest") {
                if (argc != 5) throw std::runtime_error("--manifest requires a manifest file path.");
                fs::path manifest = argv[4];
                auto items = read_manifest(manifest);
                // Validate and load all replacement files before modifying archive entries.
                std::vector<std::vector<std::uint8_t>> replacement_data;
                replacement_data.reserve(items.size());
                for (const auto& item : items) replacement_data.push_back(read_file(item.file));

                for (size_t n = 0; n < items.size(); ++n) {
                    size_t found = 0;
                    for (auto& e : a.e) {
                        if (lower(entry_name(e.name_utf16le)) == items[n].target) {
                            e.data = replacement_data[n];
                            ++found;
                        }
                    }
                    if (found != 1)
                        throw std::runtime_error("Manifest target must match exactly once; matches=" +
                            std::to_string(found) + "; requested=" + items[n].target);
                }
                did_replace = true;
                replacements_done = items.size();
            } else {
                fs::path repl = argv[3];
                std::string target = argc == 5 ? argv[4] : repl.filename().string();
                replace_one(a, repl, target);
                did_replace = true;
                replacements_done = 1;
            }
        } else {
            std::cout << "Resources (" << a.e.size() << "):\n";
            for (const auto& e : a.e)
                std::cout << "  " << entry_name(e.name_utf16le) << "  " << e.data.size() << " bytes\n";
        }

        auto built = build(a);
        Arc check = parse(built);
        if (check.e.size() != a.e.size())
            throw std::runtime_error("Internal verification failed: entry count changed.");
        for (size_t i = 0; i < a.e.size(); i++) {
            if (check.e[i].name_utf16le != a.e[i].name_utf16le || check.e[i].data != a.e[i].data)
                throw std::runtime_error("Internal verification failed at entry " +
                                         entry_name(a.e[i].name_utf16le));
        }
        if (!did_replace && built != raw)
            throw std::runtime_error("Round-trip test failed: output differs from input.");

        write_file(out, built);
        std::cout << "ARC build successful. Entries preserved: " << check.e.size()
                  << ". Output: " << out.string() << "\n";
        if (did_replace)
            std::cout << "Replacements verified: " << replacements_done << "\n";
        else
            std::cout << "Round-trip exact: YES\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "ERROR: " << e.what() << "\n";
        return 1;
    }
}
