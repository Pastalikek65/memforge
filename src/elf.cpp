#include "memforge/elf.hpp"

#include <elf.h>
#include <algorithm>
#include <cstdio>
#include <array>
#include <cstring>
#include <limits>
#include <memory>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace memforge {

namespace {

// -- hash functions ---------------------------------------------------------

u32 gnuHash(const char* name) noexcept {
    u32 h = 5381;
    for (const unsigned char* p = reinterpret_cast<const unsigned char*>(name);
         *p != 0; ++p) {
        h = h * 33U + *p;
    }
    return h;
}

u32 sysvHash(const char* name) noexcept {
    u32 h = 0;
    for (const unsigned char* p = reinterpret_cast<const unsigned char*>(name);
         *p != 0; ++p) {
        h = (h << 4U) + *p;
        const u32 high = h & 0xF0000000U;
        if (high != 0) {
            h ^= high >> 24U;
        }
        h &= ~high;
    }
    return h;
}

// GNU hash table header (contiguous at DT_GNU_HASH).
struct GnuHashHeader {
    u32 nbuckets;
    u32 symoffset;
    u32 bloom_size;   // words (8 bytes each)
    u32 bloom_shift;
};

// SysV hash table header (contiguous at DT_HASH).
struct SysvHashHeader {
    u32 nbucket;
    u32 nchain;
};

template <typename T>
Result<T> readRemoteObject(const ProcessMemory& memory, u64 address) {
    T value{};
    const auto span = std::span<std::byte>(reinterpret_cast<std::byte*>(&value),
                                           sizeof(T));
    const auto r = memory.readExact(address, span);
    if (!r) return Result<T>::fail(r.error());
    return Result<T>::ok(value);
}

}  // namespace

struct ElfImage::Impl {
    const ProcessMemory* memory = nullptr;
    u64 base = 0;

    u64 dynsym = 0;       // DT_SYMTAB
    u64 dynstr = 0;       // DT_STRTAB
    u64 dynstrsz = 0;     // DT_STRSZ
    u64 dynhash_gnu = 0;  // DT_GNU_HASH
    u64 dynhash_sysv = 0; // DT_HASH

    mutable std::unordered_map<std::string, u64> cache;

    // Reads the dynamic symbol |index| and returns:
    //   {found, matched}  — found: symbol exists (defined), matched: name equal
    Result<std::pair<bool, bool>> inspectSymbol(u64 index,
                                                const std::string& name) const {
        const auto sym = readRemoteObject<Elf64_Sym>(
            *memory, dynsym + index * sizeof(Elf64_Sym));
        if (!sym) return Result<std::pair<bool, bool>>::fail(sym.error());
        const Elf64_Sym& s = sym.value();
        if (s.st_shndx == SHN_UNDEF || s.st_value == 0) {
            return Result<std::pair<bool, bool>>::ok({false, false});
        }
        const auto str = readString(s.st_name);
        if (!str) return Result<std::pair<bool, bool>>::fail(str.error());
        return Result<std::pair<bool, bool>>::ok({true, str.value() == name});
    }

    [[nodiscard]] Result<std::string> readString(u64 offset) const {
        const std::size_t maxLen =
            static_cast<std::size_t>(std::min<u64>(dynstrsz != 0 ? dynstrsz : 4096, 4096));
        std::vector<std::byte> buffer(maxLen);
        const auto r = (*memory).read(dynstr + offset, std::span<std::byte>(buffer));
        if (!r || r.value() == 0) {
            return Result<std::string>::fail(makeError("remote strtab read failed"));
        }
        const std::size_t len = ::strnlen(
            reinterpret_cast<const char*>(buffer.data()), r.value());
        return Result<std::string>::ok(
            std::string(reinterpret_cast<const char*>(buffer.data()), len));
    }
};

ElfImage::ElfImage(std::unique_ptr<Impl> impl) : m_impl(std::move(impl)) {}

ElfImage::ElfImage(ElfImage&&) noexcept = default;
ElfImage& ElfImage::operator=(ElfImage&&) noexcept = default;
ElfImage::~ElfImage() = default;

u64 ElfImage::base() const noexcept { return m_impl ? m_impl->base : 0; }

Result<ElfImage> ElfImage::fromRemote(const ProcessMemory& memory, u64 base) {
    auto impl = std::make_unique<Impl>();
    impl->memory = &memory;
    impl->base = base;

    // 1. ELF identity.
    auto ehdr = readRemoteObject<Elf64_Ehdr>(memory, base);
    if (!ehdr) return Result<ElfImage>::fail(ehdr.error());
    const Elf64_Ehdr& h = ehdr.value();

    const std::array<char, 4> magic{static_cast<char>(h.e_ident[EI_MAG0]),
                                    static_cast<char>(h.e_ident[EI_MAG1]),
                                    static_cast<char>(h.e_ident[EI_MAG2]),
                                    static_cast<char>(h.e_ident[EI_MAG3])};
    if (std::memcmp(magic.data(), "\x7f""ELF", 4) != 0) {
        return Result<ElfImage>::fail(makeError("no ELF magic at module base"));
    }
    if (h.e_ident[EI_CLASS] != ELFCLASS64) {
        return Result<ElfImage>::fail(makeError("expected an ELF64 image"));
    }
#if defined(MEMFORGE_ARCH_X86_64)
    constexpr u16 kExpectedMachine = EM_X86_64;
#elif defined(MEMFORGE_ARCH_AARCH64)
    constexpr u16 kExpectedMachine = EM_AARCH64;
#else
#error "no host architecture"
#endif
    if (h.e_machine != kExpectedMachine) {
        return Result<ElfImage>::fail(makeError("unexpected ELF machine type"));
    }
    if (h.e_type != ET_DYN) {
        return Result<ElfImage>::fail(makeError("expected shared object (ET_DYN)"));
    }

    // 2. Program headers.
    std::vector<Elf64_Phdr> phdrs;
    phdrs.reserve(h.e_phnum);
    for (u16 i = 0; i < h.e_phnum; ++i) {
        const u64 off = base + h.e_phoff + static_cast<u64>(i) * h.e_phentsize;
        const auto phdr = readRemoteObject<Elf64_Phdr>(memory, off);
        if (!phdr) return Result<ElfImage>::fail(phdr.error());
        phdrs.push_back(phdr.value());
    }

    // 3. PT_DYNAMIC -> .dynamic table.
    const auto dynPhdr = std::find_if(phdrs.begin(), phdrs.end(),
                                      [](const Elf64_Phdr& p) {
                                          return p.p_type == PT_DYNAMIC;
                                      });
    if (dynPhdr == phdrs.end()) {
        return Result<ElfImage>::fail(makeError("module has no PT_DYNAMIC"));
    }

    const u64 dynBase = base + dynPhdr->p_vaddr;
    const std::size_t dynCount = dynPhdr->p_filesz / sizeof(Elf64_Dyn);
    for (std::size_t i = 0; i < dynCount; ++i) {
        const auto dyn = readRemoteObject<Elf64_Dyn>(
            memory, dynBase + static_cast<u64>(i) * sizeof(Elf64_Dyn));
        if (!dyn) return Result<ElfImage>::fail(dyn.error());
        const Elf64_Dyn& d = dyn.value();
        switch (d.d_tag) {
            case DT_SYMTAB:    impl->dynsym = d.d_un.d_ptr; break;
            case DT_STRTAB:    impl->dynstr = d.d_un.d_ptr; break;
            case DT_STRSZ:     impl->dynstrsz = d.d_un.d_val; break;
            case DT_GNU_HASH:  impl->dynhash_gnu = d.d_un.d_ptr; break;
            case DT_HASH:      impl->dynhash_sysv = d.d_un.d_ptr; break;
            default: break;
        }
    }
    if (impl->dynsym == 0 || impl->dynstr == 0) {
        return Result<ElfImage>::fail(makeError("DT_SYMTAB/DT_STRTAB missing"));
    }

    return Result<ElfImage>::ok(ElfImage(std::move(impl)));
}

std::optional<u64> ElfImage::resolveAddress(const std::string& name) const {
    if (const auto it = m_impl->cache.find(name); it != m_impl->cache.end()) {
        return it->second;
    }

    const ProcessMemory& mem = *m_impl->memory;

    auto foundAt = [&](u64 index) -> std::optional<u64> {
        const auto sym = readRemoteObject<Elf64_Sym>(mem,
            m_impl->dynsym + index * sizeof(Elf64_Sym));
        if (!sym) return std::nullopt;
        const u64 address = m_impl->base + sym.value().st_value;
        m_impl->cache.emplace(name, address);
        return address;
    };

    // ---- GNU hash path ----
    if (m_impl->dynhash_gnu != 0) {
        const auto hdr = readRemoteObject<GnuHashHeader>(mem, m_impl->dynhash_gnu);
        if (hdr) {
            const GnuHashHeader& gh = hdr.value();
            const u64 bloomBase = m_impl->dynhash_gnu + 4U * sizeof(u32);
            const u64 bucketsBase = bloomBase + gh.bloom_size * sizeof(u64);
            const u64 chainsBase = bucketsBase + gh.nbuckets * sizeof(u32);

            const u64 h1 = gnuHash(name.c_str());

            // Bloom probe (glibc semantics): a single word is selected by
            // (h / 64) & (bloom_words - 1), and both bits hashbit1 = h & 63
            // and hashbit2 = (h >> bloom_shift) & 63 must be set in that word.
            if (gh.bloom_size > 0) {
                const u64 wordIndex = (h1 >> 6U) % gh.bloom_size;
                const auto word = readRemoteObject<u64>(
                    mem, bloomBase + wordIndex * sizeof(u64));
                if (!word) return std::nullopt;
                const u64 hashbit1 = h1 & 63U;
                const u64 hashbit2 = (h1 >> (gh.bloom_shift % 64U)) & 63U;
                if (((word.value() >> hashbit1) & (word.value() >> hashbit2) & 1U) == 0) {
                    return std::nullopt;
                }
            }

            const u64 bucketIndex = h1 % gh.nbuckets;
            const auto bucket = readRemoteObject<u32>(mem,
                bucketsBase + bucketIndex * sizeof(u32));
            if (!bucket) return std::nullopt;
            u64 symbol = bucket.value();
            if (symbol < gh.symoffset) return std::nullopt;

            while (symbol <= std::numeric_limits<u32>::max()) {
                const auto chain = readRemoteObject<u32>(
                    mem, chainsBase + (symbol - gh.symoffset) * sizeof(u32));
                if (!chain) return std::nullopt;
                const u32 c = chain.value();

                if ((c | 1U) == (static_cast<u32>(h1) | 1U)) {
                    const auto insp = m_impl->inspectSymbol(symbol, name);
                    if (!insp) return std::nullopt;
                    if (insp.value().first && insp.value().second) {
                        return foundAt(symbol);
                    }
                    if (!insp.value().first) return std::nullopt;
                }
                if ((c & 1U) != 0) break;   // last element of the chain
                ++symbol;
            }
            return std::nullopt;
        }
    }

    // ---- SysV hash path ----
    if (m_impl->dynhash_sysv != 0) {
        const auto hdr = readRemoteObject<SysvHashHeader>(mem, m_impl->dynhash_sysv);
        if (hdr) {
            const SysvHashHeader& sh = hdr.value();
            const u64 bucketsBase = m_impl->dynhash_sysv + 2U * sizeof(u32);

            const u32 h = sysvHash(name.c_str());
            const auto bucket = readRemoteObject<u32>(
                mem, bucketsBase + static_cast<u64>(h % sh.nbucket) * sizeof(u32));
            if (!bucket) return std::nullopt;
            u64 sym = bucket.value();
            while (sym < sh.nchain) {
                const auto insp = m_impl->inspectSymbol(sym, name);
                if (!insp) return std::nullopt;
                if (insp.value().first && insp.value().second) {
                    return foundAt(sym);
                }
                ++sym;
            }
        }
    }

    return std::nullopt;
}

}  // namespace memforge