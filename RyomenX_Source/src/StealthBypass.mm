#include "StealthBypass.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdint.h>
#include <string>

#if defined(__APPLE__)
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>

#import <dlfcn.h>
#import <errno.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <mach/mach.h>
#import <stdio.h>
#import <stdlib.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <sys/types.h>
#import <unistd.h>

// <sys/ptrace.h> is not shipped in the iPhoneOS SDK; declare the libsystem symbol directly.
extern "C" int ptrace(int request, pid_t pid, caddr_t addr, int data);

// Optional dyld helper (iOS 13+). Weakly imported so a missing symbol cannot prevent launch.
extern "C" const void* _dyld_get_shared_cache_range(size_t* length) __attribute__((weak_import));

#ifndef PT_DENY_ATTACH
#define PT_DENY_ATTACH 31
#endif
#endif

namespace RyomenX {
namespace StealthBypass {

static std::atomic<bool> s_hooks_installed{false};
static std::atomic<bool> s_stealth_active{false};
static std::atomic<std::size_t> s_hook_count{0};
static std::string s_custom_idfv;

#if defined(__APPLE__)

// -----------------------------------------------------------------------------
// Detection signatures recovered from the target binary (__TEXT.__cstring)
// -----------------------------------------------------------------------------
static const char* const kBannedPathTokens[] = {
    "cydia", "sileo", "zebra", "filza", "flyjb", "mobilesubstrate",
    "cydiasubstrate", "preferencebundles", "preferenceloader", "blackra1n",
    "fakecarrier", "intelliscreen", "mxtube", "rockapp", "sbsettings",
    "winterboard", "/bin/bash", "/bin/sh", "/etc/apt", "/etc/ssh",
    "/private/var/lib/apt", "/private/var/lib/cydia", "/private/var/stash",
    "/private/var/jb", "/var/jb", "frida", "cycript", "libsubstitute",
    "substrate", "libhooker", "tweakinject", "libellekit", "ellekit",
    "ryomenx.dylib", "rosauthhook.dylib", "dynamiclibraries", ".deb",
    "undecimus", "taurine", "activator", "checkra1n", "trollstore",
    "dpkg", "apt-get", "sshd", "gdb", "lldb", "valgrind"
};

static const char* const kBannedImageTokens[] = {
    "frida", "cycript", "substrate", "libsubstitute", "libhooker",
    "tweakinject", "ellekit", "flyjb", "ryomenx.dylib", "rosauthhook.dylib",
    "cydia", "sileo", "zebra", "filza", "trollstore"
};

static const char* const kBannedUrlSchemes[] = {
    "cydia", "sileo", "zbra", "zebra", "filza", "undecimus",
    "taurine", "activator", "checkra1n", "trollstore", "flyjb",
    "blackra1n", "apt", "cycript"
};

static bool ContainsIgnoreCase(const char* haystack, const char* needle) {
    if (!haystack || !needle || !*needle) return false;
    const size_t hlen = std::strlen(haystack);
    const size_t nlen = std::strlen(needle);
    if (nlen > hlen) return false;
    for (size_t i = 0; i <= hlen - nlen; ++i) {
        size_t j = 0;
        for (; j < nlen; ++j) {
            char a = haystack[i + j];
            char b = needle[j];
            if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = static_cast<char>(b - 'A' + 'a');
            if (a != b) break;
        }
        if (j == nlen) return true;
    }
    return false;
}

template <size_t N>
static bool MatchesAny(const std::string& text, const char* const (&list)[N]) {
    if (text.empty()) return false;
    const char* cstr = text.c_str();
    for (size_t i = 0; i < N; ++i) {
        if (ContainsIgnoreCase(cstr, list[i])) return true;
    }
    return false;
}

static bool IsBlockedNSString(NSString* value) {
    if (!value || ![value isKindOfClass:[NSString class]]) return false;
    return IsSuspiciousIdentifier(std::string(value.UTF8String ? value.UTF8String : ""));
}

// -----------------------------------------------------------------------------
// fishhook-style lazy / non-lazy symbol pointer rebinding (arm64 Mach-O)
// -----------------------------------------------------------------------------
enum ERebindSlot {
    kAccess = 0,
    kStat,
    kLstat,
    kFopen,
    kFork,
    kPtrace,
    kSysctl,
    kSysctlByName,
    kDlopen,
    kDladdr,
    kGetenv,
    kDyldGetImageName,
    kRebindSlotCount
};

struct RebindEntry {
    const char* name;
    void* replacement;
    void** original;
};

static void* g_orig[kRebindSlotCount] = {};

static int hooked_access(const char* path, int mode);
static int hooked_stat(const char* path, struct stat* buf);
static int hooked_lstat(const char* path, struct stat* buf);
static FILE* hooked_fopen(const char* path, const char* mode);
static pid_t hooked_fork(void);
static int hooked_ptrace(int request, pid_t pid, caddr_t addr, int data);
static int hooked_sysctl(int* name, u_int namelen, void* oldp, size_t* oldlenp,
                         void* newp, size_t newlen);
static int hooked_sysctlbyname(const char* name, void* oldp, size_t* oldlenp,
                               void* newp, size_t newlen);
static void* hooked_dlopen(const char* path, int mode);
static int hooked_dladdr(const void* addr, Dl_info* info);
static char* hooked_getenv(const char* name);
static const char* hooked_dyld_get_image_name(uint32_t index);

static const RebindEntry kRebinds[kRebindSlotCount] = {
    {"access",               reinterpret_cast<void*>(&hooked_access),             &g_orig[kAccess]},
    {"stat",                 reinterpret_cast<void*>(&hooked_stat),               &g_orig[kStat]},
    {"lstat",                reinterpret_cast<void*>(&hooked_lstat),              &g_orig[kLstat]},
    {"fopen",                reinterpret_cast<void*>(&hooked_fopen),              &g_orig[kFopen]},
    {"fork",                 reinterpret_cast<void*>(&hooked_fork),               &g_orig[kFork]},
    {"ptrace",               reinterpret_cast<void*>(&hooked_ptrace),             &g_orig[kPtrace]},
    {"sysctl",               reinterpret_cast<void*>(&hooked_sysctl),             &g_orig[kSysctl]},
    {"sysctlbyname",         reinterpret_cast<void*>(&hooked_sysctlbyname),       &g_orig[kSysctlByName]},
    {"dlopen",               reinterpret_cast<void*>(&hooked_dlopen),             &g_orig[kDlopen]},
    {"dladdr",               reinterpret_cast<void*>(&hooked_dladdr),             &g_orig[kDladdr]},
    {"getenv",               reinterpret_cast<void*>(&hooked_getenv),             &g_orig[kGetenv]},
    {"_dyld_get_image_name", reinterpret_cast<void*>(&hooked_dyld_get_image_name), &g_orig[kDyldGetImageName]}
};

static void RebindSlot(uintptr_t slot_addr, uint32_t sym_index,
                       const struct nlist_64* nlist, uint32_t nsyms,
                       const char* strtab, uint32_t strsize) {
    if (!nlist || sym_index >= nsyms) return;

    const uint32_t strx = nlist[sym_index].n_un.n_strx;
    if (strx == 0 || strx >= strsize) return;
    const char* symbol = strtab + strx;
    if (symbol[0] == '_') ++symbol; // Mach-O stores a leading underscore

    for (size_t b = 0; b < kRebindSlotCount; ++b) {
        if (std::strcmp(symbol, kRebinds[b].name) != 0) continue;

        void** slot = reinterpret_cast<void**>(slot_addr);
        if (*kRebinds[b].original == nullptr) {
            *kRebinds[b].original = *slot;
        }

        // __DATA / __DATA_CONST symbol pointer pages may be copy-on-write protected.
        const vm_address_t page = reinterpret_cast<vm_address_t>(slot) & ~static_cast<vm_address_t>(vm_page_size - 1);
        vm_protect(mach_task_self(), page, static_cast<vm_size_t>(vm_page_size), false,
                   VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
        *slot = kRebinds[b].replacement;
        ++s_hook_count;
        break;
    }
}

static void RebindAllImages() {
    const void* shared_cache_start = nullptr;
    size_t shared_cache_len = 0;
    if (_dyld_get_shared_cache_range) {
        shared_cache_start = _dyld_get_shared_cache_range(&shared_cache_len);
    }

    const uint32_t image_count = _dyld_image_count();
    for (uint32_t img = 0; img < image_count; ++img) {
        const auto* header = reinterpret_cast<const struct mach_header_64*>(_dyld_get_image_header(img));
        if (!header || header->magic != MH_MAGIC_64) continue;

        // Only patch the main executable, injected dylibs, and embedded frameworks.
        // System libraries inside the dyld shared cache are pre-bound and should not be touched.
        if (shared_cache_start && shared_cache_len) {
            const uintptr_t h = reinterpret_cast<uintptr_t>(header);
            const uintptr_t cache_begin = reinterpret_cast<uintptr_t>(shared_cache_start);
            if (h >= cache_begin && h < cache_begin + shared_cache_len) continue;
        }

        const intptr_t slide = _dyld_get_image_vmaddr_slide(img);

        struct symtab_command* symtab = nullptr;
        struct dysymtab_command* dysymtab = nullptr;
        const struct segment_command_64* linkedit_seg = nullptr;
        uintptr_t la_addr = 0, nl_addr = 0;
        uint32_t la_size = 0, nl_size = 0;
        uint32_t la_indirect = 0xffffffffu, nl_indirect = 0xffffffffu;

        uintptr_t cmd = reinterpret_cast<uintptr_t>(header) + sizeof(struct mach_header_64);
        for (uint32_t c = 0; c < header->ncmds; ++c) {
            const auto* lc = reinterpret_cast<const struct load_command*>(cmd);
            if (lc->cmd == LC_SEGMENT_64) {
                const auto* seg = reinterpret_cast<const struct segment_command_64*>(lc);
                if (std::strcmp(seg->segname, "__LINKEDIT") == 0) {
                    linkedit_seg = seg;
                }
                const auto* sect = reinterpret_cast<const struct section_64*>(seg + 1);
                for (uint32_t s = 0; s < seg->nsects; ++s, ++sect) {
                    if (std::strcmp(sect->segname, "__DATA") != 0 &&
                        std::strcmp(sect->segname, "__DATA_CONST") != 0) continue;
                    if (std::strcmp(sect->sectname, "__la_symbol_ptr") == 0) {
                        la_addr = static_cast<uintptr_t>(slide) + sect->addr;
                        la_size = sect->size;
                        la_indirect = sect->reserved1;
                    } else if (std::strcmp(sect->sectname, "__nl_symbol_ptr") == 0) {
                        nl_addr = static_cast<uintptr_t>(slide) + sect->addr;
                        nl_size = sect->size;
                        nl_indirect = sect->reserved1;
                    }
                }
            } else if (lc->cmd == LC_SYMTAB) {
                symtab = reinterpret_cast<struct symtab_command*>(cmd);
            } else if (lc->cmd == LC_DYSYMTAB) {
                dysymtab = reinterpret_cast<struct dysymtab_command*>(cmd);
            }
            cmd += lc->cmdsize;
        }

        if (!symtab || !dysymtab || !linkedit_seg) continue;
        if (symtab->symoff == 0 || symtab->stroff == 0 || symtab->nsyms == 0) continue;

        // Correct file-offset -> virtual-address translation. This matters for
        // dyld shared cache images where slide == 0 and symoff is cache-relative.
        const uintptr_t linkedit_base = static_cast<uintptr_t>(slide)
            + static_cast<uintptr_t>(linkedit_seg->vmaddr)
            - static_cast<uintptr_t>(linkedit_seg->fileoff);

        const auto* nlist = reinterpret_cast<const struct nlist_64*>(linkedit_base + symtab->symoff);
        const char* strtab = reinterpret_cast<const char*>(linkedit_base + symtab->stroff);
        const uint32_t* indirect_table = dysymtab->nindirectsyms
            ? reinterpret_cast<const uint32_t*>(linkedit_base + dysymtab->indirectsymoff)
            : nullptr;

        auto rebind_section = [&](uintptr_t base, uint32_t size, uint32_t indirect_base) {
            if (!base || !size || indirect_base == 0xffffffffu || !indirect_table) return;
            const uint32_t count = size / static_cast<uint32_t>(sizeof(void*));
            for (uint32_t i = 0; i < count; ++i) {
                const uint32_t table_index = indirect_base + i;
                if (table_index >= dysymtab->nindirectsyms) break;
                RebindSlot(base + i * sizeof(void*), indirect_table[table_index],
                           nlist, symtab->nsyms, strtab, symtab->strsize);
            }
        };

        rebind_section(la_addr, la_size, la_indirect);
        rebind_section(nl_addr, nl_size, nl_indirect);
    }
}

// -----------------------------------------------------------------------------
// C runtime hooks: file probes, debugger/instrumentation checks, dylib enumeration
// -----------------------------------------------------------------------------
static int hooked_access(const char* path, int mode) {
    if (path && IsSuspiciousIdentifier(std::string(path))) {
        errno = ENOENT;
        return -1;
    }
    using Fn = int (*)(const char*, int);
    return g_orig[kAccess] ? reinterpret_cast<Fn>(g_orig[kAccess])(path, mode) : -1;
}

static int hooked_stat(const char* path, struct stat* buf) {
    if (path && IsSuspiciousIdentifier(std::string(path))) {
        if (buf) std::memset(buf, 0, sizeof(struct stat));
        errno = ENOENT;
        return -1;
    }
    using Fn = int (*)(const char*, struct stat*);
    return g_orig[kStat] ? reinterpret_cast<Fn>(g_orig[kStat])(path, buf) : -1;
}

static int hooked_lstat(const char* path, struct stat* buf) {
    if (path && IsSuspiciousIdentifier(std::string(path))) {
        if (buf) std::memset(buf, 0, sizeof(struct stat));
        errno = ENOENT;
        return -1;
    }
    using Fn = int (*)(const char*, struct stat*);
    return g_orig[kLstat] ? reinterpret_cast<Fn>(g_orig[kLstat])(path, buf) : -1;
}

static FILE* hooked_fopen(const char* path, const char* mode) {
    if (path && IsSuspiciousIdentifier(std::string(path))) {
        errno = ENOENT;
        return nullptr;
    }
    using Fn = FILE* (*)(const char*, const char*);
    return g_orig[kFopen] ? reinterpret_cast<Fn>(g_orig[kFopen])(path, mode) : nullptr;
}

static pid_t hooked_fork(void) {
    // Anti-instrumentation / anti-fork probe neutralization.
    errno = EPERM;
    return -1;
}

static int hooked_ptrace(int request, pid_t pid, caddr_t addr, int data) {
    using Fn = int (*)(int, pid_t, caddr_t, int);
    if (request == PT_DENY_ATTACH) {
        // Games often treat a failing PT_DENY_ATTACH as "debugger present".
        return 0;
    }
    return g_orig[kPtrace] ? reinterpret_cast<Fn>(g_orig[kPtrace])(request, pid, addr, data) : -1;
}

static void ScrubTraceFlag(void* oldp, size_t* oldlenp) {
#if defined(P_TRACED)
    if (oldp && oldlenp && *oldlenp >= sizeof(struct kinfo_proc)) {
        auto* info = static_cast<struct kinfo_proc*>(oldp);
        info->kp_proc.p_flag &= ~static_cast<int>(P_TRACED);
    }
#else
    (void)oldp;
    (void)oldlenp;
#endif
}

static int hooked_sysctl(int* name, u_int namelen, void* oldp, size_t* oldlenp,
                         void* newp, size_t newlen) {
    using Fn = int (*)(int*, u_int, void*, size_t*, void*, size_t);
    const int result = g_orig[kSysctl]
        ? reinterpret_cast<Fn>(g_orig[kSysctl])(name, namelen, oldp, oldlenp, newp, newlen)
        : -1;

    if (result == 0 && name && namelen >= 3 &&
        name[0] == CTL_KERN && name[1] == KERN_PROC &&
        (name[2] == KERN_PROC_PID || name[2] == KERN_PROC_ALL)) {
        ScrubTraceFlag(oldp, oldlenp);
    }
    return result;
}

static int hooked_sysctlbyname(const char* name, void* oldp, size_t* oldlenp,
                               void* newp, size_t newlen) {
    using Fn = int (*)(const char*, void*, size_t*, void*, size_t);
    const int result = g_orig[kSysctlByName]
        ? reinterpret_cast<Fn>(g_orig[kSysctlByName])(name, oldp, oldlenp, newp, newlen)
        : -1;

    if (result == 0 && name && std::strncmp(name, "kern.proc.", 10) == 0) {
        ScrubTraceFlag(oldp, oldlenp);
    }
    return result;
}

static void* hooked_dlopen(const char* path, int mode) {
    if (path && IsSuspiciousIdentifier(std::string(path))) {
        errno = ENOENT;
        return nullptr;
    }
    using Fn = void* (*)(const char*, int);
    return g_orig[kDlopen] ? reinterpret_cast<Fn>(g_orig[kDlopen])(path, mode) : nullptr;
}

static int hooked_dladdr(const void* addr, Dl_info* info) {
    using Fn = int (*)(const void*, Dl_info*);
    const int result = g_orig[kDladdr]
        ? reinterpret_cast<Fn>(g_orig[kDladdr])(addr, info)
        : 0;
    if (result != 0 && info) {
        if (info->dli_fname && IsSuspiciousIdentifier(std::string(info->dli_fname))) {
            info->dli_fname = "/System/Library/Frameworks/Foundation.framework/Foundation";
        }
        if (info->dli_sname && IsSuspiciousIdentifier(std::string(info->dli_sname))) {
            info->dli_sname = nullptr;
        }
    }
    return result;
}

static char* hooked_getenv(const char* name) {
    if (name) {
        const std::string var(name);
        if (ContainsIgnoreCase(name, "DYLD_INSERT_LIBRARIES") ||
            ContainsIgnoreCase(name, "DYLD_LIBRARY_PATH") ||
            ContainsIgnoreCase(name, "DYLD_FORCE_FLAT_NAMESPACE") ||
            ContainsIgnoreCase(name, "DYLD_IMAGE_SUFFIX") ||
            MatchesAny(var, kBannedImageTokens)) {
            return nullptr;
        }
    }
    using Fn = char* (*)(const char*);
    return g_orig[kGetenv] ? reinterpret_cast<Fn>(g_orig[kGetenv])(name) : nullptr;
}

static const char* hooked_dyld_get_image_name(uint32_t index) {
    using Fn = const char* (*)(uint32_t);
    const char* name = g_orig[kDyldGetImageName]
        ? reinterpret_cast<Fn>(g_orig[kDyldGetImageName])(index)
        : nullptr;
    if (name && IsSuspiciousIdentifier(std::string(name))) {
        // Return a legitimate system dylib path instead of exposing tweak/injected images.
        return "/System/Library/Frameworks/Foundation.framework/Foundation";
    }
    return name;
}

// -----------------------------------------------------------------------------
// Objective-C hooks: NSFileManager, UIApplication, UIDevice
// -----------------------------------------------------------------------------
static NSUUID* (*orig_identifierForVendor)(id, SEL) = nullptr;
static BOOL (*orig_fileExistsAtPath)(id, SEL, NSString*) = nullptr;
static BOOL (*orig_fileExistsIsDirectory)(id, SEL, NSString*, BOOL*) = nullptr;
static NSDictionary* (*orig_attributesOfItemAtPath)(id, SEL, NSString*, NSError* __autoreleasing*) = nullptr;
static NSArray* (*orig_contentsOfDirectoryAtPath)(id, SEL, NSString*, NSError* __autoreleasing*) = nullptr;
static NSArray* (*orig_subpathsOfDirectoryAtPath)(id, SEL, NSString*, NSError* __autoreleasing*) = nullptr;
static BOOL (*orig_isReadableFileAtPath)(id, SEL, NSString*) = nullptr;
static BOOL (*orig_isWritableFileAtPath)(id, SEL, NSString*) = nullptr;
static BOOL (*orig_isExecutableFileAtPath)(id, SEL, NSString*) = nullptr;
static BOOL (*orig_isDeletableFileAtPath)(id, SEL, NSString*) = nullptr;
static BOOL (*orig_canOpenURL)(id, SEL, NSURL*) = nullptr;

template <typename Fn>
static BOOL SwizzleIMP(Class cls, SEL selector, void* replacement, Fn* original) {
    Method method = class_getInstanceMethod(cls, selector);
    if (!method) return NO;
    *original = reinterpret_cast<Fn>(method_getImplementation(method));
    method_setImplementation(method, reinterpret_cast<IMP>(replacement));
    ++s_hook_count;
    return YES;
}

static NSUUID* SpoofedUUID() {
    if (!s_custom_idfv.empty()) {
        NSString* uuid_str = [NSString stringWithUTF8String:s_custom_idfv.c_str()];
        NSUUID* custom_uuid = [[NSUUID alloc] initWithUUIDString:uuid_str];
        if (custom_uuid) return custom_uuid;
    }
    NSUserDefaults* defaults = [NSUserDefaults standardUserDefaults];
    NSString* saved = [defaults stringForKey:@"RyomenX.SpoofedIDFV"];
    if (!saved) {
        saved = [defaults stringForKey:@"RyomenX_Spoofed_IDFV_Key"];
    }
    if (saved) {
        NSUUID* saved_uuid = [[NSUUID alloc] initWithUUIDString:saved];
        if (saved_uuid) return saved_uuid;
    }
    return orig_identifierForVendor ? orig_identifierForVendor([UIDevice currentDevice], @selector(identifierForVendor)) : nil;
}

static NSUUID* hooked_identifierForVendor(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return SpoofedUUID();
}

static BOOL hooked_fileExistsAtPath(id self, SEL _cmd, NSString* path) {
    if (IsBlockedNSString(path)) return NO;
    return orig_fileExistsAtPath ? orig_fileExistsAtPath(self, _cmd, path) : NO;
}

static BOOL hooked_fileExistsAtPathIsDirectory(id self, SEL _cmd, NSString* path, BOOL* isDir) {
    if (IsBlockedNSString(path)) {
        if (isDir) *isDir = NO;
        return NO;
    }
    return orig_fileExistsIsDirectory ? orig_fileExistsIsDirectory(self, _cmd, path, isDir) : NO;
}

static NSDictionary* hooked_attributesOfItemAtPath(id self, SEL _cmd, NSString* path, NSError* __autoreleasing* error) {
    if (IsBlockedNSString(path)) {
        if (error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileNoSuchFileError userInfo:nil];
        return nil;
    }
    return orig_attributesOfItemAtPath ? orig_attributesOfItemAtPath(self, _cmd, path, error) : nil;
}

static NSArray* FilterSuspiciousEntries(NSArray* entries) {
    if (!entries || entries.count == 0) return entries;
    NSMutableArray* clean = [NSMutableArray arrayWithCapacity:entries.count];
    for (id entry in entries) {
        if ([entry isKindOfClass:[NSString class]] && !IsBlockedNSString(entry)) {
            [clean addObject:entry];
        }
    }
    return clean;
}

static NSArray* hooked_contentsOfDirectoryAtPath(id self, SEL _cmd, NSString* path, NSError* __autoreleasing* error) {
    if (IsBlockedNSString(path)) {
        if (error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileNoSuchFileError userInfo:nil];
        return nil;
    }
    NSArray* result = orig_contentsOfDirectoryAtPath ? orig_contentsOfDirectoryAtPath(self, _cmd, path, error) : nil;
    return FilterSuspiciousEntries(result);
}

static NSArray* hooked_subpathsOfDirectoryAtPath(id self, SEL _cmd, NSString* path, NSError* __autoreleasing* error) {
    if (IsBlockedNSString(path)) {
        if (error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileNoSuchFileError userInfo:nil];
        return nil;
    }
    NSArray* result = orig_subpathsOfDirectoryAtPath ? orig_subpathsOfDirectoryAtPath(self, _cmd, path, error) : nil;
    return FilterSuspiciousEntries(result);
}

static BOOL hooked_isReadableFileAtPath(id self, SEL _cmd, NSString* path) {
    return !IsBlockedNSString(path) &&
           (orig_isReadableFileAtPath ? orig_isReadableFileAtPath(self, _cmd, path) : NO);
}

static BOOL hooked_isWritableFileAtPath(id self, SEL _cmd, NSString* path) {
    return !IsBlockedNSString(path) &&
           (orig_isWritableFileAtPath ? orig_isWritableFileAtPath(self, _cmd, path) : NO);
}

static BOOL hooked_isExecutableFileAtPath(id self, SEL _cmd, NSString* path) {
    return !IsBlockedNSString(path) &&
           (orig_isExecutableFileAtPath ? orig_isExecutableFileAtPath(self, _cmd, path) : NO);
}

static BOOL hooked_isDeletableFileAtPath(id self, SEL _cmd, NSString* path) {
    return !IsBlockedNSString(path) &&
           (orig_isDeletableFileAtPath ? orig_isDeletableFileAtPath(self, _cmd, path) : NO);
}

static BOOL hooked_canOpenURL(id self, SEL _cmd, NSURL* url) {
    if ([url isKindOfClass:[NSURL class]]) {
        NSString* scheme = [[url scheme] lowercaseString];
        if (scheme && MatchesAny(std::string(scheme.UTF8String ? scheme.UTF8String : ""), kBannedUrlSchemes)) {
            return NO;
        }
    }
    return orig_canOpenURL ? orig_canOpenURL(self, _cmd, url) : NO;
}

#endif // __APPLE__

bool IsSuspiciousIdentifier(const std::string& text) {
#if defined(__APPLE__)
    return MatchesAny(text, kBannedPathTokens) || MatchesAny(text, kBannedImageTokens);
#else
    (void)text;
    return false;
#endif
}

void InstallEarlyHooks() {
    if (s_hooks_installed.exchange(true)) return;

#if defined(__APPLE__)
    // 0. Pre-resolve real libsystem implementations as a safe fallback in case a
    //    symbol slot is not found in any image's __la_symbol_ptr/__nl_symbol_ptr.
    for (size_t i = 0; i < kRebindSlotCount; ++i) {
        if (*kRebinds[i].original == nullptr) {
            *kRebinds[i].original = dlsym(RTLD_DEFAULT, kRebinds[i].name);
        }
    }

    // 1. Rebind C symbols in every loaded Mach-O image BEFORE the game's anti-cheat runs.
    RebindAllImages();

    // 2. Swizzle Foundation / UIKit detection entry points.
    Class fmClass = [NSFileManager class];
    SwizzleIMP(fmClass, @selector(fileExistsAtPath:),
               reinterpret_cast<void*>(&hooked_fileExistsAtPath), &orig_fileExistsAtPath);
    SwizzleIMP(fmClass, @selector(fileExistsAtPath:isDirectory:),
               reinterpret_cast<void*>(&hooked_fileExistsAtPathIsDirectory), &orig_fileExistsIsDirectory);
    SwizzleIMP(fmClass, @selector(attributesOfItemAtPath:error:),
               reinterpret_cast<void*>(&hooked_attributesOfItemAtPath), &orig_attributesOfItemAtPath);
    SwizzleIMP(fmClass, @selector(contentsOfDirectoryAtPath:error:),
               reinterpret_cast<void*>(&hooked_contentsOfDirectoryAtPath), &orig_contentsOfDirectoryAtPath);
    SwizzleIMP(fmClass, @selector(subpathsOfDirectoryAtPath:error:),
               reinterpret_cast<void*>(&hooked_subpathsOfDirectoryAtPath), &orig_subpathsOfDirectoryAtPath);
    SwizzleIMP(fmClass, @selector(isReadableFileAtPath:),
               reinterpret_cast<void*>(&hooked_isReadableFileAtPath), &orig_isReadableFileAtPath);
    SwizzleIMP(fmClass, @selector(isWritableFileAtPath:),
               reinterpret_cast<void*>(&hooked_isWritableFileAtPath), &orig_isWritableFileAtPath);
    SwizzleIMP(fmClass, @selector(isExecutableFileAtPath:),
               reinterpret_cast<void*>(&hooked_isExecutableFileAtPath), &orig_isExecutableFileAtPath);
    SwizzleIMP(fmClass, @selector(isDeletableFileAtPath:),
               reinterpret_cast<void*>(&hooked_isDeletableFileAtPath), &orig_isDeletableFileAtPath);

    Class appClass = [UIApplication class];
    SwizzleIMP(appClass, @selector(canOpenURL:),
               reinterpret_cast<void*>(&hooked_canOpenURL), &orig_canOpenURL);

    Class deviceClass = [UIDevice class];
    SwizzleIMP(deviceClass, @selector(identifierForVendor),
               reinterpret_cast<void*>(&hooked_identifierForVendor), &orig_identifierForVendor);
#endif

    s_stealth_active.store(true);
}

void Initialize() {
    InstallEarlyHooks();
}

std::string GetDeviceIDFV() {
#if defined(__APPLE__)
    NSUUID* idfv = SpoofedUUID();
    return idfv ? std::string(idfv.UUIDString.UTF8String ? idfv.UUIDString.UTF8String : "")
                : "00000000-0000-0000-0000-000000000000";
#else
    return s_custom_idfv.empty() ? "00000000-0000-0000-0000-000000000000" : s_custom_idfv;
#endif
}

std::string RandomizeDeviceIDFV() {
#if defined(__APPLE__)
    NSString* new_uuid = [[NSUUID UUID] UUIDString];
    s_custom_idfv = new_uuid.UTF8String ? new_uuid.UTF8String : "";

    NSUserDefaults* defaults = [NSUserDefaults standardUserDefaults];
    [defaults setObject:new_uuid forKey:@"RyomenX.SpoofedIDFV"];
    [defaults setObject:new_uuid forKey:@"RyomenX_Spoofed_IDFV_Key"];
    [defaults synchronize];
#else
    s_custom_idfv = "RANDOMIZED-UUID-DEVICE-SPOOF";
#endif
    return s_custom_idfv;
}

bool IsStealthActive() {
    return s_stealth_active.load();
}

std::size_t GetHookCount() {
    return s_hook_count.load();
}

} // namespace StealthBypass
} // namespace RyomenX
