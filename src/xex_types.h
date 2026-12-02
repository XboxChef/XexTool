// xex_types.h - the data types XexTool v6.3 works with, rewritten by hand from the disassembly.
// Offsets in comments are the original x86 layout (VS2008, 4-byte pointers, 24-byte std::vector
// because of checked iterators). Field names come from what the code does with them and from
// the labels Xex_PrintInfo prints; a name marked "(?)" is a best guess.
#pragma once
#include <cstdint>
#include <vector>
#include "bytebuf.h"

// ---------------------------------------------------------------------------------------------
// Optional header keys. The low byte is the size in dwords; 0xFF means "value is an offset to a
// block whose first dword is its size"; 0x00/0x01 means the value is stored in the directory entry.
enum XexHeaderKey : uint32_t {
    XEX_HEADER_RESOURCE_INFO            = 0x000002FF,
    XEX_HEADER_FILE_FORMAT_INFO         = 0x000003FF,
    XEX_HEADER_BASE_REFERENCE           = 0x00000405,
    XEX_HEADER_DELTA_PATCH_DESCRIPTOR   = 0x000005FF,
    XEX_HEADER_KEYVAULT_PRIVILEGES      = 0x00004004,  // 16 bytes: u64 mask, u64 value
    XEX_HEADER_DATE_RANGE               = 0x00004104,  // 16 bytes: u64 start, u64 end
    XEX_HEADER_CONSOLE_ID_TABLE         = 0x000042FF,  // count, then 5-byte console ids
    XEX_HEADER_DISC_PROFILE_ID          = 0x00004304,  // 16 bytes
    XEX_HEADER_BOUNDING_PATH            = 0x000080FF,
    XEX_HEADER_DEVICE_ID                = 0x00008105,
    XEX_HEADER_ORIGINAL_BASE_ADDRESS    = 0x00010001,
    XEX_HEADER_ENTRY_POINT              = 0x00010100,
    XEX_HEADER_IMAGE_BASE_ADDRESS       = 0x00010201,
    XEX_HEADER_IMPORT_LIBRARIES         = 0x000103FF,
    XEX_HEADER_CHECKSUM_TIMESTAMP       = 0x00018002,
    XEX_HEADER_ENABLED_FOR_CALLCAP      = 0x00018102,
    XEX_HEADER_ENABLED_FOR_FASTCAP      = 0x00018200,
    XEX_HEADER_ORIGINAL_PE_NAME         = 0x000183FF,
    XEX_HEADER_STATIC_LIBRARIES         = 0x000200FF,
    XEX_HEADER_TLS_INFO                 = 0x00020104,
    XEX_HEADER_DEFAULT_STACK_SIZE       = 0x00020200,
    XEX_HEADER_DEFAULT_FS_CACHE_SIZE    = 0x00020301,
    XEX_HEADER_DEFAULT_HEAP_SIZE        = 0x00020401,
    XEX_HEADER_PAGE_HEAP_SIZE_AND_FLAGS = 0x00028002,
    XEX_HEADER_SYSTEM_FLAGS             = 0x00030000,
    XEX_HEADER_SYSTEM_FLAGS_2           = 0x00030100,
    XEX_HEADER_EXECUTION_INFO           = 0x00040006,
    XEX_HEADER_TITLE_WORKSPACE_SIZE     = 0x00040201,
    XEX_HEADER_GAME_RATINGS             = 0x00040310,
    XEX_HEADER_LAN_KEY                  = 0x00040404,
    XEX_HEADER_XBOX360_LOGO             = 0x000405FF,
    XEX_HEADER_MULTIDISC_MEDIA_IDS      = 0x000406FF,
    XEX_HEADER_ALTERNATE_TITLE_IDS      = 0x000407FF,
    XEX_HEADER_ADDITIONAL_TITLE_MEMORY  = 0x00040801,
    XEX_HEADER_EXPORTS_BY_NAME          = 0x00E10402,
};

// One entry of the optional header directory that follows the 24-byte file header.
struct XexHeaderEntry {
    uint32_t key;
    uint32_t value;        // the data itself, or an offset to it
};

// The first 24 bytes of a .xex file (big-endian on disk).
struct XexFileHeader {
    uint32_t magic;               // 'XEX2' (or an older magic)
    uint32_t moduleFlags;
    uint32_t peDataOffset;
    uint32_t reserved;
    uint32_t securityInfoOffset;
    uint32_t headerCount;
};

// ---------------------------------------------------------------------------------------------
// Small fixed-size optional headers, stored by pointer in Xex (null when the header is absent).
struct XexResourceInfo   { char name[8]; uint32_t address; uint32_t size; };        // 16 bytes
struct XexStaticLibrary  { char name[8]; uint16_t major, minor, build, qfe; };      // 16 bytes
struct XexMediaId        { uint8_t id[16]; };
struct XexConsoleId      { uint8_t id[5]; };
struct XexBaseReference  { uint32_t data[5]; };                                     // 0x405, 20 bytes
struct XexDeviceId       { uint8_t id[20]; };                                       // 0x8105
struct XexCallcapRange   { uint32_t start, end; };                                  // 0x18102
struct XexPageHeap       { uint32_t size, flags; };                                 // 0x28002
// 0x4004 / 0x4104 / 0x4304. Named after the labels Xex_PrintInfo prints ("KeyVault Mask", "KeyVault Value",
// "Start Date", "End Date", "Disc Profile Id"); v6.3 prints the first two with empty values.
struct XexKeyvaultPrivileges { uint64_t mask, value; };
struct XexDateRange          { uint64_t start, end; };
struct XexDiscProfileId      { uint8_t  id[16]; };
struct XexTlsInfo        { uint32_t slotCount, rawDataAddress, dataSize, rawDataSize; };
struct XexExecutionInfo  { uint32_t mediaId, version, baseVersion, titleId;
                           uint8_t platform, executableType, discNumber, discCount;
                           uint32_t savegameId; };                                  // 24 bytes
struct XexGameRatings    { uint8_t rating[64]; };
struct XexLanKey         { uint8_t key[16]; };
struct XexExportsByName  { uint32_t offset, size; };

// One import library (0x103FF): 88 bytes in the original. The on-disk record is
// { u32 size; u8 digest[20]; u32 id; u32 version; u32 versionMin; u16 nameIndex; u16 count; u32 addr[count]; }
// The compiler writes its copy members out of line: 0040C680 the copy constructor, 0040C800 operator=
// (member by member, ByteBuf's own copy for `records`) and 00410250 the destructor (frees `records`).
struct XexImportLib {
    char     name[64];         // +0   from the string table, by position (not by nameIndex)
    uint32_t version;          // +64  record +28
    uint32_t versionMin;       // +68  record +32
    ByteBuf  records;          // +72  record +40, count * 4 bytes
    uint32_t id;               // +80  record +24
    uint8_t  nameIndexLow;     // +84  record +37 (one byte of nameIndex)
};

// Any header this tool doesn't model, kept so it can be written back unchanged. 0040D090 is its
// implicit destructor (frees `data`).
struct XexUnknownHeader {
    XexHeaderEntry entry;
    ByteBuf        data;
};

// One page run from the security info's page descriptors (8 bytes in the vector; the on-disk
// descriptor is 24 bytes, { u32 pageCount << 4 | info; digest[20] }, and the digest is not kept).
struct XexPage {
    uint32_t size;             // pageCount * page size (4 KB or 64 KB) in bytes
    uint8_t  info;             // low 4 bits of the descriptor
};

// The security info block at XexFileHeader::securityInfoOffset (388 bytes, big-endian on disk).
struct XexSecurityInfo {
    uint32_t headerSize;              // +0
    uint32_t imageSize;               // +4
    uint8_t  signature[256];          // +8   RSA signature over the area from +264
    uint32_t infoSize;                // +264 signed area size + 256
    uint32_t imageFlags;              // +268
    uint32_t loadAddress;             // +272
    uint8_t  sectionDigest[20];       // +276
    uint32_t importTableCount;        // +296
    uint8_t  importTableDigest[20];   // +300
    uint8_t  mediaId[16];             // +320
    uint8_t  fileKey[16];             // +336 AES key for the image, encrypted
    uint32_t exportTable;             // +352
    uint8_t  headerDigest[20];        // +356
    uint32_t gameRegions;             // +376
    uint32_t allowedMediaTypes;       // +380
    uint32_t pageDescriptorCount;     // +384
};

// ---------------------------------------------------------------------------------------------
// The loaded .xex. Its fields span 404 bytes (+0..+0x193); main (00401470) places its three Xex objects
// 0x198 = 408 bytes apart, so the compiled size is 404 or 408 (nothing here depends on it). The constructor (0040B1D0 Xex_Init) builds it, Xex_Clear (0040BC00)
// empties it, the destructor (0040B3E0 Xex_Free) runs Xex_Clear and frees the members.
struct Xex {
    Xex();                                   // 0040B1D0  xex_load.cpp
    ~Xex();                                  // 0040B3E0  xex_load.cpp

    ByteBuf  headerImage;            // +0   the file's header area: bytes 0..peDataOffset
    ByteBuf  deltaPatchData;         // +8   delta patches only: the data after the headers
    ByteBuf  deltaFormatInfo;        // +16  delta patches only: the raw 0x3FF header block
    bool     titleModule;            // +24  module flags bit 0x01 (004158A0 splits the flags)
    bool     exportsToTitle;         // +25  0x02
    bool     systemDebugger;         // +26  0x04
    bool     dllModule;              // +27  0x08
    bool     modulePatch;            // +28  0x10
    bool     patchFull;              // +29  0x20
    bool     patchDelta;             // +30  0x40
    bool     userMode;               // +31  0x80
    uint32_t moduleFlagsHigh;        // +32  module flags & 0xFFFFFF00
    uint32_t fileHeaderReserved;     // +36  file header +12
    uint32_t imageFlags;             // +40  security info; "Manufacturing Utility", ... (0x10000000 = 4 KB pages)
    uint32_t systemFlags;            // +44  key 0x30000
    uint32_t systemFlags2;           // +48  key 0x30100
    uint32_t gameRegions;            // +52  security info
    uint32_t allowedMediaTypes;      // +56  security info
    uint32_t loadAddress;            // +60  security info
    uint32_t importTableCount;       // +64  security info
    uint32_t exportTable;            // +68  security info
    ByteBuf  basefile;               // +72  the PE image; its size is the image size
    bool     devkitSigned;           // +80  signature failed the retail check (starts true)
    bool     encrypted;              // +81  file format info: encryption == 1
    bool     compressionNone;        // +82  file format info: compression 0 (starts true)
    bool     compressionBasic;       // +83  compression 1 ("Binary (No Compression)" blocks)
    bool     compressionNormal;      // +84  compression 2 (LZX)
    bool     compressionDelta;       // +85  compression 3 (delta patch)
    uint8_t  mediaId[16];            // +86  security info
    uint8_t  fileKey[16];            // +102 security info, decrypted
    std::vector<XexPage> pages;      // +120
    bool     hasOriginalBaseAddress; // +144 key 0x10001 seen

    XexBaseReference  *baseReference;      // +148  0x405
    XexDiscProfileId  *discProfileId;      // +152  0x4304
    char              *boundingPath;       // +156  0x80FF (0040C3C0 Xex_AddBoundingPath)
    XexDeviceId       *deviceId;           // +160  0x8105
    XexCallcapRange   *callcap;            // +164  0x18102
    uint32_t          *fastcap;            // +168  0x18200
    uint32_t          *additionalTitleMemory; // +172 0x40801
    XexPageHeap       *pageHeap;           // +176  0x28002
    XexKeyvaultPrivileges *keyvaultPrivileges; // +180  0x4004 (main: -r v frees it, "removed keyvault privilege restriction")
    XexDateRange      *dateRange;          // +184  0x4104 (main: -r y frees it, "removed date restriction")
    char              *originalPeName;     // +188  0x183FF
    XexTlsInfo        *tlsInfo;            // +192  0x20104
    uint32_t          *defaultStackSize;   // +196  0x20200
    uint32_t          *defaultFsCacheSize; // +200  0x20301
    uint32_t          *defaultHeapSize;    // +204  0x20401
    XexExecutionInfo  *executionInfo;      // +208  0x40006
    uint32_t          *titleWorkspaceSize; // +212  0x40201
    XexGameRatings    *gameRatings;        // +216  0x40310
    XexLanKey         *lanKey;             // +220  0x40404
    ByteBuf           *xbox360Logo;        // +224  0x405FF
    ByteBuf           *deltaPatchDescriptor; // +228 0x5FF
    XexExportsByName  *exportsByName;      // +232  0xE10402

    std::vector<XexResourceInfo>  resources;          // +236  0x2FF
    std::vector<XexImportLib>     importLibraries;    // +260  0x103FF
    std::vector<XexStaticLibrary> staticLibraries;    // +284  0x200FF
    std::vector<XexMediaId>       mediaIds;           // +308  0x406FF
    std::vector<uint32_t>         alternateTitleIds;  // +332  0x407FF
    std::vector<XexConsoleId>     consoleIds;         // +356  0x42FF
    std::vector<XexUnknownHeader> unknownHeaders;     // +380  everything else
};

void Xex_Clear(Xex *xex);                    // 0040BC00  xex_load.cpp
void Xex_Assign(Xex *dst, const Xex *src);   // 0040B5D0  xex_load.cpp (a deep copy; __stdcall, not a member)

// The parse/write context passed between the loader and writer (20 bytes). 00414C30 and 00414CA0
// are its implicit constructor and destructor (two empty ByteBufs; xex is left uninitialised).
struct XexCtx {
    ByteBuf unused;            // +0  created and freed, never read or written
    ByteBuf fileFormatInfo;    // +8  raw 0x3FF header block
    Xex    *xex;               // +16
};
