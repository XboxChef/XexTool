// xex_info.cpp - the -i / -l listings: header flags, basefile, regions, media, keys, restrictions,
// execution id, game ratings, then (for -l) libraries, resources and sections. Rewritten by hand
// from XexTool v6.3; every string and the order of the lines are as the original prints them.
#include <cstdio>
#include <cstring>
#include <ctime>
#include "xextool.h"

struct FlagName {
    uint32_t    mask;
    const char *name;
};

// Prints "  name\n" for every entry whose mask is set in `flags`, in table order.
static void PrintFlags(FILE *out, uint32_t flags, const FlagName *table, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (flags & table[i].mask)
            fprintf(out, "  %s\n", table[i].name);
    }
}

static void PrintHexBytes(FILE *out, const uint8_t *bytes, int count)
{
    for (int i = 0; i < count; ++i)
        fprintf(out, "%02X ", bytes[i]);
    fprintf(out, "\n");
}

// Image flags (security info). 0x7F800F1 are the bits with no name.
static const FlagName kImageFlags[] = {
    { 0x00000002, "Manufacturing Utility" },
    { 0x00000004, "Manufacturing Support Tool" },
    { 0x00000008, "XGD2 Only" },
    { 0x00000100, "Cardea Key (WMDRM-ND)" },
    { 0x00000200, "Xeika Key (AP25?)" },
    { 0x00000400, "Title Usermode" },
    { 0x00000800, "System Usermode" },
    { 0x00001000, "Orange0" },
    { 0x00002000, "Orange1" },
    { 0x00004000, "Orange2" },
    { 0x00008000, "Restricted to Signed Kayvault" },
    { 0x00010000, "IPTV Signup Application" },
    { 0x00020000, "IPTV Title Application" },
    { 0x00040000, "NCCP Keys" },
    { 0x08000000, "Activation Required" },
    { 0x20000000, "No Game Region" },
    { 0x40000000, "Revocation Check Optional" },
    { 0x80000000, "Revocation Check Required" },
};
static const uint32_t kUnknownImageFlags = 0x07F800F1;

// System flags (header 0x30000): all 32 bits have names.
static const FlagName kSystemFlags[] = {
    { 0x00000001, "No Forced Reboot" },
    { 0x00000002, "Foreground Tasks" },
    { 0x00000004, "No ODD Mapping" },
    { 0x00000008, "Handles MCE Input" },
    { 0x00000010, "Restricted HUD Features" },
    { 0x00000020, "Handles Gampad Disconnect" },
    { 0x00000040, "Has Insecure Sockets" },
    { 0x00000080, "Xbox1 Interoperability" },
    { 0x00000100, "Dash Context" },
    { 0x00000200, "Uses Game Voice Channel" },
    { 0x00000400, "Pal50 Incompatible" },
    { 0x00000800, "Insecure Utility Drive Support" },
    { 0x00001000, "Xam Hooks" },
    { 0x00002000, "PII" },
    { 0x00004000, "Cross Platform System Link" },
    { 0x00008000, "Multidisc Swap" },
    { 0x00010000, "Supports Insecure Multidisc Media" },
    { 0x00020000, "AP25 Media" },
    { 0x00040000, "No Confirm Exit" },
    { 0x00080000, "Allow Background Downloading" },
    { 0x00100000, "Create Persistable Ram Drive" },
    { 0x00200000, "Inherit Persistent Ram Drive" },
    { 0x00400000, "Allow HUD Vibration" },
    { 0x00800000, "Allow Access to Both Utility Partitions" },
    { 0x01000000, "Handles Input for IPTV" },
    { 0x02000000, "Prefers Big Button Input" },
    { 0x04000000, "Allow Xsam Reservation" },
    { 0x08000000, "Multidisc Cross Title" },
    { 0x10000000, "Title Install Incompatible" },
    { 0x20000000, "Allow Avatar Get Metadata By XUID" },
    { 0x40000000, "Allow Controller Swapping" },
    { 0x80000000, "Dash Extensibility Module" },
};

// System flags 2 (header 0x30100). Bits above 0x200 are not printed at all.
static const FlagName kSystemFlags2[] = {
    { 0x001, "Allow Network Read Cancel" },
    { 0x002, "Uninterruptable Reads" },
    { 0x004, "Requires NXE" },
    { 0x008, "Gamevoice Required UI" },
    { 0x010, "Title Sets Presence String" },
    { 0x020, "Natal Tilt Control" },
    { 0x040, "Supports Skeletal Tracking" },
    { 0x080, "Requires Skeletal Tracking" },
    { 0x100, "Uses Large HDS File Cache" },
    { 0x200, "Title Supports Deep Link" },
};

// The original prints each region and media name as a whole-line literal ("  North America\n");
// "  %s\n" with the bare name gives the same bytes. Names, masks and order are checked against the exe
// and its asm by tools/check_info_flags.py (check_strings.py reports these bare names as missing).
static const FlagName kRegions[] = {
    { 0x000000FF, "North America" },
    { 0x00000100, "Japan" },
    { 0x00000200, "China" },
    { 0x0000FC00, "Rest of Asia" },
    { 0x00010000, "Australia / New Zealand" },
    { 0x00FE0000, "Rest of Europe" },
    { 0xFF000000, "Rest of the World" },
};

static const FlagName kMediaTypes[] = {
    { 0x00000001, "Hard Disk" },
    { 0x00000002, "DVD-X2 (Xbox1 Original Disc)" },
    { 0x00000004, "DVD / CD" },
    { 0x00000008, "DVD5" },
    { 0x00000010, "DVD9" },
    { 0x00000020, "System Flash" },
    { 0x00000080, "Memory Unit" },
    { 0x00000100, "Usb Mass Storage" },
    { 0x00000200, "Networked SMB Share" },
    { 0x00000400, "Direct from Ram" },
    { 0x00000800, "Ram Drive" },
    { 0x00001000, "Secure Virtual Optical Device" },
    { 0x00002000, "Wireless N Storage" },
    { 0x00004000, "System Extended Partition" },
    { 0x00008000, "System Auxillary Partition" },
    { 0x01000000, "Insecure Package (\"CONS\")" },
    { 0x02000000, "Savegame Package (\"CONS\")" },
    { 0x04000000, "Locally Signed Package (\"CONS\")" },
    { 0x08000000, "Live Signed Package (\"LIVE\")" },
    { 0x10000000, "Xbox Package (\"PIRS\")" },
};
static const uint32_t kUnknownMediaTypes = 0xE0FF0040;

#define COUNT_OF(a) (sizeof(a) / sizeof((a)[0]))

// A title id whose top two bytes are printable (33..122) is also shown as "XX-123".
static bool IsTitleIdLetter(uint8_t c)
{
    return (uint8_t)(c - 33) <= 0x59;
}

static void PrintTitleId(FILE *out, uint32_t titleId)
{
    uint8_t first = (uint8_t)(titleId >> 24);
    uint8_t second = (uint8_t)(titleId >> 16);
    if (!IsTitleIdLetter(first) || !IsTitleIdLetter(second))
        fprintf(out, "  Title Id:           %08X\n", titleId);
    else
        fprintf(out, "  Title Id:           %08X  (%c%c-%d)\n", titleId, first, second, titleId & 0xFFFF);
}

// Versions are packed as 4.4.16.8 bits.
static void PrintVersion(FILE *out, const char *format, uint32_t v)
{
    fprintf(out, format, v >> 28, (v >> 24) & 0xF, (v >> 8) & 0xFFFF, v & 0xFF);
}

// A field of the PE headers, or 0 if the basefile is not a PE image (the original checks
// Pe_IsValid again before every read).
static uint32_t PeHeaderField(const ByteBuf &image, int32_t offset)
{
    if (!Pe_IsValid(&image))
        return 0;
    return image.ReadLE32(image.ReadLE32(0x3C) + offset);
}

// 0040C020: the basefile starts with "XUIZ" (an Xbox UI package rather than a PE image).
static bool IsXuizBasefile(const Xex *xex)
{
    uint8_t magic[4];
    xex->basefile.Read(0, magic, 4);                 // inlined: zero-padded if shorter than 4
    return memcmp(magic, "XUIZ", 4) == 0;
}

// ---------------------------------------------------------------------------------------------
// 00409900: one line per rating board. Each board's byte is looked up in its table; a value with
// no entry prints as UNRATED.
struct RatingName {
    uint8_t     value;
    const char *name;
};

struct RatingBoard {
    const char       *format;
    int               ratingIndex;   // which byte of the 64 picks the name
    int               valueIndex;    // which byte is printed after it
    const RatingName *names;
    size_t            nameCount;
};

static const RatingName kEsrb[] = {
    { 0xFF, "ESRB_RP" }, { 0x00, "ESRB_EC" }, { 0x02, "ESRB_E" }, { 0x04, "ESRB_E10+" },
    { 0x06, "ESRB_T" }, { 0x08, "ESRB_M" },
};
static const RatingName kPegi[] = {
    { 0x00, "PEGI_3" }, { 0x04, "PEGI_7" }, { 0x09, "PEGI_12" }, { 0x0D, "PEGI_16" }, { 0x0E, "PEGI_18" },
};
static const RatingName kPegiFi[] = {
    { 0x00, "PEGI_3" }, { 0x04, "PEGI_7" }, { 0x08, "PEGI_11" }, { 0x0C, "PEGI_15" }, { 0x0E, "PEGI_18" },
};
static const RatingName kPegiPt[] = {
    { 0x01, "PEGI_4" }, { 0x03, "PEGI_6" }, { 0x09, "PEGI_12" }, { 0x0D, "PEGI_16" }, { 0x0E, "PEGI_18" },
};
static const RatingName kPegiBbfc[] = {
    { 0x00, "PEGIBBFC_3" }, { 0x01, "PEGIBBFC_4" }, { 0x04, "PEGIBBFC_7" }, { 0x05, "PEGIBBFC_8" },
    { 0x09, "PEGIBBFC_12" }, { 0x0C, "PEGIBBFC_15" }, { 0x0D, "PEGIBBFC_16" }, { 0x0E, "PEGIBBFC_18" },
};
static const RatingName kCero[] = {
    { 0x00, "CERO_CHILDREN" }, { 0x02, "CERO_12" }, { 0x04, "CERO_15" }, { 0x06, "CERO_18" }, { 0x08, "CERO_Z" },
};
static const RatingName kUsk[] = {
    { 0x00, "USK_ALL_AGES" }, { 0x02, "USK_6" }, { 0x04, "USK_12" }, { 0x06, "USK_16" }, { 0x08, "USK_NO_YOUTH" },
};
static const RatingName kOflcAu[] = {
    { 0x00, "OFLC_AU_G" }, { 0x02, "OFLC_AU_G8" }, { 0x03, "OFLC_AU_PG" }, { 0x04, "OFLC_AU_M15" },
    { 0x05, "OFLC_AU_M" }, { 0x06, "OFLC_AU_MA15" },
};
static const RatingName kOflcNz[] = {
    { 0x00, "OFLC_NZ_ALL" }, { 0x02, "OFLC_NZ_PG" }, { 0x04, "OFLC_NZ_M15" }, { 0x06, "OFLC_NZ_MA15" },
    { 0x10, "OFLC_NZ_M" }, { 0x20, "OFLC_NZ_R16" }, { 0x30, "OFLC_NZ_R18" }, { 0x40, "OFLC_NZ_R" },
};
static const RatingName kBrazil[] = {
    { 0x10, "BRAZIL_L" }, { 0xFF, "BRAZIL_L" }, { 0x20, "BRAZIL_10" }, { 0x30, "BRAZIL_12" },
    { 0x40, "BRAZIL_14" }, { 0x50, "BRAZIL_16" }, { 0x60, "BRAZIL_18" },
};
static const RatingName kFpb[] = {
    { 0x00, "FPB_A" }, { 0x02, "FPB_PG" }, { 0x06, "FPB_PG" }, { 0x07, "FPB_10" }, { 0x08, "FPB_PG_CURRENT" },
    { 0x0A, "FPB_13" }, { 0x0D, "FPB_16" }, { 0x0E, "FPB_18" },
};
static const RatingName kTaiwan[] = {
    { 0x01, "TAIWAN_GENERAL" }, { 0x02, "TAIWAN_PROTECTED" }, { 0x03, "TAIWAN_PG" }, { 0x04, "TAIWAN_RESTRICTED" },
};
static const RatingName kSingapore[] = {
    { 0x01, "SINGAPORE_GENERAL" }, { 0x02, "SINGAPORE_AGE_ADVISORY" }, { 0x03, "SINGAPORE_MATURE_18" },
};

// KMRB has no table: it always prints UNRATED. Taiwan and Singapore print the FPB byte (11) as
// their value, not their own byte; that is what v6.3 does.
static const RatingBoard kRatingBoards[] = {
    { "  ESRB:      %-16s  %02X\n",  0,  0, kEsrb,      COUNT_OF(kEsrb) },
    { "  PEGI:      %-16s  %02X\n",  1,  1, kPegi,      COUNT_OF(kPegi) },
    { "  PEGI-FI:   %-16s  %02X\n",  2,  2, kPegiFi,    COUNT_OF(kPegiFi) },
    { "  PEGI-PT:   %-16s  %02X\n",  3,  3, kPegiPt,    COUNT_OF(kPegiPt) },
    { "  PEGI-BBFC: %-16s  %02X\n",  4,  4, kPegiBbfc,  COUNT_OF(kPegiBbfc) },
    { "  CERO:      %-16s  %02X\n",  5,  5, kCero,      COUNT_OF(kCero) },
    { "  USK:       %-16s  %02X\n",  6,  6, kUsk,       COUNT_OF(kUsk) },
    { "  OFLCAU:    %-16s  %02X\n",  7,  7, kOflcAu,    COUNT_OF(kOflcAu) },
    { "  OFLCNZ:    %-16s  %02X\n",  8,  8, kOflcNz,    COUNT_OF(kOflcNz) },
    { "  KMRB:      %-16s  %02X\n",  9,  9, nullptr,    0 },
    { "  BRASIL:    %-16s  %02X\n", 10, 10, kBrazil,    COUNT_OF(kBrazil) },
    { "  FPB:       %-16s  %02X\n", 11, 11, kFpb,       COUNT_OF(kFpb) },
    { "  Taiwan:    %-16s  %02X\n", 12, 11, kTaiwan,    COUNT_OF(kTaiwan) },
    { "  Singapore: %-16s  %02X\n", 13, 11, kSingapore, COUNT_OF(kSingapore) },
};

static const char *RatingName_Find(const RatingBoard &board, uint8_t value)
{
    for (size_t i = 0; i < board.nameCount; ++i) {
        if (board.names[i].value == value)
            return board.names[i].name;
    }
    return "UNRATED";
}

// 00409900
void Xex_PrintGameRatings(const XexGameRatings *ratings, FILE *out)
{
    fprintf(out, "\nGame Ratings\n");
    for (size_t i = 0; i < COUNT_OF(kRatingBoards); ++i) {
        const RatingBoard &board = kRatingBoards[i];
        const char *name = RatingName_Find(board, ratings->rating[board.ratingIndex]);
        fprintf(out, board.format, name, ratings->rating[board.valueIndex]);
    }
}

// ---------------------------------------------------------------------------------------------
// 00407BE0: the -i listing.
void Xex_PrintInfo(const Xex *xex, FILE *out)
{
    fprintf(out, "Xex Info\n");
    fprintf(out, "  %s\n", xex->devkitSigned ? "Devkit" : "Retail");
    if (xex->compressionBasic)  fprintf(out, "  %s\n", "Uncompressed");
    if (xex->compressionNone)   fprintf(out, "  %s\n", "Binary (No Compression)");
    if (xex->compressionNormal) fprintf(out, "  %s\n", "Compressed");
    if (xex->compressionDelta)  fprintf(out, "  %s\n", "Delta Compressed");
    fprintf(out, "  %s\n", xex->encrypted ? "Encrypted" : "Not-Encrypted");

    // Module flags (modulePatch, 0x10, is not printed).
    if (xex->titleModule)    fprintf(out, "  %s\n", "Title Module");
    if (xex->exportsToTitle) fprintf(out, "  %s\n", "Title Exports");
    if (xex->systemDebugger) fprintf(out, "  %s\n", "System Debugger");
    if (xex->dllModule)      fprintf(out, "  %s\n", "DLL Module");
    if (xex->patchFull)      fprintf(out, "  %s\n", "Full Patch");
    if (xex->patchDelta)     fprintf(out, "  %s\n", "Delta Patch");
    if (xex->userMode)       fprintf(out, "  %s\n", "User Mode");
    if (xex->moduleFlagsHigh != 0)
        fprintf(out, "  Unknown Module Flags: %08X\n", xex->moduleFlagsHigh);

    PrintFlags(out, xex->imageFlags, kImageFlags, COUNT_OF(kImageFlags));
    if (xex->imageFlags & kUnknownImageFlags)
        fprintf(out, "  Unknown Image Flags: %08X\n", xex->imageFlags & kUnknownImageFlags);
    PrintFlags(out, xex->systemFlags, kSystemFlags, COUNT_OF(kSystemFlags));
    PrintFlags(out, xex->systemFlags2, kSystemFlags2, COUNT_OF(kSystemFlags2));

    if (xex->xbox360Logo != nullptr)
        fprintf(out, "  Xbox360 Logo Data Present\n");
    if (xex->exportsByName != nullptr)
        fprintf(out, "  Exports by Name\n");
    if (xex->callcap != nullptr)
        fprintf(out, "  Has Call Cap Data   (%08X %08X)\n", xex->callcap->start, xex->callcap->end);
    if (xex->fastcap != nullptr)
        fprintf(out, "  Has Fast Cap Data   (%08X)\n", *xex->fastcap);
    if (xex->additionalTitleMemory != nullptr)
        fprintf(out, "  Requires %dMB Extra Debug Memory\n", *xex->additionalTitleMemory);

    // --- basefile
    fprintf(out, "\nBasefile Info\n");
    if (xex->originalPeName != nullptr) {
        char name[128];
        strncpy(name, xex->originalPeName, 127);
        name[127] = '\0';
        fprintf(out, "  Original PE Name:   %s\n", name);
    }
    const ByteBuf &image = xex->basefile;
    if (Pe_IsValid(&image)) {
        __time64_t timeStamp = PeHeaderField(image, 8);          // IMAGE_FILE_HEADER.TimeDateStamp
        fprintf(out, "  Load Address:       %08X\n", xex->loadAddress);
        fprintf(out, "  Entry Point:        %08X\n", xex->loadAddress + PeHeaderField(image, 40));
        fprintf(out, "  Image Size:         %8X\n", image.size);
        fprintf(out, "  Page Size:          %8X\n", (xex->imageFlags & 0x10000000) ? 0x1000 : 0x10000);
        fprintf(out, "  Checksum:           %08X\n", PeHeaderField(image, 88));
        if (xex->exportTable != 0)
            fprintf(out, "  Export Table:       %08X\n", xex->exportTable);
        const char *when = _ctime64(&timeStamp);                // ends in '\n'
        fprintf(out, "  Filetime:           %08X - %s", PeHeaderField(image, 8), when);
    } else if (IsXuizBasefile(xex)) {
        fprintf(out, "  Basefile is a XUIZ file\n");
    } else {
        fprintf(out, "  Unknown basefile type\n");
    }

    if (xex->defaultStackSize != nullptr)
        fprintf(out, "  Stack Size:         %8X\n", *xex->defaultStackSize);
    if (xex->defaultHeapSize != nullptr)
        fprintf(out, "  Heap Size:          %8X\n", *xex->defaultHeapSize);
    if (xex->pageHeap != nullptr) {
        fprintf(out, "  Page Heap Size:     %8X\n", xex->pageHeap->size);
        fprintf(out, "  Page Heap Flags:    %8X\n", xex->pageHeap->flags);
    }
    if (xex->titleWorkspaceSize != nullptr)
        fprintf(out, "  Workspace Size:     %8X\n", *xex->titleWorkspaceSize);
    if (xex->defaultFsCacheSize != nullptr)
        fprintf(out, "  Filesystem Cache Size:  %8X\n", *xex->defaultFsCacheSize);

    // --- regions and media
    fprintf(out, "\nRegions\n");
    if ((xex->imageFlags & 0x20000000) || xex->gameRegions == 0xFFFFFFFF)   // "No Game Region"
        fprintf(out, "  All Regions\n");
    else
        PrintFlags(out, xex->gameRegions, kRegions, COUNT_OF(kRegions));

    fprintf(out, "\nAllowed Media\n");
    bool xgd2Only = (xex->imageFlags & 0x8) != 0;
    if (xgd2Only) {
        if (xex->allowedMediaTypes & 0x4)
            fprintf(out, "  DVD-XGD2 (Xbox360 Original Disc)\n");
        else
            fprintf(out, "  Updated DVD-XGD2 (Updated version of Xbox360 Original Disc)\n");
    } else if (xex->allowedMediaTypes != 0xFFFFFFFF) {
        PrintFlags(out, xex->allowedMediaTypes, kMediaTypes, COUNT_OF(kMediaTypes));
        if (xex->allowedMediaTypes & kUnknownMediaTypes)
            fprintf(out, "  Unknown Media: %08X\n", xex->allowedMediaTypes & kUnknownMediaTypes);
    } else {
        fprintf(out, "  All Media Types\n");
    }

    // --- ids and keys
    fprintf(out, "\nMedia Id \n  ");
    PrintHexBytes(out, xex->mediaId, 16);
    if (!xex->mediaIds.empty()) {
        fprintf(out, "\nMultidisc Media Ids \n");
        for (size_t i = 0; i < xex->mediaIds.size(); ++i) {
            fprintf(out, "  ");
            PrintHexBytes(out, xex->mediaIds[i].id, 16);
        }
    }
    if (xex->discProfileId != nullptr) {
        fprintf(out, "\nDisc Profile Id \n  ");
        PrintHexBytes(out, xex->discProfileId->id, 16);
    }
    fprintf(out, "\nEncryption Key \n  ");
    PrintHexBytes(out, xex->fileKey, 16);
    if (xex->lanKey != nullptr) {
        fprintf(out, "\nLAN Key \n  ");
        PrintHexBytes(out, xex->lanKey->key, 16);
    }
    if (xex->baseReference != nullptr) {
        fprintf(out, "\nBase Reference\n  ");
        PrintHexBytes(out, reinterpret_cast<const uint8_t *>(xex->baseReference->data), 20);
    }

    // --- restrictions. v6.3 prints the labels with empty values: the dates, the keyvault
    // mask/value and the console ids are never formatted (each %s gets "").
    if (xex->dateRange != nullptr || xex->keyvaultPrivileges != nullptr || !xex->consoleIds.empty())
        fprintf(out, "\nRestrictions for Use\n");
    if (xex->dateRange != nullptr) {
        fprintf(out, "  Start Date:         %s\n", "");
        fprintf(out, "  End Date:           %s\n", "");
    }
    if (xex->keyvaultPrivileges != nullptr) {
        fprintf(out, "  KeyVault Mask:      %s\n", "");
        fprintf(out, "  KeyVault Value:     %s\n", "");
    }
    for (int i = 0; i < (int)xex->consoleIds.size(); ++i)
        fprintf(out, "  ConsoleId %3d:      %s\n", i, "");      // the id is fetched, then unused

    if (xex->boundingPath != nullptr) {
        char *path = new char[1024];
        strncpy(path, xex->boundingPath, 1023);
        path[1023] = '\0';
        fprintf(out, "\nBounding Path\n  %s\n", path);
        delete[] path;
    }
    if (xex->deviceId != nullptr) {
        fprintf(out, "\nBounding Device Id\n  ");
        PrintHexBytes(out, xex->deviceId->id, 20);
    }

    // --- TLS and execution id
    if (xex->tlsInfo != nullptr) {
        const XexTlsInfo &tls = *xex->tlsInfo;
        fprintf(out, "\nTLS Info\n");
        fprintf(out, "  Number of Slots:    %d\n", tls.slotCount);
        fprintf(out, "  Data Size:          %d\n", tls.dataSize);
        fprintf(out, "  Raw Data Address:   %08X\n", tls.rawDataAddress);
        fprintf(out, "  Raw Data Size:      %d\n", tls.rawDataSize);
    }
    if (xex->executionInfo != nullptr) {
        const XexExecutionInfo &exec = *xex->executionInfo;
        fprintf(out, "\nExecution Id\n");
        fprintf(out, "  Media Id:           %08X\n", exec.mediaId);
        PrintTitleId(out, exec.titleId);
        fprintf(out, "  Savegame Id:        %08X\n", exec.savegameId);
        PrintVersion(out, "  Version:            v%d.%d.%d.%d\n", exec.version);
        PrintVersion(out, "  Base Version:       v%d.%d.%d.%d\n", exec.baseVersion);
        fprintf(out, "  Platform:           %X\n", exec.platform);
        fprintf(out, "  Executable Type:    %X\n", exec.executableType);
        fprintf(out, "  Disc Number:        %d\n", exec.discNumber);
        fprintf(out, "  Number of Discs:    %d\n", exec.discCount);
    }
    if (!xex->alternateTitleIds.empty()) {
        fprintf(out, "\nAlternate Title Ids\n");
        for (size_t i = 0; i < xex->alternateTitleIds.size(); ++i)
            PrintTitleId(out, xex->alternateTitleIds[i]);
    }
    if (xex->gameRatings != nullptr)
        Xex_PrintGameRatings(xex->gameRatings, out);   // the original passes a 64-byte copy

    // --- headers this tool doesn't model
    if (!xex->unknownHeaders.empty()) {
        fprintf(out, "\n");
        fprintf(out, "Unknown Image Entries\n");
        for (int i = 0; i < (int)xex->unknownHeaders.size(); ++i) {
            XexHeaderEntry entry;
            ByteBuf data;
            Xex_GetUnknownHeader(xex, &entry, i, &data);
            // A key whose low byte is 0 or 1 holds its value inline; otherwise it points at data.
            if ((uint8_t)entry.key == 0 || entry.key == 1) {
                fprintf(out, "  %3d)  %08X - %08X\n", i, entry.key, entry.value);
                continue;
            }
            fprintf(out, "  %3d)  %08X\n", i, entry.key);
            if (data.size <= 0)
                continue;
            int row = 0;
            do {
                fprintf(out, "  ");
                for (int column = 0; column < 16; ++column) {
                    int offset = row * 16 + column;
                    if (offset > data.size)              // '>' as in the original: the byte at
                        break;                           // offset == size prints as 00
                    uint8_t byte;
                    data.Read(offset, &byte, 1);         // zero past the end
                    fprintf(out, "%02X ", byte);
                }
                fprintf(out, "\n");
                ++row;
            } while (row * 16 < data.size);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// 00409430: the -l listing: the -i listing, then libraries, resources and sections.
void Xex_PrintStaticLibraries(FILE *out, const Xex *xex)
{
    Xex_PrintInfo(xex, out);

    if (!xex->staticLibraries.empty()) {
        fprintf(out, "\nStatic Libraries\n");
        for (int i = 0; i < (int)xex->staticLibraries.size(); ++i) {
            char name[12];
            uint16_t version[4];
            Xex_GetStaticLibrary(xex, version, name, i);
            // The QFE word is printed as its low byte.
            fprintf(out, "  %3d) %-14s v%d.%d.%d.%d\n", i, name,
                    version[0], version[1], version[2], (uint8_t)version[3]);
        }
    }

    if (!xex->importLibraries.empty()) {
        fprintf(out, "\nImport Libraries\n");
        for (int i = 0; i < (int)xex->importLibraries.size(); ++i) {
            char name[64];
            uint32_t version, versionMin, id;
            uint8_t nameIndexLow;
            ByteBuf records;
            Xex_GetImportLibrary(xex, i, name, &version, &versionMin, &records, &id, &nameIndexLow);
            fprintf(out, "  %3d) %-14s v%d.%d.%d.%d  (min v%d.%d.%d.%d)\n", i, name,
                    version >> 28, (version >> 24) & 0xF, (version >> 8) & 0xFFFF, version & 0xFF,
                    versionMin >> 28, (versionMin >> 24) & 0xF, (versionMin >> 8) & 0xFFFF, versionMin & 0xFF);
        }
    }

    if (!xex->resources.empty()) {
        fprintf(out, "\n");
        fprintf(out, "Resources\n");
        for (int i = 0; i < (int)xex->resources.size(); ++i) {
            char name[12];
            uint32_t size, address;
            Xex_GetResource(xex, &size, &address, name, i);
            fprintf(out, "  %3d) %08X - %08X : %s\n", i, address, address + size, name);
        }
    }

    // Sections: the page runs from the security info, laid end to end from the load address.
    if (!xex->pages.empty()) {
        fprintf(out, "\n");
        fprintf(out, "Sections\n");
        uint32_t address = xex->loadAddress;
        for (int i = 0; i < (int)xex->pages.size(); ++i) {
            const XexPage &page = xex->pages[i];
            const char *kind;
            switch (page.info) {
            case 1:  kind = "Code";            break;
            case 2:  kind = "Data";            break;
            case 3:  kind = "Header/Resource"; break;
            default: kind = "Unknown";         break;
            }
            fprintf(out, "  %3d) %08X - %08X : %s\n", i, address, address + page.size, kind);
            address += page.size;
        }
    }
}
