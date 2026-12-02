// special_patches.cpp - -u (fix "update:" paths) and -s (special patches): byte patches to the
// basefile of a few known system modules and titles, found by searching for code patterns.
// Rewritten by hand from XexTool v6.3; every function carries its original address.
#include <cctype>
#include <cstdio>
#include <cstring>
#include <string.h>
#include <vector>
#include <openssl/sha.h>
#include "xextool.h"

static uint32_t LoadBE32(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }

static bool AllPrintable(const char *s, int32_t length)
{
    for (int32_t i = 0; i < length; ++i)
        if (!isprint((unsigned char)s[i]))
            return false;
    return true;
}

// ---------------------------------------------------------------------------------------------
// Pattern search helpers.

// 00404400: finds `length` bytes of big-endian words, each compared under its mask, at a 4-byte
// aligned offset of data. Returns the byte offset or -1.
static int32_t FindMaskedWords(const uint8_t *data, int32_t size, const uint32_t *pattern,
                               const uint32_t *mask, int32_t length)
{
    int32_t words = length / 4;
    int32_t positions = size / 4 - words;
    for (int32_t k = 0; k < positions; ++k) {
        int32_t j = 0;
        while (j < words && (mask[j] & LoadBE32(data + 4 * k + 4 * j)) == (mask[j] & pattern[j]))
            ++j;
        if (j == words)
            return 4 * k;
    }
    return -1;
}

// 004044D0: finds `length` bytes, each compared under its mask, at any offset of data. Returns the
// offset or -1.
static int32_t FindMaskedBytes(const uint8_t *data, int32_t size, const uint8_t *pattern,
                               const uint8_t *mask, int32_t length)
{
    int32_t positions = size - length;
    for (int32_t k = 0; k < positions; ++k) {
        if ((mask[0] & data[k]) != (mask[0] & pattern[0]))
            continue;
        int32_t j = 0;
        while (j < length && (mask[j] & data[k + j]) == (mask[j] & pattern[j]))
            ++j;
        if (j == length)
            return k;
    }
    return -1;
}

// ---------------------------------------------------------------------------------------------
// 00414460: the basefile's PE32 image base. Reads e_lfanew (DOS header +0x3C) to find the PE header,
// then the DWORD at PE header +0x34; the PE32 optional header starts at PE +24 (see pe.cpp), so +0x34
// is optional-header +0x1C = ImageBase. SpecialPatches_Apply (00405310) adds it to a file offset to
// form an absolute address. (The original takes ByteBuf** and reads *a1 twice; a1 never changes.)
static uint32_t ReadImageBase(const ByteBuf &image)
{
    uint32_t peHeader = image.ReadLE32(0x3C);
    return image.ReadLE32(peHeader + 0x34);
}

// HMAC-SHA1 over OpenSSL's SHA1, used by SpecialPatches_Apply (00405310) to key-check a few
// titles. The context is two SHA_CTX in a row: ctx[0] is the inner hash, ctx[1] the outer.

// 00414480: begin an HMAC-SHA1 with a 16-byte key. The key is zero-padded to the 64-byte block,
// then that block is XORed with 0x36 for the inner hash (ipad) and 0x5C for the outer (opad).
// (The original returned SHA1_Update's value, which is always 1 - not used here.)
static void HmacSha1_Init(SHA_CTX ctx[2], const uint8_t key[16])
{
    SHA1_Init(&ctx[0]);                 // inner
    SHA1_Init(&ctx[1]);                 // outer

    uint8_t ipad[64], opad[64];
    memset(ipad, 0, sizeof(ipad));
    memset(opad, 0, sizeof(opad));
    memcpy(ipad, key, 16);              // key, then zeros
    memcpy(opad, key, 16);
    for (int i = 0; i < 64; ++i)
    {
        ipad[i] ^= 0x36;
        opad[i] ^= 0x5C;
    }

    SHA1_Update(&ctx[0], ipad, sizeof(ipad));
    SHA1_Update(&ctx[1], opad, sizeof(opad));
}

// 00414550: finish the HMAC begun above. Completes the inner hash, feeds its 20-byte digest into
// the outer hash, completes that, and writes the first 16 bytes of the outer digest to out.
// Returns the second DWORD of the outer digest (the value the original returned).
static uint32_t HmacSha1_Final(SHA_CTX ctx[2], uint8_t out[16])
{
    uint8_t innerDigest[20];
    SHA1_Final(innerDigest, &ctx[0]);
    SHA1_Update(&ctx[1], innerDigest, sizeof(innerDigest));

    uint8_t outerDigest[20];
    SHA1_Final(outerDigest, &ctx[1]);
    memcpy(out, outerDigest, 16);

    uint32_t second;
    memcpy(&second, outerDigest + 4, 4);
    return second;
}

// ---------------------------------------------------------------------------------------------
// 00403F30 (was SpecialPatches_IsAvailable): -u. Rewrites "update:..." strings in the basefile's
// .rdata to "D:...", both as ASCII and as big-endian UTF-16, keeping each string's length (the
// freed bytes become zeros). Strings are looked for at 4-byte aligned addresses. True if any was
// rewritten.
static bool StartsWithUpdateW(const char *p)
{
    static const char kUpdate[] = "update:";
    for (int i = 0; i < 7; ++i)
        if (p[2 * i] != 0 || ((uint8_t)p[2 * i + 1] | 0x20) != kUpdate[i])
            return false;
    return true;
}

bool Xex_FixUpdatePaths(Xex *xex)
{
    ByteBuf image = xex->basefile;
    PeImage pe = { &image };
    bool changed = false;

    int32_t section = 0;
    char name[9];
    for (; section < Pe_GetSectionCount(image); ++section) {
        Pe_GetSectionName(&pe, section, name);
        if (strcmp(name, ".rdata") == 0)
            break;
    }
    if (section == Pe_GetSectionCount(image))
        return false;

    uint32_t address = 0, size = 0;
    Pe_GetSectionVirtualAddress(&pe, section, &address);
    Pe_GetSectionVirtualSize(&pe, section, &size);
    std::vector<char> rdata(size);
    image.Read(address, rdata.data(), size);

    const int32_t end = (int32_t)size - 20;
    for (int32_t pos = 4 - (address & 3); pos < end; pos += 4) {
        const char *p = rdata.data() + pos;
        const int32_t imageOffset = (int32_t)address + pos;

        if ((p[0] | 0x20) == 'u' && _strnicmp(p, "update:", 7) == 0) {
            int32_t length = (int32_t)strlen(p);
            if (length >= 1024 || !AllPrintable(p, length))
                continue;
            char fixed[1024] = {};
            strcpy(fixed, "D:");
            strcat(fixed, p + 7);
            image.Write(imageOffset, fixed, length);
            Xex_SetBasefile(xex, image);                // inlined here in the original
            changed = true;
            continue;                                   // (the UTF-16 test below can't match)
        }

        if (StartsWithUpdateW(p)) {
            int32_t length = 0;                         // in bytes, up to a character whose low byte is 0
            do
                length += 2;
            while (p[length + 1] != 0);
            if (length > 2048)
                continue;
            int32_t i = 0;
            while (i < length && isprint((unsigned char)p[i + 1]))
                i += 2;
            if (i != length)
                continue;
            char fixed[2048] = { 0, 'D', 0, ':' };
            if (length > 14)
                memcpy(fixed + 4, p + 14, length - 14);
            image.Write(imageOffset, fixed, length);
            Xex_SetBasefile(xex, image);
            changed = true;
        }
    }
    return changed;
}

// ---------------------------------------------------------------------------------------------
// 00404580: xam.xex. Bit 1: every arcade title counts as licensed; bit 2: allow unauthenticated
// Kinect hardware; bit 4: load load.xex instead of dash.xex. Mask 0 lists them.

// Bit 1: the function holding "li r11,0x57; mr r3,r11" is made to store 1 through r3 and return 0.
static const uint8_t kArcadePattern[8] = { 0x39, 0x60, 0x00, 0x57, 0x7D, 0x63, 0x5B, 0x78 };
static const uint8_t kMflrR12[4]       = { 0x7D, 0x88, 0x02, 0xA6 };    // a function's prologue
static const uint8_t kArcadePatch[20]  = {
    0x3D, 0x60, 0x00, 0x00,     // lis   r11, 0
    0x61, 0x6B, 0x00, 0x01,     // ori   r11, r11, 1
    0x91, 0x63, 0x00, 0x00,     // stw   r11, 0(r3)
    0x38, 0x60, 0x00, 0x00,     // li    r3, 0
    0x4E, 0x80, 0x00, 0x20,     // blr
};
// Bit 2: the auth check's "bge" (40 80 ..) in the 32 bytes after either pattern becomes "b" (48 00 ..).
static const uint32_t kKinectAuthCheck1[5] = { 0x38600008, 0x4BFFFDB0, 0x4BFFEBC9, 0x7C7D1B79, 0x40800044 };
static const uint32_t kKinectAuthCheck2[5] = { 0x38600008, 0x4BFFFDB0, 0x4BFFEBC9, 0x2C030000, 0x40800044 };
static const uint32_t kKinectAuthMask[5]   = { 0xFFFFFFFF, 0xFFFFF001, 0xFC000001, 0xFFFFFFFF, 0xFFFFF000 };
static const uint8_t  kBranchAlways[2]     = { 0x48, 0x00 };

static bool SpecialPatches_Xam(Xex *xex, uint32_t mask, FILE *out)
{
    if (mask == 0) {
        if (out != nullptr) {
            fprintf(out, "  1 = force all arcade games to be licensed/unlocked/full\n");
            fprintf(out, "  2 = allow unauthenticated kinect hw usage\n");
            fprintf(out, "  4 = loads load.xex instead of dash.xex\n");
        }
        return true;
    }
    if ((mask & 7) == 0) {
        if (out != nullptr)
            fprintf(out, "  unsupported patch flags\n");
        return false;
    }

    const bool arcade = (mask & 1) != 0, kinect = (mask & 2) != 0, dash = (mask & 4) != 0;
    bool arcadeDone = false, kinectDone = false, dashDone = false;
    bool changed = false;
    ByteBuf image = xex->basefile;
    PeImage pe = { &image };

    for (int32_t section = 0; section < Pe_GetSectionCount(image); ++section) {
        char name[9];
        Pe_GetSectionName(&pe, section, name);
        uint32_t address = 0, size = 0;

        if (strcmp(name, ".text") == 0 && ((arcade && !arcadeDone) || (kinect && !kinectDone))) {
            Pe_GetSectionVirtualAddress(&pe, section, &address);
            Pe_GetSectionVirtualSize(&pe, section, &size);
            std::vector<uint8_t> text(size);
            image.Read(address, text.data(), size);

            if (kinect && !kinectDone) {
                int32_t at = FindMaskedWords(text.data(), size, kKinectAuthCheck1, kKinectAuthMask, 20);
                if (at < 0)
                    at = FindMaskedWords(text.data(), size, kKinectAuthCheck2, kKinectAuthMask, 20);
                if (at >= 0) {
                    for (uint32_t i = 0; i + at <= size && i < 32; i += 4) {
                        if (text[at + i] == 0x40 && text[at + i + 1] == 0x80) {
                            image.Write(address + at + i, kBranchAlways, 2);
                            kinectDone = true;
                            break;
                        }
                    }
                }
            }

            const int32_t limit = (int32_t)size - 256;
            for (int32_t i = 0; i < limit && arcade && !arcadeDone; ++i) {
                if (memcmp(&text[i], kArcadePattern, sizeof kArcadePattern) != 0)
                    continue;
                int32_t start = i;                      // back to the start of the function
                while (start > 0 && memcmp(&text[start], kMflrR12, 4) != 0)
                    --start;
                image.Write(address + start, kArcadePatch, sizeof kArcadePatch);
                arcadeDone = true;
            }
        } else if (strcmp(name, ".rdata") == 0 && dash && !dashDone) {
            Pe_GetSectionVirtualAddress(&pe, section, &address);
            Pe_GetSectionVirtualSize(&pe, section, &size);
            std::vector<uint8_t> rdata(size);
            image.Read(address, rdata.data(), size);
            for (int32_t i = 0; i < (int32_t)size - 9; ++i) {
                if (memcmp(&rdata[i], "dash.xex", 9) == 0) {    // with its NUL
                    image.Write(address + i, "load.xex", 9);
                    dashDone = true;
                    break;
                }
            }
        }
    }

    if (arcade) {
        if (arcadeDone) {
            if (out != nullptr)
                fprintf(out, "  patched force all arcade games to be licensed/unlocked/full\n");
            changed = true;
        } else if (out != nullptr) {
            fprintf(out, "  error patching force all arcade games to be licensed/unlocked/full\n");
        }
    }
    if (kinect) {
        if (kinectDone) {
            if (out != nullptr)
                fprintf(out, "  patched allow unauthenticated kinect hw usage\n");
            changed = true;
        } else if (out != nullptr) {
            fprintf(out, "  error patching allow unauthenticated kinect hw usage\n");
        }
    }
    if (dash) {
        if (dashDone) {
            if (out != nullptr)
                fprintf(out, "  patched loads load.xex instead of dash.xex\n");
            changed = true;
        } else if (out != nullptr) {
            fprintf(out, "  error patching loads load.xex instead of dash.xex\n");
        }
    }
    if (changed)
        Xex_SetBasefile(xex, image);                    // inlined in the original
    return changed;
}

// ---------------------------------------------------------------------------------------------
// 00404CA0: xbdm.xex. Bit 1: allow access to the extra drives in network neighbourhood; bit 2:
// stop flagging slim devkits as testkits. Mask 0 lists them.
//
// Both patches start from one code site, found by pattern. Walking forward from it: the first
// "lwz r11, lo(rX)" gives the low half of a global's address and its base register rX; for bit 1
// the first "bl" after it has every "li r5, n" in the called function but the first turned into
// "li r5, 1". Walking back from where the forward walk stopped (to the function's mflr r12, at most
// 320 bytes) the "lis rX, hi" gives the high half. That global, when it lies in .data, is set to 1
// in the image; this is the whole of bit 2 and the second half of bit 1.

static const uint32_t kXbdmSite1[3]     = { 0x38A00000, 0x4BFFC5D9, 0x4BFFECF5 };   // li r5,0; bl; bl
static const uint32_t kXbdmSite1Mask[3] = { 0xFFFFFFFF, 0xFC000001, 0xFC000001 };
static const uint32_t kXbdmSite2[5]     = { 0x816B8084, 0x2F0B0000, 0x419A0008, 0x4BFFD989, 0x39610058 };
static const uint32_t kXbdmSite2Mask[5] = { 0xFE000000, 0xFFFFFFFF, 0xFFFFFFFF, 0xFC000001, 0xFF000000 };

static const uint32_t kPpcLwzR11     = 0x81600000;    // lwz r11, d(rA)   under mask 0xFFE00000
static const uint32_t kPpcBl         = 0x48000001;    // bl target        under mask 0xFC000001
static const uint32_t kPpcLis        = 0x3C000000;    // lis rD, hi       (rD in bits 21-25)
static const uint32_t kPpcLiR5       = 0x38A00000;    // li r5, n         under mask 0xFFFF0000
static const uint32_t kPpcLiR5One    = 0x38A00001;    // li r5, 1
static const uint32_t kPpcBlr        = 0x4E800020;
static const uint32_t kPpcMflrR12    = 0x7D8802A6;

bool SpecialPatches_Xbdm(Xex *xex, FILE *out, uint32_t mask)
{
    if (mask == 0) {
        if (out != nullptr) {
            fprintf(out, "  1 = allow access to extra drives in network neighbourhood\n");
            fprintf(out, "  2 = disable flagging of slim devkits as testkits\n");
        }
        return true;
    }
    if ((mask & 3) == 0) {
        if (out != nullptr)
            fprintf(out, "  unsupported patch flags\n");
        return false;
    }

    const bool extraDrives = (mask & 1) != 0, slimNotTestkit = (mask & 2) != 0;
    bool loadFound = false;         // the lwz r11 (low half, base register)
    bool callPatched = false;       // bit 1's li r5 rewrite
    bool lisFound = false;          // the lis (high half)
    bool globalWritten = false;     // the global set to 1
    uint32_t globalAddress = 0;     // the global's virtual address, built from lis + lwz
    uint32_t baseRegister = 0;
    bool changed = false;

    ByteBuf image = xex->basefile;
    PeImage pe = { &image };

    for (int32_t section = 0; section < Pe_GetSectionCount(image); ++section) {
        char name[9];
        Pe_GetSectionName(&pe, section, name);

        if (strcmp(name, ".text") == 0) {
            uint32_t address = 0, size = 0;
            Pe_GetSectionVirtualAddress(&pe, section, &address);
            Pe_GetSectionVirtualSize(&pe, section, &size);
            std::vector<uint8_t> text(size);
            image.Read(address, text.data(), size);

            int32_t at = FindMaskedWords(text.data(), size, kXbdmSite1, kXbdmSite1Mask, 12);
            if (at < 0)
                at = FindMaskedWords(text.data(), size, kXbdmSite2, kXbdmSite2Mask, 20);
            if (at < 0)
                continue;
            const uint32_t site = address + at;     // image offset of the match

            // Forward, at most 80 bytes.
            int32_t i = 0;
            for (; i < 80; i += 4) {
                if (!extraDrives && !slimNotTestkit)
                    break;
                const uint32_t word = image.ReadBE32(site + i);
                if (!loadFound && (word & 0xFFE00000) == kPpcLwzR11) {
                    globalAddress = (uint32_t)(int32_t)(int16_t)word;
                    baseRegister = (word >> 16) & 0x1F;
                    loadFound = true;
                }
                if (extraDrives) {
                    if (!loadFound)
                        continue;
                    if (!callPatched && (word & 0xFC000001) == kPpcBl) {
                        uint32_t displacement = word & 0xFFFFFC;
                        if (displacement >= 0x800000)
                            displacement |= 0xFF000000;
                        uint32_t callee = site + i + displacement;
                        bool firstLi = true;
                        for (; image.ReadBE32(callee) != kPpcBlr; callee += 4) {
                            if ((image.ReadBE32(callee) & 0xFFFF0000) == kPpcLiR5) {
                                if (!firstLi)
                                    image.WriteBE32(callee, kPpcLiR5One);
                                firstLi = false;
                            }
                        }
                        callPatched = true;
                    }
                    if (!callPatched)
                        continue;
                }
                if (!slimNotTestkit || loadFound)
                    break;
            }

            // Backward from where that stopped, to the function's start or 320 bytes before the site.
            for (int32_t j = i; j > -320; j -= 4) {
                const uint32_t word = image.ReadBE32(site + j);
                if ((extraDrives || slimNotTestkit) && !lisFound
                    && (word & 0xFFFF0000) == (kPpcLis | baseRegister << 21)) {
                    globalAddress += word << 16;
                    lisFound = true;
                    break;
                }
                if (word == kPpcMflrR12)
                    break;
            }
        } else if (strcmp(name, ".data") == 0) {
            uint32_t address = 0, size = 0;
            Pe_GetSectionVirtualAddress(&pe, section, &address);
            Pe_GetSectionVirtualSize(&pe, section, &size);
            const uint32_t globalOffset = globalAddress - xex->loadAddress;   // image offset
            if ((extraDrives || slimNotTestkit) && lisFound && globalOffset - address + 4 <= size) {
                image.WriteBE32(globalOffset, 1);
                globalWritten = true;
                break;
            }
        }
    }

    if (extraDrives) {
        if (callPatched && globalWritten) {
            if (out != nullptr)
                fprintf(out, "  patched allow access to extra drives in network neighbourhood\n");
            changed = true;
        } else if (out != nullptr) {
            fprintf(out, "  error patching allow access to extra drives in network neighbourhood\n");
        }
    }
    if (slimNotTestkit) {
        if (globalWritten) {
            if (out != nullptr)
                fprintf(out, "  patched disable flagging of slim devkits as testkits\n");
            changed = true;
        } else if (out != nullptr) {
            fprintf(out, "  error patching disable flagging of slim devkits as testkits\n");
        }
    }
    if (changed)
        Xex_SetBasefile(xex, image);                    // inlined in the original
    return changed;
}

// Defined at the end of this file; declared here because SpecialPatches_List (below) dispatches to them.
bool SpecialPatches_406FE0(Xex *xex, uint32_t mask, FILE *out);       // 00406FE0
bool SpecialPatches_407040(Xex *xex, uint32_t mask, FILE *out);       // 00407040
bool SpecialPatches_4070A0(Xex *xex, uint32_t mask, FILE *out);       // 004070A0
bool SpecialPatches_407920(Xex *xex, uint32_t mask, FILE *out);       // 00407920

// ---------------------------------------------------------------------------------------------
// 00403C00: -s. Picks the patch set by title ID, and for title ID 0 (system modules) and the
// dashboard by the bounding path / original PE name. Mask 0 lists the patches; otherwise applies
// the selected bits. True if anything was listed or patched.
bool SpecialPatches_List(FILE *out, Xex *xex, uint32_t mask)
{
    if (xex->executionInfo == nullptr)
        return false;
    const uint32_t titleId = xex->executionInfo->titleId;

    char boundingPath[1024] = {}, peName[1024] = {};
    if (xex->boundingPath != nullptr) {
        strncpy(boundingPath, xex->boundingPath, sizeof boundingPath - 1);
        boundingPath[sizeof boundingPath - 1] = '\0';
    }
    if (xex->originalPeName != nullptr) {
        strncpy(peName, xex->originalPeName, sizeof peName - 1);
        peName[sizeof peName - 1] = '\0';
    }
    auto named = [&](const char *s) { return strstr(boundingPath, s) != nullptr || strstr(peName, s) != nullptr; };

    switch (titleId) {
    case 0:
        if (named("xam"))
            return SpecialPatches_Xam(xex, mask, out);
        if (named("xbdm"))
            return SpecialPatches_Xbdm(xex, out, mask);
        break;
    case 0x373307D2: case 0x373387D4: case 0x545607D3: case 0x545687D7:
        return SpecialPatches_406FE0(xex, mask, out);
    case 0x45410829: case 0x45410869: case 0x45410889: case 0x454108B1: case 0x45410914:
    case 0x575207F0:
        return SpecialPatches_407040(xex, mask, out);
    case 0xFFFE07D2:                                    // the dashboard
        if (named("xefutitle"))
            break;
        if (named("xbox"))
            return SpecialPatches_4070A0(xex, mask, out);
        // The original also tests for "xefu" here and ignores the result.
        return SpecialPatches_407920(xex, mask, out);
    }
    if (out != nullptr)
        fprintf(out, "  no special patch found for this xex\n");
    return false;
}

// ---------------------------------------------------------------------------------------------
// -s support for a few titles whose basefile is patched in place rather than by a fixed byte
// search. The signatures below are deliberately not real instructions - they are marker byte runs
// the original author planted in the retail code so this routine can find the spots to edit.

static void StoreBE32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

// The HMAC-SHA1 message (00405310's .data step) is a fixed run of bytes embedded in the original's
// .data - key material and constants, not reproduced in this source (see keys.cpp). A build that
// extracts the .data ranges supplies their contents; only the lengths matter to the logic here.
extern const uint8_t byte_468350[0x110];
extern const uint8_t byte_468334[0x1A];
extern const uint8_t byte_468460[0x08];
extern const uint8_t byte_468468[0x590];
extern const uint8_t byte_4689F8[0x20];
extern const uint8_t byte_468A18[0x10];
extern const uint8_t byte_468A28[0x10];

// 00405310: apply the special patch to xex's basefile. Walks the basefile's PE sections and, for
// the ones it recognises, edits them in place:
//   .rdata  one 8-byte marker is rewritten to a second form (two orderings are accepted).
//   .text   a 32-byte marker is rewritten, then the call graph around it is followed to three
//           functions whose prologues/bodies are patched: the first function's frame is grown by
//           400 bytes and its two `li r3,0` become `addi r3,r1,frame-32`; the second has its
//           `addi r3,r3,0xE0` and `cmplwi r3,8` neutralised; the third grows its frame by 16 and
//           gains two `std r8,(r7)` stores. The marker also encodes, via a lis/addi register pair
//           reached by walking back from a call site, a pointer into .data and a block count.
//   .data   each 16-byte block at that pointer is replaced by HMAC-SHA1(key = block) over a fixed
//           run of embedded bytes, truncated to 16 bytes - re-keying the title.
// Returns true once every recognised section has been handled and the edited image stored back; a
// recognised section whose marker or expected code shape is missing makes the whole call fail.
bool SpecialPatches_Apply(Xex *xex)
{
    ByteBuf image = xex->basefile;
    PeImage pe = { &image };
    const uint32_t imageBase = ReadImageBase(image);   // recomputed inline everywhere in the original

    // Value carried from the .text pass to the .data pass: a pointer into .data and how many
    // 16-byte blocks to re-key there. .text always precedes .data in these basefiles.
    uint32_t dataPointer = 0;
    int32_t blockCount = 0;

    for (int32_t section = 0; section < Pe_GetSectionCount(image); ++section) {
        char name[9];
        Pe_GetSectionName(&pe, section, name);

        if (strcmp(name, ".rdata") == 0) {
            uint32_t address = 0, size = 0;
            Pe_GetSectionVirtualAddress(&pe, section, &address);
            Pe_GetSectionVirtualSize(&pe, section, &size);
            std::vector<uint8_t> rdata(size);
            image.Read(address, rdata.data(), size);

            // Two accepted marker orderings, each rewritten to its paired form. The scan is
            // byte-granular (not word-aligned) and anchored on the leading 0 byte.
            static const uint8_t findA[8] = { 0, 1, 2, 0x4B, 0, 1, 2, 0x42 };
            static const uint8_t replA[8] = { 0, 1, 1, 0x5B, 0, 1, 1, 0x59 };
            static const uint8_t findB[8] = { 0, 1, 2, 0x42, 0, 1, 2, 0x4B };
            static const uint8_t replB[8] = { 0, 1, 1, 0x59, 0, 1, 1, 0x5B };

            bool patched = false;
            for (int32_t off = 0; off < (int32_t)size - 8; ++off) {
                if (rdata[off] != 0)
                    continue;
                if (memcmp(&rdata[off], findA, 8) == 0) {
                    image.Write(address + off, replA, 8);
                    patched = true;
                    break;
                }
                if (memcmp(&rdata[off], findB, 8) == 0) {
                    image.Write(address + off, replB, 8);
                    patched = true;
                    break;
                }
            }
            if (!patched)
                return false;
        } else if (strcmp(name, ".text") == 0) {
            uint32_t address = 0, size = 0;
            Pe_GetSectionVirtualAddress(&pe, section, &address);
            Pe_GetSectionVirtualSize(&pe, section, &size);
            std::vector<uint8_t> text(size);
            image.Read(address, text.data(), size);

            // 32-byte marker: two halves each ending in `mtctr r11; bctr` (7D6903A6 4E800420). The
            // two halves differ only by a trailing tag byte (0x42 vs 0x4B); both orderings are
            // accepted and rewritten to the paired form (tag bytes 0x59/0x5B, middle 0x02 -> 0x01).
            static const uint8_t findTagB[32] = {
                0x01,0x01,0x02,0x42, 0x02,0x01,0x02,0x42, 0x7D,0x69,0x03,0xA6, 0x4E,0x80,0x04,0x20,
                0x01,0x01,0x02,0x4B, 0x02,0x01,0x02,0x4B, 0x7D,0x69,0x03,0xA6, 0x4E,0x80,0x04,0x20 };
            static const uint8_t replTagB[32] = {
                0x01,0x01,0x01,0x59, 0x02,0x01,0x01,0x59, 0x7D,0x69,0x03,0xA6, 0x4E,0x80,0x04,0x20,
                0x01,0x01,0x01,0x5B, 0x02,0x01,0x01,0x5B, 0x7D,0x69,0x03,0xA6, 0x4E,0x80,0x04,0x20 };
            static const uint8_t findTagK[32] = {
                0x01,0x01,0x02,0x4B, 0x02,0x01,0x02,0x4B, 0x7D,0x69,0x03,0xA6, 0x4E,0x80,0x04,0x20,
                0x01,0x01,0x02,0x42, 0x02,0x01,0x02,0x42, 0x7D,0x69,0x03,0xA6, 0x4E,0x80,0x04,0x20 };
            static const uint8_t replTagK[32] = {
                0x01,0x01,0x01,0x5B, 0x02,0x01,0x01,0x5B, 0x7D,0x69,0x03,0xA6, 0x4E,0x80,0x04,0x20,
                0x01,0x01,0x01,0x59, 0x02,0x01,0x01,0x59, 0x7D,0x69,0x03,0xA6, 0x4E,0x80,0x04,0x20 };

            uint32_t markerVA = 0;
            for (int32_t off = 0; off < (int32_t)size - 32; ++off) {
                if (text[off] != 1)
                    continue;
                if (memcmp(&text[off], findTagB, 32) == 0) {
                    memcpy(&text[off], replTagB, 32);
                    markerVA = address + off + imageBase;
                    break;
                }
                if (memcmp(&text[off], findTagK, 32) == 0) {
                    memcpy(&text[off], replTagK, 32);
                    markerVA = address + off + imageBase;
                    break;
                }
            }
            if (markerVA == 0)
                return false;

            // Find the `bl` that targets the marker, then walk back to its `mflr r12` to get the
            // start of the function that contains it (funcA).
            uint32_t funcA = 0;
            {
                int32_t off = 0;
                for (; off < (int32_t)size - 4; off += 4) {
                    uint32_t pc = address + off + imageBase;
                    if (LoadBE32(&text[off]) == (0x48000001u | (uint32_t)(markerVA - pc)))
                        break;
                }
                if (off >= (int32_t)size - 4)
                    return false;
                while (LoadBE32(&text[off]) != 0x7D8802A6u)
                    off -= 4;
                funcA = address + off + imageBase;
            }

            // Find the `bl` that targets funcA (its call site, blSite), and the start of the
            // function containing that call (funcB).
            uint32_t funcB = 0;
            int32_t blSite = 0;
            {
                int32_t off = 0;
                for (; off < (int32_t)size - 4; off += 4) {
                    uint32_t pc = address + off + imageBase;
                    if (LoadBE32(&text[off]) == (0x48000001u | (uint32_t)(funcA - pc)))
                        break;
                }
                if (off >= (int32_t)size - 4)
                    return false;
                blSite = off;
                while (LoadBE32(&text[off]) != 0x7D8802A6u)
                    off -= 4;
                funcB = address + off + imageBase;
            }

            // The first unconditional branch after the call site points at a third function (func3).
            uint32_t func3 = 0;
            {
                int32_t off = blSite + 4;
                while (off < (int32_t)size && (LoadBE32(&text[off]) & 0xF8000000u) != 0x48000000u)
                    off += 4;
                if (off < (int32_t)size) {
                    uint32_t word = LoadBE32(&text[off]);
                    int32_t disp = (int32_t)(word & 0x00FFFFFCu);
                    if (disp & 0x00800000)
                        disp |= (int32_t)0xFF000000u;        // sign-extend the 24-bit displacement
                    func3 = address + off + imageBase + (uint32_t)disp;
                }
            }

            // Recover the .data pointer and the block count. Walking back from the call site toward
            // funcB, a known build forms a 32-bit address with one of several `lis rH,hi /
            // addi rL,rL,lo` register pairs; the matching pair also fixes the block count. Try each
            // pair in order and stop at the first that yields a non-zero address.
            auto walkBack = [&](uint32_t addiTop, uint32_t lisTop, bool breakAtLis, int *branchesOut) -> uint32_t {
                uint32_t acc = 0;
                int branches = 0;
                for (int32_t p = blSite; address + p + imageBase > funcB; p -= 4) {
                    uint32_t word = LoadBE32(&text[p]);
                    if ((word & 0xFC000000u) == 0x48000000u)
                        ++branches;
                    if ((word & 0xFFFF0000u) == addiTop)
                        acc |= word & 0xFFFF;                // addi: low 16 bits
                    if ((word & 0xFFFF0000u) == lisTop && acc != 0) {
                        uint32_t hi = word & 0xFFFF;          // lis: high 16 bits
                        if (acc >= 0x8000)
                            --hi;                             // undo addi's sign extension
                        acc |= hi << 16;
                        if (breakAtLis)
                            break;
                    }
                }
                if (branchesOut)
                    *branchesOut = branches;
                return acc;
            };

            dataPointer = walkBack(0x388B0000u, 0x3D600000u, true, nullptr);
            blockCount = 1;
            if (dataPointer == 0) {
                int branches = 0;
                dataPointer = walkBack(0x396B0000u, 0x3D600000u, false, &branches);
                blockCount = (branches == 2) ? 4 : 2;
            }
            if (dataPointer == 0) { dataPointer = walkBack(0x396B0000u, 0x3D600000u, false, nullptr); blockCount = 2; }
            if (dataPointer == 0) { dataPointer = walkBack(0x396A0000u, 0x3D400000u, false, nullptr); blockCount = 2; }
            if (dataPointer == 0) { dataPointer = walkBack(0x394A0000u, 0x3D400000u, false, nullptr); blockCount = 3; }
            if (dataPointer == 0) { dataPointer = walkBack(0x39690000u, 0x3D200000u, false, nullptr); blockCount = 2; }
            if (dataPointer == 0)
                return false;

            // Patch funcB: grow its frame by 400 bytes and turn its two `li r3,0` into
            // `addi r3,r1,frame-32`, then widen the matching epilogue `addi r1,r1`.
            {
                int32_t off = (int32_t)(funcB - address - imageBase);
                while ((LoadBE32(&text[off]) & 0xFFFF0000u) != 0x94210000u)   // stwu r1,-frame(r1)
                    off += 4;
                int32_t frame = (uint16_t)(~(LoadBE32(&text[off]) & 0xFFFF) + 1);
                StoreBE32(&text[off], 0x94210000u | (uint16_t)(~(uint32_t)(frame + 399)));  // -(frame+400)
                const uint32_t addiR3 = 0x38610000u | ((uint32_t)(frame - 32) & 0xFFFF);
                for (int i = 0; i < 2; ++i) {
                    off += 4;
                    while (LoadBE32(&text[off]) != 0x38600000u)                // li r3,0
                        off += 4;
                    StoreBE32(&text[off], addiR3);
                }
                off += 4;
                while ((LoadBE32(&text[off]) & 0xFFFF0000u) != 0x38210000u)    // addi r1,r1,N
                    off += 4;
                StoreBE32(&text[off], 0x38210000u | ((uint32_t)(frame + 400) & 0xFFFF));
            }

            // Patch funcA: neutralise its `addi r3,r3,0xE0` and `cmplwi r3,8` up to the `blr`,
            // turning the conditional branch after the compare into an unconditional one.
            {
                int32_t off = (int32_t)(funcA - address - imageBase);
                while (LoadBE32(&text[off]) != 0x4E800020u) {                  // blr
                    uint32_t word = LoadBE32(&text[off]);
                    if (word == 0x386300E0u) {                                 // addi r3,r3,0xE0 -> nop
                        StoreBE32(&text[off], 0x60000000u);
                    } else if (word == 0x2B030008u) {                          // cmplwi r3,8 -> nop; next -> b
                        StoreBE32(&text[off], 0x60000000u);
                        off += 4;
                        StoreBE32(&text[off], 0x48000000u | (LoadBE32(&text[off]) & 0xFFFF));
                    }
                    off += 4;
                }
            }

            // Patch func3: grow its frame by 16 bytes, neutralise any `cmplwi r3,8`, turn its
            // `li r7,0` into `addi r7,r1,frame-16` followed by two `std r8,(r7)` stores, then widen
            // the matching epilogue `addi r1,r1`.
            {
                int32_t off = (int32_t)(func3 - address - imageBase);
                while ((LoadBE32(&text[off]) & 0xFFFF0000u) != 0x94210000u)    // stwu r1,-frame(r1)
                    off += 4;
                int32_t frame = (uint16_t)(~(LoadBE32(&text[off]) & 0xFFFF) + 1);
                StoreBE32(&text[off], 0x94210000u | (uint16_t)(~(uint32_t)(frame + 15)));   // -(frame+16)
                while (LoadBE32(&text[off]) != 0x38E00000u) {                  // li r7,0
                    if (LoadBE32(&text[off]) == 0x2B030008u) {                 // cmplwi r3,8 -> nop; next -> b
                        StoreBE32(&text[off], 0x60000000u);
                        off += 4;
                        StoreBE32(&text[off], 0x48000000u | (LoadBE32(&text[off]) & 0xFFFF));
                    }
                    off += 4;
                }
                StoreBE32(&text[off], 0x38E10000u | ((uint32_t)(frame - 16) & 0xFFFF));     // addi r7,r1,frame-16
                StoreBE32(&text[off + 4], 0xF9070000u);                        // std r8,0(r7)
                StoreBE32(&text[off + 8], 0xF9070008u);                        // std r8,8(r7)
                off += 12;
                while ((LoadBE32(&text[off]) & 0xFFFF0000u) != 0x38210000u)    // addi r1,r1,N
                    off += 4;
                StoreBE32(&text[off], 0x38210000u | ((uint32_t)(frame + 16) & 0xFFFF));
            }

            image.Write(address, text.data(), size);
        } else if (strcmp(name, ".data") == 0) {
            // Re-key: replace each 16-byte block at the recovered pointer with the low 16 bytes of
            // HMAC-SHA1(key = block) over the fixed run of embedded bytes.
            int32_t total = 16 * blockCount;
            std::vector<uint8_t> blocks(total);
            int32_t fileOffset = (int32_t)(dataPointer - imageBase);
            image.Read(fileOffset, blocks.data(), total);

            for (int32_t b = 0; b < total; b += 16) {
                SHA_CTX ctx[2];
                HmacSha1_Init(ctx, &blocks[b]);
                SHA1_Update(&ctx[0], byte_468350, 0x110);
                SHA1_Update(&ctx[0], byte_468334, 0x1A);
                SHA1_Update(&ctx[0], byte_468460, 0x08);
                SHA1_Update(&ctx[0], byte_468468, 0x590);
                SHA1_Update(&ctx[0], byte_4689F8, 0x20);
                SHA1_Update(&ctx[0], byte_468A18, 0x10);
                SHA1_Update(&ctx[0], byte_468A28, 0x10);
                HmacSha1_Final(ctx, &blocks[b]);
            }
            image.Write(fileOffset, blocks.data(), total);
        }
    }

    xex->basefile = image;
    return true;
}

// ---------------------------------------------------------------------------------------------
// 00406FE0: -s dispatch for Dance Central - patch its crypt to run on devkits. mask 0 lists the
// option; mask bit 0 applies the patch. Returns true when listed or patched, false otherwise.
bool SpecialPatches_406FE0(Xex *xex, uint32_t mask, FILE *out)
{
    if (mask == 0)
    {
        if (out)
            fprintf(out, "  1 = patch dance central crypt to work on devkits\n");
        return true;
    }
    if ((mask & 1) == 0)
    {
        if (out)
            fprintf(out, "  unsupported patch flags\n");
        return false;
    }
    bool patched = SpecialPatches_Apply(xex);
    if (patched && out)
        fprintf(out, "  patched dance central crypt to work on devkits\n");
    return patched;
}

// ---------------------------------------------------------------------------------------------
// 00407040: -s dispatch for Rock Band - patch its crypt to run on devkits. mask 0 lists the
// option; mask bit 0 applies the patch. Returns true when listed or patched, false otherwise.
bool SpecialPatches_407040(Xex *xex, uint32_t mask, FILE *out)
{
    if (mask == 0)
    {
        if (out)
            fprintf(out, "  1 = patch rockband crypt to work on devkits\n");
        return true;
    }
    if ((mask & 1) == 0)
    {
        if (out)
            fprintf(out, "  unsupported patch flags\n");
        return false;
    }
    bool patched = SpecialPatches_Apply(xex);
    if (patched && out)
        fprintf(out, "  patched rockband crypt to work on devkits\n");
    return patched;
}

// ---------------------------------------------------------------------------------------------
// 004070A0: the -s 1 "allow unsupported xbox1 games" patch. With mask 0 it lists its one option.
// Otherwise it edits a working copy of the basefile and, if anything matched, stores it back:
//   - In .rdata every "update:\<rest>" launch path becomes "X:\<rest>", so the title loads from a
//     drive path instead of the update partition.
//   - In .text it finds a 20-byte "unsupported game" guard (lis r11,HI / mr r10,r3 / addi r11,r11,LO
//     / li r9,5 / mtctr r9), replaces that guard's conditional branches with nops, and zeroes the
//     4-byte field at (r11's effective address - loadAddress + 12) that the guard reads.
// Returns true when the flags are supported (bit 1); the "patched" line prints only if something
// actually matched.

// Read the big-endian PPC instruction word at byte offset pos.
static uint32_t ReadInstrBE32(const uint8_t *code, int32_t pos)
{
    return (uint32_t(code[pos]) << 24) | (uint32_t(code[pos + 1]) << 16)
         | (uint32_t(code[pos + 2]) << 8) | code[pos + 3];
}

// A `bc` conditional branch here has top byte 0x40 (branch-if-false) or 0x41 (branch-if-true) and
// second byte 0x9A; that is all the original compares (it masks the low bits away).
static bool IsCondBranch(const uint8_t *code, int32_t pos, uint8_t topByte)
{
    return code[pos] == topByte && code[pos + 1] == 0x9A;
}

// Overwrite the instruction at pos with a PPC nop (0x60000000, big-endian).
static void WriteNop(uint8_t *code, int32_t pos)
{
    code[pos] = 0x60; code[pos + 1] = 0; code[pos + 2] = 0; code[pos + 3] = 0;
}

// From the matched guard, walk for one conditional branch to nop. step is -4 (backward) or +4
// (forward); branchTop is 0x40 or 0x41; the walk gives up if it reaches guard (an mflr or blr)
// before the branch.
static void NeutralizeBranch(uint8_t *code, int32_t match, int32_t step,
                             uint8_t branchTop, uint32_t guard)
{
    int32_t pos = match;
    while (!IsCondBranch(code, pos, branchTop)) {
        pos += step;
        if (ReadInstrBE32(code, pos) == guard)
            return;                      // hit the guard first: nothing to patch
    }
    WriteNop(code, pos);
}

bool SpecialPatches_4070A0(Xex *xex, uint32_t mask, FILE *out)
{
    if (mask == 0) {
        if (out)
            fprintf(out, "  1 = allow unsupported xbox1 games\n");
        return true;
    }
    if ((mask & 1) == 0) {
        if (out)
            fprintf(out, "  unsupported patch flags\n");
        return false;
    }

    ByteBuf image = xex->basefile;       // edit a working copy
    PeImage pe = { &image };
    bool patched = false;

    for (int32_t section = 0; section < Pe_GetSectionCount(image); ++section) {
        char name[9];
        Pe_GetSectionName(&pe, section, name);

        if (strcmp(name, ".rdata") == 0) {
            uint32_t address = 0, size = 0;
            Pe_GetSectionVirtualAddress(&pe, section, &address);
            Pe_GetSectionVirtualSize(&pe, section, &size);
            std::vector<uint8_t> data(size);
            image.Read(address, data.data(), size);      // zero-padded past the file's end

            for (int32_t at = 0; at + 9 < (int32_t)size; ++at) {
                if (memcmp(&data[at], "update:\\", 8) != 0)
                    continue;
                // Save the path tail (everything after "update:\") before overwriting the string.
                int32_t restStart = at + 8;
                int32_t restLen = 0;
                while (restStart + restLen < (int32_t)size && data[restStart + restLen] != 0)
                    ++restLen;
                std::vector<uint8_t> rest(data.begin() + restStart,
                                          data.begin() + restStart + restLen);
                memset(&data[at], 0, 8 + restLen);        // clear "update:\<rest>"
                data[at] = 'X'; data[at + 1] = ':'; data[at + 2] = '\\';
                memcpy(&data[at + 3], rest.data(), restLen);   // leaves "X:\<rest>\0"
                patched = true;
            }
            image.Write(address, data.data(), size);
            continue;
        }

        if (strcmp(name, ".text") != 0)
            continue;

        // The guard to find: lis r11,HI / mr r10,r3 / addi r11,r11,LO / li r9,5 / mtctr r9.
        static const uint32_t pattern[5] = { 0x3D608200, 0x7C6A1B78, 0x396B06F4, 0x39200005, 0x7D2903A6 };
        static const uint32_t patMask[5] = { 0xFFFF0000, 0xFFFFFFFF, 0xFFFF0000, 0xFFFFFFFF, 0xFFFFFFFF };

        uint32_t address = 0, size = 0;
        Pe_GetSectionVirtualAddress(&pe, section, &address);
        Pe_GetSectionVirtualSize(&pe, section, &size);
        std::vector<uint8_t> text(size);
        image.Read(address, text.data(), size);

        int32_t m = FindMaskedWords(text.data(), (int32_t)size, pattern, patMask, 20);
        if (m >= 0) {
            uint32_t atMatch = ReadInstrBE32(text.data(), m);
            // Neutralize the guard's branches: a branch-if-false and a branch-if-true above it
            // (bounded by the function's mflr), and a branch-if-true below it (bounded by the blr).
            if (atMatch != 0x7D8802A6) {                 // mflr r12
                NeutralizeBranch(text.data(), m, -4, 0x40, 0x7D8802A6);
                NeutralizeBranch(text.data(), m, -4, 0x41, 0x7D8802A6);
            }
            if (atMatch != 0x4E800020)                   // blr
                NeutralizeBranch(text.data(), m, +4, 0x41, 0x4E800020);

            // r11 = (HI << 16) + signed LO from the lis/addi pair; turn that address into a file
            // offset and zero the 4-byte field 12 bytes into the structure it points at.
            uint32_t hi = (uint32_t(text[m + 2]) << 8) | text[m + 3];
            int32_t  lo = (int16_t)((text[m + 10] << 8) | text[m + 11]);
            int32_t  target = (int32_t)((hi << 16) - xex->loadAddress) + lo + 12;
            uint8_t  zeros[4] = { 0, 0, 0, 0 };
            image.Write(target, zeros, 4);               // grows + zero-fills if past the end

            patched = true;
        }
        image.Write(address, text.data(), size);
    }

    if (patched) {
        if (out)
            fprintf(out, "  patched allow unsupported xbox1 games\n");
        xex->basefile = image;
    }
    return patched;
}

// ---------------------------------------------------------------------------------------------
// 00407920: the -s 8 "xbe/check" patcher. With mask 0 it lists its options; otherwise it works on a
// copy of the basefile, pattern-scans the copy for each selected patch and writes the replacement
// bytes at (fileOffset + match), then stores the patched copy back into xex->basefile. Returns true
// unless a selected patch could not be located.
//
// Each table entry is a masked byte-pattern to find plus the bytes to write when it matches. The
// patterns, masks and replacements live in the exe's .data and are not copied into this source (a
// ranges tool would read them), so the tables are declared extern here.
struct CheckPatch
{
    const uint8_t *pattern;     // bytes to find, each compared under mask
    const uint8_t *mask;        // per-byte compare mask
    int32_t        length;      // pattern length
    uint32_t       fileOffset;  // base file offset; the match position is added to it
    const char    *name;        // shown in the "patched"/"error" line
    const uint8_t *repl;        // replacement bytes
    uint32_t       replLen;     // replacement length
};

// off_468E08: bits 0x02..0x20 (emulator / kernel xbe checks), one patch each.
extern const CheckPatch kXbeCheckPatches[5];
// off_468DB0: bit 0x01 (fix retail/debug address xor handling); exactly one of the three alternative
// patterns is expected to match the file.
extern const CheckPatch kXorFixPatches[3];

bool SpecialPatches_407920(Xex *xex, uint32_t mask, FILE *out)
{
    if (mask == 0)
    {
        if (out)
        {
            fprintf(out, "   1 = fix retail/debug address xor handling\n");
            fprintf(out, "   2 = remove emulator xbe signature check\n");
            fprintf(out, "   4 = remove kernel xbe signature check\n");
            fprintf(out, "   8 = remove kernel xbe region check\n");
            fprintf(out, "  10 = remove kernel xbe media check\n");
            fprintf(out, "  20 = remove kernel xbe hash check\n");
        }
        return true;
    }
    if ((mask & 0xFF) == 0)              // only bits above the low byte are set: nothing to do
    {
        if (out)
            fprintf(out, "  unsupported patch flags\n");
        return false;
    }

    bool ok = true;
    ByteBuf image = xex->basefile;       // patch a working copy
    int32_t size = image.size;
    std::vector<uint8_t> buf(size);
    image.Read(0, buf.data(), size);

    // bits 0x02..0x20: apply each selected patch; a selected patch that is not found is an error.
    for (int i = 0; i < 5; ++i)
    {
        if (((2 << i) & mask) == 0)
            continue;
        const CheckPatch &patch = kXbeCheckPatches[i];
        int32_t at = FindMaskedBytes(buf.data(), size, patch.pattern, patch.mask, patch.length);
        if (at <= 0)                     // not found (the original also rejects a match at offset 0)
        {
            if (out)
                fprintf(out, "  error patching %s\n", patch.name);
            ok = false;
        }
        else
        {
            if (out)
                fprintf(out, "  patched %s\n", patch.name);
            memcpy(buf.data() + patch.fileOffset + at, patch.repl, patch.replLen);
        }
    }

    // bit 0x01: try all three alternatives; exactly one must match.
    if (mask & 1)
    {
        int matches = 0;
        for (int i = 0; i < 3; ++i)
        {
            const CheckPatch &patch = kXorFixPatches[i];
            int32_t at = FindMaskedBytes(buf.data(), size, patch.pattern, patch.mask, patch.length);
            if (at > 0)
            {
                if (out)
                    fprintf(out, "  patched %s\n", patch.name);
                memcpy(buf.data() + patch.fileOffset + at, patch.repl, patch.replLen);
                ++matches;
            }
        }
        if (matches != 1)
        {
            if (out)
                fprintf(out, "  error patching %s\n", kXorFixPatches[0].name);
            ok = false;
        }
    }

    image.Write(0, buf.data(), size);
    xex->basefile = image;
    return ok;
}
