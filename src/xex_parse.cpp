// xex_parse.cpp - reading a .xex file's headers into the Xex object.
// Rewritten by hand from XexTool v6.3. The file on disk is big-endian; everything is swapped to
// host order as it is read. Addresses in comments are the original functions.
#include <cstring>
#include <openssl/aes.h>
#include "xextool.h"

bool Xex_ParseOptionalHeader(const XexHeaderEntry *entry, XexCtx *ctx, const ByteBuf &data);  // 0041B190

// ---------------------------------------------------------------------------------------------
// Small byte-swap helpers over a ByteBuf. The original repeats ReadBE32 + Write(4) inline each time.
static void SwapU16(ByteBuf &buf, int32_t offset)
{
    uint32_t value = buf.ReadBE16(offset);
    buf.Write(offset, &value, 2);
}

static void SwapU32(ByteBuf &buf, int32_t offset)
{
    uint32_t value = buf.ReadBE32(offset);
    buf.Write(offset, &value, 4);
}

static void SwapU64(ByteBuf &buf, int32_t offset)
{
    uint64_t value = buf.ReadBE64(offset);
    buf.Write(offset, &value, 8);
}

// 00415610 LoadBE32: swaps a big-endian dword in place.
static void LoadBE32(uint32_t *value)
{
    *value = Swap32(*value);
}

// 00415540: swaps the four version words of a static library entry in place.
static void SwapLibraryVersion(uint16_t version[4])
{
    for (int i = 0; i < 4; i++)
        version[i] = (uint16_t)((version[i] >> 8) | (version[i] << 8));
}

// ---------------------------------------------------------------------------------------------
// 00416840 Xex_SwapOptionalHeader: swaps one optional header's data block to host order, field by
// field. Keys not listed here hold only bytes (or nothing) and are left as they are.
void Xex_SwapOptionalHeader(ByteBuf &data, const XexHeaderEntry *entry)
{
    if ((entry->key & 0xFF) == 0xFF)          // block headers start with their size
        SwapU32(data, 0);
    uint32_t blockSize = data.ReadU32(0);

    switch (entry->key) {
    case XEX_HEADER_RESOURCE_INFO:            // { name[8]; address; size } per entry
        for (uint32_t i = 0, n = (blockSize - 4) >> 4; i < n; i++) {
            SwapU32(data, 12 + 16 * i);
            SwapU32(data, 16 + 16 * i);
        }
        break;

    case XEX_HEADER_FILE_FORMAT_INFO: {
        SwapU16(data, 4);                     // encryption type
        SwapU16(data, 6);                     // compression type
        uint16_t compression = data.ReadU16(6);
        if (compression == 1) {               // basic: { dataSize; zeroSize } blocks
            for (uint32_t i = 0, n = (blockSize - 8) >> 3; i < n; i++) {
                SwapU32(data, 8 + 8 * i);
                SwapU32(data, 12 + 8 * i);
            }
        } else if (compression == 2 || compression == 3) {
            SwapU32(data, 8);                 // window size
            SwapU32(data, 12);                // first block size
        }
        break;
    }

    case XEX_HEADER_DELTA_PATCH_DESCRIPTOR: {
        uint32_t value;
        data.Read(4, &value, 4); LoadBE32(&value); data.Write(4, &value, 4);   // target version
        data.Read(8, &value, 4); LoadBE32(&value); data.Write(8, &value, 4);   // source version
        for (int32_t offset = 48; offset <= 72; offset += 4)                   // sizes and offsets
            SwapU32(data, offset);
        break;
    }

    case XEX_HEADER_KEYVAULT_PRIVILEGES:
    case XEX_HEADER_DATE_RANGE:
        SwapU64(data, 0);
        SwapU64(data, 8);
        break;

    case XEX_HEADER_IMPORT_LIBRARIES: {
        SwapU32(data, 4);                     // string table size
        SwapU32(data, 8);                     // library count
        uint32_t libraryCount = data.ReadU32(8);
        int32_t pos = (int32_t)((data.ReadU32(4) + 15) & ~3u);   // first record, after the strings
        for (uint32_t i = 0; i < libraryCount; i++) {
            SwapU32(data, pos);               // record size
            SwapU32(data, pos + 24);          // id
            SwapU32(data, pos + 28);          // version
            SwapU32(data, pos + 32);          // minimum version
            SwapU16(data, pos + 38);          // import count (the name index at +36 is not swapped)
            uint16_t count = data.ReadU16(pos + 38);
            for (uint32_t k = 0; k < count; k++)
                SwapU32(data, pos + 40 + 4 * k);
            pos += data.ReadU32(pos);
        }
        break;
    }

    case XEX_HEADER_CHECKSUM_TIMESTAMP:
    case XEX_HEADER_PAGE_HEAP_SIZE_AND_FLAGS:
    case XEX_HEADER_ENABLED_FOR_CALLCAP:
    case XEX_HEADER_EXPORTS_BY_NAME:
        SwapU32(data, 0);
        SwapU32(data, 4);
        break;

    case XEX_HEADER_STATIC_LIBRARIES:         // { name[8]; u16 version[4] } per entry
        for (uint32_t i = 0, n = (blockSize - 4) >> 4; i < n; i++) {
            uint16_t version[4];
            data.Read(12 + 16 * i, version, 8);
            SwapLibraryVersion(version);
            data.Write(12 + 16 * i, version, 8);
        }
        break;

    case XEX_HEADER_TLS_INFO:
        SwapU32(data, 0);
        SwapU32(data, 12);
        SwapU32(data, 4);
        SwapU32(data, 8);
        break;

    case XEX_HEADER_EXECUTION_INFO:           // bytes 16..19 (platform, type, disc number/count) stay
        SwapU32(data, 0);
        SwapU32(data, 4);
        SwapU32(data, 8);
        SwapU32(data, 12);
        SwapU32(data, 20);
        break;

    case XEX_HEADER_XBOX360_LOGO:
        SwapU32(data, 4);                     // image size
        break;

    case XEX_HEADER_ALTERNATE_TITLE_IDS:
        for (int32_t offset = 4; offset < (int32_t)blockSize; offset += 4)
            SwapU32(data, offset);
        break;

    default:
        break;
    }
}

// ---------------------------------------------------------------------------------------------
// 00415670 (00415720 is an identical copy that the writer calls): swaps the file header's dwords
// after the magic.
void SwapFileHeader(XexFileHeader *header)
{
    header->moduleFlags        = Swap32(header->moduleFlags);
    header->peDataOffset       = Swap32(header->peDataOffset);
    header->reserved           = Swap32(header->reserved);
    header->securityInfoOffset = Swap32(header->securityInfoOffset);
    header->headerCount        = Swap32(header->headerCount);
}

// 004158A0: splits the module flags into the Xex object's flag bytes.
static void SetModuleFlags(XexCtx *ctx, const XexFileHeader *header)
{
    Xex *xex = ctx->xex;
    uint32_t flags = header->moduleFlags;
    xex->titleModule      = (flags & 0x01) != 0;
    xex->exportsToTitle   = (flags & 0x02) != 0;
    xex->systemDebugger   = (flags & 0x04) != 0;
    xex->dllModule        = (flags & 0x08) != 0;
    xex->modulePatch      = (flags & 0x10) != 0;
    xex->patchFull        = (flags & 0x20) != 0;
    xex->patchDelta       = (flags & 0x40) != 0;
    xex->userMode         = (flags & 0x80) != 0;
    xex->moduleFlagsHigh  = flags & 0xFFFFFF00;
    xex->fileHeaderReserved = header->reserved;
}

// 00415930 (00415B00 is an identical copy that the writer calls): swaps the security info's dwords
// (the byte arrays stay as they are).
void SwapSecurityInfo(XexSecurityInfo *info)
{
    info->headerSize          = Swap32(info->headerSize);
    info->imageSize           = Swap32(info->imageSize);
    info->infoSize            = Swap32(info->infoSize);
    info->imageFlags          = Swap32(info->imageFlags);
    info->loadAddress         = Swap32(info->loadAddress);
    info->importTableCount    = Swap32(info->importTableCount);
    info->exportTable         = Swap32(info->exportTable);
    info->gameRegions         = Swap32(info->gameRegions);
    info->allowedMediaTypes   = Swap32(info->allowedMediaTypes);
    info->pageDescriptorCount = Swap32(info->pageDescriptorCount);
}

// 0041C420 / 0041C4D0 / 0041C580 / 0041C630: one function per key in the original, otherwise
// identical. Decrypts the 16-byte file key in place with AES-128 ECB. (Each one also builds an
// encryption key schedule it never uses.)
static void DecryptFileKey(const uint8_t key[16], uint8_t fileKey[16])
{
    AES_KEY decryptKey;
    AES_set_decrypt_key(key, 128, &decryptKey);
    AES_ecb_encrypt(fileKey, fileKey, &decryptKey, AES_DECRYPT);   // ossl_426B60
}

// 0041C7C0 Xex_VerifySignature: `info` is still big-endian here. Hashes the signed area (from
// +264, infoSize - 256 bytes) and checks the RSA signature at +8 against it. XeSig_Verify leaves
// its RSA result in info->signature.
bool Xex_VerifySignature(XexSecurityInfo *info)
{
    const uint8_t *raw = (const uint8_t *)info;
    uint32_t digest[5];
    XeCrypt_RotSumSha(digest, Swap32(info->infoSize) - 256, raw + 264);
    const char *salt = (Swap32(info->imageFlags) & 0x80000000) ? g_sigSaltXexAlt : g_sigSaltXex;
    return XeSig_Verify(info->signature, (const uint8_t *)digest, salt);
}

// 004161E0 Xex_LoadSecurityInfo: copies the (swapped, key-decrypted) security info into the Xex.
void Xex_LoadSecurityInfo(XexCtx *ctx, const XexSecurityInfo *info)
{
    Xex *xex = ctx->xex;

    // The original sets or clears the flag bits one at a time, and only ORs in the rest, so bits
    // 0, 4-7 and 19-26 keep any value they already had.
    xex->imageFlags = (xex->imageFlags & 0x07F800F1) | info->imageFlags;
    xex->importTableCount = info->importTableCount;
    memcpy(xex->mediaId, info->mediaId, 16);
    memcpy(xex->fileKey, info->fileKey, 16);
    xex->exportTable = info->exportTable;

    // Region bit groups are all-or-nothing: any bit set in a group sets the whole group.
    static const uint32_t regionGroups[] = {
        0x000000FF,   // North America
        0x00000100,   // Japan
        0x00000200,   // China
        0x0000FC00,   // rest of Asia
        0x00010000,   // Australia / New Zealand
        0x00FE0000,   // rest of Europe
        0xFF000000,   // rest of world
    };
    uint32_t regions = 0;
    for (uint32_t group : regionGroups)
        if (info->gameRegions & group)
            regions |= group;
    xex->gameRegions = regions;

    // Same pattern as the image flags: bits 6, 16-23 and 29-31 are only ORed in.
    xex->allowedMediaTypes = (xex->allowedMediaTypes & 0xE0FF0040) | info->allowedMediaTypes;

    xex->loadAddress = info->loadAddress;
    xex->importTableCount = info->importTableCount;    // stored a second time, as in the original
    memcpy(xex->mediaId, info->mediaId, 16);           // likewise
}

// ---------------------------------------------------------------------------------------------
// 00414CD0 Xex_Parse: reads the file header, every optional header and the security info out of
// `file` into `xex` (through ctx). Returns the raw file format info block and the image size.
// Always returns true.
bool Xex_Parse(ByteBuf *formatInfoOut, Xex *xex, XexCtx *ctx, const ByteBuf &file, uint32_t *imageSizeOut)
{
    ctx->xex = xex;

    XexFileHeader header;
    file.Read(0, &header, sizeof(header));
    SwapFileHeader(&header);
    SetModuleFlags(ctx, &header);

    // Optional header directory: headerCount entries of { key, value } after the file header.
    int32_t offset = sizeof(XexFileHeader);
    for (int32_t i = 0; i < (int32_t)header.headerCount; i++, offset += 8) {
        XexHeaderEntry entry;
        file.Read(offset, &entry, 8);
        entry.key   = Swap32(entry.key);
        entry.value = Swap32(entry.value);
        uint8_t sizeCode = (uint8_t)(entry.key & 0xFF);

        ByteBuf data;
        if (sizeCode < 2)                     // the value is the data
            data.Write(0, &entry.value, 4);
        else if (sizeCode == 0xFF)            // the value points at a block that starts with its size
            ByteBuf_CopyRange(data, file, entry.value, file.ReadBE32(entry.value));
        else                                  // the value points at sizeCode dwords
            ByteBuf_CopyRange(data, file, entry.value, 4 * sizeCode);

        Xex_SwapOptionalHeader(data, &entry);
        Xex_ParseOptionalHeader(&entry, ctx, data);
    }

    // Security info, then the signature check, which decides between the retail and devkit keys.
    XexSecurityInfo info;
    file.Read(header.securityInfoOffset, &info, sizeof(info));    // 388 bytes
    bool devkitSigned = !Xex_VerifySignature(&info);

    // This scans what Xex_VerifySignature left in the signature: the RSA result when the key checks
    // passed (an all-zero signature stays zero either way).
    bool blankSignature = true;
    for (int i = 0; i < 256; i++) {
        if (info.signature[i] != 0) {
            blankSignature = false;
            break;
        }
    }
    if (blankSignature)
        devkitSigned = false;                 // an all-zero signature is treated as retail

    SwapSecurityInfo(&info);

    xex->devkitSigned = devkitSigned;
    if (!xex->modulePatch) {                  // patches carry their key elsewhere
        bool mfg = (info.imageFlags & 6) != 0;  // manufacturing utility / support tool
        if (devkitSigned)
            DecryptFileKey(mfg ? g_xexKeyDevkitMfg : g_xexKeyDevkit, info.fileKey);
        else
            DecryptFileKey(mfg ? g_xexKeyRetailMfg : g_xexKeyRetail, info.fileKey);
    }

    Xex_LoadSecurityInfo(ctx, &info);

    // Page descriptors follow the security info: 24 bytes each, { u32 countAndInfo; digest[20] }.
    // Only the page run's size in bytes and its 4-bit info are kept.
    int32_t pageOffset = header.securityInfoOffset + sizeof(XexSecurityInfo);
    for (int32_t i = 0; i < (int32_t)info.pageDescriptorCount; i++, pageOffset += 24) {
        uint8_t raw[24];
        file.Read(pageOffset, raw, 24);
        uint32_t countAndInfo = (raw[0] << 24) | (raw[1] << 16) | (raw[2] << 8) | raw[3];
        uint32_t pageSize = (ctx->xex->imageFlags & 0x10000000) ? 0x1000 : 0x10000;   // 4 KB pages flag
        XexPage page;
        page.size = pageSize * (countAndInfo >> 4);
        page.info = (uint8_t)(countAndInfo & 0xF);
        ctx->xex->pages.push_back(page);      // 0040DF50 / uninitialized_fill_n inlined
    }

    ctx->xex->headerImage = file;
    *formatInfoOut = ctx->fileFormatInfo;
    *imageSizeOut = info.imageSize;
    return true;
}
