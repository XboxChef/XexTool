// xex_write_headers.cpp - the optional header writer used by Xex_BuildImage (xex_write.cpp): the
// header directory and the data blocks, each built in host order and swapped to file order by
// SwapOptionalHeaderForWrite, the write-direction twin of Xex_SwapOptionalHeader (xex_parse.cpp).
#include <cstring>
#include <vector>
#include "xextool.h"

static_assert(sizeof(XexHeaderEntry) == 8, "a directory entry is a key and a value");

// Host-order stores; the swap step turns them into file order.
static void PutU32(ByteBuf &buf, int32_t offset, uint32_t value) { buf.Write(offset, &value, 4); }
static void PutU16(ByteBuf &buf, int32_t offset, uint16_t value) { buf.Write(offset, &value, 2); }

// One dword from host to file order. Where the original reads the bytes, swaps them by hand
// (or with 00415640, a copy of LoadBE32) and writes them back, the result is the same.
static void SwapU32(ByteBuf &buf, int32_t offset) { buf.WriteBE32(offset, buf.ReadU32(offset)); }

// 004155B0: a copy of 00415540 (xex_parse.cpp); swaps the four version words of a static library.
static void SwapLibraryVersion(uint16_t version[4])
{
    for (int i = 0; i < 4; i++)
        version[i] = (uint16_t)((version[i] >> 8) | (version[i] << 8));
}

// ---------------------------------------------------------------------------------------------
// 004170B0: swaps one header's data block from host order to file order. Sizes and counts are
// read before they are swapped. Keys not listed hold only bytes and keep just the size swap.
static void SwapOptionalHeaderForWrite(ByteBuf &data, const XexHeaderEntry *entry)
{
    uint32_t blockSize = data.ReadU32(0);
    if ((entry->key & 0xFF) == 0xFF)          // block headers start with their size
        SwapU32(data, 0);

    switch (entry->key) {
    case 0x2FF:                               // resources: name[8], address, size
        for (uint32_t i = 0; i < (blockSize - 4) >> 4; i++) {
            SwapU32(data, 12 + 16 * i);
            SwapU32(data, 16 + 16 * i);
        }
        break;

    case 0x3FF: {                             // file format info
        uint16_t compression = data.ReadU16(6);
        data.WriteBE16(4, data.ReadU16(4));   // encryption
        data.WriteBE16(6, data.ReadU16(6));   // compression
        if (compression == 1) {               // basic: (data size, zero size) pairs
            for (uint32_t i = 0; i < (blockSize - 8) >> 3; i++) {
                SwapU32(data, 8 + 8 * i);
                SwapU32(data, 12 + 8 * i);
            }
        } else if (compression == 2 || compression == 3) {  // window size, first block size
            SwapU32(data, 8);
            SwapU32(data, 12);
        }
        break;
    }

    case 0x5FF:                               // delta patch descriptor
        SwapU32(data, 4);
        SwapU32(data, 8);
        for (int32_t offset = 48; offset <= 72; offset += 4)
            SwapU32(data, offset);
        break;

    case 0x4004:                              // keyvault privileges
    case 0x4104:                              // date range
        // Bug kept: only the dwords at 0 and 8 are swapped, as 32-bit values, although the
        // parser read these blocks as two 64-bit big-endian values.
        SwapU32(data, 0);
        SwapU32(data, 8);
        break;

    case 0x103FF: {                           // import libraries
        int32_t libraryCount = (int32_t)data.ReadU32(8);
        uint32_t pos = (data.ReadU32(4) + 15) & ~3u;   // past the 12-byte header and the string table
        SwapU32(data, 4);                     // string table size
        SwapU32(data, 8);                     // library count
        for (int32_t i = 0; i < libraryCount; i++) {
            uint16_t recordCount = data.ReadU16(pos + 38);
            uint32_t entrySize = data.ReadU32(pos);
            SwapU32(data, pos);               // entry size
            SwapU32(data, pos + 24);          // id
            SwapU32(data, pos + 28);          // version
            SwapU32(data, pos + 32);          // minimum version
            data.WriteBE16(pos + 38, data.ReadU16(pos + 38));
            for (uint16_t k = 0; k < recordCount; k++)
                SwapU32(data, pos + 40 + 4 * k);
            pos += entrySize;
        }
        break;
    }

    case 0x18002:                             // PE checksum, timestamp
    case 0x18102:                             // callcap start, end
    case 0x28002:                             // page heap size, flags
    case 0xE10402:                            // exports by name offset, size
        SwapU32(data, 0);
        SwapU32(data, 4);
        break;

    case 0x405FF:                             // Xbox 360 logo: the image size after the block size
        SwapU32(data, 4);
        break;

    case 0x200FF:                             // static libraries: name[8], four version words
        for (uint32_t i = 0; i < (blockSize - 4) >> 4; i++) {
            uint16_t version[4];
            data.Read(12 + 16 * i, version, 8);
            SwapLibraryVersion(version);
            data.Write(12 + 16 * i, version, 8);
        }
        break;

    case 0x20104:                             // TLS info
        SwapU32(data, 0);
        SwapU32(data, 12);
        SwapU32(data, 4);
        SwapU32(data, 8);
        break;

    case 0x40006:                             // execution info (the bytes at 16..19 stay as they are)
        SwapU32(data, 0);
        SwapU32(data, 4);
        SwapU32(data, 8);
        SwapU32(data, 12);
        SwapU32(data, 20);
        break;

    case 0x407FF:                             // alternate title IDs
        if ((int32_t)(blockSize - 4) > 0) {
            for (uint32_t offset = 4; offset < blockSize; offset += 4)
                SwapU32(data, offset);
        }
        break;

    default:
        break;
    }
}

// ---------------------------------------------------------------------------------------------
// Getters used by the writer (they copy an element out of the Xex).

// 0040C1E0: name (8 characters and a terminator), address and size of resource `index`.
bool Xex_GetResource(const Xex *xex, uint32_t *size, uint32_t *address, char name[9], int index)
{
    if (index < 0 || index >= (int)xex->resources.size())
        return false;
    XexResourceInfo resource = xex->resources[index];
    *size = resource.size;
    *address = resource.address;
    strncpy(name, resource.name, 8);
    name[8] = '\0';
    return true;
}

// 0040CB20: name (8 characters and a terminator) and the four version words of static library `index`.
bool Xex_GetStaticLibrary(const Xex *xex, uint16_t version[4], char name[9], int index)
{
    if (index < 0 || index >= (int)xex->staticLibraries.size())
        return false;
    XexStaticLibrary library = xex->staticLibraries[index];
    strncpy(name, library.name, 8);
    name[8] = '\0';
    version[0] = library.major;
    version[1] = library.minor;
    version[2] = library.build;
    version[3] = library.qfe;
    return true;
}

// ---------------------------------------------------------------------------------------------
namespace {

// The directory and data cursors every header shares; the original repeats this for each header.
struct HeaderWriter {
    XexHeaderEntry *dir;     // next directory entry
    uint8_t *data;           // start of the data area
    uint32_t dataOffset;     // file offset of `data`
    uint32_t pos;            // bytes of the data area used so far

    // A header whose value is stored in the directory itself.
    void AddValue(uint32_t key, uint32_t value)
    {
        dir->key = Swap32(key);
        dir->value = Swap32(value);
        ++dir;
    }

    // A data block: swapped to file order, its file offset (past `padding` leading zero bytes of
    // the block) put in the directory, and the whole block copied to the data area.
    void AddBlock(uint32_t key, ByteBuf &block, uint32_t padding = 0)
    {
        XexHeaderEntry entry = { key, dataOffset + pos + padding };
        SwapOptionalHeaderForWrite(block, &entry);
        AddValue(key, entry.value);
        memcpy(data + pos, block.data, block.size);
        pos += block.size;
    }
};

// 0x80FF and 0x183FF: the block size, then the string (cut to 1023 characters) with 1 to 4 zero
// bytes to end on a multiple of 4.
ByteBuf StringBlock(const char *s)
{
    std::vector<char> text(0x400);   // new[] in the original; the 0x80FF copy never frees it
    strncpy(text.data(), s, 0x3FF);
    text[0x3FF] = '\0';
    ByteBuf block;
    block.Write(4, text.data(), (strlen(text.data()) + 4) & ~3u);
    PutU32(block, 0, block.size);
    return block;
}

} // namespace

// 00417EC0: writes the optional header directory at `directory` and the data blocks at `data`
// (`dataSize` bytes at file offset `dataOffset`), in the fixed order below. The import libraries
// go at the end of the data area; everything else is packed from the start. The original returns
// a leftover pointer that its caller ignores.
void Xex_WriteOptionalHeaders(XexCtx *ctx, XexHeaderEntry *directory, uint8_t *data,
                              uint32_t dataSize, uint32_t dataOffset)
{
    const Xex *xex = ctx->xex;
    const ByteBuf &basefile = xex->basefile;
    HeaderWriter out = { directory, data, dataOffset, 0 };

    // Bytes 8..15 of the last keyvault-privilege or date-range block. Not initialised in the
    // original either; the console ID block reads it (see there).
    uint8_t lastQword[8];

    if (!xex->resources.empty()) {                                      // 0x2FF resources
        ByteBuf block;
        for (int i = 0; i < (int)xex->resources.size(); i++) {
            char name[12] = {};
            uint32_t size, address;
            if (Xex_GetResource(xex, &size, &address, name, i)) {
                block.Write(4 + 16 * i, name, 8);
                PutU32(block, 12 + 16 * i, address);
                PutU32(block, 16 + 16 * i, size);
            }
        }
        PutU32(block, 0, block.size);
        out.AddBlock(0x2FF, block);
    }

    {                                                                   // 0x3FF file format info
        ByteBuf block = ctx->fileFormatInfo;
        PutU32(block, 0, ctx->fileFormatInfo.size);
        PutU16(block, 4, xex->encrypted ? 1 : 0);
        uint16_t compression = 0;
        if (xex->compressionNone)
            compression = 1;           // written as "basic" with no zero runs
        else if (xex->compressionBasic)
            compression = 1;
        else if (xex->compressionNormal)
            compression = 2;
        else if (xex->compressionDelta)
            compression = 3;
        PutU16(block, 6, compression);
        out.AddBlock(0x3FF, block);
    }

    if (xex->baseReference) {                                           // 0x405
        ByteBuf block;
        block.Write(0, xex->baseReference, 20);
        out.AddBlock(0x405, block);
    }

    if (xex->deltaPatchDescriptor) {                                    // 0x5FF
        ByteBuf block = *xex->deltaPatchDescriptor;
        out.AddBlock(0x5FF, block);
    }

    if (xex->keyvaultPrivileges) {                                      // 0x4004
        const uint8_t *src = (const uint8_t *)xex->keyvaultPrivileges;
        ByteBuf block;
        memcpy(lastQword, src, 8);
        block.Write(0, lastQword, 8);
        memcpy(lastQword, src + 8, 8);
        block.Write(8, lastQword, 8);
        out.AddBlock(0x4004, block);
    }

    if (xex->dateRange) {                                               // 0x4104
        const uint8_t *src = (const uint8_t *)xex->dateRange;
        ByteBuf block;
        memcpy(lastQword, src, 8);
        block.Write(0, lastQword, 8);
        memcpy(lastQword, src + 8, 8);
        block.Write(8, lastQword, 8);
        out.AddBlock(0x4104, block);
    }

    if (!xex->consoleIds.empty()) {                                     // 0x42FF console IDs
        // Bug kept: each 5-byte slot gets the first 5 bytes of lastQword, not the console ID.
        ByteBuf block;
        for (int i = 0; i < (int)xex->consoleIds.size(); i++)
            block.Write(4 + 5 * i, lastQword, 5);
        PutU32(block, 0, block.size);
        out.AddBlock(0x42FF, block);
    }

    if (xex->discProfileId) {                                           // 0x4304
        // Zero bytes first so the 16-byte value starts on a 16-byte file offset.
        uint32_t padding = (0u - (dataOffset + out.pos)) & 15;
        ByteBuf block;
        block.Write(padding, xex->discProfileId, 16);
        out.AddBlock(0x4304, block, padding);
    }

    if (xex->boundingPath) {                                            // 0x80FF
        ByteBuf block = StringBlock(xex->boundingPath);
        out.AddBlock(0x80FF, block);
    }

    if (xex->deviceId) {                                                // 0x8105
        ByteBuf block;
        block.Write(0, xex->deviceId, 20);
        out.AddBlock(0x8105, block);
    }

    // The original checks Pe_IsValid again before each read from the PE header; the image doesn't
    // change in between, so one check here gives the same values.
    if (xex->hasOriginalBaseAddress && Pe_IsValid(&basefile)) {         // 0x10001
        uint32_t peHeader = basefile.ReadLE32(0x3C);
        out.AddValue(0x10001, basefile.ReadLE32(peHeader + 52));        // OptionalHeader.ImageBase
    }

    if (Xex_HasEntryPoint(xex))                                         // 0x10100 (inlined)
        out.AddValue(0x10100, Xex_GetEntryPoint(xex));

    if (Pe_IsValid(&basefile))                                          // 0x10201
        out.AddValue(0x10201, xex->loadAddress);

    if (!xex->importLibraries.empty()) {                                // 0x103FF import libraries
        // The string table: each name with 1 to 4 zero bytes to a multiple of 4, built in a 1 KB
        // buffer (as in the original, about 1 KB of names would overrun it).
        std::vector<char> strings(0x400);
        ByteBuf records;
        char *name = strings.data();
        uint32_t stringsSize = 0;
        uint32_t version, versionMin, id;
        uint8_t nameIndexLow;
        for (int i = 0; i < (int)xex->importLibraries.size(); i++) {
            if (Xex_GetImportLibrary(xex, i, name, &version, &versionMin, &records, &id, &nameIndexLow)) {
                stringsSize += (strlen(name) + 4) & ~3u;
                name = strings.data() + stringsSize;
            }
        }

        ByteBuf block;
        PutU32(block, 0, 0);
        PutU32(block, 4, stringsSize);
        PutU32(block, 8, (uint32_t)xex->importLibraries.size());
        block.Write(12, strings.data(), stringsSize);

        // One entry per library, stopping at the first that can't be read. The name lands at the
        // start of the string buffer again, which has already been copied.
        uint32_t pos = stringsSize + 12;
        for (int i = 0; i < (int)xex->importLibraries.size(); i++) {
            if (!Xex_GetImportLibrary(xex, i, strings.data(), &version, &versionMin, &records, &id,
                                      &nameIndexLow))
                break;
            int32_t recordCount = records.size / 4;
            uint32_t entrySize = records.size + 40;
            PutU32(block, pos, entrySize);
            // pos + 4: the 20-byte digest, filled in later by ComputeImportDigest
            PutU32(block, pos + 24, id);
            PutU32(block, pos + 28, version);
            PutU32(block, pos + 32, versionMin);
            uint8_t zero = 0;
            block.Write(pos + 36, &zero, 1);
            block.Write(pos + 37, &nameIndexLow, 1);
            PutU16(block, pos + 38, (uint16_t)recordCount);
            for (int32_t k = 0; k < recordCount; k++)
                PutU32(block, pos + 40 + 4 * k, records.ReadU32(4 * k));
            pos += entrySize;
        }
        PutU32(block, 0, block.size);

        // Placed at the end of the data area; `out.pos` doesn't move.
        uint32_t blockPos = dataSize - block.size;
        XexHeaderEntry entry = { 0x103FF, dataOffset + blockPos };
        SwapOptionalHeaderForWrite(block, &entry);
        out.AddValue(0x103FF, entry.value);
        memcpy(data + blockPos, block.data, block.size);
    }

    if (Pe_IsValid(&basefile)) {                                        // 0x18002
        uint32_t peHeader = basefile.ReadLE32(0x3C);
        ByteBuf block;
        PutU32(block, 0, basefile.ReadLE32(peHeader + 88));             // OptionalHeader.CheckSum
        PutU32(block, 4, basefile.ReadLE32(peHeader + 8));              // FileHeader.TimeDateStamp
        out.AddBlock(0x18002, block);
    }

    if (xex->callcap) {                                                 // 0x18102
        ByteBuf block;
        PutU32(block, 0, xex->callcap->start);
        PutU32(block, 4, xex->callcap->end);
        out.AddBlock(0x18102, block);
    }

    if (xex->fastcap)                                                   // 0x18200
        out.AddValue(0x18200, *xex->fastcap);

    if (xex->originalPeName) {                                          // 0x183FF
        ByteBuf block = StringBlock(xex->originalPeName);
        out.AddBlock(0x183FF, block);
    }

    if (!xex->staticLibraries.empty()) {                                // 0x200FF static libraries
        ByteBuf block;
        for (int i = 0; i < (int)xex->staticLibraries.size(); i++) {
            char name[12] = {};
            uint16_t version[4];
            if (Xex_GetStaticLibrary(xex, version, name, i)) {
                block.Write(4 + 16 * i, name, 8);
                block.Write(12 + 16 * i, version, 8);
            }
        }
        PutU32(block, 0, block.size);
        out.AddBlock(0x200FF, block);
    }

    if (xex->tlsInfo) {                                                 // 0x20104
        ByteBuf block;
        block.Write(0, xex->tlsInfo, 16);
        out.AddBlock(0x20104, block);
    }

    if (xex->defaultStackSize)   out.AddValue(0x20200, *xex->defaultStackSize);
    if (xex->defaultFsCacheSize) out.AddValue(0x20301, *xex->defaultFsCacheSize);
    if (xex->defaultHeapSize)    out.AddValue(0x20401, *xex->defaultHeapSize);

    if (xex->pageHeap) {                                                // 0x28002
        ByteBuf block;
        PutU32(block, 0, xex->pageHeap->size);
        PutU32(block, 4, xex->pageHeap->flags);
        out.AddBlock(0x28002, block);
    }

    // The original copies both flag words bit by bit (bitfield structs); the values are unchanged.
    if (xex->systemFlags)  out.AddValue(0x30000, xex->systemFlags);
    if (xex->systemFlags2) out.AddValue(0x30100, xex->systemFlags2);

    if (xex->executionInfo) {                                           // 0x40006
        ByteBuf block;
        block.Write(0, xex->executionInfo, 24);
        out.AddBlock(0x40006, block);
    }

    if (xex->titleWorkspaceSize)                                        // 0x40201
        out.AddValue(0x40201, *xex->titleWorkspaceSize);

    if (xex->gameRatings) {                                             // 0x40310
        ByteBuf block;
        block.Write(0, xex->gameRatings, 64);
        out.AddBlock(0x40310, block);
    }

    if (xex->lanKey) {                                                  // 0x40404
        ByteBuf block;
        block.Write(0, xex->lanKey, 16);
        out.AddBlock(0x40404, block);
    }

    if (xex->xbox360Logo) {                                             // 0x405FF
        ByteBuf logo = *xex->xbox360Logo;
        ByteBuf block;
        PutU32(block, 0, logo.size + 8);
        PutU32(block, 4, logo.size);
        ByteBuf_WriteFromBuf(block, 8, logo, 0, logo.size);
        out.AddBlock(0x405FF, block);
    }

    if (!xex->mediaIds.empty()) {                                       // 0x406FF
        ByteBuf block;
        for (int i = 0; i < (int)xex->mediaIds.size(); i++)
            block.Write(4 + 16 * i, &xex->mediaIds[i], 16);
        PutU32(block, 0, block.size);
        out.AddBlock(0x406FF, block);
    }

    if (!xex->alternateTitleIds.empty()) {                              // 0x407FF
        ByteBuf block;
        for (int i = 0; i < (int)xex->alternateTitleIds.size(); i++)
            PutU32(block, 4 + 4 * i, xex->alternateTitleIds[i]);
        PutU32(block, 0, block.size);
        out.AddBlock(0x407FF, block);
    }

    if (xex->additionalTitleMemory)                                     // 0x40801
        out.AddValue(0x40801, *xex->additionalTitleMemory);

    if (xex->exportsByName) {                                           // 0xE10402
        ByteBuf block;
        block.Write(0, xex->exportsByName, 8);
        out.AddBlock(0xE10402, block);
    }

    // Headers this tool doesn't model: a key whose low byte is 0 or 1 keeps its stored value;
    // any other gets the offset of its data. The data (if any) is copied either way.
    for (int i = 0; i < (int)xex->unknownHeaders.size(); i++) {
        XexHeaderEntry entry;
        ByteBuf block;
        if (Xex_GetUnknownHeader(xex, &entry, i, &block)) {
            uint8_t sizeCode = entry.key & 0xFF;
            if (sizeCode != 0 && sizeCode != 1)
                entry.value = dataOffset + out.pos;
            SwapOptionalHeaderForWrite(block, &entry);
            out.AddValue(entry.key, entry.value);
            memcpy(data + out.pos, block.data, block.size);
            out.pos += block.size;
        }
    }
}
