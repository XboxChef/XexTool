// xex_parse_headers.cpp - reading the optional headers into the Xex object.
// Rewritten by hand from XexTool v6.3. Each "set" helper below was its own small function in the
// original (address in the comment); they all free the old value first, then store a fresh copy.
#include <cstring>
#include "xex_types.h"

// 0040C3C0 Xex_AddBoundingPath: replace the bounding path with a copy of `path` (null clears it).
void Xex_AddBoundingPath(const char *path, Xex *xex)
{
    delete[] xex->boundingPath;
    xex->boundingPath = nullptr;
    if (path) {
        xex->boundingPath = new char[strlen(path) + 1];
        strcpy(xex->boundingPath, path);
    }
}

// 0040C3A0 Xex_RemoveBoundingPathLimit: drop the bounding path.
void Xex_RemoveBoundingPathLimit(Xex *xex)
{
    delete[] xex->boundingPath;
    xex->boundingPath = nullptr;
}

// Replace an owned, heap-allocated header copy (scalar new/delete in the original).
template <class T>
static void ReplaceHeader(T *&field, const void *src)
{
    delete field;
    field = new T;
    memcpy(field, src, sizeof(T));
}

static void SetU32Header(uint32_t *&field, uint32_t value)          // 0040C8A0 0040C8E0 0040CC10
{                                                                   // 0040CC50 0040CC90 0040CD60
    delete field;
    field = new uint32_t(value);
}

static void SetByteBufHeader(ByteBuf *&field, const ByteBuf &data)  // 0040C270 (0x5FF), 0040CE40 (0x405FF)
{
    delete field;          // frees the buffer, then the ByteBuf itself
    field = new ByteBuf();
    *field = data;
}

static void SetOriginalPeName(Xex *xex, const char *name)          // 0040CA70
{
    delete[] xex->originalPeName;
    xex->originalPeName = nullptr;
    if (name) {
        xex->originalPeName = new char[strlen(name) + 1];
        strcpy(xex->originalPeName, name);
    }
}

// 0041B190 Xex_ParseOptionalHeader. `entry` is the directory entry and `data` the header's bytes,
// both already byte-swapped by Xex_SwapOptionalHeader. Always returns true.
bool Xex_ParseOptionalHeader(const XexHeaderEntry *entry, XexCtx *ctx, const ByteBuf &data)
{
    Xex *xex = ctx->xex;
    uint32_t blockSize = data.ReadU32(0);     // first dword: the block size for 0x..FF keys

    switch (entry->key) {
    case XEX_HEADER_RESOURCE_INFO:                                  // 0040C180 per entry
        for (uint32_t i = 0, n = (blockSize - 4) >> 4; i < n; i++) {
            uint8_t raw[16];
            data.Read(4 + 16 * i, raw, 16);
            XexResourceInfo res;
            strncpy(res.name, (char *)raw, 8);
            memcpy(&res.address, raw + 8, 4);
            memcpy(&res.size, raw + 12, 4);
            xex->resources.push_back(res);
        }
        return true;

    case XEX_HEADER_FILE_FORMAT_INFO: {
        xex->encrypted = data.ReadU16(4) == 1;
        uint16_t compression = data.ReadU16(6);
        xex->compressionNone   = compression != 1 && compression != 2 && compression != 3;
        xex->compressionBasic  = compression == 1;
        xex->compressionNormal = compression == 2;
        xex->compressionDelta  = compression == 3;
        ctx->fileFormatInfo = data;
        return true;
    }

    case XEX_HEADER_BASE_REFERENCE: {                               // 0040C300 (new[]/delete[])
        uint8_t raw[20];
        data.Read(0, raw, 20);
        delete[] (uint8_t *)xex->baseReference;
        xex->baseReference = (XexBaseReference *)new uint8_t[20];
        memcpy(xex->baseReference, raw, 20);
        return true;
    }

    case XEX_HEADER_DELTA_PATCH_DESCRIPTOR: {
        ByteBuf copy;
        ByteBuf_CopyRange(copy, data, 0, data.size);
        SetByteBufHeader(xex->deltaPatchDescriptor, copy);
        return true;
    }

    case XEX_HEADER_KEYVAULT_PRIVILEGES: {                          // 0040C990
        XexKeyvaultPrivileges v = { data.ReadU64(0), data.ReadU64(8) };
        ReplaceHeader(xex->keyvaultPrivileges, &v);
        return true;
    }
    case XEX_HEADER_DATE_RANGE: {                                   // 0040CA10
        XexDateRange v = { data.ReadU64(0), data.ReadU64(8) };
        ReplaceHeader(xex->dateRange, &v);
        return true;
    }

    case XEX_HEADER_CONSOLE_ID_TABLE: {                             // 0040DC90 per entry
        // The count is the header's first dword (the dword other 0x..FF keys use as the size).
        uint32_t count = data.ReadU32(0);
        for (uint32_t i = 0; i < count; i++) {
            XexConsoleId id;
            data.Read(4 + 5 * i, id.id, 5);
            xex->consoleIds.push_back(id);
        }
        return true;
    }

    case XEX_HEADER_DISC_PROFILE_ID: {                              // 0040C350
        uint8_t raw[16];
        data.Read(0, raw, 16);
        ReplaceHeader(xex->discProfileId, raw);
        return true;
    }

    case XEX_HEADER_BOUNDING_PATH: {
        char *path = new char[data.size - 4];
        data.Read(4, path, data.size - 4);
        Xex_AddBoundingPath(path, xex);
        delete[] path;
        return true;
    }

    case XEX_HEADER_DEVICE_ID: {                                    // 0040C430 (new[]/delete[])
        uint8_t raw[20];
        data.Read(0, raw, 20);
        delete[] (uint8_t *)xex->deviceId;
        xex->deviceId = (XexDeviceId *)new uint8_t[20];
        memcpy(xex->deviceId, raw, 20);
        return true;
    }

    case XEX_HEADER_ORIGINAL_BASE_ADDRESS:
        xex->hasOriginalBaseAddress = true;
        return true;

    case XEX_HEADER_ENTRY_POINT:            // ignored here
    case XEX_HEADER_IMAGE_BASE_ADDRESS:
    case XEX_HEADER_CHECKSUM_TIMESTAMP:
        return true;

    case XEX_HEADER_IMPORT_LIBRARIES: {
        // { u32 size; u32 stringTableSize; u32 libraryCount; char strings[stringTableSize]; records... }
        uint32_t libraryCount = data.ReadU32(8);
        uint32_t stringTableSize = data.ReadU32(4);
        int32_t  pos = (int32_t)stringTableSize + 12;
        char *strings = new char[stringTableSize];
        data.Read(12, strings, stringTableSize);

        for (uint32_t i = 0; i < libraryCount; i++) {
            const char *name = strings;                  // the i-th string, each padded to 4 bytes
            for (uint32_t s = 0; s < i; s++)
                name += (strlen(name) + 4) & ~3u;

            uint32_t id, version, versionMin, recordSize;
            uint8_t  nameIndexLow;
            uint16_t count;
            data.Read(pos + 24, &id, 4);
            data.Read(pos + 37, &nameIndexLow, 1);
            data.Read(pos + 28, &version, 4);
            data.Read(pos + 32, &versionMin, 4);
            data.Read(pos + 38, &count, 2);

            XexImportLib lib;                            // 0040C480 builds it, 0040D620 pushes it
            strncpy(lib.name, name, 64);
            lib.version = version;
            lib.versionMin = versionMin;
            ByteBuf_CopyRange(lib.records, data, pos + 40, 4 * count);
            lib.id = id;
            lib.nameIndexLow = nameIndexLow;
            xex->importLibraries.push_back(lib);

            data.Read(pos, &recordSize, 4);
            pos += recordSize;
        }
        delete[] strings;
        return true;
    }

    case XEX_HEADER_ENABLED_FOR_CALLCAP: {                          // 0040C850 (new[]/delete[])
        uint32_t start, end;
        data.Read(0, &start, 4);
        data.Read(4, &end, 4);
        delete[] (uint8_t *)xex->callcap;
        xex->callcap = (XexCallcapRange *)new uint8_t[8];
        xex->callcap->start = start;
        xex->callcap->end = end;
        return true;
    }

    case XEX_HEADER_ENABLED_FOR_FASTCAP:     SetU32Header(xex->fastcap, entry->value);               return true;
    case XEX_HEADER_DEFAULT_STACK_SIZE:      SetU32Header(xex->defaultStackSize, entry->value);      return true;
    case XEX_HEADER_DEFAULT_FS_CACHE_SIZE:   SetU32Header(xex->defaultFsCacheSize, entry->value);    return true;
    case XEX_HEADER_DEFAULT_HEAP_SIZE:       SetU32Header(xex->defaultHeapSize, entry->value);       return true;
    case XEX_HEADER_TITLE_WORKSPACE_SIZE:    SetU32Header(xex->titleWorkspaceSize, entry->value);    return true;
    case XEX_HEADER_ADDITIONAL_TITLE_MEMORY: SetU32Header(xex->additionalTitleMemory, entry->value); return true;

    case XEX_HEADER_ORIGINAL_PE_NAME: {
        char *name = new char[data.size - 4];
        data.Read(4, name, data.size - 4);
        SetOriginalPeName(xex, name);
        delete[] name;
        return true;
    }

    case XEX_HEADER_STATIC_LIBRARIES:                               // 0040CAC0 per entry
        for (uint32_t i = 0, n = (blockSize - 4) >> 4; i < n; i++) {
            uint8_t raw[16];
            data.Read(4 + 16 * i, raw, 16);
            XexStaticLibrary lib;
            strncpy(lib.name, (char *)raw, 8);
            memcpy(&lib.major, raw + 8, 8);      // the four version words, as read
            xex->staticLibraries.push_back(lib);
        }
        return true;

    case XEX_HEADER_TLS_INFO: {                                     // 0040CBC0
        uint8_t raw[16];
        data.Read(0, raw, 16);
        ReplaceHeader(xex->tlsInfo, raw);
        return true;
    }

    case XEX_HEADER_PAGE_HEAP_SIZE_AND_FLAGS: {                     // 0040C920
        XexPageHeap v = { data.ReadU32(0), data.ReadU32(4) };
        ReplaceHeader(xex->pageHeap, &v);
        return true;
    }

    case XEX_HEADER_SYSTEM_FLAGS:
        xex->systemFlags = entry->value;     // the original copies all 32 bits one at a time
        return true;

    case XEX_HEADER_SYSTEM_FLAGS_2:
        // Bits 0-9 are copied one at a time; the rest are ORed in, so old high bits stay set.
        xex->systemFlags2 = (xex->systemFlags2 & ~0x3FFu) | entry->value;
        return true;

    case XEX_HEADER_EXECUTION_INFO: {                               // 0040CCD0
        uint8_t raw[24];
        data.Read(0, raw, 24);
        ReplaceHeader(xex->executionInfo, raw);
        return true;
    }

    case XEX_HEADER_GAME_RATINGS: {                                 // 0040CDA0
        uint8_t raw[64];
        data.Read(0, raw, 64);
        ReplaceHeader(xex->gameRatings, raw);
        return true;
    }

    case XEX_HEADER_LAN_KEY: {                                      // 0040CDF0
        uint8_t raw[16];
        data.Read(0, raw, 16);
        ReplaceHeader(xex->lanKey, raw);
        return true;
    }

    case XEX_HEADER_XBOX360_LOGO: {
        ByteBuf logo;
        ByteBuf_CopyRange(logo, data, 8, blockSize - 8);
        SetByteBufHeader(xex->xbox360Logo, logo);
        return true;
    }

    case XEX_HEADER_MULTIDISC_MEDIA_IDS:                            // 0040D880 per entry
        for (uint32_t i = 0, n = (blockSize - 4) >> 4; i < n; i++) {
            XexMediaId id;
            data.Read(4 + 16 * i, id.id, 16);
            xex->mediaIds.push_back(id);
        }
        return true;

    case XEX_HEADER_ALTERNATE_TITLE_IDS:                            // 0040CF00 per entry
        for (uint32_t i = 0, n = (blockSize - 4) >> 2; i < n; i++) {
            uint32_t titleId;
            data.Read(4 + 4 * i, &titleId, 4);
            xex->alternateTitleIds.push_back(titleId);
        }
        return true;

    case XEX_HEADER_EXPORTS_BY_NAME: {                              // 0040CF70
        uint8_t raw[8];
        data.Read(0, raw, 8);
        ReplaceHeader(xex->exportsByName, raw);
        return true;
    }

    default: {                                                      // 0040D000, pushed by 0040DED0
        XexUnknownHeader unknown;
        unknown.entry = *entry;
        unknown.data = data;
        xex->unknownHeaders.push_back(unknown);
        return true;
    }
    }
}
