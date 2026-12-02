// xex_edit.cpp - the small accessors and "remove limit" edits that main() calls, plus the file
// wrappers for dumping and writing. Rewritten by hand from XexTool v6.3; addresses are the originals.
#include <cstdio>
#include <cstring>
#include "xextool.h"

// ---------------------------------------------------------------------------------------------
// -r d / v / y / i: drop an optional header so the output has no such restriction.

// 0040C410
void Xex_RemoveDeviceIdLimit(Xex *xex)
{
    if (xex->deviceId != nullptr) {
        delete[] (uint8_t *)xex->deviceId;
        xex->deviceId = nullptr;
    }
}

// 0040C970. Scalar delete, although Xex_Assign allocates the copy with new[] (harmless for POD).
void Xex_RemoveKeyvaultPrivilegeRestriction(Xex *xex)
{
    if (xex->keyvaultPrivileges != nullptr) {
        delete xex->keyvaultPrivileges;
        xex->keyvaultPrivileges = nullptr;
    }
}

// 0040C9F0
void Xex_RemoveDateRestriction(Xex *xex)
{
    if (xex->dateRange != nullptr) {
        delete xex->dateRange;
        xex->dateRange = nullptr;
    }
}

// 0040CFB0: consoleIds.erase(begin, end).
void Xex_RemoveConsoleIdRestriction(Xex *xex)
{
    xex->consoleIds.clear();
}

// ---------------------------------------------------------------------------------------------
// Import libraries, by index (used by -r l to lower the minimum versions).

// 0040C560
bool Xex_GetImportLibrary(const Xex *xex, int index, char name[64], uint32_t *version,
                          uint32_t *versionMin, ByteBuf *records, uint32_t *id,
                          uint8_t *nameIndexLow)
{
    if (index < 0 || index >= (int)xex->importLibraries.size())
        return false;

    XexImportLib lib = xex->importLibraries[index];   // the original copies the whole entry first
    strncpy(name, lib.name, 64);
    name[63] = '\0';
    *version      = lib.version;
    *versionMin   = lib.versionMin;
    *records      = lib.records;
    *id           = lib.id;
    *nameIndexLow = lib.nameIndexLow;
    return true;
}

// 0040C6D0: replaces the whole entry (0040C800 is XexImportLib's assignment operator).
bool Xex_SetImportLibrary(Xex *xex, int index, const char *name, uint32_t version,
                          uint32_t versionMin, const ByteBuf &records, uint32_t id,
                          uint8_t nameIndexLow)
{
    if (index < 0 || index >= (int)xex->importLibraries.size())
        return false;

    XexImportLib lib;
    strncpy(lib.name, name, 64);          // no terminator is forced here
    lib.version      = version;
    lib.versionMin   = versionMin;
    lib.records      = records;
    lib.id           = id;
    lib.nameIndexLow = nameIndexLow;
    xex->importLibraries[index] = lib;
    return true;
}

// ---------------------------------------------------------------------------------------------
// Execution info and the basefile's PE header.

// 0040CD20: copies the 24-byte execution info (key 0x40006). main uses it for the title id.
bool Xex_GetExecutionInfo(const Xex *xex, XexExecutionInfo *out)
{
    if (xex->executionInfo == nullptr)
        return false;
    *out = *xex->executionInfo;
    return true;
}

// 004143A0: true if the image starts with "MZ" and has "PE" at e_lfanew. Reads past the end give
// zeros, so a short buffer just fails the check.
bool Pe_IsValid(const ByteBuf *image)
{
    if (image->ReadU16(0) != 0x5A4D)                 // "MZ"
        return false;
    uint8_t sig[2];
    image->Read((int32_t)image->ReadLE32(0x3C), sig, 2);
    return sig[0] == 'P' && sig[1] == 'E';
}

// 0040C140: the entry point as a loaded address (0 if the basefile isn't a PE image).
uint32_t Xex_GetEntryPoint(const Xex *xex)
{
    if (!Pe_IsValid(&xex->basefile))
        return 0;
    uint32_t peHeader = xex->basefile.ReadLE32(0x3C);                      // e_lfanew
    return xex->basefile.ReadLE32(peHeader + 0x28) + xex->loadAddress;    // AddressOfEntryPoint
}

// ---------------------------------------------------------------------------------------------
// File wrappers: open, hand the FILE* to the real writer, close.

// 00410710: -i. Text mode, and only for a basefile that is a PE image.
bool Xex_DumpIdc(const char *path, const Xex *xex)
{
    if (path == nullptr || !Pe_IsValid(&xex->basefile))
        return false;
    FILE *f = fopen(path, "w+t");
    if (f == nullptr)
        return false;
    bool ok = Xex_WriteIdc(xex, f);
    fclose(f);
    return ok;
}

// 0040A930: -b.
bool Xex_DumpBasefile(const char *path, const Xex *xex)
{
    if (path == nullptr)
        return false;
    FILE *f = fopen(path, "w+b");
    if (f == nullptr)
        return false;
    bool ok = Xex_WriteBasefile(xex, f);
    fclose(f);
    return ok;
}

// 00412730: builds the output file in memory, then writes it from the start of f.
bool Xex_Write(FILE *f, const Xex *xex)
{
    if (f == nullptr)
        return false;
    uint8_t *data = nullptr;
    uint32_t size = 0;
    if (fseek(f, 0, SEEK_SET) != 0 || !Xex_BuildImage(xex, &data, &size))
        return false;                     // a buffer left by a failed build is not freed
    bool ok = fwrite(data, 1, size, f) == size;
    delete[] data;
    return ok;
}
