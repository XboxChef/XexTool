// xex_resource.cpp - resources (-d r writes them out), the title resource (an XDBF file stored as the
// resource named after the title id), the game name and icon read from it (-x), and the plain basefile
// writer (-d b). Rewritten by hand from XexTool v6.3.
//
// In the original, the resource functions take the address of a local Xex pointer; they take the Xex here.
#include <cstdio>
#include <cstring>
#include "xextool.h"

// 00413880. The index of the resource called `name`, or -1. If reading a resource fails it returns 0, not
// -1 (as in v6.3); that can't happen for an index in range.
static int Xex_FindResource(const Xex *xex, const char *name)
{
    if (name == nullptr)
        return -1;
    for (int index = 0; index < (int)xex->resources.size(); ++index) {
        uint32_t size, address;
        char resourceName[9];
        if (!Xex_GetResource(xex, &size, &address, resourceName, index))
            return 0;
        if (strcmp(resourceName, name) == 0)
            return index;
    }
    return -1;
}

// 00413B20. A new[]'d copy of resource `index`: its bytes in the basefile, zero-padded past the end.
static bool Xex_ReadResource(uint32_t *size, uint8_t **data, const Xex *xex, int index)
{
    if (index < 0 || index >= (int)xex->resources.size())
        return false;
    *data = nullptr;
    *size = 0;
    uint32_t address;
    char name[9];
    if (!Xex_GetResource(xex, size, &address, name, index))
        return false;
    int32_t offset = address - xex->loadAddress;
    *data = new uint8_t[*size];
    ByteBuf image;
    image = xex->basefile;                           // the original reads from a copy
    image.Read(offset, *data, *size);
    return true;
}

// 00413AB0 (was Xex_DumpResources__413AB0). Writes resource `index` to `out`; the fwrite result isn't checked.
static bool WriteResource(FILE *out, const Xex *xex, int index)
{
    if (out == nullptr || index < 0 || index >= (int)xex->resources.size())
        return false;
    uint32_t size;
    uint8_t *data;
    if (!Xex_ReadResource(&size, &data, xex, index))
        return false;
    fwrite(data, 1, size, out);
    delete[] data;
    return true;
}

// 00413960 (-d r). Every resource to <dir>\<name> ("resource_<index>" when it has no name). Stops with
// false at the first file it can't create or fill.
bool Xex_DumpResources(const char *dir, const Xex *xex)
{
    if (dir == nullptr)
        return false;
    for (int index = 0; index < (int)xex->resources.size(); ++index) {
        uint32_t size, address;
        char name[264];
        name[0] = '\0';
        if (!Xex_GetResource(xex, &size, &address, name, index))
            return false;
        if (strlen(name) == 0)
            sprintf(name, "resource_%d", index);
        char fileName[268];
        sprintf(fileName, "%s\\%s", dir, name);
        if (index < 0 || index >= (int)xex->resources.size())   // checked again in the original
            return false;
        FILE *f = fopen(fileName, "w+b");
        if (f == nullptr)
            return false;
        bool ok = WriteResource(f, xex, index);
        fclose(f);
        if (!ok)
            return false;
    }
    return true;
}

// 0040AA40. The title resource: the resource named after the title id ("%08X"), copied into `out`.
static bool Xex_ReadTitleResource(const Xex *xex, ByteBuf *out)
{
    const XexExecutionInfo *info = xex->executionInfo;
    if (info == nullptr)
        return false;
    // The original copies the 24-byte execution info to a local and writes the name over that copy.
    char name[sizeof(XexExecutionInfo)];
    sprintf(name, "%08X", info->titleId);
    int index = Xex_FindResource(xex, name);
    if (index < 0)
        return false;
    uint8_t *data = nullptr;
    uint32_t size = 0;
    if (!Xex_ReadResource(&size, &data, xex, index))
        return false;
    out->Write(0, data, size);
    delete[] data;
    return true;
}

// --- the XDBF title resource --------------------------------------------------------------------------
// A 24-byte header (+8: the number of entry slots), then 18-byte entries, big-endian:
//   { u16 namespace; u64 id; u32 offset; u32 length; }
// then the data, which entry offsets count from. v6.3 finds the start of the data by searching for the
// "XTHD" block (normally the first one) from 18 * slots onwards, not from 24 + 18 * slots.
struct XdbfEntry { uint32_t offset, length; };

static const uint32_t kXdbfTitleHeader = 0x58544844;   // "XTHD"
static const uint32_t kXdbfStrings     = 0x58535452;   // "XSTR"

// Part of 0040AB20 and 0040AD70: the last entry with this namespace and low half of the id. Its offset
// stays 0 if none matches.
static XdbfEntry Xdbf_FindEntry(const ByteBuf &xdbf, int32_t slots, uint16_t ns, uint32_t idLow)
{
    XdbfEntry found = { 0, 0 };
    for (int32_t i = 0; i < slots; ++i) {
        int32_t entry = 24 + 18 * i;
        // (the original also reads the high half of the id, at entry + 2, and drops it)
        if (xdbf.ReadBE16(entry) == ns && xdbf.ReadBE32(entry + 6) == idLow) {
            found.offset = xdbf.ReadBE32(entry + 10);
            found.length = xdbf.ReadBE32(entry + 14);
        }
    }
    return found;
}

// Part of 0040AB20 and 0040AD70: the offset of the first "XTHD" at or after 18 * slots, or -1.
static int32_t Xdbf_FindDataStart(const ByteBuf &xdbf, int32_t slots)
{
    for (int32_t pos = 18 * slots; pos < xdbf.size - 4; ++pos) {
        if (xdbf.ReadBE32(pos) == kXdbfTitleHeader)
            return pos;
    }
    return -1;
}

// 0040AB20 (was Xex_GetGameName__40AB20). The title name: string 0x8000 in the "XSTR" block of the
// strings entry (namespace 3, id 1), at most 1023 bytes. Returns true with an empty name when that entry
// is there but the block or the string isn't.
static bool Xdbf_GetTitleName(const ByteBuf &xdbf, char *name)
{
    strncpy(name, "", 1024);                         // clears all 1024 bytes
    int32_t slots = xdbf.ReadBE32(8);
    XdbfEntry strings = Xdbf_FindEntry(xdbf, slots, 3, 1);
    int32_t data = Xdbf_FindDataStart(xdbf, slots);
    if (data <= 0 || strings.offset == 0)
        return false;

    int32_t block = data + strings.offset;
    int32_t limit = (int32_t)strings.length - 4;
    int32_t i = 0;
    while (i < limit && xdbf.ReadBE32(block + i) != kXdbfStrings)
        ++i;
    if (i >= limit)
        return true;

    // XSTR: magic, version, size (4 bytes each), u16 count, then { u16 id; u16 length; char text[length]; }
    int32_t pos = block + i + 12;
    uint16_t count = xdbf.ReadBE16(pos);
    pos += 2;
    for (int n = 0; n < count; ++n) {
        uint16_t id = xdbf.ReadBE16(pos);
        uint16_t length = xdbf.ReadBE16(pos + 2);
        if (id == 0x8000) {
            int32_t copied = length <= 1023 ? length : 1023;
            xdbf.Read(pos + 4, name, copied);
            name[copied] = '\0';
            return true;
        }
        pos += length + 4;
    }
    return true;
}

// 0040AD70 (was Xex_GetGameIcon__40AD70). The title image (namespace 2, id 0x8000), written whole into
// `icon` at offset 0.
static bool Xdbf_GetTitleImage(const ByteBuf &xdbf, ByteBuf *icon)
{
    int32_t slots = xdbf.ReadBE32(8);
    XdbfEntry image = Xdbf_FindEntry(xdbf, slots, 2, 0x8000);
    int32_t data = Xdbf_FindDataStart(xdbf, slots);
    if (data <= 0 || image.offset == 0)
        return false;
    uint8_t *bytes = new uint8_t[image.length];
    xdbf.Read(data + image.offset, bytes, image.length);
    icon->Write(0, bytes, image.length);
    delete[] bytes;
    return true;
}

// 0040AF10 (-x name).
bool Xex_GetGameName(const Xex *xex, char *name)
{
    ByteBuf title;
    return Xex_ReadTitleResource(xex, &title) && Xdbf_GetTitleName(title, name);
}

// 0040AFC0 (-x icon).
bool Xex_GetGameIcon(const Xex *xex, ByteBuf *icon)
{
    ByteBuf title;
    return Xex_ReadTitleResource(xex, &title) && Xdbf_GetTitleImage(title, icon);
}

// 0040A970 (was Xex_DumpBasefile__40A970). The basefile as is, from the start of `out`. False if `out`
// can't seek or the write fails, which includes an empty basefile (one 0-byte item: fwrite returns 0).
bool Xex_WriteBasefile(const Xex *xex, FILE *out)
{
    ByteBuf image;
    image = xex->basefile;
    size_t size = image.size;
    uint8_t *bytes = new uint8_t[size];
    image.Read(0, bytes, size);
    bool ok = fseek(out, 0, SEEK_SET) == 0 && fwrite(bytes, size, 1, out) == 1;
    delete[] bytes;
    return ok;
}
