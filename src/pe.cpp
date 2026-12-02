// pe.cpp - reading PE section headers from a basefile image (the special patches and the info
// printer use them to find .text and .rdata). Rewritten by hand from XexTool v6.3.
#include "xextool.h"

static const int32_t kSectionHeaderSize = 40;   // IMAGE_SECTION_HEADER

// Inlined everywhere in the original: IMAGE_FILE_HEADER.NumberOfSections.
int32_t Pe_GetSectionCount(const ByteBuf &image)
{
    return image.ReadLE16(image.ReadLE32(0x3C) + 6);
}

// 00414030: copies section `index`'s header into *header. False if index is out of range.
bool Pe_GetSectionHeader(const PeImage *pe, int32_t index, ByteBuf *header)
{
    const ByteBuf &image = *pe->image;
    if (index < 0 || index >= Pe_GetSectionCount(image))
        return false;
    int32_t optionalHeaderSize = image.ReadLE16(image.ReadLE32(0x3C) + 20);
    int32_t offset = image.ReadLE32(0x3C) + 24 + optionalHeaderSize + kSectionHeaderSize * index;
    ByteBuf_CopyRange(*header, image, offset, kSectionHeaderSize);
    return true;
}

// 004140A0: the section's 8-byte name, NUL-terminated in name[8].
bool Pe_GetSectionName(const PeImage *pe, int32_t index, char name[9])
{
    ByteBuf header;
    if (!Pe_GetSectionHeader(pe, index, &header))
        return false;
    header.Read(0, name, 8);                         // inlined: zero-padded if the header is short
    name[8] = '\0';
    return true;
}

// 00414190
bool Pe_GetSectionVirtualAddress(const PeImage *pe, int32_t index, uint32_t *address)
{
    ByteBuf header;
    if (!Pe_GetSectionHeader(pe, index, &header))
        return false;
    *address = header.ReadLE32(12);
    return true;
}

// 00414240
bool Pe_GetSectionVirtualSize(const PeImage *pe, int32_t index, uint32_t *size)
{
    ByteBuf header;
    if (!Pe_GetSectionHeader(pe, index, &header))
        return false;
    *size = header.ReadLE32(8);
    return true;
}

// 004142F0 (was Xex_WriteIdc__4142F0): IMAGE_SECTION_HEADER.Characteristics.
bool Pe_GetSectionCharacteristics(const PeImage *pe, int32_t index, uint32_t *characteristics)
{
    ByteBuf header;
    if (!Pe_GetSectionHeader(pe, index, &header))
        return false;
    *characteristics = header.ReadLE32(36);
    return true;
}
