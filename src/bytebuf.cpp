// bytebuf.cpp - ByteBuf, rewritten by hand from XexTool v6.3 (x86, VS2008).
// The original uses scalar operator new/delete; new[]/delete[] is used here for readability.
#include "bytebuf.h"
#include <cstring>

// 00412D00 ByteBuf_Init
ByteBuf::ByteBuf() : data(new uint8_t[0]), size(0) {}

// 00412D20 ByteBuf_CopyCtor
ByteBuf::ByteBuf(const ByteBuf &other) : data(nullptr), size(other.size)
{
    data = new uint8_t[size];
    other.Read(0, data, size);
}

// 00412D90 ByteBuf_Assign
ByteBuf &ByteBuf::operator=(const ByteBuf &other)
{
    if (this == &other)
        return *this;
    delete[] data;
    size = other.size;
    data = new uint8_t[size];
    other.Read(0, data, size);
    return *this;
}

// 00412E30 Xex_Write__412E30
void ByteBuf::Reset()
{
    size = 0;
    delete[] data;
    data = new uint8_t[0];
}

// 00412FE0 ByteBuf_Read
void ByteBuf::Read(int32_t offset, void *dst, size_t count) const
{
    if (offset + (int32_t)count <= size) {
        memcpy(dst, data + offset, count);
        return;
    }
    int32_t available = size - offset;          // copy what exists, zero the rest
    if (available < 0)
        available = 0;
    memcpy(dst, data + offset, available);
    memset((uint8_t *)dst + available, 0, count - available);
}

// 00412F50 ByteBuf_Write
void ByteBuf::Write(int32_t offset, const void *src, size_t count)
{
    if (offset + (int32_t)count <= size) {
        memcpy(data + offset, src, count);
        return;
    }
    // Grow to exactly offset + count. Bytes before offset are kept, a gap past the old end is zeroed.
    uint8_t *grown = new uint8_t[offset + count];
    memcpy(grown, data, size < offset ? size : offset);
    if (offset > size)
        memset(grown + size, 0, offset - size);
    memcpy(grown + offset, src, count);
    delete[] data;
    data = grown;
    size = offset + (int32_t)count;
}

// 00413030 ByteBuf_ReadU16
uint16_t ByteBuf::ReadU16(int32_t offset) const
{
    uint16_t v;
    Read(offset, &v, sizeof v);
    return v;
}

// 00413080 ByteBuf_ReadU32
uint32_t ByteBuf::ReadU32(int32_t offset) const
{
    uint32_t v;
    Read(offset, &v, sizeof v);
    return v;
}

// 004130D0 ByteBuf_ReadU64
uint64_t ByteBuf::ReadU64(int32_t offset) const
{
    uint64_t v;
    Read(offset, &v, sizeof v);
    return v;
}

// 00413130 Xex_Write__413130
void ByteBuf::WriteBE16(int32_t offset, uint16_t value)
{
    uint8_t hi = value >> 8, lo = value & 0xFF;
    Write(offset, &hi, 1);
    Write(offset + 1, &lo, 1);
}

// 00413170 ByteBuf_WriteBE32
void ByteBuf::WriteBE32(int32_t offset, uint32_t value)
{
    for (int i = 0; i < 4; i++) {
        uint8_t b = (uint8_t)(value >> (24 - 8 * i));
        Write(offset + i, &b, 1);
    }
}

// The original unrolls each of these into one bounds-checked byte read per byte.
// 004131E0 ByteBuf_ReadBE16
uint16_t ByteBuf::ReadBE16(int32_t offset) const
{
    return (uint16_t)(ByteAt(offset) << 8 | ByteAt(offset + 1));
}

// 00413290 ByteBuf_ReadBE32
uint32_t ByteBuf::ReadBE32(int32_t offset) const
{
    uint32_t v = 0;
    for (int i = 0; i < 4; i++)
        v = v << 8 | ByteAt(offset + i);
    return v;
}

// 004133D0 ByteBuf_ReadBE64 (returns edx:eax)
uint64_t ByteBuf::ReadBE64(int32_t offset) const
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = v << 8 | ByteAt(offset + i);
    return v;
}

// 00413690 ByteBuf_ReadLE16
uint16_t ByteBuf::ReadLE16(int32_t offset) const
{
    return (uint16_t)(ByteAt(offset) | ByteAt(offset + 1) << 8);
}

// 00413740 ByteBuf_ReadLE32
uint32_t ByteBuf::ReadLE32(int32_t offset) const
{
    uint32_t v = 0;
    for (int i = 3; i >= 0; i--)
        v = v << 8 | ByteAt(offset + i);
    return v;
}

// 00412E50 ByteBuf_WriteFromBuf
void ByteBuf_WriteFromBuf(ByteBuf &dst, int32_t dstOffset, const ByteBuf &src, int32_t srcOffset, size_t count)
{
    uint8_t *tmp = new uint8_t[count];
    src.Read(srcOffset, tmp, count);
    dst.Write(dstOffset, tmp, count);
    delete[] tmp;
}

// 00412ED0 ByteBuf_CopyRange
void ByteBuf_CopyRange(ByteBuf &dst, const ByteBuf &src, int32_t srcOffset, size_t count)
{
    ByteBuf_WriteFromBuf(dst, 0, src, srcOffset, count);
}
