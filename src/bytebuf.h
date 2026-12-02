// bytebuf.h - the growable byte buffer XexTool v6.3 uses for every file image and header blob.
// Rewritten by hand from the disassembly; each member names the original function and address.
#pragma once
#include <cstddef>
#include <cstdint>

// 8 bytes in the original: { uint8_t *data; int32_t size; }.
// Reading past the end gives zeros. Writing past the end grows the buffer and zero-fills any gap.
struct ByteBuf {
    uint8_t *data;
    int32_t  size;

    ByteBuf();                                   // 00412D00 ByteBuf_Init: empty buffer (data = new(0))
    ByteBuf(const ByteBuf &other);               // 00412D20 ByteBuf_CopyCtor
    ByteBuf &operator=(const ByteBuf &other);    // 00412D90 ByteBuf_Assign
    ~ByteBuf() { delete[] data; }                // always inlined in the original

    void Reset();                                // 00412E30: free, size 0, data = new(0)

    void Read(int32_t offset, void *dst, size_t count) const;   // 00412FE0 ByteBuf_Read
    void Write(int32_t offset, const void *src, size_t count);  // 00412F50 ByteBuf_Write

    // Host (little-endian) order, zero-padded past the end.
    uint16_t ReadU16(int32_t offset) const;      // 00413030 ByteBuf_ReadU16
    uint32_t ReadU32(int32_t offset) const;      // 00413080 ByteBuf_ReadU32
    uint64_t ReadU64(int32_t offset) const;      // 004130D0 ByteBuf_ReadU64

    // Byte at a time, each byte zero-padded past the end.
    void     WriteBE16(int32_t offset, uint16_t value);  // 00413130 (was Xex_Write__413130)
    void     WriteBE32(int32_t offset, uint32_t value);  // 00413170 ByteBuf_WriteBE32
    uint16_t ReadBE16(int32_t offset) const;             // 004131E0 ByteBuf_ReadBE16
    uint32_t ReadBE32(int32_t offset) const;             // 00413290 ByteBuf_ReadBE32
    uint64_t ReadBE64(int32_t offset) const;             // 004133D0 ByteBuf_ReadBE64 (returns edx:eax)
    uint16_t ReadLE16(int32_t offset) const;             // 00413690 ByteBuf_ReadLE16
    uint32_t ReadLE32(int32_t offset) const;             // 00413740 ByteBuf_ReadLE32

private:
    uint8_t ByteAt(int32_t offset) const { uint8_t b; Read(offset, &b, 1); return b; }
};

// dst.Write(dstOffset, <count bytes of src starting at srcOffset, zero-padded>)
void ByteBuf_WriteFromBuf(ByteBuf &dst, int32_t dstOffset,
                          const ByteBuf &src, int32_t srcOffset, size_t count);   // 00412E50
// Same, always writing at offset 0 of dst.
void ByteBuf_CopyRange(ByteBuf &dst, const ByteBuf &src, int32_t srcOffset, size_t count);  // 00412ED0
