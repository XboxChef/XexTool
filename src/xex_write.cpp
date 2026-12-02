// xex_write.cpp - building a .xex file from the Xex object: packing the image, the header area
// (file header, optional header directory, security info, page descriptors), its digests and the
// devkit signature. Rewritten by hand from XexTool v6.3; addresses in comments are the originals.
//
// The file format info block (0x3FF) is built in host order, like the original; the optional
// header writer (00417EC0, xex_write_headers.cpp) copies it into the file. The header area is built in a zeroed
// buffer, swapped to big-endian piece by piece, and hashed and signed last.
#include <cstring>
#include <vector>
#include <openssl/aes.h>
#include <openssl/sha.h>
#include "xextool.h"

static_assert(sizeof(XexFileHeader) == 24, "the file header is 24 bytes");
static_assert(sizeof(XexSecurityInfo) == 388, "the security info is 388 bytes");

// Page descriptors follow the security info: { u32 pageCount << 4 | info; u8 digest[20]; }.
static const uint32_t kPageDescriptorSize = 24;

// ---------------------------------------------------------------------------------------------
// Small helpers. The original repeats each of these inline.

// A 4- or 2-byte ByteBuf_Write of a local, in host order.
static void PutU32(ByteBuf &buf, int32_t offset, uint32_t value) { buf.Write(offset, &value, 4); }
static void PutU16(ByteBuf &buf, int32_t offset, uint16_t value) { buf.Write(offset, &value, 2); }

// Big-endian reads from the finished (already swapped) header area.
static uint32_t BE32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static uint16_t BE16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }

// 00414B60: SHA-1 over two ranges, each skipped when its size is 0.
static void Sha1TwoParts(uint8_t digest[20], const uint8_t *first, uint32_t firstSize,
                         const uint8_t *second, uint32_t secondSize)
{
    SHA_CTX sha;
    SHA1_Init(&sha);
    if (firstSize != 0)
        SHA1_Update(&sha, first, firstSize);
    if (secondSize != 0)
        SHA1_Update(&sha, second, secondSize);
    SHA1_Final(digest, &sha);
}

// ---------------------------------------------------------------------------------------------
// Accessors the writer uses.

// 0040C0B0. Each test calls Pe_IsValid again (Xex_GetEntryPoint checks it too).
bool Xex_HasEntryPoint(const Xex *xex)
{
    return Pe_IsValid(&xex->basefile)
        && Xex_GetEntryPoint(xex) != xex->loadAddress
        && Xex_GetEntryPoint(xex) != 0;
}

// 0040D0B0
bool Xex_GetUnknownHeader(const Xex *xex, XexHeaderEntry *entry, int index, ByteBuf *data)
{
    if (index < 0 || index >= (int)xex->unknownHeaders.size())
        return false;
    XexUnknownHeader header = xex->unknownHeaders[index];   // the original copies the entry first
    *entry = header.entry;
    *data  = header.data;
    return true;
}

// ---------------------------------------------------------------------------------------------
// Encryption.

// 0041C160 / 0041C210 / 0041C2C0 / 0041C370: encrypt the file key in place with the retail,
// devkit, retail-manufacturing or devkit-manufacturing key. The four originals differ only in the
// key; like the decrypts, each also builds a decrypt key schedule it never uses.
static bool EncryptFileKey(const uint8_t key[16], uint8_t fileKey[16])
{
    AES_KEY encryptKey, decryptKey;
    AES_set_encrypt_key(key, 128, &encryptKey);
    AES_set_decrypt_key(key, 128, &decryptKey);
    AES_ecb_encrypt(fileKey, fileKey, &encryptKey, AES_ENCRYPT);   // ossl_426B60
    return true;
}

// 0041CEC0: AES-128-CBC with a zero IV over the whole buffer. Always returns true.
static bool Xex_EncryptImage(ByteBuf *buf, const uint8_t key[16])
{
    AES_KEY encryptKey;
    AES_set_encrypt_key(key, 128, &encryptKey);
    uint8_t iv[16] = {};

    size_t size = buf->size;
    uint8_t *tmp = new uint8_t[size];
    buf->Read(0, tmp, size);
    AES_cbc_encrypt(tmp, tmp, size, &encryptKey, iv, AES_ENCRYPT);   // ossl_426B90
    buf->Write(0, tmp, size);
    delete[] tmp;
    return true;
}

// ---------------------------------------------------------------------------------------------
// Image packers. Each builds the image that follows the headers and the matching file format
// info block: { u32 blockSize; u16 encryption; u16 compression; ... }.

// 0041D8D0: no compression. Written as the basic format with one block that holds the whole
// image and no zeros after it.
static bool PackUncompressed(ByteBuf *formatInfo, ByteBuf *image, const ByteBuf &basefile,
                             bool encrypted, const uint8_t key[16])
{
    image->Reset();
    *image = basefile;
    if (encrypted && !Xex_EncryptImage(image, key))
        return false;

    formatInfo->Reset();
    PutU32(*formatInfo, 0, 16);                   // block size
    PutU16(*formatInfo, 4, encrypted ? 1 : 0);    // encryption
    PutU16(*formatInfo, 6, 1);                    // compression 1: basic
    PutU32(*formatInfo, 8, image->size);          // the block's data size
    PutU32(*formatInfo, 12, 0);                   // zeros after it
    return true;
}

// 0041D9D0: basic compression. The basefile is cut into 32 KB pages; runs of whole zero pages
// are dropped and recorded as { dataSize, zeroSize } pairs after the 8-byte block header.
// Zeros at the very end are recorded as 0 (the image size covers them).
static bool PackBasic(const ByteBuf &basefile, ByteBuf *image, bool encrypted,
                      const uint8_t key[16], ByteBuf *formatInfo)
{
    const int32_t kPage = 0x8000;

    image->Reset();
    formatInfo->Reset();
    PutU32(*formatInfo, 0, 0);                    // block size, filled in at the end
    PutU16(*formatInfo, 4, 0);                    // encryption and compression stay 0 here
    PutU16(*formatInfo, 6, 0);

    const int32_t size = basefile.size;
    uint8_t *copy = new uint8_t[size];
    basefile.Read(0, copy, size);

    int32_t pos = 0;           // next byte of the basefile to look at
    int32_t dataSize = 0;      // data bytes collected for the current block
    int32_t zeroSize = 0;      // zero bytes found at pos
    int32_t imageOffset = 0;   // where the next block's data goes in the image
    if (size > 0) {
        for (;;) {
            // At a page boundary inside a block, count the zero bytes from here on.
            if (dataSize != 0 && pos % kPage == 0) {
                for (const uint8_t *p = copy + pos; p < copy + size && *p == 0; ++p)
                    ++zeroSize;
            }
            zeroSize &= ~(kPage - 1);                 // whole pages only

            if (zeroSize >= kPage || pos + zeroSize == size) {
                // End the block: its data, then the zeros that follow (0 at the end of the file).
                int32_t blockEnd = formatInfo->size;
                PutU32(*formatInfo, blockEnd, dataSize);
                PutU32(*formatInfo, blockEnd + 4, pos + zeroSize == size ? 0 : zeroSize);
                image->Write(imageOffset, copy + pos - dataSize, dataSize);
                pos += zeroSize;
                imageOffset += dataSize;
                dataSize = 0;
                zeroSize = 0;
            } else {
                // Take the next page (or what is left) as data.
                int32_t step = pos % kPage;
                if (step == 0)
                    step = kPage;
                if (step > size - pos)
                    step = size - pos;
                dataSize += step;
                pos += step;
            }
            if (pos >= size)
                break;
        }
        if (dataSize != 0 || zeroSize != 0) {
            int32_t blockEnd = formatInfo->size;
            PutU32(*formatInfo, blockEnd, dataSize);
            PutU32(*formatInfo, blockEnd + 4, 0);
            image->Write(imageOffset, copy + pos - dataSize, dataSize);
        }
    }
    delete[] copy;

    if (encrypted && !Xex_EncryptImage(image, key))
        return false;
    PutU32(*formatInfo, 0, formatInfo->size);
    return true;
}

// ---------------------------------------------------------------------------------------------
// LZX packer.

// 0041DC70: the LZX encoder's output callback. Appends one piece of compressed data to
// **outputSlot as its size (big-endian u16) followed by the data. Always returns 0. The encoder
// also passes the frame's input byte count, which is not used.
int ByteBuf_AppendLenBE16(ByteBuf **outputSlot, const void *data, size_t size, uint32_t /*frameBytes*/)
{
    ByteBuf *out = *outputSlot;
    int32_t end = out->size;
    uint8_t sizeBE[2] = { (uint8_t)(size >> 8), (uint8_t)size };
    out->Write(end, sizeBE, 2);
    out->Write(end + 2, data, size);
    return 0;
}

// Inlined in 0041DCC0: compresses one chunk of at most chunkSizeMax bytes. Returns 0, 2 (bad
// parameters) or 4 (the encoder's output overflowed).
static int Lzx_CompressChunk(LzxCompressor *compressor, const uint8_t *chunk, uint32_t chunkSize,
                             uint32_t outputMax)
{
    if (compressor->signature != kLzxCompressorSignature)
        return 2;
    if (chunkSize > compressor->chunkSizeMax)
        return 2;
    if (outputMax < compressor->chunkSizeMax + 6144)
        return 2;
    LzxEncoder *encoder = compressor->encoder;
    encoder->e8FileSize = compressor->e8FileSize;
    encoder->input = chunk;
    encoder->inputSize = chunkSize;
    Lzx_EncodeChunk(encoder);
    if (encoder->outputOverflow)
        return 4;
    Lzx_UpdateTrees(encoder, 0);
    Lzx_FixCostEstimates(encoder);
    return 0;
}

// Inlined twice in 0041DCC0: appends one block to *image: a 24-byte zero header (filled in later
// with the next block's size and SHA-1), `dataSize` bytes of pieces from `compressed` starting at
// `dataStart`, and zero bytes up to `blockSize`.
static void AppendLzxBlock(ByteBuf *image, uint32_t blockSize, const ByteBuf &compressed,
                           int32_t dataStart, uint32_t dataSize)
{
    int32_t start = image->size;
    uint8_t header[24] = {};
    image->Write(start, header, 24);
    ByteBuf_WriteFromBuf(*image, start + 24, compressed, dataStart, dataSize);
    std::vector<uint8_t> zeros(blockSize - dataSize - 24);
    if (!zeros.empty())   // the original also writes 0 bytes, which changes nothing
        image->Write(start + 24 + dataSize, zeros.data(), zeros.size());
}

// 0041DCC0: normal (LZX) compression. The first `imageSize` bytes of the basefile are compressed
// in 32 KB chunks. The encoder's output pieces ([BE16 size][data]) are grouped into blocks, each
// padded with zeros to a multiple of 2 KB and headed by the size and SHA-1 of the block after it.
// The 36-byte format info holds the window size and the first block's size and SHA-1.
// `outputSlot` is where the encoder's output callback looks for the buffer to append to.
static bool Xex_PackLzx(const ByteBuf &basefile, const uint8_t key[16], ByteBuf **outputSlot,
                        ByteBuf *image, bool encrypted, ByteBuf *formatInfo, int32_t imageSize)
{
    LzxCompressor *compressor;
    uint32_t chunkSizeMax = 0x8000;
    uint32_t outputMax = 0;
    if (!Lzx_CreateCompression(&chunkSizeMax, &outputMax, outputSlot, &compressor))
        return false;

    // 1. Compress. On an error the compressor is not destroyed (as in the original).
    ByteBuf compressed;
    *outputSlot = &compressed;
    std::vector<uint8_t> chunk(0x8000);   // new[] in the original
    for (int32_t pos = 0; pos < imageSize; ) {
        int32_t chunkSize = imageSize - pos;
        if (chunkSize > 0x8000)
            chunkSize = 0x8000;
        basefile.Read(pos, chunk.data(), chunkSize);   // zero bytes past the end of the basefile
        pos += chunkSize;
        g_lzxStatus = Lzx_CompressChunk(compressor, chunk.data(), chunkSize, outputMax);
        if (g_lzxStatus != 0)
            return false;
    }
    if (!Lzx_FlushCompression(&compressor))
        return false;
    if (!Lzx_DestroyCompression(&compressor))
        return false;

    // 2. Group the pieces into blocks. A block takes whole pieces while the pieces, the 24-byte
    // header and a 2-byte zero size (the end marker) stay under 64 KB, and is then padded to a
    // multiple of 2 KB. Bug kept: the last block is rounded up without the 2 bytes, so if its
    // pieces end exactly on a 2 KB boundary no zero size follows them.
    image->Reset();
    std::vector<uint32_t> blockSizes;
    if (compressed.size > 0) {
        int32_t blockStart = 0;   // where the current block's pieces start in `compressed`
        uint32_t blockData = 0;   // bytes of pieces in the current block
        int32_t pos = 0;
        do {
            uint16_t pieceSize = (uint16_t)(compressed.ReadBE16(pos) + 2);
            if ((int32_t)(pieceSize + blockData + 26) < 0x10000) {
                blockData += pieceSize;
            } else {
                uint32_t blockSize = (blockData + 24 + 2 + 0x7FF) & ~0x7FFu;
                blockSizes.push_back(blockSize);
                AppendLzxBlock(image, blockSize, compressed, blockStart, blockData);
                blockStart += blockData;
                blockData = pieceSize;
            }
            pos += pieceSize;
        } while (pos < compressed.size);
        uint32_t blockSize = (blockData + 24 + 0x7FF) & ~0x7FFu;
        blockSizes.push_back(blockSize);
        AppendLzxBlock(image, blockSize, compressed, blockStart, blockData);
    }

    // 3. From the last block back: hash each block (its header already holds the next block's size
    // and digest) and store its size and digest in the header of the block before it. The first
    // block's go into the format info.
    int32_t blockEnd = image->size;
    for (int i = (int)blockSizes.size() - 1; i >= 0; i--) {
        uint32_t blockSize = blockSizes[i];
        int32_t blockStart = blockEnd - (int32_t)blockSize;
        std::vector<uint8_t> block(blockSize);   // new[] in the original
        image->Read(blockStart, block.data(), blockSize);
        uint8_t digest[20];
        Sha1TwoParts(digest, block.data(), blockSize, nullptr, 0);
        if (i != 0) {
            int32_t previousStart = blockStart - (int32_t)blockSizes[i - 1];
            image->WriteBE32(previousStart, blockSize);
            image->Write(previousStart + 4, digest, 20);
        } else {
            formatInfo->Reset();
            PutU32(*formatInfo, 0, 36);              // block size
            PutU16(*formatInfo, 4, encrypted ? 1 : 0);
            PutU16(*formatInfo, 6, 2);               // compression: normal (LZX)
            PutU32(*formatInfo, 8, 0x8000);          // window size
            PutU32(*formatInfo, 12, blockSize);      // first block: size
            formatInfo->Write(16, digest, 20);       // and SHA-1
        }
        blockEnd = blockStart;
    }

    if (encrypted && !Xex_EncryptImage(image, key))
        return false;
    return true;
}

// ---------------------------------------------------------------------------------------------
// Header area pieces.

// 004177D0: how many optional headers will be written. The checks are in key order.
static uint32_t CountOptionalHeaders(const XexCtx *ctx)
{
    const Xex *xex = ctx->xex;
    uint32_t count = 0;
    if (!xex->resources.empty())                          ++count;  // 0x2FF
    ++count;                                                        // 0x3FF file format info
    if (xex->baseReference != nullptr)                    ++count;  // 0x405
    if (xex->deltaPatchDescriptor != nullptr)             ++count;  // 0x5FF
    if (xex->keyvaultPrivileges != nullptr)               ++count;  // 0x4004
    if (xex->dateRange != nullptr)                        ++count;  // 0x4104
    if (!xex->consoleIds.empty())                         ++count;  // 0x42FF
    if (xex->discProfileId != nullptr)                    ++count;  // 0x4304
    if (xex->boundingPath != nullptr)                     ++count;  // 0x80FF
    if (xex->deviceId != nullptr)                         ++count;  // 0x8105
    if (xex->hasOriginalBaseAddress && Pe_IsValid(&xex->basefile)) ++count;  // 0x10001
    if (Xex_HasEntryPoint(xex))                           ++count;  // 0x10100
    if (Pe_IsValid(&xex->basefile))                       ++count;  // 0x10201 image base
    if (!xex->importLibraries.empty())                    ++count;  // 0x103FF
    if (Pe_IsValid(&xex->basefile))                       ++count;  // 0x18002 checksum, timestamp
    if (xex->callcap != nullptr)                          ++count;  // 0x18102
    if (xex->fastcap != nullptr)                          ++count;  // 0x18200
    if (xex->originalPeName != nullptr)                   ++count;  // 0x183FF
    if (!xex->staticLibraries.empty())                    ++count;  // 0x200FF
    if (xex->tlsInfo != nullptr)                          ++count;  // 0x20104
    if (xex->defaultStackSize != nullptr)                 ++count;  // 0x20200
    if (xex->defaultFsCacheSize != nullptr)               ++count;  // 0x20301
    if (xex->defaultHeapSize != nullptr)                  ++count;  // 0x20401
    if (xex->pageHeap != nullptr)                         ++count;  // 0x28002
    if (xex->systemFlags != 0)                            ++count;  // 0x30000
    if (xex->systemFlags2 != 0)                           ++count;  // 0x30100
    if (xex->executionInfo != nullptr)                    ++count;  // 0x40006
    if (xex->titleWorkspaceSize != nullptr)               ++count;  // 0x40201
    if (xex->gameRatings != nullptr)                      ++count;  // 0x40310
    if (xex->lanKey != nullptr)                           ++count;  // 0x40404
    if (xex->xbox360Logo != nullptr)                      ++count;  // 0x405FF
    if (!xex->mediaIds.empty())                           ++count;  // 0x406FF
    if (!xex->alternateTitleIds.empty())                  ++count;  // 0x407FF
    if (xex->additionalTitleMemory != nullptr)            ++count;  // 0x40801
    if (xex->exportsByName != nullptr)                    ++count;  // 0xE10402
    count += (uint32_t)xex->unknownHeaders.size();
    return count;
}

// The data size of a string header: a u32 size, then the string with at least one terminator,
// padded to a multiple of 4. The original (inlined twice) copies the string into a 256-byte
// buffer first, so longer strings count as 255 characters. Callers check for null.
static uint32_t StringHeaderSize(const char *s)
{
    char buf[256];
    strncpy(buf, s, 255);
    buf[255] = '\0';
    return (((uint32_t)strlen(buf) + 4) & ~3u) + 4;
}

// 004179D0: bytes needed after the directory for header data (values that don't fit in the
// directory entry). Headers whose value sits in the entry itself add nothing.
static uint32_t OptionalDataSize(const XexCtx *ctx)
{
    const Xex *xex = ctx->xex;
    uint32_t size = 0;
    if (!xex->resources.empty())
        size = 16 * (uint32_t)xex->resources.size() + 4;
    size += ctx->fileFormatInfo.size;
    if (xex->baseReference != nullptr)
        size += 20;
    if (xex->deltaPatchDescriptor != nullptr) {
        ByteBuf descriptor = *xex->deltaPatchDescriptor;   // the original sizes a copy
        size += descriptor.size;
    }
    // The original tests keyvaultPrivileges twice; dateRange (0x4104) is never counted.
    if (xex->keyvaultPrivileges != nullptr)
        size += 16;
    if (xex->keyvaultPrivileges != nullptr)
        size += 16;
    if (!xex->consoleIds.empty())
        size += 5 * (uint32_t)xex->consoleIds.size() + 4;
    if (xex->discProfileId != nullptr)
        size += 32;                                       // 16 bytes, plus up to 15 zero bytes that
                                                          // align it to 16 (Xex_WriteOptionalHeaders)
    if (xex->boundingPath != nullptr)
        size += StringHeaderSize(xex->boundingPath);
    if (xex->deviceId != nullptr)
        size += 20;

    if (!xex->importLibraries.empty()) {
        size += 12;                                       // size, string table size, count
        for (int i = 0; i < (int)xex->importLibraries.size(); ++i) {
            char name[64];
            uint32_t version, versionMin, id;
            ByteBuf records;
            uint8_t nameIndexLow;
            if (Xex_GetImportLibrary(xex, i, name, &version, &versionMin, &records, &id,
                                     &nameIndexLow))
                size += (((uint32_t)strlen(name) + 4) & ~3u) + records.size + 40;
        }
    }

    if (Pe_IsValid(&xex->basefile))
        size += 8;                                        // 0x18002 checksum and timestamp
    if (xex->callcap != nullptr)
        size += 8;
    if (xex->originalPeName != nullptr)
        size += StringHeaderSize(xex->originalPeName);
    if (!xex->staticLibraries.empty())
        size += 16 * (uint32_t)xex->staticLibraries.size() + 4;
    if (xex->tlsInfo != nullptr)
        size += 16;
    if (xex->pageHeap != nullptr)
        size += 8;
    if (xex->executionInfo != nullptr)
        size += 24;
    if (xex->gameRatings != nullptr)
        size += 64;
    if (xex->lanKey != nullptr)
        size += 16;
    if (xex->xbox360Logo != nullptr) {
        ByteBuf logo = *xex->xbox360Logo;                 // the original sizes a copy
        size += logo.size + 8;
    }
    if (!xex->mediaIds.empty())
        size += 16 * (uint32_t)xex->mediaIds.size() + 4;
    if (!xex->alternateTitleIds.empty())
        size += 4 * (uint32_t)xex->alternateTitleIds.size() + 4;
    if (xex->exportsByName != nullptr)
        size += 8;

    for (int i = 0; i < (int)xex->unknownHeaders.size(); ++i) {
        XexHeaderEntry entry;
        ByteBuf data;
        if (Xex_GetUnknownHeader(xex, &entry, i, &data))
            size += data.size;
    }
    return size;
}

// 004157F0: the file header in host order (the caller swaps it).
static void WriteFileHeader(XexFileHeader *header, const XexCtx *ctx, uint32_t peDataOffset,
                            uint32_t securityInfoOffset, uint32_t headerCount)
{
    const Xex *xex = ctx->xex;
    uint32_t flags = 0;
    if (xex->titleModule)    flags |= 0x01;
    if (xex->exportsToTitle) flags |= 0x02;
    if (xex->systemDebugger) flags |= 0x04;
    if (xex->dllModule)      flags |= 0x08;
    if (xex->modulePatch)    flags |= 0x10;
    if (xex->patchFull)      flags |= 0x20;
    if (xex->patchDelta)     flags |= 0x40;
    if (xex->userMode)       flags |= 0x80;

    header->magic              = g_xexMagic;
    header->moduleFlags        = flags | xex->moduleFlagsHigh;
    header->peDataOffset       = peDataOffset;
    header->reserved           = xex->fileHeaderReserved;
    header->securityInfoOffset = securityInfoOffset;
    header->headerCount        = headerCount;
}

// 00415CD0: the security info in host order (the caller swaps it). The digests are filled in
// later; the file key is stored encrypted with the key that matches the image flags and the
// signing kind.
static void FillSecurityInfo(const XexCtx *ctx, XexSecurityInfo *sec)
{
    const Xex *xex = ctx->xex;
    uint32_t pageCount = (uint32_t)xex->pages.size();

    sec->headerSize = kPageDescriptorSize * pageCount + sizeof(XexSecurityInfo);
    sec->imageSize  = xex->basefile.size;
    memset(sec->signature, 0, sizeof sec->signature);
    sec->infoSize   = 372;                           // the signed area (+264..+388) plus 256
    sec->imageFlags = xex->imageFlags;               // the original copies it bit by bit
    sec->loadAddress      = xex->loadAddress;
    sec->importTableCount = xex->importTableCount;
    memcpy(sec->mediaId, xex->mediaId, 16);
    memcpy(sec->fileKey, xex->fileKey, 16);

    if (xex->imageFlags & 6)                         // either manufacturing flag
        EncryptFileKey(xex->devkitSigned ? g_xexKeyDevkitMfg : g_xexKeyRetailMfg, sec->fileKey);
    else
        EncryptFileKey(xex->devkitSigned ? g_xexKeyDevkit : g_xexKeyRetail, sec->fileKey);

    sec->exportTable = xex->exportTable;

    // Each region group is written whole if any of its bits is set.
    static const uint32_t kRegionGroups[] = {
        0x000000FF, 0x00000100, 0x00000200, 0x0000FC00, 0x00010000, 0x00FE0000, 0xFF000000,
    };
    uint32_t regions = 0;
    for (uint32_t group : kRegionGroups)
        if (xex->gameRegions & group)
            regions |= group;
    sec->gameRegions = regions;

    sec->allowedMediaTypes   = xex->allowedMediaTypes;   // also copied bit by bit
    sec->pageDescriptorCount = pageCount;
}

// 004167A0: the first dword of a page descriptor, in host order.
static bool SetPageDescriptor(int index, uint32_t *descriptor, const XexCtx *ctx)
{
    const Xex *xex = ctx->xex;
    if (index < 0 || index >= (int)xex->pages.size())
        return false;
    const XexPage &page = xex->pages[index];
    int32_t pageSize = (xex->imageFlags & XEX_IMAGE_PAGE_SIZE_4KB) ? 0x1000 : 0x10000;
    *descriptor = (page.info & 0xF) | (((int32_t)page.size / pageSize) << 4);
    return true;
}

// 0041CB50: the import libraries' digest chain, over the finished big-endian header area. Each
// library record holds the digest of the next one; the security info gets the first one's.
static bool ComputeImportDigest(uint8_t *header)
{
    XexSecurityInfo *sec = (XexSecurityInfo *)(header + BE32(header + 16));
    uint32_t headerCount = BE32(header + 20);

    uint8_t *imports = nullptr;
    for (uint32_t i = 0; i < headerCount; ++i) {
        const uint8_t *entry = header + 24 + 8 * i;
        if (BE32(entry) == XEX_HEADER_IMPORT_LIBRARIES) {
            imports = header + BE32(entry + 4);
            break;
        }
    }
    if (imports == nullptr)
        return true;

    // { u32 size; u32 stringTableSize; u32 libraryCount; strings; libraries }
    uint8_t digest[20] = {};
    for (int n = (int)BE32(imports + 8) - 1; n >= 0; --n) {
        uint8_t *lib = imports + 12 + BE32(imports + 4);
        for (int i = 0; i < n; ++i)
            lib += BE32(lib);                         // each record starts with its size
        uint16_t count = BE16(lib + 38);
        memcpy(lib + 4, digest, 20);
        SHA_CTX sha;
        SHA1_Init(&sha);
        SHA1_Update(&sha, lib + 4, 4 * count + 36);   // the digest field to the end of the record
        SHA1_Final(digest, &sha);
    }
    memcpy(sec->importTableDigest, digest, 20);
    return true;
}

// 0041C890: the page digest chain. Pages are hashed from the last one back; each descriptor
// holds the digest of the page after it, and is hashed together with its own page. A patch
// hashes its delta data instead of the basefile, but the start offset is the basefile size.
static bool ComputePageDigests(const XexCtx *ctx, uint8_t *descriptors, XexSecurityInfo *sec)
{
    const Xex *xex = ctx->xex;
    int32_t offset = xex->basefile.size;
    if (offset <= 0)
        return true;

    ByteBuf image = xex->modulePatch ? xex->deltaPatchData : xex->basefile;
    uint8_t digest[20] = {};
    for (int i = (int)xex->pages.size() - 1; i >= 0; --i) {
        uint8_t *desc = descriptors + kPageDescriptorSize * i;
        memcpy(desc + 4, digest, 20);
        uint32_t pageSize = xex->pages[i].size;
        offset -= pageSize;

        uint8_t *page = new uint8_t[pageSize];
        image.Read(offset, page, pageSize);           // zero-filled past the end
        SHA_CTX sha;
        SHA1_Init(&sha);
        SHA1_Update(&sha, page, pageSize);
        delete[] page;
        SHA1_Update(&sha, desc, kPageDescriptorSize);
        SHA1_Final(digest, &sha);
    }
    memcpy(sec->sectionDigest, digest, 20);
    return true;
}

// 0041C6E0: signs the finished (big-endian) security info with the devkit key. The result of
// the padding step is not checked; the original then copies the signature onto itself.
static bool SignDevkit(const XexCtx *ctx, XexSecurityInfo *sec)
{
    const uint8_t *raw = (const uint8_t *)sec;
    uint32_t digest[5];
    XeCrypt_RotSumSha(digest, Swap32(sec->infoSize) - 256, raw + 264);
    const char *salt = (ctx->xex->imageFlags & XEX_IMAGE_REVOCATION_CHECK_REQUIRED)
                           ? g_sigSaltXexAlt : g_sigSaltXex;
    XeSig_FormatForSign(sec->signature, (const uint8_t *)digest, salt);
    return BnQw_ModExp(sec->signature, sec->signature, g_devkitPrivateKey.privateExponent,
                       g_devkitPrivateKey.modulus);
}

// 00415310: builds the whole header area (everything before the image) into *out.
//   0                 file header (24 bytes)
//   24                optional header directory (8 bytes per header)
//   +128 zero bytes   (not for patches)
//   securityOffset    security info (388 bytes), then 24 bytes per page descriptor
//   dataOffset        optional header data
// rounded up to 4 KB (2 KB for patches).
static bool BuildHeaders(const Xex *xex, const ByteBuf &formatInfo, XexCtx *ctx, ByteBuf *out)
{
    ctx->xex = const_cast<Xex *>(xex);   // XexCtx is shared with the loader, which fills the Xex
    ctx->fileFormatInfo = formatInfo;

    uint32_t headerCount = CountOptionalHeaders(ctx);
    uint32_t dataSize    = OptionalDataSize(ctx);
    uint32_t pageCount   = (uint32_t)xex->pages.size();

    uint32_t securityOffset = sizeof(XexFileHeader) + 8 * headerCount + (xex->modulePatch ? 0 : 128);
    uint32_t dataOffset = securityOffset + kPageDescriptorSize * pageCount + sizeof(XexSecurityInfo);
    uint32_t total = xex->modulePatch ? (dataOffset + dataSize + 0x7FF) & ~0x7FFu
                                      : (dataOffset + dataSize + 0xFFF) & ~0xFFFu;

    uint8_t *buf = new uint8_t[total];
    memset(buf, 0, total);

    XexFileHeader *fileHeader = (XexFileHeader *)buf;
    WriteFileHeader(fileHeader, ctx, total, securityOffset, headerCount);
    SwapFileHeader(fileHeader);                                   // 00415720

    XexSecurityInfo *sec = (XexSecurityInfo *)(buf + securityOffset);
    FillSecurityInfo(ctx, sec);
    SwapSecurityInfo(sec);                                        // 00415B00

    uint8_t *descriptors = buf + securityOffset + sizeof(XexSecurityInfo);
    if (!xex->pages.empty()) {
        for (int i = 0; i < (int)xex->pages.size(); ++i) {
            uint32_t *first = (uint32_t *)(descriptors + kPageDescriptorSize * i);
            SetPageDescriptor(i, first, ctx);
            *first = Swap32(*first);
        }
    }

    Xex_WriteOptionalHeaders(ctx, (XexHeaderEntry *)(buf + sizeof(XexFileHeader)),
                             buf + dataOffset, total - dataOffset, dataOffset);

    if (!ComputeImportDigest(buf) || !ComputePageDigests(ctx, descriptors, sec)) {
        delete[] buf;
        return false;
    }

    // The header digest covers the security info from allowedMediaTypes (+380) to the end of the
    // header area, then the start of the file up to the security info's imageSize.
    const uint32_t kDigestStart = 380;
    Sha1TwoParts(sec->headerDigest, (const uint8_t *)sec + kDigestStart,
                 total - securityOffset - kDigestStart, buf, securityOffset + 8);

    if (xex->devkitSigned)
        SignDevkit(ctx, sec);                                     // the result is not checked
    else
        memset(sec->signature, 0, sizeof sec->signature);

    out->Write(0, buf, total);
    delete[] buf;
    return true;
}

// ---------------------------------------------------------------------------------------------

// 004127B0: packs the image as the compression flags say, builds the header area in front of it
// and returns the whole file in a new[] buffer. A delta patch keeps its patch data as the image.
// For the basic format the image is padded with zeros to a multiple of 32 KB.
bool Xex_BuildImage(const Xex *xex, uint8_t **data, uint32_t *size)
{
    ByteBuf formatInfo;
    ByteBuf image;
    ByteBuf basefile = xex->basefile;
    uint8_t key[16];
    memcpy(key, xex->fileKey, 16);
    ByteBuf *lzxOutput = nullptr;   // where the LZX encoder's output callback appends

    if (xex->compressionDelta) {
        image = xex->deltaPatchData;
        ByteBuf patchData = xex->deltaPatchData;          // the original sizes a second copy
        formatInfo.Reset();
        PutU32(formatInfo, 0, 36);                        // block size
        PutU16(formatInfo, 4, xex->encrypted ? 1 : 0);
        PutU16(formatInfo, 6, 3);                         // compression 3: delta
        PutU32(formatInfo, 8, 0x8000);                    // LZX window size (xex_patch.cpp reads it back)
        PutU32(formatInfo, 12, patchData.size);
        uint8_t zeros[20] = {};                           // the original allocates these with new
        formatInfo.Write(16, zeros, 20);
    } else if (basefile.size != 0) {
        bool packed;
        if (xex->compressionNone)
            packed = PackUncompressed(&formatInfo, &image, basefile, xex->encrypted, key);
        else if (xex->compressionBasic)
            packed = PackBasic(basefile, &image, xex->encrypted, key, &formatInfo);
        else if (xex->compressionNormal)
            packed = Xex_PackLzx(basefile, key, &lzxOutput, &image, xex->encrypted, &formatInfo,
                                 xex->basefile.size);
        else
            packed = false;
        if (!packed)
            return false;
    } else {
        // No image: an empty image and a 16-byte block that only gives the compression type.
        image = basefile;
        uint16_t compression;
        if (xex->compressionNone || xex->compressionBasic)
            compression = 1;
        else if (xex->compressionNormal)
            compression = 2;
        else if (xex->compressionDelta)
            compression = 3;                              // never: delta is handled above
        else
            compression = (uint16_t)(uintptr_t)data;      // the original's variable still holds
                                                          // the low half of the `data` argument
        formatInfo.Reset();
        PutU32(formatInfo, 0, 16);
        PutU16(formatInfo, 4, xex->encrypted ? 1 : 0);
        PutU16(formatInfo, 6, compression);
        PutU32(formatInfo, 8, 0);
        PutU32(formatInfo, 12, 0);
    }

    XexCtx ctx;
    ByteBuf header;
    BuildHeaders(xex, formatInfo, &ctx, &header);         // the result is not checked

    int32_t padding = 0;
    if (xex->compressionBasic)
        padding = ((image.size + 0x7FFF) & ~0x7FFF) - image.size;
    uint32_t total = header.size + image.size + padding;
    *size = total;
    *data = new uint8_t[total];
    memcpy(*data, header.data, header.size);
    if (image.size != 0) {
        uint8_t *zeros = new uint8_t[padding];
        memset(zeros, 0, padding);
        image.Write(image.size, zeros, padding);
        delete[] zeros;
        image.Read(0, *data + header.size, image.size + padding);
    }
    return true;
}
