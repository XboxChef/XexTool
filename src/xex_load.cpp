// xex_load.cpp - building, emptying and loading the Xex object: the constructor and destructor,
// Xex_Clear, and the loader that reads a .xex file, parses its headers and rebuilds the PE image
// (decrypting and decompressing it as the file format info says).
// Rewritten by hand from XexTool v6.3; every function carries its original address.
#include <cstdio>
#include <cstring>
#include <openssl/aes.h>
#include <openssl/sha.h>
#include "xex_types.h"
#include "lzx.h"

bool Xex_Parse(ByteBuf *formatInfoOut, Xex *xex, XexCtx *ctx, const ByteBuf &file,
               uint32_t *imageSizeOut);                                    // 00414CD0

extern uint32_t g_xexMagic;   // 004676E0  "XEX2" once Keys_Unscramble (0041E3C0) has run

uint32_t g_lzxStatus;         // 0046B408  last LZX status (codes in lzx.h)

// Decompress one chunk. Inlined into Xex_LoadLzxCompressed in the original.
static uint32_t LzxDecompressChunk(LzxContext *ctx, const uint8_t *src, uint32_t srcSize,
                                   uint8_t *dst, uint32_t *size)
{
    if (ctx->signature != LZX_SIGNATURE)
        return 2;
    if (*size > ctx->maxBlockSize)
        return 3;
    uint32_t produced = 0;
    if (Lzx_Decompress(src, srcSize, &produced, ctx->state, *size, dst) != 0)
        return 4;
    *size = produced;
    return 0;
}

// ---------------------------------------------------------------------------------------------
// 0040B1D0 Xex_Init: the constructor. The four ByteBufs and the seven vectors start empty through
// their own constructors.
Xex::Xex()
{
    titleModule = exportsToTitle = systemDebugger = dllModule = false;
    modulePatch = patchFull = patchDelta = userMode = false;
    moduleFlagsHigh = 0;
    fileHeaderReserved = 0;
    imageFlags = 0;
    systemFlags = 0;
    systemFlags2 = 0;
    gameRegions = 0;
    allowedMediaTypes = 0;
    loadAddress = 0;
    importTableCount = 0;
    exportTable = 0;

    devkitSigned = true;           // until Xex_Parse has checked the signature
    encrypted = false;
    compressionNone = true;        // until a file format info header says otherwise
    compressionBasic = false;
    compressionNormal = false;
    compressionDelta = false;

    hasOriginalBaseAddress = false;
    baseReference = nullptr;
    discProfileId = nullptr;
    boundingPath = nullptr;
    deviceId = nullptr;
    callcap = nullptr;
    fastcap = nullptr;
    additionalTitleMemory = nullptr;
    pageHeap = nullptr;
    keyvaultPrivileges = nullptr;
    dateRange = nullptr;
    originalPeName = nullptr;
    tlsInfo = nullptr;
    defaultStackSize = nullptr;
    defaultFsCacheSize = nullptr;
    defaultHeapSize = nullptr;
    executionInfo = nullptr;
    titleWorkspaceSize = nullptr;
    gameRatings = nullptr;
    lanKey = nullptr;
    xbox360Logo = nullptr;
    deltaPatchDescriptor = nullptr;
    exportsByName = nullptr;

    memset(mediaId, 0, sizeof mediaId);
    memset(fileKey, 0, sizeof fileKey);
}

// 0040B3E0 Xex_Free: the destructor. Xex_Clear, then the members' own destructors.
Xex::~Xex()
{
    Xex_Clear(this);
}

// Free a header allocated with new[] (crt_42F4F3 is operator delete[]).
template <class T>
static void FreeArray(T *&field)
{
    if (field != nullptr)
        delete[] (uint8_t *)field;
    field = nullptr;
}

template <class T>
static void FreeOne(T *&field)
{
    if (field != nullptr)
        delete field;
    field = nullptr;
}

// 0040BC00 Xex_Clear: drop what the last load read, so the object can be loaded again.
// It doesn't touch everything: consoleIds, deviceId, additionalTitleMemory, pageHeap, keyvaultPrivileges,
// dateRange, the flags, headerImage and the two delta buffers keep their values (and deviceId,
// additionalTitleMemory, pageHeap, keyvaultPrivileges and dateRange leak). The bounding path is freed twice;
// the second time it is already null, so nothing happens. That line was probably meant for
// deviceId, which sits next to it.
void Xex_Clear(Xex *xex)
{
    xex->pages.clear();
    xex->basefile.Reset();
    xex->resources.clear();
    delete xex->deltaPatchDescriptor;          // the ByteBuf's buffer, then the ByteBuf
    xex->deltaPatchDescriptor = nullptr;
    FreeArray(xex->baseReference);
    FreeArray(xex->discProfileId);
    FreeArray(xex->boundingPath);
    FreeArray(xex->boundingPath);
    xex->importLibraries.clear();
    FreeArray(xex->callcap);
    FreeOne(xex->fastcap);
    FreeArray(xex->originalPeName);
    xex->staticLibraries.clear();
    FreeOne(xex->tlsInfo);
    FreeOne(xex->defaultStackSize);
    FreeOne(xex->defaultFsCacheSize);
    FreeOne(xex->defaultHeapSize);
    FreeOne(xex->executionInfo);
    FreeOne(xex->titleWorkspaceSize);
    FreeOne(xex->gameRatings);
    FreeOne(xex->lanKey);
    delete xex->xbox360Logo;
    xex->xbox360Logo = nullptr;
    xex->mediaIds.clear();
    xex->alternateTitleIds.clear();
    FreeOne(xex->exportsByName);
    xex->unknownHeaders.clear();
}

// Copy one optional header into a fresh allocation, but only when the source has it. The old
// destination pointer is never freed first, and is left as it is when the source has none.
template <class T>
static void CloneArray(T *&dst, const T *src)       // allocated with operator new[]
{
    if (src != nullptr) {
        dst = (T *)new uint8_t[sizeof(T)];
        *dst = *src;
    }
}

template <class T>
static void CloneOne(T *&dst, const T *src)         // allocated with scalar operator new
{
    if (src != nullptr) {
        dst = new T;                                // a ByteBuf starts empty (00412D00)
        *dst = *src;                                // ByteBuf: 00412D90 ByteBuf_Assign
    }
}

static void CloneString(char *&dst, const char *src)
{
    if (src != nullptr) {
        dst = new char[strlen(src) + 1];
        strcpy(dst, src);
    }
}

// The allocation sizes Xex_Assign uses, per field.
static_assert(sizeof(XexBaseReference) == 0x14 && sizeof(XexDeviceId) == 0x14, "new[](0x14)");
static_assert(sizeof(XexCallcapRange) == 8 && sizeof(XexPageHeap) == 8, "new[](8)");
static_assert(sizeof(XexKeyvaultPrivileges) == 0x10 && sizeof(XexDateRange) == 0x10 && sizeof(XexDiscProfileId) == 0x10,
              "0x10");
static_assert(sizeof(XexTlsInfo) == 0x10 && sizeof(XexLanKey) == 0x10, "0x10");
static_assert(sizeof(XexExecutionInfo) == 0x18 && sizeof(XexGameRatings) == 0x40, "new(0x18), new(0x40)");
static_assert(sizeof(ByteBuf) == 8 && sizeof(XexExportsByName) == 8, "new(8)");

// 0040B5D0 Xex_Assign: make dst a deep copy of src. Its one caller (main, after a patch is applied)
// runs Xex_Clear(dst) first, then copies the patched result over the object it goes on to write.
// Not copied: the eight module-flag bytes at +24..+31 (titleModule .. userMode); dst keeps its own.
// The original returns the last vector assignment's result, which the caller ignores. The vector
// copies are std::vector<T>::operator= instances (0040D180, 0040D420, 0040D790, 0040D8F0,
// 0040DAB0, 0040DD80 and their helpers).
void Xex_Assign(Xex *dst, const Xex *src)
{
    dst->headerImage     = src->headerImage;
    dst->deltaPatchData  = src->deltaPatchData;
    dst->deltaFormatInfo = src->deltaFormatInfo;

    dst->moduleFlagsHigh    = src->moduleFlagsHigh;
    dst->fileHeaderReserved = src->fileHeaderReserved;
    dst->imageFlags         = src->imageFlags;
    dst->systemFlags        = src->systemFlags;
    dst->systemFlags2       = src->systemFlags2;
    dst->gameRegions        = src->gameRegions;
    dst->allowedMediaTypes  = src->allowedMediaTypes;
    dst->loadAddress        = src->loadAddress;
    dst->importTableCount   = src->importTableCount;
    dst->exportTable        = src->exportTable;
    dst->basefile           = src->basefile;

    dst->devkitSigned      = src->devkitSigned;
    dst->encrypted         = src->encrypted;
    dst->compressionNone   = src->compressionNone;
    dst->compressionBasic  = src->compressionBasic;
    dst->compressionNormal = src->compressionNormal;
    dst->compressionDelta  = src->compressionDelta;
    memcpy(dst->mediaId, src->mediaId, sizeof dst->mediaId);
    memcpy(dst->fileKey, src->fileKey, sizeof dst->fileKey);
    dst->pages = src->pages;
    dst->hasOriginalBaseAddress = src->hasOriginalBaseAddress;

    CloneArray (dst->baseReference,         src->baseReference);
    CloneOne   (dst->discProfileId,         src->discProfileId);
    CloneString(dst->boundingPath,          src->boundingPath);
    CloneArray (dst->deviceId,              src->deviceId);
    CloneArray (dst->callcap,               src->callcap);
    CloneOne   (dst->fastcap,               src->fastcap);
    CloneOne   (dst->additionalTitleMemory, src->additionalTitleMemory);
    CloneArray (dst->pageHeap,              src->pageHeap);
    CloneArray (dst->keyvaultPrivileges,               src->keyvaultPrivileges);
    CloneArray (dst->dateRange,               src->dateRange);
    CloneString(dst->originalPeName,        src->originalPeName);
    CloneOne   (dst->tlsInfo,               src->tlsInfo);
    CloneOne   (dst->defaultStackSize,      src->defaultStackSize);
    CloneOne   (dst->defaultFsCacheSize,    src->defaultFsCacheSize);
    CloneOne   (dst->defaultHeapSize,       src->defaultHeapSize);
    CloneOne   (dst->executionInfo,         src->executionInfo);
    CloneOne   (dst->titleWorkspaceSize,    src->titleWorkspaceSize);
    CloneOne   (dst->gameRatings,           src->gameRatings);
    CloneOne   (dst->lanKey,                src->lanKey);
    CloneOne   (dst->xbox360Logo,           src->xbox360Logo);
    CloneOne   (dst->deltaPatchDescriptor,  src->deltaPatchDescriptor);
    CloneOne   (dst->exportsByName,         src->exportsByName);

    dst->resources         = src->resources;
    dst->importLibraries   = src->importLibraries;
    dst->staticLibraries   = src->staticLibraries;
    dst->mediaIds          = src->mediaIds;
    dst->alternateTitleIds = src->alternateTitleIds;
    dst->consoleIds        = src->consoleIds;
    dst->unknownHeaders    = src->unknownHeaders;
}

// 0040BFE0 Xex_SetBasefile: replace the PE image. Always returns true.
bool Xex_SetBasefile(Xex *xex, const ByteBuf &image)
{
    xex->basefile.Reset();
    xex->basefile = image;
    return true;
}

// ---------------------------------------------------------------------------------------------
// 0041CDD0 (Xex_Load__41CDD0): decrypt the image data in place, AES-128-CBC with a zero IV.
// Always returns true. Like the file-key decrypts, it also builds an encrypt key schedule it
// never uses.
static bool Xex_DecryptImage(ByteBuf &buf, const uint8_t key[16])
{
    AES_KEY encryptKey, decryptKey;
    AES_set_encrypt_key(key, 128, &encryptKey);
    AES_set_decrypt_key(key, 128, &decryptKey);
    uint8_t iv[16] = {};

    size_t size = buf.size;
    uint8_t *tmp = new uint8_t[size];
    buf.Read(0, tmp, size);
    AES_cbc_encrypt(tmp, tmp, size, &decryptKey, iv, AES_DECRYPT);   // ossl_426B90
    buf.Write(0, tmp, size);
    delete[] tmp;
    return true;
}

// The data after the headers, decrypted into a copy when the file is encrypted. Returns null
// if decryption fails (it never does).
static const ByteBuf *DecryptIfNeeded(const ByteBuf &peData, ByteBuf &decrypted, bool encrypted,
                                      const uint8_t key[16])
{
    if (!encrypted)
        return &peData;
    decrypted = peData;
    if (!Xex_DecryptImage(decrypted, key))
        return nullptr;
    return &decrypted;
}

static void WriteZeros(ByteBuf &buf, int32_t offset, size_t count)
{
    uint8_t *zeros = (uint8_t *)operator new(count);
    memset(zeros, 0, count);
    buf.Write(offset, zeros, count);
    operator delete(zeros);
}

// 0041CFB0 (Xex_Load__41CFB0): compression 0, the image is stored as is.
static bool Xex_LoadUncompressed(const ByteBuf &peData, ByteBuf &image, bool encrypted,
                                 const uint8_t key[16])
{
    ByteBuf decrypted;
    const ByteBuf *src = DecryptIfNeeded(peData, decrypted, encrypted, key);
    if (src == nullptr)
        return false;
    image.Reset();
    image = *src;
    return true;
}

// 0041D080 (Xex_Load__41D080): compression 1, "basic". After its 8-byte head the file format
// info is a list of blocks: copy dataSize bytes from the file, then add zeroSize zero bytes.
// A block with zeroSize 0 ends the list. The image is then zero-padded to imageSize.
struct XexBasicBlock {
    uint32_t dataSize;
    uint32_t zeroSize;
};

static bool Xex_LoadBasicCompressed(const ByteBuf &formatInfo, const ByteBuf &peData,
                                    ByteBuf &image, bool encrypted, const uint8_t key[16],
                                    int32_t imageSize)
{
    ByteBuf decrypted;
    const ByteBuf *src = DecryptIfNeeded(peData, decrypted, encrypted, key);
    if (src == nullptr)
        return false;
    image.Reset();

    // The buffer is rounded down to whole blocks but the copy is not, as in the original.
    uint32_t listBytes = formatInfo.size - 8;
    XexBasicBlock *blocks = (XexBasicBlock *)new uint8_t[8 * (listBytes >> 3)];
    memcpy(blocks, formatInfo.data + 8, listBytes);

    int32_t outPos = 0;       // where the next bytes go in the image
    int32_t srcPos = 0;       // where the next bytes come from in the file data
    int32_t written = 0;      // bytes written so far (always equal to outPos)
    if (imageSize > 0) {
        for (const XexBasicBlock *block = blocks; ; block++) {
            uint32_t dataSize = block->dataSize;
            if (dataSize != 0) {
                ByteBuf_WriteFromBuf(image, outPos, *src, srcPos, dataSize);
                outPos += dataSize;
                written += dataSize;
                srcPos += dataSize;
            }
            uint32_t zeroSize = block->zeroSize;
            if (zeroSize == 0)
                break;
            WriteZeros(image, outPos, zeroSize);
            written += zeroSize;
            outPos += zeroSize;
            if (outPos >= imageSize)
                break;
        }
    }

    if (imageSize != written)
        WriteZeros(image, outPos, imageSize - written);

    delete[] (uint8_t *)blocks;
    return true;
}

// 0041D2B0 (Xex_Load__41D2B0): compression 2, LZX. The file format info holds
//   +8  the LZX window size,
//   +12 the size of the first compressed block, +16 its SHA-1.
// Every compressed block starts with the size and SHA-1 of the next one:
//   { u32 nextBlockSize (big-endian); u8 nextBlockDigest[20]; chunks... }
// and a chunk is { u16 size (big-endian); u8 data[size] }, ending with a chunk of size 0. Each
// chunk decodes to at most 32 KB of the image. Blocks are checked against their SHA-1 first.
static bool Xex_LoadLzxCompressed(ByteBuf &image, const ByteBuf &peData, bool encrypted,
                                  const uint8_t key[16], const ByteBuf &formatInfo,
                                  int32_t imageSize)
{
    ByteBuf decrypted;
    const ByteBuf *src = DecryptIfNeeded(peData, decrypted, encrypted, key);
    if (src == nullptr)
        return false;

    bool ok = true;
    LzxContext *lzx = nullptr;
    uint8_t *window = nullptr;           // decoded output of one chunk
    image.Reset();

    uint32_t windowSize = formatInfo.ReadU32(8);
    uint32_t maxBlockSize = windowSize;
    LzxParams params = { windowSize, 1 };
    uint32_t windowBufferSize = windowSize + 6144;

    g_lzxStatus = Lzx_CreateDecompression(&maxBlockSize, &params, &lzx);
    if (g_lzxStatus != 0) {
        ok = false;
    } else {
        int32_t  blockOffset = 0;        // where the current block starts in the file data
        int32_t  outPos = 0;             // bytes of the image decoded so far
        uint32_t prevBlockSize = 0;
        if (imageSize > 0) {
            do {
                uint32_t blockSize;
                uint8_t  expected[20];
                if (outPos != 0) {
                    // The previous block, still at blockOffset, starts with this block's size and digest.
                    blockSize = src->ReadBE32(blockOffset);
                    src->Read(blockOffset + 4, expected, 20);
                } else {
                    blockSize = formatInfo.ReadU32(12);
                    formatInfo.Read(16, expected, 20);
                }
                blockOffset += prevBlockSize;
                prevBlockSize = blockSize;

                uint8_t *block = new uint8_t[blockSize];
                src->Read(blockOffset, block, blockSize);

                SHA_CTX sha;
                uint8_t digest[20];
                SHA1_Init(&sha);
                if (blockSize != 0)
                    SHA1_Update(&sha, block, blockSize);
                SHA1_Final(digest, &sha);
                if (memcmp(digest, expected, 20) != 0) {
                    ok = false;
                    delete[] block;
                    delete[] window;
                    break;
                }

                window = new uint8_t[windowBufferSize];
                const uint8_t *chunk = block + 26;
                uint32_t chunkSize = (block[24] << 8) | block[25];
                bool failed = false;
                while (chunkSize != 0) {
                    int32_t remaining = imageSize - outPos;
                    uint32_t size = remaining < 0x8000 ? (uint32_t)remaining : 0x8000;
                    g_lzxStatus = LzxDecompressChunk(lzx, chunk, chunkSize, window, &size);
                    if (g_lzxStatus != 0) {
                        failed = true;
                        break;
                    }
                    image.Write(outPos, window, size);
                    outPos += size;
                    chunk += chunkSize;
                    chunkSize = (chunk[0] << 8) | chunk[1];
                    chunk += 2;
                }
                if (failed) {
                    ok = false;
                    delete[] block;
                    delete[] window;
                    break;
                }

                delete[] window;
                window = nullptr;
                delete[] block;
            } while (outPos < imageSize);
        }
    }

    if (lzx != nullptr)
        g_lzxStatus = LzxDestroyDecompression(lzx);
    return ok;
}

// ---------------------------------------------------------------------------------------------
// 00413D20 (Xex_Load__413D20): load a .xex that is already in memory.
bool Xex_LoadFromMemory(const uint8_t *data, Xex *xex, int32_t size)
{
    if (size < 0)
        return false;

    // The 24-byte file header is read without checking that the file is that long.
    XexFileHeader header;
    memcpy(&header, data, sizeof header);
    if (header.magic != g_xexMagic)
        return false;

    // Everything before the PE data is the header area: file header, optional headers,
    // security info and page descriptors.
    uint32_t headerSize = _byteswap_ulong(header.peDataOffset);
    ByteBuf headers;
    headers.Write(0, data, headerSize);

    XexCtx ctx;                                  // 00414C30 / 00414CA0
    ByteBuf formatInfo;
    uint32_t imageSize;
    Xex_Parse(&formatInfo, xex, &ctx, headers, &imageSize);    // the result isn't checked

    if ((int32_t)(size - headerSize) < 0)
        return false;
    ByteBuf peData;
    peData.Write(0, data + headerSize, size - headerSize);

    ByteBuf image;
    uint8_t key[16];
    memcpy(key, xex->fileKey, 16);

    bool ok;
    if (xex->compressionNone) {
        ok = Xex_LoadUncompressed(peData, image, xex->encrypted, key);
    } else if (xex->compressionBasic) {
        ok = Xex_LoadBasicCompressed(formatInfo, peData, image, xex->encrypted, key, imageSize);
    } else if (xex->compressionNormal) {
        ok = Xex_LoadLzxCompressed(image, peData, xex->encrypted, key, formatInfo, imageSize);
    } else if (xex->compressionDelta) {
        // A delta patch has no image of its own: keep its data and format info for
        // Xex_ApplyPatch and set an empty basefile.
        xex->deltaPatchData = peData;
        xex->deltaFormatInfo = formatInfo;
        ok = true;
    } else {
        ok = false;
    }

    if (ok)
        ok = Xex_SetBasefile(xex, image);
    return ok;
}

// 00413C90 (Xex_Load__413C90): read a whole open file into memory and load it. (The original
// also tests the buffer for null after fread; operator new[] throws instead, so that never fires.)
bool Xex_LoadFile(Xex *xex, FILE *file)
{
    if (file == nullptr)
        return false;
    fseek(file, 0, SEEK_END);
    long size = ftell(file);
    fseek(file, 0, SEEK_SET);

    uint8_t *data = new uint8_t[size];
    if (fread(data, 1, size, file) != (size_t)size) {
        delete[] data;
        return false;
    }
    bool ok = Xex_LoadFromMemory(data, xex, size);
    delete[] data;
    return ok;
}

// 00413C50 Xex_Load: load a .xex file by path.
bool Xex_Load(const char *path, Xex *xex)
{
    if (path == nullptr)
        return false;
    FILE *file = fopen(path, "rb");
    if (file == nullptr)
        return false;
    bool ok = Xex_LoadFile(xex, file);
    fclose(file);
    return ok;
}
