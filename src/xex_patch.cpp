// xex_patch.cpp - applying a delta patch (.xexp) to the .xex it was made for. Xex_IsPatchFor checks
// that the two belong together; Xex_ApplyPatch rebuilds the header area from the patch descriptor,
// parses it, then rebuilds the PE image from the base image and the patch's delta blocks.
// Rewritten by hand from XexTool v6.3; every function carries its original address.
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <vector>
#include <openssl/aes.h>
#include <openssl/sha.h>
#include "lzx.h"
#include "xextool.h"

// The delta patch descriptor (optional header 0x5FF) as Xex_SwapOptionalHeader leaves it: the
// dwords are in host order, the digest and the key source are raw bytes. The delta entries for
// the header area follow it, up to `size`.
struct XexDeltaPatchDescriptor {
    uint32_t size;                      // +0   the whole descriptor, delta entries included
    uint32_t targetVersion;             // +4   (not used here)
    uint32_t sourceVersion;             // +8   (not used here)
    uint8_t  digestSource[20];          // +12  SHA-1 of the base file's header signature
    uint8_t  imageKeySource[16];        // +32  (read once by Xex_ApplyPatch, never used)
    uint32_t sizeOfTargetHeaders;       // +48
    uint32_t deltaHeadersSourceOffset;  // +52
    uint32_t deltaHeadersSourceSize;    // +56
    uint32_t deltaHeadersTargetOffset;  // +60
    uint32_t deltaImageSourceOffset;    // +64  (not used here)
    uint32_t deltaImageSourceSize;      // +68  (not used here)
    uint32_t deltaImageTargetOffset;    // +72  (not used here)
};
static_assert(sizeof(XexDeltaPatchDescriptor) == 76, "the delta entries start at +76");

// A delta entry is 12 big-endian bytes, followed by compressedSize bytes of data when
// compressedSize > 1:
//   u32 oldAddress, u32 newAddress, u16 uncompressedSize, u16 compressedSize
//   compressedSize 0: zero uncompressedSize bytes at newAddress
//   compressedSize 1: copy uncompressedSize bytes from oldAddress to newAddress
//   otherwise:        LZX-decode the data with the bytes at oldAddress as the window's history,
//                     and write the result at newAddress
static const uint32_t kDeltaEntrySize = 12;

static uint32_t LoadBE32(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static uint16_t LoadBE16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }

// ---------------------------------------------------------------------------------------------
// 00414C00: both AES-128 key schedules for one key. Its callers only use the decrypt half.
struct AesKeyPair {
    AES_KEY encrypt;                    // +0
    AES_KEY decrypt;                    // +244
};

static void AesKeyPair_Set(AesKeyPair *pair, const uint8_t key[16])
{
    AES_set_encrypt_key(key, 128, &pair->encrypt);
    AES_set_decrypt_key(key, 128, &pair->decrypt);
}

// ---------------------------------------------------------------------------------------------
// The LZX steps of one delta entry. Each sets g_lzxStatus and returns true when it is 0. The
// originals take a pointer to the LzxContext* variable; these take the context.

// 004146F0: loads `size` bytes of old data into the end of the decoder's window, so the delta can
// refer back to them, and zeroes the rest of the window.
static bool LzxPreloadWindow(LzxContext *lzx, const uint8_t *data, int32_t size)
{
    if (lzx->signature != LZX_SIGNATURE) {
        g_lzxStatus = 2;
        return false;
    }
    LzxState *state = lzx->state;
    if (size > state->windowSize) {
        g_lzxStatus = 4;
        return false;
    }
    memcpy(state->window + state->windowSize - size, data, size);
    if (size < state->windowSize)
        memset(state->window, 0, state->windowSize - size);
    g_lzxStatus = 0;
    return true;
}

// 00414600: decodes srcSize bytes of src into dst. On entry *size is the most it may produce; on
// return it is what was produced (also when decoding fails).
static bool LzxDecompressBlock(LzxContext *lzx, uint8_t *dst, uint32_t *size,
                               const uint8_t *src, uint32_t srcSize)
{
    if (lzx->signature != LZX_SIGNATURE) {
        g_lzxStatus = 2;
        return false;
    }
    if (*size > lzx->maxBlockSize) {
        g_lzxStatus = 3;
        return false;
    }
    uint32_t produced = 0;
    bool failed = Lzx_Decompress(src, srcSize, &produced, lzx->state, *size, dst) != 0;
    g_lzxStatus = failed ? 4 : 0;
    *size = produced;
    return !failed;
}

// Inlined into Xex_ApplyDeltaBlocks in the original: readies the decoder for the next entry.
static bool LzxReset(LzxContext *lzx)
{
    if (lzx->signature != LZX_SIGNATURE) {
        g_lzxStatus = 2;
        return false;
    }
    Lzx_ResetState(lzx->state);
    g_lzxStatus = 0;
    return true;
}

// 00414680: frees the decoder and its context.
static bool LzxDestroy(LzxContext *lzx)
{
    g_lzxStatus = LzxDestroyDecompression(lzx);
    return g_lzxStatus == 0;
}

// ---------------------------------------------------------------------------------------------
// 00411D30 (was Xex_ApplyDeltaPatchBlocks): applies `size` bytes of delta entries to buf in place.
// Every range must lie inside the buffer as it was on entry; those checks are signed, as in the
// original. Succeeds at the end of the data or at an entry with uncompressedSize 0.
static bool Xex_ApplyDeltaBlocks(LzxContext *lzx, ByteBuf *buf, const uint8_t *data, uint32_t size)
{
    const int32_t limit = buf->size;
    while (size != 0) {
        if (size < kDeltaEntrySize)
            return false;
        int32_t  oldAddress       = (int32_t)LoadBE32(data);
        int32_t  newAddress       = (int32_t)LoadBE32(data + 4);
        int32_t  uncompressedSize = LoadBE16(data + 8);
        uint16_t compressedSize   = LoadBE16(data + 10);
        data += kDeltaEntrySize;
        size -= kDeltaEntrySize;

        if (uncompressedSize == 0)
            return true;
        if (oldAddress > limit || uncompressedSize > limit - oldAddress ||
            newAddress >= limit || uncompressedSize > limit - newAddress)
            return false;

        if (compressedSize == 0) {
            std::vector<uint8_t> zeros(uncompressedSize);
            buf->Write(newAddress, zeros.data(), uncompressedSize);
        } else if (compressedSize == 1) {
            if (oldAddress != newAddress) {
                std::vector<uint8_t> bytes(uncompressedSize);
                buf->Read(oldAddress, bytes.data(), uncompressedSize);
                buf->Write(newAddress, bytes.data(), uncompressedSize);
            }
        } else {
            // The old bytes become the window's history, then the decoded bytes replace them.
            std::vector<uint8_t> bytes(uncompressedSize);
            buf->Read(oldAddress, bytes.data(), uncompressedSize);
            uint32_t produced = uncompressedSize;
            if ((int32_t)size < compressedSize ||                     // signed in the original
                !LzxPreloadWindow(lzx, bytes.data(), uncompressedSize) ||
                !LzxDecompressBlock(lzx, bytes.data(), &produced, data, compressedSize) ||
                !LzxReset(lzx))
                return false;
            buf->Write(newAddress, bytes.data(), produced);
            data += compressedSize;
            size -= compressedSize;
        }
    }
    return true;
}

// 00412000: builds the new header area. The base file's headers (the descriptor's source range)
// go into a zeroed buffer of sizeOfTargetHeaders rounded up to 4 KB, at the target offset, and the
// descriptor's own delta entries are applied to that. The original works on a new[] copy of the
// descriptor.
static bool Xex_ApplyPatchHeaders(const ByteBuf &descriptor, ByteBuf *newHeaders,
                                  const ByteBuf &baseHeaders)
{
    uint32_t maxBlockSize = 0x8000;
    LzxParams params = { 0x8000, 1 };
    LzxContext *lzx = nullptr;
    g_lzxStatus = Lzx_CreateDecompression(&maxBlockSize, &params, &lzx);
    if (g_lzxStatus != 0)
        return false;

    const XexDeltaPatchDescriptor *desc = (const XexDeltaPatchDescriptor *)descriptor.data;
    uint32_t headersSize = (desc->sizeOfTargetHeaders + 0xFFF) & ~0xFFFu;
    std::vector<uint8_t> headers(headersSize);
    baseHeaders.Read(desc->deltaHeadersSourceOffset, headers.data() + desc->deltaHeadersTargetOffset,
                     desc->deltaHeadersSourceSize);
    newHeaders->Reset();
    newHeaders->Write(0, headers.data(), headersSize);

    bool ok = Xex_ApplyDeltaBlocks(lzx, newHeaders, descriptor.data + sizeof(XexDeltaPatchDescriptor),
                                   desc->size - sizeof(XexDeltaPatchDescriptor));
    LzxDestroy(lzx);
    return ok;
}

// 00412160 (was Xex_ApplyDeltaPatch): builds the new PE image in *out. It starts from the base
// image cut or zero-padded to imageSize. The patch data (AES-CBC encrypted when the format info
// says so) is a chain of blocks: each starts with the next block's size and SHA-1 (24 bytes), then
// delta entries. The format info gives the first block's size and SHA-1.
static bool Xex_ApplyDeltaPatch(ByteBuf *out, const ByteBuf &patchData, int32_t imageSize,
                                const ByteBuf &baseImage, const ByteBuf &formatInfo,
                                const uint8_t key[16])
{
    ByteBuf decrypted;
    const ByteBuf *data = &patchData;
    if (formatInfo.ReadU16(4) == 1) {                   // encryption type 1: AES-128-CBC, zero IV
        uint8_t iv[16] = {};
        std::vector<uint8_t> bytes(patchData.data, patchData.data + patchData.size);
        AesKeyPair keys;                                // 00414C00, inlined here
        AesKeyPair_Set(&keys, key);
        AES_cbc_encrypt(bytes.data(), bytes.data(), patchData.size, &keys.decrypt, iv, AES_DECRYPT);
        decrypted.Write(0, bytes.data(), patchData.size);
        data = &decrypted;
    }

    bool ok = true;
    LzxContext *lzx = nullptr;
    out->Reset();

    // When the base image is longer than imageSize, this copies its last imageSize bytes, not its
    // first: the original passes the excess as the source offset.
    int32_t excess = std::max(baseImage.size - imageSize, 0);
    ByteBuf_WriteFromBuf(*out, 0, baseImage, excess, baseImage.size - excess);
    if (imageSize > out->size) {
        int32_t end = out->size;
        std::vector<uint8_t> zeros(imageSize - end);
        out->Write(end, zeros.data(), zeros.size());
    }

    uint32_t windowSize = formatInfo.ReadU32(8);
    uint32_t blockSize = formatInfo.ReadU32(12);
    uint8_t blockDigest[20];
    formatInfo.Read(16, blockDigest, 20);

    uint32_t maxBlockSize = windowSize;
    LzxParams params = { windowSize, 1 };
    g_lzxStatus = Lzx_CreateDecompression(&maxBlockSize, &params, &lzx);
    if (g_lzxStatus != 0) {
        ok = false;
    } else {
        int32_t position = 0;
        while (blockSize != 0) {
            std::vector<uint8_t> block(blockSize);
            data->Read(position, block.data(), blockSize);
            position += blockSize;

            uint8_t digest[20];
            SHA_CTX sha;
            SHA1_Init(&sha);
            SHA1_Update(&sha, block.data(), blockSize);
            SHA1_Final(digest, &sha);
            if (memcmp(digest, blockDigest, 20) != 0 ||
                !Xex_ApplyDeltaBlocks(lzx, out, block.data() + 24, blockSize - 24)) {
                ok = false;
                break;
            }
            blockSize = LoadBE32(block.data());
            memcpy(blockDigest, block.data() + 4, 20);
        }
        if (ok && out->size > imageSize) {
            out->size = imageSize;
            ok = false;
            printf("Patching error due to target file being smaller than the source file\n");
        }
    }

    if (lzx != nullptr)
        g_lzxStatus = LzxDestroyDecompression(lzx);    // inlined in the original
    return ok;
}

// ---------------------------------------------------------------------------------------------
// 004116C0: true if `patch` was made for `base`. The patch descriptor holds the SHA-1 of the base
// file's RSA header signature (security info +8, 256 bytes).
bool Xex_IsPatchFor(const Xex *base, const Xex *patch)
{
    ByteBuf headers = base->headerImage;
    int32_t securityInfo = (int32_t)headers.ReadBE32(16);
    uint8_t signature[256];
    headers.Read(securityInfo + 8, signature, sizeof signature);

    if (patch->deltaPatchDescriptor == nullptr)
        return false;
    ByteBuf descriptor = *patch->deltaPatchDescriptor;
    uint8_t expected[20];
    descriptor.Read(12, expected, sizeof expected);    // XexDeltaPatchDescriptor::digestSource

    uint8_t digest[20];
    SHA_CTX sha;
    SHA1_Init(&sha);
    SHA1_Update(&sha, signature, sizeof signature);
    SHA1_Final(digest, &sha);
    return memcmp(digest, expected, 20) == 0;
}

// 00411950: builds *out from base + patch. Fails if *out is base, if patch is not a module patch,
// if base is one, or if patch was not made for base.
bool Xex_ApplyPatch(const Xex *patch, Xex *const *out, const Xex *base)
{
    if (base == *out || !patch->modulePatch || base->modulePatch || !Xex_IsPatchFor(base, patch))
        return false;

    ByteBuf newHeaders;
    ByteBuf baseHeaders = base->headerImage;
    ByteBuf descriptor;
    if (patch->deltaPatchDescriptor != nullptr)
        descriptor = *patch->deltaPatchDescriptor;
    if (!Xex_ApplyPatchHeaders(descriptor, &newHeaders, baseHeaders))
        return false;

    XexCtx ctx;
    ByteBuf formatInfo;                                 // the new headers' format info; not used
    uint32_t imageSize = 0;
    if (!Xex_Parse(&formatInfo, *out, &ctx, newHeaders, &imageSize))
        return false;

    // The image key is the patch's file key decrypted with the new file's key. (The original also
    // reads the descriptor's imageKeySource here, into a slot it then reuses without reading.)
    uint8_t newFileKey[16];
    memcpy(newFileKey, (*out)->fileKey, sizeof newFileKey);
    uint8_t imageKey[16];
    memcpy(imageKey, patch->fileKey, sizeof imageKey);
    AesKeyPair keys;
    AesKeyPair_Set(&keys, newFileKey);
    AES_ecb_encrypt(imageKey, imageKey, &keys.decrypt, AES_DECRYPT);

    ByteBuf baseImage = base->basefile;
    ByteBuf patchData = patch->deltaPatchData;
    ByteBuf image;
    ByteBuf patchFormatInfo = patch->deltaFormatInfo;
    if (!Xex_ApplyDeltaPatch(&image, patchData, (int32_t)imageSize, baseImage, patchFormatInfo,
                             imageKey))
        return false;
    Xex_SetBasefile(*out, image);
    return true;
}
