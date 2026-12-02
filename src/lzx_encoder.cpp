// lzx_encoder.cpp - the LZX encoder behind normal (compressed) XEX output (Xex_PackLzx, xex_write.cpp):
// XexTool's copy of Microsoft's "LCI" compressor. Rewritten by hand from XexTool v6.3; every function
// carries its original address.
//
// How it works, in the order the code runs:
//   1. Lzx_EncodeChunk copies up to 32 KB into the window (with E8 call translation if a file size is
//      set) and Lzx_EncodeData walks it. A binary tree over earlier positions (FindMatches) gives the
//      longest match at each position and the best distance for each shorter length (distForLen).
//   2. Matches of 50 or more bytes are taken at once. Shorter ones go through an optimal parse: a
//      shortest-path search over the next positions, costed with the current Huffman code lengths.
//   3. The chosen literals and matches pile up as "items". Every 4096 items the trees are rebuilt from
//      the counts so far, to keep the costs current. When the item buffers fill, or a block split is
//      found (FindBlockSplit: the symbol histogram changes a lot), a block is output.
//   4. Each block is verbatim (1), aligned (2) or uncompressed (3), whichever ChooseBlockType and the
//      size estimate pick. The output is cut into 32 KB-of-input frames; each frame goes to the output
//      callback (ByteBuf_AppendLenBE16) as [BE16 size][data].
//
// The encoder state is LzxEncoder (lzx_encoder.h). Most helpers take their arguments in registers in the
// original (MSVC 2008 whole-program optimization); here they are plain parameters. PutBits is a real
// function (00422040) that some writers also inline; the inlined copies are written as calls.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <cstring>
#include "lzx.h"
#include "xextool.h"

// --- layout -------------------------------------------------------------------------------------------
static_assert(sizeof(LzxParseNode) == 24, "LzxParseNode size");
static_assert(sizeof(LzxCompressor) == 24, "LzxCompressor size");
static_assert(sizeof(void *) == 4, "the encoder layout is the 32-bit one");
#define LZX_AT(field, off) static_assert(offsetof(LzxEncoder, field) == off, "LzxEncoder." #field)
LZX_AT(window, 0); LZX_AT(windowSize, 4); LZX_AT(treeRoot, 8); LZX_AT(larger, 12); LZX_AT(smaller, 16);
LZX_AT(bitBuffer, 20); LZX_AT(bitsFree, 24); LZX_AT(outputOverflow, 28); LZX_AT(unused20, 32);
LZX_AT(itemCount, 36); LZX_AT(matchCount, 40); LZX_AT(distances, 44); LZX_AT(items, 48);
LZX_AT(isMatch, 52); LZX_AT(outRepeat, 56); LZX_AT(findRepeat, 68); LZX_AT(distForLen, 80);
LZX_AT(bufPos, 1112); LZX_AT(slotOf, 1116); LZX_AT(outStart, 2140); LZX_AT(out, 2144);
LZX_AT(outEnd, 2148); LZX_AT(frameBytes, 2152); LZX_AT(blockStartPos, 2156); LZX_AT(numSlots, 2160);
LZX_AT(e8FileSize, 2164); LZX_AT(initialized, 2168); LZX_AT(splitCount, 2172); LZX_AT(popcount, 2173);
LZX_AT(canRestart, 2429); LZX_AT(freshEstimates, 2432); LZX_AT(firstBlock, 2436);
LZX_AT(partitionSize, 2440); LZX_AT(oldestPos, 2444); LZX_AT(outputPos, 2448); LZX_AT(input, 2452);
LZX_AT(inputSize, 2456); LZX_AT(e8Pos, 2460); LZX_AT(treeFreq, 2464); LZX_AT(sortPtr, 2468);
LZX_AT(treeLengths, 2472); LZX_AT(heap, 2476); LZX_AT(child, 3880); LZX_AT(lenCount, 9476);
LZX_AT(numSymbols, 9512); LZX_AT(heapSize, 9516); LZX_AT(depth, 9518); LZX_AT(nextSplitCheck, 9520);
LZX_AT(estItems, 9524); LZX_AT(estMatches, 9528); LZX_AT(nodes, 9532); LZX_AT(mainLengths, 9536);
LZX_AT(lengthLengths, 10237); LZX_AT(mainFreq, 10488); LZX_AT(mainCodes, 13288); LZX_AT(mainPrev, 14688);
LZX_AT(lengthFreq, 15390); LZX_AT(lengthCodes, 16386); LZX_AT(lengthPrev, 16884);
LZX_AT(alignedFreq, 17134); LZX_AT(alignedCodes, 17166); LZX_AT(alignedLengths, 17182);
LZX_AT(memWindow, 17200); LZX_AT(largerAlloc, 17204); LZX_AT(smallerAlloc, 17208);
LZX_AT(chunkCount, 17212); LZX_AT(callbackArg, 17216); LZX_AT(alloc, 17220); LZX_AT(free, 17224);
LZX_AT(outputCallback, 17228);
#undef LZX_AT
static_assert(sizeof(LzxEncoder) == 0x4350, "LzxEncoder size");

// --- tables (tools/lzx/dump_enc_tables.py prints them from the exe) -----------------------------------
// 004554CC: extra offset bits per position slot (the same values as the decoder's 004552FC).
static const uint8_t kExtraBits[52] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
    14, 14, 15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 0 };
// 00455400: (1 << extraBits) - 1 per slot; the last entry is 0.
static const uint32_t kExtraMask[52] = {
    0x0, 0x0, 0x0, 0x0, 0x1, 0x1, 0x3, 0x3, 0x7, 0x7, 0xF, 0xF, 0x1F, 0x1F, 0x3F, 0x3F, 0x7F, 0x7F,
    0xFF, 0xFF, 0x1FF, 0x1FF, 0x3FF, 0x3FF, 0x7FF, 0x7FF, 0xFFF, 0xFFF, 0x1FFF, 0x1FFF, 0x3FFF, 0x3FFF,
    0x7FFF, 0x7FFF, 0xFFFF, 0xFFFF, 0x1FFFF, 0x1FFFF, 0x1FFFF, 0x1FFFF, 0x1FFFF, 0x1FFFF, 0x1FFFF,
    0x1FFFF, 0x1FFFF, 0x1FFFF, 0x1FFFF, 0x1FFFF, 0x1FFFF, 0x1FFFF, 0x1FFFF, 0x0 };
// 004552D9: pretree symbol for a length change, indexed [16 + previous - current] ((prev - cur) mod 17).
static const uint8_t kDiffSymbol[33] = {
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13,
    14, 15, 16 };
// 00455190: n * n for n = 0..16 (indexed by a bit length).
static const uint32_t kSquares[17] = {
    0, 1, 4, 9, 16, 25, 36, 49, 64, 81, 100, 121, 144, 169, 196, 225, 256 };
// 004551D8: the bit length of each byte value (0 for 0).
static const uint8_t kBitLength[256] = {
    0, 1, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4, 4, 4, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
    6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6,
    7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8 };

// Limits of the item buffers and the parse.
static const uint32_t kMaxItems = 0xFFF8;      // items[] is 0x10000 bytes
static const uint32_t kMaxMatches = 0x7FF8;    // distances[] holds 0x8000
static const uint32_t kFrameSize = 0x8000;     // input bytes per output frame
static const uint32_t kLongMatch = 50;         // matches this long skip the optimal parse
static const uint32_t kMaxParse = 3836;        // longest stretch one optimal parse covers

// --- forward declarations (the order below follows the original's layers, not its addresses) ---------
static void Lzx_PutBits(LzxEncoder *enc, uint32_t value, int n);
static void Lzx_FlushOutput(LzxEncoder *enc);
static void Lzx_ResetEncoder(LzxEncoder *enc);
static void Lzx_FreeEncoder(LzxEncoder *enc);
static void Lzx_OutputPending(LzxEncoder *enc);
static void Lzx_EncodeData(LzxEncoder *enc, uint32_t size);
static bool Lzx_InitEncoder(int32_t partitionSize, ByteBuf **callbackArg, int32_t windowSize,
                            LzxEncoder *enc);
static void Lzx_MakeTree(uint16_t *freq, LzxEncoder *enc, int n, uint8_t *lengths, uint16_t *codes,
                         int makeCodes);
static uint32_t Lzx_CountFreqs(uint32_t firstMatch, LzxEncoder *enc, uint32_t from, uint32_t to);

// The position slot of a distance code (inlined everywhere in the original).
static inline uint32_t SlotOf(const LzxEncoder *enc, uint32_t distance)
{
    if (distance < 0x400)
        return enc->slotOf[distance];
    if (distance < 0x80000)
        return enc->slotOf[distance >> 9] + 18;
    return (distance >> 17) + 34;
}

// Whether item i is a match (the bitmap test, inlined everywhere in the original).
static inline bool IsMatchItem(const LzxEncoder *enc, uint32_t i)
{
    return (enc->isMatch[i >> 3] & (1 << (i & 7))) != 0;
}

// =====================================================================================================
// API
// =====================================================================================================

// 0041E560 (was Xex_Write__41E560). Fills in a fresh context: allocates the encoder and sets it up with
// the window and partition sizes in sizes[0], sizes[1]. Returns 0, or 1 with the context freed.
static int Lzx_InitCompressor(LzxCompressor *ctx, const uint32_t sizes[2], uint32_t *chunkSizeMax,
                              uint32_t *outputMax, LzxCompressor **handle, ByteBuf **callbackArg)
{
    ctx->e8FileSize = 0;
    ctx->encoder = (LzxEncoder *)LocalAlloc(LPTR, sizeof(LzxEncoder));
    if (ctx->encoder == nullptr) {
        LocalFree(ctx);
        return 1;
    }
    if (!Lzx_InitEncoder(sizes[1], callbackArg, sizes[0], ctx->encoder)) {
        LocalFree(ctx->encoder);
        LocalFree(ctx);
        return 1;
    }
    ctx->alloc = Lzx_MemAlloc;
    ctx->free = Lzx_MemFree;
    ctx->chunkSizeMax = *chunkSizeMax;
    ctx->signature = kLzxCompressorSignature;
    *outputMax = *chunkSizeMax + 6144;
    *handle = ctx;
    return 0;
}

// 00414770 (was Xex_Write__414770)
bool Lzx_CreateCompression(uint32_t *chunkSizeMax, uint32_t *outputMax, ByteBuf **outputSlot,
                           LzxCompressor **handle)
{
    const uint32_t sizes[2] = { 0x8000, 0x8000 };   // window size, partition size
    *handle = nullptr;
    LzxCompressor *ctx = (LzxCompressor *)LocalAlloc(LPTR, sizeof(LzxCompressor));
    if (ctx == nullptr) {
        g_lzxStatus = 1;
        return false;
    }
    g_lzxStatus = Lzx_InitCompressor(ctx, sizes, chunkSizeMax, outputMax, handle, outputSlot);
    return g_lzxStatus == 0;
}

// 004147F0 (was Xex_Write__4147F0)
bool Lzx_DestroyCompression(LzxCompressor **handle)
{
    LzxCompressor *ctx = *handle;
    if (ctx->signature != kLzxCompressorSignature) {
        g_lzxStatus = 2;
        return false;
    }
    Lzx_FreeEncoder(ctx->encoder);
    ctx->free(ctx->encoder);
    ctx->signature = 0;
    ctx->free(ctx);
    g_lzxStatus = 0;
    return true;
}

// 00414850 (was Xex_Write__414850). Outputs every item still pending, then the last partial frame.
bool Lzx_FlushCompression(LzxCompressor **handle)
{
    LzxCompressor *ctx = *handle;
    if (ctx->signature != kLzxCompressorSignature) {
        g_lzxStatus = 2;
        return false;
    }
    LzxEncoder *enc = ctx->encoder;
    while (enc->itemCount != 0)
        Lzx_OutputPending(enc);
    Lzx_FlushOutput(enc);
    g_lzxStatus = 0;
    return true;
}

// =====================================================================================================
// Setup and teardown
// =====================================================================================================

// 00423A70 (was Xex_Write__423A70). slotOf[d] for d < 1024: slots 0..3 for 0..3, then each slot covers
// twice as many distances as the slot two before it.
static void Lzx_BuildSlotTable(LzxEncoder *enc)
{
    enc->slotOf[0] = 0;
    enc->slotOf[1] = 1;
    enc->slotOf[2] = 2;
    enc->slotOf[3] = 3;
    uint8_t slot = 4;
    int pos = 4;
    for (int run = 2; pos < 1024; run *= 2) {
        memset(&enc->slotOf[pos], slot++, run);
        pos += run;
        memset(&enc->slotOf[pos], slot++, run);
        pos += run;
    }
}

// 004220C0 (was Xex_Write__4220C0). The output buffer; outEnd leaves 64 bytes of slack.
static bool Lzx_AllocOutput(LzxEncoder *enc)
{
    enc->outStart = (uint8_t *)enc->alloc(38912);
    if (enc->outStart == nullptr)
        return false;
    enc->out = enc->outStart;
    enc->outEnd = enc->outStart + 38848;
    return true;
}

// 004210A0 (was Xex_Write__4210A0). Counts the position slots and allocates everything; on failure
// frees what was allocated.
static bool Lzx_AllocEncoder(LzxEncoder *enc)
{
    uint32_t windowSize = enc->windowSize;
    enc->largerAlloc = nullptr;
    enc->smallerAlloc = nullptr;
    enc->window = nullptr;
    enc->nodes = nullptr;
    enc->items = nullptr;
    enc->distances = nullptr;
    enc->isMatch = nullptr;
    enc->outStart = nullptr;

    // Enough slots that their offsets reach the window size.
    enc->numSlots = 4;
    uint32_t reach = 4;
    do
        reach += 1 << kExtraBits[enc->numSlots++];
    while (reach < windowSize);

    bool ok = false;
    enc->largerAlloc = (uint32_t *)enc->alloc(4 * (windowSize + enc->partitionSize) + 17412);
    if (enc->largerAlloc != nullptr) {
        enc->smallerAlloc = (uint32_t *)enc->alloc(4 * (enc->windowSize + enc->partitionSize) + 17412);
        if (enc->smallerAlloc != nullptr) {
            enc->memWindow = (uint8_t *)enc->alloc(enc->partitionSize + enc->windowSize + 4353);
            if (enc->memWindow != nullptr) {
                enc->window = enc->memWindow;
                enc->items = (uint8_t *)enc->alloc(0x10000);
                if (enc->items != nullptr) {
                    enc->distances = (uint32_t *)enc->alloc(0x20000);
                    if (enc->distances != nullptr) {
                        enc->isMatch = (uint8_t *)enc->alloc(0x2000);
                        ok = enc->isMatch != nullptr;
                    }
                }
            }
        }
    }
    if (ok) {
        Lzx_BuildSlotTable(enc);
        for (int i = 0; i < 256; i++) {
            uint8_t bits = 0;
            for (int v = i; v != 0; v >>= 1)
                if (v & 1)
                    bits++;
            enc->popcount[i] = bits;
        }
        if (Lzx_AllocOutput(enc)) {
            enc->nodes = (LzxParseNode *)enc->alloc(4110 * sizeof(LzxParseNode));
            if (enc->nodes != nullptr) {
                enc->initialized = 1;
                return true;
            }
        }
    }
    Lzx_FreeEncoder(enc);
    return false;
}

// 00420EC0 (was Xex_Write__420EC0). Empties the window, the match tree and the items, and sets the trees'
// cost estimates to flat lengths: 8 for literals, 9 for match symbols, 6 for lengths, 3 for aligned.
static void Lzx_ResetEncoder(LzxEncoder *enc)
{
    uint32_t windowSize = enc->windowSize;
    enc->window = enc->memWindow - windowSize;
    enc->larger = enc->largerAlloc - windowSize;
    enc->smaller = enc->smallerAlloc - windowSize;
    enc->bufPos = windowSize;
    enc->blockStartPos = windowSize;
    enc->treeRoot = 0;
    for (int i = 0; i < 3; i++) {
        enc->findRepeat[i] = 1;
        enc->outRepeat[i] = 1;
    }
    enc->canRestart = 1;
    enc->freshEstimates = 1;
    enc->bitsFree = 32;
    enc->bitBuffer = 0;
    enc->outputOverflow = 0;

    memset(enc->mainPrev, 0, 8 * enc->numSlots + 256);
    memset(enc->lengthPrev, 0, 249);
    memset(enc->mainLengths, 8, 256);
    memset(enc->mainLengths + 256, 9, 8 * enc->numSlots);
    memset(enc->lengthLengths, 6, 249);
    memset(enc->alignedLengths, 3, 8);
    // Slots beyond what a distance under 0x80000 can reach start out very expensive.
    for (uint32_t slot = enc->slotOf[256] + 18; slot < enc->numSlots; slot++)
        enc->mainLengths[256 + 8 * slot] = 100;

    enc->outputPos = enc->bufPos;
    enc->oldestPos = enc->bufPos;
    enc->frameBytes = 0;
    enc->firstBlock = 1;
    memset(enc->isMatch, 0, 0x2000);
    enc->itemCount = 0;
    enc->matchCount = 0;
    enc->splitCount = 0;
    // (outRepeat is set to 1 a second time here in the original.)
    enc->e8Pos = 0;
    enc->chunkCount = 0;
    memset(enc->mainFreq, 0, sizeof(enc->mainFreq));
    memset(enc->lengthFreq, 0, sizeof(enc->lengthFreq));
    memset(enc->alignedFreq, 0, sizeof(enc->alignedFreq));
    memset(enc->memWindow, 0, enc->partitionSize + enc->windowSize + 4353);
}

// 00420190 (was Xex_Write__420190). The partition size is rounded down to a multiple of 0x8000 (at least
// 0x8000); a window under 0x8000 is refused.
static bool Lzx_InitEncoder(int32_t partitionSize, ByteBuf **callbackArg, int32_t windowSize,
                            LzxEncoder *enc)
{
    enc->callbackArg = callbackArg;
    enc->windowSize = windowSize;
    if ((partitionSize & 0x7FFF) != 0)
        partitionSize &= 0xFFFF8000;
    if (partitionSize < 0x8000)
        partitionSize = 0x8000;
    if (windowSize < 0x8000)
        return false;
    enc->partitionSize = partitionSize;
    enc->outputCallback = ByteBuf_AppendLenBE16;
    enc->alloc = Lzx_MemAlloc;
    enc->free = Lzx_MemFree;
    if (!Lzx_AllocEncoder(enc))
        return false;
    Lzx_ResetEncoder(enc);
    return true;
}

// 00421240 (was Xex_Write__421240). Frees every buffer (not the encoder itself).
static void Lzx_FreeEncoder(LzxEncoder *enc)
{
    if (enc->largerAlloc != nullptr) {
        enc->free(enc->largerAlloc);
        enc->largerAlloc = nullptr;
    }
    if (enc->smallerAlloc != nullptr) {
        enc->free(enc->smallerAlloc);
        enc->smallerAlloc = nullptr;
    }
    if (enc->memWindow != nullptr) {
        enc->free(enc->memWindow);
        enc->memWindow = nullptr;
        enc->window = nullptr;
    }
    if (enc->items != nullptr) {
        enc->free(enc->items);
        enc->items = nullptr;
    }
    if (enc->distances != nullptr) {
        enc->free(enc->distances);
        enc->distances = nullptr;
    }
    if (enc->isMatch != nullptr) {
        enc->free(enc->isMatch);
        enc->isMatch = nullptr;
    }
    if (enc->nodes != nullptr) {
        enc->free(enc->nodes);
        enc->nodes = nullptr;
    }
    if (enc->outStart != nullptr) {
        enc->free(enc->outStart);
        enc->outStart = nullptr;
    }
    enc->initialized = 0;
}

// =====================================================================================================
// Bit output
// =====================================================================================================

// 00422040 (was Xex_Write__422040). Adds the low n bits of value below the bits already queued; every
// full 16 bits go out little-endian. Past outEnd the output wraps to its start and outputOverflow is set.
static void Lzx_PutBits(LzxEncoder *enc, uint32_t value, int n)
{
    enc->bitsFree = (int8_t)(enc->bitsFree - n);
    enc->bitBuffer |= value << (uint8_t)enc->bitsFree;
    while (enc->bitsFree <= 16) {
        if (enc->out >= enc->outEnd) {
            enc->outputOverflow = 1;
            enc->out = enc->outStart;
        }
        *enc->out++ = (uint8_t)(enc->bitBuffer >> 16);
        *enc->out++ = (uint8_t)(enc->bitBuffer >> 24);
        enc->bitBuffer <<= 16;
        enc->bitsFree += 16;
    }
}

// 00422E90 (was Xex_Write__422E90). Ends the current frame: pads to 16 bits and hands the bytes to the
// output callback (only if the frame holds any input).
static void Lzx_FlushOutput(LzxEncoder *enc)
{
    if (enc->frameBytes != 0) {
        if (enc->bitsFree < 32)
            Lzx_PutBits(enc, 0, enc->bitsFree - 16);
        int32_t size = (int32_t)(enc->out - enc->outStart);
        if (size > 0)
            enc->outputCallback(enc->callbackArg, enc->outStart, size, enc->frameBytes);
    }
    enc->frameBytes = 0;
    enc->out = enc->outStart;
    enc->bitsFree = 32;
    enc->bitBuffer = 0;
}

// 00422300 (was Xex_Write__422300). The body of an uncompressed block: pad to 16 bits, R0..R2 as LE32
// (no overflow check), then the window bytes from pos, cutting frames every 0x8000 input bytes, and a
// zero pad byte if size is odd.
static void Lzx_OutputUncompressed(LzxEncoder *enc, uint32_t pos, uint32_t size)
{
    Lzx_PutBits(enc, 0, enc->bitsFree - 16);
    for (int i = 0; i < 3; i++) {
        uint32_t r = enc->outRepeat[i];
        *enc->out++ = (uint8_t)r;
        *enc->out++ = (uint8_t)(r >> 8);
        *enc->out++ = (uint8_t)(r >> 16);
        *enc->out++ = (uint8_t)(r >> 24);
    }
    bool odd = (size & 1) != 0;
    for (; size != 0; size--, pos++) {
        *enc->out++ = enc->window[pos];
        if (++enc->frameBytes == kFrameSize) {
            Lzx_FlushOutput(enc);   // inlined in the original
            enc->splitCount = 0;
        }
    }
    if (odd)
        *enc->out++ = 0;
    enc->bitBuffer = 0;
    enc->bitsFree = 32;
}

// =====================================================================================================
// Huffman tree builder (the ar002 one: a heap of symbols, then lengths capped at 16)
// =====================================================================================================

// 00424D00 (was Xex_Write__424D00). Sifts heap[i] down; the heap is ordered by treeFreq.
static void Lzx_DownHeap(LzxEncoder *enc, int16_t i)
{
    uint16_t sym = enc->heap[i];
    int16_t child = (int16_t)(2 * i);
    while (child <= enc->heapSize) {
        if (child < enc->heapSize &&
            enc->treeFreq[enc->heap[child]] > enc->treeFreq[enc->heap[child + 1]])
            child++;
        if (enc->treeFreq[sym] <= enc->treeFreq[enc->heap[child]])
            break;
        enc->heap[i] = enc->heap[child];
        i = child;
        child = (int16_t)(2 * child);
    }
    enc->heap[i] = sym;
}

// 00424B40 (was Xex_Write__424B40). Counts the leaves under `node` by depth; deeper than 16 counts as 16.
static void Lzx_CountLengths(LzxEncoder *enc, int16_t node)
{
    if (node >= enc->numSymbols) {
        enc->depth++;
        Lzx_CountLengths(enc, (int16_t)enc->child[node][0]);
        Lzx_CountLengths(enc, (int16_t)enc->child[node][1]);
        enc->depth--;
    } else {
        enc->lenCount[enc->depth >= 16 ? 16 : enc->depth]++;
    }
}

// 00424BA0 (was Xex_Write__424BA0). Gives every leaf under `root` a code length of at most 16. Leaves
// pushed up to 16 make the Kraft sum too big; its excess (a 16-bit sum, where a full tree gives 0)
// is removed one code at a time by moving a leaf down from the deepest used length below 16. The
// lengths are then handed out longest first, in the order BuildTree wrote the leaves (sortPtr).
static void Lzx_MakeLengths(LzxEncoder *enc, int16_t root)
{
    memset(enc->lenCount, 0, sizeof(enc->lenCount));
    Lzx_CountLengths(enc, root);            // its first level is inlined in the original

    uint16_t kraft = 0;
    for (int len = 16; len >= 1; len--)
        kraft += (uint16_t)(enc->lenCount[len] << (16 - len));
    for (; kraft != 0; kraft--) {
        enc->lenCount[16]--;
        for (int len = 15; len >= 1; len--) {
            if (enc->lenCount[len] != 0) {
                enc->lenCount[len]--;
                enc->lenCount[len + 1] += 2;
                break;
            }
        }
    }
    for (int len = 16; len >= 1; len--) {
        for (int16_t k = (int16_t)(enc->lenCount[len] - 1); k >= 0; k--)
            enc->treeLengths[*enc->sortPtr++] = (uint8_t)len;
    }
}

// 00424DD0 (was Xex_Write__424DD0). Canonical codes from the lengths: start[len] is the first code of
// each length and codes of one length go up in symbol order. Zero-length symbols take start[0]++.
static void Lzx_MakeCodes(LzxEncoder *enc, uint16_t *codes, const uint8_t *lengths, int n)
{
    uint16_t start[18];
    start[0] = 0;
    start[1] = 0;
    for (int len = 1; len <= 16; len++)
        start[len + 1] = (uint16_t)((start[len] + enc->lenCount[len]) * 2);
    for (int i = 0; i < n; i++)
        codes[i] = start[(int8_t)lengths[i]]++;
}

// 00424F80 (was Xex_Write__424F80). Builds the tree from the heap: takes the two rarest nodes, writes
// each one that is a leaf to *sortPtr++ (sortPtr starts at `codes`, used as scratch here) and puts
// back a new node `next` with their summed frequency (16 bits, in freq[next]). Then sets the lengths.
static void Lzx_BuildTree(LzxEncoder *enc, int16_t next, uint16_t *freq, uint16_t *codes)
{
    for (int16_t i = (int16_t)(enc->heapSize >> 1); i >= 1; i--)
        Lzx_DownHeap(enc, i);
    enc->sortPtr = codes;
    int16_t node;
    do {
        uint16_t left = enc->heap[1];
        if (left < enc->numSymbols)
            *enc->sortPtr++ = left;
        enc->heap[1] = enc->heap[enc->heapSize--];
        Lzx_DownHeap(enc, 1);
        uint16_t right = enc->heap[1];
        if (right < enc->numSymbols)
            *enc->sortPtr++ = right;
        node = next++;
        freq[node] = (uint16_t)(freq[left] + freq[right]);
        enc->heap[1] = (uint16_t)node;
        Lzx_DownHeap(enc, 1);
        enc->child[node][0] = left;
        enc->child[node][1] = right;
    } while (enc->heapSize > 1);
    enc->sortPtr = codes;
    Lzx_MakeLengths(enc, node);
}

// 00424E80 (was Xex_Write__424E80). Huffman lengths (and codes, if makeCodes) for n symbols from freq,
// which needs room for 2n - 1 entries. With one used symbol it gives symbol 0 or 1 a count of 1 and
// starts again, so a tree always has two leaves; with none it only sets codes[0] = 0.
static void Lzx_MakeTree(uint16_t *freq, LzxEncoder *enc, int n, uint8_t *lengths, uint16_t *codes,
                         int makeCodes)
{
    for (;;) {
        enc->treeLengths = lengths;
        enc->numSymbols = n;
        enc->treeFreq = freq;
        enc->depth = 0;
        enc->heapSize = 0;
        enc->heap[1] = 0;
        for (int i = 0; i < n; i++) {
            lengths[i] = 0;
            if (freq[i] != 0)
                enc->heap[++enc->heapSize] = (uint16_t)i;
        }
        if (enc->heapSize >= 2)
            break;
        if (enc->heapSize == 0) {
            codes[enc->heap[1]] = 0;        // heap[1] is 0 here
            return;
        }
        if (enc->heap[1] != 0)
            freq[0] = 1;
        else
            freq[1] = 1;
    }
    Lzx_BuildTree(enc, (int16_t)n, freq, codes);
    if (makeCodes)
        Lzx_MakeCodes(enc, codes, lengths, n);
}

// =====================================================================================================
// Tree output and cost estimates
// =====================================================================================================

// 00422F10 (was Xex_Write__422F10). Writes n code lengths: a pretree (20 symbols, 4-bit lengths), then
// each length as a pretree-coded change from prev, and copies the lengths to prev. Runs: 17 = 4..19
// zeros (4 bits), 18 = 20..51 zeros (5 bits), 19 = 4..5 of the same non-zero length (1 bit, then the
// change of the first). lengths[n] is 123 while it runs so the run scan stops at n. `run` counts the
// lengths after i that equal lengths[i], so a run is one shorter than it could be (as in the original).
static void Lzx_WriteTree(int n, LzxEncoder *enc, uint8_t *lengths, uint8_t *prev)
{
    uint16_t freq[48] = {};                 // 20 symbols + the builder's internal nodes
    uint8_t ptLengths[24];
    uint16_t ptCodes[24];

    uint8_t saved = lengths[n];
    lengths[n] = 123;
    for (int i = 0; i < n; i++) {
        int run = 0;
        while (lengths[i + 1 + run] == lengths[i])
            run++;
        if (run < 4) {
            freq[kDiffSymbol[16 + prev[i] - lengths[i]]]++;
        } else if (lengths[i] != 0) {
            if (run > 5)
                run = 5;
            freq[kDiffSymbol[16 + prev[i] - lengths[i]]]++;
            freq[19]++;
            i += run - 1;
        } else {
            if (run > 51)
                run = 51;
            freq[run <= 19 ? 17 : 18]++;
            i += run - 1;
        }
    }
    Lzx_MakeTree(freq, enc, 20, ptLengths, ptCodes, 1);
    for (int i = 0; i < 20; i++)
        Lzx_PutBits(enc, ptLengths[i], 4);

    for (int i = 0; i < n; i++) {
        int run = 0;
        while (lengths[i + 1 + run] == lengths[i])
            run++;
        int sym;
        if (run < 4) {
            sym = kDiffSymbol[16 + prev[i] - lengths[i]];
        } else if (lengths[i] != 0) {
            if (run > 5)
                run = 5;
            sym = 19;
        } else {
            if (run > 51)
                run = 51;
            sym = run <= 19 ? 17 : 18;
        }
        Lzx_PutBits(enc, ptCodes[sym], ptLengths[sym]);
        if (sym == 17) {
            Lzx_PutBits(enc, run - 4, 4);
            i += run - 1;
        } else if (sym == 18) {
            Lzx_PutBits(enc, run - 20, 5);
            i += run - 1;
        } else if (sym == 19) {
            Lzx_PutBits(enc, run - 4, 1);
            int change = kDiffSymbol[16 + prev[i] - lengths[i]];
            Lzx_PutBits(enc, ptCodes[change], ptLengths[change]);
            i += run - 1;
        }
    }
    lengths[n] = saved;
    memcpy(prev, lengths, n);
}

// 00423280 (was Xex_Write__423280). The main tree in its two halves (literals, then match headers) and
// the length tree, each against the lengths sent in the previous block.
static void Lzx_WriteMainAndLengthTrees(LzxEncoder *enc)
{
    Lzx_WriteTree(256, enc, enc->mainLengths, enc->mainPrev);
    Lzx_WriteTree(8 * enc->numSlots, enc, enc->mainLengths + 256, enc->mainPrev + 256);
    Lzx_WriteTree(249, enc, enc->lengthLengths, enc->lengthPrev);
}

// 004232E0 (was Xex_Write__4232E0). The aligned-offset tree: 8 lengths of 3 bits.
static void Lzx_WriteAlignedTree(LzxEncoder *enc)
{
    Lzx_MakeTree(enc->alignedFreq, enc, 8, enc->alignedLengths, enc->alignedCodes, 1);
    for (int i = 0; i < 8; i++)
        Lzx_PutBits(enc, enc->alignedLengths[i], 3);
}

// 00423170 (was Xex_Write__423170). Rebuilds the main and length trees from their frequencies (with codes
// if makeCodes) and the aligned tree (always with codes).
void Lzx_UpdateTrees(LzxEncoder *enc, int makeCodes)
{
    Lzx_MakeTree(enc->mainFreq, enc, 8 * enc->numSlots + 256, enc->mainLengths, enc->mainCodes,
                 makeCodes);
    Lzx_MakeTree(enc->lengthFreq, enc, 249, enc->lengthLengths, enc->lengthCodes, makeCodes);
    Lzx_MakeTree(enc->alignedFreq, enc, 8, enc->alignedLengths, enc->alignedCodes, 1);
}

// 004231E0 (was Xex_Write__4231E0). Turns the lengths into cost estimates for the parse: unused literals
// cost 11 bits, unused match headers 12, unused lengths 8, and the length-2 header of every slot from
// the one of distance code 0x20000 (slotOf[256] + 18) up costs 100, so those matches are avoided.
void Lzx_FixCostEstimates(LzxEncoder *enc)
{
    uint32_t i = 0;
    for (; i < 256; i++)
        if (enc->mainLengths[i] == 0)
            enc->mainLengths[i] = 11;
    for (; i < 8 * enc->numSlots + 256; i++)
        if (enc->mainLengths[i] == 0)
            enc->mainLengths[i] = 12;
    for (int k = 0; k < 249; k++)
        if (enc->lengthLengths[k] == 0)
            enc->lengthLengths[k] = 8;
    for (uint32_t slot = enc->slotOf[256] + 18u; slot < enc->numSlots; slot++)
        enc->mainLengths[256 + 8 * slot] = 100;
}

// =====================================================================================================
// Block output
// =====================================================================================================

// 00422290 (was Xex_Write__422290). Brings outRepeat up to date after the block's matchCount matches by
// replaying their distance codes, starting at the last place where three new distances in a row fix
// R0..R2 (or at match 0 if there is none).
static void Lzx_UpdateRepeats(LzxEncoder *enc, int matchCount)
{
    int start = 0;
    uint32_t fresh = 0;
    for (int j = matchCount - 1; j >= 0; j--) {
        if (enc->distances[j] <= 2) {
            fresh = 0;
        } else if (++fresh >= 3) {
            start = j;
            break;
        }
    }
    for (int j = start; j < matchCount; j++) {
        uint32_t d = enc->distances[j];
        if (d == 0)
            continue;
        if (d > 2) {
            enc->outRepeat[2] = enc->outRepeat[1];
            enc->outRepeat[1] = enc->outRepeat[0];
            enc->outRepeat[0] = d - 2;
        } else {
            uint32_t r = enc->outRepeat[d];
            enc->outRepeat[d] = enc->outRepeat[0];
            enc->outRepeat[0] = r;
        }
    }
}

// 00423330 (was Xex_Write__423330). Counts the low 3 bits of every distance code from 16 up (the ones an
// aligned block would code with the aligned tree).
static void Lzx_CountAlignedFreqs(uint32_t matchCount, LzxEncoder *enc)
{
    const uint32_t *d = enc->distances;
    for (uint32_t i = matchCount; i != 0; i--, d++) {
        if (*d >= 16)
            enc->alignedFreq[*d & 7]++;
    }
}

// 00423370 (was Xex_Write__423370). 2 (aligned) if one low-bits value is more than a fifth of all of them
// and there are at least 100 matches, else 1 (verbatim).
static int Lzx_ChooseBlockType(LzxEncoder *enc, uint32_t matchCount)
{
    memset(enc->alignedFreq, 0, 8 * sizeof(uint16_t));
    Lzx_CountAlignedFreqs(matchCount, enc);
    uint32_t total = 0, most = 0;
    for (int i = 0; i < 8; i++) {
        if (enc->alignedFreq[i] > most)
            most = enc->alignedFreq[i];
        total += enc->alignedFreq[i];
    }
    if (most <= total / 5)
        return 1;
    if (matchCount < 100)
        return 1;
    return 2;
}

// 004233E0 (was Xex_Write__4233E0). Adds items from..to (the first match among them is firstMatch) to
// the main and length frequencies; returns the input bytes they cover.
static uint32_t Lzx_CountFreqs(uint32_t firstMatch, LzxEncoder *enc, uint32_t from, uint32_t to)
{
    uint32_t bytes = 0;
    uint32_t m = firstMatch;
    for (uint32_t i = from; i < to; i++) {
        if (IsMatchItem(enc, i)) {
            uint32_t lenCode = enc->items[i];
            uint32_t slot = SlotOf(enc, enc->distances[m]);
            if (lenCode < 7) {
                enc->mainFreq[256 + 8 * slot + lenCode]++;
            } else {
                enc->mainFreq[256 + 8 * slot + 7]++;
                enc->lengthFreq[lenCode - 7]++;
            }
            bytes += lenCode + 2;
            m++;
        } else {
            enc->mainFreq[enc->items[i]]++;
            bytes++;
        }
    }
    return bytes;
}

// 00422450 (was Xex_Write__422450). Size in bytes of a verbatim block with the current lengths and
// frequencies: 1200 bits for the trees, then the literals, match headers with their extra bits, lengths.
static uint32_t Lzx_EstimateVerbatimBytes(LzxEncoder *enc)
{
    uint32_t bits = 1200;
    for (int i = 0; i < 256; i++)
        bits += enc->mainLengths[i] * enc->mainFreq[i];
    for (uint32_t slot = 0; slot < enc->numSlots; slot++) {
        for (uint32_t h = 0; h < 8; h++) {
            uint32_t sym = 256 + 8 * slot + h;
            bits += enc->mainFreq[sym] * (kExtraBits[slot] + enc->mainLengths[sym]);
        }
    }
    for (int i = 0; i < 249; i++)
        bits += enc->lengthLengths[i] * enc->lengthFreq[i];
    return (bits + 7) >> 3;
}

// A match's main-tree symbol and, for length codes 7 and up, its length-tree symbol. Each item writer
// has its own inlined copy in the original.
static inline void PutMatchHeader(LzxEncoder *enc, uint32_t slot, uint32_t lenCode)
{
    if (lenCode >= 7) {
        uint32_t sym = 256 + 8 * slot + 7;
        Lzx_PutBits(enc, enc->mainCodes[sym], enc->mainLengths[sym]);
        Lzx_PutBits(enc, enc->lengthCodes[lenCode - 7], enc->lengthLengths[lenCode - 7]);
    } else {
        uint32_t sym = 256 + 8 * slot + lenCode;
        Lzx_PutBits(enc, enc->mainCodes[sym], enc->mainLengths[sym]);
    }
}

// 00422640 (was Xex_Write__422640). The items of a verbatim block; every 0x8000 input bytes the frame is
// flushed. Lzx_PutBits is inlined everywhere in the original.
static void Lzx_WriteVerbatimItems(LzxEncoder *enc, uint32_t itemCount)
{
    uint32_t m = 0;
    for (uint32_t i = 0; i < itemCount; i++) {
        if (IsMatchItem(enc, i)) {
            uint32_t lenCode = enc->items[i];
            uint32_t distance = enc->distances[m++];
            uint32_t slot = SlotOf(enc, distance);
            PutMatchHeader(enc, slot, lenCode);
            if (kExtraBits[slot] != 0)
                Lzx_PutBits(enc, distance & kExtraMask[slot], kExtraBits[slot]);
            enc->frameBytes += lenCode + 2;
        } else {
            uint8_t literal = enc->items[i];
            Lzx_PutBits(enc, enc->mainCodes[literal], enc->mainLengths[literal]);
            enc->frameBytes++;
        }
        if (enc->frameBytes == kFrameSize) {
            Lzx_FlushOutput(enc);
            enc->splitCount = 0;
        }
    }
}

// 004229D0 (was Xex_Write__4229D0). The items of an aligned block: as verbatim, except that slots with 3
// or more extra bits send the bits above the low 3 directly and the low 3 with the aligned tree.
static void Lzx_WriteAlignedItems(LzxEncoder *enc, uint32_t itemCount)
{
    uint32_t m = 0;
    for (uint32_t i = 0; i < itemCount; i++) {
        if (IsMatchItem(enc, i)) {
            uint32_t lenCode = enc->items[i];
            uint32_t distance = enc->distances[m++];
            uint32_t slot = SlotOf(enc, distance);
            PutMatchHeader(enc, slot, lenCode);
            uint32_t extra = kExtraBits[slot];
            if (extra < 3) {
                if (extra != 0)
                    Lzx_PutBits(enc, distance & kExtraMask[slot], extra);
            } else {
                if (extra > 3)
                    Lzx_PutBits(enc, (distance >> 3) & ((1u << (extra - 3)) - 1), extra - 3);
                uint32_t low = distance & 7;
                Lzx_PutBits(enc, enc->alignedCodes[low], enc->alignedLengths[low]);
            }
            enc->frameBytes += lenCode + 2;
        } else {
            uint8_t literal = enc->items[i];
            Lzx_PutBits(enc, enc->mainCodes[literal], enc->mainLengths[literal]);
            enc->frameBytes++;
        }
        if (enc->frameBytes == kFrameSize) {
            Lzx_FlushOutput(enc);
            enc->splitCount = 0;
        }
    }
}

// The main-tree symbol of item i; m is the match index and moves on past a match (inlined in the original).
static inline uint32_t MainSymbolOf(const LzxEncoder *enc, uint32_t i, uint32_t &m)
{
    if (!IsMatchItem(enc, i))
        return enc->items[i];
    uint32_t lenCode = enc->items[i];
    uint32_t slot = SlotOf(enc, enc->distances[m++]);
    return 256 + 8 * slot + (lenCode >= 7 ? 7 : lenCode);
}

// 00423500 (was Xex_Write__423500). How different the 1024 items at a and the 1024 at b are: each main
// symbol count is turned into its bit length (about log2) and squared, and the differences summed.
// 0 when the main tree would have 800 or more symbols.
static uint32_t Lzx_HistogramDiff(LzxEncoder *enc, uint32_t a, uint32_t b, uint32_t matchA,
                                  uint32_t matchB)
{
    uint16_t histA[800];
    uint16_t histB[800];
    uint32_t n = 8 * (enc->numSlots + 32);
    if (n >= 800)
        return 0;
    memset(histA, 0, 2 * n);
    memset(histB, 0, 2 * n);
    for (int k = 0; k < 1024; k++) {
        histA[MainSymbolOf(enc, a++, matchA)]++;
        histB[MainSymbolOf(enc, b++, matchB)]++;
    }
    uint32_t diff = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t bitsA = histA[i] >= 0x100 ? kBitLength[histA[i] >> 8] + 8 : kBitLength[histA[i]];
        uint32_t bitsB = histB[i] >= 0x100 ? kBitLength[histB[i] >> 8] + 8 : kBitLength[histB[i]];
        int32_t d = (int32_t)(kSquares[bitsA] - kSquares[bitsB]);
        diff += d < 0 ? -d : d;
    }
    return diff;
}

// 00423830 (was Xex_Write__423830). Looks for a place to end the block early where the statistics change:
// only with at least 0x1800 items and fewer than 4 splits in this frame. Every 1024 items from 3072 it
// compares the items before and after (three window sizes, each must differ by more than 1400); if all
// do, it tries split points every 64 items around there and takes the most different one if that is
// 1700 or more and at item 0x1000 or later. Sets *splitItems (and *splitMatches, the matches before it)
// to the split, or to the whole buffer; returns 1 if it split. splitItems is passed in ecx.
static int Lzx_FindBlockSplit(LzxEncoder *enc, uint32_t itemCount, uint32_t matchCount,
                              uint32_t *splitMatches, uint32_t *splitItems)
{
    uint16_t matchesBefore[1032];       // matches before item 64 * k
    *splitItems = itemCount;
    if (splitMatches != nullptr)
        *splitMatches = matchCount;
    if (itemCount < 0x1800)
        return 0;
    uint8_t splits = enc->splitCount;
    if (splits >= 4)
        return 0;

    uint16_t count = 0;
    for (uint32_t j = 0; j < (itemCount >> 3); j++) {
        if ((j & 7) == 0)
            matchesBefore[j >> 3] = count;
        count += enc->popcount[enc->isMatch[j]];
    }
    uint32_t limit = itemCount - 4096;
    if (limit <= 0x800)
        return 0;

    for (uint32_t pos = 3072; ; pos += 1024) {
        if (Lzx_HistogramDiff(enc, pos - 1024, pos, matchesBefore[(pos - 1024) >> 6],
                              matchesBefore[pos >> 6]) > 1400 &&
            Lzx_HistogramDiff(enc, pos - 2048, pos + 1024, matchesBefore[(pos - 2048) >> 6],
                              matchesBefore[(pos + 1024) >> 6]) > 1400 &&
            Lzx_HistogramDiff(enc, pos - 3072, pos + 2048, matchesBefore[(pos - 3072) >> 6],
                              matchesBefore[(pos + 2048) >> 6]) > 1400) {
            uint32_t best = 0;
            uint32_t bestPos = 0;
            for (uint32_t b = pos - 512; b < pos + 1536; b += 64) {
                uint32_t d = Lzx_HistogramDiff(enc, b - 1024, b, matchesBefore[(b - 1024) >> 6],
                                               matchesBefore[b >> 6]);
                if (d > best) {
                    best = d;
                    bestPos = b;
                }
            }
            if (best >= 1700 && bestPos >= 0x1000) {
                enc->splitCount = (uint8_t)(splits + 1);
                *splitItems = bestPos;
                if (splitMatches != nullptr)
                    *splitMatches = matchesBefore[bestPos >> 6];
                return 1;
            }
        }
        if (pos >= limit)
            return 0;
    }
}

// 00421320 (was Xex_Write__421320). Writes the first itemCount items (matchCount matches) as one block:
// the 3-bit type and 24-bit size, then the trees and items. Type 3 (uncompressed) when a verbatim block
// would not be smaller and the block's input is still in the window.
static void Lzx_OutputBlock(LzxEncoder *enc, uint32_t itemCount, uint32_t matchCount)
{
    memset(enc->mainFreq, 0, 2 * (256 + 8 * enc->numSlots));
    memset(enc->lengthFreq, 0, 249 * sizeof(uint16_t));
    uint32_t size = Lzx_CountFreqs(0, enc, 0, itemCount);
    int type = Lzx_ChooseBlockType(enc, matchCount);
    Lzx_UpdateTrees(enc, 1);
    if (Lzx_EstimateVerbatimBytes(enc) >= size && enc->outputPos >= enc->oldestPos)
        type = 3;

    Lzx_PutBits(enc, (uint8_t)type, 3);
    Lzx_PutBits(enc, (size >> 16) & 0xFF, 8);
    Lzx_PutBits(enc, (size >> 8) & 0xFF, 8);
    Lzx_PutBits(enc, size & 0xFF, 8);
    if (type == 1) {
        Lzx_WriteMainAndLengthTrees(enc);
        Lzx_WriteVerbatimItems(enc, itemCount);
        Lzx_UpdateRepeats(enc, matchCount);
    } else if (type == 2) {
        Lzx_WriteAlignedTree(enc);
        Lzx_WriteMainAndLengthTrees(enc);
        Lzx_WriteAlignedItems(enc, itemCount);
        Lzx_UpdateRepeats(enc, matchCount);
    } else if (type == 3) {
        Lzx_UpdateRepeats(enc, matchCount);           // the block header carries R0..R2 after it
        Lzx_OutputUncompressed(enc, enc->outputPos, size);
    }
    enc->outputPos += size;
}

// 00421480 (was Xex_Write__421480). Outputs the waiting items as a block (only up to the split point if
// FindBlockSplit finds one), moves the rest to the front of the buffers and makes cost estimates from
// the new lengths. The moves are memcpy in the original; they copy downwards, so memmove gives the same.
static void Lzx_OutputPending(LzxEncoder *enc)
{
    uint32_t splitMatches;
    uint32_t splitItems;
    enc->canRestart = 0;
    Lzx_FindBlockSplit(enc, enc->itemCount, enc->matchCount, &splitMatches, &splitItems);
    Lzx_OutputBlock(enc, splitItems, splitMatches);
    if (splitItems == enc->itemCount) {
        memset(enc->isMatch, 0, 0x2000);
        enc->itemCount = 0;
        enc->matchCount = 0;
    } else {
        uint32_t left = enc->itemCount - splitItems;            // splitItems is a multiple of 64
        memmove(enc->isMatch, enc->isMatch + (splitItems >> 3),
                (enc->itemCount >> 3) - (splitItems >> 3) + 1);
        memset(enc->isMatch + (left >> 3) + 1, 0, 0x1FFF - (left >> 3));
        memmove(enc->items, enc->items + splitItems, left);
        memmove(enc->distances, enc->distances + splitMatches,
                4 * (enc->matchCount - splitMatches));
        enc->itemCount -= splitItems;
        enc->matchCount -= splitMatches;
    }
    Lzx_FixCostEstimates(enc);
}

// =====================================================================================================
// Match finder: a binary tree of window positions, sorted by the bytes that follow them
// =====================================================================================================
// larger[p] and smaller[p] are p's children (0 = none). Every new position becomes the root; the walk
// down from the old root splits the tree into the nodes that sort before it and after it.

// 00421BB0 (was Xex_Write__421BB0). Puts pos in the match tree as the new root and returns the longest
// match (0 if under 2); distForLen[len] gets the best distance code for each length 2..longest. A repeat
// distance takes over the lengths it matches (R0 always; R1 and R2 only if R0 covers 50 or fewer).
// The result is cut to 0x7FFF - (pos & 0x7FFF). enc is passed in eax; positions compare unsigned here.
static int Lzx_FindMatches(LzxEncoder *enc, uint32_t pos)
{
    const uint8_t *w = enc->window;
    uint32_t limit = pos - enc->windowSize + 4;        // candidates must be above this
    uint32_t cand = enc->treeRoot;
    enc->treeRoot = pos;
    if (cand <= limit) {
        enc->smaller[pos] = 0;
        enc->larger[pos] = 0;
        return 0;
    }

    uint32_t *largerSlot = &enc->larger[pos];          // where the next node that sorts after pos goes
    uint32_t *smallerSlot = &enc->smaller[pos];
    int best = 0;
    int lenLarger = 0;                                  // bytes every node on each side shares with pos
    int lenSmaller = 0;
    int start = 0;                                      // min of the two: comparing starts there
    for (;;) {
        int len = start;
        int diff = w[cand + len] - w[pos + len];
        while (diff == 0 && ++len < 257)
            diff = w[cand + len] - w[pos + len];       // diff stays 0 only for a full 257-byte match

        int &sideLen = diff < 0 ? lenSmaller : lenLarger;
        if (len > sideLen) {
            if (len > best) {
                for (int k = best + 1; k <= len; k++)
                    enc->distForLen[k] = pos - cand + 2;
                best = len;
                if (len >= kLongMatch) {
                    // Long enough: pos replaces cand in the tree and takes its subtrees.
                    *largerSlot = enc->larger[cand];
                    *smallerSlot = enc->smaller[cand];
                    break;
                }
            }
            sideLen = len;
            start = lenLarger < lenSmaller ? lenLarger : lenSmaller;
        }

        if (diff < 0) {                                 // cand sorts before pos
            *smallerSlot = cand;
            smallerSlot = &enc->larger[cand];
            cand = *smallerSlot;
        } else {
            *largerSlot = cand;
            largerSlot = &enc->smaller[cand];
            cand = *largerSlot;
        }
        if (cand <= limit) {
            *largerSlot = 0;
            *smallerSlot = 0;
            break;
        }
    }

    if (best < 2)
        return 0;
    int covered = 0;
    while (covered < best && w[pos + covered] == w[pos - enc->findRepeat[0] + covered])
        covered++;
    for (int k = covered; k >= 2; k--)
        enc->distForLen[k] = 0;
    if (covered <= kLongMatch) {
        for (uint32_t r = 1; r <= 2; r++) {             // two copies in the original
            int n = 0;
            while (n < best && w[pos + n] == w[pos - enc->findRepeat[r] + n])
                n++;
            while (covered < n)
                enc->distForLen[++covered] = r;
        }
    }

    int room = 0x7FFF - (int)(pos & 0x7FFF);
    if (best > room) {
        best = room;
        if (room < 2)
            return 0;
    }
    return best;
}

// 00421E60 (was Xex_Write__421E60). Puts pos in the match tree as the new root without collecting
// matches (used for the positions inside a match); compares at most kLongMatch bytes. Candidates must
// be above limit. enc is passed in edi; positions compare signed here, unlike FindMatches.
static void Lzx_InsertPosition(LzxEncoder *enc, uint32_t pos, uint32_t limit)
{
    const uint8_t *w = enc->window;
    uint32_t cand = enc->treeRoot;
    enc->treeRoot = pos;
    if ((int32_t)cand <= (int32_t)limit) {
        enc->smaller[pos] = 0;
        enc->larger[pos] = 0;
        return;
    }

    uint32_t *largerSlot = &enc->larger[pos];
    uint32_t *smallerSlot = &enc->smaller[pos];
    int lenLarger = 0;
    int lenSmaller = 0;
    int start = 0;
    for (;;) {
        int len = start;
        int diff = w[cand + len] - w[pos + len];
        while (diff == 0 && ++len < kLongMatch)
            diff = w[cand + len] - w[pos + len];

        int &sideLen = diff < 0 ? lenSmaller : lenLarger;   // a kLongMatch-byte match counts as larger
        if (len > sideLen) {
            if (len >= kLongMatch) {
                *largerSlot = enc->larger[cand];
                *smallerSlot = enc->smaller[cand];
                return;
            }
            sideLen = len;
            start = lenLarger < lenSmaller ? lenLarger : lenSmaller;
        }

        if (diff >= 0) {
            *largerSlot = cand;
            largerSlot = &enc->smaller[cand];
            cand = *largerSlot;
        } else {
            *smallerSlot = cand;
            smallerSlot = &enc->larger[cand];
            cand = *smallerSlot;
        }
        if ((int32_t)cand <= (int32_t)limit)
            break;
    }
    *largerSlot = 0;
    *smallerSlot = 0;
}

// 00421FA0 (was Xex_Write__421FA0). If pos is the root, takes it out of the match tree: its two
// subtrees are merged, the newer of the two candidate nodes going up at each step, and nodes at or
// below limit are dropped. pos is passed in eax, limit in ebx, enc in edi.
static void Lzx_RemoveRoot(LzxEncoder *enc, uint32_t pos, uint32_t limit)
{
    if (enc->treeRoot != pos)
        return;
    if (enc->treeRoot <= limit) {
        enc->treeRoot = 0;
        enc->smaller[pos] = 0;
        enc->larger[pos] = 0;
        return;
    }

    uint32_t largeNode = enc->larger[pos];
    if (largeNode <= limit) {
        enc->larger[pos] = 0;
        largeNode = 0;
    }
    uint32_t smallNode = enc->smaller[pos];
    if (smallNode <= limit) {
        enc->smaller[pos] = 0;
        smallNode = 0;
    }
    uint32_t *slot = &enc->treeRoot;
    for (;;) {
        while (largeNode > smallNode) {
            if (largeNode <= limit)
                largeNode = 0;
            *slot = largeNode;
            if (largeNode == 0)
                return;
            slot = &enc->smaller[largeNode];
            largeNode = *slot;
        }
        if (smallNode <= limit)
            smallNode = 0;
        *slot = smallNode;
        if (smallNode == 0)
            return;
        slot = &enc->larger[smallNode];
        smallNode = *slot;
    }
}

// =====================================================================================================
// Main loop: input, E8 translation, the optimal parse and block ends
// =====================================================================================================

// Applies a match's distance code to R0..R2 (inlined in the original, four times): a new offset pushes
// the others down, a repeat code swaps that repeat with R0.
static inline void ApplyDistance(uint32_t repeat[3], uint32_t distance)
{
    if (distance >= 3) {
        repeat[2] = repeat[1];
        repeat[1] = repeat[0];
        repeat[0] = distance - 2;
    } else if (distance != 0) {
        uint32_t r0 = repeat[0];
        repeat[0] = repeat[distance];
        repeat[distance] = r0;
    }
}

// The estimated bits of a match of length len (2..257) with distance code distance (inlined in the
// original, twice): the slot's extra bits and main symbol, plus the length symbol from length 9 up.
static inline uint32_t MatchCost(const LzxEncoder *enc, int len, uint32_t distance)
{
    uint32_t slot = SlotOf(enc, distance);
    if (len >= 9)
        return kExtraBits[slot] + enc->lengthLengths[len - 9] + enc->mainLengths[256 + 8 * slot + 7];
    return kExtraBits[slot] + enc->mainLengths[256 + 8 * slot + len - 2];
}

// Puts the positions inside a match taken at pos (pos + 1 .. pos + len - 1) in the match tree (inlined in
// the original, twice). A run of one byte (distance code 3, offset 1) longer than 16 puts only pos + 1.
static inline void InsertMatchPositions(LzxEncoder *enc, uint32_t pos, int len, uint32_t distance)
{
    if (distance == 3 && len > 16) {
        Lzx_InsertPosition(enc, pos + 1, pos - enc->windowSize + 5);
    } else {
        for (int j = 1; j < len; j++)
            Lzx_InsertPosition(enc, pos + j, pos + j - enc->windowSize + 4);
    }
}

// 00422100 (was Xex_Write__422100). Copies the next input bytes to dst, at most one 32 KB frame, and
// returns how many. dst is passed in eax and enc in esi; the size compares are signed.
static int Lzx_ReadInput(uint8_t *dst, LzxEncoder *enc)
{
    int32_t left = (int32_t)enc->inputSize;
    if (left >= (int32_t)kFrameSize) {
        memcpy(dst, enc->input, kFrameSize);
        enc->inputSize -= kFrameSize;
        enc->input += kFrameSize;
        return kFrameSize;
    }
    if (left > 0) {
        memcpy(dst, enc->input, enc->inputSize);
        enc->input += enc->inputSize;
        enc->inputSize = 0;
        return left;
    }
    return 0;
}

// 00422180 (was Xex_Write__422180). E8 call translation of the n bytes at data. e8Pos counts the input
// bytes before data. For every 0xE8 byte more than 10 bytes before the end, the 32-bit value rel after
// it becomes target = e8Pos + rel if 0 <= target (signed) and target < e8FileSize + e8Pos (unsigned),
// stored as rel - e8FileSize instead if target >= e8FileSize; the scan goes on after those 4 bytes.
// The last 6 bytes are set to 0xE8 during the scan so it always stops. n is passed in edx and enc in
// esi; n <= 6 (signed) only advances e8Pos.
static void Lzx_E8Encode(int n, LzxEncoder *enc, uint8_t *data)
{
    if (n <= 6) {
        enc->e8Pos += n;
        return;
    }
    uint8_t saved[6];                       // a u32 and a u16 in the original
    memcpy(saved, data + n - 6, 6);
    memset(data + n - 6, 0xE8, 6);
    uint32_t stop = enc->e8Pos + n - 10;
    uint8_t *p = data;
    for (;;) {
        while (*p != 0xE8) {
            p++;
            enc->e8Pos++;
        }
        if (enc->e8Pos >= stop)
            break;
        uint32_t rel = p[1] | p[2] << 8 | p[3] << 16 | (uint32_t)p[4] << 24;
        uint32_t target = enc->e8Pos + rel;
        if ((int32_t)target >= 0 && target < enc->e8FileSize + enc->e8Pos) {
            if (target >= enc->e8FileSize)
                target = rel - enc->e8FileSize;
            memcpy(p + 1, &target, 4);      // little-endian store
        }
        p += 5;
        enc->e8Pos += 5;
    }
    memcpy(data + n - 6, saved, 6);
    enc->e8Pos = stop + 10;
}

// 004203C0 (was Xex_Write__4203C0). Brings the parse's cost estimates up to date: counts the items since
// the last update into the frequencies (all items, from cleared counts, after a block end or restart),
// rebuilds the main, length and aligned trees without codes and makes costs from them. Does nothing with
// no items. enc is passed in esi.
static void Lzx_UpdateEstimates(LzxEncoder *enc)
{
    uint32_t items = enc->itemCount;
    if (items == 0)
        return;
    if (enc->freshEstimates) {
        memset(enc->mainFreq, 0, 2 * (256 + 8 * enc->numSlots));   // 16 * (numSlots + 32) in the original
        memset(enc->lengthFreq, 0, 498);                           // the 249 symbol counts
        Lzx_CountFreqs(0, enc, 0, items);
        enc->freshEstimates = 0;
    } else {
        Lzx_CountFreqs(enc->estMatches, enc, enc->estItems, enc->itemCount);
    }
    Lzx_UpdateTrees(enc, 0);
    Lzx_FixCostEstimates(enc);
    enc->estItems = enc->itemCount;
    enc->estMatches = enc->matchCount;
}

// 00420D70 (was Xex_Write__420D70). Ends the block: outputs the waiting items (OutputPending, which may
// keep the ones after a split point), starts the next block at pos with fresh estimates and sets the
// next estimate update 4096 items on, at item 4096 if fewer than 0x1000 are left. enc is passed in eax
// and pos in edi.
static void Lzx_EndBlock(LzxEncoder *enc, uint32_t pos)
{
    enc->canRestart = 0;
    enc->freshEstimates = 1;
    Lzx_OutputPending(enc);
    enc->blockStartPos = pos;
    enc->nextSplitCheck = enc->itemCount >= 0x1000 ? enc->itemCount + 4096 : 4096;
}

// 00420DC0 (was Xex_Write__420DC0). Encodes the block again with the costs learnt so far: if the block's
// bytes and up to one window before them are still in memory, it builds estimates from the items before
// the split point (FindBlockSplit), throws away the waiting items, the match tree and R0..R2 and moves
// *pos back to the block start. Returns 1 if it did, 0 if not; canRestart is cleared either way.
// enc is passed in esi; the memory compare is signed.
static int Lzx_TryRestart(LzxEncoder *enc, uint32_t *pos)
{
    uint32_t ws = enc->windowSize;
    uint32_t start = enc->blockStartPos;
    uint32_t cur = *pos;
    enc->canRestart = 0;
    uint32_t history = start - ws >= ws ? ws : start - ws;            // input bytes before the block
    int32_t need = (int32_t)(history + (cur - start));
    int32_t inMemory = (int32_t)(cur + (uint32_t)(enc->window - enc->memWindow));
    if (need > inMemory)
        return 0;
    uint32_t split;
    Lzx_FindBlockSplit(enc, enc->itemCount, enc->matchCount, nullptr, &split);
    memset(enc->mainFreq, 0, 2 * (256 + 8 * enc->numSlots));
    memset(enc->lengthFreq, 0, 498);
    Lzx_CountFreqs(0, enc, 0, split);
    Lzx_UpdateTrees(enc, 0);
    Lzx_FixCostEstimates(enc);
    enc->treeRoot = 0;
    memset(enc->isMatch, 0, 0x2000);
    *pos = start;
    enc->frameBytes = 0;
    enc->itemCount = 0;
    enc->matchCount = 0;
    enc->findRepeat[0] = enc->findRepeat[1] = enc->findRepeat[2] = 1;
    enc->outRepeat[0] = enc->outRepeat[1] = enc->outRepeat[2] = 1;
    enc->freshEstimates = 1;
    enc->nextSplitCheck = split;
    return 1;
}

// 00420460 (was Xex_Write__420460). Encodes the size input bytes at bufPos (already in the window).
// The first call writes the E8 header bit (and the 32-bit file size, high half first, if set); later
// calls first put the 50 positions before bufPos in the match tree (a full 32 KB call takes them out at
// its end). Then, position by position, FindMatches gives the matches there, cut at the 32 KB frame end:
//   - none of 2 or more: a literal;
//   - 50 or longer: the match is taken as it is;
//   - shorter: an optimal parse. node(p) = nodes[p - start] holds the cheapest known way to reach p
//     (cost from the estimate trees, with R0..R2 after it). Each position up to the furthest match end
//     adds a literal edge and an edge for every match length; a match over 50, or one reaching
//     kMaxParse bytes past the start, is taken at once and ends the parse. The cheapest path is then
//     traced back and emitted as items.
// The block ends (EndBlock) when the item or match buffers are nearly full; the estimates are refreshed
// every 4096 items (nextSplitCheck), and once per block a nearly full buffer may restart it with them
// (TryRestart). After a full 32 KB the last 50 positions leave the match tree and, once memory is full,
// the window slides down by partitionSize. enc is passed in eax; lengths compare signed, positions
// unsigned.
static void Lzx_EncodeData(LzxEncoder *enc, uint32_t size)
{
    uint32_t pos = enc->bufPos;
    uint32_t end = pos + size;
    if (!enc->firstBlock) {
        uint32_t limit = pos - enc->windowSize + 4;
        for (uint32_t k = 0; k < kLongMatch; k++)
            Lzx_InsertPosition(enc, pos - kLongMatch + k, limit);
    } else {
        enc->firstBlock = 0;
        enc->nextSplitCheck = 10000;
        if (enc->e8FileSize == 0) {
            Lzx_PutBits(enc, 0, 1);
        } else {
            Lzx_PutBits(enc, 1, 1);
            Lzx_PutBits(enc, enc->e8FileSize >> 16, 16);
            Lzx_PutBits(enc, enc->e8FileSize & 0xFFFF, 16);
        }
    }

    for (;;) {
        while (pos < end) {
            uint32_t frameEnd = (pos + kFrameSize) & ~(kFrameSize - 1);
            if (frameEnd > end)
                frameEnd = end;
            int len = Lzx_FindMatches(enc, pos);
            if (len >= 2 && pos + len > frameEnd)
                len = (int)(frameEnd - pos);

            if (len < 2) {                                      // literal
                enc->items[enc->itemCount++] = enc->window[pos];
                pos++;
                if (enc->itemCount >= kMaxItems)
                    Lzx_EndBlock(enc, pos);
                continue;
            }

            if (len >= (int)kLongMatch) {                       // long match: no parse
                uint32_t distance = enc->distForLen[len];
                InsertMatchPositions(enc, pos, len, distance);
                enc->isMatch[enc->itemCount >> 3] |= 1 << (enc->itemCount & 7);
                enc->items[enc->itemCount++] = (uint8_t)(len - 2);
                enc->distances[enc->matchCount++] = distance;
                pos += len;
                ApplyDistance(enc->findRepeat, distance);
                if (enc->itemCount >= kMaxItems || enc->matchCount >= kMaxMatches)
                    Lzx_EndBlock(enc, pos);
                continue;
            }

            // Optimal parse from start. The nodes up to the first match's end get its edges.
            LzxParseNode *nodes = enc->nodes;
            uint32_t start = pos;
            uint32_t parseEnd = pos + len;                      // furthest node reached so far
            uint32_t parseLimit = start + kMaxParse + 1;
            nodes[1].cost = enc->mainLengths[enc->window[start]];
            nodes[1].from = start;
            for (int l = 2; l <= len; l++) {
                uint32_t distance = enc->distForLen[l];
                nodes[l].cost = MatchCost(enc, l, distance);
                nodes[l].from = start;
                nodes[l].distance = distance;
            }
            nodes[0].cost = 0;
            memcpy(nodes[0].repeat, enc->findRepeat, sizeof nodes[0].repeat);

            for (;;) {
                pos++;
                LzxParseNode &here = nodes[pos - start];
                if (here.from != pos - 1) {                     // reached by a match: R0..R2 after it
                    memcpy(enc->findRepeat, nodes[here.from - start].repeat, sizeof enc->findRepeat);
                    ApplyDistance(enc->findRepeat, here.distance);
                }
                memcpy(here.repeat, enc->findRepeat, sizeof here.repeat);
                if (pos == parseEnd)
                    break;

                len = Lzx_FindMatches(enc, pos);
                if (pos + len > frameEnd) {
                    len = (int)(frameEnd - pos);
                    if (len < 2)
                        len = 0;
                }
                if (len > (int)kLongMatch || pos + len >= parseLimit) {
                    // Taken as it is; the path ends with it.
                    uint32_t distance = enc->distForLen[len];
                    nodes[pos + len - start].distance = distance;
                    nodes[pos + len - start].from = pos;
                    InsertMatchPositions(enc, pos, len, distance);
                    ApplyDistance(enc->findRepeat, distance);
                    pos += len;
                    break;
                }
                // A match past the parse end extends it (a length-2 match only with distance code under
                // 0x800); the new nodes start unreachable. A far length-2 match that does not extend it
                // still tries its edge below, and that node is reset if the parse grows past it later.
                if ((len > 2 || (len == 2 && enc->distForLen[2] < 0x800)) && parseEnd < pos + len) {
                    uint32_t last = pos + len - start;
                    if (last >= kMaxParse)
                        last = kMaxParse;
                    for (int32_t k = (int32_t)(parseEnd - start + 1); k <= (int32_t)last; k++)
                        nodes[k].cost = 0xFFFFFFFF;
                    parseEnd = pos + len;
                }
                uint32_t cost = here.cost;
                uint32_t viaLiteral = cost + enc->mainLengths[enc->window[pos]];
                LzxParseNode &next = nodes[pos + 1 - start];
                if (viaLiteral < next.cost) {
                    next.cost = viaLiteral;
                    next.from = pos;
                }
                for (int l = 2; l <= len; l++) {
                    uint32_t distance = enc->distForLen[l];
                    uint32_t viaMatch = cost + MatchCost(enc, l, distance);
                    LzxParseNode &to = nodes[pos + l - start];
                    if (viaMatch < to.cost) {
                        to.cost = viaMatch;
                        to.from = pos;
                        to.distance = distance;
                    }
                }
            }

            // Turn the from links of the path ending at pos into next links, counting its steps.
            uint32_t at = pos;
            uint32_t back = nodes[pos - start].from;
            uint32_t steps = 0;
            for (;;) {
                uint32_t prev = back;
                back = nodes[prev - start].from;
                steps++;
                nodes[prev - start].from = at;
                if (prev == start)
                    break;
                at = prev;
            }
            while (steps + enc->itemCount >= kMaxItems || steps + enc->matchCount >= kMaxMatches)
                Lzx_EndBlock(enc, start);

            uint32_t cur = start;
            for (uint32_t k = 0; k < steps; k++) {              // do/while on steps (>= 1) in the original
                uint32_t to = nodes[cur - start].from;
                if (to <= cur + 1) {
                    enc->items[enc->itemCount++] = enc->window[cur];
                    cur++;
                } else {
                    enc->isMatch[enc->itemCount >> 3] |= 1 << (enc->itemCount & 7);
                    enc->items[enc->itemCount++] = (uint8_t)(to - cur - 2);
                    enc->distances[enc->matchCount++] = nodes[to - start].distance;
                    cur = to;
                }
            }
            if (enc->itemCount >= enc->nextSplitCheck) {
                Lzx_UpdateEstimates(enc);
                enc->nextSplitCheck += 4096;
            }
            if (enc->canRestart && (enc->itemCount >= 0xFE00 || enc->matchCount >= 0x7E00) &&
                !Lzx_TryRestart(enc, &cur))
                Lzx_EndBlock(enc, cur);
            pos = cur;
        }

        enc->oldestPos = pos - enc->windowSize;
        if ((int32_t)size >= (int32_t)kFrameSize) {
            uint32_t limit = pos - enc->windowSize + 54;
            for (uint32_t k = 1; k <= kLongMatch; k++)
                Lzx_RemoveRoot(enc, pos - k, limit);
            if (pos + (uint32_t)(enc->window - enc->memWindow) >= enc->windowSize + enc->partitionSize) {
                if (enc->canRestart && Lzx_TryRestart(enc, &pos))
                    continue;
                // Slide the window and the match tree down by one partition. memcpy in the original; it
                // copies downwards, so memmove gives the same.
                memmove(enc->memWindow, enc->memWindow + enc->partitionSize, enc->windowSize);
                memmove(enc->largerAlloc, enc->largerAlloc + enc->partitionSize, 4 * enc->windowSize);
                memmove(enc->smallerAlloc, enc->smallerAlloc + enc->partitionSize, 4 * enc->windowSize);
                enc->oldestPos = pos - enc->windowSize;
                enc->window -= enc->partitionSize;
                enc->larger -= enc->partitionSize;
                enc->smaller -= enc->partitionSize;
            }
            enc->bufPos = pos;
            return;
        }
        if (enc->canRestart && Lzx_TryRestart(enc, &pos))
            continue;
        enc->bufPos = pos;
        return;
    }
}

// 00420350 (was Xex_Write__420350). Encodes the next chunk of input: copies up to 32 KB into the window
// at bufPos, E8-translates it if a file size is set (only in the first 0x8000 chunks) and encodes it.
// enc is passed in eax.
void Lzx_EncodeChunk(LzxEncoder *enc)
{
    uint8_t *dst = enc->window + enc->bufPos;
    int n = Lzx_ReadInput(dst, enc);
    if (n < 0)
        return;                                                 // never: ReadInput returns 0..0x8000
    if (enc->e8FileSize != 0 && enc->chunkCount < 0x8000)
        Lzx_E8Encode(n, enc, dst);
    enc->chunkCount++;
    if (n > 0)
        Lzx_EncodeData(enc, n);
}
