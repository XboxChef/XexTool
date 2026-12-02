// lzx.h - the LZX decoder's context and state, and the functions XexTool's own code calls: xex_load.cpp
// for compressed images and xex_patch.cpp for delta patches. The decoder itself is in lzx.cpp. It follows
// the shape of Microsoft's "LDI" decompression API: a context tagged 'LDIC' wrapping the decoder state.
#pragma once
#include <cstddef>
#include <cstdint>

struct LzxParams {
    uint32_t windowSize;
    uint32_t cpuType;                  // always 1 here
};

// The decoder state, 0x2EFC bytes, LocalAlloc'd (zeroed) by Lzx_CreateDecompression.
struct LzxState {
    uint8_t   *window;                 // +0      the sliding window: windowSize bytes, then a mirror of
                                       //         its first 257 bytes, then 4 spare
    int32_t    windowSize;             // +4      a power of two (0 is let through)
    uint32_t   windowMask;             // +8      windowSize - 1
    uint32_t   R[3];                   // +12     the three most recent match offsets (R0, R1, R2)
    int16_t    mainTable[1024];        // +24     main tree, indexed by the next 10 bits
    int16_t    lengthTable[256];       // +2072   length tree, indexed by the next 8 bits
    uint8_t    mainLengths[672];       // +2584   main tree code lengths: 256 literals + 8 per position slot
    uint8_t    lengthLengths[249];     // +3256   length tree code lengths
    uint8_t    _pad1[3];
    int8_t     alignedTable[128];      // +3508   aligned offset tree, indexed by the next 7 bits
    uint8_t    alignedLengths[8];      // +3636
    int16_t    mainLeftRight[2688];    // +3644   main tree codes longer than 10 bits: child pairs
    int16_t    lengthLeftRight[996];   // +9020   length tree codes longer than 8 bits: child pairs
    const uint8_t *input;              // +11012  next input byte
    const uint8_t *inputEnd;           // +11016  end of the input + 4
    uint8_t   *output;                 // +11020  where each call's decoded bytes are copied
    uint32_t   totalOut;               // +11024  bytes produced so far
    uint8_t    mainPrevLengths[672];   // +11028  the previous block's lengths, which the new ones are
    uint8_t    lengthPrevLengths[249]; // +11700  coded against
    uint8_t    _pad2[3];
    uint32_t   bitBuffer;              // +11952  the next input bits, first bit on top
    int8_t     bitCount;               // +11956  how many of them are real input
    uint8_t    numPositionSlots;       // +11957  from the window size
    uint8_t    _pad3[2];
    int32_t    firstTime;              // +11960  the E8 header (before the first block) is still to come
    int32_t    inputError;             // +11964  set when Lzx_DropBits runs out of input
    int32_t    bufpos;                 // +11968  where the next byte goes in the window
    uint32_t   e8FileSize;             // +11972  0: no E8 translation
    uint32_t   e8Position;             // +11976  output position the E8 translation has reached
    uint32_t   frameCount;             // +11980  Lzx_Decompress calls so far
    int32_t    originalBlockSize;      // +11984  the current block's size
    int32_t    blockRemaining;         // +11988  how much of it is still to be decoded
    int32_t    blockType;              // +11992  1 verbatim, 2 aligned offsets, 3 uncompressed
    int32_t    decoderState;           // +11996  1 at a block header, 2 inside a block
    void    *(*allocWindow)(size_t);   // +12000  Lzx_MemAlloc (004145E0)
    void     (*freeWindow)(void *);    // +12004  Lzx_MemFree  (004145F0)
    uint32_t   reserved[5];            // +12008  zeroed and never used
};

static_assert(offsetof(LzxState, mainTable) == 24, "LzxState layout");
static_assert(offsetof(LzxState, alignedTable) == 3508, "LzxState layout");
static_assert(offsetof(LzxState, input) == 11012, "LzxState layout");
static_assert(offsetof(LzxState, mainPrevLengths) == 11028, "LzxState layout");
static_assert(offsetof(LzxState, bitBuffer) == 11952, "LzxState layout");
static_assert(offsetof(LzxState, firstTime) == 11960, "LzxState layout");
static_assert(offsetof(LzxState, allocWindow) == 12000, "LzxState layout");
static_assert(sizeof(LzxState) == 0x2EFC, "LzxState size");

struct LzxContext {                    // 44 bytes, LocalAlloc'd by Lzx_CreateDecompression
    uint32_t   signature;              // +0  LZX_SIGNATURE while valid
    void    *(*alloc)(size_t);         // +4  Lzx_MemAlloc (004145E0)
    void     (*free)(void *);          // +8  Lzx_MemFree  (004145F0)
    uint32_t   reserved[5];            // +12
    uint32_t   maxBlockSize;           // +32 largest output a single Lzx_Decompress call may produce
    uint32_t   cpuType;                // +36
    LzxState  *state;                  // +40
};

static const uint32_t LZX_SIGNATURE = 0x4349444C;   // 'LDIC'

// Both return 0 on success.
int Lzx_CreateDecompression(uint32_t *maxBlockSize, const LzxParams *params, LzxContext **out);  // 0041E5F0
int Lzx_Decompress(const uint8_t *src, uint32_t srcSize, uint32_t *outSize, LzxState *state,
                   uint32_t maxOut, uint8_t *dst);                                              // 004202C0
// Readies the decoder for an unrelated block (a new delta). The original returns 0, which no caller reads.
void Lzx_ResetState(LzxState *state);                                                           // 00420260
// 004145E0 and 004145F0 (lzx.cpp): LocalAlloc(LPTR) and LocalFree; the encoder uses them too.
void *Lzx_MemAlloc(size_t size);
void Lzx_MemFree(void *p);

extern uint32_t g_lzxStatus;  // 0046B408  last LZX status: 0 ok, 1 create failed, 2 bad context,
                              //           3 request too large, 4 decode error

// Free the decoder and its context; returns the new status. Inlined into Xex_LoadLzxCompressed and
// Xex_ApplyDeltaPatch in the original; 00414680 (LzxDestroy, xex_patch.cpp) is an out-of-line copy.
static inline uint32_t LzxDestroyDecompression(LzxContext *ctx)
{
    if (ctx->signature != LZX_SIGNATURE)
        return 2;
    LzxState *state = ctx->state;
    if (state->window != nullptr) {
        state->freeWindow(state->window);
        state->window = nullptr;
    }
    ctx->signature = 0;
    ctx->free(state);
    ctx->free(ctx);
    return 0;
}
