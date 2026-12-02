// lzx_encoder.h - the LZX encoder's state (0x4350 bytes) and its API. Rewritten by hand from XexTool v6.3.
// The encoder works in 32 KB frames: a binary-tree match finder, an optimal parse over short
// matches, verbatim/aligned/uncompressed blocks and a block-split heuristic. Every offset below is
// checked with static_assert in lzx_encoder.cpp.
#pragma once
#include <cstddef>
#include <cstdint>

struct ByteBuf;

// One step of the optimal parse (24 bytes); the parse array holds 4110 of them (98640 bytes).
struct LzxParseNode {
    uint32_t distance;      // match distance code (0..2 = repeat R0..R2, else offset + 2)
    uint32_t from;          // position the cheapest path to this node came from
    uint32_t repeat[3];     // R0..R2 after taking that path
    uint32_t cost;          // cost of the cheapest path, in bits
};

typedef void *(*LzxAllocFn)(size_t size);
typedef void (*LzxFreeFn)(void *p);
// Gets each finished 32 KB frame: `size` output bytes holding `frameBytes` input bytes.
typedef int (*LzxOutputFn)(ByteBuf **arg, const void *data, size_t size, uint32_t frameBytes);

struct LzxEncoder {
    // --- window and match finder
    uint8_t  *window;               // +0     memWindow - windowSize, so window[pos] for pos >= windowSize
    uint32_t  windowSize;           // +4
    uint32_t  treeRoot;             // +8     last position put in the match tree (0 = empty)
    uint32_t *larger;               // +12    larger[pos]: child with greater bytes (alloc - 4*windowSize)
    uint32_t *smaller;              // +16    smaller[pos]
    uint32_t  bitBuffer;            // +20
    int8_t    bitsFree;             // +24    free bits at the bottom of bitBuffer (32 = empty)
    uint8_t   pad25[3];
    uint32_t  outputOverflow;       // +28    set when the output ran past its buffer
    uint32_t  unused20;             // +32    not touched by any encoder function (pseudocode search, 1 check)
    uint32_t  itemCount;            // +36    items (literals + matches) waiting to be output
    uint32_t  matchCount;           // +40
    uint32_t *distances;            // +44    u32[0x8000]: distance code per match
    uint8_t  *items;                // +48    u8[0x10000]: literal byte, or match length - 2
    uint8_t  *isMatch;              // +52    u8[0x2000] bitmap: bit (i & 7) of byte i >> 3 = item i is a match
    uint32_t  outRepeat[3];         // +56    R0..R2 as the output has them
    uint32_t  findRepeat[3];        // +68    R0..R2 as the match finder has them
    uint32_t  distForLen[258];      // +80    best distance code for each match length (FindMatches)
    uint32_t  bufPos;               // +1112  window position of the next input byte
    uint8_t   slotOf[1024];         // +1116  position slot of small distances (see SlotOf)
    // --- output and block state
    uint8_t  *outStart;             // +2140  output buffer (38912 bytes)
    uint8_t  *out;                  // +2144
    uint8_t  *outEnd;               // +2148  outStart + 38848
    uint32_t  frameBytes;           // +2152  input bytes in the current frame
    uint32_t  blockStartPos;        // +2156
    uint32_t  numSlots;             // +2160  position slots for this window size
    uint32_t  e8FileSize;           // +2164  size for E8 call translation; 0 turns it off
    uint32_t  initialized;          // +2168
    uint8_t   splitCount;           // +2172  block splits taken in this frame
    uint8_t   popcount[256];        // +2173
    uint8_t   canRestart;           // +2429
    uint8_t   pad2430[2];
    uint32_t  freshEstimates;       // +2432  1: the next estimate update recounts from item 0
    uint32_t  firstBlock;           // +2436  1 until the header bit is written
    uint32_t  partitionSize;        // +2440  window slide step (a multiple of 0x8000)
    uint32_t  oldestPos;            // +2444  oldest window position still in memory (pos - windowSize)
    uint32_t  outputPos;            // +2448  window position the output has reached
    const uint8_t *input;           // +2452  the chunk to encode
    uint32_t  inputSize;            // +2456
    uint32_t  e8Pos;                // +2460  input offset for E8 translation
    // --- Huffman tree builder (MakeTree)
    uint16_t *treeFreq;             // +2464
    uint16_t *sortPtr;              // +2468
    uint8_t  *treeLengths;          // +2472
    uint16_t  heap[702];            // +2476  heap[1..heapSize]
    uint16_t  child[1399][2];       // +3880  left, right of each internal node
    uint16_t  lenCount[17];         // +9476
    uint8_t   pad9510[2];
    int32_t   numSymbols;           // +9512
    int16_t   heapSize;             // +9516
    int8_t    depth;                // +9518
    uint8_t   pad9519;
    uint32_t  nextSplitCheck;       // +9520  item count at which the estimates are next updated
    uint32_t  estItems;             // +9524  items already counted into the estimate trees
    uint32_t  estMatches;           // +9528
    LzxParseNode *nodes;            // +9532
    // --- trees: lengths, frequencies (2n: the second half is the builder's internal nodes), codes
    uint8_t   mainLengths[701];     // +9536  700 + WriteTree's sentinel
    uint8_t   lengthLengths[250];   // +10237 249 + WriteTree's sentinel
    uint8_t   pad10487;
    uint16_t  mainFreq[1400];       // +10488
    uint16_t  mainCodes[700];       // +13288
    uint8_t   mainPrev[700];        // +14688 lengths sent in the previous block
    uint8_t   pad15388[2];
    uint16_t  lengthFreq[498];      // +15390
    uint16_t  lengthCodes[249];     // +16386
    uint8_t   lengthPrev[249];      // +16884
    uint8_t   pad17133;
    uint16_t  alignedFreq[16];      // +17134
    uint16_t  alignedCodes[8];      // +17166
    uint8_t   alignedLengths[8];    // +17182
    uint8_t   pad17190[10];
    // --- allocations and callbacks
    uint8_t  *memWindow;            // +17200 partition + windowSize + 4353 bytes
    uint32_t *largerAlloc;          // +17204 4 * (windowSize + partition) + 17412 bytes
    uint32_t *smallerAlloc;         // +17208
    uint32_t  chunkCount;           // +17212 chunks E8-translated so far (stops at 0x8000)
    ByteBuf **callbackArg;          // +17216
    LzxAllocFn alloc;               // +17220
    LzxFreeFn  free;                // +17224
    LzxOutputFn outputCallback;     // +17228 ByteBuf_AppendLenBE16 0041DC70
};

static const uint32_t kLzxCompressorSignature = 0x4349434C;   // bytes "LCIC" in memory
struct LzxCompressor {              // 24 bytes, LocalAlloc'd by Lzx_CreateCompression
    uint32_t    signature;          // kLzxCompressorSignature
    LzxAllocFn  alloc;              // Lzx_MemAlloc 004145E0
    LzxFreeFn   free;               // Lzx_MemFree 004145F0
    uint32_t    chunkSizeMax;       // largest chunk one compress call takes (0x8000)
    uint32_t    e8FileSize;         // copied to the encoder before each chunk; always 0
    LzxEncoder *encoder;
};

// 0046B408, shared with the decoder (lzx.h; defined in xex_load.cpp). The encoder's codes: 0 ok, 1 out of
// memory, 2 bad context or parameters, 4 output overflow.
extern uint32_t g_lzxStatus;

// The output callback (xex_write.cpp): appends [BE16 size][data] to **outputSlot; frameBytes is unused.
int ByteBuf_AppendLenBE16(ByteBuf **outputSlot, const void *data, size_t size,
                          uint32_t frameBytes);                        // 0041DC70  xex_write.cpp

// Window and partition size 0x8000; *outputMax = *chunkSizeMax + 6144. The encoder's output callback
// (ByteBuf_AppendLenBE16) gets `outputSlot`, so it appends to whatever buffer *outputSlot points at.
bool Lzx_CreateCompression(uint32_t *chunkSizeMax, uint32_t *outputMax, ByteBuf **outputSlot,
                           LzxCompressor **handle);                    // 00414770  lzx_encoder.cpp
void Lzx_EncodeChunk(LzxEncoder *enc);                                 // 00420350  lzx_encoder.cpp
void Lzx_UpdateTrees(LzxEncoder *enc, int makeCodes);                  // 00423170  lzx_encoder.cpp
void Lzx_FixCostEstimates(LzxEncoder *enc);                            // 004231E0  lzx_encoder.cpp
bool Lzx_FlushCompression(LzxCompressor **handle);                     // 00414850  lzx_encoder.cpp
bool Lzx_DestroyCompression(LzxCompressor **handle);                   // 004147F0  lzx_encoder.cpp
