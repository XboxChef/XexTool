// lzx.cpp - the LZX decoder behind compressed images (xex_load.cpp) and delta patches (xex_patch.cpp):
// XexTool's copy of Microsoft's "LDI" decompressor. Rewritten by hand from XexTool v6.3; every function
// carries its original address.
//
// Each Lzx_Decompress call decodes one frame (at most 32 KB of output here). The stream is a series of
// blocks, each starting with a 3-bit type and a 24-bit size:
//   1 verbatim      a main tree (literals, and match length/position slot pairs) and a length tree,
//                   then the symbols
//   2 aligned       as verbatim, with an 8-symbol tree for the low 3 bits of long match offsets
//   3 uncompressed  padding to 16 bits, R0..R2 (32 bits each), then the raw bytes (padded to even size)
// Before the first block: one bit and, if it is set, the 32-bit file size for the E8 (x86 CALL) translation.
//
// The decoder state is LzxState (lzx.h). Most helpers take their arguments in registers in the original
// (MSVC 2008 whole-program optimization); here they are plain parameters. Where the original reads or
// writes past an array for unusual input, that is noted and kept.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <cstring>
#include "lzx.h"

static_assert(sizeof(LzxContext) == 0x2C, "LzxContext size");

// 004552FC and 00455330: for each position slot, the number of extra offset bits and the slot's first
// offset. The offsets are stored minus 2 (LZX counts 0, 1, 2 for R0..R2), so slot 3 starts at 1. The two
// tables are back to back in the exe and Lzx_AllocWindow can read on from one into the other, so they are
// kept in one struct.
struct PositionSlots {
    uint8_t extraBits[52];
    int32_t positionBase[52];
};
static const PositionSlots kSlots = {
    { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
      14, 14, 15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 0 },
    { -2, -1, 0, 1, 2, 4, 6, 10, 14, 22, 30, 46, 62, 94, 126, 190, 254, 382, 510, 766, 1022, 1534, 2046,
      3070, 4094, 6142, 8190, 12286, 16382, 24574, 32766, 49150, 65534, 98302, 131070, 196606, 262142,
      393214, 524286, 655358, 786430, 917502, 1048574, 1179646, 1310718, 1441790, 1572862, 1703934,
      1835006, 1966078, 2097150, 0 },
};
static_assert(offsetof(PositionSlots, positionBase) == 52, "the two tables are back to back");

// 00455169: (n + 17) % 17 for n = -16..16, at [16 + n]. A tree length is sent as its difference from
// the previous block's length at the same place, mod 17.
static const uint8_t kMod17[33] = {
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
};

static inline uint32_t LE16(const uint8_t *p)
{
    return p[0] | p[1] << 8;
}

static inline uint32_t LE32(const uint8_t *p)
{
    return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24;
}

static inline void PutLE32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
    p[2] = (uint8_t)(value >> 16);
    p[3] = (uint8_t)(value >> 24);
}

// Inlined three times in the original: starts the bit reader on the next 4 input bytes (two 16-bit
// words, the first on top), if there are 4. The reader always holds 16 bits read ahead: bitCount counts
// the bits beyond those.
static void LoadBitBuffer(LzxState *state)
{
    const uint8_t *in = state->input;
    if (in + 4 <= state->inputEnd) {
        state->bitBuffer = LE16(in) << 16 | LE16(in + 2);
        state->bitCount = 16;
        state->input = in + 4;
    }
}

// 004145E0. The allocator the context and state point to.
void *Lzx_MemAlloc(size_t size)
{
    return LocalAlloc(LPTR, size);
}

// 004145F0
void Lzx_MemFree(void *p)
{
    LocalFree(p);
}

// 00421640 (was Lzx_ReadBits). Drops n bits from the top of the bit buffer, refilling it 16 bits at a
// time (at most twice) when the count runs out. Running out of input sets inputError and leaves the
// buffer short.
static void Lzx_DropBits(LzxState *state, int n)
{
    state->bitCount -= n;
    state->bitBuffer <<= n;
    for (int refill = 0; refill < 2 && state->bitCount <= 0; ++refill) {
        if (state->input >= state->inputEnd) {
            state->inputError = 1;
            return;
        }
        state->bitBuffer |= LE16(state->input) << -state->bitCount;
        state->input += 2;
        state->bitCount += 16;
    }
}

// The next symbol of a tree. The top tableBits bits index the table; a negative entry -n goes on down the
// tree, to leftRight[2n] if the next bit is 0 and leftRight[2n + 1] if it is 1. The bits aren't dropped.
static inline int DecodeSymbol(uint32_t bits, const int16_t *table, int tableBits, const int16_t *leftRight)
{
    int symbol = table[bits >> (32 - tableBits)];
    for (uint32_t mask = 1u << (31 - tableBits); symbol < 0; mask >>= 1)
        symbol = leftRight[2 * -symbol + ((bits & mask) != 0 ? 1 : 0)];
    return symbol;
}

// 004250B0. Builds a decode table from code lengths (canonical Huffman codes, up to 16 bits). A code of
// tableBits bits or fewer fills the table entries it is a prefix of; a longer one hangs off its entry
// as a binary tree, whose nodes are pairs in leftRight numbered from numSymbols on and stored as negative
// numbers. All lengths 0 gives an all-zero table. False if the lengths don't make a complete code (the
// table is then left part-built, or untouched).
static bool Lzx_MakeDecodeTable(int numSymbols, const uint8_t *lengths, uint8_t tableBits,
                                int16_t *table, int16_t *leftRight)
{
    uint32_t count[17] = {};
    uint32_t start[18];
    uint32_t weight[17];
    for (uint32_t i = 0; i < (uint32_t)numSymbols; ++i)
        ++count[lengths[i]];

    // where each length's codes start, as 16-bit fractions; a complete code ends at exactly 0x10000
    start[1] = 0;
    for (int i = 1; i <= 16; ++i)
        start[i + 1] = start[i] + (count[i] << (16 - i));
    if (start[17] != 0x10000) {
        if (start[17] != 0)
            return false;
        memset(table, 0, 2 << tableBits);
        return true;
    }

    // in table entries for the short lengths, in 16-bit units for the long ones
    int shift = 16 - tableBits;
    int i = 1;
    for (; i <= tableBits; ++i) {
        start[i] >>= shift;
        weight[i] = 1u << (tableBits - i);
    }
    for (; i <= 16; ++i)
        weight[i] = 1u << (16 - i);

    // clear the entries past the short codes (the long codes' trees start from 0)
    uint32_t firstFree = start[tableBits + 1] >> shift;
    if (firstFree != 0x10000)
        memset(table + firstFree, 0, 2 * ((1u << tableBits) - firstFree));

    int avail = numSymbols;
    for (int symbol = 0; symbol < numSymbols; ++symbol) {
        int length = lengths[symbol];
        if (length == 0)
            continue;
        uint32_t next = start[length] + weight[length];
        if (length <= tableBits) {
            if (next > (1u << tableBits))
                return false;
            for (uint32_t entry = start[length]; entry < next; ++entry)
                table[entry] = (int16_t)symbol;
            start[length] = next;
        } else {
            uint32_t code = start[length];
            start[length] = next;
            int16_t *node = &table[code >> shift];
            uint32_t bits = code << tableBits;       // the code's bits past the table index, at bit 15
            for (int depth = length - tableBits; depth > 0; --depth) {
                if (*node == 0) {
                    leftRight[2 * avail] = 0;
                    leftRight[2 * avail + 1] = 0;
                    *node = (int16_t)-avail;
                    ++avail;
                }
                node = &leftRight[2 * -*node + ((bits & 0x8000) != 0 ? 1 : 0)];
                bits <<= 1;
            }
            *node = (int16_t)symbol;
        }
    }
    return true;
}

// 004253B0 (was Lzx_ReadAlignedTree__4253B0). The aligned offset tree's table: 8 symbols, codes up to 7
// bits, one byte per 7-bit prefix. The same scheme as Lzx_MakeDecodeTable but in 16-bit arithmetic, where
// a complete code adds up to 0x10000, that is 0. False if it doesn't, or a code would run past the table.
static bool Lzx_MakeAlignedTable(int8_t *table, const uint8_t *lengths)
{
    uint16_t count[17] = {};
    uint16_t start[18];
    uint16_t weight[17];
    for (int i = 0; i < 8; ++i)
        ++count[lengths[i]];
    start[1] = 0;
    for (int i = 1; i <= 16; ++i)
        start[i + 1] = (uint16_t)(start[i] + (count[i] << (16 - i)));
    if (start[17] != 0)
        return false;

    int i = 1;
    for (; i <= 7; ++i) {
        start[i] >>= 9;
        weight[i] = (uint16_t)(1 << (7 - i));
    }
    for (; i <= 16; ++i)
        weight[i] = (uint16_t)(1 << (16 - i));

    memset(table, 0, 128);
    for (int symbol = 0; symbol < 8; ++symbol) {
        int length = lengths[symbol];
        if (length == 0)
            continue;
        uint16_t next = (uint16_t)(start[length] + weight[length]);   // a 16-bit add in the original
        if (next > 0x80)
            return false;
        if (start[length] < next)
            memset(table + start[length], symbol, next - start[length]);
        start[length] = next;
    }
    return true;
}

// 00423AF0. Reads `count` code lengths of a tree. They come through a 20-symbol "pretree", whose own
// lengths come first (4 bits each). A pretree symbol below 17 is a length, as its difference mod 17 from
// `previous` at the same place; the others are runs, cut off at `count`:
//   17: 4 to 19 zeros (4 more bits)      18: 20 to 51 zeros (5 more bits)
//   19: 4 or 5 copies of one length (1 more bit, then a pretree symbol for the length)
// False if the input ran out.
static bool Lzx_ReadLengths(LzxState *state, int count, const uint8_t *previous, uint8_t *lengths)
{
    uint8_t preLengths[20];                         // 24 bytes in the original
    int16_t preTable[256];
    int16_t preLeftRight[94];
    for (int i = 0; i < 20; ++i) {
        preLengths[i] = (uint8_t)(state->bitBuffer >> 28);
        Lzx_DropBits(state, 4);
    }
    if (state->inputError)
        return false;
    // Not checked: if the pretree doesn't add up, preTable is decoded as it was (uninitialized).
    Lzx_MakeDecodeTable(20, preLengths, 8, preTable, preLeftRight);

    for (int j = 0; j < count; ++j) {
        int symbol = DecodeSymbol(state->bitBuffer, preTable, 8, preLeftRight);
        Lzx_DropBits(state, preLengths[symbol]);
        if (state->inputError)
            return false;

        if (symbol == 17 || symbol == 18) {
            int zeros;
            if (symbol == 17) {
                zeros = 4 + (state->bitBuffer >> 28);
                Lzx_DropBits(state, 4);
            } else {
                zeros = 20 + (state->bitBuffer >> 27);
                Lzx_DropBits(state, 5);
            }
            if (zeros + j >= count)
                zeros = count - j;
            if (zeros > 0) {
                memset(lengths + j, 0, zeros);
                j += zeros;
            }
            --j;                                    // undo the loop's ++j
        } else if (symbol == 19) {
            int same = 4 + (state->bitBuffer >> 31);
            Lzx_DropBits(state, 1);
            if (same + j >= count)
                same = count - j;
            int lengthSymbol = DecodeSymbol(state->bitBuffer, preTable, 8, preLeftRight);
            Lzx_DropBits(state, preLengths[lengthSymbol]);
            if (same > 0) {
                memset(lengths + j, kMod17[16 + previous[j] - lengthSymbol], same);
                j += same;
            }
            --j;
        } else {
            lengths[j] = kMod17[16 + previous[j] - symbol];
        }
    }
    return state->inputError == 0;
}

// 00423D70. The main tree (literals first, then 8 symbols per position slot) and the length tree.
// Stops at the first failure.
static bool Lzx_ReadMainAndLengthTrees(LzxState *state)
{
    int slotSymbols = 8 * state->numPositionSlots;
    return Lzx_ReadLengths(state, 256, state->mainPrevLengths, state->mainLengths) &&
           Lzx_ReadLengths(state, slotSymbols, state->mainPrevLengths + 256, state->mainLengths + 256) &&
           Lzx_MakeDecodeTable(256 + slotSymbols, state->mainLengths, 10, state->mainTable,
                               state->mainLeftRight) &&
           Lzx_ReadLengths(state, 249, state->lengthPrevLengths, state->lengthLengths) &&
           Lzx_MakeDecodeTable(249, state->lengthLengths, 8, state->lengthTable, state->lengthLeftRight);
}

// 00423E40. The aligned offset tree: 8 lengths of 3 bits.
static bool Lzx_ReadAlignedTree(LzxState *state)
{
    for (int i = 0; i < 8; ++i) {
        state->alignedLengths[i] = (uint8_t)(state->bitBuffer >> 29);
        Lzx_DropBits(state, 3);
    }
    if (state->inputError)
        return false;
    return Lzx_MakeAlignedTable(state->alignedTable, state->alignedLengths);
}

// 00423F20. After an uncompressed block's header: steps back over the 16 bits the bit reader had read
// ahead (the 1 to 16 bits of padding still in it are dropped with it) and reads R0, R1 and R2. Only the
// first 4 bytes are checked against the end of input; on failure the input stays stepped back.
static bool Lzx_StartUncompressedBlock(LzxState *state)
{
    state->input -= 2;
    if (state->input + 4 >= state->inputEnd)
        return false;
    for (int i = 0; i < 3; ++i) {
        state->R[i] = LE32(state->input);
        state->input += 4;
    }
    return true;
}

// 00423EA0. Copies n raw bytes of an uncompressed block into the window at pos, and those below 257 into
// the mirror after the window too. -1 if the input runs out (nothing is stored then); otherwise stores
// the input position and bufpos and returns 0.
static int32_t Lzx_CopyUncompressed(LzxState *state, int32_t pos, int32_t n)
{
    int32_t start = pos;
    int32_t end = pos + n;
    const uint8_t *in = state->input;
    for (; pos < end; ++pos, ++in) {
        if (in >= state->inputEnd)
            return -1;
        state->window[pos] = *in;
    }
    state->input = in;
    int32_t mirrorEnd = end <= 257 ? end : 257;
    for (uint32_t i = start; i < (uint32_t)mirrorEnd; ++i)         // an unsigned compare in the original
        state->window[state->windowSize + i] = state->window[i];
    state->bufpos = pos & state->windowMask;
    return pos - end;
}

// --- the block decoders -------------------------------------------------------------------------------
// The original has four copies of the symbol loop: for aligned and verbatim blocks, each in a "window
// start" form, used below position 257, and a plain one. The window-start forms also write each byte to
// the mirror after the window (window[windowSize + pos]), which lets the plain forms copy a match that
// wraps around the end of the window without masking every byte. All four keep the bit reader in
// registers: copied out of the state, refilled without bounds checks (the end of input is tested once
// per symbol) and stored back only when they finish normally.

struct BitReader {
    uint32_t bits;
    int count;
    const uint8_t *in;
};

static inline void Refill(BitReader &r)
{
    r.bits |= LE16(r.in) << -r.count;
    r.in += 2;
    r.count += 16;
}

// Drops n bits (up to 16).
static inline void DropOne(BitReader &r, int n)
{
    r.count -= n;
    r.bits <<= n;
    if (r.count <= 0)
        Refill(r);
}

// Drops n bits (up to 17: the verbatim offsets' extra bits).
static inline void DropTwo(BitReader &r, int n)
{
    r.count -= n;
    r.bits <<= n;
    if (r.count <= 0) {
        Refill(r);
        if (r.count <= 0)
            Refill(r);
    }
}

// Part of 00423FD0 and 004242E0: a match offset from position slot 3 or above in an aligned block. With
// 3 or more extra bits, the low 3 come from the aligned offset tree.
static uint32_t ReadAlignedOffset(const LzxState *state, BitReader &r, int slot, bool windowStart)
{
    int extra = kSlots.extraBits[slot];
    if (extra < 3) {
        if (extra == 0)                                   // slot 3 (or 51)
            return windowStart ? 1 : kSlots.positionBase[slot];   // the window-start form has 1 built in
        uint32_t value = r.bits >> (32 - extra);
        DropOne(r, extra);
        return kSlots.positionBase[slot] + value;
    }
    uint32_t high = 0;
    if (extra != 3) {
        high = r.bits >> (35 - extra);
        DropOne(r, extra - 3);
    }
    int low = state->alignedTable[r.bits >> 25];
    DropOne(r, state->alignedLengths[low]);
    return kSlots.positionBase[slot] + 8 * high + low;
}

// Part of 00424600 and 004248B0: a match offset from position slot 3 or above in a verbatim block.
static uint32_t ReadVerbatimOffset(BitReader &r, int slot)
{
    if (slot == 3)
        return 1;
    int extra = kSlots.extraBits[slot];
    uint32_t value = r.bits >> ((32 - extra) & 31);   // x86 masks the count: 0 extra bits (slot 51) shifts by 0
    DropTwo(r, extra);
    return kSlots.positionBase[slot] + value;
}

// The four decoders' body: decodes symbols into the window from pos until pos reaches pos + count (the
// last match may run past). Returns -1 if the input runs out; otherwise the new position (window-start
// forms) or how far it ran past (plain forms, which also store bufpos).
template <bool kAligned, bool kWindowStart>
static int32_t DecodeBlock(LzxState *state, int32_t pos, int32_t count)
{
    uint8_t *window = state->window;
    BitReader r = { state->bitBuffer, state->bitCount, state->input };
    int32_t end = pos + count;
    while (pos < end) {
        int symbol = DecodeSymbol(r.bits, state->mainTable, 10, state->mainLeftRight);
        if (r.in >= state->inputEnd)
            return -1;
        DropOne(r, state->mainLengths[symbol]);

        if (symbol < 256) {                                // a literal byte
            window[pos] = (uint8_t)symbol;
            if (kWindowStart)
                window[state->windowSize + pos] = (uint8_t)symbol;
            ++pos;
            continue;
        }

        // A match: the low 3 bits are the length (7: more in the length tree), the rest the position slot.
        int header = symbol - 256;
        int length = header & 7;
        if (length == 7) {
            int lengthSymbol = DecodeSymbol(r.bits, state->lengthTable, 8, state->lengthLeftRight);
            DropOne(r, state->lengthLengths[lengthSymbol]);
            length = lengthSymbol + 7;
        }
        length += 2;
        int slot = (int8_t)(header >> 3);                  // a byte in the original
        uint32_t offset;
        if (slot <= 2) {                                   // R0, R1 or R2, which swaps with R0
            offset = state->R[slot];
            if (slot != 0) {
                state->R[slot] = state->R[0];
                state->R[0] = offset;
            }
        } else {
            offset = kAligned ? ReadAlignedOffset(state, r, slot, kWindowStart) : ReadVerbatimOffset(r, slot);
            state->R[2] = state->R[1];
            state->R[1] = state->R[0];
            state->R[0] = offset;
        }

        // byte by byte, since the source may overlap what is being written
        if (kWindowStart) {
            uint32_t from = pos - offset;
            do {
                uint8_t b = window[from++ & state->windowMask];
                window[pos] = b;
                if (pos < 257)
                    window[state->windowSize + pos] = b;
                ++pos;
            } while (--length > 0);
        } else {
            const uint8_t *from = window + ((pos - offset) & state->windowMask);
            do {
                window[pos++] = *from++;
            } while (--length > 0);
        }
    }
    state->input = r.in;
    if (!kWindowStart)
        state->bufpos = pos & state->windowMask;
    state->bitBuffer = r.bits;
    state->bitCount = (int8_t)r.count;
    return kWindowStart ? pos : pos - end;
}

// 00423FD0
static int32_t Lzx_DecodeAlignedBlock_WindowStart(LzxState *state, int32_t pos, int32_t count)
{
    return DecodeBlock<true, true>(state, pos, count);
}

// 004242E0
static int32_t Lzx_DecodeAlignedBlock(LzxState *state, int32_t pos, int32_t count)
{
    return DecodeBlock<true, false>(state, pos, count);
}

// 00424600
static int32_t Lzx_DecodeVerbatimBlock_WindowStart(LzxState *state, int32_t pos, int32_t count)
{
    return DecodeBlock<false, true>(state, pos, count);
}

// 004248B0
static int32_t Lzx_DecodeVerbatimBlock(LzxState *state, int32_t pos, int32_t count)
{
    return DecodeBlock<false, false>(state, pos, count);
}

// 004216F0. Undoes the encoder's E8 translation in the `size` bytes just written to `data`: the 32-bit
// operand after each E8 (x86 CALL) byte was made absolute, and is turned back into a relative one when it
// is in range (0 to the file size, or negative but not reaching back before the start of the output). The
// last 6 bytes are set to E8 during the scan so that it always stops, then put back; a CALL starting in the
// last 10 bytes is left alone.
static void Lzx_TranslateE8(int32_t size, LzxState *state, uint8_t *data)
{
    if (size <= 6) {
        state->e8Position += size;
        return;
    }
    uint8_t *tail = data + size - 6;
    uint8_t saved[6];
    memcpy(saved, tail, 6);
    memset(tail, 0xE8, 6);

    uint32_t end = state->e8Position + size - 10;
    uint8_t *p = data;
    for (;;) {
        while (*p != 0xE8) {
            ++state->e8Position;
            ++p;
        }
        uint32_t position = state->e8Position;
        uint8_t *operand = p + 1;
        if (position >= end)
            break;
        uint32_t absolute = LE32(operand);
        if (absolute < state->e8FileSize)
            PutLE32(operand, absolute - position);
        else if (0u - absolute <= position)
            PutLE32(operand, absolute + state->e8FileSize);
        p = operand + 4;
        state->e8Position += 5;
    }
    state->e8Position = end + 10;
    memcpy(tail, saved, 6);
}

// Part of 00421800: reads the next block's header (before the first block, the E8 header too) and its
// trees, or for an uncompressed block its R0..R2. The results of reading the trees aren't checked. False
// for an unknown block type or a short uncompressed block.
static bool ReadBlockHeader(LzxState *state)
{
    if (state->firstTime) {
        uint32_t bits = state->bitBuffer;
        state->firstTime = 0;
        Lzx_DropBits(state, 1);
        if (bits & 0x80000000) {
            uint32_t high = state->bitBuffer >> 16;
            Lzx_DropBits(state, 16);
            uint32_t low = state->bitBuffer >> 16;
            Lzx_DropBits(state, 16);
            state->e8FileSize = high << 16 | low;
        } else {
            state->e8FileSize = 0;
        }
    }

    if (state->blockType == 3) {
        // after an uncompressed block: skip its pad byte if its size was odd, and restart the bit reader
        if ((state->originalBlockSize & 1) != 0 && state->input < state->inputEnd)
            ++state->input;
        state->blockType = 0;
        LoadBitBuffer(state);
    }

    state->blockType = state->bitBuffer >> 29;
    Lzx_DropBits(state, 3);
    uint32_t size2 = state->bitBuffer >> 24;
    Lzx_DropBits(state, 8);
    uint32_t size1 = state->bitBuffer >> 24;
    Lzx_DropBits(state, 8);
    uint32_t size0 = state->bitBuffer >> 24;
    Lzx_DropBits(state, 8);
    state->originalBlockSize = size2 << 16 | size1 << 8 | size0;
    state->blockRemaining = state->originalBlockSize;

    if (state->blockType == 2)
        Lzx_ReadAlignedTree(state);
    if (state->blockType == 1 || state->blockType == 2) {
        memcpy(state->mainPrevLengths, state->mainLengths, 8 * state->numPositionSlots + 256);
        memcpy(state->lengthPrevLengths, state->lengthLengths, sizeof state->lengthLengths);
        Lzx_ReadMainAndLengthTrees(state);
    } else if (state->blockType != 3 || !Lzx_StartUncompressedBlock(state)) {
        return false;
    }
    state->decoderState = 2;
    return true;
}

// Part of 00421800: n bytes of a verbatim or aligned block at bufpos. Below position 257 they go through
// the window-start decoder; its last match may carry it past 257, and the plain decoder does the rest.
// A -1 from the window-start decoder isn't caught: it becomes bufpos and the plain decoder starts there.
static int32_t DecodeCompressedRun(LzxState *state, int32_t n)
{
    bool aligned = state->blockType == 2;
    int32_t pos = state->bufpos;
    int32_t rest = n;
    if (pos < 257) {
        int32_t first = 257 - pos < n ? 257 - pos : n;
        int32_t newPos = aligned ? Lzx_DecodeAlignedBlock_WindowStart(state, pos, first)
                                 : Lzx_DecodeVerbatimBlock_WindowStart(state, pos, first);
        rest = n + pos - newPos;
        state->bufpos = newPos;
        pos = newPos;
        if (rest <= 0)
            return rest;
    }
    return aligned ? Lzx_DecodeAlignedBlock(state, pos, rest) : Lzx_DecodeVerbatimBlock(state, pos, rest);
}

// 00421800. Decodes `wanted` bytes into the window, block by block, then copies them to state->output
// and undoes the E8 translation there (for the first 0x8000 frames). Returns the count, or -1 on an
// error; a match running past the end of the frame is one.
static int32_t Lzx_DecodeData(LzxState *state, int32_t wanted)
{
    int32_t total = 0;
    if (wanted > 0) {
        do {
            if (state->decoderState == 1 && !ReadBlockHeader(state))
                return -1;
            while (state->blockRemaining > 0 && wanted > 0) {
                int32_t n = state->blockRemaining < wanted ? state->blockRemaining : wanted;
                int32_t result;
                if (state->blockType == 1 || state->blockType == 2)
                    result = DecodeCompressedRun(state, n);
                else if (state->blockType == 3)
                    result = Lzx_CopyUncompressed(state, state->bufpos, n);
                else
                    return -1;
                if (result != 0)
                    return -1;
                state->blockRemaining -= n;
                total += n;
                wanted -= n;
            }
            if (state->blockRemaining == 0)
                state->decoderState = 1;
        } while (wanted > 0);
        // the next frame's input starts with a fresh 32-bit load
        if (state->blockType != 3)
            LoadBitBuffer(state);
    }

    int32_t end = state->bufpos != 0 ? state->bufpos : state->windowSize;
    if (state->output != nullptr) {
        memcpy(state->output, state->window + end - total, total);
        if (state->e8FileSize != 0 && state->frameCount < 0x8000)
            Lzx_TranslateE8(total, state, state->output);
    }
    return total;
}

// 004215D0. Zeroes the tree lengths and the previous block's copies of them.
static void Lzx_ClearTreeLengths(LzxState *state)
{
    size_t mainCount = 8 * state->numPositionSlots + 256;
    memset(state->mainLengths, 0, mainCount);
    memset(state->mainPrevLengths, 0, mainCount);
    memset(state->lengthLengths, 0, sizeof state->lengthLengths);
    memset(state->lengthPrevLengths, 0, sizeof state->lengthPrevLengths);
}

// 00421570. Counts the position slots the window needs (slots are added until their offsets cover it)
// and allocates the window, with room for the 257-byte mirror and 4 more. The count isn't capped: for a
// window of 4 MB or more it reads on past extraBits into positionBase's bytes, and the 53 or more slots
// overflow mainLengths and mainPrevLengths later. xex_load.cpp doesn't check the window size.
static bool Lzx_AllocWindow(LzxState *state)
{
    const uint8_t *extraBits = reinterpret_cast<const uint8_t *>(&kSlots);
    uint32_t covered = 4;
    state->numPositionSlots = 4;
    do {
        covered += 1u << (extraBits[state->numPositionSlots] & 31);
        ++state->numPositionSlots;
    } while (covered < (uint32_t)state->windowSize);
    state->window = (uint8_t *)state->allocWindow(state->windowSize + 261);
    return state->window != nullptr;
}

// 00420260
void Lzx_ResetState(LzxState *state)
{
    Lzx_ClearTreeLengths(state);
    state->R[0] = state->R[1] = state->R[2] = 1;
    state->bufpos = 0;
    state->totalOut = 0;
    state->decoderState = 1;
    state->blockRemaining = 0;
    state->blockType = 0;
    state->firstTime = 1;
    state->e8FileSize = 0;
    state->inputError = 0;
    state->e8Position = 0;
    state->frameCount = 0;
}

// 00420200. Sets up a zeroed state for a window of windowSize bytes. False if that isn't a power of two
// (0 is let through) or the window can't be allocated.
static bool Lzx_DecoderInit(uint32_t windowSize, LzxState *state)
{
    memset(state->reserved, 0, sizeof state->reserved);
    state->allocWindow = Lzx_MemAlloc;
    state->freeWindow = Lzx_MemFree;
    state->windowSize = windowSize;
    state->windowMask = windowSize - 1;
    if ((windowSize & (windowSize - 1)) != 0)
        return false;
    if (!Lzx_AllocWindow(state))
        return false;
    Lzx_ResetState(state);
    return true;
}

// 0041E5F0. Allocates a context and decoder for params->windowSize; *maxBlockSize is the most one
// Lzx_Decompress call will be asked for. 1 if either allocation or the setup fails; when the setup fails
// the context is freed but the state isn't.
int Lzx_CreateDecompression(uint32_t *maxBlockSize, const LzxParams *params, LzxContext **out)
{
    *out = nullptr;
    LzxContext *ctx = (LzxContext *)LocalAlloc(LPTR, sizeof(LzxContext));
    if (ctx == nullptr)
        return 1;
    LzxState *state = (LzxState *)LocalAlloc(LPTR, sizeof(LzxState));
    ctx->state = state;
    if (state != nullptr) {
        ctx->alloc = Lzx_MemAlloc;
        ctx->free = Lzx_MemFree;
        memset(ctx->reserved, 0, sizeof ctx->reserved);
        ctx->maxBlockSize = *maxBlockSize;
        ctx->cpuType = params->cpuType;
        ctx->signature = LZX_SIGNATURE;
        if (Lzx_DecoderInit(params->windowSize, state)) {
            *out = ctx;
            return 0;
        }
    }
    LocalFree(ctx);
    return 1;
}

// 004202C0. Decodes one frame, srcSize bytes at src, into maxOut bytes at dst; the output stays in the
// window too, for later matches. The input limit is set 4 bytes past the end of src, so the decoder
// reads past it. 0 with *outSize set on success; 1 with *outSize 0 on a decoding error.
int Lzx_Decompress(const uint8_t *src, uint32_t srcSize, uint32_t *outSize, LzxState *state,
                   uint32_t maxOut, uint8_t *dst)
{
    state->input = src;
    state->inputEnd = src + srcSize + 4;
    state->output = dst;
    if (state->blockType != 3)
        LoadBitBuffer(state);
    int32_t produced = Lzx_DecodeData(state, maxOut);
    ++state->frameCount;
    if (produced >= 0) {
        state->totalOut += produced;
        *outSize = produced;
        return 0;
    }
    *outSize = 0;
    return 1;
}
